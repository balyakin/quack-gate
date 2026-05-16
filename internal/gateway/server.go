package gateway

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quackgate/quackgate/internal/admin"
	"github.com/quackgate/quackgate/internal/audit"
	"github.com/quackgate/quackgate/internal/config"
	"github.com/quackgate/quackgate/internal/ratelimit"
	"github.com/quackgate/quackgate/internal/version"
)

type Server struct {
	mu           sync.RWMutex
	cfg          *config.Config
	target       *url.URL
	trusted      []netip.Prefix
	allowed      []netip.Prefix
	limiter      *ratelimit.Limiter
	client       *http.Client
	proxy        *httputil.ReverseProxy
	audit        *audit.Logger
	log          *slog.Logger
	started      time.Time
	adminHandler http.Handler
	metrics      metrics
}

type runtimeState struct {
	cfg          *config.Config
	target       *url.URL
	trusted      []netip.Prefix
	allowed      []netip.Prefix
	limiter      *ratelimit.Limiter
	client       *http.Client
	proxy        *httputil.ReverseProxy
	adminHandler http.Handler
}

type metrics struct {
	requests       atomic.Uint64
	denied         atomic.Uint64
	upstreamErrors atomic.Uint64
	rateLimited    atomic.Uint64
	inflight       atomic.Int64
}

type contextKey string

const (
	ctxRequestID    contextKey = "request_id"
	ctxBodyError    contextKey = "body_error"
	ctxTrustedProxy contextKey = "trusted_proxy"
)

func New(cfg *config.Config, auditLogger *audit.Logger, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	s := &Server{
		audit:   auditLogger,
		log:     log,
		started: time.Now().UTC(),
	}
	if err := s.UpdateConfig(cfg); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) UpdateConfig(cfg *config.Config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	target, err := url.Parse(cfg.Upstream.URL)
	if err != nil {
		return err
	}
	trusted, err := config.ParseCIDRs(cfg.Gateway.TrustedProxies)
	if err != nil {
		return err
	}
	allowed, err := config.ParseCIDRs(cfg.Gateway.AllowedIPs)
	if err != nil {
		return err
	}

	timeout := cfg.UpstreamTimeout()
	proxy := newProxy(target, cfg, s.log)
	client := &http.Client{Timeout: timeout}
	limiter := ratelimit.New(cfg.Gateway.RateLimit.RequestsPerMinute, cfg.Gateway.RateLimit.Burst)

	s.mu.Lock()
	oldLimiter := s.limiter
	s.cfg = cfg
	s.target = target
	s.trusted = trusted
	s.allowed = allowed
	s.client = client
	s.proxy = proxy
	s.limiter = limiter
	if cfg.Admin.Enabled {
		s.adminHandler = admin.New(cfg.Admin.Token, s.Snapshot)
	} else {
		s.adminHandler = nil
	}
	s.mu.Unlock()
	if oldLimiter != nil {
		oldLimiter.Stop()
	}
	return nil
}

func (s *Server) Close() {
	s.mu.RLock()
	limiter := s.limiter
	s.mu.RUnlock()
	if limiter != nil {
		limiter.Stop()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	s.metrics.requests.Add(1)
	s.metrics.inflight.Add(1)
	defer s.metrics.inflight.Add(-1)

	st := s.state()
	cfg := st.cfg
	requestID := requestIDFromTrustedProxy(r, cfg, st.trusted)
	remoteIP, _, _ := splitRemoteAddr(r.RemoteAddr)
	remoteTrusted := containsPrefix(remoteIP, st.trusted)
	clientIP, xffWarning := clientIPFromRequest(r, st.trusted)
	if !remoteTrusted {
		r.Header.Del("X-Forwarded-For")
	}
	if xffWarning != "" {
		r.Header.Del("X-Forwarded-For")
		s.log.Warn("invalid forwarded header", "remote_addr", r.RemoteAddr, "warning", xffWarning)
	}
	ctx := context.WithValue(r.Context(), ctxRequestID, requestID)
	ctx = context.WithValue(ctx, ctxTrustedProxy, remoteTrusted)
	r = r.WithContext(ctx)

	rw := &captureWriter{ResponseWriter: w, status: 0}
	rw.Header().Set(cfg.Gateway.RequestIDHeader, requestID)

	decision := "allow"
	wouldDenyIP := false
	wouldRateLimit := false
	defer func() {
		status := rw.status
		if status == 0 {
			status = http.StatusOK
		}
		s.audit.Write(audit.Event{
			Timestamp:       time.Now().UTC(),
			RequestID:       requestID,
			RemoteAddr:      r.RemoteAddr,
			ClientIP:        clientIP.String(),
			Method:          r.Method,
			Path:            r.URL.Path,
			Status:          status,
			UpstreamStatus:  rw.upstreamStatus,
			DurationMS:      time.Since(start).Milliseconds(),
			BytesSent:       rw.bytes,
			GatewayDecision: decision,
			WouldDenyIP:     wouldDenyIP,
			WouldRateLimit:  wouldRateLimit,
		})
	}()

	if s.handleCORS(rw, r, cfg) {
		return
	}

	if !ipAllowed(clientIP, st.allowed) {
		wouldDenyIP = true
		if !cfg.Gateway.AuditOnly {
			decision = "deny_ip"
			s.metrics.denied.Add(1)
			writeJSONError(rw, http.StatusForbidden, "ip not allowed", requestID)
			return
		}
	}

	if cfg.Gateway.RateLimit.Enabled && !st.limiter.Allow(clientIP.String()) {
		wouldRateLimit = true
		if !cfg.Gateway.AuditOnly {
			decision = "rate_limited"
			s.metrics.denied.Add(1)
			s.metrics.rateLimited.Add(1)
			writeJSONError(rw, http.StatusTooManyRequests, "rate limit exceeded", requestID)
			return
		}
	}

	if s.routeReserved(rw, r, st) {
		return
	}

	s.proxyRequest(rw, r, st)
	if rw.status >= 500 {
		s.metrics.upstreamErrors.Add(1)
	}
}

func (s *Server) routeReserved(w *captureWriter, r *http.Request, st runtimeState) bool {
	cfg := st.cfg
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		s.handleHealth(w, r, false, st)
		return true
	case r.Method == http.MethodGet && r.URL.Path == "/readyz":
		s.handleHealth(w, r, true, st)
		return true
	case r.Method == http.MethodGet && r.URL.Path == "/metrics":
		s.handleMetrics(w)
		return true
	case cfg.Admin.Enabled && r.Method == http.MethodGet && r.URL.Path == cfg.Admin.ListenPath:
		st.adminHandler.ServeHTTP(w, r)
		return true
	default:
		return false
	}
}

func (s *Server) proxyRequest(w *captureWriter, r *http.Request, st runtimeState) {
	cfg := st.cfg
	if !cfg.Gateway.PreserveTraceHeaders {
		r.Header.Del("traceparent")
		r.Header.Del("tracestate")
	}
	bodyErr := &atomic.Bool{}
	if r.Body != nil {
		r.Body = &trackingBody{ReadCloser: r.Body, failed: bodyErr}
	}
	ctx := context.WithValue(r.Context(), ctxBodyError, bodyErr)
	r = r.WithContext(withResponseWriter(ctx, w))
	st.proxy.ServeHTTP(w, r)
}

func (s *Server) handleCORS(w http.ResponseWriter, r *http.Request, cfg *config.Config) bool {
	if !cfg.Gateway.CORS.Enabled {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin != "" && originAllowed(origin, cfg.Gateway.CORS.AllowedOrigins) {
		if containsString(cfg.Gateway.CORS.AllowedOrigins, "*") {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", strings.Join(cfg.Gateway.CORS.AllowedMethods, ", "))
		w.Header().Set("Access-Control-Allow-Headers", strings.Join(cfg.Gateway.CORS.AllowedHeaders, ", "))
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request, readiness bool, st runtimeState) {
	reachable := s.upstreamReachable(r.Context(), st)
	statusText := "reachable"
	code := http.StatusOK
	if !reachable {
		statusText = "unreachable"
		if readiness {
			code = http.StatusServiceUnavailable
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":   "ok",
		"upstream": statusText,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "quackgate_requests_total %d\n", s.metrics.requests.Load())
	fmt.Fprintf(w, "quackgate_denied_total %d\n", s.metrics.denied.Load())
	fmt.Fprintf(w, "quackgate_upstream_errors_total %d\n", s.metrics.upstreamErrors.Load())
	fmt.Fprintf(w, "quackgate_rate_limited_total %d\n", s.metrics.rateLimited.Load())
	fmt.Fprintf(w, "quackgate_inflight_requests %d\n", s.metrics.inflight.Load())
}

func (s *Server) Snapshot() admin.Snapshot {
	st := s.state()
	cfg := st.cfg
	upstreamStatus := "unreachable"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if s.upstreamReachable(ctx, st) {
		upstreamStatus = "reachable"
	}
	requests := s.metrics.requests.Load()
	denied := s.metrics.denied.Load()
	return admin.Snapshot{
		Version:        version.Version,
		Uptime:         time.Since(s.started).Round(time.Second).String(),
		Listen:         cfg.Listen,
		UpstreamURL:    cfg.Upstream.URL,
		UpstreamStatus: upstreamStatus,
		AuthMode:       cfg.Auth.Mode,
		PolicyMode:     cfg.Policy.Mode,
		PolicyProfile:  cfg.Policy.Profile,
		Metrics: admin.Metrics{
			Requests:       requests,
			Allowed:        allowedRequests(requests, denied),
			Denied:         denied,
			UpstreamErrors: s.metrics.upstreamErrors.Load(),
			RateLimited:    s.metrics.rateLimited.Load(),
			Inflight:       s.metrics.inflight.Load(),
		},
		Tokens:           admin.BuildTokenSummary(cfg.Auth.Tokens, time.Now().UTC()),
		LastConfigReload: cfg.LastReloadTime.Format(time.RFC3339),
		RecentAudit:      s.audit.Recent(),
	}
}

func (s *Server) upstreamReachable(ctx context.Context, st runtimeState) bool {
	cfg := st.cfg
	u := *st.target
	u.Path = singleJoiningSlash(st.target.Path, cfg.Upstream.HealthPath)
	u.RawQuery = ""
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(checkCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false
	}
	resp, err := st.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return resp.StatusCode < 500
}

func ipAllowed(ip netip.Addr, allowed []netip.Prefix) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, prefix := range allowed {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func requestIDFromTrustedProxy(r *http.Request, cfg *config.Config, trusted []netip.Prefix) string {
	remoteIP, _, _ := splitRemoteAddr(r.RemoteAddr)
	if containsPrefix(remoteIP, trusted) {
		if id := strings.TrimSpace(r.Header.Get(cfg.Gateway.RequestIDHeader)); id != "" {
			return id
		}
	}
	return newRequestID()
}

func (s *Server) state() runtimeState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	st := runtimeState{
		cfg:          s.cfg,
		limiter:      s.limiter,
		client:       s.client,
		proxy:        s.proxy,
		adminHandler: s.adminHandler,
		trusted:      make([]netip.Prefix, len(s.trusted)),
		allowed:      make([]netip.Prefix, len(s.allowed)),
	}
	copy(st.trusted, s.trusted)
	copy(st.allowed, s.allowed)
	if s.target != nil {
		target := *s.target
		st.target = &target
	}
	return st
}

func (s *Server) config() *config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func newProxy(target *url.URL, cfg *config.Config, log *slog.Logger) *httputil.ReverseProxy {
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			originalHost := req.Host
			originalQuery := req.URL.RawQuery
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = singleJoiningSlash(target.Path, req.URL.Path)
			req.URL.RawPath = ""
			if target.RawQuery == "" || originalQuery == "" {
				req.URL.RawQuery = target.RawQuery + originalQuery
			} else {
				req.URL.RawQuery = target.RawQuery + "&" + originalQuery
			}
			req.Host = target.Host
			trustedProxy, _ := req.Context().Value(ctxTrustedProxy).(bool)
			if !trustedProxy || strings.TrimSpace(req.Header.Get("X-Forwarded-Host")) == "" {
				req.Header.Set("X-Forwarded-Host", originalHost)
			}
			if !trustedProxy || strings.TrimSpace(req.Header.Get("X-Forwarded-Proto")) == "" {
				req.Header.Set("X-Forwarded-Proto", forwardedProto(req))
			}
			if id, ok := req.Context().Value(ctxRequestID).(string); ok && id != "" {
				req.Header.Set(cfg.Gateway.RequestIDHeader, id)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if cw, ok := responseWriterFromContext(resp.Request.Context()); ok {
				cw.upstreamStatus = resp.StatusCode
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			requestID, _ := r.Context().Value(ctxRequestID).(string)
			status := http.StatusBadGateway
			msg := "upstream unavailable"
			if bodyErr, ok := r.Context().Value(ctxBodyError).(*atomic.Bool); ok && bodyErr.Load() {
				status = http.StatusBadRequest
				msg = "request body read error"
			} else if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, net.ErrClosed) {
				status = http.StatusGatewayTimeout
				msg = "upstream timeout"
			}
			log.Error("upstream proxy error", "error", err, "request_id", requestID)
			writeJSONError(w, status, msg, requestID)
		},
		FlushInterval: -1,
	}
	return proxy
}

type writerContextKey struct{}

func withResponseWriter(ctx context.Context, w *captureWriter) context.Context {
	return context.WithValue(ctx, writerContextKey{}, w)
}

func responseWriterFromContext(ctx context.Context) (*captureWriter, bool) {
	w, ok := ctx.Value(writerContextKey{}).(*captureWriter)
	return w, ok
}

func writeJSONError(w http.ResponseWriter, status int, msg, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":      msg,
		"request_id": requestID,
	})
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" +
		hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" +
		hex.EncodeToString(b[8:10]) + "-" +
		hex.EncodeToString(b[10:16])
}

type captureWriter struct {
	http.ResponseWriter
	status         int
	upstreamStatus int
	bytes          int64
}

func (w *captureWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *captureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *captureWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *captureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacker unavailable")
	}
	return h.Hijack()
}

type trackingBody struct {
	io.ReadCloser
	failed *atomic.Bool
}

func (b *trackingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.failed.Store(true)
	}
	return n, err
}

func forwardedProto(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	default:
		return a + b
	}
}

func allowedRequests(requests, denied uint64) uint64 {
	if denied > requests {
		return 0
	}
	return requests - denied
}

func originAllowed(origin string, allowed []string) bool {
	if origin == "" {
		return false
	}
	for _, item := range allowed {
		if item == "*" || item == origin {
			return true
		}
	}
	return false
}

func containsString(values []string, needle string) bool {
	for _, v := range values {
		if v == needle {
			return true
		}
	}
	return false
}
