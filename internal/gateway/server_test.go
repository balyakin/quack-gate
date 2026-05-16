package gateway

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quackgate/quackgate/internal/audit"
	"github.com/quackgate/quackgate/internal/config"
)

func TestGatewayHealthReadyProxyAndAudit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/quack" {
			w.Header().Set("X-Upstream", "yes")
			_, _ = io.Copy(w, r.Body)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	srv, auditLog := testServer(t, upstream.URL)
	defer srv.Close()
	defer auditLog.Close()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "reachable") {
		t.Fatalf("healthz = %d %s", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/quack", strings.NewReader("duckdb-bytes"))
	req.RemoteAddr = "203.0.113.10:1234"
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rr.Body.String() != "duckdb-bytes" {
		t.Fatalf("proxy = %d %q", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("X-QuackGate-Request-Id") == "" {
		t.Fatal("missing request id")
	}
	if got := len(auditLog.Recent()); got == 0 {
		t.Fatal("expected audit events")
	}
}

func TestGatewayIPAllowlistAndCORS(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer upstream.Close()
	srv, auditLog := testServer(t, upstream.URL)
	defer srv.Close()
	defer auditLog.Close()
	cfg := srv.config()
	cfg.Gateway.AllowedIPs = []string{"10.0.0.0/8"}
	cfg.Gateway.CORS.Enabled = true
	cfg.Gateway.CORS.AllowedOrigins = []string{"https://example.com"}
	if err := srv.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodOptions, "/quack", nil)
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("Origin", "https://example.com")
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("preflight = %d", rr.Code)
	}
	if rr.Header().Get("Access-Control-Allow-Origin") != "https://example.com" {
		t.Fatal("missing CORS allow origin")
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodOptions, "/quack", nil)
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("Origin", "https://evil.example")
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("disallowed preflight = %d", rr.Code)
	}
	if rr.Header().Get("Access-Control-Allow-Methods") != "" || rr.Header().Get("Access-Control-Allow-Headers") != "" {
		t.Fatal("disallowed origin should not receive CORS allow methods or headers")
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/quack", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("deny status = %d, want 403", rr.Code)
	}
}

func TestGatewayForwardedHeadersDirectRequest(t *testing.T) {
	headers := make(chan http.Header, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	srv, auditLog := testServer(t, upstream.URL)
	defer srv.Close()
	defer auditLog.Close()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/quack", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("X-Forwarded-For", "9.9.9.9")
	req.Header.Set("X-Forwarded-Host", "spoofed.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}

	got := <-headers
	if got.Get("X-Forwarded-For") != "203.0.113.10" {
		t.Fatalf("X-Forwarded-For = %q, want direct client once", got.Get("X-Forwarded-For"))
	}
	if got.Get("X-Forwarded-Host") != "gateway.local" {
		t.Fatalf("X-Forwarded-Host = %q, want request host", got.Get("X-Forwarded-Host"))
	}
	if got.Get("X-Forwarded-Proto") != "http" {
		t.Fatalf("X-Forwarded-Proto = %q, want http", got.Get("X-Forwarded-Proto"))
	}
}

func TestGatewayForwardedHeadersTrustedProxy(t *testing.T) {
	headers := make(chan http.Header, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	srv, auditLog := testServer(t, upstream.URL)
	defer srv.Close()
	defer auditLog.Close()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://internal.local/quack", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.Header.Set("X-Forwarded-Host", "public.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}

	got := <-headers
	if got.Get("X-Forwarded-For") != "198.51.100.7, 127.0.0.1" {
		t.Fatalf("X-Forwarded-For = %q, want trusted chain plus proxy", got.Get("X-Forwarded-For"))
	}
	if got.Get("X-Forwarded-Host") != "public.example" {
		t.Fatalf("X-Forwarded-Host = %q, want trusted forwarded host", got.Get("X-Forwarded-Host"))
	}
	if got.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("X-Forwarded-Proto = %q, want trusted forwarded proto", got.Get("X-Forwarded-Proto"))
	}
}

func TestClientIPTrustedProxy(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-For", "10.0.0.2, 172.16.0.9")
	trusted, err := config.ParseCIDRs([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	ip, warning := clientIPFromRequest(req, trusted)
	if warning != "" {
		t.Fatal(warning)
	}
	if ip.String() != "10.0.0.2" {
		t.Fatalf("client ip = %s, want first left private IP when no public address exists", ip)
	}
}

func TestClientIPSkipsCGNATAsPublic(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-For", "100.64.1.1, 8.8.8.8")
	trusted, err := config.ParseCIDRs([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	ip, warning := clientIPFromRequest(req, trusted)
	if warning != "" {
		t.Fatal(warning)
	}
	if ip.String() != "8.8.8.8" {
		t.Fatalf("client ip = %s, want first real public IP", ip)
	}
}

func TestGatewayConcurrentReload(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer upstream.Close()
	srv, auditLog := testServer(t, upstream.URL)
	defer srv.Close()
	defer auditLog.Close()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				rr := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
				req.RemoteAddr = "203.0.113.10:1234"
				srv.ServeHTTP(rr, req)
			}
		}()
	}
	for i := 0; i < 20; i++ {
		cfg := config.DefaultConfig()
		cfg.Upstream.URL = upstream.URL
		cfg.Auth.Tokens = []config.Token{{Token: "qg_alice_0123456789abcdef0123456789abcdef", User: "alice"}}
		cfg.Admin.Token = "qg_admin_0123456789abcdef0123456789abcdef"
		cfg.Audit.File = filepath.Join(t.TempDir(), "audit.log")
		cfg.Gateway.AllowedIPs = []string{"0.0.0.0/0"}
		if i%2 == 0 {
			cfg.Gateway.AllowedIPs = nil
		}
		if err := srv.UpdateConfig(&cfg); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}

func testServer(t *testing.T, upstreamURL string) (*Server, *audit.Logger) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Upstream.URL = upstreamURL
	cfg.Auth.Tokens = []config.Token{{Token: "qg_alice_0123456789abcdef0123456789abcdef", User: "alice"}}
	cfg.Admin.Token = "qg_admin_0123456789abcdef0123456789abcdef"
	cfg.Audit.File = filepath.Join(t.TempDir(), "audit.log")
	auditLog, err := audit.New(cfg.Audit.File, time.Hour, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(&cfg, auditLog, nil)
	if err != nil {
		t.Fatal(err)
	}
	return srv, auditLog
}
