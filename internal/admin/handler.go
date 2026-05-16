package admin

import (
	"crypto/subtle"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/quackgate/quackgate/internal/audit"
	"github.com/quackgate/quackgate/internal/config"
)

type Metrics struct {
	Requests       uint64
	Allowed        uint64
	Denied         uint64
	UpstreamErrors uint64
	RateLimited    uint64
	Inflight       int64
}

type TokenSummary struct {
	User      string
	ExpiresAt string
	Status    string
}

type Snapshot struct {
	Version          string
	Uptime           string
	Listen           string
	UpstreamURL      string
	UpstreamStatus   string
	AuthMode         string
	PolicyMode       string
	PolicyProfile    string
	Metrics          Metrics
	Tokens           []TokenSummary
	LastConfigReload string
	RecentAudit      []audit.Event
}

type Handler struct {
	token    string
	snapshot func() Snapshot
	tmpl     *template.Template
}

func New(token string, snapshot func() Snapshot) *Handler {
	return &Handler{
		token:    token,
		snapshot: snapshot,
		tmpl:     template.Must(template.New("admin").Parse(pageHTML)),
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !validBearer(r.Header.Get("Authorization"), h.token) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="quackgate-admin"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.tmpl.Execute(w, h.snapshot())
}

func BuildTokenSummary(tokens []config.Token, now time.Time) []TokenSummary {
	out := make([]TokenSummary, 0, len(tokens))
	for _, tok := range tokens {
		status := "active"
		if tok.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, tok.ExpiresAt); err == nil && !exp.After(now) {
				status = "expired"
			}
		}
		out = append(out, TokenSummary{
			User:      tok.User,
			ExpiresAt: emptyDash(tok.ExpiresAt),
			Status:    status,
		})
	}
	return out
}

func validBearer(header, token string) bool {
	const prefix = "Bearer "
	if token == "" || !strings.HasPrefix(header, prefix) {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

const pageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>QuackGate Admin</title>
<style>
:root{color-scheme:light dark;--bg:#f7f8fa;--fg:#17202a;--muted:#667085;--line:#d8dee8;--panel:#fff;--good:#0f7b4f;--bad:#b42318;--accent:#155eef}
@media (prefers-color-scheme: dark){:root{--bg:#111418;--fg:#eef2f7;--muted:#a7b0bd;--line:#303946;--panel:#181d24;--good:#50c878;--bad:#ff6b61;--accent:#7aa7ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1120px;margin:0 auto;padding:24px}.top{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;margin-bottom:18px}
h1{margin:0;font-size:28px;letter-spacing:0}h2{font-size:15px;margin:0 0 10px}.muted{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0}.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}
.metric{font-size:26px;font-weight:700}.ok{color:var(--good)}.bad{color:var(--bad)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;border-bottom:1px solid var(--line);padding:9px 7px;vertical-align:top}th{font-size:12px;color:var(--muted);font-weight:600}
.two{display:grid;grid-template-columns:1fr 1fr;gap:12px}.pill{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:3px 8px;color:var(--muted)}
@media (max-width:780px){main{padding:16px}.grid,.two{grid-template-columns:1fr}.top{display:block}}
</style>
</head>
<body>
<main>
<section class="top">
<div><h1>QuackGate</h1><div class="muted">version {{.Version}} - uptime {{.Uptime}}</div></div>
<div><span class="pill">{{.PolicyProfile}}</span> <span class="pill">{{.PolicyMode}}</span></div>
</section>
<section class="grid">
<div class="panel"><h2>Requests</h2><div class="metric">{{.Metrics.Requests}}</div></div>
<div class="panel"><h2>Allowed</h2><div class="metric">{{.Metrics.Allowed}}</div></div>
<div class="panel"><h2>Denied</h2><div class="metric">{{.Metrics.Denied}}</div></div>
<div class="panel"><h2>Upstream Errors</h2><div class="metric">{{.Metrics.UpstreamErrors}}</div></div>
<div class="panel"><h2>Rate Limited</h2><div class="metric">{{.Metrics.RateLimited}}</div></div>
<div class="panel"><h2>Inflight</h2><div class="metric">{{.Metrics.Inflight}}</div></div>
</section>
<section class="two">
<div class="panel">
<h2>Gateway</h2>
<table>
<tr><th>Listen</th><td>{{.Listen}}</td></tr>
<tr><th>Upstream</th><td>{{.UpstreamURL}}</td></tr>
<tr><th>Status</th><td class="{{if eq .UpstreamStatus "reachable"}}ok{{else}}bad{{end}}">{{.UpstreamStatus}}</td></tr>
<tr><th>Auth</th><td>{{.AuthMode}}</td></tr>
<tr><th>Reloaded</th><td>{{.LastConfigReload}}</td></tr>
</table>
</div>
<div class="panel">
<h2>Tokens</h2>
<table><tr><th>User</th><th>Expires</th><th>Status</th></tr>{{range .Tokens}}<tr><td>{{.User}}</td><td>{{.ExpiresAt}}</td><td>{{.Status}}</td></tr>{{end}}</table>
</div>
</section>
<section class="panel" style="margin-top:12px">
<h2>Recent Audit</h2>
<table><tr><th>Time</th><th>Method</th><th>Path</th><th>Status</th><th>Client IP</th><th>Decision</th></tr>{{range .RecentAudit}}<tr><td>{{.Timestamp.Format "15:04:05"}}</td><td>{{.Method}}</td><td>{{.Path}}</td><td>{{.Status}}</td><td>{{.ClientIP}}</td><td>{{.GatewayDecision}}</td></tr>{{end}}</table>
</section>
</main>
</body>
</html>`
