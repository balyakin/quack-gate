package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadValidConfigAndTokenFile(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "tokens.yaml")
	if err := os.WriteFile(tokenFile, []byte(`
- token: "qg_bob_0123456789abcdef0123456789abcdef"
  user: "bob"
  expires_at: "2026-06-01T00:00:00Z"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "quackgate.yaml")
	yml := strings.Replace(validYAML(""), `token_file: ""`, `token_file: "tokens.yaml"`, 1)
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := len(cfg.Auth.Tokens); got != 2 {
		t.Fatalf("tokens = %d, want 2", got)
	}
}

func TestLoadEmptyTokenFileList(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "tokens.yaml")
	if err := os.WriteFile(tokenFile, []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "quackgate.yaml")
	yml := strings.Replace(validYAML(""), `token_file: ""`, `token_file: "tokens.yaml"`, 1)
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := len(cfg.Auth.Tokens); got != 1 {
		t.Fatalf("tokens = %d, want base token only", got)
	}
}

func TestLoadInvalidYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte("listen: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected invalid YAML error")
	}
}

func TestDuplicateTokenHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quackgate.yaml")
	yml := strings.Replace(validYAML(""), `token: "qg_alice_0123456789abcdef0123456789abcdef"`, `token: "same"`, 1)
	yml = strings.Replace(yml, "auth:\n  mode: \"static\"\n  token_file: \"\"\n  tokens:", "auth:\n  mode: \"static\"\n  token_file: \"\"\n  tokens:\n    - token: \"same\"\n      user: \"bob\"\n      expires_at: \"\"", 1)
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "duplicate token hash") {
		t.Fatalf("expected duplicate token error, got %v", err)
	}
}

func TestInvalidDuration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quackgate.yaml")
	yml := strings.Replace(validYAML(""), `timeout: "30s"`, `timeout: "forever"`, 1)
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "upstream.timeout") {
		t.Fatalf("expected timeout error, got %v", err)
	}
}

func TestInvalidCIDRRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quackgate.yaml")
	yml := strings.Replace(validYAML(""), `trusted_proxies: ["127.0.0.1/32"]`, `trusted_proxies: ["not-an-ip"]`, 1)
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "gateway.trusted_proxies") {
		t.Fatalf("expected trusted proxy validation error, got %v", err)
	}
}

func validYAML(extraAuth string) string {
	if extraAuth != "" {
		extraAuth = "  " + extraAuth + "\n"
	}
	return `listen: ":7494"
public_url: "http://localhost:7494"
upstream:
  url: "http://localhost:9494"
  health_path: "/"
  timeout: "30s"
gateway:
  audit_only: false
  trusted_proxies: ["127.0.0.1/32"]
  allowed_ips: []
  request_id_header: "X-QuackGate-Request-Id"
  preserve_trace_headers: true
  rate_limit:
    enabled: true
    requests_per_minute: 600
    burst: 60
  cors:
    enabled: false
    allowed_origins: []
    allowed_methods: ["POST", "GET", "OPTIONS"]
    allowed_headers: ["Authorization", "Content-Type", "X-Requested-With"]
auth:
  mode: "static"
  token_file: ""
` + extraAuth + `  tokens:
    - token: "qg_alice_0123456789abcdef0123456789abcdef"
      user: "alice"
      expires_at: ""
policy:
  mode: "enforce"
  profile: "read_only"
  unknown_operation: "deny"
  read_operations: ["SELECT", "FROM", "WITH", "EXPLAIN", "DESCRIBE", "SHOW", "SUMMARIZE"]
  write_operations: ["INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "COPY"]
  dangerous_operations: ["DROP", "ATTACH", "DETACH", "INSTALL", "LOAD", "SET", "RESET", "CREATE_SECRET"]
  custom_allowed_operations: []
audit:
  file: "audit.log"
  flush_interval: "1s"
admin:
  enabled: true
  listen_path: "/admin"
  token: "qg_admin_0123456789abcdef0123456789abcdef"
tls:
  enabled: false
  cert: ""
  key: ""
`
}
