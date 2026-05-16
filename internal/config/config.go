package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const DefaultConfigPath = "./quackgate.yaml"

type Config struct {
	Listen    string         `yaml:"listen"`
	PublicURL string         `yaml:"public_url"`
	Upstream  UpstreamConfig `yaml:"upstream"`
	Gateway   GatewayConfig  `yaml:"gateway"`
	Auth      AuthConfig     `yaml:"auth"`
	Policy    PolicyConfig   `yaml:"policy"`
	Audit     AuditConfig    `yaml:"audit"`
	Admin     AdminConfig    `yaml:"admin"`
	TLS       TLSConfig      `yaml:"tls"`

	SourcePath     string    `yaml:"-"`
	LastReloadTime time.Time `yaml:"-"`
}

type UpstreamConfig struct {
	URL        string `yaml:"url"`
	HealthPath string `yaml:"health_path"`
	Timeout    string `yaml:"timeout"`
}

type GatewayConfig struct {
	AuditOnly            bool            `yaml:"audit_only"`
	TrustedProxies       []string        `yaml:"trusted_proxies"`
	AllowedIPs           []string        `yaml:"allowed_ips"`
	RequestIDHeader      string          `yaml:"request_id_header"`
	PreserveTraceHeaders bool            `yaml:"preserve_trace_headers"`
	RateLimit            RateLimitConfig `yaml:"rate_limit"`
	CORS                 CORSConfig      `yaml:"cors"`
}

type RateLimitConfig struct {
	Enabled           bool `yaml:"enabled"`
	RequestsPerMinute int  `yaml:"requests_per_minute"`
	Burst             int  `yaml:"burst"`
}

type CORSConfig struct {
	Enabled        bool     `yaml:"enabled"`
	AllowedOrigins []string `yaml:"allowed_origins"`
	AllowedMethods []string `yaml:"allowed_methods"`
	AllowedHeaders []string `yaml:"allowed_headers"`
}

type AuthConfig struct {
	Mode      string  `yaml:"mode"`
	Tokens    []Token `yaml:"tokens"`
	TokenFile string  `yaml:"token_file"`
}

type Token struct {
	Token     string `yaml:"token"`
	User      string `yaml:"user"`
	ExpiresAt string `yaml:"expires_at"`
}

type PolicyConfig struct {
	Mode                    string   `yaml:"mode"`
	Profile                 string   `yaml:"profile"`
	UnknownOperation        string   `yaml:"unknown_operation"`
	ReadOperations          []string `yaml:"read_operations"`
	WriteOperations         []string `yaml:"write_operations"`
	DangerousOperations     []string `yaml:"dangerous_operations"`
	CustomAllowedOperations []string `yaml:"custom_allowed_operations"`
}

type AuditConfig struct {
	File          string `yaml:"file"`
	FlushInterval string `yaml:"flush_interval"`
}

type AdminConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenPath string `yaml:"listen_path"`
	Token      string `yaml:"token"`
}

type TLSConfig struct {
	Enabled bool   `yaml:"enabled"`
	Cert    string `yaml:"cert"`
	Key     string `yaml:"key"`
}

func ResolvePath(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if env := os.Getenv("QUACKGATE_CONFIG"); env != "" {
		return env
	}
	return DefaultConfigPath
}

func DefaultConfig() Config {
	return Config{
		Listen:    ":7494",
		PublicURL: "http://localhost:7494",
		Upstream: UpstreamConfig{
			URL:        "http://localhost:9494",
			HealthPath: "/",
			Timeout:    "30s",
		},
		Gateway: GatewayConfig{
			AuditOnly:            false,
			TrustedProxies:       []string{"127.0.0.1/32"},
			AllowedIPs:           []string{},
			RequestIDHeader:      "X-QuackGate-Request-Id",
			PreserveTraceHeaders: true,
			RateLimit: RateLimitConfig{
				Enabled:           true,
				RequestsPerMinute: 600,
				Burst:             60,
			},
			CORS: CORSConfig{
				Enabled:        false,
				AllowedOrigins: []string{},
				AllowedMethods: []string{"POST", "GET", "OPTIONS"},
				AllowedHeaders: []string{"Authorization", "Content-Type", "X-Requested-With"},
			},
		},
		Auth: AuthConfig{
			Mode:      "static",
			Tokens:    []Token{},
			TokenFile: "",
		},
		Policy: PolicyConfig{
			Mode:             "enforce",
			Profile:          "read_only",
			UnknownOperation: "deny",
			ReadOperations:   []string{"SELECT", "FROM", "WITH", "EXPLAIN", "DESCRIBE", "SHOW", "SUMMARIZE"},
			WriteOperations:  []string{"INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "COPY"},
			DangerousOperations: []string{
				"DROP", "ATTACH", "DETACH", "INSTALL", "LOAD", "SET", "RESET", "CREATE_SECRET",
			},
			CustomAllowedOperations: []string{},
		},
		Audit: AuditConfig{
			File:          "audit.log",
			FlushInterval: "1s",
		},
		Admin: AdminConfig{
			Enabled:    true,
			ListenPath: "/admin",
			Token:      "",
		},
		TLS: TLSConfig{},
	}
}

func Load(path string) (*Config, error) {
	if path == "" {
		path = ResolvePath("")
	}
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.SourcePath = path
	cfg.LastReloadTime = time.Now().UTC()
	if err := cfg.loadTokenFile(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) loadTokenFile() error {
	if c.Auth.TokenFile == "" {
		return nil
	}
	tokenPath := c.Auth.TokenFile
	if !filepath.IsAbs(tokenPath) && c.SourcePath != "" {
		tokenPath = filepath.Join(filepath.Dir(c.SourcePath), tokenPath)
	}
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		return fmt.Errorf("read auth.token_file: %w", err)
	}

	var list []Token
	if err := yaml.Unmarshal(data, &list); err == nil {
		c.Auth.Tokens = append(c.Auth.Tokens, list...)
		return nil
	}

	var wrapped struct {
		Tokens []Token `yaml:"tokens"`
	}
	if err := yaml.Unmarshal(data, &wrapped); err != nil {
		return fmt.Errorf("parse auth.token_file: %w", err)
	}
	c.Auth.Tokens = append(c.Auth.Tokens, wrapped.Tokens...)
	return nil
}

func (c *Config) Validate() error {
	var errs []error
	if strings.TrimSpace(c.Listen) == "" {
		errs = append(errs, errors.New("listen is required"))
	}
	if err := validateURL(c.Upstream.URL); err != nil {
		errs = append(errs, fmt.Errorf("upstream.url: %w", err))
	}
	if c.Upstream.HealthPath == "" || !strings.HasPrefix(c.Upstream.HealthPath, "/") {
		errs = append(errs, errors.New("upstream.health_path must start with /"))
	}
	if _, err := time.ParseDuration(c.Upstream.Timeout); err != nil {
		errs = append(errs, fmt.Errorf("upstream.timeout: %w", err))
	}
	if c.Auth.Mode != "static" {
		errs = append(errs, errors.New("auth.mode must be static in v0.1.0"))
	}
	if len(c.Auth.Tokens) == 0 {
		errs = append(errs, errors.New("auth.tokens must contain at least one static token"))
	}
	hashes := map[string]string{}
	for i, tok := range c.Auth.Tokens {
		if strings.TrimSpace(tok.Token) == "" {
			errs = append(errs, fmt.Errorf("auth.tokens[%d].token is required", i))
		}
		if strings.TrimSpace(tok.User) == "" {
			errs = append(errs, fmt.Errorf("auth.tokens[%d].user is required", i))
		}
		hash := HashToken(tok.Token)
		if prev, ok := hashes[hash]; ok {
			errs = append(errs, fmt.Errorf("duplicate token hash for users %q and %q", prev, tok.User))
		}
		hashes[hash] = tok.User
		if tok.ExpiresAt != "" {
			if !strings.HasSuffix(tok.ExpiresAt, "Z") {
				errs = append(errs, fmt.Errorf("auth.tokens[%d].expires_at must be RFC3339 UTC", i))
			}
			if _, err := time.Parse(time.RFC3339, tok.ExpiresAt); err != nil {
				errs = append(errs, fmt.Errorf("auth.tokens[%d].expires_at: %w", i, err))
			}
		}
	}
	if err := validatePolicy(c.Policy); err != nil {
		errs = append(errs, err)
	}
	if c.Admin.Enabled {
		if strings.TrimSpace(c.Admin.ListenPath) == "" || !strings.HasPrefix(c.Admin.ListenPath, "/") {
			errs = append(errs, errors.New("admin.listen_path must start with /"))
		}
		if strings.TrimSpace(c.Admin.Token) == "" {
			errs = append(errs, errors.New("admin.token is required when admin.enabled = true"))
		}
	}
	if err := validateCIDRs("gateway.trusted_proxies", c.Gateway.TrustedProxies); err != nil {
		errs = append(errs, err)
	}
	if err := validateCIDRs("gateway.allowed_ips", c.Gateway.AllowedIPs); err != nil {
		errs = append(errs, err)
	}
	if c.Gateway.RequestIDHeader == "" {
		errs = append(errs, errors.New("gateway.request_id_header is required"))
	}
	if c.Gateway.RateLimit.RequestsPerMinute < 0 {
		errs = append(errs, errors.New("gateway.rate_limit.requests_per_minute must be non-negative"))
	}
	if c.Gateway.RateLimit.Burst < 0 {
		errs = append(errs, errors.New("gateway.rate_limit.burst must be non-negative"))
	}
	if _, err := time.ParseDuration(c.Audit.FlushInterval); err != nil {
		errs = append(errs, fmt.Errorf("audit.flush_interval: %w", err))
	}
	if strings.TrimSpace(c.Audit.File) == "" {
		errs = append(errs, errors.New("audit.file is required"))
	}
	if c.TLS.Enabled && (c.TLS.Cert == "" || c.TLS.Key == "") {
		errs = append(errs, errors.New("tls.cert and tls.key are required when tls.enabled = true"))
	}
	return errors.Join(errs...)
}

func (c *Config) ValidateRuntimeFiles() error {
	f, err := os.OpenFile(c.Audit.File, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("audit.file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("audit.file close: %w", err)
	}
	return nil
}

func (c *Config) UpstreamTimeout() time.Duration {
	d, err := time.ParseDuration(c.Upstream.Timeout)
	if err != nil {
		return 30 * time.Second
	}
	return d
}

func (c *Config) AuditFlushInterval() time.Duration {
	d, err := time.ParseDuration(c.Audit.FlushInterval)
	if err != nil {
		return time.Second
	}
	return d
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func ParseCIDRs(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, raw := range values {
		prefix, err := parsePrefix(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, prefix)
	}
	return out, nil
}

func parsePrefix(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, errors.New("empty IP/CIDR")
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	bits := 32
	if addr.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(addr, bits), nil
}

func validateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("must be an HTTP or HTTPS URL")
	}
	if u.Host == "" {
		return errors.New("host is required")
	}
	return nil
}

func validateCIDRs(name string, values []string) error {
	for i, raw := range values {
		if _, err := parsePrefix(raw); err != nil {
			return fmt.Errorf("%s[%d]: %w", name, i, err)
		}
	}
	return nil
}

func validatePolicy(p PolicyConfig) error {
	var errs []error
	switch p.Mode {
	case "enforce", "audit_only":
	default:
		errs = append(errs, errors.New("policy.mode must be enforce or audit_only"))
	}
	switch p.Profile {
	case "read_only", "read_write", "allow_all", "custom":
	default:
		errs = append(errs, errors.New("policy.profile must be read_only, read_write, allow_all, or custom"))
	}
	switch p.UnknownOperation {
	case "deny":
	case "allow":
		if p.Mode != "audit_only" {
			errs = append(errs, errors.New("policy.unknown_operation=allow is only allowed with policy.mode=audit_only"))
		}
	default:
		errs = append(errs, errors.New("policy.unknown_operation must be deny or allow"))
	}
	return errors.Join(errs...)
}
