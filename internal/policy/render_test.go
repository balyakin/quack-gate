package policy

import (
	"strings"
	"testing"

	"github.com/quackgate/quackgate/internal/config"
)

func TestRenderDeterministicAndHashesTokens(t *testing.T) {
	cfg := testConfig()
	first, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("render output is not deterministic")
	}
	if strings.Contains(first, cfg.Auth.Tokens[0].Token) {
		t.Fatal("rendered SQL leaked plaintext token")
	}
	if !strings.Contains(first, config.HashToken(cfg.Auth.Tokens[0].Token)) {
		t.Fatal("rendered SQL does not contain token hash")
	}
}

func TestRenderEscapesSQLStrings(t *testing.T) {
	cfg := testConfig()
	cfg.Auth.Tokens[0].User = "o'brien"
	sql, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "'o''brien'") {
		t.Fatalf("expected escaped SQL string, got:\n%s", sql)
	}
}

func TestRenderProfiles(t *testing.T) {
	cfg := testConfig()
	cfg.Policy.Profile = "read_write"
	sql, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "INSERT") || !strings.Contains(sql, "CREATE\\s+SECRET") {
		t.Fatalf("expected read_write operations and dangerous denial, got:\n%s", sql)
	}

	cfg.Policy.Mode = "audit_only"
	cfg.Policy.UnknownOperation = "allow"
	sql, err = Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "query authorization returns true") || !strings.Contains(sql, "true") {
		t.Fatal("expected audit-only authorization")
	}
}

func testConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Admin.Token = "qg_admin_0123456789abcdef0123456789abcdef"
	cfg.Auth.Tokens = []config.Token{{
		Token: "qg_alice_0123456789abcdef0123456789abcdef",
		User:  "alice",
	}}
	return &cfg
}
