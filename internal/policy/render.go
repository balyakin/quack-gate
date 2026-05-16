package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/quackgate/quackgate/internal/config"
)

type RenderedToken struct {
	Hash      string
	User      string
	ExpiresAt string
}

func Render(cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("nil config")
	}
	if err := cfg.Validate(); err != nil {
		return "", err
	}

	tokens := make([]RenderedToken, 0, len(cfg.Auth.Tokens))
	for _, tok := range cfg.Auth.Tokens {
		tokens = append(tokens, RenderedToken{
			Hash:      config.HashToken(tok.Token),
			User:      tok.User,
			ExpiresAt: tok.ExpiresAt,
		})
	}
	sort.Slice(tokens, func(i, j int) bool {
		if tokens[i].User == tokens[j].User {
			return tokens[i].Hash < tokens[j].Hash
		}
		return tokens[i].User < tokens[j].User
	})

	var b strings.Builder
	b.WriteString("-- QuackGate policy pack v0.1.0\n")
	b.WriteString("-- Generated from quackgate.yaml. Plaintext tokens are intentionally not rendered.\n")
	if cfg.Policy.Mode == "audit_only" {
		b.WriteString("-- policy.mode=audit_only: query authorization returns true; query-level would-deny audit requires a future DuckDB extension.\n")
	}
	b.WriteString("\n")
	b.WriteString("CREATE SCHEMA IF NOT EXISTS quackgate;\n")
	b.WriteString("CREATE TABLE IF NOT EXISTS quackgate.token (\n")
	b.WriteString("    token_hash VARCHAR PRIMARY KEY,\n")
	b.WriteString("    user_name VARCHAR NOT NULL,\n")
	b.WriteString("    expires_at TIMESTAMP WITH TIME ZONE\n")
	b.WriteString(");\n")
	b.WriteString("DELETE FROM quackgate.token;\n")
	b.WriteString("INSERT INTO quackgate.token (token_hash, user_name, expires_at) VALUES\n")
	for i, tok := range tokens {
		if i > 0 {
			b.WriteString(",\n")
		}
		b.WriteString("    (")
		b.WriteString(sqlString(tok.Hash))
		b.WriteString(", ")
		b.WriteString(sqlString(tok.User))
		b.WriteString(", ")
		if tok.ExpiresAt == "" {
			b.WriteString("NULL")
		} else {
			b.WriteString("TIMESTAMPTZ ")
			b.WriteString(sqlString(tok.ExpiresAt))
		}
		b.WriteString(")")
	}
	b.WriteString(";\n\n")

	b.WriteString("CREATE OR REPLACE MACRO quackgate_check_token(sid, client_token, server_token) AS (\n")
	b.WriteString("    EXISTS (\n")
	b.WriteString("        SELECT 1\n")
	b.WriteString("        FROM quackgate.token\n")
	b.WriteString("        WHERE token_hash = sha256(client_token)\n")
	b.WriteString("          AND (expires_at IS NULL OR expires_at > now())\n")
	b.WriteString("    )\n")
	b.WriteString(");\n\n")

	b.WriteString("CREATE OR REPLACE MACRO quackgate_normalize_query(query) AS (\n")
	b.WriteString("    upper(trim(regexp_replace(regexp_replace(query, ")
	b.WriteString(sqlString(`^\s*(--[^\n]*(\n|$)\s*)+`))
	b.WriteString(", '', 's'), ")
	b.WriteString(sqlString(`^\s*(/\*.*?\*/\s*)+`))
	b.WriteString(", '', 's')))\n")
	b.WriteString(");\n\n")

	b.WriteString("CREATE OR REPLACE MACRO quackgate_authorize(sid, query) AS (\n")
	b.WriteString(renderAuthorizeExpression(cfg.Policy))
	b.WriteString("\n);\n\n")

	b.WriteString("SET GLOBAL quack_authentication_function = 'quackgate_check_token';\n")
	b.WriteString("SET GLOBAL quack_authorization_function = 'quackgate_authorize';\n\n")
	b.WriteString("-- Example server start:\n")
	b.WriteString("-- LOAD quack;\n")
	b.WriteString("-- CALL quack_serve('quack:localhost');\n")
	return b.String(), nil
}

func renderAuthorizeExpression(p config.PolicyConfig) string {
	if p.Mode == "audit_only" {
		return "    true"
	}
	if p.Profile == "allow_all" {
		return "    true"
	}

	allowed := allowedOperations(p)
	allowedRegex := regexForOperations(allowed)
	dangerousRegex := regexForOperations(p.DangerousOperations)
	query := "quackgate_normalize_query(query)"

	if allowedRegex == "" {
		return "    false"
	}
	if p.Profile == "read_write" && dangerousRegex != "" {
		return fmt.Sprintf("    regexp_matches(%s, %s) AND NOT regexp_matches(%s, %s)", query, sqlString(allowedRegex), query, sqlString(dangerousRegex))
	}
	return fmt.Sprintf("    regexp_matches(%s, %s)", query, sqlString(allowedRegex))
}

func allowedOperations(p config.PolicyConfig) []string {
	switch p.Profile {
	case "read_only":
		return p.ReadOperations
	case "read_write":
		ops := make([]string, 0, len(p.ReadOperations)+len(p.WriteOperations))
		ops = append(ops, p.ReadOperations...)
		ops = append(ops, p.WriteOperations...)
		return ops
	case "custom":
		return p.CustomAllowedOperations
	default:
		return nil
	}
}

func regexForOperations(ops []string) string {
	parts := make([]string, 0, len(ops))
	seen := map[string]bool{}
	for _, op := range ops {
		op = strings.ToUpper(strings.TrimSpace(op))
		if op == "" || seen[op] {
			continue
		}
		seen[op] = true
		switch op {
		case "CREATE_SECRET":
			parts = append(parts, `CREATE\s+SECRET`)
		default:
			parts = append(parts, regexpLiteral(op))
		}
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return ""
	}
	return `^(` + strings.Join(parts, `|`) + `)\b`
}

func regexpLiteral(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`.`, `\.`,
		`+`, `\+`,
		`*`, `\*`,
		`?`, `\?`,
		`(`, `\(`,
		`)`, `\)`,
		`[`, `\[`,
		`]`, `\]`,
		`{`, `\{`,
		`}`, `\}`,
		`^`, `\^`,
		`$`, `\$`,
		`|`, `\|`,
	)
	return replacer.Replace(s)
}

func sqlString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
