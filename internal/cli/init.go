package cli

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/quackgate/quackgate/internal/config"
	"gopkg.in/yaml.v3"
)

func initConfig(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var yes bool
	var force bool
	var path string
	fs.BoolVar(&yes, "yes", false, "write an example config without prompts")
	fs.BoolVar(&force, "force", false, "overwrite an existing config")
	fs.StringVar(&path, "config", config.DefaultConfigPath, "config path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if !force {
		if _, err := os.Stat(path); err == nil {
			fmt.Fprintf(os.Stderr, "%s already exists; use --force to overwrite\n", path)
			return 1
		}
	}

	cfg := config.DefaultConfig()
	adminToken, err := randomToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate admin token: %v\n", err)
		return 1
	}
	cfg.Admin.Token = adminToken
	username := "alice"
	upstream := cfg.Upstream.URL
	listen := cfg.Listen
	profile := cfg.Policy.Profile

	if !yes {
		if !isTerminal(os.Stdout) || !isTerminal(os.Stdin) {
			fmt.Fprintln(os.Stderr, "init requires stdin and stdout TTYs; use --yes to create an example config without prompts")
			return 1
		}
		reader := bufio.NewReader(os.Stdin)
		upstream = prompt(reader, "Upstream HTTP URL", upstream)
		listen = prompt(reader, "Public listen address", listen)
		username = prompt(reader, "First username", username)
		profile = prompt(reader, "Policy profile (read_only/read_write/allow_all)", profile)
		write := prompt(reader, "Write quackgate.yaml?", "Y")
		if strings.EqualFold(write, "n") || strings.EqualFold(write, "no") {
			fmt.Fprintln(os.Stderr, "aborted")
			return 1
		}
	}

	cfg.Upstream.URL = upstream
	cfg.Listen = listen
	cfg.Policy.Profile = profile
	userToken, err := randomToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate user token: %v\n", err)
		return 1
	}
	cfg.Auth.Tokens = []config.Token{{
		Token: userToken,
		User:  username,
	}}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "invalid generated config: %v\n", err)
		return 1
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal config: %v\n", err)
		return 1
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write config: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "Written %s\n", path)
	fmt.Fprintln(os.Stdout, "Next:")
	fmt.Fprintf(os.Stdout, "  1. quackgate policy render --config %s > quackgate_policy.sql\n", path)
	fmt.Fprintln(os.Stdout, "  2. run quackgate_policy.sql in the DuckDB session that starts Quack")
	fmt.Fprintf(os.Stdout, "  3. quackgate serve --config %s\n", path)
	return 0
}

func prompt(reader *bufio.Reader, label, def string) string {
	fmt.Fprintf(os.Stdout, "%s [%s]: ", label, def)
	line, err := reader.ReadString('\n')
	if err != nil {
		return def
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "qg_" + hex.EncodeToString(b[:]), nil
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
