package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/quackgate/quackgate/internal/config"
	"github.com/quackgate/quackgate/internal/policy"
)

func verify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "config path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(config.ResolvePath(configPath))
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR config invalid: %v\n", err)
		return 1
	}
	if err := cfg.ValidateRuntimeFiles(); err != nil {
		fmt.Fprintf(os.Stderr, "ERR config invalid: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stdout, "OK config valid")

	elapsed, err := checkUpstream(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR upstream unreachable: %v\n", err)
		return 2
	}
	fmt.Fprintf(os.Stdout, "OK upstream reachable (%dms)\n", elapsed.Milliseconds())
	fmt.Fprintf(os.Stdout, "OK %d static tokens configured\n", len(cfg.Auth.Tokens))
	fmt.Fprintf(os.Stdout, "OK policy profile %s\n", cfg.Policy.Profile)
	if _, err := policy.Render(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "ERR policy render error: %v\n", err)
		return 3
	}
	fmt.Fprintln(os.Stdout, "OK policy can be rendered")
	return 0
}

func checkUpstream(cfg *config.Config) (time.Duration, error) {
	target, err := url.Parse(cfg.Upstream.URL)
	if err != nil {
		return 0, err
	}
	u := *target
	u.Path = joinURLPath(target.Path, cfg.Upstream.HealthPath)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode >= 500 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return time.Since(start), nil
}

func joinURLPath(a, b string) string {
	if a == "" {
		if b == "" {
			return "/"
		}
		return b
	}
	if b == "" {
		return a
	}
	if a[len(a)-1] == '/' && b[0] == '/' {
		return a + b[1:]
	}
	if a[len(a)-1] != '/' && b[0] != '/' {
		return a + "/" + b
	}
	return a + b
}
