package cli

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"syscall"
	"time"

	"github.com/quackgate/quackgate/internal/audit"
	"github.com/quackgate/quackgate/internal/config"
	"github.com/quackgate/quackgate/internal/gateway"
)

func serve(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var auditOnly bool
	var showVersion bool
	fs.StringVar(&configPath, "config", "", "config path")
	fs.BoolVar(&auditOnly, "audit-only", false, "do not block gateway IP/rate decisions")
	fs.BoolVar(&showVersion, "version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if showVersion {
		printVersion()
		return 0
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg, err := config.Load(config.ResolvePath(configPath))
	if err != nil {
		log.Error("config invalid", "error", err)
		return 1
	}
	if auditOnly {
		cfg.Gateway.AuditOnly = true
	}
	if err := cfg.ValidateRuntimeFiles(); err != nil {
		log.Error("runtime file validation failed", "error", err)
		return 1
	}
	auditLogger, err := audit.New(cfg.Audit.File, cfg.AuditFlushInterval(), log)
	if err != nil {
		log.Error("audit logger failed", "error", err)
		return 1
	}
	defer auditLogger.Close()

	handler, err := gateway.New(cfg, auditLogger, log)
	if err != nil {
		log.Error("gateway init failed", "error", err)
		return 1
	}
	defer handler.Close()
	server := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	printBanner(cfg)
	errCh := make(chan error, 1)
	go func() {
		if cfg.TLS.Enabled {
			errCh <- server.ListenAndServeTLS(cfg.TLS.Cert, cfg.TLS.Key)
			return
		}
		errCh <- server.ListenAndServe()
	}()

	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for {
		select {
		case err := <-errCh:
			if err != nil && err != http.ErrServerClosed {
				log.Error("server stopped", "error", err)
				return 1
			}
			return 0
		case sig := <-signals:
			if sig == syscall.SIGHUP {
				next, err := config.Load(config.ResolvePath(configPath))
				if err != nil {
					log.Error("reload failed", "error", err)
					continue
				}
				if auditOnly {
					next.Gateway.AuditOnly = true
				}
				policyChanged := !reflect.DeepEqual(cfg.Auth, next.Auth) || !reflect.DeepEqual(cfg.Policy, next.Policy)
				if err := handler.UpdateConfig(next); err != nil {
					log.Error("reload failed", "error", err)
					continue
				}
				cfg = next
				log.Info("config reloaded", "path", cfg.SourcePath)
				if policyChanged {
					log.Warn("policy-affecting fields changed; run quackgate policy render and apply it to DuckDB")
				}
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := server.Shutdown(ctx)
			cancel()
			if err != nil {
				log.Error("graceful shutdown failed", "error", err)
				return 1
			}
		}
	}
}

func printBanner(cfg *config.Config) {
	fmt.Fprintln(os.Stderr, "QuackGate 0.1.0")
	fmt.Fprintln(os.Stderr, "  secure gateway and policy pack for DuckDB Quack")
	fmt.Fprintf(os.Stderr, "listen=%s upstream=%s policy=%s/%s audit_only=%t admin=%t\n",
		cfg.Listen, cfg.Upstream.URL, cfg.Policy.Mode, cfg.Policy.Profile, cfg.Gateway.AuditOnly, cfg.Admin.Enabled)
}
