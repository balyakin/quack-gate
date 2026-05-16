package cli

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quackgate/quackgate/internal/config"
)

func bench(args []string) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var targetURL string
	var requests int
	var concurrency int
	fs.StringVar(&configPath, "config", "", "config path")
	fs.StringVar(&targetURL, "url", "", "HTTP endpoint to benchmark")
	fs.IntVar(&requests, "requests", 1000, "request count")
	fs.IntVar(&concurrency, "concurrency", 16, "concurrency")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if requests <= 0 || concurrency <= 0 {
		fmt.Fprintln(os.Stderr, "--requests and --concurrency must be positive")
		return 2
	}
	if targetURL == "" {
		cfg, err := config.Load(config.ResolvePath(configPath))
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
			return 1
		}
		targetURL = healthURL(cfg)
	}

	durations := make([]time.Duration, requests)
	var errorsCount atomic.Int64
	jobs := make(chan int)
	var wg sync.WaitGroup
	client := &http.Client{Timeout: 10 * time.Second}
	start := time.Now()
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				reqStart := time.Now()
				resp, err := client.Get(targetURL)
				if err != nil {
					errorsCount.Add(1)
					durations[idx] = time.Since(reqStart)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode >= 500 {
					errorsCount.Add(1)
				}
				durations[idx] = time.Since(reqStart)
			}
		}()
	}
	for i := 0; i < requests; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(start)
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	fmt.Fprintf(os.Stdout, "requests/sec: %.2f\n", float64(requests)/elapsed.Seconds())
	fmt.Fprintf(os.Stdout, "p50: %s\n", percentile(durations, 0.50))
	fmt.Fprintf(os.Stdout, "p95: %s\n", percentile(durations, 0.95))
	fmt.Fprintf(os.Stdout, "p99: %s\n", percentile(durations, 0.99))
	fmt.Fprintf(os.Stdout, "errors: %d\n", errorsCount.Load())
	return 0
}

func percentile(values []time.Duration, p float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	idx := int(float64(len(values)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(values) {
		idx = len(values) - 1
	}
	return values[idx].Round(time.Microsecond)
}

func healthURL(cfg *config.Config) string {
	base := strings.TrimRight(cfg.PublicURL, "/")
	if base == "" {
		base = "http://localhost" + cfg.Listen
	}
	if strings.HasPrefix(base, "http://:") {
		base = strings.Replace(base, "http://:", "http://localhost:", 1)
	}
	return base + "/healthz"
}
