package cli

import (
	"flag"
	"fmt"
	"os"

	"github.com/quackgate/quackgate/internal/config"
	"github.com/quackgate/quackgate/internal/policy"
)

func policyRender(args []string) int {
	fs := flag.NewFlagSet("policy render", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "config path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(config.ResolvePath(configPath))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
		return 1
	}
	sql, err := policy.Render(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "render policy: %v\n", err)
		return 3
	}
	fmt.Fprint(os.Stdout, sql)
	return 0
}
