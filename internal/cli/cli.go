package cli

import (
	"fmt"
	"os"

	"github.com/quackgate/quackgate/internal/version"
)

func Main(args []string) int {
	if len(args) == 0 {
		return serve(args)
	}
	switch args[0] {
	case "--version", "-version", "version":
		printVersion()
		return 0
	case "serve":
		return serve(args[1:])
	case "init":
		return initConfig(args[1:])
	case "verify":
		return verify(args[1:])
	case "policy":
		if len(args) > 1 && args[1] == "render" {
			return policyRender(args[2:])
		}
		fmt.Fprintln(os.Stderr, "usage: quackgate policy render [--config quackgate.yaml]")
		return 2
	case "bench":
		return bench(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		fmt.Fprintln(os.Stderr, "usage: quackgate [serve|init|verify|policy render|bench|--version]")
		return 2
	}
}

func printVersion() {
	fmt.Printf("quackgate %s\n", version.Version)
	fmt.Printf("commit: %s\n", version.Commit)
	fmt.Printf("built: %s\n", version.BuildTime)
	fmt.Printf("go: %s\n", version.GoVersion())
}
