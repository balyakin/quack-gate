package main

import (
	"os"

	"github.com/quackgate/quackgate/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
