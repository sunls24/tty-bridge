package main

import (
	"os"

	"github.com/sunls24/tty-bridge/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
