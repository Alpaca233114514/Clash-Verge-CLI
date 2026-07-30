package main

import (
	"fmt"
	"os"

	"github.com/Alpaca233114514/Clash-Verge-CLI/cmd"
)

func main() {
	root := cmd.NewRootCommand(os.Stdout, os.Stderr)
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "cvctl: %v\n", err)
		os.Exit(1)
	}
}
