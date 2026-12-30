// Command dnsgod is the DNSGod CLI entry point.
package main

import (
	"fmt"
	"os"

	"github.com/grubberdubber/dnsgod/internal/cli"
)

func main() {
	if err := cli.NewRootCommand().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "dnsgod:", err)
		os.Exit(1)
	}
}
