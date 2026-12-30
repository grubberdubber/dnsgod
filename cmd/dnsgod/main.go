// Command dnsgod is the DNSGod CLI entry point.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/grubberdubber/dnsgod/internal/cli"
)

func main() {
	if err := cli.NewRootCommand().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "dnsgod:", err)
		var ec interface{ ExitCode() int }
		if errors.As(err, &ec) {
			os.Exit(ec.ExitCode())
		}
		os.Exit(1)
	}
}
