package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/grubberdubber/dnsgod/internal/resolverval"
	"github.com/grubberdubber/dnsgod/internal/scope"
)

func newResolversCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "resolvers",
		Short: "Public resolver trust validation (dnsvalidator-style)",
	}
	cmd.AddCommand(newResolversCheckCommand())
	return cmd
}

func newResolversCheckCommand() *cobra.Command {
	var (
		listFile     string
		scopeFlag    string
		domain       string
		reference    string
		timeout      time.Duration
		concurrency  int
		allowPrivate bool
		jsonOut      bool
		cleanOnly    bool
	)
	cmd := &cobra.Command{
		Use:   "check [resolver...]",
		Short: "Validate resolvers for answer consistency and NXDOMAIN hijacking",
		Long: `Test a list of DNS resolvers. Each resolver must answer an authorized domain
consistently with a reference resolver, and must return NXDOMAIN for a random
name under the reserved .invalid TLD. Poisoned, mismatching or unreachable
resolvers are reported. --clean-only prints a resolver list suitable for other
tools.`,
		Example: `  dnsgod resolvers check --list resolvers.txt -s example.com
  dnsgod resolvers check 1.1.1.1 8.8.8.8 -s example.com --json`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvers := append([]string(nil), args...)
			if listFile != "" {
				var r io.Reader = os.Stdin
				if listFile != "-" {
					f, err := os.Open(listFile)
					if err != nil {
						return fmt.Errorf("resolvers check: open list: %w", err)
					}
					defer f.Close()
					r = f
				}
				sc := bufio.NewScanner(r)
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if line == "" || strings.HasPrefix(line, "#") {
						continue
					}
					resolvers = append(resolvers, line)
				}
				if err := sc.Err(); err != nil {
					return fmt.Errorf("resolvers check: read list: %w", err)
				}
			}
			if len(resolvers) == 0 {
				return fmt.Errorf("resolvers check: provide resolver addresses or use --list")
			}
			scopes := splitList([]string{scopeFlag})
			if len(scopes) == 0 {
				return fmt.Errorf("explicit --scope is required for resolvers check (authorized domain)")
			}
			if _, err := scope.New(scopes, nil, allowPrivate); err != nil {
				return err
			}
			if strings.TrimSpace(domain) == "" {
				domain = scopes[0]
			}
			guard, err := scope.New(scopes, nil, allowPrivate)
			if err != nil {
				return err
			}
			domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
			if err := guard.ValidateDomain(domain); err != nil {
				return fmt.Errorf("resolvers check: domain outside authorized scope: %w", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout+30*time.Second)
			defer cancel()
			results, err := resolverval.Check(ctx, resolvers, resolverval.Options{
				Domain:      domain,
				Reference:   reference,
				Timeout:     timeout,
				Concurrency: concurrency,
			})
			if err != nil {
				return fmt.Errorf("resolvers check: %w", err)
			}
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(results)
			}
			for _, r := range results {
				if cleanOnly {
					if r.OK {
						fmt.Fprintln(cmd.OutOrStdout(), r.Resolver)
					}
					continue
				}
				detail := r.Error
				if len(r.Poison) > 0 {
					detail = "returned answers for random .invalid: " + strings.Join(r.Poison, ", ")
				} else if r.Status == resolverval.StatusMismatch {
					detail = "answers differ from reference: " + strings.Join(r.Answers, ", ")
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%-22s %-16s %dms %s\n", r.Resolver, r.Status, r.RTTms, detail)
			}
			clean := resolverval.CleanResolvers(results)
			fmt.Fprintf(cmd.ErrOrStderr(), "resolvers check: %d/%d clean\n", len(clean), len(results))
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&listFile, "list", "l", "", "file with one resolver per line (- for stdin)")
	fl.StringVarP(&scopeFlag, "scope", "s", "", "authorized domain scope (required)")
	fl.StringVar(&domain, "domain", "", "domain used for consistency check (default: first scope)")
	fl.StringVar(&reference, "reference", "1.1.1.1", "trusted reference resolver")
	fl.Var(durationValue{&timeout}, "timeout", "per-resolver timeout (default 3s)")
	fl.IntVarP(&concurrency, "concurrency", "T", 16, "concurrent checks")
	fl.BoolVar(&allowPrivate, "allow-private", false, "allow private/loopback resolver addresses")
	fl.BoolVarP(&jsonOut, "json", "j", false, "JSON output")
	fl.BoolVar(&cleanOnly, "clean-only", false, "print only trusted resolver addresses")
	return cmd
}
