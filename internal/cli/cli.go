// Package cli implements the DNSGod command-line interface.
package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/internal/registry"
	"github.com/grubberdubber/dnsgod/internal/reporting"
	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/api"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

// Version is the DNSGod release version.
const Version = "1.0.0"

// NewRootCommand builds the root Cobra command.
func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "dnsgod",
		Short:         "DNS-first security assessment and controlled-attack framework",
		Long:          "DNSGod is a DNS-first enumeration, protocol analysis, assessment and controlled-attack framework for legally authorized security testing.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newScanCommand())
	root.AddCommand(newModulesCommand())
	root.AddCommand(newProfilesCommand())
	root.AddCommand(newVersionCommand())
	root.AddCommand(newServeCommand())
	return root
}

type scanFlags struct {
	profile      string
	scope        []string
	cidrs        []string
	allowPrivate bool
	resolvers    []string
	tcp          bool
	edns0        bool
	timeout      time.Duration
	concurrency  int
	wordlist     string
	depth        int
	format       string
	output       string
	modules      []string
	extra        []string
	logLevel     string
}

func (f *scanFlags) bind(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.profile, "profile", "active", "scan profile: passive, active, deep, attack, custom")
	fl.StringSliceVar(&f.scope, "scope", nil, "authorized domains (comma-separated or repeated); required for active/deep/attack")
	fl.StringSliceVar(&f.cidrs, "cidr", nil, "authorized CIDR ranges (comma-separated or repeated)")
	fl.BoolVar(&f.allowPrivate, "allow-private", false, "allow private/loopback IP targets")
	fl.StringSliceVar(&f.resolvers, "resolvers", nil, "resolver servers (IP[:port])")
	fl.BoolVar(&f.tcp, "tcp", false, "use TCP for resolver queries")
	fl.BoolVar(&f.edns0, "edns0", false, "enable EDNS0 on resolver queries")
	fl.DurationVar(&f.timeout, "timeout", 5*time.Second, "per-query and harness timeout")
	fl.IntVar(&f.concurrency, "concurrency", 0, "worker concurrency (0 = profile default)")
	fl.StringVar(&f.wordlist, "wordlist", "", "wordlist file for brute-force/permutation modules")
	fl.IntVar(&f.depth, "depth", 0, "analysis depth hint (e.g. NSEC walk limit)")
	fl.StringVar(&f.format, "format", "terminal", "output format: terminal, json, jsonl, md, html")
	fl.StringVar(&f.output, "output", "", "output file (default stdout, '-' also stdout)")
	fl.StringSliceVar(&f.modules, "modules", nil, "explicit module names to run")
	fl.StringSliceVar(&f.extra, "extra", nil, "module extra key=value pairs (repeatable)")
	fl.StringVar(&f.logLevel, "log-level", "warn", "log level: debug, info, warn, error")
}

func (f *scanFlags) execute(ctx context.Context, target string) error {
	tgt := models.Target{}
	if strings.Contains(target, "/") {
		tgt.CIDRs = []string{strings.TrimSpace(target)}
	} else {
		tgt.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target)), ".")
		if tgt.Domain == "" {
			return errors.New("empty target")
		}
	}

	scopeDomains := splitList(f.scope)
	scopeCIDRs := splitList(f.cidrs)
	scopeCIDRs = append(scopeCIDRs, tgt.CIDRs...)

	if tgt.Domain != "" && len(scopeDomains) == 0 && len(scopeCIDRs) == 0 {
		if f.profile == "passive" {
			scopeDomains = []string{tgt.Domain}
		} else {
			return fmt.Errorf("explicit --scope is required for profile %q (authorized domain or --cidr)", f.profile)
		}
	}
	if tgt.Domain != "" && len(scopeDomains) == 0 {
		return fmt.Errorf("domain target %q requires an authorized --scope domain", tgt.Domain)
	}
	guard, err := scope.New(scopeDomains, scopeCIDRs, f.allowPrivate)
	if err != nil {
		return err
	}

	reg, err := registry.New()
	if err != nil {
		return err
	}
	wordlist, err := loadWordlist(f.wordlist)
	if err != nil {
		return err
	}
	extras := map[string]string{}
	for _, kv := range f.extra {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 {
			return fmt.Errorf("invalid --extra %q (use key=value)", kv)
		}
		extras[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}

	level, lerr := zerolog.ParseLevel(f.logLevel)
	if lerr != nil {
		level = zerolog.WarnLevel
	}
	logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339}).
		With().Timestamp().Logger().Level(level)

	resolvers := splitList(f.resolvers)
	pool := resolver.New(resolver.Config{
		Servers: resolvers,
		Timeout: f.timeout,
		TCP:     f.tcp,
		EDNS0:   f.edns0,
	})
	tgt.Resolvers = resolvers
	opts := models.Options{
		Resolvers:   resolvers,
		Wordlist:    wordlist,
		Timeout:     f.timeout,
		Concurrency: f.concurrency,
		Profile:     f.profile,
		Depth:       f.depth,
		Extra:       extras,
	}

	res, err := engine.Run(ctx, engine.ScanRequest{
		Target:   tgt,
		Profile:  f.profile,
		Guard:    guard,
		Resolver: pool,
		Options:  opts,
		Modules:  splitList(f.modules),
		Logger:   logger,
		Registry: reg,
	})
	if err != nil {
		return err
	}
	rep := reporting.Build(res, "dnsgod", Version)
	out, err := reporting.Render(rep, f.format)
	if err != nil {
		return err
	}
	if f.output == "" || f.output == "-" {
		_, err = os.Stdout.Write(out)
		return err
	}
	return os.WriteFile(f.output, out, 0o644)
}

func newScanCommand() *cobra.Command {
	flags := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "scan <target>",
		Short: "Run a scan against an authorized target",
		Long: `Run DNSGod modules against an authorized domain (or CIDR for reverse sweeps).

Examples:
  dnsgod scan example.com --profile passive
  dnsgod scan example.com --profile active --scope example.com
  dnsgod scan example.com --profile deep --scope example.com --wordlist dictionaries/subdomains.txt
  dnsgod scan example.com --profile attack --scope example.com --modules attacks.mitm_dns --extra listen=127.0.0.1:5353
  dnsgod scan example.com --profile active --scope example.com --format html --output report.html`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return flags.execute(ctx, args[0])
		},
	}
	flags.bind(cmd)
	return cmd
}

func newModulesCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "modules",
		Short: "List and run DNSGod modules",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all registered modules",
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := registry.New()
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tCATEGORY\tTIER\tMODE\tDESCRIPTION")
			for _, m := range reg.List() {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", m.Name(), m.Category(), m.Tier(), m.Mode(), m.Description())
			}
			return w.Flush()
		},
	})

	flags := &scanFlags{}
	run := &cobra.Command{
		Use:   "run <module> <target>",
		Short: "Run one module against an authorized target",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := registry.New()
			if err != nil {
				return err
			}
			m, ok := reg.Get(args[0])
			if !ok {
				return fmt.Errorf("unknown module %q (see 'dnsgod modules list')", args[0])
			}
			if m.Mode() == models.ModeControlledAttack && flags.profile != "attack" {
				return fmt.Errorf("module %q is a controlled-attack module; run with --profile attack", args[0])
			}
			flags.modules = []string{args[0]}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return flags.execute(ctx, args[1])
		},
	}
	flags.bind(run)
	cmd.AddCommand(run)
	return cmd
}

func newProfilesCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "profiles",
		Short: "List built-in scan profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tTIERS\tCONCURRENCY\tDESCRIPTION")
			for _, name := range engine.ProfileNames() {
				p := engine.Profiles[name]
				tiers := make([]string, 0, len(p.Tiers))
				for _, t := range p.Tiers {
					tiers = append(tiers, string(t))
				}
				fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", p.Name, strings.Join(tiers, ","), p.Concurrency, p.Description)
			}
			return w.Flush()
		},
	}
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("dnsgod %s\n", Version)
			fmt.Printf("go %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
		},
	}
}

func newServeCommand() *cobra.Command {
	var addr string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the HTTP API",
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := registry.New()
			if err != nil {
				return err
			}
			srv := &http.Server{
				Addr:              addr,
				Handler:           api.New(reg, Version).Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go func() {
				<-ctx.Done()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutdownCtx)
			}()
			fmt.Fprintf(os.Stderr, "dnsgod api listening on %s\n", addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8080", "listen address")
	return cmd
}

func splitList(in []string) []string {
	var out []string
	for _, item := range in {
		for _, part := range strings.Split(item, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func loadWordlist(path string) ([]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read wordlist %q: %w", path, err)
	}
	var words []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words = append(words, line)
	}
	return words, nil
}
