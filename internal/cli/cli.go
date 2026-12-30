// Package cli implements the DNSGod command-line interface.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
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

// ThresholdError is returned when --fail-on matches at least one finding.
// It maps to exit code 2.
type ThresholdError struct {
	Severity models.Severity
	Count    int
}

func (e *ThresholdError) Error() string {
	return fmt.Sprintf("%d finding(s) at or above severity %s (--fail-on)", e.Count, e.Severity)
}

// ExitCode implements the exit-code interface checked by main.
func (e *ThresholdError) ExitCode() int { return 2 }

// NewRootCommand builds the root Cobra command.
func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "dnsgod",
		Short: "DNS-first security assessment and controlled-attack framework",
		Long: `DNSGod is a DNS-first enumeration, protocol analysis, assessment and controlled-attack framework for legally authorized security testing.

Quick examples (short flags, nmap-style):
  dnsgod scan example.com -p passive                        external sources only
  dnsgod scan example.com -p active -s example.com          full active scan
  dnsgod scan -s example.com -C assessment                  assessment category only
  dnsgod scan -s example.com --preset mail -f terminal      email security preset
  dnsgod scan example.com -p active -s example.com -m assessment.mail
  dnsgod scan -s example.com --preset takeover -f md -o takeover.md
  dnsgod scan example.com -p deep -s example.com -w dictionaries/subdomains.txt -f html -o report.html
  dnsgod scan example.com -p active -s example.com --min-severity medium --fail-on high
  dnsgod modules list -C assessment
  dnsgod presets`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newScanCommand())
	root.AddCommand(newModulesCommand())
	root.AddCommand(newCategoriesCommand())
	root.AddCommand(newPresetsCommand())
	root.AddCommand(newProfilesCommand())
	root.AddCommand(newVersionCommand())
	root.AddCommand(newServeCommand())
	root.AddCommand(newValidateCommand())
	return root
}

// durationValue accepts Go durations (5s, 500ms) and plain seconds (5).
type durationValue struct{ target *time.Duration }

func (d durationValue) String() string {
	if d.target == nil {
		return ""
	}
	return d.target.String()
}

func (d durationValue) Set(s string) error {
	s = strings.TrimSpace(s)
	if v, err := time.ParseDuration(s); err == nil {
		*d.target = v
		return nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		*d.target = time.Duration(f * float64(time.Second))
		return nil
	}
	return fmt.Errorf("invalid duration %q (use e.g. 5s, 500ms or plain seconds)", s)
}

func (d durationValue) Type() string { return "duration" }

type scanFlags struct {
	profile       string
	scope         []string
	cidrs         []string
	allowPrivate  bool
	resolvers     []string
	tcp           bool
	edns0         bool
	timeout       time.Duration
	moduleTimeout time.Duration
	rate          float64
	concurrency   int
	wordlist      string
	exclude       []string
	category      []string
	preset        []string
	list          bool
	depth         int
	format        string
	output        string
	modules       []string
	extra         []string
	minSeverity   string
	failOn        string
	noColor       bool
	verbose       bool
	quiet         bool
	logLevel      string
}

func (f *scanFlags) bind(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVarP(&f.profile, "profile", "p", "active", "scan profile: passive, active, deep, attack, custom")
	fl.StringSliceVarP(&f.scope, "scope", "s", nil, "authorized domains (comma-separated or repeated); required for active/deep/attack")
	fl.StringSliceVar(&f.cidrs, "cidr", nil, "authorized CIDR ranges (comma-separated or repeated)")
	fl.BoolVar(&f.allowPrivate, "allow-private", false, "allow private/loopback IP targets")
	fl.StringSliceVarP(&f.resolvers, "resolvers", "r", nil, "resolver servers (IP[:port])")
	fl.BoolVar(&f.tcp, "tcp", false, "use TCP for resolver queries")
	fl.BoolVar(&f.edns0, "edns0", false, "enable EDNS0 on resolver queries")
	fl.VarP(durationValue{&f.timeout}, "timeout", "t", "per-query and harness timeout (5s, 500ms or plain seconds)")
	fl.Var(durationValue{&f.moduleTimeout}, "module-timeout", "per-module timeout (0 = no per-module limit)")
	fl.Float64Var(&f.rate, "rate", 0, "global rate limit in queries per second across modules (0 = unlimited)")
	fl.IntVarP(&f.concurrency, "concurrency", "T", 0, "worker concurrency (0 = profile default)")
	fl.StringVarP(&f.wordlist, "wordlist", "w", "", "wordlist file for brute-force/permutation/NSEC3 modules")
	fl.IntVarP(&f.depth, "depth", "d", 0, "analysis depth hint (e.g. NSEC walk limit)")
	fl.StringVarP(&f.format, "format", "f", "terminal", "output format: terminal, json, jsonl, md, html, sarif")
	fl.StringSliceVarP(&f.category, "category", "C", nil, "only run modules in these categories: enum, protocol, assessment, attack, intelligence, all")
	fl.StringSliceVar(&f.preset, "preset", nil, "weakness preset(s): mail, dnssec, takeover, hijack, amplification, cert, zone, hygiene, enum, protocol, intel, attack")
	fl.StringSliceVarP(&f.modules, "modules", "m", nil, "explicit module names to run (single name or comma-separated)")
	fl.StringSliceVarP(&f.exclude, "exclude", "x", nil, "module names to exclude from the scan")
	fl.BoolVarP(&f.list, "list", "l", false, "list the modules that would run and exit")
	fl.StringVarP(&f.output, "output", "o", "", "output file (default stdout, '-' also stdout)")
	fl.StringSliceVar(&f.extra, "extra", nil, "module extra key=value pairs (repeatable)")
	fl.StringVar(&f.minSeverity, "min-severity", "", "only include findings at or above this severity: info, low, medium, high, critical")
	fl.StringVar(&f.failOn, "fail-on", "", "exit with code 2 if any finding is at or above this severity")
	fl.BoolVar(&f.noColor, "no-color", false, "disable ANSI colors in terminal output (NO_COLOR is also honoured)")
	fl.BoolVarP(&f.verbose, "verbose", "v", false, "enable debug logging")
	fl.BoolVarP(&f.quiet, "quiet", "q", false, "minimal terminal output: findings only")
	fl.StringVar(&f.logLevel, "log-level", "warn", "log level: debug, info, warn, error")
}

func (f *scanFlags) selection() engine.Selection {
	return engine.Selection{
		Modules:    splitList(f.modules),
		Categories: splitList(f.category),
		Presets:    splitList(f.preset),
		Exclude:    splitList(f.exclude),
	}
}

func (f *scanFlags) execute(ctx context.Context, target string) error {
	reg, err := registry.New()
	if err != nil {
		return err
	}
	sel := f.selection()

	if f.list {
		mods, lerr := engine.SelectFiltered(reg, f.profile, sel)
		if lerr != nil {
			return lerr
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tCATEGORY\tTIER\tMODE")
		for _, m := range mods {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", m.Name(), m.Category(), m.Tier(), m.Mode())
		}
		return w.Flush()
	}

	// Validate severity flags before doing network work.
	if f.minSeverity != "" {
		if _, ok := models.ParseSeverity(f.minSeverity); !ok {
			return fmt.Errorf("invalid --min-severity %q (use info, low, medium, high, critical)", f.minSeverity)
		}
	}
	if f.failOn != "" {
		if _, ok := models.ParseSeverity(f.failOn); !ok {
			return fmt.Errorf("invalid --fail-on %q (use info, low, medium, high, critical)", f.failOn)
		}
	}

	scopeDomains := splitList(f.scope)
	scopeCIDRs := splitList(f.cidrs)
	target = strings.TrimSpace(target)
	if target == "" {
		switch {
		case len(scopeDomains) > 0:
			target = scopeDomains[0]
		case len(scopeCIDRs) > 0:
			target = scopeCIDRs[0]
		default:
			return errors.New("target required: pass a domain/CIDR or use -s/--scope")
		}
	}

	tgt := models.Target{}
	if strings.Contains(target, "/") {
		tgt.CIDRs = []string{target}
	} else {
		tgt.Domain = strings.TrimSuffix(strings.ToLower(target), ".")
		if tgt.Domain == "" {
			return errors.New("empty target")
		}
	}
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

	// Resolve module selection up front so typos fail before any query.
	mods, err := engine.SelectFiltered(reg, f.profile, sel)
	if err != nil {
		return err
	}
	moduleNames := make([]string, 0, len(mods))
	for _, m := range mods {
		moduleNames = append(moduleNames, m.Name())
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
	if f.quiet && !f.verbose {
		level = zerolog.ErrorLevel
	}
	if f.verbose {
		level = zerolog.DebugLevel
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
		Resolvers:     resolvers,
		Wordlist:      wordlist,
		Timeout:       f.timeout,
		ModuleTimeout: f.moduleTimeout,
		Rate:          f.rate,
		Concurrency:   f.concurrency,
		Profile:       f.profile,
		Depth:         f.depth,
		MinSeverity:   f.minSeverity,
		Extra:         extras,
	}

	res, err := engine.Run(ctx, engine.ScanRequest{
		Target:   tgt,
		Profile:  f.profile,
		Guard:    guard,
		Resolver: pool,
		Options:  opts,
		Modules:  moduleNames,
		Logger:   logger,
		Registry: reg,
	})
	if err != nil {
		return err
	}
	rep := reporting.Build(res, "dnsgod", Version)
	color := !f.noColor && isTerminal(os.Stdout) && os.Getenv("NO_COLOR") == "" && isTerminalFormat(f.format)
	out, err := reporting.RenderWithOptions(rep, f.format, reporting.RenderOptions{Color: color, Quiet: f.quiet})
	if err != nil {
		return err
	}
	if f.output == "" || f.output == "-" {
		if _, err := os.Stdout.Write(out); err != nil {
			return err
		}
	} else if err := os.WriteFile(f.output, out, 0o644); err != nil {
		return err
	}

	if f.failOn != "" {
		sev, _ := models.ParseSeverity(f.failOn)
		count := 0
		for _, fd := range res.Findings {
			if models.SeverityRank(fd.Severity) >= models.SeverityRank(sev) {
				count++
			}
		}
		if count > 0 {
			return &ThresholdError{Severity: sev, Count: count}
		}
	}
	return nil
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func isTerminalFormat(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "terminal", "text", "txt":
		return true
	}
	return false
}

func newScanCommand() *cobra.Command {
	flags := &scanFlags{}
	cmd := &cobra.Command{
		Use:     "scan [target]",
		Aliases: []string{"s"},
		Short:   "Run a scan against an authorized target",
		Long: `Run DNSGod modules against an authorized domain (or CIDR for reverse sweeps).

The target may be omitted when -s/--scope is given; the first scope entry is used.

Short flags (nmap-style):
  -p, --profile        passive | active | deep | attack | custom           (default active)
  -s, --scope          authorized domain(s)                                (required for active/deep/attack)
  -C, --category       enum | protocol | assessment | attack | intelligence | all
      --preset         mail | dnssec | takeover | hijack | amplification | cert | zone | hygiene | enum | protocol | intel | attack
  -m, --modules        explicit module name(s); a single name runs just that module
  -x, --exclude        module name(s) to skip
  -t, --timeout        per-query timeout: 5s, 500ms or plain seconds (5)
  -T, --concurrency    workers (0 = profile default)
  -r, --resolvers      resolver servers (IP[:port])
  -w, --wordlist       wordlist file
  -d, --depth          analysis depth hint
  -f, --format         terminal | json | jsonl | md | html | sarif         (default terminal)
  -o, --output         output file (default stdout)
  -l, --list           list the modules that would run and exit
  -q, --quiet          findings only
  -v, --verbose        debug logging
      --min-severity   only keep findings at or above: info|low|medium|high|critical
      --fail-on        exit code 2 when a finding reaches this severity
      --no-color       disable ANSI colors (NO_COLOR is also honoured)

Examples:
  dnsgod scan example.com -p passive
  dnsgod scan example.com -p active -s example.com
  dnsgod scan -s example.com -C assessment
  dnsgod scan -s example.com --preset mail
  dnsgod scan example.com -p active -s example.com -m assessment.mail
  dnsgod scan example.com -p deep -s example.com -w dictionaries/subdomains.txt -f html -o report.html
  dnsgod scan example.com -p active -s example.com --min-severity medium --fail-on high
  dnsgod scan example.com -p attack -s example.com -m attacks.mitm_dns --extra listen=127.0.0.1:5353`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			target := ""
			if len(args) > 0 {
				target = args[0]
			}
			return flags.execute(ctx, target)
		},
	}
	flags.bind(cmd)
	return cmd
}

type moduleRow struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Tier        string `json:"tier"`
	Mode        string `json:"mode"`
	Description string `json:"description"`
}

func newModulesCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "modules",
		Aliases: []string{"mod"},
		Short:   "List and run DNSGod modules",
	}

	var listCategory []string
	var asJSON bool
	listCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List registered modules (optionally filtered by category)",
		Long: `List every registered module.

Examples:
  dnsgod modules list
  dnsgod modules list -C assessment
  dnsgod modules list -C mail -j        # aliases and JSON output work too`,
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := registry.New()
			if err != nil {
				return err
			}
			var cats map[models.Category]bool
			if len(listCategory) > 0 {
				cats = map[models.Category]bool{}
				all := false
				for _, raw := range splitList(listCategory) {
					c, cerr := engine.ParseCategory(raw)
					if cerr != nil {
						return cerr
					}
					if c == "" {
						all = true
						continue
					}
					cats[c] = true
				}
				if all {
					cats = nil
				}
			}
			rows := []moduleRow{}
			for _, m := range reg.List() {
				if cats != nil && !cats[m.Category()] {
					continue
				}
				rows = append(rows, moduleRow{
					Name:        m.Name(),
					Category:    string(m.Category()),
					Tier:        string(m.Tier()),
					Mode:        string(m.Mode()),
					Description: m.Description(),
				})
			}
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{"count": len(rows), "modules": rows})
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tCATEGORY\tTIER\tMODE\tDESCRIPTION")
			for _, r := range rows {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.Name, r.Category, r.Tier, r.Mode, r.Description)
			}
			return w.Flush()
		},
	}
	listCmd.Flags().StringSliceVarP(&listCategory, "category", "C", nil, "filter by category (enum, protocol, assessment, attack, intelligence, all)")
	listCmd.Flags().BoolVarP(&asJSON, "json", "j", false, "output modules as JSON")
	cmd.AddCommand(listCmd)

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
			flags.category = nil
			flags.preset = nil
			flags.exclude = nil
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return flags.execute(ctx, args[1])
		},
	}
	flags.bind(run)
	cmd.AddCommand(run)
	return cmd
}

func newCategoriesCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "categories",
		Aliases: []string{"cat", "cats"},
		Short:   "List module categories and their aliases",
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := registry.New()
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "CATEGORY\tALIASES\tMODULES\tDESCRIPTION")
			for _, c := range engine.Categories {
				fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", c.Category, strings.Join(c.Aliases, ","), len(reg.ByCategory(c.Category)), c.Description)
			}
			return w.Flush()
		},
	}
}

func newPresetsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "presets",
		Short: "List weakness presets and the modules they run",
		Long: `List the built-in weakness presets usable with --preset.

Example:
  dnsgod scan example.com -p active -s example.com --preset takeover,mail`,
		RunE: func(cmd *cobra.Command, args []string) error {
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "PRESET\tMODULES\tDESCRIPTION")
			for _, name := range engine.PresetNames() {
				p := engine.Presets[name]
				fmt.Fprintf(w, "%s\t%d\t%s\n", p.Name, len(p.Modules), p.Description)
			}
			return w.Flush()
		},
	}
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

func newValidateCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "validate <report.json>",
		Short: "Validate a DNSGod JSON report",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			var rep reporting.Report
			if err := json.Unmarshal(data, &rep); err != nil {
				return fmt.Errorf("invalid report JSON: %w", err)
			}
			problems := reporting.Validate(rep)
			if len(problems) > 0 {
				for _, p := range problems {
					fmt.Fprintln(os.Stderr, "problem:", p)
				}
				return fmt.Errorf("report has %d problem(s)", len(problems))
			}
			fmt.Printf("report OK: %s %s, target %s, %d findings\n", rep.Tool, rep.Version, rep.Target.Domain, len(rep.Findings))
			return nil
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
	cmd.Flags().StringVarP(&addr, "addr", "a", "127.0.0.1:8080", "listen address")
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
