// Package cli implements the DNSGod command-line interface.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/miekg/dns"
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
  dnsgod query example.com A -s example.com --dnssec --trace
  dnsgod typosquat example.com --resolve -s example.com
  dnsgod resolve --list hosts.txt -s example.com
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
	root.AddCommand(newReportCommand())
	root.AddCommand(newFindingsCommand())
	root.AddCommand(newDoctorCommand())
	root.AddCommand(newDiffCommand())
	root.AddCommand(newQueryCommand())
	root.AddCommand(newTyposquatCommand())
	root.AddCommand(newResolveCommand())
	root.AddCommand(newResolversCommand())
	root.AddCommand(newAnalyzeCommand())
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
	target        string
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
	silent        bool
	logLevel      string
	displaySev    string
	maxConsole    int
	groupBy       string
	showEvidence  bool
	showDetails   bool
	progress      string
	noProgress    bool
	stream        bool
}

func (f *scanFlags) bind(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVarP(&f.profile, "profile", "p", "active", "scan profile: passive, active, deep, attack, custom")
	fl.StringVar(&f.target, "target", "", "primary target (domain or CIDR); may also be given as a positional argument")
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
	fl.StringVarP(&f.format, "format", "f", "terminal", "output format: terminal, json, jsonl, md, html, sarif, csv")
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
	fl.BoolVar(&f.silent, "silent", false, "same as --quiet: findings only, no header, progress or summary")
	fl.StringVar(&f.logLevel, "log-level", "warn", "log level: debug, info, warn, error")
	fl.StringVar(&f.displaySev, "display-severity", "", "only show findings at or above this severity in terminal (report and summary unchanged)")
	fl.IntVar(&f.maxConsole, "max-console-findings", 0, "max finding lines/groups shown in terminal (0 = unlimited; report unchanged)")
	fl.StringVar(&f.groupBy, "group-by", "", "group terminal findings: type or severity (default: flat one-line findings)")
	fl.BoolVar(&f.showEvidence, "show-evidence", false, "show a short evidence line under each terminal finding")
	fl.BoolVar(&f.showDetails, "details", false, "expand terminal findings with description, evidence, remediation and module details")
	fl.StringVar(&f.progress, "progress", "auto", "progress display on stderr: auto (TTY only), always, never")
	fl.BoolVar(&f.noProgress, "no-progress", false, "disable the progress display")
	fl.BoolVar(&f.stream, "stream", false, "stream JSONL findings as modules complete (requires -f jsonl)")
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
	if f.displaySev != "" {
		if _, ok := models.ParseSeverity(f.displaySev); !ok {
			return fmt.Errorf("invalid --display-severity %q (use info, low, medium, high, critical)", f.displaySev)
		}
	}
	groupBy := strings.ToLower(strings.TrimSpace(f.groupBy))
	if groupBy != "" && groupBy != "type" && groupBy != "severity" && groupBy != "none" {
		return fmt.Errorf("invalid --group-by %q (use type or severity)", f.groupBy)
	}
	progressMode := strings.ToLower(strings.TrimSpace(f.progress))
	if progressMode == "" {
		progressMode = "auto"
	}
	if progressMode != "auto" && progressMode != "always" && progressMode != "never" {
		return fmt.Errorf("invalid --progress %q (use auto, always or never)", f.progress)
	}
	if f.stream {
		switch strings.ToLower(strings.TrimSpace(f.format)) {
		case "jsonl", "ndjson":
		default:
			return fmt.Errorf("--stream requires --format jsonl (got %q)", f.format)
		}
	}

	scopeDomains := splitList(f.scope)
	scopeCIDRs := splitList(f.cidrs)
	target = strings.TrimSpace(target)
	if ft := strings.TrimSpace(f.target); ft != "" {
		if target != "" && target != ft {
			return fmt.Errorf("conflicting targets: positional %q and --target %q", target, ft)
		}
		target = ft
	}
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

	effectiveQuiet := f.quiet || f.silent
	level, lerr := zerolog.ParseLevel(f.logLevel)
	if lerr != nil {
		level = zerolog.WarnLevel
	}
	if effectiveQuiet && !f.verbose {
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

	progressEnabled := false
	if !f.noProgress && !effectiveQuiet {
		switch progressMode {
		case "always":
			progressEnabled = true
		case "auto":
			progressEnabled = isTerminal(os.Stderr)
		}
	}
	pr := &progressRenderer{out: os.Stderr, interactive: isTerminal(os.Stderr), interval: 500 * time.Millisecond}
	req := engine.ScanRequest{
		Target:   tgt,
		Profile:  f.profile,
		Guard:    guard,
		Resolver: pool,
		Options:  opts,
		Modules:  moduleNames,
		Logger:   logger,
		Registry: reg,
	}
	if progressEnabled {
		req.OnProgress = pr.update
	}
	var stream *reporting.JSONLStream
	var streamFile *os.File
	if f.stream {
		var out io.Writer = os.Stdout
		if f.output != "" && f.output != "-" {
			file, openErr := os.OpenFile(f.output, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if openErr != nil {
				return openErr
			}
			streamFile = file
			out = file
		}
		stream = reporting.NewJSONLStream(out, reporting.StreamMeta{
			Tool:        "dnsgod",
			Version:     Version,
			Target:      tgt,
			Profile:     f.profile,
			Scope:       guard.Describe(),
			GeneratedAt: time.Now().UTC(),
		}, 64)
		req.Events = stream.Events()
	}
	res, err := engine.Run(ctx, req)
	if progressEnabled {
		pr.finish()
	}
	if stream != nil {
		streamErr := stream.Close()
		if streamFile != nil {
			if closeErr := streamFile.Close(); closeErr != nil && streamErr == nil {
				streamErr = closeErr
			}
		}
		if streamErr != nil {
			return streamErr
		}
	}
	if err != nil {
		return err
	}
	if !f.stream {
		rep := reporting.Build(res, "dnsgod", Version)
		color := terminalColorEnabled(f.noColor, f.output, f.format, isTerminal(os.Stdout))
		out, err := reporting.RenderWithOptions(rep, f.format, reporting.RenderOptions{
			Color:              color,
			Quiet:              effectiveQuiet,
			DisplayMinSeverity: f.displaySev,
			MaxFindings:        f.maxConsole,
			GroupBy:            groupBy,
			ShowEvidence:       f.showEvidence,
			ShowDetails:        f.showDetails,
		})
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

// terminalColorEnabled only emits ANSI colour when the rendered report goes to
// an interactive terminal. Reports written with -o stay plain text even if
// stdout is a TTY.
func terminalColorEnabled(noColor bool, output, format string, stdoutIsTTY bool) bool {
	if noColor || !stdoutIsTTY || os.Getenv("NO_COLOR") != "" || !isTerminalFormat(format) {
		return false
	}
	return output == "" || output == "-"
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
  -f, --format         terminal | json | jsonl | md | html | sarif | csv   (default terminal)
  -o, --output         output file (default stdout)
  -l, --list           list the modules that would run and exit
  -q, --quiet          findings only
      --silent         same as --quiet (no header, progress or summary)
  -v, --verbose        debug logging
      --min-severity   only keep findings at or above: info|low|medium|high|critical (affects report)
      --display-severity  only show findings at or above this severity in terminal
      --max-console-findings N  limit finding lines/groups shown in terminal (report unchanged)
      --group-by       group terminal findings: type | severity
      --show-evidence  show a short evidence line under each finding
      --progress       progress on stderr: auto (TTY) | always | never
      --no-progress    disable progress
      --stream         stream JSONL findings as modules complete (requires -f jsonl)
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
			nameWidth := len("NAME")
			for _, r := range rows {
				if len(r.Name) > nameWidth {
					nameWidth = len(r.Name)
				}
			}
			fmt.Printf("%-*s  %-11s  %-8s  %-11s  %s\n", nameWidth, "NAME", "CATEGORY", "TIER", "MODE", "DESCRIPTION")
			for i, r := range rows {
				fmt.Printf("%-*s  %-11s  %-8s  %-11s  %s\n", nameWidth, r.Name, r.Category, r.Tier, r.Mode, r.Description)
				if i < len(rows)-1 {
					fmt.Println()
				}
			}
			return nil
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

	// modules inspect/info <name>: show the full manifest of one module.
	var inspectJSON bool
	inspect := &cobra.Command{
		Use:     "inspect <module>",
		Aliases: []string{"info", "show"},
		Short:   "Show detailed information about one module",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := registry.New()
			if err != nil {
				return err
			}
			m, ok := reg.Get(args[0])
			if !ok {
				return fmt.Errorf("unknown module %q (see 'dnsgod modules list')", args[0])
			}
			row := moduleRow{
				Name:        m.Name(),
				Category:    string(m.Category()),
				Tier:        string(m.Tier()),
				Mode:        string(m.Mode()),
				Description: m.Description(),
			}
			if inspectJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(row)
			}
			fmt.Printf("NAME          %s\n", row.Name)
			fmt.Printf("CATEGORY      %s\n", row.Category)
			fmt.Printf("MODE          %s\n", row.Mode)
			fmt.Printf("TIER          %s\n", row.Tier)
			fmt.Printf("DESCRIPTION   %s\n", row.Description)
			return nil
		},
	}
	inspect.Flags().BoolVarP(&inspectJSON, "json", "j", false, "output module manifest as JSON")
	cmd.AddCommand(inspect)

	// modules search <query>: find modules by name, category or description.
	search := &cobra.Command{
		Use:   "search <query>",
		Short: "Search modules by name, category or description",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := registry.New()
			if err != nil {
				return err
			}
			q := strings.ToLower(args[0])
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tCATEGORY\tTIER\tDESCRIPTION")
			count := 0
			for _, m := range reg.List() {
				hay := strings.ToLower(m.Name() + " " + string(m.Category()) + " " + m.Description())
				if !strings.Contains(hay, q) {
					continue
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", m.Name(), m.Category(), m.Tier(), m.Description())
				count++
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if count == 0 {
				return fmt.Errorf("no modules match %q", args[0])
			}
			return nil
		},
	}
	cmd.AddCommand(search)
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
	var addr, apiKey, tlsCert, tlsKey string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the HTTP API",
		Long: `Start the DNSGod HTTP API.

The default listen address is 127.0.0.1:8080 (localhost only).
Set --api-key (or DNSGOD_API_KEY) to require a Bearer token or X-API-Key header.
Set --tls-cert and --tls-key to serve HTTPS.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := registry.New()
			if err != nil {
				return err
			}
			if apiKey == "" {
				apiKey = os.Getenv("DNSGOD_API_KEY")
			}
			if (tlsCert == "") != (tlsKey == "") {
				return errors.New("--tls-cert and --tls-key must be provided together")
			}
			srv := &http.Server{
				Addr:              addr,
				Handler:           api.New(reg, Version, api.WithAPIKey(apiKey)).Handler(),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       30 * time.Second,
				WriteTimeout:      10 * time.Minute,
				IdleTimeout:       60 * time.Second,
			}
			if !strings.HasPrefix(addr, "127.0.0.1") && !strings.HasPrefix(addr, "localhost") && !strings.HasPrefix(addr, "[::1]") {
				if apiKey == "" && tlsCert == "" {
					fmt.Fprintln(os.Stderr, "[WARN] API is bound to a non-loopback address without --api-key or TLS")
				}
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go func() {
				<-ctx.Done()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutdownCtx)
			}()
			if tlsCert != "" {
				fmt.Fprintf(os.Stderr, "dnsgod api listening on https://%s\n", addr)
				if err := srv.ListenAndServeTLS(tlsCert, tlsKey); err != nil && !errors.Is(err, http.ErrServerClosed) {
					return err
				}
				return nil
			}
			fmt.Fprintf(os.Stderr, "dnsgod api listening on http://%s\n", addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&addr, "addr", "a", "127.0.0.1:8080", "listen address (default localhost only)")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "require this API key for /api/v1 (or set DNSGOD_API_KEY)")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "TLS certificate file (enables HTTPS)")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "TLS private key file (enables HTTPS)")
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

// reportDoc mirrors the JSON report written by -f json so offline commands
// (report inspect, findings list/export) can consume it.
type reportDoc struct {
	Tool          string            `json:"tool"`
	Version       string            `json:"version"`
	GeneratedAt   time.Time         `json:"generated_at"`
	Target        models.Target     `json:"target"`
	Profile       string            `json:"profile"`
	Scope         string            `json:"scope"`
	StartedAt     time.Time         `json:"started_at"`
	FinishedAt    time.Time         `json:"finished_at"`
	Summary       reporting.Summary `json:"summary"`
	Findings      []models.Finding  `json:"findings"`
	ModuleResults []models.Result   `json:"module_results,omitempty"`
	Errors        []string          `json:"errors"`
	Warnings      []string          `json:"warnings,omitempty"`
}

func loadReportDoc(path string) (reportDoc, error) {
	var doc reportDoc
	b, err := os.ReadFile(path)
	if err != nil {
		return doc, fmt.Errorf("read report %q: %w", path, err)
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("parse report %q: %w", path, err)
	}
	if doc.Findings == nil {
		doc.Findings = []models.Finding{}
	}
	return doc, nil
}

func (d reportDoc) report() reporting.Report {
	summary := d.Summary
	if summary.BySeverity == nil {
		summary.BySeverity = map[string]int{}
		summary.ByStatus = map[string]int{}
		assets := map[string]struct{}{}
		summary.Total = len(d.Findings)
		summary.Occurrences = 0
		for _, f := range d.Findings {
			summary.BySeverity[string(f.Severity)]++
			if f.Status != "" {
				summary.ByStatus[models.NormalizeStatus(f.Status)]++
			}
			occ := f.Occurrences
			if occ < 1 {
				occ = 1
			}
			summary.Occurrences += occ
			assets[findingAssetName(f)] = struct{}{}
		}
		summary.UniqueAssets = len(assets)
	}
	return reporting.Report{
		Tool:          d.Tool,
		Version:       d.Version,
		GeneratedAt:   d.GeneratedAt,
		Target:        d.Target,
		Profile:       d.Profile,
		Scope:         d.Scope,
		StartedAt:     d.StartedAt,
		FinishedAt:    d.FinishedAt,
		Summary:       summary,
		Findings:      d.Findings,
		ModuleResults: d.ModuleResults,
		Errors:        d.Errors,
		Warnings:      d.Warnings,
	}
}

func newReportCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "report", Short: "Inspect saved DNSGod JSON reports"}
	inspect := &cobra.Command{
		Use:   "inspect <report.json>",
		Short: "Summarize a saved JSON report",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := loadReportDoc(args[0])
			if err != nil {
				return err
			}
			generated := "-"
			if !doc.GeneratedAt.IsZero() {
				generated = doc.GeneratedAt.Format(time.RFC3339)
			}
			fmt.Printf("Tool:        %s %s\n", doc.Tool, doc.Version)
			fmt.Printf("Target:      %s\n", doc.Target.Domain)
			fmt.Printf("Profile:     %s\n", doc.Profile)
			fmt.Printf("Scope:       %s\n", doc.Scope)
			fmt.Printf("Generated:   %s\n", generated)
			fmt.Printf("Findings:    %d\n", len(doc.Findings))
			sev := map[string]int{}
			conf := map[string]int{}
			status := map[string]int{}
			modules := map[string]int{}
			classification := map[string]int{}
			assets := map[string]struct{}{}
			occurrences := 0
			for _, f := range doc.Findings {
				sev[string(f.Severity)]++
				if f.Confidence != "" {
					conf[string(f.Confidence)]++
				}
				if f.Status != "" {
					status[models.NormalizeStatus(f.Status)]++
				}
				modules[f.Module]++
				classification[string(f.EffectiveClassification())]++
				assets[findingAssetName(f)] = struct{}{}
				occ := f.Occurrences
				if occ < 1 {
					occ = 1
				}
				occurrences += occ
			}
			fmt.Printf("Occurrences: %d\n", occurrences)
			fmt.Printf("Assets:      %d\n", len(assets))
			fmt.Println("\nBy severity:")
			for _, s := range []models.Severity{models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow, models.SeverityInfo} {
				fmt.Printf("  %-8s %d\n", strings.ToUpper(string(s)), sev[string(s)])
			}
			confTotal := 0
			for _, n := range conf {
				confTotal += n
			}
			if confTotal > 0 {
				fmt.Println("By confidence:")
				for _, c := range []string{"high", "medium", "low"} {
					if conf[c] > 0 {
						fmt.Printf("  %-8s %d\n", strings.ToUpper(c), conf[c])
					}
				}
			}
			statusTotal := 0
			for _, n := range status {
				statusTotal += n
			}
			if statusTotal > 0 {
				fmt.Println("By verification status:")
				for _, st := range []string{"verified", "potential", "observed", "inconclusive", "not_applicable", "not vulnerable"} {
					if status[st] > 0 {
						fmt.Printf("  %-14s %d\n", strings.ToUpper(st), status[st])
					}
				}
			}
			fmt.Println("By classification:")
			for _, c := range []string{"security", "recommendation", "observation", "inventory"} {
				if classification[c] > 0 {
					fmt.Printf("  %-16s %d\n", strings.ToUpper(c), classification[c])
				}
			}
			fmt.Println("By module:")
			names := make([]string, 0, len(modules))
			for n := range modules {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				fmt.Printf("  %-32s %d\n", n, modules[n])
			}
			warnings := append([]string{}, doc.Errors...)
			seenWarning := map[string]bool{}
			for _, w := range warnings {
				seenWarning[w] = true
			}
			for _, w := range doc.Warnings {
				if w != "" && !seenWarning[w] {
					seenWarning[w] = true
					warnings = append(warnings, w)
				}
			}
			if len(warnings) > 0 {
				fmt.Println("Execution warnings:")
				for _, e := range warnings {
					fmt.Printf("  - %s\n", e)
				}
			}
			return nil
		},
	}
	cmd.AddCommand(inspect)
	return cmd
}

func newFindingsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "findings",
		Aliases: []string{"fnd"},
		Short:   "List or export findings from a saved JSON report",
	}
	var minSev, status, format, output string
	list := &cobra.Command{
		Use:   "list <report.json>",
		Short: "List findings from a saved JSON report",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := loadReportDoc(args[0])
			if err != nil {
				return err
			}
			minRank := 0
			if minSev != "" {
				sev, ok := models.ParseSeverity(minSev)
				if !ok {
					return fmt.Errorf("invalid --min-severity %q (use info, low, medium, high, critical)", minSev)
				}
				minRank = models.SeverityRank(sev)
			}
			wantStatus, err := parseFindingStatus(status)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tSEVERITY\tCONFIDENCE\tSTATUS\tMODULE\tASSET\tTITLE")
			n := 0
			for _, f := range sortFindingsForList(doc.Findings) {
				if minRank > 0 && models.SeverityRank(f.Severity) < minRank {
					continue
				}
				if wantStatus != "" && models.NormalizeStatus(f.Status) != wantStatus {
					continue
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", f.ID, strings.ToUpper(string(f.Severity)), f.Confidence, f.Status, f.Module, findingAssetName(f), f.Title)
				n++
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if n == 0 {
				fmt.Println("No findings match the filter.")
			}
			return nil
		},
	}
	list.Flags().StringVar(&minSev, "min-severity", "", "only findings at or above this severity")
	list.Flags().StringVar(&status, "status", "", "only findings with this verification status (verified, potential, observed, inconclusive, not_applicable)")
	cmd.AddCommand(list)

	export := &cobra.Command{
		Use:   "export <report.json>",
		Short: "Export findings in another format (csv, json, jsonl, sarif, md, html)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := loadReportDoc(args[0])
			if err != nil {
				return err
			}
			out, err := reporting.Render(doc.report(), format)
			if err != nil {
				return err
			}
			if output == "" || output == "-" {
				_, err = os.Stdout.Write(out)
				return err
			}
			if err := os.WriteFile(output, out, 0o644); err != nil {
				return err
			}
			fmt.Printf("Wrote %d bytes to %s\n", len(out), output)
			return nil
		},
	}
	export.Flags().StringVarP(&format, "format", "f", "csv", "output format: csv, json, jsonl, sarif, md, html")
	export.Flags().StringVarP(&output, "output", "o", "", "output file (default stdout)")
	cmd.AddCommand(export)
	return cmd
}

func newDoctorCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check the local environment and DNSGod configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			failed := false
			fmt.Printf("DNSGod:        %s\n", Version)
			fmt.Printf("Go runtime:    %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
			reg, err := registry.New()
			if err != nil {
				fmt.Printf("[ERROR] registry: %v\n", err)
				failed = true
			} else {
				fmt.Printf("[OK]    registry: %d modules registered\n", len(reg.List()))
			}
			if c, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err != nil {
				fmt.Printf("[WARN]  resolv.conf: %v (use -r/--resolvers)\n", err)
			} else if len(c.Servers) == 0 {
				fmt.Println("[WARN]  resolv.conf: no nameservers configured (use -r/--resolvers)")
			} else {
				fmt.Printf("[OK]    resolv.conf: %s (port %s, timeout %ds)\n", strings.Join(c.Servers, ", "), c.Port, c.Timeout)
			}
			fmt.Printf("[OK]    report formats: terminal, json, jsonl, md, html, sarif, csv\n")
			wd, _ := os.Getwd()
			fmt.Printf("[OK]    working directory: %s\n", wd)
			if failed {
				return fmt.Errorf("doctor found %d problem(s)", 1)
			}
			return nil
		},
	}
}

func findingAssetName(f models.Finding) string {
	if f.AffectedAsset != "" {
		return f.AffectedAsset
	}
	return f.Target
}

func findingDiffKey(f models.Finding) string {
	if fp := strings.TrimSpace(f.Fingerprint); fp != "" {
		return strings.ToLower(fp)
	}
	return models.CanonicalFingerprint(f.Title, findingAssetName(f))
}

func sortFindingsForList(findings []models.Finding) []models.Finding {
	out := append([]models.Finding(nil), findings...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := models.SeverityRank(a.Severity), models.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		aa, ab := findingAssetName(a), findingAssetName(b)
		if aa != ab {
			return aa < ab
		}
		return a.Title < b.Title
	})
	return out
}

func parseFindingStatus(s string) (string, error) {
	s = models.NormalizeStatus(s)
	if s == "" {
		return "", nil
	}
	if !models.ValidStatus(s) {
		return "", fmt.Errorf("invalid --status %q (use verified, potential, observed, inconclusive, not_applicable)", s)
	}
	return s, nil
}

type diffChange struct {
	Key           string `json:"key"`
	Module        string `json:"module"`
	Title         string `json:"title"`
	Asset         string `json:"asset"`
	Change        string `json:"change"`
	Severity      string `json:"severity"`
	OldSeverity   string `json:"old_severity,omitempty"`
	Status        string `json:"status,omitempty"`
	OldStatus     string `json:"old_status,omitempty"`
	Confidence    string `json:"confidence,omitempty"`
	OldConfidence string `json:"old_confidence,omitempty"`
}

func newDiffCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "diff <old.json> <new.json>",
		Short: "Compare findings between two DNSGod JSON reports",
		Long: `Compare two saved JSON reports and classify findings as NEW, REMOVED or
CHANGED (severity, confidence or verification status changed).

Example:
  dnsgod scan example.com -p active -s example.com -f json -o before.json
  dnsgod scan example.com -p active -s example.com -f json -o after.json
  dnsgod diff before.json after.json`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			oldDoc, err := loadReportDoc(args[0])
			if err != nil {
				return err
			}
			newDoc, err := loadReportDoc(args[1])
			if err != nil {
				return err
			}
			oldMap := map[string]models.Finding{}
			for _, f := range oldDoc.Findings {
				oldMap[findingDiffKey(f)] = f
			}
			newMap := map[string]models.Finding{}
			for _, f := range newDoc.Findings {
				newMap[findingDiffKey(f)] = f
			}
			keys := make([]string, 0, len(oldMap)+len(newMap))
			seen := map[string]bool{}
			for k := range oldMap {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			for k := range newMap {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			changes := []diffChange{}
			for _, k := range keys {
				of, inOld := oldMap[k]
				nf, inNew := newMap[k]
				switch {
				case inNew && !inOld:
					asset := nf.AffectedAsset
					if asset == "" {
						asset = nf.Target
					}
					changes = append(changes, diffChange{
						Key: k, Module: nf.Module, Title: nf.Title, Asset: asset,
						Change: "NEW", Severity: string(nf.Severity), Status: nf.Status, Confidence: string(nf.Confidence),
					})
				case inOld && !inNew:
					asset := of.AffectedAsset
					if asset == "" {
						asset = of.Target
					}
					changes = append(changes, diffChange{
						Key: k, Module: of.Module, Title: of.Title, Asset: asset,
						Change: "REMOVED", Severity: string(of.Severity), OldSeverity: string(of.Severity),
						Status: of.Status, Confidence: string(of.Confidence),
					})
				default:
					asset := nf.AffectedAsset
					if asset == "" {
						asset = nf.Target
					}
					if of.Severity != nf.Severity || of.Status != nf.Status || of.Confidence != nf.Confidence {
						changes = append(changes, diffChange{
							Key: k, Module: nf.Module, Title: nf.Title, Asset: asset,
							Change: "CHANGED", Severity: string(nf.Severity), OldSeverity: string(of.Severity),
							Status: nf.Status, OldStatus: of.Status, Confidence: string(nf.Confidence), OldConfidence: string(of.Confidence),
						})
					}
				}
			}
			counts := map[string]int{"NEW": 0, "REMOVED": 0, "CHANGED": 0}
			for _, c := range changes {
				counts[c.Change]++
			}
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"old": args[0], "new": args[1],
					"old_findings": len(oldDoc.Findings), "new_findings": len(newDoc.Findings),
					"counts": counts, "changes": changes,
				})
			}
			fmt.Printf("DNSGod report diff\n")
			fmt.Printf("Old: %s (%d findings)\n", args[0], len(oldDoc.Findings))
			fmt.Printf("New: %s (%d findings)\n\n", args[1], len(newDoc.Findings))
			if len(changes) == 0 {
				fmt.Println("No finding differences.")
				return nil
			}
			for _, c := range changes {
				switch c.Change {
				case "NEW":
					fmt.Printf("[NEW]     [%s] %s  %s (%s)\n", strings.ToUpper(c.Severity), c.Module, c.Title, c.Asset)
				case "REMOVED":
					fmt.Printf("[REMOVED] [%s] %s  %s (%s)\n", strings.ToUpper(c.Severity), c.Module, c.Title, c.Asset)
				case "CHANGED":
					parts := []string{}
					if c.OldSeverity != c.Severity {
						parts = append(parts, fmt.Sprintf("severity %s -> %s", c.OldSeverity, c.Severity))
					}
					if c.OldStatus != c.Status {
						parts = append(parts, fmt.Sprintf("status %s -> %s", emptyDash(c.OldStatus), emptyDash(c.Status)))
					}
					if c.OldConfidence != c.Confidence {
						parts = append(parts, fmt.Sprintf("confidence %s -> %s", c.OldConfidence, c.Confidence))
					}
					fmt.Printf("[CHANGED] %s  %s (%s): %s\n", c.Module, c.Title, c.Asset, strings.Join(parts, ", "))
				}
			}
			fmt.Printf("\nSummary: %d new · %d changed · %d removed\n", counts["NEW"], counts["CHANGED"], counts["REMOVED"])
			return nil
		},
	}
	cmd.Flags().BoolVarP(&asJSON, "json", "j", false, "output diff as JSON")
	return cmd
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

type progressRenderer struct {
	out         *os.File
	interactive bool
	interval    time.Duration
	last        time.Time
	rendered    bool
}

func (p *progressRenderer) update(pr engine.Progress) {
	if p.interactive {
		if !p.last.IsZero() && time.Since(p.last) < p.interval && pr.ModulesDone < pr.ModulesTotal {
			return
		}
		p.last = time.Now()
		p.rendered = true
		fmt.Fprintf(p.out, "\r[dnsgod] modules %d/%d · errors %d · %s · last: %s\x1b[K",
			pr.ModulesDone, pr.ModulesTotal, pr.Errors, pr.Elapsed.Round(100*time.Millisecond), sanitizeProgress(pr.Module))
		return
	}
	p.rendered = true
	fmt.Fprintf(p.out, "progress: modules %d/%d · errors %d · elapsed %s · last %s\n",
		pr.ModulesDone, pr.ModulesTotal, pr.Errors, pr.Elapsed.Round(100*time.Millisecond), sanitizeProgress(pr.Module))
}

func (p *progressRenderer) finish() {
	if p.interactive && p.rendered {
		fmt.Fprint(p.out, "\r\x1b[K")
	}
}

func sanitizeProgress(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}
