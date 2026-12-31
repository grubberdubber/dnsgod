package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestDurationValue(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"5", 5 * time.Second},
		{"5s", 5 * time.Second},
		{"500ms", 500 * time.Millisecond},
		{"0.5", 500 * time.Millisecond},
	}
	for _, c := range cases {
		var d time.Duration
		if err := (durationValue{&d}).Set(c.in); err != nil {
			t.Errorf("Set(%q): %v", c.in, err)
			continue
		}
		if d != c.want {
			t.Errorf("Set(%q) = %v, want %v", c.in, d, c.want)
		}
	}
	var d time.Duration
	if err := (durationValue{&d}).Set("abc"); err == nil {
		t.Error("expected error for invalid duration")
	}
}

func TestTerminalColorEnabled(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	if !terminalColorEnabled(false, "", "terminal", true) {
		t.Error("interactive terminal output should be colored by default")
	}
	if terminalColorEnabled(true, "", "terminal", true) {
		t.Error("--no-color must disable color")
	}
	if terminalColorEnabled(false, "report.txt", "terminal", true) {
		t.Error("output written with -o must not contain ANSI color")
	}
	if !terminalColorEnabled(false, "-", "terminal", true) {
		t.Error("-o - writes to stdout and may be colored")
	}
	if terminalColorEnabled(false, "", "json", true) {
		t.Error("non-terminal formats must not be colored")
	}
	if terminalColorEnabled(false, "", "terminal", false) {
		t.Error("non-TTY stdout must not be colored")
	}
	t.Setenv("NO_COLOR", "1")
	if terminalColorEnabled(false, "", "terminal", true) {
		t.Error("NO_COLOR must disable color")
	}
}

func TestThresholdErrorExitCode(t *testing.T) {
	var err error = &ThresholdError{Severity: models.SeverityHigh, Count: 2}
	var ec interface{ ExitCode() int }
	if !errors.As(err, &ec) || ec.ExitCode() != 2 {
		t.Errorf("ThresholdError must implement ExitCode() 2")
	}
	if !strings.Contains(err.Error(), "high") {
		t.Errorf("message missing severity: %s", err.Error())
	}
}

func TestShortFlagsAndCommands(t *testing.T) {
	root := NewRootCommand()
	scan, _, err := root.Find([]string{"scan"})
	if err != nil {
		t.Fatalf("find scan: %v", err)
	}
	shorts := map[string]string{
		"profile": "p", "scope": "s", "category": "C", "preset": "",
		"modules": "m", "exclude": "x", "timeout": "t", "output": "o",
		"format": "f", "concurrency": "T", "wordlist": "w", "resolvers": "r",
		"list": "l", "min-severity": "", "fail-on": "", "no-color": "",
		"stream": "", "details": "",
	}
	for name, want := range shorts {
		fl := scan.Flags().Lookup(name)
		if fl == nil {
			t.Errorf("scan flag %q missing", name)
			continue
		}
		if fl.Shorthand != want {
			t.Errorf("scan flag %q shorthand = %q, want %q", name, fl.Shorthand, want)
		}
	}
	for _, cmd := range []string{"scan", "s", "modules", "mod", "categories", "cats", "presets", "profiles", "validate", "serve", "version"} {
		if c, _, ferr := root.Find([]string{cmd}); ferr != nil || c == root {
			t.Errorf("command %q not found (err=%v)", cmd, ferr)
		}
	}
	// scan accepts a missing target so "-s domain" alone works.
	if err := scan.Args(scan, []string{}); err != nil {
		t.Errorf("scan must accept zero positional args: %v", err)
	}
}

func TestFindingDiffKeyUsesCanonicalFingerprint(t *testing.T) {
	a := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"SPF allows all senders (+all)", "desc").WithAsset("mail.example.com")
	b := models.NewFinding("enumeration.active", models.CategoryEnumeration, models.SeverityHigh, "example.com",
		"SPF allows all senders (+all)", "desc").WithAsset("mail.example.com")
	if findingDiffKey(a) != findingDiffKey(b) {
		t.Errorf("equivalent findings from different modules must share diff key: %q vs %q", findingDiffKey(a), findingDiffKey(b))
	}
	legacy := models.Finding{Title: "SPF allows all senders (+all)", Target: "example.com", AffectedAsset: "mail.example.com"}
	if findingDiffKey(legacy) != findingDiffKey(a) {
		t.Errorf("legacy finding without fingerprint must use canonical key: %q vs %q", findingDiffKey(legacy), findingDiffKey(a))
	}
}

func TestSortFindingsForListAndStatusValidation(t *testing.T) {
	low := models.NewFinding("enumeration.srv", models.CategoryEnumeration, models.SeverityLow, "example.com", "Low", "d")
	high := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com", "High", "d")
	sorted := sortFindingsForList([]models.Finding{low, high})
	if sorted[0].Severity != models.SeverityHigh {
		t.Errorf("findings list must sort by severity: %+v", sorted)
	}
	if _, err := parseFindingStatus("verified"); err != nil {
		t.Errorf("verified status rejected: %v", err)
	}
	if got, err := parseFindingStatus("NOT_APPLICABLE"); err != nil || got != "not_applicable" {
		t.Errorf("not_applicable status = %q, %v", got, err)
	}
	if _, err := parseFindingStatus("bogus"); err == nil {
		t.Error("invalid status must be rejected")
	}
	if s, err := parseFindingStatus(""); err != nil || s != "" {
		t.Errorf("empty status should be allowed, got %q, %v", s, err)
	}
}

func TestReportDocPreservesMetadataAndComputesSummary(t *testing.T) {
	started := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	finished := started.Add(2 * time.Second)
	doc := reportDoc{
		Tool: "dnsgod", Version: "1.0.0", GeneratedAt: finished,
		Target: models.Target{Domain: "example.com"}, Profile: "active", Scope: "example.com",
		StartedAt: started, FinishedAt: finished,
		Findings: []models.Finding{{
			Title: "SPF missing", Module: "assessment.mail", Severity: models.SeverityMedium,
			Target: "example.com", AffectedAsset: "example.com", Status: "potential",
		}},
	}
	rep := doc.report()
	if !rep.StartedAt.Equal(started) || !rep.FinishedAt.Equal(finished) {
		t.Errorf("reportDoc lost scan timestamps: %+v", rep)
	}
	if rep.Summary.Total != 1 || rep.Summary.Occurrences != 1 || rep.Summary.UniqueAssets != 1 {
		t.Errorf("summary not recomputed: %+v", rep.Summary)
	}
	if rep.Summary.BySeverity["medium"] != 1 || rep.Summary.ByStatus["potential"] != 1 {
		t.Errorf("summary breakdown wrong: %+v", rep.Summary)
	}
}

func TestStreamRequiresJSONLFormat(t *testing.T) {
	flags := &scanFlags{format: "json", stream: true}
	err := flags.execute(context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "--stream requires") {
		t.Fatalf("execute error = %v, want --stream format validation", err)
	}
}

func TestDiagnosticsCommandsRegistered(t *testing.T) {
	root := NewRootCommand()
	for _, name := range []string{"query", "typosquat", "resolve", "resolvers", "analyze"} {
		c, _, err := root.Find([]string{name})
		if err != nil || c == root || c.Name() != name {
			t.Errorf("command %q not registered (err=%v)", name, err)
		}
	}
	qcmd, _, _ := root.Find([]string{"query"})
	for _, flag := range []string{"type", "scope", "resolvers", "dnssec", "trace", "short", "json", "tcp", "doh", "dot", "doq"} {
		if qcmd.Flags().Lookup(flag) == nil {
			t.Errorf("query flag %q missing", flag)
		}
	}
	rcmd, _, _ := root.Find([]string{"resolve"})
	if rcmd.Flags().Lookup("filter-wildcard") == nil {
		t.Error("resolve flag filter-wildcard missing")
	}
	rcmd2, _, _ := root.Find([]string{"resolvers", "check"})
	if rcmd2.Name() != "check" || rcmd2.Flags().Lookup("clean-only") == nil || rcmd2.Flags().Lookup("reference") == nil {
		t.Errorf("resolvers check subcommand or flags missing")
	}
	acmd, _, _ := root.Find([]string{"analyze"})
	if acmd.Name() != "analyze" || acmd.Flags().Lookup("json") == nil {
		t.Error("analyze command or flags missing")
	}
	if q, ok := parseAnalyzeLine("1700000000 10.0.0.5 mf4xg5dfozsxe3lbnbsxq2lomfxw4zlja.example.com NXDOMAIN"); !ok || q.Client != "10.0.0.5" || q.Rcode != "NXDOMAIN" || q.Time.IsZero() {
		t.Errorf("parseAnalyzeLine text = %+v ok=%v", q, ok)
	}
	if q, ok := parseAnalyzeLine(`{"time":1700000000,"client":"10.0.0.5","qname":"www.example.com","rcode":"NOERROR"}`); !ok || q.QName != "www.example.com" || q.Client != "10.0.0.5" {
		t.Errorf("parseAnalyzeLine json = %+v ok=%v", q, ok)
	}
	if got, _, err := parseQType("aaaa"); err != nil || got != 28 {
		t.Errorf("parseQType(aaaa) = %d, %v", got, err)
	}
	if _, _, err := parseQType("notatype"); err == nil {
		t.Error("unknown type must fail")
	}
}

func TestTyposquatCommandPassiveOutput(t *testing.T) {
	root := NewRootCommand()
	var out strings.Builder
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"typosquat", "example.com", "--max-per-fuzzer", "1"})
	if err := root.Execute(); err != nil {
		t.Fatalf("typosquat: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "examp1e.com") && !strings.Contains(text, "tld-swap") && !strings.Contains(text, "\t") {
		t.Errorf("unexpected typosquat output: %s", text)
	}
	// Resolve without scope must fail.
	root2 := NewRootCommand()
	root2.SetOut(&strings.Builder{})
	root2.SetErr(&strings.Builder{})
	root2.SetArgs([]string{"typosquat", "example.com", "--resolve"})
	if err := root2.Execute(); err == nil || !strings.Contains(err.Error(), "--scope") {
		t.Errorf("expected --scope error, got %v", err)
	}
}
