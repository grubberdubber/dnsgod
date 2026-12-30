package cli

import (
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
