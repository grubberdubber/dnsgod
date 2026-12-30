package reporting

import (
	"strings"
	"testing"
)

func TestRenderTerminalColorsAndQuiet(t *testing.T) {
	rep := sampleReport()

	plain, err := Render(rep, "terminal")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(string(plain), "\x1b[") {
		t.Errorf("plain terminal render must not contain ANSI codes")
	}
	if !strings.Contains(string(plain), "Summary:") || !strings.Contains(string(plain), "Findings: 2") {
		t.Errorf("terminal header/summary missing:\n%s", plain)
	}

	colored, err := RenderWithOptions(rep, "terminal", RenderOptions{Color: true})
	if err != nil {
		t.Fatalf("render color: %v", err)
	}
	if !strings.Contains(string(colored), "\x1b[") || !strings.Contains(string(colored), ansiReset) {
		t.Errorf("colored terminal render must contain ANSI codes:\n%s", colored)
	}
	if !strings.Contains(string(colored), "HIGH") || !strings.Contains(string(colored), "LOW") {
		t.Errorf("severity badges missing:\n%s", colored)
	}

	quiet, err := RenderWithOptions(rep, "terminal", RenderOptions{Quiet: true})
	if err != nil {
		t.Fatalf("render quiet: %v", err)
	}
	if strings.Contains(string(quiet), "DNSGod ") || strings.Contains(string(quiet), "Summary:") {
		t.Errorf("quiet render must not print header or summary:\n%s", quiet)
	}
	if !strings.Contains(string(quiet), "SPF allows all senders (+all)") {
		t.Errorf("quiet render must still print findings:\n%s", quiet)
	}
}
