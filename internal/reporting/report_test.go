package reporting

import (
	"strings"
	"testing"
	"time"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func sampleScan() engine.ScanResult {
	now := time.Now().UTC()
	f := models.NewFinding("assessment.takeover", models.CategoryAssessment, models.SeverityHigh,
		"www.example.com", "Potential subdomain takeover", "dangling CNAME").
		WithStatus("potential").
		WithEvidence(models.Evidence{Query: "www.example.com", Type: "CNAME", Response: "dangling.herokuapp.com"}).
		WithReference("CWE-350")
	return engine.ScanResult{
		Target:     models.Target{Domain: "example.com"},
		Profile:    "active",
		Scope:      "example.com",
		StartedAt:  now.Add(-time.Second),
		FinishedAt: now,
		Findings:   []models.Finding{f},
		ModuleResults: []models.Result{
			{Module: "assessment.takeover", Findings: []models.Finding{f}},
		},
		Errors: []string{"protocol.dns: timeout"},
	}
}

func TestBuildAndRenderFormats(t *testing.T) {
	rep := Build(sampleScan(), "dnsgod", "test")
	if rep.Summary.Total != 1 {
		t.Fatalf("summary total = %d, want 1", rep.Summary.Total)
	}
	if rep.Summary.BySeverity["high"] != 1 {
		t.Errorf("by severity high = %d, want 1", rep.Summary.BySeverity["high"])
	}
	for _, format := range []string{"json", "jsonl", "md", "html", "terminal"} {
		out, err := Render(rep, format)
		if err != nil {
			t.Fatalf("Render(%s): %v", format, err)
		}
		if len(out) == 0 {
			t.Errorf("Render(%s) returned empty output", format)
		}
		if !strings.Contains(string(out), "example.com") {
			t.Errorf("Render(%s) missing target", format)
		}
	}
}

func TestRenderUnsupportedFormat(t *testing.T) {
	rep := Build(sampleScan(), "dnsgod", "test")
	if _, err := Render(rep, "xml"); err == nil {
		t.Error("expected error for unsupported format")
	}
}

func TestRenderJSONLShape(t *testing.T) {
	rep := Build(sampleScan(), "dnsgod", "test")
	out, err := Render(rep, "jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		t.Fatalf("jsonl lines = %d, want 2 (meta + 1 finding)", len(lines))
	}
	if !strings.Contains(lines[0], `"type":"scan"`) || !strings.Contains(lines[1], `"type":"finding"`) {
		t.Errorf("unexpected jsonl lines: %v", lines)
	}
}
