package reporting

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func sampleReport() Report {
	f1 := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"SPF allows all senders (+all)", "SPF record ends with +all").WithEvidence(models.Evidence{Query: "example.com", Type: "TXT", Response: "v=spf1 +all"})
	f2 := models.NewFinding("enumeration.srv", models.CategoryEnumeration, models.SeverityLow, "example.com",
		"SRV target does not resolve", "no A record")
	scan := engine.ScanResult{
		Target:    models.Target{Domain: "example.com"},
		Profile:   "active",
		StartedAt: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		Findings:  []models.Finding{f1, f2},
	}
	return Build(scan, "dnsgod", "1.0.0")
}

func TestRenderSARIF(t *testing.T) {
	rep := sampleReport()
	out, err := Render(rep, "sarif")
	if err != nil {
		t.Fatalf("render sarif: %v", err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal sarif: %v\n%s", err, out)
	}
	if doc.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "dnsgod" {
		t.Fatalf("unexpected runs: %+v", doc.Runs)
	}
	if len(doc.Runs[0].Results) != 2 {
		t.Fatalf("results = %d, want 2", len(doc.Runs[0].Results))
	}
	levels := map[string]string{}
	for _, r := range doc.Runs[0].Results {
		levels[r.Level] = r.RuleID
	}
	if levels["error"] == "" {
		t.Errorf("expected a high finding mapped to level error: %+v", levels)
	}
	if levels["note"] == "" {
		t.Errorf("expected a low finding mapped to level note: %+v", levels)
	}
	if len(doc.Runs[0].Tool.Driver.Rules) != 2 {
		t.Errorf("rules = %d, want 2", len(doc.Runs[0].Tool.Driver.Rules))
	}
}

func TestValidateReport(t *testing.T) {
	rep := sampleReport()
	if problems := Validate(rep); len(problems) != 0 {
		t.Errorf("valid report reported problems: %v", problems)
	}
	var empty Report
	if problems := Validate(empty); len(problems) == 0 {
		t.Error("empty report must produce problems")
	}
	bad := sampleReport()
	bad.Findings = append(bad.Findings, models.Finding{})
	if problems := Validate(bad); len(problems) < 4 {
		t.Errorf("incomplete finding should yield several problems, got %v", problems)
	}
}
