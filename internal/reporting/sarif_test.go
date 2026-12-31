package reporting

import (
	"encoding/json"
	"strings"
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

func TestRenderSARIFRuleMetadata(t *testing.T) {
	f := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"SPF allows all senders (+all)", "SPF record ends with +all").
		WithEvidence(models.Evidence{Query: "example.com", Type: "TXT", Response: "v=spf1 +all"}).
		WithRemediation("Replace +all with -all").
		WithReference("CWE-290")
	rep := Build(engine.ScanResult{
		Target:    models.Target{Domain: "example.com"},
		Profile:   "active",
		StartedAt: time.Now().UTC(),
		Findings:  []models.Finding{f},
	}, "dnsgod", "1.0.0")
	out, err := Render(rep, "sarif")
	if err != nil {
		t.Fatalf("render sarif: %v", err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID      string `json:"id"`
						HelpURI string `json:"helpUri"`
						Help    struct {
							Text string `json:"text"`
						} `json:"help"`
						DefaultConfiguration struct {
							Level string `json:"level"`
						} `json:"defaultConfiguration"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Locations           []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal sarif: %v\n%s", err, out)
	}
	rule := doc.Runs[0].Tool.Driver.Rules[0]
	if rule.HelpURI != "https://cwe.mitre.org/data/definitions/290.html" {
		t.Errorf("helpUri = %q", rule.HelpURI)
	}
	if rule.DefaultConfiguration.Level != "error" {
		t.Errorf("defaultConfiguration.level = %q", rule.DefaultConfiguration.Level)
	}
	if rule.Properties["security-severity"] != "8.0" {
		t.Errorf("security-severity = %v", rule.Properties["security-severity"])
	}
	if !strings.Contains(rule.Help.Text, "Remediation: Replace +all with -all") {
		t.Errorf("help text missing remediation: %q", rule.Help.Text)
	}
	res := doc.Runs[0].Results[0]
	if res.PartialFingerprints["dnsgodFindingFingerprint/v1"] == "" {
		t.Errorf("partialFingerprints missing: %+v", res.PartialFingerprints)
	}
	if res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "example.com" {
		t.Errorf("location uri = %q", res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
}

func TestRenderMarkdownAndHTMLIncludeRemediationAndTotals(t *testing.T) {
	f := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"SPF allows all senders (+all)", "SPF record ends with +all").
		WithRemediation("Replace +all with -all").
		WithAsset("mail.example.com")
	rep := Build(engine.ScanResult{
		Target:    models.Target{Domain: "example.com"},
		Profile:   "active",
		StartedAt: time.Now().UTC(),
		Findings:  []models.Finding{f},
		Errors:    []string{"provider timeout"},
	}, "dnsgod", "1.0.0")

	md, err := Render(rep, "md")
	if err != nil {
		t.Fatal(err)
	}
	ms := string(md)
	for _, want := range []string{"**Remediation:** Replace +all with -all", "**Occurrences:** 1", "**Unique assets:** 1", "## Execution warnings"} {
		if !strings.Contains(ms, want) {
			t.Errorf("markdown missing %q:\n%s", want, ms)
		}
	}
	if strings.Contains(ms, "## Module errors") {
		t.Errorf("markdown should use Execution warnings heading:\n%s", ms)
	}

	html, err := Render(rep, "html")
	if err != nil {
		t.Fatal(err)
	}
	hs := string(html)
	for _, want := range []string{"<strong>Remediation:</strong> Replace", "&#43;all with -all", "Unique assets", "Occurrences"} {
		if !strings.Contains(hs, want) {
			t.Errorf("html missing %q:\n%s", want, hs)
		}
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
	mismatch := sampleReport()
	mismatch.Summary.Total = 99
	found := false
	for _, p := range Validate(mismatch) {
		if strings.Contains(p, "summary.total") {
			found = true
		}
	}
	if !found {
		t.Error("summary total mismatch should be reported")
	}
}
