package reporting

import (
	"strings"
	"testing"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/pkg/models"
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

func TestRenderTerminalDisplayFilterLimitGroupingAndEvidence(t *testing.T) {
	f1 := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"SPF allows all senders (+all)", "SPF record ends with +all").
		WithStatus("verified").WithConfidence(models.ConfidenceHigh).WithAsset("mail.example.com").
		WithEvidence(models.Evidence{Query: "example.com", Type: "TXT", Response: "v=spf1 +all"})
	f2 := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"SPF allows all senders (+all)", "SPF record ends with +all").
		WithStatus("verified").WithConfidence(models.ConfidenceHigh).WithAsset("dev.example.com")
	f3 := models.NewFinding("enumeration.srv", models.CategoryEnumeration, models.SeverityLow, "example.com",
		"SRV target does not resolve", "no A record").WithStatus("observed").WithAsset("srv.example.com")
	rep := Build(engine.ScanResult{
		Target:   models.Target{Domain: "example.com"},
		Profile:  "active",
		Findings: []models.Finding{f1, f2, f3},
	}, "dnsgod", "test")

	// Display filter hides low findings but keeps summary counts.
	out, err := RenderWithOptions(rep, "terminal", RenderOptions{DisplayMinSeverity: "high"})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(string(out), "SRV target does not resolve") {
		t.Errorf("display filter must hide low finding:\n%s", out)
	}
	if !strings.Contains(string(out), "Findings: 3") || !strings.Contains(string(out), "low 1") {
		t.Errorf("summary must stay unfiltered:\n%s", out)
	}

	// Max findings limits console lines and says so.
	out, err = RenderWithOptions(rep, "terminal", RenderOptions{MaxFindings: 1})
	if err != nil {
		t.Fatalf("render max: %v", err)
	}
	if !strings.Contains(string(out), "more findings not shown") {
		t.Errorf("limit note missing:\n%s", out)
	}
	if strings.Contains(string(out), "SRV target does not resolve") {
		t.Errorf("limit must hide extra findings:\n%s", out)
	}

	// Grouping by type consolidates affected assets and occurrences.
	out, err = RenderWithOptions(rep, "terminal", RenderOptions{GroupBy: "type"})
	if err != nil {
		t.Fatalf("render group: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "Affected assets: 2") || !strings.Contains(s, "Examples: mail.example.com, dev.example.com") {
		t.Errorf("grouped assets missing:\n%s", s)
	}
	if strings.Count(s, "SPF allows all senders") != 1 {
		t.Errorf("grouped finding should be printed once:\n%s", s)
	}
	if !strings.Contains(s, "Verification: verified 2 · observed 1") {
		t.Errorf("verification summary missing:\n%s", s)
	}
	if !strings.Contains(s, "Totals: 3 unique findings") {
		t.Errorf("totals line missing:\n%s", s)
	}

	// Evidence line is opt-in.
	out, _ = RenderWithOptions(rep, "terminal", RenderOptions{ShowEvidence: true})
	if !strings.Contains(string(out), "evidence: TXT q=example.com r=v=spf1 +all") {
		t.Errorf("evidence line missing:\n%s", out)
	}
	out, _ = RenderWithOptions(rep, "terminal", RenderOptions{})
	if strings.Contains(string(out), "evidence:") {
		t.Errorf("evidence must be hidden by default:\n%s", out)
	}
}

func TestRenderTerminalSectionsAndFindingIdentity(t *testing.T) {
	fSec := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"SPF record missing", "desc").
		WithStatus("potential").WithConfidence(models.ConfidenceHigh).
		WithAsset("mail.example.com").WithAssetType("subdomain").WithRecordType("TXT")
	fSec.Sources = []string{"assessment.mail", "enumeration.active"}
	fRec := models.NewFinding("assessment.registrar", models.CategoryAssessment, models.SeverityLow, "example.com",
		"Domain transfer lock is not set", "desc").
		WithStatus("observed").WithClassification(models.ClassificationRecommendation).WithAssetType("registrar")
	fObs := models.NewFinding("enumeration.records", models.CategoryEnumeration, models.SeverityInfo, "example.com",
		"DNS MX records present", "desc").
		WithStatus("observed").WithClassification(models.ClassificationInventory).WithAssetType("domain").WithRecordType("MX")
	rep := Build(engine.ScanResult{
		Target:   models.Target{Domain: "example.com"},
		Profile:  "active",
		Findings: []models.Finding{fSec, fRec, fObs},
		Errors:   []string{"enumeration.passive: passive: crt.sh returned HTTP 502"},
	}, "dnsgod", "test")
	out, err := Render(rep, "terminal")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		"SECURITY FINDINGS (1)",
		"RECOMMENDATIONS (1)",
		"OBSERVATIONS & INVENTORY (1)",
		"[HIGH] [POTENTIAL] assessment.mail | mail.example.com | SPF record missing",
		"sources: assessment.mail, enumeration.active",
		"record: TXT",
		"Execution warnings:",
		"Breakdown: security 1 · recommendations 1 · observations/inventory 1",
		"crt.sh returned HTTP 502",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("terminal output missing %q:\n%s", want, s)
		}
	}
	quiet, _ := RenderWithOptions(rep, "terminal", RenderOptions{Quiet: true})
	if strings.Contains(string(quiet), "SECURITY FINDINGS") || strings.Contains(string(quiet), "Breakdown:") {
		t.Errorf("quiet output must not show sections or summary:\n%s", quiet)
	}
}
