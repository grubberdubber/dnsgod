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
	if !strings.Contains(string(out), "Findings: 3") || !strings.Contains(string(out), "LOW 1") {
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
	if !strings.Contains(s, "Affected assets: 2") || !strings.Contains(s, "Examples: dev.example.com, mail.example.com") {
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

func TestRenderTerminalDiscoveredAssetsAndDetails(t *testing.T) {
	f := models.NewFinding("enumeration.passive", models.CategoryEnumeration, models.SeverityInfo, "example.com",
		"Passive subdomains discovered via CT logs", "3 unique hostname(s) found in CT logs.").
		WithStatus("observed").WithConfidence(models.ConfidenceHigh).
		WithEvidence(models.Evidence{Query: "crt.sh ?q=%.example.com", Type: "CT", Response: "a.example.com, b.example.com"}).
		WithRemediation("Review exposed hostnames.").WithReference("CWE-200").
		WithClassification(models.ClassificationInventory).WithAssetType("domain")
	rep := Build(engine.ScanResult{
		Target:   models.Target{Domain: "example.com"},
		Profile:  "active",
		Findings: []models.Finding{f},
		ModuleResults: []models.Result{
			{
				Module:   "enumeration.passive",
				Findings: []models.Finding{f},
				Data: map[string]any{
					"source":     "crt.sh",
					"subdomains": []string{"a.example.com", "b.example.com", "api.example.com"},
				},
			},
			{
				Module: "intelligence.asn",
				Data: map[string]any{
					"asn_map": []map[string]any{
						{"ip": "203.0.113.10", "asn": "60068", "prefix": "203.0.113.0/24", "org": "Example Hosting"},
					},
				},
			},
		},
	}, "dnsgod", "test")

	out, err := Render(rep, "terminal")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "AFFECTED ASSETS (1)") || !strings.Contains(s, "example.com") || !strings.Contains(s, "[INFO 1]") {
		t.Errorf("affected assets section missing:\n%s", s)
	}
	if !strings.Contains(s, "DISCOVERED DOMAINS & HOSTS (3)") {
		t.Errorf("discovered hosts section missing:\n%s", s)
	}
	for _, host := range []string{"api.example.com", "b.example.com"} {
		if !strings.Contains(s, "  "+host) {
			t.Errorf("host %s missing from terminal output:\n%s", host, s)
		}
	}
	if strings.Contains(s, "description:") || strings.Contains(s, "MODULE DETAILS") {
		t.Errorf("default terminal must stay compact:\n%s", s)
	}

	detailed, err := RenderWithOptions(rep, "terminal", RenderOptions{ShowDetails: true})
	if err != nil {
		t.Fatal(err)
	}
	ds := string(detailed)
	for _, want := range []string{
		"id: enumeration.passive-passive-subdomains-discovered-via-ct-logs",
		"description: 3 unique hostname(s) found in CT logs.",
		"evidence: [CT] q=crt.sh ?q=%.example.com r=a.example.com, b.example.com",
		"remediation: Review exposed hostnames.",
		"references: CWE-200",
		"NETWORK PREFIXES (1)",
		"203.0.113.0/24",
		"IP ADDRESSES (1)",
		"203.0.113.10",
		"MODULE DETAILS",
		"source: crt.sh",
		"AS60068 203.0.113.0/24 (Example Hosting): 203.0.113.10",
	} {
		if !strings.Contains(ds, want) {
			t.Errorf("detailed output missing %q:\n%s", want, ds)
		}
	}

	quiet, _ := RenderWithOptions(rep, "terminal", RenderOptions{Quiet: true})
	if strings.Contains(string(quiet), "DISCOVERED DOMAINS") || strings.Contains(string(quiet), "MODULE DETAILS") {
		t.Errorf("quiet output must remain findings only:\n%s", quiet)
	}
}

func TestRenderTerminalAffectedAssetsSortingAndCleanStatus(t *testing.T) {
	low := models.NewFinding("enumeration.records", models.CategoryEnumeration, models.SeverityLow, "example.com",
		"Low finding", "desc").WithAsset("low.example.com").WithAssetType("subdomain")
	high := models.NewFinding("assessment.takeover", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"High finding", "desc").WithAsset("high.example.com").WithAssetType("subdomain").
		WithStatus("verified")
	high.Reproduction = "curl -s https://high.example.com"
	high2 := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"Second high finding", "desc").WithAsset("high.example.com").WithAssetType("subdomain")
	rep := Build(engine.ScanResult{
		Target:   models.Target{Domain: "example.com"},
		Profile:  "active",
		Findings: []models.Finding{low, high, high2},
		ModuleResults: []models.Result{
			{Module: "enumeration.passive", Data: map[string]any{
				"subdomains": []string{"high.example.com", "other.example.com"},
			}},
		},
	}, "dnsgod", "test")

	plain, err := Render(rep, "terminal")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "UNSPECIFIED") {
		t.Errorf("missing status must not print UNSPECIFIED placeholder:\n%s", plain)
	}
	if !strings.Contains(string(plain), "[HIGH] [VERIFIED] assessment.takeover | high.example.com | High finding") {
		t.Errorf("finding line with status malformed:\n%s", plain)
	}
	if strings.Index(string(plain), "High finding") > strings.Index(string(plain), "Low finding") {
		t.Errorf("findings must be ordered by severity:\n%s", plain)
	}

	// Findings are sorted by severity even though low was discovered first;
	// --max-console-findings must keep the high-severity findings.
	out, err := RenderWithOptions(rep, "terminal", RenderOptions{MaxFindings: 1})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "High finding") && !strings.Contains(s, "Second high finding") {
		t.Errorf("severity sorting should keep a high finding with limit 1:\n%s", s)
	}
	if strings.Contains(s, "Low finding") {
		t.Errorf("limit must hide the low finding:\n%s", s)
	}

	full, err := RenderWithOptions(rep, "terminal", RenderOptions{ShowDetails: true})
	if err != nil {
		t.Fatal(err)
	}
	fs := string(full)
	if !strings.Contains(fs, "AFFECTED ASSETS (2)") {
		t.Errorf("affected assets count missing:\n%s", fs)
	}
	// high.example.com has 2 high findings, so it sorts before low.example.com.
	assetSection := fs[strings.Index(fs, "AFFECTED ASSETS"):]
	hiPos := strings.Index(assetSection, "high.example.com")
	loPos := strings.Index(assetSection, "low.example.com")
	if hiPos < 0 || loPos < 0 || hiPos > loPos {
		t.Errorf("affected assets should be ordered by severity:\n%s", fs)
	}
	if !strings.Contains(fs, "[HIGH 2]") {
		t.Errorf("affected asset severity counts missing:\n%s", fs)
	}
	if !strings.Contains(fs, "reproduction: curl -s https://high.example.com") {
		t.Errorf("reproduction detail missing:\n%s", fs)
	}
	// Affected hosts must not be repeated in the discovered inventory.
	if strings.Contains(fs, "DISCOVERED DOMAINS & HOSTS (2)") {
		t.Errorf("affected host should be excluded from discovered hosts:\n%s", fs)
	}
	if !strings.Contains(fs, "DISCOVERED DOMAINS & HOSTS (1)") || !strings.Contains(fs, "other.example.com") {
		t.Errorf("discovered hosts inventory wrong:\n%s", fs)
	}
	if !strings.Contains(fs, "HIGH 2") {
		t.Errorf("summary severity should be uppercase:\n%s", fs)
	}
}
