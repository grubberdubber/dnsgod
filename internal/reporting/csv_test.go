package reporting

import (
	"strings"
	"testing"
	"time"

	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestRenderCSVIncludesNewFieldsAndEscapes(t *testing.T) {
	r := Report{
		Tool:        "dnsgod",
		Version:     "1.0.0",
		GeneratedAt: time.Now().UTC(),
		Target:      models.Target{Domain: "example.com"},
		Summary:     Summary{Total: 1, BySeverity: map[string]int{"low": 1}},
		Findings: []models.Finding{{
			ID:            "DNS-AMP-0001",
			Title:         "=cmd title",
			Module:        "assessment.amplification",
			Category:      models.CategoryAssessment,
			Severity:      models.SeverityLow,
			Target:        "example.com",
			AffectedAsset: "ns1.example.com",
			Confidence:    models.ConfidenceHigh,
			Status:        "potential",
			Occurrences:   3,
			Description:   "desc\x1b[31m",
			Remediation:   "rate limit\x1b[31m",
			Impact:        "impact\x07",
			Timestamp:     time.Now().UTC(),
		}},
	}
	out, err := Render(r, "csv")
	if err != nil {
		t.Fatalf("render csv: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "id,severity,confidence,status,module,category,target,affected_asset,occurrences") {
		t.Errorf("missing csv header: %s", s)
	}
	if !strings.Contains(s, "timestamp,fingerprint,impact,first_seen,last_seen") {
		t.Errorf("missing canonical csv columns: %s", s)
	}
	if !strings.Contains(s, "ns1.example.com") || !strings.Contains(s, ",3,") || !strings.Contains(s, "high,potential") {
		t.Errorf("missing new fields in csv: %s", s)
	}
	if !strings.Contains(s, "'=cmd title") {
		t.Errorf("formula injection not neutralized: %s", s)
	}
	if strings.Contains(s, "\x1b") || strings.Contains(s, "\x07") {
		t.Errorf("control character not stripped: %q", s)
	}
}

func TestSanitizeInline(t *testing.T) {
	if got := sanitizeInline("a\x1b[31mb\nc"); got != "a[31mb c" {
		t.Errorf("sanitizeInline = %q", got)
	}
}
