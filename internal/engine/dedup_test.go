package engine

import (
	"testing"

	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestDeduplicateFindingsMergesEquivalent(t *testing.T) {
	a := models.NewFinding("assessment.amplification", models.CategoryAssessment, models.SeverityLow, "example.com",
		"ANY query returns resource records (amplification potential)", "desc a").
		WithStatus("observed").WithConfidence(models.ConfidenceHigh).
		WithEvidence(models.Evidence{Query: "ns1/ANY", Type: "ANY", Response: "10 records"}).
		WithReference("RFC 8482").WithTag("amplification")
	b := models.NewFinding("assessment.amplification", models.CategoryAssessment, models.SeverityMedium, "example.com",
		"ANY query returns resource records (amplification potential)", "desc b").
		WithStatus("potential").WithConfidence(models.ConfidenceMedium).
		WithEvidence(models.Evidence{Query: "ns2/ANY", Type: "ANY", Response: "12 records"}).
		WithEvidence(models.Evidence{Query: "ns1/ANY", Type: "ANY", Response: "10 records"}).
		WithReference("CWE-400").WithTag("ddos")
	c := models.NewFinding("assessment.amplification", models.CategoryAssessment, models.SeverityInfo, "example.com",
		"Different title", "desc c")

	out := DeduplicateFindings([]models.Finding{a, b, c})
	if len(out) != 2 {
		t.Fatalf("deduped len = %d, want 2: %+v", len(out), out)
	}
	m := out[0]
	if m.Occurrences != 2 {
		t.Errorf("occurrences = %d, want 2", m.Occurrences)
	}
	if m.Severity != models.SeverityMedium {
		t.Errorf("severity = %s, want medium (highest wins)", m.Severity)
	}
	if m.Status != "potential" {
		t.Errorf("status = %s, want potential", m.Status)
	}
	if len(m.Evidence) != 2 {
		t.Errorf("evidence = %d, want 2 unique entries", len(m.Evidence))
	}
	if len(m.References) != 2 || len(m.Tags) != 2 {
		t.Errorf("references/tags not merged: %+v %+v", m.References, m.Tags)
	}
	if m.AffectedAsset != "example.com" {
		t.Errorf("affected asset = %q, want example.com", m.AffectedAsset)
	}
}

func TestDeduplicateFindingsPreservesDistinctTargets(t *testing.T) {
	a := models.NewFinding("m", models.CategoryProtocol, models.SeverityLow, "a.example.com", "Same", "d")
	b := models.NewFinding("m", models.CategoryProtocol, models.SeverityLow, "b.example.com", "Same", "d")
	out := DeduplicateFindings([]models.Finding{a, b})
	if len(out) != 2 {
		t.Fatalf("deduped len = %d, want 2", len(out))
	}
}

func TestDeduplicateFindingsMergesAcrossModules(t *testing.T) {
	a := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityMedium, "example.com",
		"SPF record missing", "from mail").WithAsset("example.com")
	b := models.NewFinding("enumeration.active", models.CategoryEnumeration, models.SeverityMedium, "example.com",
		"spf record missing ", "from active").WithAsset("example.com")
	out := DeduplicateFindings([]models.Finding{a, b})
	if len(out) != 1 {
		t.Fatalf("deduped len = %d, want 1: %+v", len(out), out)
	}
	if out[0].Occurrences != 2 {
		t.Errorf("occurrences = %d, want 2", out[0].Occurrences)
	}
	if len(out[0].Sources) != 2 || out[0].Sources[0] != "assessment.mail" || out[0].Sources[1] != "enumeration.active" {
		t.Errorf("sources = %v, want both modules", out[0].Sources)
	}
	if out[0].AffectedAsset != "example.com" || out[0].AssetType != "domain" {
		t.Errorf("asset fields = %q / %q", out[0].AffectedAsset, out[0].AssetType)
	}
	if out[0].EffectiveClassification() != models.ClassificationSecurity {
		t.Errorf("classification = %s, want security", out[0].EffectiveClassification())
	}
}
