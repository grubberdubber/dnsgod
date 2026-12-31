package engine

import (
	"strings"
	"testing"
	"time"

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

func TestDeduplicateFindingsMergesImpactTimestampsAndProse(t *testing.T) {
	early := time.Date(2026, 2, 1, 8, 0, 0, 0, time.UTC)
	late := time.Date(2026, 2, 3, 9, 0, 0, 0, time.UTC)
	a := models.Finding{
		ID: "a", Title: "SPF record missing", Module: "assessment.mail", Category: models.CategoryAssessment,
		Severity: models.SeverityMedium, Target: "example.com", AffectedAsset: "example.com",
		Timestamp: late, Status: "observed", Impact: "Spoofing possible", Remediation: "Publish SPF",
		Reproduction: "dig TXT example.com", FirstSeen: late, LastSeen: late,
	}
	b := models.Finding{
		ID: "b", Title: "spf record missing", Module: "enumeration.active", Category: models.CategoryEnumeration,
		Severity: models.SeverityLow, Target: "example.com", AffectedAsset: "example.com",
		Timestamp: early, Status: "potential", Impact: "Spoofing possible", Remediation: "Add v=spf1 -all",
		Reproduction: "dig TXT example.com", FirstSeen: early, LastSeen: early,
	}
	out := DeduplicateFindings([]models.Finding{a, b})
	if len(out) != 1 {
		t.Fatalf("len = %d, want 1", len(out))
	}
	f := out[0]
	if f.Fingerprint != "spf record missing|example.com" {
		t.Errorf("fingerprint = %q", f.Fingerprint)
	}
	if !f.FirstSeen.Equal(early) || !f.LastSeen.Equal(late) || !f.Timestamp.Equal(early) {
		t.Errorf("times = %s/%s/%s", f.Timestamp, f.FirstSeen, f.LastSeen)
	}
	if f.Impact != "Spoofing possible" {
		t.Errorf("impact = %q (duplicate text must not repeat)", f.Impact)
	}
	if !strings.Contains(f.Remediation, "Publish SPF") || !strings.Contains(f.Remediation, "Add v=spf1 -all") {
		t.Errorf("remediation not merged: %q", f.Remediation)
	}
	if cases := strings.Count(f.Reproduction, "dig TXT example.com"); cases != 1 {
		t.Errorf("reproduction duplicate count = %d: %q", cases, f.Reproduction)
	}
	if f.Occurrences != 2 {
		t.Errorf("occurrences = %d, want 2", f.Occurrences)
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

func TestDeduplicateFindingsDoesNotCollapseDistinctAssets(t *testing.T) {
	a := models.NewFinding("assessment.delegation", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"Lame delegation: nameserver is not authoritative for the zone", "ns1").
		WithAsset("ns1.example.com").WithAssetType("nameserver")
	b := models.NewFinding("assessment.delegation", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"Lame delegation: nameserver is not authoritative for the zone", "ns2").
		WithAsset("ns2.example.com").WithAssetType("nameserver")
	out := DeduplicateFindings([]models.Finding{a, b})
	if len(out) != 2 {
		t.Fatalf("deduped len = %d, want 2 distinct nameserver assets: %+v", len(out), out)
	}
	if out[0].AffectedAsset != "ns1.example.com" || out[1].AffectedAsset != "ns2.example.com" {
		t.Errorf("assets = %q, %q", out[0].AffectedAsset, out[1].AffectedAsset)
	}
	if out[0].Target != "example.com" || out[1].Target != "example.com" {
		t.Errorf("targets = %q, %q, want scanned zone preserved", out[0].Target, out[1].Target)
	}
}

func TestDeduplicateFindingsPreservesOccurrencesSourcesEvidenceAndStatus(t *testing.T) {
	a := models.NewFinding("assessment.delegation", models.CategoryAssessment, models.SeverityInfo, "example.com",
		"Delegation observation", "from delegation").
		WithAsset("example.com").WithStatus("not_applicable").
		WithOccurrences(2).
		WithEvidence(models.Evidence{Query: "example.com", Type: "NS", Response: "first"})
	b := models.NewFinding("enumeration.active", models.CategoryEnumeration, models.SeverityLow, "example.com",
		"delegation observation", "from active").
		WithAsset("example.com").WithStatus("observed").
		WithOccurrences(3).
		WithEvidence(models.Evidence{Query: "example.com", Type: "NS", Response: "second"}).
		WithEvidence(models.Evidence{Query: "example.com", Type: "NS", Response: "first"})
	out := DeduplicateFindings([]models.Finding{a, b})
	if len(out) != 1 {
		t.Fatalf("deduped len = %d, want 1", len(out))
	}
	f := out[0]
	if f.Occurrences != 5 {
		t.Errorf("occurrences = %d, want 5", f.Occurrences)
	}
	if len(f.Sources) != 2 {
		t.Errorf("sources = %v, want both modules", f.Sources)
	}
	if len(f.Evidence) != 2 {
		t.Errorf("evidence = %d, want 2 unique entries", len(f.Evidence))
	}
	if f.Status != "observed" {
		t.Errorf("status = %q, want observed (stronger than not_applicable)", f.Status)
	}
	if f.Severity != models.SeverityLow {
		t.Errorf("severity = %s, want low", f.Severity)
	}
}
