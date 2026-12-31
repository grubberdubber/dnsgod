package models

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCanonicalizeFillsIdentityAndSeenWindow(t *testing.T) {
	early := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	late := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	f := Finding{
		ID:            "m-1",
		Title:         "  SPF   record missing ",
		Module:        "assessment.mail",
		Category:      CategoryAssessment,
		Severity:      SeverityMedium,
		Target:        "example.com",
		Timestamp:     early.Add(time.Hour),
		Evidence:      []Evidence{{Query: "example.com", Type: "TXT", ObservedAt: late}, {Query: "example.com", Type: "TXT", ObservedAt: early}},
		Status:        "observed",
		Confidence:    ConfidenceHigh,
		AffectedAsset: "",
	}
	got := f.Canonicalize()
	if got.AffectedAsset != "example.com" || got.AssetType != "domain" {
		t.Errorf("asset fields = %q/%q", got.AffectedAsset, got.AssetType)
	}
	if len(got.Sources) != 1 || got.Sources[0] != "assessment.mail" {
		t.Errorf("sources = %v", got.Sources)
	}
	if got.Occurrences != 1 {
		t.Errorf("occurrences = %d, want 1", got.Occurrences)
	}
	wantFP := CanonicalFingerprint("SPF record missing", "example.com")
	if got.Fingerprint != wantFP || got.Fingerprint != "spf record missing|example.com" {
		t.Errorf("fingerprint = %q, want %q", got.Fingerprint, wantFP)
	}
	if !got.FirstSeen.Equal(early) || !got.LastSeen.Equal(late) {
		t.Errorf("seen window = %s .. %s, want %s .. %s", got.FirstSeen, got.LastSeen, early, late)
	}
}

func TestFingerprintIndependentOfTargetAndModule(t *testing.T) {
	a := NewFinding("assessment.mail", CategoryAssessment, SeverityMedium, "example.com", "SPF record missing", "a").
		WithAsset("mail.example.com")
	b := NewFinding("enumeration.active", CategoryEnumeration, SeverityLow, "other.example.com", "spf record missing ", "b").
		WithAsset("mail.example.com.")
	if a.Fingerprint != b.Fingerprint {
		t.Errorf("fingerprints differ: %q vs %q", a.Fingerprint, b.Fingerprint)
	}
	if a.Target == b.Target {
		t.Fatal("test inputs should have distinct targets")
	}
}

func TestZeroSeenTimesOmittedFromJSON(t *testing.T) {
	f := Finding{ID: "x", Title: "x", Timestamp: time.Now().UTC()}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "first_seen") || strings.Contains(string(b), "last_seen") {
		t.Errorf("zero seen times must be omitted: %s", b)
	}
}

func TestVerificationStatusNormalizationAndValidation(t *testing.T) {
	cases := map[string]string{
		"NOT_APPLICABLE": "not_applicable",
		"not applicable": "not_applicable",
		"not-applicable": "not_applicable",
		"Not Vulnerable": "not vulnerable",
		"inconclusive":   "inconclusive",
		"  VERIFIED  ":   "verified",
		"not_applicable": "not_applicable",
	}
	for in, want := range cases {
		if got := NormalizeStatus(in); got != want {
			t.Errorf("NormalizeStatus(%q) = %q, want %q", in, got, want)
		}
		if !ValidStatus(in) {
			t.Errorf("ValidStatus(%q) = false, want true", in)
		}
	}
	if ValidStatus("bogus") {
		t.Error("ValidStatus(bogus) = true")
	}
	f := NewFinding("m", CategoryAssessment, SeverityInfo, "example.com", "Title", "desc").
		WithStatus("NOT_APPLICABLE")
	if f.Status != "not_applicable" {
		t.Errorf("WithStatus status = %q", f.Status)
	}
	raw := Finding{Title: "t", Target: "example.com", Status: "Not-Applicable"}
	if got := raw.Canonicalize().Status; got != "not_applicable" {
		t.Errorf("Canonicalize status = %q", got)
	}
}
