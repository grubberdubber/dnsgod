package engine

import (
	"strings"

	"github.com/grubberdubber/dnsgod/pkg/models"
)

// FindingFingerprint returns a canonical key used to group equivalent
// findings across modules. The normalized title and affected asset identify a
// finding; module provenance, evidence and occurrences are merged into it.
// Distinct affected assets (different IPs, nameservers or hostnames) always
// remain separate even when they share the scanned target zone.
func FindingFingerprint(f models.Finding) string {
	asset := f.AffectedAsset
	if asset == "" {
		asset = f.Target
	}
	return models.CanonicalFingerprint(f.Title, asset)
}

// DeduplicateFindings merges findings with the same fingerprint. The first
// occurrence keeps its position; evidence, references, tags, impact,
// remediation and reproduction are combined without duplicates; occurrences
// are summed; first/last seen span every observation; the highest severity and
// confidence win; status prefers the strongest verification state.
func DeduplicateFindings(in []models.Finding) []models.Finding {
	if len(in) == 0 {
		return in
	}
	index := make(map[string]int, len(in))
	out := make([]models.Finding, 0, len(in))
	for _, raw := range in {
		f := raw.Canonicalize()
		key := FindingFingerprint(f)
		pos, seen := index[key]
		if !seen {
			index[key] = len(out)
			out = append(out, f)
			continue
		}
		cur := &out[pos]
		cur.Occurrences += f.Occurrences
		if f.Timestamp.Before(cur.Timestamp) {
			cur.Timestamp = f.Timestamp
		}
		if cur.FirstSeen.IsZero() || (!f.FirstSeen.IsZero() && f.FirstSeen.Before(cur.FirstSeen)) {
			cur.FirstSeen = f.FirstSeen
		}
		if f.LastSeen.After(cur.LastSeen) {
			cur.LastSeen = f.LastSeen
		}
		if f.Module != "" {
			cur.Sources = appendUniqueStrings(cur.Sources, []string{f.Module})
		}
		cur.Sources = appendUniqueStrings(cur.Sources, f.Sources)
		if (cur.AssetType == "" || cur.AssetType == "domain") && f.AssetType != "" && f.AssetType != "domain" {
			cur.AssetType = f.AssetType
		}
		if cur.RecordType == "" {
			cur.RecordType = f.RecordType
		}
		if cur.Description == "" {
			cur.Description = f.Description
		}
		cur.Impact = mergeText(cur.Impact, f.Impact)
		cur.Reproduction = mergeText(cur.Reproduction, f.Reproduction)
		cur.Remediation = mergeText(cur.Remediation, f.Remediation)
		if classificationRank(f.Classification) > classificationRank(cur.Classification) {
			cur.Classification = f.Classification
		}
		if models.SeverityRank(f.Severity) > models.SeverityRank(cur.Severity) {
			cur.Severity = f.Severity
		}
		if confidenceRank(f.Confidence) > confidenceRank(cur.Confidence) {
			cur.Confidence = f.Confidence
		}
		cur.Status = strongerStatus(cur.Status, f.Status)
		cur.Evidence = appendUniqueEvidence(cur.Evidence, f.Evidence)
		cur.References = appendUniqueStrings(cur.References, f.References)
		cur.Tags = appendUniqueStrings(cur.Tags, f.Tags)
		cur.Fingerprint = key
	}
	return out
}

func mergeText(dst, src string) string {
	src = strings.TrimSpace(src)
	if src == "" {
		return dst
	}
	dst = strings.TrimSpace(dst)
	if dst == "" {
		return src
	}
	for _, part := range strings.Split(dst, "\n\n") {
		if strings.TrimSpace(part) == src {
			return dst
		}
	}
	return dst + "\n\n" + src
}

func classificationRank(c models.Classification) int {
	switch c {
	case models.ClassificationSecurity:
		return 4
	case models.ClassificationRecommendation:
		return 3
	case models.ClassificationObservation:
		return 2
	case models.ClassificationInventory:
		return 1
	default:
		return 0
	}
}

func confidenceRank(c models.Confidence) int {
	switch c {
	case models.ConfidenceHigh:
		return 3
	case models.ConfidenceMedium:
		return 2
	case models.ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func statusRank(s string) int {
	switch models.NormalizeStatus(s) {
	case "verified":
		return 6
	case "potential":
		return 5
	case "observed":
		return 4
	case "inconclusive":
		return 3
	case "not vulnerable":
		return 2
	case "not_applicable":
		return 1
	default:
		return 0
	}
}

func strongerStatus(a, b string) string {
	if statusRank(b) > statusRank(a) {
		return models.NormalizeStatus(b)
	}
	return models.NormalizeStatus(a)
}

func appendUniqueEvidence(dst, src []models.Evidence) []models.Evidence {
	seen := make(map[string]bool, len(dst))
	for _, e := range dst {
		seen[e.Query+"|"+e.Type+"|"+e.Response+"|"+e.Detail] = true
	}
	for _, e := range src {
		key := e.Query + "|" + e.Type + "|" + e.Response + "|" + e.Detail
		if seen[key] {
			continue
		}
		seen[key] = true
		dst = append(dst, e)
	}
	return dst
}

func appendUniqueStrings(dst, src []string) []string {
	seen := make(map[string]bool, len(dst))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range src {
		if seen[s] {
			continue
		}
		seen[s] = true
		dst = append(dst, s)
	}
	return dst
}
