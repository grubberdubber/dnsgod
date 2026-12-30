package engine

import (
	"net"
	"strings"

	"github.com/grubberdubber/dnsgod/pkg/models"
)

// FindingFingerprint returns a canonical key used to group equivalent
// findings across modules. The normalized title and affected asset identify a
// finding; module provenance, evidence and occurrences are merged into it.
func FindingFingerprint(f models.Finding) string {
	asset := f.AffectedAsset
	if asset == "" {
		asset = f.Target
	}
	return strings.ToLower(strings.TrimSpace(f.Title)) + "|" +
		strings.ToLower(strings.TrimSpace(asset))
}

// DeduplicateFindings merges findings with the same fingerprint. The first
// occurrence keeps its position; evidence, references and tags are combined
// without duplicates; occurrences are summed; the highest severity and
// confidence win; status prefers the strongest verification state.
func DeduplicateFindings(in []models.Finding) []models.Finding {
	if len(in) == 0 {
		return in
	}
	index := make(map[string]int, len(in))
	out := make([]models.Finding, 0, len(in))
	for _, f := range in {
		if f.Occurrences <= 0 {
			f.Occurrences = 1
		}
		if f.AffectedAsset == "" {
			f.AffectedAsset = f.Target
		}
		if f.AssetType == "" {
			if net.ParseIP(f.AffectedAsset) != nil {
				f.AssetType = "ip"
			} else {
				f.AssetType = "domain"
			}
		}
		if len(f.Sources) == 0 && f.Module != "" {
			f.Sources = []string{f.Module}
		}
		key := FindingFingerprint(f)
		pos, seen := index[key]
		if !seen {
			index[key] = len(out)
			out = append(out, f)
			continue
		}
		cur := &out[pos]
		cur.Occurrences += f.Occurrences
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
	}
	return out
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
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "verified":
		return 5
	case "potential":
		return 4
	case "observed":
		return 3
	case "inconclusive":
		return 2
	case "not vulnerable":
		return 1
	default:
		return 0
	}
}

func strongerStatus(a, b string) string {
	if statusRank(b) > statusRank(a) {
		return b
	}
	return a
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
