package utilities

import (
	"testing"
	"time"

	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestResultNormalizesFindingAssets(t *testing.T) {
	now := time.Now()
	res := Result("test.module", models.Target{Domain: "example.com"}, now, []models.Finding{
		models.NewFinding("test.module", models.CategoryAssessment, models.SeverityLow, "", "No target", "d"),
		models.NewFinding("test.module", models.CategoryAssessment, models.SeverityInfo, "203.0.113.7", "IP", "d"),
	}, nil)
	for _, f := range res.Findings {
		if f.AffectedAsset == "" {
			t.Errorf("finding %q has no affected asset", f.Title)
		}
		if f.AssetType == "" {
			t.Errorf("finding %q has no asset type", f.Title)
		}
		if len(f.Sources) != 1 || f.Sources[0] != "test.module" {
			t.Errorf("finding %q sources = %v", f.Title, f.Sources)
		}
	}
	if res.Findings[0].AffectedAsset != "example.com" || res.Findings[0].AssetType != "domain" {
		t.Errorf("fallback asset = %q / %q", res.Findings[0].AffectedAsset, res.Findings[0].AssetType)
	}
	if res.Findings[1].AssetType != "ip" {
		t.Errorf("ip asset type = %q, want ip", res.Findings[1].AssetType)
	}
}
