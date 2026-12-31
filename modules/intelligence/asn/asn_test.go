package asn

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func runASN(t *testing.T, originTXT string) models.Result {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|A":                          {testutil.A("example.com", "93.184.216.34", 300)},
		"34.216.184.93.origin.asn.cymru.com|TXT": {testutil.TXT("34.216.184.93.origin.asn.cymru.com", 300, originTXT)},
		"AS13335.asn.cymru.com|TXT":              {testutil.TXT("AS13335.asn.cymru.com", 300, "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US")},
	})}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func TestASNValidMapping(t *testing.T) {
	res := runASN(t, "13335 | 93.184.216.0/24 | US | arin | 2010-07-14")
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", res.Findings)
	}
	f := res.Findings[0]
	if !strings.Contains(f.Title, "AS13335") {
		t.Errorf("title = %q", f.Title)
	}
	if f.AffectedAsset != "93.184.216.0/24" || f.AssetType != "infrastructure" || f.RecordType != "TXT" {
		t.Errorf("asset fields = %q / %q / %q", f.AffectedAsset, f.AssetType, f.RecordType)
	}
	if f.EffectiveClassification() != models.ClassificationInventory {
		t.Errorf("classification = %s, want inventory", f.EffectiveClassification())
	}
	if f.Occurrences != 1 {
		t.Errorf("occurrences = %d, want 1", f.Occurrences)
	}
}

func TestASNGroupsAddressesByASNAndPrefix(t *testing.T) {
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|A": {
			testutil.A("example.com", "203.0.113.10", 300),
			testutil.A("example.com", "203.0.113.11", 300),
			testutil.A("example.com", "203.0.113.12", 300),
		},
		"10.113.0.203.origin.asn.cymru.com|TXT": {testutil.TXT("10.113.0.203.origin.asn.cymru.com", 300, "60068 | 203.0.113.0/24 | GB | ripencc | 2006-09-07")},
		"11.113.0.203.origin.asn.cymru.com|TXT": {testutil.TXT("11.113.0.203.origin.asn.cymru.com", 300, "60068 | 203.0.113.0/24 | GB | ripencc | 2006-09-07")},
		"12.113.0.203.origin.asn.cymru.com|TXT": {testutil.TXT("12.113.0.203.origin.asn.cymru.com", 300, "60068 | 203.0.113.0/24 | GB | ripencc | 2006-09-07")},
		"AS60068.asn.cymru.com|TXT":             {testutil.TXT("AS60068.asn.cymru.com", 300, "60068 | GB | ripencc | 2006-09-07 | CDN77 - Datacamp Limited, GB")},
	})}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d (%+v), want one grouped finding", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Occurrences != 3 {
		t.Errorf("occurrences = %d, want 3", f.Occurrences)
	}
	if len(f.Evidence) != 3 {
		t.Errorf("evidence entries = %d, want 3", len(f.Evidence))
	}
	for _, ip := range []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"} {
		if !strings.Contains(f.Description, ip) {
			t.Errorf("description missing %s: %s", ip, f.Description)
		}
	}
	if f.AffectedAsset != "203.0.113.0/24" {
		t.Errorf("affected asset = %q, want prefix", f.AffectedAsset)
	}
}

func TestASNRejectsOutOfRangeAndMalformed(t *testing.T) {
	for _, raw := range []string{
		"2269131312312312 | 93.184.216.0/24 | US | arin | 2010-07-14",
		"AS13335 | 93.184.216.0/24 | US | arin | 2010-07-14",
		"0 | 93.184.216.0/24 | US | arin | 2010-07-14",
		"13335 | not-a-prefix | US | arin | 2010-07-14",
		"garbage",
	} {
		res := runASN(t, raw)
		if len(res.Findings) != 0 {
			t.Errorf("raw %q: findings = %+v, want none", raw, res.Findings)
		}
		invalid, _ := res.Data["invalid_entries"].([]map[string]any)
		if len(invalid) != 1 {
			t.Errorf("raw %q: invalid_entries = %v, want 1", raw, res.Data["invalid_entries"])
			continue
		}
		if invalid[0]["raw"] != raw {
			t.Errorf("raw evidence not preserved: %v", invalid[0])
		}
	}
}
