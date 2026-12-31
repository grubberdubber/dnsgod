package active

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func runWithRecords(t *testing.T, scopeDomains []string, records map[string][]dns.RR) (models.Result, error) {
	t.Helper()
	guard, err := scope.New(scopeDomains, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(records)}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: guard, Log: zerolog.Nop()})
	return New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{Timeout: time.Second})
}

func hasTitle(res models.Result, substr string) bool {
	for _, f := range res.Findings {
		if strings.Contains(f.Title, substr) {
			return true
		}
	}
	return false
}

func testRecords() map[string][]dns.RR {
	caa := &dns.CAA{
		Hdr:   dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300},
		Flag:  0,
		Tag:   "issue",
		Value: "letsencrypt.org",
	}
	return map[string][]dns.RR{
		"example.com|A":                      {testutil.A("example.com", "93.184.216.34", 300), testutil.A("example.com", "10.0.0.5", 300)},
		"example.com|NS":                     {testutil.NS("example.com", "ns1.example.com", 300)},
		"example.com|MX":                     {testutil.MX("example.com", "mail.example.com", 10, 300)},
		"example.com|TXT":                    {testutil.TXT("example.com", 300, "v=spf1 +all")},
		"example.com|SOA":                    {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
		"example.com|CAA":                    {caa},
		"_dmarc.example.com|TXT":             {testutil.TXT("_dmarc.example.com", 300, "v=DMARC1; p=none; rua=mailto:dmarc@example.com")},
		"default._domainkey.example.com|TXT": {testutil.TXT("default._domainkey.example.com", 300, "v=DKIM1; p=")},
		"google._domainkey.example.com|TXT":  {testutil.TXT("google._domainkey.example.com", 300, "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A")},
	}
}

func TestActiveFindsMisconfigurations(t *testing.T) {
	res, err := runWithRecords(t, []string{"example.com"}, testRecords())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !hasTitle(res, "Permissive SPF policy (+all)") {
		t.Error("expected permissive SPF finding")
	}
	if !hasTitle(res, "DMARC policy is none (monitor only)") {
		t.Error("expected DMARC p=none finding")
	}
	if !hasTitle(res, "Private IP address exposed") {
		t.Error("expected private IP exposure finding")
	}
	if hasTitle(res, "SPF record missing") || hasTitle(res, "CAA record missing") || hasTitle(res, "DMARC record missing") {
		t.Errorf("unexpected missing-record findings: %+v", res.Findings)
	}
	if hasTitle(res, "DKIM selector found: default") {
		t.Error("empty/revoked DKIM key (p=) must not be reported")
	}
	if !hasTitle(res, "DKIM selector found: google") {
		t.Error("expected google DKIM selector to be reported")
	}
	for _, f := range res.Findings {
		if f.Severity == models.SeverityHigh && !strings.Contains(f.Title, "+all") {
			t.Errorf("unexpected high finding: %s", f.Title)
		}
		if len(f.Evidence) == 0 {
			t.Errorf("finding %q has no evidence", f.Title)
		}
	}
}

func TestActiveMissingRecords(t *testing.T) {
	res, err := runWithRecords(t, []string{"example.com"}, map[string][]dns.RR{
		"example.com|A": {testutil.A("example.com", "93.184.216.34", 300)},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, want := range []string{"SPF record missing", "DMARC record missing", "CAA record missing", "No NS records returned"} {
		if !hasTitle(res, want) {
			t.Errorf("expected finding %q, got %+v", want, res.Findings)
		}
	}
}

func TestActiveScopeRejection(t *testing.T) {
	_, err := runWithRecords(t, []string{"other.com"}, testRecords())
	if err == nil {
		t.Fatal("expected scope error")
	}
}

func TestActiveRequiresDomain(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: guard, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{}, models.Options{}); err == nil {
		t.Fatal("expected error for empty domain")
	}
}

func TestActiveSPFMissingLoweredByEnforcingDMARC(t *testing.T) {
	records := testRecords()
	delete(records, "example.com|TXT")
	records["_dmarc.example.com|TXT"] = []dns.RR{testutil.TXT("_dmarc.example.com", 300, "v=DMARC1; p=reject; sp=reject")}
	res, err := runWithRecords(t, []string{"example.com"}, records)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, f := range res.Findings {
		if f.Title != "SPF record missing" {
			continue
		}
		if f.Severity != models.SeverityLow || f.EffectiveClassification() != models.ClassificationRecommendation {
			t.Errorf("SPF finding = %s/%s, want low/recommendation", f.Severity, f.EffectiveClassification())
		}
		return
	}
	t.Fatalf("SPF finding missing: %+v", res.Findings)
}

func TestActiveDKIMFindingUsesSelectorAsset(t *testing.T) {
	records := testRecords()
	records["google._domainkey.example.com|TXT"] = []dns.RR{
		testutil.TXT("google._domainkey.example.com", 300, "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"),
	}
	res, err := runWithRecords(t, []string{"example.com"}, records)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, f := range res.Findings {
		if f.Title == "DKIM selector found: google" {
			if f.AffectedAsset != "google._domainkey.example.com" {
				t.Errorf("DKIM affected asset = %q, want selector host", f.AffectedAsset)
			}
			if f.EffectiveClassification() != models.ClassificationInventory {
				t.Errorf("DKIM classification = %s, want inventory", f.EffectiveClassification())
			}
			return
		}
	}
	t.Fatalf("DKIM finding missing: %+v", res.Findings)
}
