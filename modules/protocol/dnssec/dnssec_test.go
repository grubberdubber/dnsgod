package dnssec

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

func testCtx(t *testing.T, m *testutil.MockQuerier) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: m, Guard: g, Log: zerolog.Nop()})
}

func TestDNSSECInsecureDelegationIsLow(t *testing.T) {
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "AAAA",
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY": {key},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "broken DNSSEC chain") || strings.Contains(f.Title, "broken chain") {
			t.Errorf("missing DS must not be reported as a broken chain: %q", f.Title)
		}
		if strings.Contains(f.Title, "Insecure delegation") {
			found = true
			if f.Severity != models.SeverityLow {
				t.Errorf("insecure delegation severity = %s, want low", f.Severity)
			}
			if f.Status != "observed" || f.Confidence != models.ConfidenceHigh {
				t.Errorf("insecure delegation status/confidence = %s/%s", f.Status, f.Confidence)
			}
		}
	}
	if !found {
		t.Errorf("expected insecure delegation finding, got %+v", res.Findings)
	}
}

func TestDNSSECUnsignedZoneIsRecommendation(t *testing.T) {
	mock := &testutil.MockQuerier{}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, f := range res.Findings {
		if f.Title != "DNSSEC signing not enabled (unsigned zone)" {
			continue
		}
		if f.Severity != models.SeverityInfo {
			t.Errorf("unsigned severity = %s, want info", f.Severity)
		}
		if f.EffectiveClassification() != models.ClassificationRecommendation {
			t.Errorf("unsigned classification = %s, want recommendation", f.EffectiveClassification())
		}
		if f.AssetType != "domain" || f.AffectedAsset != "example.com" {
			t.Errorf("asset = %q / %q", f.AffectedAsset, f.AssetType)
		}
		return
	}
	t.Fatalf("unsigned finding missing: %+v", res.Findings)
}

func TestDNSSECExcessiveNSEC3Iterations(t *testing.T) {
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "AAAA",
	}
	param := &dns.NSEC3PARAM{
		Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNSEC3PARAM, Class: dns.ClassINET, Ttl: 300},
		Hash:       1,
		Flags:      0,
		Iterations: 150,
		SaltLength: 4,
		Salt:       "A1B2C3D4",
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY":     {key},
		"example.com|NSEC3PARAM": {param},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "NSEC3") {
			found = true
			if f.Severity != models.SeverityMedium {
				t.Errorf("NSEC3 finding severity = %s, want medium", f.Severity)
			}
		}
	}
	if !found {
		t.Errorf("expected NSEC3 finding, got %+v", res.Findings)
	}
	if it, _ := res.Data["nsec3_max_iterations"].(int); it != 150 {
		t.Errorf("nsec3_max_iterations = %v, want 150", res.Data["nsec3_max_iterations"])
	}
}

func dnssecECDSABaseKey() *dns.DNSKEY {
	return &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "AAAA",
	}
}

func hasDNSFinding(res models.Result, titleSub string, sev models.Severity) bool {
	for _, f := range res.Findings {
		if strings.Contains(f.Title, titleSub) && f.Severity == sev {
			return true
		}
	}
	return false
}

func TestDNSSECDSMatchAndMismatch(t *testing.T) {
	key := dnssecECDSABaseKey()
	ds := key.ToDS(dns.SHA256)
	if ds == nil {
		t.Fatal("ToDS returned nil")
	}
	match := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY": {key},
		"example.com|DS":     {ds},
	})}
	res, err := New().Run(testCtx(t, match), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run match: %v", err)
	}
	if hasDNSFinding(res, "does not match", models.SeverityHigh) || hasDNSFinding(res, "Orphaned DS", models.SeverityHigh) {
		t.Errorf("matching DS must not produce High chain findings: %+v", res.Findings)
	}
	bad := *ds
	bad.Digest = "0000" + bad.Digest[4:]
	mismatch := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY": {key},
		"example.com|DS":     {&bad},
	})}
	res, err = New().Run(testCtx(t, mismatch), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run mismatch: %v", err)
	}
	if !hasDNSFinding(res, "does not match any published DNSKEY", models.SeverityHigh) {
		t.Errorf("expected High DS mismatch, got %+v", res.Findings)
	}
}

func TestDNSSECOrphanDS(t *testing.T) {
	key := dnssecECDSABaseKey()
	ds := key.ToDS(dns.SHA256)
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DS": {ds},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasDNSFinding(res, "Orphaned DS record", models.SeverityHigh) {
		t.Errorf("expected High orphan DS finding, got %+v", res.Findings)
	}
}

func TestDNSSECSignatureWindowsAndWeakAlgorithm(t *testing.T) {
	key := dnssecECDSABaseKey()
	now := uint32(time.Now().Unix())
	sig := func(exp, inc uint32, covered uint16) *dns.RRSIG {
		return &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
			TypeCovered: covered, Algorithm: dns.ECDSAP256SHA256, Labels: 2, OrigTtl: 300,
			Expiration: exp, Inception: inc, KeyTag: key.KeyTag(), SignerName: "example.com.", Signature: "AAAA",
		}
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY": {key},
		"example.com|A": {
			testutil.A("example.com", "203.0.113.10", 300),
			sig(now-60, now-3600, dns.TypeA),
			sig(now+3600, now+60, dns.TypeA),
		},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasDNSFinding(res, "Expired RRSIG signature", models.SeverityHigh) {
		t.Errorf("missing expired signature finding: %+v", res.Findings)
	}
	if !hasDNSFinding(res, "Premature RRSIG signature", models.SeverityMedium) {
		t.Errorf("missing premature signature finding: %+v", res.Findings)
	}

	weakKey := dnssecECDSABaseKey()
	weakKey.Algorithm = dns.RSASHA1
	mock = &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY": {weakKey},
	})}
	res, err = New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run weak: %v", err)
	}
	if !hasDNSFinding(res, "Weak DNSSEC algorithm", models.SeverityMedium) {
		t.Errorf("expected Medium weak algorithm finding, got %+v", res.Findings)
	}
}
