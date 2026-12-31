package mail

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

func testCtx(t *testing.T, m *testutil.MockQuerier) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: m, Guard: g, Log: zerolog.Nop()})
}

func hasTitle(rs models.Result, title string) bool {
	for _, f := range rs.Findings {
		if f.Title == title {
			return true
		}
	}
	return false
}

func TestMailFullRecordSet(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|MX":                     {testutil.MX("example.com", "mail.example.com", 10, 300)},
		"mail.example.com|A":                 {testutil.A("mail.example.com", "203.0.113.25", 300)},
		"example.com|TXT":                    {testutil.TXT("example.com", 300, "v=spf1 include:_spf.example.com ~all")},
		"_dmarc.example.com|TXT":             {testutil.TXT("_dmarc.example.com", 300, "v=DMARC1; p=none; rua=mailto:d@example.com")},
		"default._domainkey.example.com|TXT": {testutil.TXT("default._domainkey.example.com", 300, "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A")},
		"_mta-sts.example.com|TXT":           {testutil.TXT("_mta-sts.example.com", 300, "v=STSv1; id=20260101")},
		"_smtp._tls.example.com|TXT":         {testutil.TXT("_smtp._tls.example.com", 300, "v=TLSRPTv1; rua=mailto:tls@example.com")},
		"default._bimi.example.com|TXT":      {testutil.TXT("default._bimi.example.com", 300, "v=BIMI1; l=https://example.com/logo.svg")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, w := range []string{
		"SPF softfail (~all)",
		"DMARC policy is none (monitor only)",
		"DKIM selector found: default",
		"MTA-STS configured",
		"MTA-STS TXT published but policy host does not resolve",
		"TLS-RPT configured",
		"BIMI record published",
	} {
		if !hasTitle(res, w) {
			t.Errorf("missing finding %q; got %+v", w, res.Findings)
		}
	}
	if hasTitle(res, "SPF record missing") || hasTitle(res, "DMARC record missing") {
		t.Errorf("unexpected missing-record findings")
	}
	if n, _ := res.Data["spf_lookups"].(int); n != 1 {
		t.Errorf("spf_lookups = %v, want 1", res.Data["spf_lookups"])
	}
	if got, _ := res.Data["dmarc"].(string); !strings.Contains(got, "p=none") {
		t.Errorf("dmarc = %q", got)
	}
}

func TestMailWeakPosture(t *testing.T) {
	includes := strings.TrimSpace(strings.Repeat("include:p.example.com ", 11))
	spf := "v=spf1 " + includes + " +all"
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|MX":  {testutil.MX("example.com", "ghost.example.com", 10, 300)},
		"example.com|TXT": {testutil.TXT("example.com", 300, spf)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, w := range []string{
		"SPF allows all senders (+all)",
		"SPF exceeds the 10 DNS lookup limit",
		"DMARC record missing",
		"MX host does not resolve",
		"MTA-STS not configured",
	} {
		if !hasTitle(res, w) {
			t.Errorf("missing finding %q; got %+v", w, res.Findings)
		}
	}
	if n, _ := res.Data["spf_lookups"].(int); n != 11 {
		t.Errorf("spf_lookups = %v, want 11", res.Data["spf_lookups"])
	}
}

func TestSPFHelpers(t *testing.T) {
	cases := []struct {
		record  string
		lookups int
		qual    string
	}{
		{"v=spf1 -all", 0, "-"},
		{"v=spf1 ip4:192.0.2.0/24 ~all", 0, "~"},
		{"v=spf1 include:a.com include:b.com mx ptr exists:%{i}.x.com +all", 5, "+"},
		{"v=spf1 a mx/24 redirect=_spf.example.com", 3, ""},
		{"v=spf1 ?all", 0, "?"},
	}
	for _, c := range cases {
		if got := spfLookupCount(c.record); got != c.lookups {
			t.Errorf("spfLookupCount(%q) = %d, want %d", c.record, got, c.lookups)
		}
		if got := spfAllQualifier(c.record); got != c.qual {
			t.Errorf("spfAllQualifier(%q) = %q, want %q", c.record, got, c.qual)
		}
	}
}

func TestMailNullMX(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|MX": {testutil.MX("example.com", ".", 0, 300)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "Null MX declared") {
		t.Errorf("expected Null MX finding, got %+v", res.Findings)
	}
}

func TestMailSPFMissingLoweredByEnforcingDMARC(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|MX":         {testutil.MX("example.com", "mail.example.com", 10, 300)},
		"example.com|TXT":        {testutil.TXT("example.com", 300, "google-site-verification=abc")},
		"_dmarc.example.com|TXT": {testutil.TXT("_dmarc.example.com", 300, "v=DMARC1; p=reject; sp=reject")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, f := range res.Findings {
		if f.Title != "SPF record missing" {
			continue
		}
		if f.Severity != models.SeverityLow {
			t.Errorf("SPF severity with p=reject/sp=reject = %s, want low", f.Severity)
		}
		if f.EffectiveClassification() != models.ClassificationRecommendation {
			t.Errorf("SPF classification = %s, want recommendation", f.EffectiveClassification())
		}
		if !strings.Contains(f.Description, "DMARC") {
			t.Errorf("SPF description must explain DMARC context: %q", f.Description)
		}
		return
	}
	t.Fatalf("SPF finding missing: %+v", res.Findings)
}

func TestMailSPFMissingStaysMediumWhenSubdomainDMARCUnaffected(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|MX":         {testutil.MX("example.com", "mail.example.com", 10, 300)},
		"example.com|TXT":        {testutil.TXT("example.com", 300, "google-site-verification=abc")},
		"_dmarc.example.com|TXT": {testutil.TXT("_dmarc.example.com", 300, "v=DMARC1; p=reject; sp=none")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, f := range res.Findings {
		if f.Title == "SPF record missing" {
			if f.Severity != models.SeverityMedium {
				t.Errorf("SPF severity with sp=none = %s, want medium", f.Severity)
			}
			return
		}
	}
	t.Fatalf("SPF finding missing: %+v", res.Findings)
}

func TestMailSPFNoAllMechanism(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|MX":  {testutil.MX("example.com", "mail.example.com", 10, 300)},
		"example.com|TXT": {testutil.TXT("example.com", 300, "v=spf1 include:_spf.example.com")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "SPF record has no all mechanism") {
		t.Errorf("expected missing all finding, got %+v", res.Findings)
	}
}

func TestMailSPFRedirectSkipsNoAll(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|TXT": {testutil.TXT("example.com", 300, "v=spf1 redirect=_spf.example.com")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if hasTitle(res, "SPF record has no all mechanism") {
		t.Errorf("redirect SPF must not trigger no-all finding, got %+v", res.Findings)
	}
}
