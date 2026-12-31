package bulk

import (
	"context"
	"testing"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
)

func TestResolveCollectsTypesAndDeduplicatesHosts(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"a.example.com|A":  {testutil.A("a.example.com", "203.0.113.5", 300)},
		"a.example.com|MX": {testutil.MX("a.example.com", "mail.example.com", 10, 300)},
		"b.example.com|A":  {testutil.A("b.example.com", "203.0.113.6", 300)},
	})}
	rs := Resolve(context.Background(), mock, []string{"a.example.com", "A.EXAMPLE.COM.", "b.example.com", ""}, []uint16{dns.TypeA, dns.TypeMX}, 4)
	if len(rs) != 2 {
		t.Fatalf("results = %+v, want 2", rs)
	}
	if rs[0].Host != "a.example.com" || len(rs[0].Records["A"]) != 1 || rs[0].Records["MX"][0] != "mail.example.com" {
		t.Errorf("a result = %+v", rs[0])
	}
	if rs[1].Host != "b.example.com" || rs[1].Records["A"][0] != "203.0.113.6" {
		t.Errorf("b result = %+v", rs[1])
	}
}

func TestParseTypes(t *testing.T) {
	ts, err := ParseTypes("a, aaaa,mx,unknown")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ts) != 3 {
		t.Errorf("types = %v, want 3", ts)
	}
	if _, err := ParseTypes("nope"); err == nil {
		t.Error("expected error for unknown type")
	}
}

func TestResolveDetectsCDN(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"cdn.example.com|CNAME": {testutil.CNAME("cdn.example.com", "d111.cloudfront.net", 300)},
	})}
	rs := Resolve(context.Background(), mock, []string{"cdn.example.com"}, []uint16{dns.TypeCNAME}, 2)
	if len(rs) != 1 || rs[0].CDN != "AWS CloudFront" {
		t.Errorf("cdn result = %+v", rs)
	}
}

func TestDetectAndFilterWildcards(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"wild.example.com|A": {testutil.A("wild.example.com", "203.0.113.7", 60)},
		"real.example.com|A": {testutil.A("real.example.com", "203.0.113.8", 60)},
	})}
	// StaticHandler matches by exact name, so emulate wildcard with a custom handler.
	wcMock := wildcardMock{base: mock}
	wc := DetectWildcards(context.Background(), wcMock, []string{"example.com"}, []uint16{dns.TypeA}, 2)
	if !wc["example.com"]["A"]["203.0.113.7"] {
		t.Fatalf("wildcard not detected: %+v", wc)
	}
	rs := Resolve(context.Background(), mock, []string{"wild.example.com", "real.example.com"}, []uint16{dns.TypeA}, 2)
	n, filtered := FilterWildcards(rs, wc, []string{"example.com"})
	if n != 1 {
		t.Errorf("removed = %d, want 1", n)
	}
	if len(filtered[0].Records["A"]) != 0 || len(filtered[1].Records["A"]) != 1 {
		t.Errorf("filtered = %+v", filtered)
	}
}

type wildcardMock struct{ base *testutil.MockQuerier }

func (w wildcardMock) Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	if len(name) > 0 && name[0:len("dnsgod-wc-")] == "dnsgod-wc-" {
		return []dns.RR{testutil.A(name, "203.0.113.7", 60)}, nil
	}
	return w.base.Query(ctx, name, qtype)
}
