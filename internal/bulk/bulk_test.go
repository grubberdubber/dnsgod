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
