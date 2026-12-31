package query

import (
	"context"
	"testing"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
)

func TestRunDigLikeAnswerAndFlags(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|A": {testutil.A("example.com", "203.0.113.10", 300)},
	})}
	res, err := Run(context.Background(), mock, "example.com", Options{QType: dns.TypeA})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Rcode != "NOERROR" || len(res.Answer) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Answer[0] != "example.com.\t300\tIN\tA\t203.0.113.10" {
		t.Errorf("answer = %q", res.Answer[0])
	}
}

func TestValidateUnsignedIsInsecure(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|A": {testutil.A("example.com", "203.0.113.10", 300)},
	})}
	res, err := Run(context.Background(), mock, "example.com", Options{QType: dns.TypeA, DNSSEC: true})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.DNSSEC == nil || res.DNSSEC.Status != "insecure" {
		t.Fatalf("dnssec = %+v, want insecure", res.DNSSEC)
	}
	if res.DNSSEC.AD {
		t.Errorf("AD must be false in mock")
	}
}

func TestValidateBogusWhenSignerMissingKey(t *testing.T) {
	a := testutil.A("example.com", "203.0.113.10", 300)
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: dns.TypeA,
		Algorithm:   dns.ECDSAP256SHA256,
		Labels:      2,
		OrigTtl:     300,
		Expiration:  4102444800,
		Inception:   1700000000,
		KeyTag:      1234,
		SignerName:  "example.com.",
		Signature:   "AAAA",
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|A":      {a, sig},
		"example.com|DNSKEY": {},
		"example.com|DS":     {},
	})}
	resp := new(dns.Msg)
	resp.Response = true
	resp.Answer = []dns.RR{a, sig}
	resp.Question = []dns.Question{{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
	resp.Id = 1
	v := Validate(context.Background(), mock, "example.com", dns.TypeA, resp)
	if v.Status != "bogus" {
		t.Errorf("status = %s (%s), want bogus", v.Status, v.Reason)
	}
}

func TestTraceChainShowsDelegationHops(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		".|NS":           {testutil.NS(".", "a.root-servers.net", 300)},
		"com.|NS":        {testutil.NS("com", "a.gtld-servers.net", 300)},
		"example.com|NS": {testutil.NS("example.com", "ns1.example.com", 300)},
		"example.com|DS": {&dns.DS{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDS, Class: dns.ClassINET}, KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: "AA"}},
	})}
	hops := TraceChain(context.Background(), mock, "example.com")
	if len(hops) != 3 {
		t.Fatalf("hops = %+v, want root, com, example.com", hops)
	}
	if hops[0].Zone != "." || len(hops[0].NS) != 1 {
		t.Errorf("root hop = %+v", hops[0])
	}
	if hops[2].Zone != "example.com" || len(hops[2].DS) != 1 {
		t.Errorf("leaf hop = %+v", hops[2])
	}
}
