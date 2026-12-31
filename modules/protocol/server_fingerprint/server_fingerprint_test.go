package server_fingerprint

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

type fpExchanger struct {
	*testutil.MockQuerier
	seen []*dns.Msg
}

func (f *fpExchanger) ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error) {
	f.seen = append(f.seen, msg.Copy())
	q := msg.Question[0]
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.RecursionAvailable = true
	if q.Qclass == dns.ClassCHAOS {
		switch q.Name {
		case "version.bind.":
			resp.Answer = append(resp.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS}, Txt: []string{"NSD 4.9"}})
		case "hostname.bind.":
			resp.Answer = append(resp.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS}, Txt: []string{"ns1.example.com"}})
		default:
			resp.Rcode = dns.RcodeNameError
		}
		return resp, nil
	}
	if network == "tcp" {
		resp.Answer = append(resp.Answer, testutil.A(q.Name, "203.0.113.10", 60))
		return resp, nil
	}
	if opt := msg.IsEdns0(); opt != nil {
		if opt.Version() == 1 {
			resp.Rcode = dns.RcodeBadVers
			return resp, nil
		}
		ropt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		ropt.SetUDPSize(1232)
		ropt.Option = append(ropt.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: hex.EncodeToString([]byte("ns1"))})
		resp.Extra = append(resp.Extra, ropt)
		return resp, nil
	}
	return testutil.Reply(msg, testutil.A(q.Name, "203.0.113.10", 60)), nil
}

func TestServerFingerprintExtractsIdentity(t *testing.T) {
	fe := &fpExchanger{MockQuerier: &testutil.MockQuerier{}}
	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.1/32"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: fe, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"resolver": "127.0.0.1:5353"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	results, _ := res.Data["results"].([]map[string]any)
	if len(results) != 1 {
		t.Fatalf("results = %+v", res.Data["results"])
	}
	r := results[0]
	if r["version"] != "NSD 4.9" || r["hostname"] != "ns1.example.com" || r["nsid"] != "ns1" {
		t.Errorf("fingerprint = %+v", r)
	}
	if r["edns_version1_rcode"] != "BADVERS" {
		t.Errorf("edns_version1_rcode = %v, want BADVERS", r["edns_version1_rcode"])
	}
	if r["tcp_ok"] != true {
		t.Errorf("tcp_ok = %v, want true", r["tcp_ok"])
	}
	foundLow := false
	foundSummary := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "identity disclosed") && f.Severity == models.SeverityLow {
			foundLow = true
		}
		if f.Title == "Nameserver fingerprint collected" {
			foundSummary = true
		}
	}
	if !foundLow || !foundSummary {
		t.Errorf("findings = %+v, want summary and low identity disclosure", res.Findings)
	}
}

func TestServerFingerprintRequiresScope(t *testing.T) {
	fe := &fpExchanger{MockQuerier: &testutil.MockQuerier{}}
	g, _ := scope.New([]string{"allowed.example"}, nil, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: fe, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{}); err == nil {
		t.Fatal("expected scope error")
	}
}
