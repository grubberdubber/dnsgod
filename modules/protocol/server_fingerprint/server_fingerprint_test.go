package server_fingerprint

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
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

type realExchanger struct {
	*testutil.MockQuerier
	client *dns.Client
}

func (r *realExchanger) ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error) {
	c := r.client
	if c == nil {
		c = &dns.Client{Timeout: time.Second}
	}
	c.Net = network
	resp, _, err := c.ExchangeContext(ctx, msg, server)
	return resp, err
}

func TestServerFingerprintRealUDPServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		pc.Close()
		t.Fatalf("listen tcp: %v", err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			return
		}
		q := r.Question[0]
		resp := new(dns.Msg)
		resp.SetReply(r)
		if q.Qclass == dns.ClassCHAOS && q.Qtype == dns.TypeTXT {
			val := ""
			switch strings.ToLower(q.Name) {
			case "version.bind.":
				val = "BIND 9.18"
			case "hostname.bind.":
				val = "ns1.example.com"
			case "id.server.":
				val = "POP1"
			}
			if val != "" {
				resp.Answer = append(resp.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS}, Txt: []string{val}})
				_ = w.WriteMsg(resp)
				return
			}
		}
		if opt := r.IsEdns0(); opt != nil && opt.Version() == 1 {
			resp.SetEdns0(1232, false)
			resp.Rcode = dns.RcodeBadVers
			_ = w.WriteMsg(resp)
			return
		}
		if opt := r.IsEdns0(); opt != nil && len(opt.Option) > 0 {
			ropt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
			ropt.SetUDPSize(1232)
			ropt.Option = append(ropt.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: hex.EncodeToString([]byte("noden1"))})
			resp.Extra = append(resp.Extra, ropt)
			resp.Answer = append(resp.Answer, testutil.A(q.Name, "203.0.113.10", 60))
			_ = w.WriteMsg(resp)
			return
		}
		resp.Answer = append(resp.Answer, testutil.A(q.Name, "203.0.113.10", 60))
		_ = w.WriteMsg(resp)
	})
	udpSrv := &dns.Server{PacketConn: pc, Net: "udp", Handler: handler}
	tcpSrv := &dns.Server{Listener: ln, Net: "tcp", Handler: handler}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	defer udpSrv.Shutdown()
	defer tcpSrv.Shutdown()

	ex := &realExchanger{MockQuerier: &testutil.MockQuerier{}, client: &dns.Client{Timeout: time.Second}}
	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.1/32"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: ex, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"resolver": fmt.Sprintf("127.0.0.1:%d", port)},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	results, _ := res.Data["results"].([]map[string]any)
	if len(results) != 1 {
		t.Fatalf("results = %+v", res.Data["results"])
	}
	r := results[0]
	if r["version"] != "BIND 9.18" || r["hostname"] != "ns1.example.com" || r["server_id"] != "POP1" || r["nsid"] != "noden1" {
		t.Errorf("fingerprint = %+v", r)
	}
	if r["edns_version1_rcode"] != "BADVERS" || r["udp_ok"] != true || r["tcp_ok"] != true {
		t.Errorf("transport = %+v", r)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "identity disclosed") && f.Severity == models.SeverityLow {
			found = true
		}
	}
	if !found {
		t.Errorf("expected Low identity disclosure finding, got %+v", res.Findings)
	}
}
