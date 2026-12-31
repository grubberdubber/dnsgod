package dnsmod

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

type transportFake struct {
	udpTruncationCalls int
	tcpCalls           int
}

func (f *transportFake) Query(_ context.Context, name string, qtype uint16) ([]dns.RR, error) {
	return nil, nil
}

func (f *transportFake) Exchange(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	resp := new(dns.Msg)
	resp.SetReply(msg)
	if len(msg.Question) > 0 && msg.Question[0].Qclass == dns.ClassCHAOS {
		return resp, nil
	}
	resp.SetEdns0(1232, false)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   []byte{203, 0, 113, 9},
	})
	return resp, nil
}

func (f *transportFake) ExchangeUDP(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	f.udpTruncationCalls++
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.Truncated = true
	return resp, nil
}

func (f *transportFake) ExchangeTCP(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	f.tcpCalls++
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.Answer = append(resp.Answer, &dns.TXT{
		Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{"chunk"},
	})
	return resp, nil
}

func TestTruncationProbeUsesRawUDPAndTCPFollowup(t *testing.T) {
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	fake := &transportFake{}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: fake, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if fake.udpTruncationCalls != 1 {
		t.Errorf("raw UDP truncation probes = %d, want 1", fake.udpTruncationCalls)
	}
	if got, _ := res.Data["truncated_512"].(bool); !got {
		t.Errorf("truncated_512 = %v, want true", res.Data["truncated_512"])
	}
	if got, _ := res.Data["truncated_512_tcp_ok"].(bool); !got {
		t.Errorf("truncated_512_tcp_ok = %v, want true", res.Data["truncated_512_tcp_ok"])
	}
	var found bool
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "truncation") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected truncation finding, got %+v", res.Findings)
	}
}
