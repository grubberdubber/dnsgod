// Package testutil provides local test doubles for the resolver layer.
package testutil

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// MockQuerier is an in-memory Querier for unit tests. It records every query
// and delegates response construction to Handler when set.
type MockQuerier struct {
	mu      sync.Mutex
	Queries []*dns.Msg
	Handler func(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)

	// Rcode is the default rcode when Handler is nil (default NXDOMAIN).
	Rcode int
}

// Exchange implements resolver.Querier.
func (m *MockQuerier) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	m.mu.Lock()
	cp := msg.Copy()
	m.Queries = append(m.Queries, cp)
	m.mu.Unlock()
	if m.Handler != nil {
		return m.Handler(ctx, msg)
	}
	resp := new(dns.Msg)
	resp.SetReply(msg)
	rcode := m.Rcode
	if rcode == 0 {
		rcode = dns.RcodeNameError
		resp.Rcode = rcode
	}
	return resp, nil
}

// Query implements resolver.Querier.
func (m *MockQuerier) Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = true
	resp, err := m.Exchange(ctx, msg)
	if err != nil {
		return nil, err
	}
	return resp.Answer, nil
}

// Seen returns a copy of the recorded queries.
func (m *MockQuerier) Seen() []*dns.Msg {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*dns.Msg(nil), m.Queries...)
}

// Count returns how many queries were recorded.
func (m *MockQuerier) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Queries)
}

// Reply builds a NOERROR reply carrying the given RRs.
func Reply(req *dns.Msg, rrs ...dns.RR) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	resp.Answer = append(resp.Answer, rrs...)
	return resp
}

// NXDomain builds an NXDOMAIN reply.
func NXDomain(req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Rcode = dns.RcodeNameError
	resp.RecursionAvailable = true
	return resp
}

// A builds an A record.
func A(name, ip string, ttl uint32) *dns.A {
	return &dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   parseIP(ip),
	}
}

// AAAA builds an AAAA record.
func AAAA(name, ip string, ttl uint32) *dns.AAAA {
	return &dns.AAAA{
		Hdr:  dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
		AAAA: parseIP(ip),
	}
}

// CNAME builds a CNAME record.
func CNAME(name, target string, ttl uint32) *dns.CNAME {
	return &dns.CNAME{
		Hdr:    dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
		Target: dns.Fqdn(target),
	}
}

// TXT builds a TXT record.
func TXT(name string, ttl uint32, values ...string) *dns.TXT {
	return &dns.TXT{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
		Txt: values,
	}
}

// NS builds an NS record.
func NS(name, target string, ttl uint32) *dns.NS {
	return &dns.NS{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl},
		Ns:  dns.Fqdn(target),
	}
}

// MX builds an MX record.
func MX(name, target string, pref uint16, ttl uint32) *dns.MX {
	return &dns.MX{
		Hdr:        dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: ttl},
		Preference: pref,
		Mx:         dns.Fqdn(target),
	}
}

// SOA builds an SOA record.
func SOA(name, mname, rname string) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:      dns.Fqdn(mname),
		Mbox:    dns.Fqdn(rname),
		Serial:  2024010101,
		Refresh: 7200,
		Retry:   3600,
		Expire:  1209600,
		Minttl:  300,
	}
}

func parseIP(s string) net.IP {
	return net.ParseIP(s)
}

// StaticHandler returns a Handler backed by a map keyed by "name|TYPE".
// Unlisted names return NXDOMAIN.
func StaticHandler(records map[string][]dns.RR) func(context.Context, *dns.Msg) (*dns.Msg, error) {
	norm := make(map[string][]dns.RR, len(records))
	for k, v := range records {
		parts := strings.SplitN(k, "|", 2)
		if len(parts) == 2 {
			norm[strings.ToLower(strings.TrimSuffix(parts[0], "."))+"|"+strings.ToUpper(parts[1])] = v
		}
	}
	return func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		if len(msg.Question) == 0 {
			return NXDomain(msg), nil
		}
		q := msg.Question[0]
		key := strings.ToLower(strings.TrimSuffix(q.Name, ".")) + "|" + dns.TypeToString[q.Qtype]
		if rrs, ok := norm[key]; ok {
			return Reply(msg, rrs...), nil
		}
		return NXDomain(msg), nil
	}
}

// FailHandler always returns an error.
func FailHandler(err error) func(context.Context, *dns.Msg) (*dns.Msg, error) {
	return func(context.Context, *dns.Msg) (*dns.Msg, error) {
		if err == nil {
			err = fmt.Errorf("mock failure")
		}
		return nil, err
	}
}
