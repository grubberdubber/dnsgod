// Package dnsmod implements protocol.dns: UDP/TCP reachability, EDNS0,
// truncation detection and CHAOS class disclosure checks.
package dnsmod

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.dns.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.dns" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNS transport analysis: UDP/TCP, EDNS0, truncation behaviour and CHAOS class information disclosure."
}

type tcpExchanger interface {
	ExchangeTCP(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
}

type udpExchanger interface {
	ExchangeUDP(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
}

// Run executes the protocol checks.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.dns: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}

	// Basic UDP query timing.
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	q.RecursionDesired = true
	t0 := time.Now()
	resp, err := deps.Resolver.Exchange(ctx, q)
	if err != nil {
		return models.Result{}, fmt.Errorf("protocol.dns: A query failed: %w", err)
	}
	data["udp_rtt_ms"] = float64(time.Since(t0).Microseconds()) / 1000.0
	data["rcode"] = dns.RcodeToString[resp.Rcode]
	data["answers"] = len(resp.Answer)

	// EDNS0 probe.
	eq := new(dns.Msg)
	eq.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	eq.RecursionDesired = true
	eq.SetEdns0(1232, true)
	ednsOK := false
	if eresp, eerr := deps.Resolver.Exchange(ctx, eq); eerr == nil && eresp != nil {
		ednsOK = eresp.IsEdns0() != nil
		data["edns_rcode"] = dns.RcodeToString[eresp.Rcode]
	}
	data["edns0"] = ednsOK
	if !ednsOK {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"EDNS0 not supported",
			"The resolver did not return an OPT record for an EDNS0 query. Modern DNS features (DNSSEC, larger UDP sizes) are limited.").
			WithEvidence(utilities.Evidence(domain, "A+EDNS0", "no OPT record returned")).
			WithTag("protocol"))
	}

	// TCP reachability.
	if te, ok := deps.Resolver.(tcpExchanger); ok {
		tq := new(dns.Msg)
		tq.SetQuestion(dns.Fqdn(domain), dns.TypeA)
		tq.RecursionDesired = true
		if tresp, terr := te.ExchangeTCP(ctx, tq); terr == nil && tresp != nil {
			data["tcp"] = true
			data["tcp_answers"] = len(tresp.Answer)
		} else {
			data["tcp"] = false
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"DNS over TCP not available",
				"TCP queries to the resolver failed. AXFR, large responses and DNSSEC fallback may be affected.").
				WithTag("protocol"))
		}
	}

	// Truncation detection: force a small EDNS buffer on TXT.
	tr := new(dns.Msg)
	tr.SetQuestion(dns.Fqdn(domain), dns.TypeTXT)
	tr.RecursionDesired = true
	tr.SetEdns0(512, false)
	var trResp *dns.Msg
	var terr error
	if ue, ok := deps.Resolver.(udpExchanger); ok {
		trResp, terr = ue.ExchangeUDP(ctx, tr)
	} else {
		trResp, terr = deps.Resolver.Exchange(ctx, tr)
	}
	if terr == nil && trResp != nil {
		data["truncated_512"] = trResp.Truncated
		if trResp.Truncated {
			detail := "TC bit set"
			desc := "TXT response exceeded the 512-byte UDP limit and set the TC bit. This is normal DNS behaviour when clients retry over TCP."
			if te, ok := deps.Resolver.(tcpExchanger); ok {
				tq := new(dns.Msg)
				tq.SetQuestion(dns.Fqdn(domain), dns.TypeTXT)
				tq.RecursionDesired = true
				if tresp, terr := te.ExchangeTCP(ctx, tq); terr == nil && tresp != nil && !tresp.Truncated {
					data["truncated_512_tcp_ok"] = true
					detail += "; TCP retry succeeded"
					desc += " The TCP retry returned a complete response."
				} else {
					data["truncated_512_tcp_ok"] = false
					detail += "; TCP retry failed"
					desc += " The TCP retry failed, so clients cannot recover the full answer."
				}
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Response truncation observed", desc).
				WithEvidence(utilities.Evidence(domain, "TXT/512", detail)).
				WithTag("protocol").
				WithClassification(models.ClassificationObservation).WithAssetType("infrastructure").WithRecordType("TXT"))
		}
	}

	// CHAOS class information disclosure.
	for _, qname := range []string{"version.bind.", "hostname.bind.", "authors.bind.", "id.server."} {
		cm := new(dns.Msg)
		cm.Question = []dns.Question{{Name: qname, Qtype: dns.TypeTXT, Qclass: dns.ClassCHAOS}}
		cresp, cerr := deps.Resolver.Exchange(ctx, cm)
		if cerr != nil || cresp == nil {
			continue
		}
		var vals []string
		for _, rr := range cresp.Answer {
			if t, ok := rr.(*dns.TXT); ok {
				vals = append(vals, strings.Join(t.Txt, ""))
			}
		}
		if len(vals) > 0 {
			key := "chaos_" + strings.TrimSuffix(qname, ".")
			data[key] = strings.Join(vals, " | ")
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"CHAOS class information disclosed ("+strings.TrimSuffix(qname, ".")+")",
				"The DNS server answers CHAOS TXT queries and discloses: "+strings.Join(vals, " | ")+".").
				WithEvidence(utilities.Evidence(qname, "TXT/CHAOS", strings.Join(vals, " | "))).
				WithReference("CWE-200").WithTag("protocol", "information-disclosure"))
		}
	}

	return utilities.Result(m.Name(), target, started, findings, data), nil
}
