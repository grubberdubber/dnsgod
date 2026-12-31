// Package dynamic_update implements attacks.dynamic_update: a non-destructive
// RFC 2136 DNS UPDATE exposure probe. It sends an UPDATE with a single
// "Name is not in use" prerequisite for a random name and no update records.
// An update-permitting server evaluates the prerequisite and replies NOERROR
// without modifying the zone; a hardened server replies REFUSED/NOTAUTH.
package dynamic_update

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements attacks.dynamic_update.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "attacks.dynamic_update" }
func (m *Module) Category() models.Category { return models.CategoryAttacks }
func (m *Module) Mode() models.Mode         { return models.ModeControlledAttack }
func (m *Module) Tier() models.Tier         { return models.TierAttack }
func (m *Module) Description() string {
	return "Non-destructive RFC 2136 dynamic update exposure probe: sends a prereq-only UPDATE (no record changes) to authorized nameservers and detects unauthenticated update acceptance."
}

// Run probes authoritative nameservers or an explicit update_server.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("attacks.dynamic_update: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	servers, err := discoverServers(ctx, deps, domain, opts.ExtraValue("update_server", ""))
	if err != nil {
		return models.Result{}, fmt.Errorf("attacks.dynamic_update: %w", err)
	}
	if len(servers) == 0 {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Dynamic update probe skipped",
				"No authorized nameserver could be resolved. Set --extra update_server=<host[:port]> to target a specific server.").
				WithTag("attack", "dynamic-update", "skipped"),
		}, map[string]any{"skipped": "no nameservers"}), nil
	}

	timeout := opts.TimeoutOrDefault()
	results := []map[string]any{}
	findings := []models.Finding{}
	vulnerable := 0
	protected := 0
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			break
		}
		res := probe(ctx, server, domain, timeout)
		results = append(results, res)
		rcode, _ := res["rcode"].(string)
		probeName, _ := res["probe_name"].(string)
		if errStr, _ := res["error"].(string); errStr != "" {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Dynamic update probe got no response",
				fmt.Sprintf("Server %s did not answer the RFC 2136 UPDATE probe: %s", server, errStr)).
				WithEvidence(utilities.Evidence(server, "UPDATE", "error: "+errStr)).
				WithTag("attack", "dynamic-update"))
			continue
		}
		switch strings.ToUpper(rcode) {
		case "NOERROR":
			vulnerable++
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
				"Unauthenticated dynamic DNS updates accepted",
				fmt.Sprintf("The nameserver %s accepted an RFC 2136 UPDATE from this source without TSIG or source ACL (prerequisite check passed and returned NOERROR). The probe sent no update records, so the zone was not modified. An attacker could add or replace records if updates are not restricted.", server)).
				WithStatus("verified").
				WithEvidence(utilities.Evidence(probeName, "UPDATE (prereq only)", "rcode=NOERROR; accepted UPDATE without TSIG")).
				WithRemediation("Restrict dynamic updates with allow-update ACLs and TSIG/GSS-TSIG keys, or disable dynamic updates where not needed.").
				WithReference("RFC 2136", "CWE-306", "MITRE ATT&CK T1565").
				WithTag("attack", "dynamic-update", "misconfiguration"))
		case "REFUSED", "NOTAUTH", "NOTIMP", "FORMERR":
			protected++
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Dynamic updates refused by nameserver",
				fmt.Sprintf("The nameserver %s refused or did not process the UPDATE probe (rcode=%s). This is expected when updates are disabled or restricted.", server, rcode)).
				WithEvidence(utilities.Evidence(probeName, "UPDATE (prereq only)", "rcode="+rcode)).
				WithTag("attack", "dynamic-update", "protected"))
		default:
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Dynamic update probe returned an inconclusive rcode",
				fmt.Sprintf("The nameserver %s answered the UPDATE probe with rcode=%s. Review server configuration manually.", server, rcode)).
				WithEvidence(utilities.Evidence(probeName, "UPDATE (prereq only)", "rcode="+rcode)).
				WithTag("attack", "dynamic-update"))
		}
	}
	data := map[string]any{
		"domain":     domain,
		"servers":    servers,
		"vulnerable": vulnerable,
		"protected":  protected,
		"results":    results,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func discoverServers(ctx context.Context, deps core.Deps, domain, explicit string) ([]string, error) {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		host, port, err := net.SplitHostPort(explicit)
		if err != nil {
			host, port = explicit, "53"
		}
		if ip := net.ParseIP(host); ip == nil {
			ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA)
			if qerr != nil {
				return nil, fmt.Errorf("resolve update_server %q: %w", host, qerr)
			}
			for _, rr := range ans {
				if a, ok := rr.(*dns.A); ok {
					host = a.A.String()
					break
				}
			}
		}
		if net.ParseIP(host) == nil {
			return nil, fmt.Errorf("update_server %q is not an IP and did not resolve", explicit)
		}
		if err := deps.Guard.ValidateIP(host); err != nil {
			return nil, err
		}
		return []string{net.JoinHostPort(host, port)}, nil
	}
	nsAns, err := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := []string{}
	for _, rr := range nsAns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(ns.Ns), ".")
		if ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA); qerr == nil {
			for _, ar := range ans {
				a, ok := ar.(*dns.A)
				if !ok {
					continue
				}
				if err := deps.Guard.ValidateIP(a.A.String()); err != nil {
					continue
				}
				addr := net.JoinHostPort(a.A.String(), "53")
				if !seen[addr] {
					seen[addr] = true
					out = append(out, addr)
				}
			}
		}
		if ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeAAAA); qerr == nil {
			for _, ar := range ans {
				aaaa, ok := ar.(*dns.AAAA)
				if !ok {
					continue
				}
				if err := deps.Guard.ValidateIP(aaaa.AAAA.String()); err != nil {
					continue
				}
				addr := net.JoinHostPort(aaaa.AAAA.String(), "53")
				if !seen[addr] {
					seen[addr] = true
					out = append(out, addr)
				}
			}
		}
	}
	return out, nil
}

func probe(ctx context.Context, server, domain string, timeout time.Duration) map[string]any {
	res := map[string]any{"server": server, "ok": false}
	probeName := fmt.Sprintf("dnsgod-upd-%d.%s.", time.Now().UnixNano(), domain)
	res["probe_name"] = probeName
	msg := new(dns.Msg)
	msg.SetUpdate(dns.Fqdn(domain))
	// "Name is not in use" prerequisite only; no update RRs are sent, so an
	// accepting server cannot modify any record.
	msg.NameNotUsed([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: probeName, Rrtype: dns.TypeANY, Class: dns.ClassINET}}})
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	client := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := client.ExchangeContext(ctx, msg, server)
	if err != nil {
		res["error"] = err.Error()
		return res
	}
	if resp == nil {
		res["error"] = "empty response"
		return res
	}
	networkUsed := "udp"
	if resp.Truncated {
		tcpClient := &dns.Client{Net: "tcp", Timeout: timeout}
		tcpResp, _, terr := tcpClient.ExchangeContext(ctx, msg, server)
		if terr != nil {
			res["error"] = "udp truncated; tcp retry: " + terr.Error()
			return res
		}
		if tcpResp == nil {
			res["error"] = "udp truncated; empty tcp response"
			return res
		}
		resp = tcpResp
		networkUsed = "tcp"
	}
	res["ok"] = true
	res["network"] = networkUsed
	res["rcode"] = dns.RcodeToString[resp.Rcode]
	res["opcode"] = dns.OpcodeToString[resp.Opcode]
	return res
}
