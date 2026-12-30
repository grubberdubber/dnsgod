// Package delegation implements assessment.delegation: nameserver delegation
// integrity and availability assessment (redundancy, glue, lame delegation
// probes and SOA serial consistency).
package delegation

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

// Module implements assessment.delegation.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.delegation" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Nameserver delegation integrity: redundancy, glue, lame delegation probes and SOA serial consistency."
}

type serverExchanger interface {
	ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)
}

// Run evaluates the domain's NS delegation.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.delegation: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}

	nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	var nsHosts []string
	for _, rr := range nsAns {
		if ns, ok := rr.(*dns.NS); ok {
			host := strings.TrimSuffix(strings.ToLower(ns.Ns), ".")
			if host != "" {
				nsHosts = append(nsHosts, host)
			}
		}
	}
	nsHosts = utilities.UniqueStrings(nsHosts)
	data["nameservers"] = nsHosts

	if len(nsHosts) == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"No NS records returned for delegated zone",
			fmt.Sprintf("%s has no NS records. The domain cannot be delegated; resolution depends on a parent-zone record or is broken.", domain)).
			WithEvidence(utilities.Evidence(domain, "NS", "no NS records")).
			WithReference("CWE-1006").WithTag("delegation", "ns"))
		return utilities.Result(m.Name(), target, started, findings, data), nil
	}

	if len(nsHosts) == 1 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Single nameserver (no redundancy)",
			fmt.Sprintf("%s is delegated to one nameserver (%s). An outage of that server makes the whole zone unavailable.", domain, nsHosts[0])).
			WithEvidence(utilities.Evidence(domain, "NS", nsHosts)).
			WithReference("RFC 2182", "CWE-1006").WithTag("delegation", "redundancy"))
	}

	// Resolve nameserver hostnames.
	nsIPs := map[string][]string{}
	var missingGlue []string
	for _, host := range nsHosts {
		ips := resolveHost(ctx, deps, host)
		if len(ips) == 0 {
			if host == domain || strings.HasSuffix(host, "."+domain) {
				missingGlue = append(missingGlue, host)
				continue
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, host,
				"Nameserver hostname does not resolve",
				fmt.Sprintf("The NS record for %s points to %s, which has no A/AAAA address. Clients cannot reach this nameserver.", domain, host)).
				WithEvidence(utilities.Evidence(host, "A/AAAA", "no address record")).
				WithReference("CWE-1006").WithTag("delegation", "ns"))
			continue
		}
		nsIPs[host] = ips
	}
	if len(missingGlue) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Missing glue for in-bailiwick nameserver",
			fmt.Sprintf("In-bailiwick nameserver(s) %s have no A/AAAA record. The parent zone must publish glue records, or delegation breaks.", strings.Join(missingGlue, ", "))).
			WithEvidence(utilities.Evidence(domain, "NS", missingGlue)).
			WithReference("RFC 1034").WithTag("delegation", "glue"))
	}

	// IPv4 /24 diversity.
	subnets := map[string]bool{}
	v4count := 0
	for _, ips := range nsIPs {
		for _, s := range ips {
			ip := net.ParseIP(s)
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				v4count++
				subnets[v4.Mask(net.CIDRMask(24, 32)).String()] = true
			}
		}
	}
	if v4count >= 2 && len(subnets) == 1 {
		for sn := range subnets {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"All nameservers share a single IPv4 /24",
				fmt.Sprintf("Every IPv4 nameserver address is inside %s/24. One routing or network incident can take down the whole delegation.", sn)).
				WithEvidence(utilities.Evidence(domain, "A", nsIPs)).
				WithReference("RFC 2182").WithTag("delegation", "redundancy").
				WithClassification(models.ClassificationRecommendation).WithAssetType("infrastructure"))
		}
	}

	// SOA check via shared resolver.
	soaData := map[string]any{}
	if soaAns, qerr := deps.Resolver.Query(ctx, domain, dns.TypeSOA); qerr == nil {
		for _, rr := range soaAns {
			if soa, ok := rr.(*dns.SOA); ok {
				mname := strings.TrimSuffix(strings.ToLower(soa.Ns), ".")
				soaData["mname"] = mname
				soaData["rname"] = strings.TrimSuffix(strings.ToLower(soa.Mbox), ".")
				soaData["serial"] = soa.Serial
				if mname != "" && !containsString(nsHosts, mname) {
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
						"SOA MNAME is not listed among the zone nameservers",
						fmt.Sprintf("The SOA primary nameserver %s is not in the NS set (%s). Confirm the delegation is intentional (hidden primary) and reachable.", mname, strings.Join(nsHosts, ", "))).
						WithEvidence(utilities.Evidence(domain, "SOA", mname)).
						WithReference("RFC 1035").WithTag("delegation", "soa"))
				}
				break
			}
		}
	}
	if _, ok := soaData["mname"]; !ok {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"No SOA record returned for the zone",
			fmt.Sprintf("The SOA query for %s returned no record. Authoritative servers must serve an SOA at the zone apex.", domain)).
			WithEvidence(utilities.Evidence(domain, "SOA", "no SOA record")).
			WithReference("RFC 1035").WithTag("delegation", "soa"))
	}
	data["soa"] = soaData

	// Lame delegation probes against in-scope nameserver IPs.
	exchanger, hasServerExchange := deps.Resolver.(serverExchanger)
	probes := []map[string]any{}
	serials := map[string]uint32{}
	if hasServerExchange {
		for _, host := range nsHosts {
			for _, ip := range nsIPs[host] {
				if err := ctx.Err(); err != nil {
					break
				}
				if verr := deps.Guard.ValidateIP(ip); verr != nil {
					continue
				}
				addr := net.JoinHostPort(ip, "53")
				q := new(dns.Msg)
				q.SetQuestion(dns.Fqdn(domain), dns.TypeSOA)
				q.RecursionDesired = false
				resp, qerr := exchanger.ExchangeTo(ctx, addr, q, "udp")
				entry := map[string]any{"server": addr, "ns": host, "transport": "udp"}
				if qerr != nil {
					// Retry over TCP before drawing conclusions: a UDP timeout
					// or filtering does not prove a lame delegation.
					resp, qerr = exchanger.ExchangeTo(ctx, addr, q, "tcp")
					entry["transport"] = "tcp"
				}
				if qerr != nil {
					entry["error"] = qerr.Error()
					entry["inconclusive"] = true
					probes = append(probes, entry)
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, host,
						"Nameserver SOA probe inconclusive (no response)",
						fmt.Sprintf("Nameserver %s (%s) did not answer the SOA query for %s over UDP or TCP: %v. A timeout or connectivity error does not prove lame delegation; the probe is inconclusive.", host, addr, domain, qerr)).
						WithStatus("inconclusive").WithConfidence(models.ConfidenceLow).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", qerr.Error())).
						WithReference("RFC 1034").WithTag("delegation", "inconclusive"))
					continue
				}
				entry["rcode"] = dns.RcodeToString[resp.Rcode]
				entry["authoritative"] = resp.Authoritative
				if resp.Rcode == dns.RcodeSuccess && !resp.Authoritative {
					entry["lame"] = true
					probes = append(probes, entry)
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, host,
						"Lame delegation: nameserver is not authoritative for the zone",
						fmt.Sprintf("Nameserver %s (%s) answered the SOA query for %s over %s with NOERROR and AA=false. It answered non-authoritatively and does not serve the zone as an authoritative server.", host, addr, domain, entry["transport"])).
						WithStatus("verified").WithConfidence(models.ConfidenceHigh).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", fmt.Sprintf("AA=%t rcode=%s transport=%s", resp.Authoritative, dns.RcodeToString[resp.Rcode], entry["transport"]))).
						WithReference("RFC 1034", "CWE-1006").WithTag("delegation", "lame"))
					continue
				}
				if resp.Rcode == dns.RcodeRefused || resp.Rcode == dns.RcodeNotAuth {
					entry["lame"] = true
					probes = append(probes, entry)
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, host,
						"Nameserver refused the SOA query (delegation or ACL issue)",
						fmt.Sprintf("Nameserver %s (%s) answered the SOA query for %s with rcode=%s. This can indicate a lame delegation or an access-control policy; compare with the parent delegation before concluding.", host, addr, domain, dns.RcodeToString[resp.Rcode])).
						WithStatus("potential").WithConfidence(models.ConfidenceMedium).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", fmt.Sprintf("AA=%t rcode=%s", resp.Authoritative, dns.RcodeToString[resp.Rcode]))).
						WithReference("RFC 1034", "CWE-1006").WithTag("delegation", "lame", "refused"))
					continue
				}
				if resp.Rcode != dns.RcodeSuccess {
					entry["lame"] = true
					probes = append(probes, entry)
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, host,
						"Nameserver returned "+dns.RcodeToString[resp.Rcode]+" for the zone SOA (possible lame delegation)",
						fmt.Sprintf("Nameserver %s (%s) answered the SOA query for %s with rcode=%s. The response suggests the server does not hold the zone, but verify the parent delegation and server configuration before confirming.", host, addr, domain, dns.RcodeToString[resp.Rcode])).
						WithStatus("potential").WithConfidence(models.ConfidenceMedium).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", fmt.Sprintf("AA=%t rcode=%s", resp.Authoritative, dns.RcodeToString[resp.Rcode]))).
						WithReference("RFC 1034", "CWE-1006").WithTag("delegation", "lame"))
					continue
				}
				for _, rr := range resp.Answer {
					if s, ok := rr.(*dns.SOA); ok && strings.EqualFold(s.Hdr.Name, dns.Fqdn(domain)) {
						entry["serial"] = s.Serial
						serials[addr] = s.Serial
						break
					}
				}
				probes = append(probes, entry)
			}
		}
	}
	if len(serials) > 1 {
		uniq := map[uint32]bool{}
		for _, s := range serials {
			uniq[s] = true
		}
		if len(uniq) > 1 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Nameserver SOA serials are out of sync",
				fmt.Sprintf("Authoritative nameservers return different SOA serials: %v. Secondary servers are not in sync with the primary, so zone data can be stale or inconsistent.", serials)).
				WithEvidence(utilities.Evidence(domain, "SOA (RD=0)", serials)).
				WithReference("RFC 1035").WithTag("delegation", "soa-sync"))
		}
	}
	data["probes"] = probes
	data["serials"] = serials
	data["exchanges_done"] = hasServerExchange
	data["ns_ips"] = nsIPs

	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func resolveHost(ctx context.Context, deps core.Deps, host string) []string {
	var ips []string
	if ans, err := deps.Resolver.Query(ctx, host, dns.TypeA); err == nil {
		for _, rr := range ans {
			if a, ok := rr.(*dns.A); ok {
				ips = append(ips, a.A.String())
			}
		}
	}
	if ans, err := deps.Resolver.Query(ctx, host, dns.TypeAAAA); err == nil {
		for _, rr := range ans {
			if a, ok := rr.(*dns.AAAA); ok {
				ips = append(ips, a.AAAA.String())
			}
		}
	}
	return utilities.UniqueStrings(ips)
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}
