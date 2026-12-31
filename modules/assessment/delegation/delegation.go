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
	"github.com/grubberdubber/dnsgod/internal/resolver"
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

type serverLister interface {
	Servers() []string
}

type queryResult struct {
	resp          *dns.Msg
	err           error
	rcode         int
	rcodeName     string
	truncated     bool
	localResolver string
}

type delegationLookup struct {
	kind          string // delegated, not_delegated, nxdomain, apex_no_ns, nodata, rcode, truncated, error
	hosts         []string
	parentSOA     string
	soaMName      string
	rawErr        string
	rcodeName     string
	localResolver string
}

// Run evaluates the domain's NS delegation.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := normalizeName(target.Domain)
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.delegation: domain target required")
	}

	warnings := []string{}
	warnSeen := map[string]bool{}
	addWarning := func(msg string) {
		msg = strings.TrimSpace(msg)
		if msg == "" || warnSeen[msg] {
			return
		}
		warnSeen[msg] = true
		warnings = append(warnings, msg)
	}
	finish := func(findings []models.Finding, data map[string]any) models.Result {
		res := utilities.Result(m.Name(), target, started, findings, data)
		if len(warnings) > 0 {
			res.Warnings = warnings
		}
		return res
	}

	// Delegation is only defined for DNS names. An IP target has no NS
	// delegation of its own; reporting a missing NS RRset as a high-severity
	// finding for an IP asset is a false positive.
	if net.ParseIP(domain) != nil {
		if derr := deps.Guard.ValidateDomain(domain); derr != nil {
			if ierr := deps.Guard.ValidateIP(domain); ierr != nil {
				return models.Result{}, derr
			}
		}
		f := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Delegation assessment not applicable to IP target",
			fmt.Sprintf("%s is an IP address, not a DNS zone. Nameserver delegation, glue and lame-delegation checks only apply to delegated domain names; absence of NS records is not reported as a vulnerability for IP assets.", domain)).
			WithAsset(domain).WithAssetType("ip").
			WithStatus(string(models.StatusNotApplicable)).
			WithConfidence(models.ConfidenceHigh).
			WithClassification(models.ClassificationObservation).
			WithEvidence(utilities.Evidence(domain, "NS", "not applicable: target is an IP address")).
			WithTag("delegation", "not-applicable")
		data := map[string]any{
			"applicable": false,
			"reason":     "target is an IP address",
			"asset_type": "ip",
		}
		return finish([]models.Finding{f}, data), nil
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}
	localResolver := localResolverAddr(deps)
	if localResolver != "" {
		data["local_resolver"] = localResolver
	}

	lookup := lookupDelegation(ctx, deps, domain, localResolver)
	if ctx.Err() != nil {
		return models.Result{}, ctx.Err()
	}
	data["delegation_status"] = lookup.kind

	if lookup.kind != "delegated" {
		switch lookup.kind {
		case "not_delegated":
			// NOERROR + ANSWER: 0 + SOA of an ancestor in AUTHORITY is a
			// normal leaf/subdomain answer, not a missing delegation.
			desc := fmt.Sprintf("The NS query for %s returned NOERROR with zero answers and the SOA of ancestor zone %s in AUTHORITY. This name is an ordinary record inside %s rather than a delegated zone, so delegation integrity checks do not apply.", domain, lookup.parentSOA, lookup.parentSOA)
			f := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Delegation assessment not applicable: no zone delegation (parent SOA returned)", desc).
				WithAsset(domain).WithAssetType("subdomain").
				WithStatus(string(models.StatusNotApplicable)).
				WithConfidence(models.ConfidenceHigh).
				WithClassification(models.ClassificationObservation).
				WithEvidence(utilities.Evidence(domain, "NS", fmt.Sprintf("NOERROR answer=0 authority_soa=%s mname=%s", lookup.parentSOA, lookup.soaMName))).
				WithReference("RFC 1034").WithTag("delegation", "not-applicable")
			data["parent_soa"] = lookup.parentSOA
			if lookup.soaMName != "" {
				data["parent_soa_mname"] = lookup.soaMName
			}
			return finish([]models.Finding{f}, data), nil

		case "nxdomain":
			f := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Delegation assessment not applicable: target does not exist",
				fmt.Sprintf("The NS query for %s returned NXDOMAIN. No delegation exists in the parent zone for this name; absence of NS records is not reported as a lame or broken delegation.", domain)).
				WithAsset(domain).WithAssetType("domain").
				WithStatus(string(models.StatusNotApplicable)).
				WithConfidence(models.ConfidenceHigh).
				WithClassification(models.ClassificationObservation).
				WithEvidence(utilities.Evidence(domain, "NS", "NXDOMAIN")).
				WithReference("RFC 1034").WithTag("delegation", "not-applicable")
			return finish([]models.Finding{f}, data), nil

		case "apex_no_ns":
			msg := fmt.Sprintf("%s: NS query for %s returned NOERROR without NS records (SOA %s in AUTHORITY); explicit delegation is not confirmed", m.Name(), domain, lookup.parentSOA)
			if localResolver != "" {
				msg += fmt.Sprintf(" (local stub resolver %s)", localResolver)
			}
			addWarning(msg)
			f := m.inconclusiveFinding(domain, "domain", "Delegation status inconclusive (no explicit NS delegation returned)",
				fmt.Sprintf("The NS query for %s returned NOERROR and an SOA for %s in AUTHORITY, but no NS records. Without explicit delegation in the parent zone this is inconclusive, not a confirmed delegation failure.", domain, lookup.parentSOA),
				fmt.Sprintf("NOERROR answer=0 authority_soa=%s", lookup.parentSOA))
			return finish([]models.Finding{f}, data), nil

		case "truncated":
			msg := fmt.Sprintf("%s: NS query for %s was truncated; delegation assessment inconclusive", m.Name(), domain)
			if localResolver != "" {
				msg += fmt.Sprintf(" (local stub resolver %s)", localResolver)
			}
			addWarning(msg)
			f := m.inconclusiveFinding(domain, "domain", "Delegation lookup inconclusive (truncated response)",
				fmt.Sprintf("The NS query for %s returned a truncated response. Truncated or filtered replies do not prove that a delegated zone lacks NS records.", domain),
				"truncated=true")
			return finish([]models.Finding{f}, data), nil

		case "rcode":
			msg := fmt.Sprintf("%s: NS query for %s returned %s; delegation assessment inconclusive", m.Name(), domain, lookup.rcodeName)
			if localResolver != "" {
				msg += fmt.Sprintf(" (local stub resolver %s)", localResolver)
			}
			addWarning(msg)
			f := m.inconclusiveFinding(domain, "domain", "Delegation lookup inconclusive (resolver returned "+lookup.rcodeName+")",
				fmt.Sprintf("The NS query for %s returned %s. Refused, failed or filtered resolver responses do not prove a missing or lame delegation.", domain, lookup.rcodeName),
				"rcode="+lookup.rcodeName)
			return finish([]models.Finding{f}, data), nil

		case "error":
			msg := fmt.Sprintf("%s: NS query for %s failed: %s; delegation assessment inconclusive", m.Name(), domain, lookup.rawErr)
			if localResolver != "" {
				msg += fmt.Sprintf(" (local stub resolver %s may filter or time out queries)", localResolver)
			}
			addWarning(msg)
			f := m.inconclusiveFinding(domain, "domain", "Delegation lookup inconclusive (resolver error)",
				fmt.Sprintf("The NS query for %s could not be completed: %s. A timeout or local transport error does not prove that the zone lacks NS records.", domain, lookup.rawErr),
				lookup.rawErr)
			return finish([]models.Finding{f}, data), nil

		default: // nodata: NOERROR with no NS and no SOA
			msg := fmt.Sprintf("%s: NS query for %s returned NOERROR with no NS records and no parent SOA; delegation assessment inconclusive", m.Name(), domain)
			if localResolver != "" {
				msg += fmt.Sprintf(" (local stub resolver %s may filter responses)", localResolver)
			}
			addWarning(msg)
			f := m.inconclusiveFinding(domain, "domain", "Delegation status inconclusive (empty NS response)",
				fmt.Sprintf("The NS query for %s returned NOERROR with no NS records and no SOA in AUTHORITY. An empty or filtered response does not confirm the absence of a delegation.", domain),
				"NOERROR answer=0 authority=empty")
			return finish([]models.Finding{f}, data), nil
		}
	}

	nsHosts := lookup.hosts
	data["nameservers"] = nsHosts

	if len(nsHosts) == 1 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Single nameserver (no redundancy)",
			fmt.Sprintf("%s is delegated to one nameserver (%s). An outage of that server makes the whole zone unavailable.", domain, nsHosts[0])).
			WithAsset(domain).WithAssetType("domain").WithRecordType("NS").
			WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(domain, "NS", nsHosts)).
			WithReference("RFC 2182", "CWE-1006").WithTag("delegation", "redundancy"))
	}

	// Resolve nameserver hostnames. Transport failures are inconclusive and
	// must never be reported as a nameserver that definitively does not exist.
	nsIPs := map[string][]string{}
	var missingGlue []string
	for _, host := range nsHosts {
		ips, rerr := resolveHost(ctx, deps, host, localResolver)
		if ctx.Err() != nil {
			return models.Result{}, ctx.Err()
		}
		if rerr != nil {
			addWarning(fmt.Sprintf("%s: could not resolve nameserver %s: %v; address result inconclusive", m.Name(), host, rerr))
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"Nameserver address resolution inconclusive",
				fmt.Sprintf("The NS record for %s points to %s, but its A/AAAA lookup could not be completed: %v. This does not prove the nameserver is unreachable.", domain, host, rerr)).
				WithAsset(host).WithAssetType("nameserver").WithRecordType("NS").
				WithStatus(string(models.StatusInconclusive)).WithConfidence(models.ConfidenceLow).
				WithClassification(models.ClassificationObservation).
				WithEvidence(utilities.Evidence(host, "A/AAAA", rerr.Error())).
				WithReference("RFC 1034").WithTag("delegation", "inconclusive"))
			continue
		}
		if len(ips) == 0 {
			// A local stub resolver (for example systemd-resolved) can filter
			// or synthesize negative answers. Do not turn its empty result
			// into a confirmed high-severity delegation failure.
			if localResolver != "" {
				addWarning(fmt.Sprintf("%s: nameserver %s for %s returned no A/AAAA via local stub resolver %s; address result inconclusive", m.Name(), host, domain, localResolver))
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"Nameserver address resolution inconclusive (local resolver returned no address)",
					fmt.Sprintf("The NS record for %s points to %s, but the A/AAAA lookup through local stub resolver %s returned no address. Local filtering or synthesized negative answers cannot prove that the nameserver is missing or lacks glue.", domain, host, localResolver)).
					WithAsset(host).WithAssetType("nameserver").WithRecordType("NS").
					WithStatus(string(models.StatusInconclusive)).WithConfidence(models.ConfidenceLow).
					WithClassification(models.ClassificationObservation).
					WithEvidence(utilities.Evidence(host, "A/AAAA", "no address returned by local resolver "+localResolver)).
					WithReference("RFC 1034").WithTag("delegation", "inconclusive"))
				continue
			}
			if host == domain || strings.HasSuffix(host, "."+domain) {
				missingGlue = append(missingGlue, host)
				continue
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
				"Nameserver hostname does not resolve",
				fmt.Sprintf("The NS record for %s points to %s, which has no A/AAAA address. Clients cannot reach this nameserver.", domain, host)).
				WithAsset(host).WithAssetType("nameserver").WithRecordType("NS").
				WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceHigh).
				WithEvidence(utilities.Evidence(host, "A/AAAA", "no address record")).
				WithReference("CWE-1006").WithTag("delegation", "ns"))
			continue
		}
		nsIPs[host] = ips
	}
	for _, host := range missingGlue {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Missing glue for in-bailiwick nameserver",
			fmt.Sprintf("In-bailiwick nameserver %s has no A/AAAA record. The parent zone must publish glue records, or delegation breaks.", host)).
			WithAsset(host).WithAssetType("nameserver").WithRecordType("NS").
			WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(host, "A/AAAA", "no glue/address record")).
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
				WithAsset(sn+"/24").WithAssetType("infrastructure").WithRecordType("A").
				WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceHigh).
				WithEvidence(utilities.Evidence(domain, "A", nsIPs)).
				WithReference("RFC 2182").WithTag("delegation", "redundancy").
				WithClassification(models.ClassificationRecommendation))
		}
	}

	// SOA check via the full resolver response so transport errors and
	// filtered empty replies are not mistaken for a missing SOA record.
	soaData := map[string]any{}
	soaLookup := exchangeQuery(ctx, deps, domain, dns.TypeSOA, true, localResolver)
	var zoneSOA *dns.SOA
	switch {
	case soaLookup.err != nil || soaLookup.resp == nil:
		errText := "empty response"
		if soaLookup.err != nil {
			errText = soaLookup.err.Error()
		}
		data["soa_error"] = errText
		addWarning(fmt.Sprintf("%s: SOA query for %s inconclusive: %s", m.Name(), domain, errText))
	case soaLookup.truncated:
		data["soa_error"] = "truncated response"
		addWarning(fmt.Sprintf("%s: SOA query for %s was truncated; SOA checks skipped", m.Name(), domain))
	case soaLookup.rcode != dns.RcodeSuccess:
		data["soa_error"] = "rcode=" + soaLookup.rcodeName
		addWarning(fmt.Sprintf("%s: SOA query for %s returned %s; SOA checks skipped", m.Name(), domain, soaLookup.rcodeName))
	default:
		zoneSOA = findSOA(soaLookup.resp.Answer, domain)
		if zoneSOA == nil {
			if authSOA := findSOA(soaLookup.resp.Ns, domain); authSOA != nil {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"No SOA record returned for the zone",
					fmt.Sprintf("The SOA query for %s returned NOERROR without an SOA in ANSWER (authority SOA present). Authoritative servers must serve an SOA at the zone apex.", domain)).
					WithAsset(domain).WithAssetType("domain").WithRecordType("SOA").
					WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceMedium).
					WithEvidence(utilities.Evidence(domain, "SOA", "no SOA in answer; authority SOA present")).
					WithReference("RFC 1035").WithTag("delegation", "soa"))
			} else if authSOA := findSOA(soaLookup.resp.Ns, ""); authSOA != nil {
				owner := normalizeName(authSOA.Hdr.Name)
				data["soa_error"] = "authority SOA for " + owner
				addWarning(fmt.Sprintf("%s: SOA query for %s returned authority SOA for %s instead of the zone SOA; inconclusive", m.Name(), domain, owner))
			} else {
				data["soa_error"] = "empty SOA response"
				addWarning(fmt.Sprintf("%s: SOA query for %s returned no SOA record; absence not confirmed (possible filtered response)", m.Name(), domain))
			}
		}
	}
	if zoneSOA != nil {
		mname := normalizeName(zoneSOA.Ns)
		soaData["mname"] = mname
		soaData["rname"] = normalizeName(zoneSOA.Mbox)
		soaData["serial"] = zoneSOA.Serial
		if mname != "" && !containsString(nsHosts, mname) {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"SOA MNAME is not listed among the zone nameservers",
				fmt.Sprintf("The SOA primary nameserver %s is not in the NS set (%s). Confirm the delegation is intentional (hidden primary) and reachable.", mname, strings.Join(nsHosts, ", "))).
				WithAsset(mname).WithAssetType("nameserver").WithRecordType("SOA").
				WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceHigh).
				WithEvidence(utilities.Evidence(domain, "SOA", mname)).
				WithReference("RFC 1035").WithTag("delegation", "soa"))
		}
	}
	data["soa"] = soaData

	// Lame delegation probes against in-scope nameserver IPs. These are only
	// evaluated after explicit delegation was observed above.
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
				if parsed := net.ParseIP(ip); parsed != nil && (parsed.IsLoopback() || parsed.IsUnspecified()) {
					probes = append(probes, map[string]any{
						"server":       addr,
						"ns":           host,
						"transport":    "udp",
						"inconclusive": true,
						"local":        true,
						"reason":       "loopback/unspecified address is a local resolver, not an authoritative nameserver",
					})
					addWarning(fmt.Sprintf("%s: skipping SOA probe for %s (%s): loopback/unspecified address is a local resolver", m.Name(), host, addr))
					continue
				}

				q := new(dns.Msg)
				q.SetQuestion(dns.Fqdn(domain), dns.TypeSOA)
				q.RecursionDesired = false
				entry := map[string]any{"server": addr, "ns": host, "transport": "udp"}
				resp, qerr := exchanger.ExchangeTo(ctx, addr, q, "udp")
				if qerr == nil && resp != nil && resp.Truncated {
					entry["udp_truncated"] = true
					entry["transport"] = "tcp"
					resp, qerr = exchanger.ExchangeTo(ctx, addr, q, "tcp")
				} else if qerr != nil || resp == nil {
					// Retry over TCP before drawing conclusions: a UDP timeout
					// or filtering does not prove a lame delegation.
					entry["transport"] = "tcp"
					resp, qerr = exchanger.ExchangeTo(ctx, addr, q, "tcp")
				}
				if qerr != nil || resp == nil {
					errText := "empty response"
					if qerr != nil {
						errText = qerr.Error()
					}
					entry["error"] = errText
					entry["inconclusive"] = true
					probes = append(probes, entry)
					addWarning(fmt.Sprintf("%s: SOA probe to %s (%s) inconclusive: %s", m.Name(), host, addr, errText))
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
						"Nameserver SOA probe inconclusive (no response)",
						fmt.Sprintf("Nameserver %s (%s) did not answer the SOA query for %s over UDP or TCP: %s. A timeout or connectivity error does not prove lame delegation; the probe is inconclusive.", host, addr, domain, errText)).
						WithAsset(host).WithAssetType("nameserver").WithRecordType("SOA").
						WithStatus(string(models.StatusInconclusive)).WithConfidence(models.ConfidenceLow).
						WithClassification(models.ClassificationObservation).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", errText)).
						WithReference("RFC 1034").WithTag("delegation", "inconclusive"))
					continue
				}
				if resp.Truncated {
					entry["truncated"] = true
					entry["inconclusive"] = true
					probes = append(probes, entry)
					addWarning(fmt.Sprintf("%s: SOA probe to %s (%s) returned a truncated response; inconclusive", m.Name(), host, addr))
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
						"Nameserver SOA probe inconclusive (truncated response)",
						fmt.Sprintf("Nameserver %s (%s) returned a truncated SOA response for %s. A truncated or filtered reply does not prove lame delegation.", host, addr, domain)).
						WithAsset(host).WithAssetType("nameserver").WithRecordType("SOA").
						WithStatus(string(models.StatusInconclusive)).WithConfidence(models.ConfidenceLow).
						WithClassification(models.ClassificationObservation).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", fmt.Sprintf("truncated=true transport=%s", entry["transport"]))).
						WithReference("RFC 1034").WithTag("delegation", "inconclusive"))
					continue
				}
				entry["rcode"] = rcodeLabel(resp.Rcode)
				entry["authoritative"] = resp.Authoritative
				switch {
				case resp.Rcode == dns.RcodeSuccess && !resp.Authoritative:
					entry["lame"] = true
					probes = append(probes, entry)
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
						"Lame delegation: nameserver is not authoritative for the zone",
						fmt.Sprintf("Nameserver %s (%s) answered the SOA query for %s over %s with NOERROR and AA=false. It answered non-authoritatively and does not serve the zone as an authoritative server.", host, addr, domain, entry["transport"])).
						WithAsset(host).WithAssetType("nameserver").WithRecordType("SOA").
						WithStatus(string(models.StatusVerified)).WithConfidence(models.ConfidenceHigh).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", fmt.Sprintf("AA=%t rcode=%s transport=%s", resp.Authoritative, rcodeLabel(resp.Rcode), entry["transport"]))).
						WithReference("RFC 1034", "CWE-1006").WithTag("delegation", "lame"))
				case resp.Rcode == dns.RcodeRefused || resp.Rcode == dns.RcodeNotAuth:
					entry["lame"] = true
					probes = append(probes, entry)
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
						"Nameserver refused the SOA query (delegation or ACL issue)",
						fmt.Sprintf("Nameserver %s (%s) answered the SOA query for %s with rcode=%s. This can indicate a lame delegation or an access-control policy; compare with the parent delegation before concluding.", host, addr, domain, rcodeLabel(resp.Rcode))).
						WithAsset(host).WithAssetType("nameserver").WithRecordType("SOA").
						WithStatus(string(models.StatusPotential)).WithConfidence(models.ConfidenceMedium).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", fmt.Sprintf("AA=%t rcode=%s", resp.Authoritative, rcodeLabel(resp.Rcode)))).
						WithReference("RFC 1034", "CWE-1006").WithTag("delegation", "lame", "refused"))
				case resp.Rcode != dns.RcodeSuccess:
					entry["lame"] = true
					probes = append(probes, entry)
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
						"Nameserver returned "+rcodeLabel(resp.Rcode)+" for the zone SOA (possible lame delegation)",
						fmt.Sprintf("Nameserver %s (%s) answered the SOA query for %s with rcode=%s. The response suggests the server does not hold the zone, but verify the parent delegation and server configuration before confirming.", host, addr, domain, rcodeLabel(resp.Rcode))).
						WithAsset(host).WithAssetType("nameserver").WithRecordType("SOA").
						WithStatus(string(models.StatusPotential)).WithConfidence(models.ConfidenceMedium).
						WithEvidence(utilities.Evidence(addr, "SOA (RD=0)", fmt.Sprintf("AA=%t rcode=%s", resp.Authoritative, rcodeLabel(resp.Rcode)))).
						WithReference("RFC 1034", "CWE-1006").WithTag("delegation", "lame"))
				default:
					for _, rr := range resp.Answer {
						if s, ok := rr.(*dns.SOA); ok && normalizeName(s.Hdr.Name) == domain {
							entry["serial"] = s.Serial
							serials[addr] = s.Serial
							break
						}
					}
					probes = append(probes, entry)
				}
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
				WithAsset(domain).WithAssetType("domain").WithRecordType("SOA").
				WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceHigh).
				WithEvidence(utilities.Evidence(domain, "SOA (RD=0)", serials)).
				WithReference("RFC 1035").WithTag("delegation", "soa-sync"))
		}
	}
	data["probes"] = probes
	data["serials"] = serials
	data["exchanges_done"] = hasServerExchange
	data["ns_ips"] = nsIPs

	return finish(findings, data), nil
}

func (m *Module) inconclusiveFinding(asset, assetType, title, desc, response string) models.Finding {
	return models.NewFinding(m.Name(), m.Category(), models.SeverityLow, asset, title, desc).
		WithAsset(asset).WithAssetType(assetType).WithRecordType("NS").
		WithStatus(string(models.StatusInconclusive)).WithConfidence(models.ConfidenceLow).
		WithClassification(models.ClassificationObservation).
		WithEvidence(utilities.Evidence(asset, "NS", response)).
		WithReference("RFC 1034").WithTag("delegation", "inconclusive")
}

func lookupDelegation(ctx context.Context, deps core.Deps, domain, localResolver string) delegationLookup {
	lr := exchangeQuery(ctx, deps, domain, dns.TypeNS, true, localResolver)
	out := delegationLookup{
		rawErr:        "",
		rcodeName:     lr.rcodeName,
		localResolver: localResolver,
	}
	if lr.err != nil {
		out.kind = "error"
		out.rawErr = lr.err.Error()
		return out
	}
	if lr.resp == nil {
		out.kind = "error"
		out.rawErr = "empty DNS response"
		return out
	}
	if lr.truncated {
		out.kind = "truncated"
		return out
	}
	if lr.rcode == dns.RcodeNameError {
		out.kind = "nxdomain"
		return out
	}
	if lr.rcode != dns.RcodeSuccess {
		out.kind = "rcode"
		return out
	}

	// Explicit delegation is an NS RRset for the queried name, either in the
	// answer section or as a referral in the authority section.
	hosts := nsFromSection(lr.resp.Answer, domain)
	if len(hosts) == 0 {
		hosts = nsFromSection(lr.resp.Ns, domain)
	}
	if len(hosts) > 0 {
		out.kind = "delegated"
		out.hosts = hosts
		return out
	}

	if soa := findSOA(lr.resp.Ns, ""); soa != nil {
		owner := normalizeName(soa.Hdr.Name)
		out.parentSOA = owner
		out.soaMName = normalizeName(soa.Ns)
		switch {
		case owner == domain:
			out.kind = "apex_no_ns"
		case isAncestor(owner, domain):
			out.kind = "not_delegated"
		default:
			out.kind = "nodata"
		}
		return out
	}
	out.kind = "nodata"
	return out
}

func exchangeQuery(ctx context.Context, deps core.Deps, name string, qtype uint16, rd bool, localResolver string) queryResult {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = rd
	resp, err := deps.Resolver.Exchange(ctx, q)
	out := queryResult{resp: resp, err: err, localResolver: localResolver}
	if resp != nil {
		out.rcode = resp.Rcode
		out.rcodeName = rcodeLabel(resp.Rcode)
		out.truncated = resp.Truncated
	}
	return out
}

func resolveHost(ctx context.Context, deps core.Deps, host, localResolver string) ([]string, error) {
	var ips []string
	var errs []string
	definitive := 0
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		lr := exchangeQuery(ctx, deps, host, qtype, true, localResolver)
		typeName := dns.TypeToString[qtype]
		switch {
		case lr.err != nil:
			errs = append(errs, fmt.Sprintf("%s: %v", typeName, lr.err))
		case lr.resp == nil:
			errs = append(errs, fmt.Sprintf("%s: empty response", typeName))
		case lr.truncated:
			errs = append(errs, fmt.Sprintf("%s: truncated response", typeName))
		case lr.rcode == dns.RcodeSuccess:
			definitive++
			for _, rr := range lr.resp.Answer {
				switch v := rr.(type) {
				case *dns.A:
					ips = append(ips, v.A.String())
				case *dns.AAAA:
					ips = append(ips, v.AAAA.String())
				}
			}
		case lr.rcode == dns.RcodeNameError:
			definitive++
		default:
			errs = append(errs, fmt.Sprintf("%s: rcode=%s", typeName, lr.rcodeName))
		}
	}
	ips = utilities.UniqueStrings(ips)
	if len(ips) > 0 {
		return ips, nil
	}
	if len(errs) > 0 || definitive < 2 {
		if len(errs) == 0 {
			errs = append(errs, "incomplete A/AAAA response")
		}
		return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil, nil
}

func localResolverAddr(deps core.Deps) string {
	lister, ok := deps.Resolver.(serverLister)
	if !ok {
		return ""
	}
	for _, s := range lister.Servers() {
		if resolver.IsLocalResolver(s) {
			return s
		}
	}
	return ""
}

func nsFromSection(section []dns.RR, domain string) []string {
	var hosts []string
	for _, rr := range section {
		ns, ok := rr.(*dns.NS)
		if !ok || ns == nil {
			continue
		}
		if normalizeName(ns.Hdr.Name) != domain {
			continue
		}
		host := normalizeName(ns.Ns)
		if host != "" {
			hosts = append(hosts, host)
		}
	}
	return utilities.UniqueStrings(hosts)
}

func findSOA(section []dns.RR, owner string) *dns.SOA {
	owner = normalizeName(owner)
	for _, rr := range section {
		soa, ok := rr.(*dns.SOA)
		if !ok || soa == nil {
			continue
		}
		if owner != "" && normalizeName(soa.Hdr.Name) != owner {
			continue
		}
		return soa
	}
	return nil
}

func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func isAncestor(ancestor, domain string) bool {
	if ancestor == "" || domain == "" || ancestor == domain {
		return false
	}
	return strings.HasSuffix(domain, "."+ancestor)
}

func rcodeLabel(rcode int) string {
	if s, ok := dns.RcodeToString[rcode]; ok && s != "" {
		return s
	}
	return fmt.Sprintf("RCODE%d", rcode)
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}
