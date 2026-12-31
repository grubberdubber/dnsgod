// Package dnssec implements protocol.dnssec: DNSSEC presence, chain
// consistency, signature validity, weak algorithms and NSEC zone walking.
package dnssec

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.dnssec.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.dnssec" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNSSEC assessment: DNSKEY/DS/RRSIG validation, weak algorithms, signature windows and NSEC zone walking."
}

var weakAlgorithms = map[uint8]string{
	1:  "RSAMD5",
	3:  "DSA",
	5:  "RSASHA1",
	6:  "DSA-NSEC3-SHA1",
	7:  "RSASHA1-NSEC3-SHA1",
	10: "RSASHA512",
}

// Run executes DNSSEC checks.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.dnssec: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}

	// DNSKEY at the apex.
	keyAns, keyErr := deps.Resolver.Query(ctx, domain, dns.TypeDNSKEY)
	var keys []*dns.DNSKEY
	for _, rr := range keyAns {
		if k, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, k)
		}
	}
	dnskeyPresent := len(keys) > 0 && keyErr == nil
	data["dnskey_count"] = len(keys)
	if !dnskeyPresent {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNSSEC signing not enabled (unsigned zone)",
			"No DNSKEY records were returned for the zone. This is an unsigned zone (a configuration/hardening gap), not a broken DNSSEC chain.").
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(domain, "DNSKEY", utilities.RRsString(keyAns))).
			WithReference("CWE-345").WithTag("dnssec", "unsigned").
			WithClassification(models.ClassificationRecommendation).WithAssetType("domain").WithRecordType("DNSKEY"))
	}

	// DS record at the parent.
	dsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeDS)
	dsCount := len(utilities.AnswersByType(dsAns, dns.TypeDS))
	data["ds_count"] = dsCount
	// Classification: a zone that publishes DNSKEYs without a parent DS is an
	// unsigned/insecure delegation, not by itself a broken chain.
	if dnskeyPresent && dsCount == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"Insecure delegation: DNSKEY published without parent DS record",
			"The zone publishes DNSKEY records but the parent publishes no DS record. Validating resolvers classify the delegation as insecure: DNSSEC is not enforced for this zone. This is not a broken chain until a DS is expected; publish the DS at the registrar/registry to activate validation.").
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(domain, "DS", utilities.RRsString(dsAns))).
			WithReference("RFC 4035", "RFC 4035 section 5.2").WithTag("dnssec", "insecure-delegation"))
	}
	if !dnskeyPresent && dsCount > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Orphaned DS record breaks DNSSEC validation",
			"A DS record exists at the parent but the zone publishes no DNSKEY records. Validating resolvers receive a bogus answer for signed queries.").
			WithStatus("verified").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(domain, "DS", utilities.RRsString(dsAns))).
			WithReference("RFC 4035").WithTag("dnssec", "orphaned-ds"))
	}
	// DS/DNSKEY matching: a DS that does not match any published DNSKEY is a
	// broken chain of trust (digest or key tag mismatch).
	if dnskeyPresent && dsCount > 0 {
		var dsList []*dns.DS
		for _, rr := range dsAns {
			if d, ok := rr.(*dns.DS); ok {
				dsList = append(dsList, d)
			}
		}
		mismatched := []string{}
		for _, ds := range dsList {
			matched := false
			for _, k := range keys {
				if k.KeyTag() != ds.KeyTag || k.Algorithm != ds.Algorithm {
					continue
				}
				computed := k.ToDS(ds.DigestType)
				if computed != nil && strings.EqualFold(computed.Digest, ds.Digest) {
					matched = true
					break
				}
			}
			if !matched {
				mismatched = append(mismatched, fmt.Sprintf("keytag=%d alg=%d digesttype=%d", ds.KeyTag, ds.Algorithm, ds.DigestType))
			}
		}
		if len(mismatched) > 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
				"DS record does not match any published DNSKEY (broken chain of trust)",
				"The parent DS record(s) do not match the current DNSKEY set of the zone: "+strings.Join(mismatched, ", ")+". Validating resolvers return SERVFAIL (bogus) until the DS is updated to the active key.").
				WithStatus("verified").WithConfidence(models.ConfidenceHigh).
				WithEvidence(utilities.Evidence(domain, "DS/DNSKEY", strings.Join(mismatched, ", "))).
				WithReference("RFC 4035", "RFC 4034").WithTag("dnssec", "ds-mismatch"))
		}
	}

	// Algorithm and key strength review.
	weakFound := []string{}
	algos := []string{}
	for _, k := range keys {
		name := dns.AlgorithmToString[k.Algorithm]
		if name == "" {
			name = fmt.Sprintf("ALG%d", k.Algorithm)
		}
		algos = append(algos, name)
		if label, weak := weakAlgorithms[k.Algorithm]; weak {
			weakFound = append(weakFound, fmt.Sprintf("%d (%s)", k.Algorithm, label))
		}
		if k.Algorithm == 5 || k.Algorithm == 7 || k.Algorithm == 8 || k.Algorithm == 10 {
			if raw, derr := base64.StdEncoding.DecodeString(k.PublicKey); derr == nil && len(raw)*8 < 1024 {
				weakFound = append(weakFound, fmt.Sprintf("key %d too short (~%d bits)", k.KeyTag(), len(raw)*8))
			}
		}
	}
	data["algorithms"] = utilities.UniqueStrings(algos)
	if len(weakFound) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Weak DNSSEC algorithm or key strength",
			"The zone uses deprecated or weak DNSSEC algorithms: "+strings.Join(utilities.UniqueStrings(weakFound), ", ")+".").
			WithEvidence(utilities.Evidence(domain, "DNSKEY", strings.Join(utilities.UniqueStrings(algos), ", "))).
			WithReference("RFC 8624").WithTag("dnssec", "weak-crypto"))
	}

	// RRSIG validation window (DO bit set).
	doMsg := new(dns.Msg)
	doMsg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	doMsg.RecursionDesired = true
	doMsg.SetEdns0(1232, true)
	var sigs []*dns.RRSIG
	if doResp, derr := deps.Resolver.Exchange(ctx, doMsg); derr == nil && doResp != nil {
		for _, rr := range doResp.Answer {
			if s, ok := rr.(*dns.RRSIG); ok {
				sigs = append(sigs, s)
			}
		}
	}
	data["rrsig_count"] = len(sigs)
	now := uint32(time.Now().Unix())
	expired, premature := []string{}, []string{}
	for _, s := range sigs {
		if s.Expiration < now {
			expired = append(expired, fmt.Sprintf("%s exp=%s", dns.TypeToString[s.TypeCovered], time.Unix(int64(s.Expiration), 0).UTC().Format(time.RFC3339)))
		}
		if s.Inception > now {
			premature = append(premature, fmt.Sprintf("%s inc=%s", dns.TypeToString[s.TypeCovered], time.Unix(int64(s.Inception), 0).UTC().Format(time.RFC3339)))
		}
	}
	if len(expired) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Expired RRSIG signature",
			"DNSSEC signatures are expired: "+strings.Join(expired, ", ")+". Validating resolvers will return SERVFAIL.").
			WithStatus("verified").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(domain, "RRSIG", strings.Join(expired, ", "))).
			WithReference("RFC 4035").WithTag("dnssec", "expired-signature"))
	}
	if len(premature) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Premature RRSIG signature",
			"DNSSEC signatures are not yet valid (inception in the future): "+strings.Join(premature, ", ")+".").
			WithEvidence(utilities.Evidence(domain, "RRSIG", strings.Join(premature, ", "))).
			WithTag("dnssec"))
	}

	// NSEC zone walking.
	nsecNames := walkNSEC(ctx, deps, domain, opts.Depth)
	data["nsec_walked_names"] = nsecNames
	if len(nsecNames) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"NSEC zone walking reveals zone names (exposure)",
			fmt.Sprintf("NSEC records allow enumerating zone names. %d name(s) were walked, for example: %s. This is an exposure/impact question: some zones accept enumeration, but sensitive internal names should not be enumerable.", len(nsecNames), strings.Join(sample(nsecNames, 5), ", "))).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithRemediation("Consider NSEC3 (with opt-out) or minimize NSEC span exposure if zone names are sensitive.").
			WithEvidence(utilities.Evidence(domain, "NSEC", strings.Join(sample(nsecNames, 10), ", "))).
			WithReference("CWE-200", "RFC 4035").WithTag("dnssec", "enumeration"))
	}

	// NSEC3PARAM hardening: high iteration counts amplify validator CPU work
	// (CVE-2023-50868) and RFC 9276 recommends zero iterations.
	ns3Ans, _ := deps.Resolver.Query(ctx, domain, dns.TypeNSEC3PARAM)
	nsec3Params := []string{}
	maxIter := 0
	for _, rr := range ns3Ans {
		p, ok := rr.(*dns.NSEC3PARAM)
		if !ok {
			continue
		}
		nsec3Params = append(nsec3Params, fmt.Sprintf("hash=%d flags=%d iterations=%d salt=%q", p.Hash, p.Flags, p.Iterations, p.Salt))
		if int(p.Iterations) > maxIter {
			maxIter = int(p.Iterations)
		}
	}
	if len(nsec3Params) > 0 {
		data["nsec3param"] = nsec3Params
		data["nsec3_max_iterations"] = maxIter
		if maxIter > 0 {
			severity := models.SeverityLow
			title := "NSEC3 iterations above RFC 9276 recommendation"
			if maxIter > 100 {
				severity = models.SeverityMedium
				title = "Excessive NSEC3 iteration count"
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), severity, domain,
				title,
				fmt.Sprintf("NSEC3PARAM advertises %d iteration(s) (%s). Non-zero NSEC3 iterations increase validator CPU cost and enable CPU-exhaustion attacks (for example CVE-2023-50868). RFC 9276 recommends iterations=0.", maxIter, strings.Join(nsec3Params, "; "))).
				WithEvidence(utilities.Evidence(domain, "NSEC3PARAM", strings.Join(nsec3Params, "; "))).
				WithRemediation("Set NSEC3 iterations to 0 (RFC 9276) and reduce the salt/rotation burden; keep validator load low.").
				WithReference("RFC 9276", "CVE-2023-50868").
				WithTag("dnssec", "nsec3", "hardening"))
		}
	}

	data["dnssec_enabled"] = dnskeyPresent
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func walkNSEC(ctx context.Context, deps core.Deps, domain string, depth int) []string {
	limit := 30
	if depth > 0 && depth*10 < limit {
		limit = depth * 10
	}
	if limit < 5 {
		limit = 5
	}
	seen := map[string]bool{}
	var names []string
	cur := domain
	for i := 0; i < limit; i++ {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(cur), dns.TypeNSEC)
		msg.RecursionDesired = true
		msg.SetEdns0(1232, true)
		resp, err := deps.Resolver.Exchange(ctx, msg)
		if err != nil || resp == nil {
			break
		}
		var nsec *dns.NSEC
		for _, rr := range resp.Answer {
			if n, ok := rr.(*dns.NSEC); ok {
				nsec = n
				break
			}
		}
		if nsec == nil {
			break
		}
		owner := strings.TrimSuffix(strings.ToLower(nsec.Hdr.Name), ".")
		if owner != "" && owner != domain && strings.HasSuffix(owner, "."+domain) && !seen[owner] {
			seen[owner] = true
			names = append(names, owner)
		}
		next := strings.TrimSuffix(strings.ToLower(nsec.NextDomain), ".")
		if next == "" || next == cur || next == domain || seen[next] {
			break
		}
		if next != domain && !strings.HasSuffix(next, "."+domain) {
			break
		}
		if seen[cur] && owner == cur {
			// continue following the chain
		}
		seen[cur] = true
		cur = next
	}
	return names
}

func sample(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}
