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
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"DNSSEC not enabled",
			"No DNSKEY records were returned for the zone. The domain lacks cryptographic authenticity and integrity protection.").
			WithEvidence(utilities.Evidence(domain, "DNSKEY", utilities.RRsString(keyAns))).
			WithReference("CWE-345").WithTag("dnssec"))
	}

	// DS record at the parent.
	dsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeDS)
	dsCount := len(utilities.AnswersByType(dsAns, dns.TypeDS))
	data["ds_count"] = dsCount
	if dnskeyPresent && dsCount == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Missing DS record (broken DNSSEC chain)",
			"The zone publishes DNSKEY records but no DS record exists at the parent. Validating resolvers treat the delegation as insecure or bogus.").
			WithEvidence(utilities.Evidence(domain, "DS", utilities.RRsString(dsAns))).
			WithReference("RFC 4035").WithTag("dnssec"))
	}
	if !dnskeyPresent && dsCount > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Orphaned DS record",
			"A DS record exists at the parent but the zone publishes no DNSKEY records. This breaks DNSSEC validation.").
			WithEvidence(utilities.Evidence(domain, "DS", utilities.RRsString(dsAns))).
			WithReference("RFC 4035").WithTag("dnssec"))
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
			WithEvidence(utilities.Evidence(domain, "RRSIG", strings.Join(expired, ", "))).
			WithReference("RFC 4035").WithTag("dnssec"))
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
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"NSEC zone walking exposes zone contents",
			fmt.Sprintf("NSEC records allow enumerating zone names. %d name(s) were walked, for example: %s.", len(nsecNames), strings.Join(sample(nsecNames, 5), ", "))).
			WithEvidence(utilities.Evidence(domain, "NSEC", strings.Join(sample(nsecNames, 10), ", "))).
			WithReference("CWE-200", "RFC 4035").WithTag("dnssec", "enumeration"))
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
