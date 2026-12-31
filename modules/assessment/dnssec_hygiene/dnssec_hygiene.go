// Package dnssec_hygiene implements assessment.dnssec_hygiene: DNSKEY flags,
// SEP/Zone key roles, revoked keys and DS digest algorithm hygiene.
package dnssec_hygiene

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.dnssec_hygiene.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.dnssec_hygiene" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNSSEC key hygiene: DNSKEY protocol/flags, SEP/Zone key roles, revoked keys, DS digest algorithm strength and multi-algorithm rollover state."
}

// Run checks DNSKEY and DS hygiene for the zone.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.dnssec_hygiene: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	keyAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeDNSKEY)
	dsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeDS)
	keys := []*dns.DNSKEY{}
	for _, rr := range keyAns {
		if k, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, k)
		}
	}
	dsList := []*dns.DS{}
	for _, rr := range dsAns {
		if ds, ok := rr.(*dns.DS); ok {
			dsList = append(dsList, ds)
		}
	}
	if len(keys) == 0 {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"DNSSEC key hygiene skipped: no DNSKEY records",
				"The zone does not publish DNSKEY records, so DNSKEY/DS hygiene checks do not apply.").
				WithTag("dnssec", "hygiene", "skipped"),
		}, map[string]any{"skipped": "no DNSKEY", "ds_count": len(dsList)}), nil
	}

	findings := []models.Finding{}
	keySummaries := []map[string]any{}
	algorithms := map[string]bool{}
	hasSEP := false
	hasZone := false
	revoked := []string{}
	badProtocol := []string{}

	for _, k := range keys {
		algName := dns.AlgorithmToString[k.Algorithm]
		if algName == "" {
			algName = fmt.Sprintf("ALG%d", k.Algorithm)
		}
		algorithms[algName] = true
		sep := k.Flags&0x0001 != 0
		zoneKey := k.Flags&0x0100 != 0
		isRevoked := k.Flags&0x0080 != 0
		if sep {
			hasSEP = true
		}
		if zoneKey {
			hasZone = true
		}
		tag := fmt.Sprintf("keytag=%d alg=%s flags=%d", k.KeyTag(), algName, k.Flags)
		if isRevoked {
			revoked = append(revoked, tag)
		}
		if k.Protocol != 3 {
			badProtocol = append(badProtocol, fmt.Sprintf("keytag=%d protocol=%d", k.KeyTag(), k.Protocol))
		}
		keySummaries = append(keySummaries, map[string]any{
			"keytag":    k.KeyTag(),
			"algorithm": algName,
			"flags":     k.Flags,
			"sep":       sep,
			"zone_key":  zoneKey,
			"revoked":   isRevoked,
			"protocol":  k.Protocol,
		})
	}

	if len(revoked) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Revoked DNSKEY published in zone",
			"DNSKEY record(s) carry the REVOKE flag: "+strings.Join(revoked, ", ")+". Revoked keys must not validate signatures; publish and manage them intentionally.").
			WithEvidence(utilities.Evidence(domain, "DNSKEY", strings.Join(revoked, ", "))).
			WithReference("RFC 5011").WithTag("dnssec", "hygiene", "revoked-key"))
	}
	if len(badProtocol) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"DNSKEY has invalid protocol field",
			"DNSKEY protocol must be 3 per RFC 4034: "+strings.Join(badProtocol, ", ")+".").
			WithEvidence(utilities.Evidence(domain, "DNSKEY", strings.Join(badProtocol, ", "))).
			WithReference("RFC 4034").WithTag("dnssec", "hygiene"))
	}
	if !hasSEP {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"No DNSKEY with SEP (KSK) flag",
			"The zone publishes DNSKEY records without the SEP (Secure Entry Point) flag. Validators expect a key-signing key flagged as SEP for DS matching and trust-anchor rollover.").
			WithEvidence(utilities.Evidence(domain, "DNSKEY", "no key with flags&1 (SEP)")).
			WithReference("RFC 4034", "RFC 4035").WithTag("dnssec", "hygiene", "key-role"))
	}
	if !hasZone {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"No DNSKEY with Zone Key flag",
			"The zone publishes DNSKEY records without the Zone Key (ZONE) flag. These keys cannot validate zone data per RFC 4035.").
			WithEvidence(utilities.Evidence(domain, "DNSKEY", "no key with flags&256 (ZONE)")).
			WithReference("RFC 4035").WithTag("dnssec", "hygiene", "key-role"))
	}

	algList := make([]string, 0, len(algorithms))
	for a := range algorithms {
		algList = append(algList, a)
	}
	sort.Strings(algList)
	if len(algList) > 1 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Multiple DNSSEC algorithms present (rollover or mixed state)",
			"The zone publishes DNSKEY records with multiple algorithms: "+strings.Join(algList, ", ")+". This is normal during an algorithm rollover; verify old keys are removed after the DS transition.").
			WithEvidence(utilities.Evidence(domain, "DNSKEY", strings.Join(algList, ", "))).
			WithTag("dnssec", "hygiene", "rollover"))
	}

	sha1DS := []string{}
	for _, ds := range dsList {
		tag := fmt.Sprintf("keytag=%d alg=%d digest=%d", ds.KeyTag, ds.Algorithm, ds.DigestType)
		if ds.DigestType == dns.SHA1 {
			sha1DS = append(sha1DS, tag)
		}
	}
	if len(sha1DS) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"Parent DS uses deprecated SHA-1 digest",
			"DS record(s) use SHA-1 digest type 1: "+strings.Join(sha1DS, ", ")+". RFC 8624 recommends SHA-256 (digest type 2); SHA-1 DS records weaken the chain of trust.").
			WithEvidence(utilities.Evidence(domain, "DS", strings.Join(sha1DS, ", "))).
			WithReference("RFC 8624").WithTag("dnssec", "hygiene", "weak-crypto"))
	}

	data := map[string]any{
		"keys":          keySummaries,
		"key_count":     len(keys),
		"ds_count":      len(dsList),
		"algorithms":    algList,
		"has_sep":       hasSEP,
		"has_zone_key":  hasZone,
		"revoked_keys":  revoked,
		"sha1_ds_count": len(sha1DS),
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
