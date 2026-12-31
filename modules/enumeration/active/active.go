// Package active implements the enumeration.active module: record sweeps with
// email authentication and exposure checks.
package active

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/fingerprint"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements the enumeration.active plugin.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.active" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Record sweep (A, AAAA, NS, MX, TXT, SOA, CAA, DMARC, DKIM) with SPF/DMARC/CAA and exposure checks."
}

type qspec struct {
	label string
	qtype uint16
}

// Run executes the record sweep.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.active: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	types := []qspec{
		{"A", dns.TypeA},
		{"AAAA", dns.TypeAAAA},
		{"NS", dns.TypeNS},
		{"MX", dns.TypeMX},
		{"TXT", dns.TypeTXT},
		{"SOA", dns.TypeSOA},
		{"CAA", dns.TypeCAA},
	}
	records := map[string][]dns.RR{}
	recordOK := map[string]bool{}
	var lastErr error
	okCount := 0
	for _, t := range types {
		ans, qerr := deps.Resolver.Query(ctx, domain, t.qtype)
		if qerr != nil {
			lastErr = qerr
			continue
		}
		okCount++
		recordOK[t.label] = true
		records[t.label] = ans
	}
	if okCount == 0 && lastErr != nil {
		return models.Result{}, fmt.Errorf("enumeration.active: all record queries failed: %w", lastErr)
	}

	findings := []models.Finding{}
	add := func(f models.Finding) { findings = append(findings, f) }
	ev := func(name, label string, rrs []dns.RR) models.Evidence {
		return utilities.Evidence(name, label, utilities.RRsString(rrs))
	}

	// NS / SOA / MX presence.
	if recordOK["NS"] && len(utilities.AnswersByType(records["NS"], dns.TypeNS)) == 0 {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"No NS records returned", "The apex returned no NS records; delegation may be broken or the domain parked.").
			WithEvidence(ev(domain, "NS", records["NS"])))
	}
	if recordOK["MX"] && len(utilities.AnswersByType(records["MX"], dns.TypeMX)) == 0 {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No MX records found", "No mail exchanger is published for the domain.").
			WithEvidence(ev(domain, "MX", records["MX"])))
	}
	if recordOK["SOA"] && len(utilities.AnswersByType(records["SOA"], dns.TypeSOA)) == 0 {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"No SOA record returned", "The apex has no SOA record; negative caching and serial tracking may be affected.").
			WithEvidence(ev(domain, "SOA", records["SOA"])))
	}

	// Private IP exposure.
	var privateIPs []string
	for _, rrs := range [][]dns.RR{records["A"], records["AAAA"]} {
		for _, rr := range rrs {
			switch v := rr.(type) {
			case *dns.A:
				if isPrivate(v.A) {
					privateIPs = append(privateIPs, v.A.String())
				}
			case *dns.AAAA:
				if isPrivate(v.AAAA) {
					privateIPs = append(privateIPs, v.AAAA.String())
				}
			}
		}
	}
	if len(privateIPs) > 0 {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Private IP address exposed in public DNS",
			"The public zone publishes private or loopback addresses: "+strings.Join(privateIPs, ", ")+". This leaks internal addressing and can enable rebinding.").
			WithEvidence(utilities.Evidence(domain, "A/AAAA", strings.Join(privateIPs, ", "))).
			WithReference("CWE-200").WithTag("exposure", "dns-rebinding"))
	}

	// TXT analysis.
	txts := txtStrings(records["TXT"])
	var spf []string
	secretHits := []string{}
	verification := map[string]string{}
	for _, t := range txts {
		trimmed := strings.TrimSpace(t)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "v=spf1") {
			spf = append(spf, trimmed)
			continue
		}
		for _, kw := range []string{"password", "passwd", "secret", "token", "api_key", "apikey", "private_key", "aws_secret"} {
			if strings.Contains(lower, kw) {
				secretHits = append(secretHits, trimmed)
				break
			}
		}
		if provider, ok := fingerprint.MatchVerification(trimmed); ok {
			verification[provider] = trimmed
		}
	}
	if len(spf) == 0 {
		sev := models.SeverityMedium
		cls := models.ClassificationSecurity
		desc := "No v=spf1 TXT record was found. The domain does not restrict sending sources, so spoofed mail is easier."
		if recordOK["MX"] && len(utilities.AnswersByType(records["MX"], dns.TypeMX)) == 0 {
			sev = models.SeverityInfo
			cls = models.ClassificationObservation
			desc = "No v=spf1 TXT record was found, but the domain publishes no MX records (non-mail domain). Add SPF if mail sending is enabled."
		}
		add(models.NewFinding(m.Name(), m.Category(), sev, domain,
			"SPF record missing", desc).
			WithEvidence(utilities.Evidence(domain, "TXT", utilities.RRsString(records["TXT"]))).
			WithReference("CWE-290").WithClassification(cls).WithAssetType("domain").WithRecordType("TXT"))
	} else {
		if len(spf) > 1 {
			add(models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Multiple SPF records",
				fmt.Sprintf("%d SPF records are published. Multiple SPF records are invalid and receivers may ignore the policy.", len(spf))).
				WithEvidence(utilities.Evidence(domain, "TXT", strings.Join(spf, " | "))).
				WithReference("RFC 7208"))
		}
		joined := strings.ToLower(strings.Join(spf, " "))
		if strings.Contains(joined, "+all") {
			add(models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
				"Permissive SPF policy (+all)",
				"The SPF policy authorizes any sender (+all). Anyone can spoof mail from this domain.").
				WithEvidence(utilities.Evidence(domain, "TXT", strings.Join(spf, " | "))).
				WithReference("CWE-290"))
		} else if strings.Contains(joined, "~all") || strings.Contains(joined, "?all") {
			add(models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"Permissive SPF policy (softfail/neutral)",
				"The SPF policy uses ~all or ?all instead of -all, so spoofed mail may still be delivered.").
				WithEvidence(utilities.Evidence(domain, "TXT", strings.Join(spf, " | "))))
		}
	}
	if len(secretHits) > 0 {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Potential secret exposed in TXT record",
			"A TXT record contains strings that look like credentials or tokens. Review the record and rotate exposed values.").
			WithEvidence(utilities.Evidence(domain, "TXT", strings.Join(secretHits, " | "))).
			WithReference("CWE-200").WithTag("exposure"))
	}
	for provider, value := range verification {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Provider verification TXT record present: "+provider,
			"A TXT verification record for "+provider+" remains published. Verify that the third-party service is still active.").
			WithEvidence(utilities.Evidence(domain, "TXT", value)).
			WithClassification(models.ClassificationInventory).WithAssetType("domain").WithRecordType("TXT"))
	}

	// DMARC.
	dmarcName := "_dmarc." + domain
	dmarcAns, dmarcErr := deps.Resolver.Query(ctx, dmarcName, dns.TypeTXT)
	dmarcTXT := txtStrings(dmarcAns)
	var dmarcVal string
	for _, t := range dmarcTXT {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
			dmarcVal = strings.TrimSpace(t)
			break
		}
	}
	if dmarcErr == nil && dmarcVal == "" {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, dmarcName,
			"DMARC record missing", "No v=DMARC1 record was found at _dmarc."+domain+". Reporting and enforcement are unavailable.").
			WithEvidence(utilities.Evidence(dmarcName, "TXT", "no v=DMARC1 record")).
			WithReference("RFC 7489", "CWE-290"))
	} else if strings.Contains(strings.ToLower(dmarcVal), "p=none") {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityLow, dmarcName,
			"DMARC policy is none (monitor only)",
			fmt.Sprintf("DMARC record %q uses p=none. Failing mail is only reported and not quarantined or rejected.", dmarcVal)).
			WithEvidence(utilities.Evidence(dmarcName, "TXT", dmarcVal)).
			WithReference("RFC 7489").WithTag("email", "dmarc"))
	}

	// SPF+DMARC correlation: enforcing DMARC lowers missing SPF to a
	// recommendation even when the domain has MX records.
	if utilities.DMARCEnforcingPolicy(dmarcVal) {
		for i := range findings {
			if findings[i].Title != "SPF record missing" {
				continue
			}
			if findings[i].Severity == models.SeverityMedium || findings[i].Severity == models.SeverityLow {
				findings[i].Severity = models.SeverityLow
				findings[i].Classification = models.ClassificationRecommendation
				findings[i].Description = "No v=spf1 TXT record was found, but DMARC enforces a reject/quarantine policy for the domain and subdomains. DMARC limits spoofing impact; publish SPF for alignment and reliable delivery."
			}
		}
	}

	// CAA. Only report absence when the CAA query itself succeeded.
	if recordOK["CAA"] && len(utilities.AnswersByType(records["CAA"], dns.TypeCAA)) == 0 {
		add(models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"CAA record missing",
			"No CAA record restricts which certificate authorities may issue certificates for this domain.").
			WithEvidence(utilities.Evidence(domain, "CAA", "no CAA records returned")).
			WithReference("RFC 8659").
			WithClassification(models.ClassificationRecommendation).WithAssetType("domain").WithRecordType("CAA"))
	}

	// DKIM common selectors.
	selectors := []string{"default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2"}
	dkimFound := []string{}
	for _, sel := range selectors {
		name := sel + "._domainkey." + domain
		ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeTXT)
		if qerr != nil {
			continue
		}
		for _, t := range txtStrings(ans) {
			val := strings.TrimSpace(t)
			if !strings.HasPrefix(strings.ToLower(val), "v=dkim1") {
				continue
			}
			// Ignore wildcard/revoked records with an empty public key (p=).
			if dkimPublicKey(val) == "" {
				continue
			}
			dkimFound = append(dkimFound, sel)
			add(models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"DKIM selector found: "+sel,
				"DKIM public key published at "+name).
				WithEvidence(utilities.Evidence(name, "TXT", val)).
				WithAsset(name).WithAssetType("subdomain").WithRecordType("TXT").
				WithClassification(models.ClassificationInventory))
			break
		}
	}

	data := map[string]any{
		"records":        rrMap(records),
		"spf":            spf,
		"dmarc":          dmarcVal,
		"dkim_selectors": dkimFound,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func dkimPublicKey(txt string) string {
	for _, part := range strings.Split(txt, ";") {
		p := strings.TrimSpace(part)
		if len(p) >= 2 && (p[0] == 'p' || p[0] == 'P') && p[1] == '=' {
			return strings.TrimSpace(p[2:])
		}
	}
	return ""
}

func txtStrings(rrs []dns.RR) []string {
	var out []string
	for _, rr := range rrs {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	return out
}

func rrMap(records map[string][]dns.RR) map[string][]string {
	out := make(map[string][]string, len(records))
	for k, v := range records {
		out[k] = []string{}
		for _, rr := range v {
			out[k] = append(out[k], rr.String())
		}
	}
	return out
}

func isPrivate(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}
