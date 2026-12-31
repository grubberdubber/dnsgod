// Package mail implements assessment.mail: email DNS security assessment
// (MX, SPF, DMARC, DKIM selectors, MTA-STS, TLS-RPT, BIMI).
package mail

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

// Module implements assessment.mail.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.mail" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Email DNS security assessment: MX, SPF, DMARC, DKIM selectors, MTA-STS, TLS-RPT and BIMI checks."
}

var defaultDKIMSelectors = []string{
	"default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2",
}

// Run executes email security checks.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.mail: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}

	// --- MX ---
	mxAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeMX)
	mxList := []map[string]any{}
	mxIPs := map[string][]string{}
	nullMX := false
	for _, rr := range mxAns {
		mx, ok := rr.(*dns.MX)
		if !ok {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(mx.Mx), ".")
		if host == "" {
			nullMX = true
			mxList = append(mxList, map[string]any{"host": ".", "preference": mx.Preference, "null_mx": true})
			continue
		}
		entry := map[string]any{"host": host, "preference": mx.Preference}
		if err := deps.Guard.ValidateDomain(host); err == nil {
			ips := []string{}
			if aAns, aerr := deps.Resolver.Query(ctx, host, dns.TypeA); aerr == nil {
				for _, ar := range aAns {
					if a, ok := ar.(*dns.A); ok {
						ips = append(ips, a.A.String())
					}
				}
			}
			if aaaaAns, aerr := deps.Resolver.Query(ctx, host, dns.TypeAAAA); aerr == nil {
				for _, ar := range aaaaAns {
					if a, ok := ar.(*dns.AAAA); ok {
						ips = append(ips, a.AAAA.String())
					}
				}
			}
			if len(ips) == 0 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, host,
					"MX host does not resolve",
					fmt.Sprintf("MX %s (preference %d) for %s has no A/AAAA record. Mail delivery to this host fails.", host, mx.Preference, domain)).
					WithEvidence(utilities.Evidence(host, "A", "no address record")).
					WithTag("email", "mx"))
			}
			for _, ipStr := range ips {
				if ip := net.ParseIP(ipStr); ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, host,
						"MX host resolves to a private or special IP address",
						fmt.Sprintf("MX %s resolves to %s, which is not a public mail server address.", host, ipStr)).
						WithEvidence(utilities.Evidence(host, "A", ipStr)).
						WithTag("email", "mx"))
				}
			}
			if len(ips) > 0 {
				mxIPs[host] = ips
			}
			entry["ips"] = ips
		}
		mxList = append(mxList, entry)
	}
	if len(mxList) == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No MX records (domain does not receive mail)",
			fmt.Sprintf("%s publishes no MX records. This is expected for non-mail domains.", domain)).
			WithEvidence(utilities.Evidence(domain, "MX", "no MX records")).
			WithTag("email", "mx"))
	} else if nullMX {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Null MX declared",
			fmt.Sprintf("%s publishes a Null MX (0 .) and explicitly does not accept mail.", domain)).
			WithEvidence(utilities.Evidence(domain, "MX", "0 .")).
			WithReference("RFC 7505").WithTag("email", "mx"))
	}
	data["mx"] = mxList
	data["mx_ips"] = mxIPs
	data["null_mx"] = nullMX

	// --- SPF ---
	apexTXT, _ := deps.Resolver.Query(ctx, domain, dns.TypeTXT)
	spfRecords := []string{}
	for _, rr := range apexTXT {
		if t, ok := rr.(*dns.TXT); ok {
			v := strings.TrimSpace(joinTXT(t.Txt))
			if strings.HasPrefix(strings.ToLower(v), "v=spf1") {
				spfRecords = append(spfRecords, v)
			}
		}
	}
	spfLookups := 0
	if len(spfRecords) == 0 {
		hasMX := len(mxList) > 0 && !nullMX
		sev := models.SeverityMedium
		cls := models.ClassificationSecurity
		desc := fmt.Sprintf("%s has no SPF TXT record. Receivers cannot distinguish authorized senders, which enables spoofing of the domain.", domain)
		if !hasMX {
			sev = models.SeverityInfo
			cls = models.ClassificationObservation
			desc = fmt.Sprintf("%s has no SPF TXT record, but it publishes no MX records (non-mail domain). Add SPF if mail sending is enabled.", domain)
		}
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), sev, domain,
			"SPF record missing", desc).
			WithEvidence(utilities.Evidence(domain, "TXT", "no v=spf1 record")).
			WithReference("RFC 7208", "CWE-290").WithTag("email", "spf").
			WithClassification(cls).WithAssetType("domain").WithRecordType("TXT"))
	} else {
		if len(spfRecords) > 1 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Multiple SPF records published",
				fmt.Sprintf("%d SPF records exist at %s. RFC 7208 requires exactly one; multiple records cause a permerror.", len(spfRecords), domain)).
				WithEvidence(utilities.Evidence(domain, "TXT", strings.Join(spfRecords, " | "))).
				WithReference("RFC 7208").WithTag("email", "spf"))
		}
		spf := spfRecords[0]
		spfLookups = spfLookupCount(spf)
		switch qual := spfAllQualifier(spf); qual {
		case "+":
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
				"SPF allows all senders (+all)",
				fmt.Sprintf("SPF record %q ends with +all. Any host can send mail as %s.", spf, domain)).
				WithEvidence(utilities.Evidence(domain, "TXT", spf)).
				WithReference("RFC 7208", "CWE-290").WithTag("email", "spf"))
		case "~":
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"SPF softfail (~all)",
				fmt.Sprintf("SPF record %q uses ~all. Unauthorized mail is marked as softfail instead of being rejected.", spf)).
				WithEvidence(utilities.Evidence(domain, "TXT", spf)).
				WithReference("RFC 7208").WithTag("email", "spf"))
		case "?":
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"SPF neutral policy (?all)",
				fmt.Sprintf("SPF record %q uses ?all. Unauthorized senders produce a neutral result and no protection.", spf)).
				WithEvidence(utilities.Evidence(domain, "TXT", spf)).
				WithReference("RFC 7208").WithTag("email", "spf"))
		case "":
			if !strings.Contains(strings.ToLower(spf), "redirect=") {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"SPF record has no all mechanism",
					fmt.Sprintf("SPF record %q has no all mechanism. Unauthorized senders get a neutral result by default; add -all (or ~all) to define the default policy.", spf)).
					WithEvidence(utilities.Evidence(domain, "TXT", spf)).
					WithReference("RFC 7208").WithTag("email", "spf"))
			}
		}
		if spfLookups > 10 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"SPF exceeds the 10 DNS lookup limit",
				fmt.Sprintf("SPF record %q counts %d DNS-lookup mechanisms (include, a, mx, ptr, exists, redirect). RFC 7208 limits this to 10; exceeding the limit causes a permerror.", spf, spfLookups)).
				WithEvidence(utilities.Evidence(domain, "TXT", spf)).
				WithReference("RFC 7208").WithTag("email", "spf"))
		}
	}
	data["spf"] = spfRecords
	data["spf_lookups"] = spfLookups

	// --- DMARC ---
	dmarcName := "_dmarc." + domain
	dmarcVal := ""
	if dmarcAns, derr := deps.Resolver.Query(ctx, dmarcName, dns.TypeTXT); derr == nil {
		for _, rr := range dmarcAns {
			if t, ok := rr.(*dns.TXT); ok {
				v := strings.TrimSpace(joinTXT(t.Txt))
				if strings.HasPrefix(strings.ToLower(v), "v=dmarc1") {
					dmarcVal = v
					break
				}
			}
		}
	}
	data["dmarc"] = dmarcVal
	if dmarcVal == "" {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, dmarcName,
			"DMARC record missing",
			fmt.Sprintf("%s has no DMARC record. Receivers cannot apply a domain-level policy for failed SPF/DKIM alignment.", dmarcName)).
			WithEvidence(utilities.Evidence(dmarcName, "TXT", "no v=DMARC1 record")).
			WithReference("RFC 7489").WithTag("email", "dmarc"))
	} else {
		tags := parseDMARCTags(dmarcVal)
		policy := strings.ToLower(tags["p"])
		switch policy {
		case "none":
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, dmarcName,
				"DMARC policy is none (monitor only)",
				fmt.Sprintf("DMARC record %q uses p=none. Failing mail is only reported and not quarantined or rejected.", dmarcVal)).
				WithEvidence(utilities.Evidence(dmarcName, "TXT", dmarcVal)).
				WithReference("RFC 7489").WithTag("email", "dmarc"))
		case "quarantine", "reject":
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, dmarcName,
				"DMARC policy enforced: "+policy,
				fmt.Sprintf("DMARC record %q enforces p=%s.", dmarcVal, policy)).
				WithEvidence(utilities.Evidence(dmarcName, "TXT", dmarcVal)).
				WithReference("RFC 7489").WithTag("email", "dmarc"))
		default:
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, dmarcName,
				"DMARC record has no valid policy",
				fmt.Sprintf("DMARC record %q does not contain a valid p= tag (none, quarantine or reject). Receivers may ignore the record.", dmarcVal)).
				WithEvidence(utilities.Evidence(dmarcName, "TXT", dmarcVal)).
				WithReference("RFC 7489").WithTag("email", "dmarc"))
		}
		if strings.EqualFold(strings.TrimSpace(tags["pct"]), "0") {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, dmarcName,
				"DMARC pct=0 disables enforcement",
				fmt.Sprintf("DMARC record %q sets pct=0, so the policy applies to no messages.", dmarcVal)).
				WithEvidence(utilities.Evidence(dmarcName, "TXT", dmarcVal)).
				WithReference("RFC 7489").WithTag("email", "dmarc"))
		}
	}

	// SPF+DMARC correlation: an enforcing DMARC policy constrains spoofing
	// even when SPF is absent, so the finding becomes a low recommendation.
	if utilities.DMARCEnforcingPolicy(dmarcVal) {
		for i := range findings {
			if findings[i].Title != "SPF record missing" {
				continue
			}
			if findings[i].Severity == models.SeverityMedium || findings[i].Severity == models.SeverityLow {
				findings[i].Severity = models.SeverityLow
				findings[i].Classification = models.ClassificationRecommendation
				findings[i].Description = fmt.Sprintf("%s has no SPF TXT record, but DMARC enforces a reject/quarantine policy for the domain and subdomains. DMARC limits spoofing impact; publish SPF for alignment and reliable delivery.", domain)
			}
		}
	}

	// --- DKIM selectors ---
	selectors := append([]string(nil), defaultDKIMSelectors...)
	if v := opts.ExtraValue("dkim_selectors", ""); v != "" {
		selectors = nil
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				selectors = append(selectors, s)
			}
		}
	}
	dkimFound := []string{}
	for _, sel := range selectors {
		name := sel + "._domainkey." + domain
		ans, derr := deps.Resolver.Query(ctx, name, dns.TypeTXT)
		if derr != nil {
			continue
		}
		for _, rr := range ans {
			t, ok := rr.(*dns.TXT)
			if !ok {
				continue
			}
			v := strings.TrimSpace(joinTXT(t.Txt))
			if !strings.HasPrefix(strings.ToLower(v), "v=dkim1") {
				continue
			}
			if dkimPublicKey(v) == "" {
				continue
			}
			dkimFound = append(dkimFound, sel)
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, name,
				"DKIM selector found: "+sel,
				"DKIM public key published at "+name+".").
				WithEvidence(utilities.Evidence(name, "TXT", v)).
				WithReference("RFC 6376").WithTag("email", "dkim").
				WithClassification(models.ClassificationInventory).WithAssetType("subdomain").WithRecordType("TXT"))
			break
		}
	}
	data["dkim_selectors"] = dkimFound

	// --- MTA-STS ---
	mtaTXT := ""
	if ans, qerr := deps.Resolver.Query(ctx, "_mta-sts."+domain, dns.TypeTXT); qerr == nil {
		for _, rr := range ans {
			if t, ok := rr.(*dns.TXT); ok {
				v := strings.TrimSpace(joinTXT(t.Txt))
				if strings.HasPrefix(strings.ToLower(v), "v=stsv1") {
					mtaTXT = v
					break
				}
			}
		}
	}
	data["mta_sts"] = mtaTXT
	if mtaTXT == "" {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"MTA-STS not configured",
			fmt.Sprintf("%s has no _mta-sts TXT record (v=STSv1). SMTP transport security is not enforced through MTA-STS.", domain)).
			WithEvidence(utilities.Evidence("_mta-sts."+domain, "TXT", "no v=STSv1 record")).
			WithReference("RFC 8461").WithTag("email", "mta-sts").
			WithClassification(models.ClassificationRecommendation).WithAssetType("domain").WithRecordType("TXT"))
	} else {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"MTA-STS configured",
			fmt.Sprintf("MTA-STS policy published: %s", mtaTXT)).
			WithEvidence(utilities.Evidence("_mta-sts."+domain, "TXT", mtaTXT)).
			WithReference("RFC 8461").WithTag("email", "mta-sts"))
		policyHost := "mta-sts." + domain
		if ans, qerr := deps.Resolver.Query(ctx, policyHost, dns.TypeA); qerr != nil || len(ans) == 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, policyHost,
				"MTA-STS TXT published but policy host does not resolve",
				fmt.Sprintf("_mta-sts.%s publishes a policy, but %s has no A record. Receivers cannot fetch the policy file.", domain, policyHost)).
				WithEvidence(utilities.Evidence(policyHost, "A", "no address record")).
				WithReference("RFC 8461").WithTag("email", "mta-sts"))
		}
	}

	// --- TLS-RPT ---
	tlsRPT := ""
	if ans, qerr := deps.Resolver.Query(ctx, "_smtp._tls."+domain, dns.TypeTXT); qerr == nil {
		for _, rr := range ans {
			if t, ok := rr.(*dns.TXT); ok {
				v := strings.TrimSpace(joinTXT(t.Txt))
				if strings.HasPrefix(strings.ToLower(v), "v=tlsrptv1") {
					tlsRPT = v
					break
				}
			}
		}
	}
	data["tls_rpt"] = tlsRPT
	if tlsRPT != "" {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"TLS-RPT configured",
			fmt.Sprintf("TLS-RPT reporting address published: %s", tlsRPT)).
			WithEvidence(utilities.Evidence("_smtp._tls."+domain, "TXT", tlsRPT)).
			WithReference("RFC 8460").WithTag("email", "tls-rpt"))
	}

	// --- BIMI ---
	bimi := ""
	if ans, qerr := deps.Resolver.Query(ctx, "default._bimi."+domain, dns.TypeTXT); qerr == nil {
		for _, rr := range ans {
			if t, ok := rr.(*dns.TXT); ok {
				v := strings.TrimSpace(joinTXT(t.Txt))
				if strings.HasPrefix(strings.ToLower(v), "v=bimi1") {
					bimi = v
					break
				}
			}
		}
	}
	data["bimi"] = bimi
	if bimi != "" {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"BIMI record published",
			fmt.Sprintf("BIMI record found at default._bimi.%s: %s", domain, bimi)).
			WithEvidence(utilities.Evidence("default._bimi."+domain, "TXT", bimi)).
			WithTag("email", "bimi"))
	}

	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func joinTXT(parts []string) string {
	return strings.Join(parts, "")
}

func parseDMARCTags(record string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			tags[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
		}
	}
	return tags
}

// spfAllQualifier returns the qualifier (+, -, ~, ?) of the all mechanism, or ""
// when no all mechanism is present.
func spfAllQualifier(record string) string {
	fields := strings.Fields(record)
	for _, f := range fields[1:] {
		qual := "+"
		tok := strings.ToLower(f)
		if strings.ContainsRune("+-~?", rune(tok[0])) {
			qual = string(tok[0])
			tok = tok[1:]
		}
		if strings.HasPrefix(tok, "all") && (len(tok) == 3 || tok[3] == '/' || tok[3] == ':') {
			return qual
		}
	}
	return ""
}

// spfLookupCount counts DNS-lookup mechanisms in an SPF record.
func spfLookupCount(record string) int {
	count := 0
	for _, f := range strings.Fields(record)[1:] {
		tok := strings.ToLower(f)
		if strings.HasPrefix(tok, "exp=") {
			continue
		}
		if strings.HasPrefix(tok, "redirect=") {
			count++
			continue
		}
		if len(tok) > 0 && strings.ContainsRune("+-~?", rune(tok[0])) {
			tok = tok[1:]
		}
		for _, mech := range []string{"include", "a", "mx", "ptr", "exists"} {
			if tok == mech || strings.HasPrefix(tok, mech+":") || strings.HasPrefix(tok, mech+"/") {
				count++
				break
			}
		}
	}
	if count > 50 {
		count = 50
	}
	return count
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
