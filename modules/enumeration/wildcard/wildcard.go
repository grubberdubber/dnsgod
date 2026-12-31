// Package wildcard implements enumeration.wildcard: wildcard DNS detection and
// private-address catch-all assessment.
package wildcard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements enumeration.wildcard.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.wildcard" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Wildcard DNS detection: random-label probes, catch-all answers and private/special IP wildcard targets."
}

// Run probes random labels below the target domain.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.wildcard: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	probes := 3
	if v := strings.TrimSpace(opts.ExtraValue("probes", "")); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n >= 1 && n <= 10 {
			probes = n
		}
	}

	findings := []models.Finding{}
	probeNames := []string{}
	responses := map[string][]string{}
	var ips []string
	var cnames []string
	resolved := 0

	for i := 0; i < probes; i++ {
		if err := ctx.Err(); err != nil {
			break
		}
		name := "dnsgod-wc-" + randomLabel() + "." + domain
		probeNames = append(probeNames, name)
		got := false

		if ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeA); qerr == nil {
			for _, rr := range ans {
				if a, ok := rr.(*dns.A); ok {
					ip := a.A.String()
					ips = append(ips, ip)
					responses[name] = append(responses[name], "A "+ip)
					got = true
				}
			}
		}
		if ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeAAAA); qerr == nil {
			for _, rr := range ans {
				if a, ok := rr.(*dns.AAAA); ok {
					ip := a.AAAA.String()
					ips = append(ips, ip)
					responses[name] = append(responses[name], "AAAA "+ip)
					got = true
				}
			}
		}
		if !got {
			if ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeCNAME); qerr == nil {
				for _, rr := range ans {
					if c, ok := rr.(*dns.CNAME); ok {
						target := strings.TrimSuffix(strings.ToLower(c.Target), ".")
						cnames = append(cnames, target)
						responses[name] = append(responses[name], "CNAME "+target)
						got = true
					}
				}
			}
		}
		if got {
			resolved++
		}
	}

	ips = utilities.UniqueStrings(ips)
	cnames = utilities.UniqueStrings(cnames)
	isWildcard := resolved > 0
	data := map[string]any{
		"wildcard":       isWildcard,
		"probes":         probeNames,
		"probes_sent":    len(probeNames),
		"probes_matched": resolved,
		"answers":        responses,
		"wildcard_ips":   ips,
		"cnames":         cnames,
	}

	probeEvidence := func() []models.Evidence {
		ev := make([]models.Evidence, 0, len(probeNames))
		for _, name := range probeNames {
			resp := strings.Join(responses[name], ", ")
			if resp == "" {
				resp = "no A/AAAA/CNAME answer"
			}
			ev = append(ev, utilities.Evidence(name, "A/AAAA/CNAME", resp))
		}
		return ev
	}

	if !isWildcard {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No wildcard DNS response detected",
			fmt.Sprintf("Random labels under %s did not resolve. Enumeration and takeover results are not masked by a catch-all record.", domain)).
			WithEvidence(probeEvidence()...).
			WithTag("wildcard", "enumeration"))
		return utilities.Result(m.Name(), target, started, findings, data), nil
	}

	firstResp := ""
	for _, name := range probeNames {
		if vals := responses[name]; len(vals) > 0 {
			firstResp = strings.Join(vals, ", ")
			break
		}
	}
	findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
		"Wildcard DNS response detected",
		fmt.Sprintf("%d of %d random labels under %s resolved (%s). A catch-all wildcard can mask subdomain takeovers and produce false positives in enumeration; filter results against the wildcard signature.",
			resolved, len(probeNames), domain, firstResp)).
		WithEvidence(probeEvidence()...).
		WithOccurrences(resolved).
		WithStatus("observed").WithConfidence(models.ConfidenceHigh).
		WithReference("CWE-1006").WithTag("wildcard", "enumeration"))

	var special []string
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			special = append(special, ipStr)
		}
	}
	if len(special) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Wildcard resolves to private or special IP addresses",
			fmt.Sprintf("The wildcard for %s resolves to non-public addresses: %s. Any subdomain, including attacker-chosen names, points into internal address space; this can bypass SSRF filters and supports DNS rebinding attacks.",
				domain, strings.Join(special, ", "))).
			WithEvidence(utilities.Evidence(probeNames[0], "A/AAAA", special)).
			WithReference("CWE-350", "CWE-918").WithTag("wildcard", "ssrf", "rebinding"))
	}

	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func randomLabel() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
