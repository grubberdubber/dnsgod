// Package soa_hygiene implements assessment.soa_hygiene: SOA timer sanity,
// primary nameserver reachability and RNAME validity.
package soa_hygiene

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

// Module implements assessment.soa_hygiene.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.soa_hygiene" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "SOA hygiene: timer consistency (refresh/retry/expire/minimum), primary nameserver (MNAME) resolution and RNAME validity."
}

// Run checks SOA record hygiene for the zone apex.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.soa_hygiene: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	ans, qerr := deps.Resolver.Query(ctx, domain, dns.TypeSOA)
	if qerr != nil {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"SOA hygiene skipped: SOA query failed",
				fmt.Sprintf("SOA query for %s failed: %s", domain, qerr)).
				WithTag("soa", "skipped"),
		}, map[string]any{"skipped": "SOA query failed"}), nil
	}
	var soa *dns.SOA
	for _, rr := range ans {
		if s, ok := rr.(*dns.SOA); ok {
			soa = s
			break
		}
	}
	if soa == nil {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"SOA hygiene skipped: no SOA record in answer",
				fmt.Sprintf("No SOA record was returned for %s; timer and nameserver checks do not apply.", domain)).
				WithTag("soa", "skipped"),
		}, map[string]any{"skipped": "no SOA"}), nil
	}

	findings := []models.Finding{}
	mname := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(soa.Ns)), ".")
	rname := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(soa.Mbox)), ".")

	if soa.Refresh == 0 || soa.Retry == 0 || soa.Expire == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SOA timer set to zero",
			fmt.Sprintf("SOA timers are refresh=%d retry=%d expire=%d. A zero refresh, retry or expire value breaks secondary transfer scheduling and expiry handling.", soa.Refresh, soa.Retry, soa.Expire)).
			WithEvidence(utilities.Evidence(domain, "SOA", soa.String())).
			WithReference("RFC 1035").WithTag("soa", "timers"))
	}
	if soa.Refresh > 0 && soa.Retry > 0 && soa.Retry >= soa.Refresh {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SOA retry is not shorter than refresh",
			fmt.Sprintf("SOA retry (%d s) is greater than or equal to refresh (%d s). RFC 1035 expects retry to be shorter than refresh so failed refresh attempts are retried before the next cycle.", soa.Retry, soa.Refresh)).
			WithEvidence(utilities.Evidence(domain, "SOA", soa.String())).
			WithReference("RFC 1035").WithTag("soa", "timers"))
	}
	if soa.Expire > 0 && soa.Refresh > 0 && soa.Retry > 0 && soa.Expire < soa.Refresh+soa.Retry {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SOA expire is shorter than refresh plus retry",
			fmt.Sprintf("SOA expire (%d s) is less than refresh+retry (%d s). Secondaries can expire the zone before a refresh and retry cycle completes.", soa.Expire, soa.Refresh+soa.Retry)).
			WithEvidence(utilities.Evidence(domain, "SOA", soa.String())).
			WithReference("RFC 1035").WithTag("soa", "timers"))
	}
	if soa.Minttl > 86400 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"SOA negative caching TTL above 24 hours",
			fmt.Sprintf("SOA minimum is %d s. RFC 2308 uses this value for negative caching; values above 86400 s make NXDOMAIN/NODATA mistakes last longer than a day.", soa.Minttl)).
			WithEvidence(utilities.Evidence(domain, "SOA", soa.String())).
			WithReference("RFC 2308").WithTag("soa", "timers", "negative-caching"))
	}
	if mname == "" {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SOA MNAME is empty or root",
			"The SOA MNAME field is empty or \".\". RFC 1035 requires the domain name of the primary nameserver for the zone.").
			WithEvidence(utilities.Evidence(domain, "SOA", soa.String())).
			WithReference("RFC 1035").WithTag("soa", "mname"))
	}
	if rname == "" {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"SOA RNAME is empty or root",
			"The SOA RNAME field is empty or \".\". Publish a valid responsible mailbox encoded as a domain name (for example hostmaster.example.com).").
			WithEvidence(utilities.Evidence(domain, "SOA", soa.String())).
			WithReference("RFC 1035").WithTag("soa", "rname"))
	}

	mnameResolves := false
	mnameChecked := false
	mnameSkip := ""
	if mname != "" {
		if err := deps.Guard.ValidateDomain(mname); err != nil {
			mnameSkip = "MNAME outside scope; not resolved"
		} else {
			mnameChecked = true
			for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
				if a, aerr := deps.Resolver.Query(ctx, mname, qt); aerr == nil && len(a) > 0 {
					mnameResolves = true
					break
				}
			}
			if !mnameResolves {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"SOA primary nameserver (MNAME) does not resolve",
					fmt.Sprintf("SOA MNAME %s has no A or AAAA record. Secondaries cannot contact the primary server for refresh (NOTIFY may still work, but the SOA points to a dead host).", mname)).
					WithEvidence(utilities.Evidence(mname, "A/AAAA", "no address records")).
					WithReference("RFC 1035").WithTag("soa", "mname"))
			}
		}
	}

	data := map[string]any{
		"serial":         soa.Serial,
		"refresh":        soa.Refresh,
		"retry":          soa.Retry,
		"expire":         soa.Expire,
		"minimum":        soa.Minttl,
		"mname":          mname,
		"rname":          rname,
		"mname_checked":  mnameChecked,
		"mname_resolves": mnameResolves,
		"mname_skip":     mnameSkip,
		"soa":            soa.String(),
	}
	res := utilities.Result(m.Name(), target, started, findings, data)
	if mnameSkip != "" {
		res.Warnings = []string{fmt.Sprintf("%s: %s", m.Name(), mnameSkip)}
	}
	return res, nil
}
