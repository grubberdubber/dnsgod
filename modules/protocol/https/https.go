// Package https implements protocol.https: SVCB/HTTPS service binding record
// inspection (RFC 9460), including parameter parsing and AliasMode targets.
package https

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

// Module implements protocol.https.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.https" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierPassive }
func (m *Module) Description() string {
	return "SVCB/HTTPS service binding inspection: AliasMode/ServiceMode targets, ALPN, ports, IP hints and ECH parameters."
}

// Run queries HTTPS and SVCB records for the domain.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.https: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	httpsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeHTTPS)
	svcbAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeSVCB)

	records := []map[string]any{}
	evidence := []models.Evidence{}
	aliasTargets := []string{}
	parse := func(rr dns.RR, rtype string) {
		var svc *dns.SVCB
		switch r := rr.(type) {
		case *dns.HTTPS:
			svc = &r.SVCB
		case *dns.SVCB:
			svc = r
		default:
			return
		}
		params := make([]string, 0, len(svc.Value))
		for _, kv := range svc.Value {
			params = append(params, kv.String())
		}
		entry := map[string]any{
			"record":   rtype,
			"priority": svc.Priority,
			"target":   strings.TrimSuffix(strings.ToLower(svc.Target), "."),
			"params":   params,
		}
		if svc.Priority == 0 {
			entry["mode"] = "alias"
			aliasTargets = append(aliasTargets, entry["target"].(string))
		} else {
			entry["mode"] = "service"
		}
		records = append(records, entry)
		evidence = append(evidence, utilities.Evidence(domain, rtype, rr.String()))
	}
	for _, rr := range httpsAns {
		parse(rr, "HTTPS")
	}
	for _, rr := range svcbAns {
		parse(rr, "SVCB")
	}

	findings := []models.Finding{}
	if len(records) > 0 {
		desc := fmt.Sprintf("%d HTTPS/SVCB service binding record(s) are published for %s. Clients use them to discover ALPN protocols (for example h2/h3), ports, IP hints and ECH configuration.", len(records), domain)
		f := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"HTTPS/SVCB service binding records published", desc).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithReference("RFC 9460").WithTag("svcb", "https", "http3")
		for _, ev := range evidence {
			f = f.WithEvidence(ev)
		}
		findings = append(findings, f)

		seenAlias := map[string]bool{}
		for _, at := range aliasTargets {
			if at == "" || seenAlias[at] {
				continue
			}
			seenAlias[at] = true
			if err := deps.Guard.ValidateDomain(at); err != nil {
				continue
			}
			aAns, _ := deps.Resolver.Query(ctx, at, dns.TypeA)
			aaaaAns, _ := deps.Resolver.Query(ctx, at, dns.TypeAAAA)
			if len(aAns) == 0 && len(aaaaAns) == 0 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"HTTPS AliasMode target does not resolve",
					fmt.Sprintf("The HTTPS record is in AliasMode (priority 0) and points to %s, which has no A or AAAA records. Clients following the alias cannot connect.", at)).
					WithStatus("observed").WithConfidence(models.ConfidenceMedium).
					WithAsset(at).
					WithEvidence(utilities.Evidence(at, "A/AAAA", "no address records")).
					WithReference("RFC 9460").WithTag("svcb", "https", "alias"))
			}
		}
	} else {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No HTTPS or SVCB service binding records published",
			"The domain publishes no HTTPS or SVCB records. Clients fall back to legacy A/AAAA and HTTP negotiation; publishing HTTPS records enables HTTP/3 discovery and ECH advertisement. This is a hardening observation, not a vulnerability.").
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithRemediation("Publish HTTPS/SVCB records advertising ALPN (h2, h3) and any required endpoint parameters.").
			WithReference("RFC 9460").WithTag("svcb", "https"))
	}

	data := map[string]any{"records": records, "https": utilities.RRsString(httpsAns), "svcb": utilities.RRsString(svcbAns)}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
