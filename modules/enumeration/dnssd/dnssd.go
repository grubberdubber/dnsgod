// Package dnssd implements enumeration.dnssd: unicast DNS-SD service
// enumeration (RFC 6763) using the _services._dns-sd._udp meta-query.
package dnssd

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

// Module implements enumeration.dnssd.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.dnssd" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNS-SD service enumeration: meta-query PTR discovery plus SRV/TXT inspection and dangling-target checks."
}

// Run enumerates DNS-SD services for the domain.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.dnssd: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	metaName := "_services._dns-sd._udp." + domain
	serviceSet := map[string]bool{}
	metaAns, _ := deps.Resolver.Query(ctx, metaName, dns.TypePTR)
	for _, rr := range metaAns {
		if p, ok := rr.(*dns.PTR); ok {
			svc := strings.TrimSuffix(strings.ToLower(p.Ptr), ".")
			if strings.HasSuffix(svc, "."+domain) {
				serviceSet[svc] = true
			}
		}
	}
	// Explicit service list via --extra dnssd_services=_http._tcp,_ipp._tcp
	for _, s := range strings.Split(opts.ExtraValue("dnssd_services", ""), ",") {
		s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" {
			continue
		}
		if !strings.Contains(s, domain) {
			s = s + "." + domain
		}
		serviceSet[s] = true
	}
	services := make([]string, 0, len(serviceSet))
	for s := range serviceSet {
		services = append(services, s)
	}
	sort.Strings(services)

	findings := []models.Finding{}
	serviceData := []map[string]any{}
	for _, svc := range services {
		if err := ctx.Err(); err != nil {
			break
		}
		srvAns, _ := deps.Resolver.Query(ctx, svc, dns.TypeSRV)
		txtAns, _ := deps.Resolver.Query(ctx, svc, dns.TypeTXT)
		txts := make([]string, 0, len(txtAns))
		for _, rr := range txtAns {
			if t, ok := rr.(*dns.TXT); ok {
				txts = append(txts, strings.Join(t.Txt, ""))
			}
		}
		if len(srvAns) == 0 {
			serviceData = append(serviceData, map[string]any{"service": svc, "instances": 0, "txt": txts})
			continue
		}
		for _, rr := range srvAns {
			srv, ok := rr.(*dns.SRV)
			if !ok {
				continue
			}
			inst := strings.TrimSuffix(strings.ToLower(srv.Hdr.Name), ".")
			tgt := strings.TrimSuffix(strings.ToLower(srv.Target), ".")
			serviceData = append(serviceData, map[string]any{
				"service":  svc,
				"instance": inst,
				"target":   tgt,
				"port":     srv.Port,
				"priority": srv.Priority,
				"weight":   srv.Weight,
				"txt":      txts,
			})
			desc := fmt.Sprintf("DNS-SD service %s points to %s:%d (priority %d, weight %d).", inst, tgt, srv.Port, srv.Priority, srv.Weight)
			if len(txts) > 0 {
				desc += " TXT: " + strings.Join(txts, "; ")
			}
			f := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"DNS-SD service discovered: "+svc,
				desc).
				WithStatus("observed").WithConfidence(models.ConfidenceHigh).
				WithEvidence(utilities.Evidence(svc, "SRV", rr.String())).
				WithReference("RFC 6763").WithTag("dnssd", "service-discovery")
			for _, trr := range txtAns {
				f = f.WithEvidence(utilities.Evidence(svc, "TXT", trr.String()))
			}
			findings = append(findings, f)

			if tgt != "" && tgt != "." && deps.Guard.ValidateDomain(tgt) == nil {
				aAns, _ := deps.Resolver.Query(ctx, tgt, dns.TypeA)
				aaaaAns, _ := deps.Resolver.Query(ctx, tgt, dns.TypeAAAA)
				if len(aAns) == 0 && len(aaaaAns) == 0 {
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
						"DNS-SD SRV target does not resolve",
						fmt.Sprintf("Service instance %s references target %s, which has no A or AAAA records. Clients cannot reach the advertised service.", inst, tgt)).
						WithStatus("observed").WithConfidence(models.ConfidenceMedium).
						WithAsset(tgt).
						WithEvidence(utilities.Evidence(tgt, "A/AAAA", "no address records")).
						WithReference("RFC 6763", "RFC 2782").WithTag("dnssd", "dangling-srv"))
				}
			}
		}
	}

	if len(serviceData) == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No DNS-SD services discovered",
			fmt.Sprintf("The unicast DNS-SD meta-query %s returned no service PTR records. This only covers unicast DNS; link-local mDNS/DNS-SD (multicast) is not evaluated by this query.", metaName)).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithReference("RFC 6763").WithTag("dnssd").
			WithClassification(models.ClassificationObservation).WithAssetType("domain").WithRecordType("PTR"))
	}
	data := map[string]any{"meta_query": metaName, "services": serviceData}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
