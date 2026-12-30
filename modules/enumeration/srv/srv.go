// Package srv implements enumeration.srv: SRV service discovery for common
// service names with target resolution checks.
package srv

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

// Module implements enumeration.srv.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.srv" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierDeep }
func (m *Module) Description() string {
	return "SRV service discovery for common service names with target resolution and dangling-target checks."
}

var defaultServices = []string{
	"_sip._tcp", "_sip._udp", "_sips._tcp",
	"_xmpp-server._tcp", "_xmpp-client._tcp",
	"_imap._tcp", "_imaps._tcp", "_pop3._tcp", "_pop3s._tcp",
	"_smtp._tcp", "_submission._tcp", "_submissions._tcp",
	"_ldap._tcp", "_ldaps._tcp", "_kerberos._tcp", "_kerberos._udp",
	"_autodiscover._tcp", "_caldavs._tcp", "_carddavs._tcp",
	"_matrix._tcp", "_minecraft._tcp", "_http._tcp", "_https._tcp",
	"_jabber._tcp", "_presence._tcp", "_finger._tcp", "_whois._tcp",
}

// Run executes SRV discovery.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.srv: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	services := append([]string(nil), defaultServices...)
	if v := opts.ExtraValue("srv_services", ""); v != "" {
		services = nil
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				services = append(services, s)
			}
		}
	}

	findings := []models.Finding{}
	serviceMap := map[string][]map[string]any{}
	for _, service := range services {
		if err := ctx.Err(); err != nil {
			break
		}
		name := service + "." + domain
		if err := deps.Guard.ValidateDomain(name); err != nil {
			continue
		}
		ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeSRV)
		if qerr != nil || len(ans) == 0 {
			continue
		}
		for _, rr := range ans {
			srv, ok := rr.(*dns.SRV)
			if !ok {
				continue
			}
			targetName := strings.TrimSuffix(strings.ToLower(srv.Target), ".")
			entry := map[string]any{
				"service":  service,
				"target":   targetName,
				"port":     srv.Port,
				"priority": srv.Priority,
				"weight":   srv.Weight,
				"ttl":      srv.Hdr.Ttl,
			}
			serviceMap[service] = append(serviceMap[service], entry)

			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, name,
				"SRV service discovered: "+service,
				fmt.Sprintf("Service %s points to %s:%d (priority %d, weight %d).", name, targetName, srv.Port, srv.Priority, srv.Weight)).
				WithEvidence(utilities.Evidence(name, "SRV", rr.String())).
				WithTag("srv", "service-discovery"))

			// Target resolution check.
			resolved := false
			var targetIPs []string
			if err := deps.Guard.ValidateDomain(targetName); err == nil {
				aAns, aerr := deps.Resolver.Query(ctx, targetName, dns.TypeA)
				if aerr == nil {
					for _, ar := range aAns {
						if a, ok := ar.(*dns.A); ok {
							if deps.Guard.ValidateIP(a.A.String()) == nil {
								targetIPs = append(targetIPs, a.A.String())
								resolved = true
							}
						}
					}
				}
			}
			if len(targetIPs) > 0 {
				entry["ips"] = targetIPs
			}
			if !resolved {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, name,
					"SRV target does not resolve",
					fmt.Sprintf("Service %s points to %s, which has no resolvable A record. This can indicate stale service records.", name, targetName)).
					WithEvidence(utilities.Evidence(targetName, "A", "no address record")).
					WithTag("srv", "dangling"))
			}
		}
	}

	serviceNames := make([]string, 0, len(serviceMap))
	for k := range serviceMap {
		serviceNames = append(serviceNames, k)
	}
	sort.Strings(serviceNames)
	data := map[string]any{
		"services":        serviceMap,
		"services_found":  serviceNames,
		"services_tested": len(services),
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
