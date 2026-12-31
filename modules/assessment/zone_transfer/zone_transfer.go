// Package zone_transfer implements assessment.zone_transfer: AXFR/IXFR
// misconfiguration checks against the domain's authoritative nameservers.
package zone_transfer

import (
	"context"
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

// Module implements assessment.zone_transfer.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.zone_transfer" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Zone transfer assessment: attempts AXFR against each authoritative nameserver and reports unrestricted transfers."
}

const maxTransferRecords = 10000

// Run attempts zone transfers within scope.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.zone_transfer: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	// Collect NS hostnames, then resolve them.
	nsAns, nsErr := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	if nsErr != nil {
		return models.Result{}, fmt.Errorf("assessment.zone_transfer: NS lookup failed: %w", nsErr)
	}
	var hosts []string
	for _, rr := range nsAns {
		if ns, ok := rr.(*dns.NS); ok {
			hosts = append(hosts, strings.TrimSuffix(strings.ToLower(ns.Ns), "."))
		}
	}
	hosts = utilities.UniqueStrings(hosts)
	if len(hosts) == 0 {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{"skipped": "no NS records"}), nil
	}

	type targetServer struct {
		host string
		ip   string
	}
	var servers []targetServer
	seen := map[string]bool{}
	addServer := func(host, ip string) {
		key := host + "|" + ip
		if seen[key] {
			return
		}
		if err := deps.Guard.ValidateIP(ip); err != nil {
			return
		}
		seen[key] = true
		servers = append(servers, targetServer{host: host, ip: ip})
	}
	for _, host := range hosts {
		if ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA); qerr == nil {
			for _, rr := range ans {
				if a, ok := rr.(*dns.A); ok {
					addServer(host, a.A.String())
				}
			}
		}
		if ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeAAAA); qerr == nil {
			for _, rr := range ans {
				if a, ok := rr.(*dns.AAAA); ok {
					addServer(host, a.AAAA.String())
				}
			}
		}
	}

	port := opts.ExtraValue("port", "53")
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return models.Result{}, fmt.Errorf("assessment.zone_transfer: invalid port %q", port)
	}
	timeout := opts.TimeoutOrDefault()
	findings := []models.Finding{}
	results := []map[string]any{}

	for _, srv := range servers {
		if err := ctx.Err(); err != nil {
			break
		}
		addr := net.JoinHostPort(srv.ip, port)
		tr := &dns.Transfer{DialTimeout: timeout, ReadTimeout: timeout}
		msg := new(dns.Msg)
		msg.SetAxfr(dns.Fqdn(domain))
		ch, terr := tr.In(msg, addr)
		if terr != nil {
			results = append(results, map[string]any{"server": srv.host, "ip": srv.ip, "port": portNum, "axfr": false, "error": terr.Error()})
			continue
		}
		var records []string
		var transferErr error
		for env := range ch {
			if env.Error != nil {
				transferErr = env.Error
				break
			}
			for _, rr := range env.RR {
				if len(records) >= maxTransferRecords {
					break
				}
				records = append(records, rr.String())
			}
			if len(records) >= maxTransferRecords {
				break
			}
		}
		entry := map[string]any{"server": srv.host, "ip": srv.ip, "port": portNum, "axfr": len(records) > 0, "records": len(records)}
		if transferErr != nil {
			entry["error"] = transferErr.Error()
		}
		results = append(results, entry)
		if len(records) > 0 {
			sample := records
			if len(sample) > 10 {
				sample = sample[:10]
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
				"Unrestricted zone transfer (AXFR)",
				fmt.Sprintf("Nameserver %s (%s) allowed a full zone transfer of %s and returned %d record(s). This exposes the complete zone content.", srv.host, srv.ip, domain, len(records))).
				WithStatus("verified").
				WithEvidence(utilities.Evidence(net.JoinHostPort(srv.host, port), "AXFR", strings.Join(sample, " | "))).
				WithReference("CWE-200", "CWE-284").WithTag("zone-transfer", "exposure"))
		}
	}

	data := map[string]any{
		"nameservers":      hosts,
		"servers_tested":   len(servers),
		"results":          results,
		"port":             portNum,
		"max_records_kept": maxTransferRecords,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
