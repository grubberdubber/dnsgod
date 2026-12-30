// Package dot implements protocol.dot: DNS-over-TLS endpoint probing.
package dot

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.dot.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.dot" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNS-over-TLS probing: port 853 availability, certificate name validation and query handling."
}

// Run probes DoT endpoints.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.dot: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	hosts := []string{}
	if v := opts.ExtraValue("dot_hosts", ""); v != "" {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hosts = append(hosts, h)
			}
		}
	}
	if len(hosts) == 0 {
		nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
		for _, rr := range nsAns {
			if ns, ok := rr.(*dns.NS); ok {
				hosts = append(hosts, strings.TrimSuffix(strings.ToLower(ns.Ns), "."))
			}
		}
		hosts = append(hosts, domain)
	}
	hosts = utilities.UniqueStrings(hosts)

	timeout := opts.TimeoutOrDefault()
	findings := []models.Finding{}
	results := []map[string]any{}

	for _, host := range hosts {
		if err := ctx.Err(); err != nil {
			break
		}
		addr := host
		if _, _, err := net.SplitHostPort(host); err != nil {
			addr = net.JoinHostPort(host, "853")
		}
		ipStr, _, _ := net.SplitHostPort(addr)
		ips, _ := net.LookupIP(strings.Trim(host, "[]"))
		if ipStr == "" || net.ParseIP(ipStr) == nil {
			// Resolve the hostname through the shared resolver so scope checks apply.
			if ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA); qerr == nil {
				ips = nil
				for _, rr := range ans {
					if a, ok := rr.(*dns.A); ok {
						ips = append(ips, a.A)
					}
				}
			}
		} else if ip := net.ParseIP(ipStr); ip != nil {
			ips = []net.IP{ip}
		}
		for _, ip := range ips {
			if err := deps.Guard.ValidateIP(ip.String()); err != nil {
				continue
			}
			r := probe(ctx, host, net.JoinHostPort(ip.String(), portOf(addr)), domain, timeout)
			r["host"] = host
			results = append(results, r)
			if ok, _ := r["ok"].(bool); ok {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
					"DoT endpoint available",
					fmt.Sprintf("The nameserver %s (%s) answered a DNS-over-TLS query on port 853.", host, ip)).
					WithEvidence(utilities.Evidence(host+":853", "DoT", fmt.Sprint(r["answers"]))).
					WithReference("RFC 7858").WithTag("protocol", "dot"))
				if mismatch, _ := r["cert_mismatch"].(bool); mismatch {
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
						"DoT certificate name mismatch",
						fmt.Sprintf("The DoT certificate of %s does not match the requested hostname.", host)).
						WithEvidence(utilities.Evidence(host+":853", "TLS", fmt.Sprint(r["cert_error"]))).
						WithTag("protocol", "dot"))
				}
			}
		}
	}

	data := map[string]any{"hosts_tested": len(hosts), "results": results}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func portOf(addr string) string {
	_, p, err := net.SplitHostPort(addr)
	if err != nil || p == "" {
		return "853"
	}
	return p
}

func probe(ctx context.Context, host, addr, domain string, timeout time.Duration) map[string]any {
	res := map[string]any{"ok": false, "addr": addr}
	// Certificate inspection (verification disabled only to read the SAN error).
	dialer := &net.Dialer{Timeout: timeout}
	tconn, terr := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}) //nolint:gosec // certificate inspection only
	if terr == nil {
		state := tconn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			res["cert_subject"] = cert.Subject.String()
			res["cert_issuer"] = cert.Issuer.String()
			res["cert_not_after"] = cert.NotAfter.UTC().Format(time.RFC3339)
			if err := cert.VerifyHostname(host); err != nil {
				res["cert_mismatch"] = true
				res["cert_error"] = err.Error()
			} else {
				res["cert_mismatch"] = false
			}
		}
		// Send a DNS query over the same TLS connection to avoid an extra dial.
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
		msg.RecursionDesired = true
		conn := dns.Conn{Conn: tconn}
		_ = tconn.SetDeadline(time.Now().Add(timeout))
		if werr := conn.WriteMsg(msg); werr != nil {
			res["error"] = werr.Error()
			tconn.Close()
			return res
		}
		if resp, rerr := conn.ReadMsg(); rerr == nil && resp != nil {
			res["ok"] = true
			res["rcode"] = dns.RcodeToString[resp.Rcode]
			res["answers"] = utilities.RRsString(resp.Answer)
		} else if rerr != nil {
			res["error"] = rerr.Error()
		}
		tconn.Close()
		return res
	}
	res["error"] = terr.Error()
	_ = ctx.Err
	return res
}
