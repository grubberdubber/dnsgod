// Package spoofing implements assessment.spoofing: resolver response
// consistency, 0x20 case-randomisation and bailiwick/additional-section
// preconditions for response spoofing.
package spoofing

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.spoofing.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.spoofing" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Spoofing exposure preconditions: 0x20 case preservation, resolver answer consistency and out-of-bailiwick additional records."
}

type serverExchanger interface {
	ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)
}

// Run evaluates spoofing preconditions.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.spoofing: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}

	// 0x20 case randomisation test.
	mixed := mixCase(domain)
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(mixed), dns.TypeA)
	q.RecursionDesired = true
	resp, qerr := deps.Resolver.Exchange(ctx, q)
	if qerr == nil && resp != nil && len(resp.Question) > 0 {
		echoed := resp.Question[0].Name
		supported := echoed == dns.Fqdn(mixed)
		data["case_0x20"] = supported
		data["question_echoed"] = echoed
		if !supported {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"0x20 case randomisation not preserved",
				"The resolver lowercased the mixed-case question in its reply. 0x20 encoding adds TXID entropy for cache-poisoning defence; without it the resolver relies only on ID and source port.").
				WithEvidence(utilities.Evidence(dns.Fqdn(mixed), "A", "question echoed as "+echoed)).
				WithReference("CWE-330").WithTag("spoofing", "cache-poisoning"))
		}
	}

	// Out-of-bailiwick additional records in the normal reply.
	if resp != nil && len(resp.Extra) > 0 {
		var outOfBailiwick []string
		for _, rr := range resp.Extra {
			owner := strings.TrimSuffix(strings.ToLower(rr.Header().Name), ".")
			if owner != domain && !strings.HasSuffix(owner, "."+domain) {
				outOfBailiwick = append(outOfBailiwick, rr.String())
			}
		}
		data["out_of_bailiwick_additional"] = len(outOfBailiwick)
		if len(outOfBailiwick) > 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Out-of-bailiwick additional records returned",
				"The reply includes additional records outside the queried domain. Resolvers with weak bailiwick checks may cache this unrelated data.").
				WithEvidence(utilities.Evidence(domain, "A/EXTRA", strings.Join(outOfBailiwick, " | "))).
				WithReference("CWE-345").WithTag("spoofing", "cache-poisoning"))
		}
	}

	// Resolver consistency across explicitly configured resolvers.
	if len(opts.Resolvers) >= 2 {
		if ex, ok := deps.Resolver.(serverExchanger); ok {
			answers := map[string][]string{}
			for _, srv := range opts.Resolvers {
				host, port, serr := net.SplitHostPort(strings.TrimSpace(srv))
				if serr != nil {
					host, port = strings.TrimSpace(srv), "53"
				}
				addr := srv
				if ip := net.ParseIP(host); ip != nil {
					addr = net.JoinHostPort(ip.String(), port)
				}
				qq := new(dns.Msg)
				qq.SetQuestion(dns.Fqdn(domain), dns.TypeA)
				qq.RecursionDesired = true
				r, rerr := ex.ExchangeTo(ctx, addr, qq, "udp")
				if rerr != nil || r == nil {
					continue
				}
				var ips []string
				for _, rr := range r.Answer {
					switch v := rr.(type) {
					case *dns.A:
						ips = append(ips, v.A.String())
					case *dns.AAAA:
						ips = append(ips, v.AAAA.String())
					}
				}
				sort.Strings(ips)
				answers[addr] = ips
			}
			data["resolver_answers"] = answers
			if len(answers) >= 2 {
				first := ""
				inconsistent := false
				for _, ips := range answers {
					joined := strings.Join(ips, ",")
					if first == "" {
						first = joined
					} else if joined != first {
						inconsistent = true
					}
				}
				if inconsistent {
					findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
						"Inconsistent answers across resolvers",
						"Configured resolvers returned different address sets for the same name. Inconsistency affects security controls that rely on DNS and can indicate split-horizon or cache manipulation.").
						WithEvidence(utilities.Evidence(domain, "A", fmt.Sprint(answers))).
						WithTag("spoofing", "consistency"))
				}
			}
		}
	}

	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func mixCase(d string) string {
	var b strings.Builder
	i := 0
	for _, r := range d {
		if r >= 'a' && r <= 'z' {
			if i%2 == 0 {
				b.WriteRune(r - 32)
			} else {
				b.WriteRune(r)
			}
			i++
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
