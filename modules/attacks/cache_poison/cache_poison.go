// Package cache_poison implements attacks.cache_poison: bounded TXID, question
// matching and 0x20 testing against an authorized resolver. It does not
// attempt to poison caches with forged data outside the lab simulation.
package cache_poison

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

// Module implements attacks.cache_poison.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "attacks.cache_poison" }
func (m *Module) Category() models.Category { return models.CategoryAttacks }
func (m *Module) Mode() models.Mode         { return models.ModeControlledAttack }
func (m *Module) Tier() models.Tier         { return models.TierAttack }
func (m *Module) Description() string {
	return "Cache poisoning exposure probes: TXID/question matching, 0x20 echo and timing against an authorized resolver (extra resolver=IP[:port])."
}

// Run performs bounded probes.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("attacks.cache_poison: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	spec := opts.ExtraValue("resolver", "")
	if spec == "" {
		f := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Cache poisoning probes skipped",
			"No authorized resolver was configured. Set --extra resolver=<IP[:port]> to run bounded TXID/question/timing probes.").
			WithTag("attack", "cache-poisoning", "skipped")
		return utilities.Result(m.Name(), target, started, []models.Finding{f}, map[string]any{"skipped": "no resolver configured"}), nil
	}
	addr, err := resolveServer(ctx, deps, spec)
	if err != nil {
		return models.Result{}, fmt.Errorf("attacks.cache_poison: %w", err)
	}
	attempts := 5
	if v := opts.ExtraValue("attempts", ""); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n > 0 {
			attempts = n
		}
	}
	if attempts > 50 {
		attempts = 50
	}

	timeout := opts.TimeoutOrDefault()
	findings := []models.Finding{}
	probes := []map[string]any{}
	validTxid, echoCase, answered := 0, 0, 0
	latencies := []float64{}

	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			break
		}
		qname := fmt.Sprintf("DnSgOd-Cache-%d.%s", time.Now().UnixNano(), domain)
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(qname), dns.TypeA)
		q.RecursionDesired = true
		q.Id = dns.Id()
		raw, perr := q.Pack()
		if perr != nil {
			continue
		}
		conn, derr := net.DialUDP("udp", nil, mustUDPAddr(addr))
		if derr != nil {
			return models.Result{}, fmt.Errorf("attacks.cache_poison: dial %s: %w", addr, derr)
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		t0 := time.Now()
		_, _ = conn.Write(raw)
		buf := make([]byte, 4096)
		n, rerr := conn.Read(buf)
		rtt := float64(time.Since(t0).Microseconds()) / 1000.0
		conn.Close()
		if rerr != nil {
			probes = append(probes, map[string]any{"attempt": i, "answered": false})
			continue
		}
		resp := new(dns.Msg)
		if uerr := resp.Unpack(buf[:n]); uerr != nil {
			continue
		}
		answered++
		latencies = append(latencies, rtt)
		idMatch := resp.Id == q.Id
		if idMatch {
			validTxid++
		}
		caseEcho := false
		if len(resp.Question) > 0 && resp.Question[0].Name == dns.Fqdn(qname) {
			caseEcho = true
			echoCase++
		}
		probes = append(probes, map[string]any{
			"attempt":    i,
			"answered":   true,
			"txid_match": idMatch,
			"case_echo":  caseEcho,
			"rtt_ms":     rtt,
			"rcode":      dns.RcodeToString[resp.Rcode],
		})
	}

	if answered == 0 {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Cache poisoning probes received no answers",
				fmt.Sprintf("The authorized resolver %s did not answer %d probe(s) within the timeout.", addr, attempts)).
				WithTag("attack", "cache-poisoning"),
		}, map[string]any{"resolver": addr, "attempts": attempts, "answered": 0}), nil
	}

	if validTxid != answered {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Resolver returned mismatched transaction ID",
			fmt.Sprintf("%d of %d replies carried a transaction ID different from the query. Weak TXID handling increases cache poisoning risk.", answered-validTxid, answered)).
			WithEvidence(utilities.Evidence(addr, "A", "TXID mismatch observed")).
			WithReference("CWE-330").WithTag("attack", "cache-poisoning"))
	}
	if echoCase < answered {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"0x20 case randomisation not echoed by resolver",
			fmt.Sprintf("%d of %d replies did not preserve the mixed-case question. 0x20 encoding adds entropy against off-path cache poisoning.", answered-echoCase, answered)).
			WithEvidence(utilities.Evidence(addr, "A", "mixed-case question not echoed")).
			WithReference("CWE-330").WithTag("attack", "cache-poisoning"))
	}

	avg := 0.0
	for _, l := range latencies {
		avg += l
	}
	if len(latencies) > 0 {
		avg /= float64(len(latencies))
	}
	findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
		"Cache poisoning exposure probes completed",
		fmt.Sprintf("Bounded TXID/question/0x20/timing probes against %s: %d/%d answered, avg RTT %.2f ms.", addr, answered, attempts, avg)).
		WithEvidence(utilities.EvidenceDetail(addr, "A", "probe summary", fmt.Sprintf("answered=%d valid_txid=%d case_echo=%d avg_ms=%.2f", answered, validTxid, echoCase, avg))).
		WithTag("attack", "cache-poisoning"))

	data := map[string]any{
		"resolver":   addr,
		"attempts":   attempts,
		"answered":   answered,
		"valid_txid": validTxid,
		"case_echo":  echoCase,
		"avg_rtt_ms": avg,
		"probes":     probes,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func resolveServer(ctx context.Context, deps core.Deps, spec string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(spec))
	if err != nil {
		host = strings.TrimSpace(spec)
		port = "53"
	}
	if ip := net.ParseIP(host); ip == nil {
		ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA)
		if qerr != nil {
			return "", fmt.Errorf("resolve resolver host %q: %w", host, qerr)
		}
		for _, rr := range ans {
			if a, ok := rr.(*dns.A); ok {
				host = a.A.String()
				break
			}
		}
		if net.ParseIP(host) == nil {
			return "", fmt.Errorf("resolver %q is not an IP and did not resolve", spec)
		}
	}
	if err := deps.Guard.ValidateIP(host); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, port), nil
}

func mustUDPAddr(addr string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return &net.UDPAddr{}
	}
	return a
}
