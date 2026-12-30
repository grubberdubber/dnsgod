// Package spoofing_sim implements attacks.spoofing_sim: a bounded, authorized
// forged/raced response simulation against an operator-supplied resolver.
package spoofing_sim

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

// Module implements attacks.spoofing_sim.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "attacks.spoofing_sim" }
func (m *Module) Category() models.Category { return models.CategoryAttacks }
func (m *Module) Mode() models.Mode         { return models.ModeControlledAttack }
func (m *Module) Tier() models.Tier         { return models.TierAttack }
func (m *Module) Description() string {
	return "Forge/race response simulation against an authorized resolver (extra resolver=IP[:port]); reports whether a forged answer was accepted."
}

// Run performs the bounded simulation.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("attacks.spoofing_sim: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	spec := opts.ExtraValue("resolver", "")
	if spec == "" {
		f := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Spoofing simulation skipped",
			"No authorized resolver was configured. Set --extra resolver=<IP[:port]> for an in-scope resolver to run the simulation.").
			WithTag("attack", "spoofing", "skipped")
		return utilities.Result(m.Name(), target, started, []models.Finding{f}, map[string]any{"skipped": "no resolver configured"}), nil
	}
	addr, err := resolveServer(ctx, deps, spec)
	if err != nil {
		return models.Result{}, fmt.Errorf("attacks.spoofing_sim: %w", err)
	}
	attempts := 3
	if v := opts.ExtraValue("attempts", ""); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n > 0 {
			attempts = n
		}
	}
	if attempts > 25 {
		attempts = 25
	}

	accepted := 0
	attemptErrors := []string{}
	timeout := opts.TimeoutOrDefault()
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			break
		}
		ok, aerr := attempt(ctx, addr, domain, timeout)
		if aerr != nil {
			attemptErrors = append(attemptErrors, aerr.Error())
			continue
		}
		if ok {
			accepted++
		}
	}

	findings := []models.Finding{}
	if accepted > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"Spoofed response accepted by resolver",
			fmt.Sprintf("The authorized resolver %s served a forged answer for a dnsgod spoofing test name (%d/%d attempts). Query matching or source validation is weak.", addr, accepted, attempts)).
			WithStatus("verified").
			WithEvidence(utilities.Evidence(addr, "A (forged)", "forged answer 127.0.0.1 was returned by a follow-up query")).
			WithReference("CWE-345", "MITRE ATT&CK T1557.001").WithTag("attack", "spoofing"))
	} else {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Spoofing simulation completed without acceptance",
			fmt.Sprintf("The authorized resolver %s did not accept the forged answer in %d attempt(s).", addr, attempts)).
			WithEvidence(utilities.EvidenceDetail(addr, "A (forged)", "attempts", fmt.Sprintf("%d", attempts))).
			WithTag("attack", "spoofing"))
	}

	data := map[string]any{
		"resolver":       addr,
		"attempts":       attempts,
		"accepted":       accepted,
		"attempt_errors": attemptErrors,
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

func attempt(ctx context.Context, server, domain string, timeout time.Duration) (bool, error) {
	_ = ctx
	raddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return false, fmt.Errorf("resolve addr: %w", err)
	}
	qname := fmt.Sprintf("dnsgod-spoof-%d.%s", time.Now().UnixNano(), domain)
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(qname), dns.TypeA)
	q.RecursionDesired = true
	q.Id = dns.Id()
	raw, perr := q.Pack()
	if perr != nil {
		return false, perr
	}

	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return false, fmt.Errorf("dial resolver: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, werr := conn.Write(raw); werr != nil {
		return false, fmt.Errorf("send query: %w", werr)
	}

	// Send the forged response from a separate socket immediately after the query.
	if fconn, ferr := net.DialUDP("udp", nil, raddr); ferr == nil {
		forged := new(dns.Msg)
		forged.SetReply(q)
		forged.Authoritative = true
		forged.RecursionAvailable = true
		forged.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
			A:   net.ParseIP("127.0.0.1").To4(),
		}}
		if fb, fperr := forged.Pack(); fperr == nil {
			_, _ = fconn.Write(fb)
		}
		fconn.Close()
	}

	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = conn.Read(buf) // best-effort read of the direct reply

	// Verify whether the forged answer was cached/served.
	vq := new(dns.Msg)
	vq.SetQuestion(dns.Fqdn(qname), dns.TypeA)
	vq.RecursionDesired = true
	vq.Id = dns.Id()
	vraw, _ := vq.Pack()
	vconn, verr := net.DialUDP("udp", nil, raddr)
	if verr != nil {
		return false, nil
	}
	defer vconn.Close()
	_ = vconn.SetDeadline(time.Now().Add(timeout))
	if _, werr := vconn.Write(vraw); werr != nil {
		return false, nil
	}
	n, rerr := vconn.Read(buf)
	if rerr != nil {
		return false, nil
	}
	resp := new(dns.Msg)
	if resp.Unpack(buf[:n]) != nil {
		return false, nil
	}
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.Equal(net.ParseIP("127.0.0.1")) {
			return true, nil
		}
	}
	return false, nil
}
