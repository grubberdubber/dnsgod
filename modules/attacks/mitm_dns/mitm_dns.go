// Package mitm_dns implements attacks.mitm_dns: a local DNS interception
// harness that answers in-scope names with rule-based overrides and tears
// down cleanly on cancellation.
package mitm_dns

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements attacks.mitm_dns.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "attacks.mitm_dns" }
func (m *Module) Category() models.Category { return models.CategoryAttacks }
func (m *Module) Mode() models.Mode         { return models.ModeControlledAttack }
func (m *Module) Tier() models.Tier         { return models.TierAttack }
func (m *Module) Description() string {
	return "Local DNS MITM harness: binds a UDP responder with rule-based overrides for in-scope names and clean teardown."
}

// Run starts the harness for the configured window (opts.Timeout).
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("attacks.mitm_dns: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	listenAddr := opts.ExtraValue("listen", "127.0.0.1:5353")
	if _, _, serr := net.SplitHostPort(listenAddr); serr != nil {
		listenAddr = net.JoinHostPort(listenAddr, "5353")
	}
	rules := map[string]string{}
	if v := opts.ExtraValue("rules", ""); v != "" {
		for _, pair := range strings.Split(v, ",") {
			parts := strings.SplitN(strings.TrimSpace(pair), "=", 2)
			if len(parts) == 2 {
				name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parts[0])), ".")
				ip := strings.TrimSpace(parts[1])
				if net.ParseIP(ip) != nil {
					rules[name] = ip
				}
			}
		}
	}
	defaultIP := opts.ExtraValue("default_ip", "127.0.0.1")
	if net.ParseIP(defaultIP) == nil {
		defaultIP = "127.0.0.1"
	}
	ttl := uint32(60)
	if v := opts.ExtraValue("ttl", ""); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n >= 0 && n <= 86400 {
			ttl = uint32(n)
		}
	}

	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return models.Result{}, fmt.Errorf("attacks.mitm_dns: bind %s: %w", listenAddr, err)
	}

	var served atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			req := new(dns.Msg)
			if uerr := req.Unpack(buf[:n]); uerr != nil {
				continue
			}
			reply := buildReply(req, domain, rules, defaultIP, ttl)
			if reply == nil {
				continue
			}
			if b, perr := reply.Pack(); perr == nil {
				if _, werr := pc.WriteTo(b, addr); werr == nil {
					served.Add(1)
				}
			}
		}
	}()

	duration := opts.TimeoutOrDefault()
	timer := time.NewTimer(duration)
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	timer.Stop()
	close(stop)
	_ = pc.Close()
	wg.Wait()

	overrideList := make([]string, 0, len(rules))
	for k, v := range rules {
		overrideList = append(overrideList, k+"="+v)
	}
	findings := []models.Finding{
		models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNS MITM harness executed",
			fmt.Sprintf("The local interception harness listened on %s for %s and answered %d in-scope query(ies). Default answer: %s; overrides: %v.",
				listenAddr, duration, served.Load(), defaultIP, overrideList)).
			WithEvidence(utilities.EvidenceDetail(listenAddr, "UDP", "harness window", fmt.Sprintf("served=%d default=%s", served.Load(), defaultIP))).
			WithReference("MITRE ATT&CK T1557.001").WithTag("attack", "mitm", "harness"),
	}
	data := map[string]any{
		"listen":     listenAddr,
		"served":     served.Load(),
		"duration":   duration.String(),
		"rules":      rules,
		"default_ip": defaultIP,
		"ttl":        ttl,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func buildReply(req *dns.Msg, domain string, rules map[string]string, defaultIP string, ttl uint32) *dns.Msg {
	if len(req.Question) == 0 {
		return nil
	}
	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	if name != domain && !strings.HasSuffix(name, "."+domain) {
		return nil
	}
	reply := new(dns.Msg)
	reply.SetReply(req)
	reply.Authoritative = true
	reply.RecursionAvailable = true
	if q.Qtype == dns.TypeA {
		ip := defaultIP
		if v, ok := rules[name]; ok {
			ip = v
		} else if v, ok := rules["*."+domain]; ok {
			ip = v
		}
		parsed := net.ParseIP(ip)
		if parsed != nil {
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   parsed.To4(),
			})
		}
	}
	return reply
}
