// Package rebinding implements attacks.rebinding: a local low-TTL dual-record
// responder used to validate client, proxy and SSRF rebinding defences in a
// lab or authorized environment.
package rebinding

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

// Module implements attacks.rebinding.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "attacks.rebinding" }
func (m *Module) Category() models.Category { return models.CategoryAttacks }
func (m *Module) Mode() models.Mode         { return models.ModeControlledAttack }
func (m *Module) Tier() models.Tier         { return models.TierAttack }
func (m *Module) Description() string {
	return "Local low-TTL dual-record rebinding responder: alternates A answers between two addresses for in-scope names and tears down cleanly."
}

// Run starts the responder for the configured window (opts.Timeout).
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("attacks.rebinding: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	listenAddr := opts.ExtraValue("listen", "127.0.0.1:5354")
	if _, _, serr := net.SplitHostPort(listenAddr); serr != nil {
		listenAddr = net.JoinHostPort(listenAddr, "5354")
	}
	ipStr := opts.ExtraValue("ips", "127.0.0.1,127.0.0.2")
	var ips []net.IP
	for _, raw := range strings.Split(ipStr, ",") {
		if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
			ips = append(ips, ip.To4())
		}
	}
	if len(ips) == 0 {
		ips = []net.IP{net.ParseIP("127.0.0.1").To4()}
	}
	ttl := uint32(1)
	if v := opts.ExtraValue("ttl", ""); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n >= 0 && n <= 300 {
			ttl = uint32(n)
		}
	}

	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return models.Result{}, fmt.Errorf("attacks.rebinding: bind %s: %w", listenAddr, err)
	}

	var served atomic.Int64
	var counter uint64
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
			if uerr := req.Unpack(buf[:n]); uerr != nil || len(req.Question) == 0 {
				continue
			}
			q := req.Question[0]
			name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
			if name != domain && !strings.HasSuffix(name, "."+domain) {
				continue
			}
			reply := new(dns.Msg)
			reply.SetReply(req)
			reply.Authoritative = true
			reply.RecursionAvailable = true
			if q.Qtype == dns.TypeA {
				idx := atomic.AddUint64(&counter, 1)
				ip := ips[(idx-1)%uint64(len(ips))]
				reply.Answer = append(reply.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
					A:   ip,
				})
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

	ipList := make([]string, 0, len(ips))
	for _, ip := range ips {
		ipList = append(ipList, ip.String())
	}
	findings := []models.Finding{
		models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNS rebinding responder executed",
			fmt.Sprintf("The low-TTL responder listened on %s for %s, alternated between %v with TTL %d and served %d query(ies).",
				listenAddr, duration, ipList, ttl, served.Load())).
			WithEvidence(utilities.EvidenceDetail(listenAddr, "UDP", "rebinding responder", fmt.Sprintf("served=%d ips=%v ttl=%d", served.Load(), ipList, ttl))).
			WithReference("MITRE ATT&CK T1557.001").WithTag("attack", "rebinding", "harness"),
	}
	data := map[string]any{
		"listen":   listenAddr,
		"served":   served.Load(),
		"duration": duration.String(),
		"ips":      ipList,
		"ttl":      ttl,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
