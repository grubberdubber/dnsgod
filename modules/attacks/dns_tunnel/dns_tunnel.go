// Package dns_tunnel implements attacks.dns_tunnel: a controlled local DNS
// tunnel/exfiltration/C2 validation harness. It binds an authoritative UDP
// responder for an authorized domain, accepts Base32-encoded payload labels and
// returns TXT responses, then optionally runs a loopback self-test to prove the
// channel works end to end. All sockets close on exit/cancellation.
package dns_tunnel

import (
	"context"
	"encoding/base32"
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

// Module implements attacks.dns_tunnel.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "attacks.dns_tunnel" }
func (m *Module) Category() models.Category { return models.CategoryAttacks }
func (m *Module) Mode() models.Mode         { return models.ModeControlledAttack }
func (m *Module) Tier() models.Tier         { return models.TierAttack }
func (m *Module) Description() string {
	return "Controlled DNS tunnel/exfiltration/C2 harness: local responder accepts Base32 payload labels and returns TXT data, with optional loopback round-trip self-test and clean teardown."
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Run starts the tunnel responder, optionally sends a self-test payload, and
// reports whether encoded data and TXT responses traverse the channel.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("attacks.dns_tunnel: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	listenAddr := opts.ExtraValue("listen", "127.0.0.1:0")
	if _, _, serr := net.SplitHostPort(listenAddr); serr != nil {
		listenAddr = net.JoinHostPort(listenAddr, "0")
	}
	txtResponse := opts.ExtraValue("tunnel_txt", "dnsgod-lab-ok")
	aResponse := opts.ExtraValue("tunnel_ip", "127.0.0.1")
	if net.ParseIP(aResponse) == nil {
		aResponse = "127.0.0.1"
	}
	chunkSize := 30
	if v := opts.ExtraValue("chunk_size", ""); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n >= 8 && n <= 60 {
			chunkSize = n
		}
	}
	selfTest := strings.ToLower(opts.ExtraValue("tunnel_selftest", "true")) != "false"
	payload := opts.ExtraValue("tunnel_payload", "dnsgod-tunnel-selftest")
	if payload == "" {
		payload = "dnsgod-tunnel-selftest"
	}

	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return models.Result{}, fmt.Errorf("attacks.dns_tunnel: bind %s: %w", listenAddr, err)
	}

	var queries, decodedChunks, txtReplies atomic.Int64
	var mu sync.Mutex
	decoded := []string{}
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
			_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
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
			queries.Add(1)
			q := req.Question[0]
			name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
			if name != domain && !strings.HasSuffix(name, "."+domain) {
				continue
			}
			rel := strings.TrimSuffix(strings.TrimSuffix(name, domain), ".")
			labels := strings.Split(rel, ".")
			if len(labels) >= 2 {
				if raw, derr := b32.DecodeString(strings.ToUpper(labels[0])); derr == nil && len(raw) > 0 {
					mu.Lock()
					decoded = append(decoded, string(raw))
					mu.Unlock()
					decodedChunks.Add(1)
				}
			}
			reply := new(dns.Msg)
			reply.SetReply(req)
			reply.Authoritative = true
			switch q.Qtype {
			case dns.TypeTXT:
				reply.Answer = append(reply.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0},
					Txt: []string{txtResponse},
				})
				txtReplies.Add(1)
			case dns.TypeA:
				reply.Answer = append(reply.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
					A:   net.ParseIP(aResponse).To4(),
				})
			}
			if b, perr := reply.Pack(); perr == nil {
				_, _ = pc.WriteTo(b, addr)
			}
		}
	}()

	serverAddr := pc.LocalAddr().String()

	roundTrip := false
	txtGot := ""
	sentChunks := 0
	var selftestErr error
	if selfTest {
		// Give the responder goroutine a moment, then send encoded chunks.
		time.Sleep(20 * time.Millisecond)
		selftestErr = sendSelfTest(ctx, serverAddr, domain, payload, chunkSize, &sentChunks, &txtGot)
	}
	duration := 300 * time.Millisecond
	if !selfTest {
		duration = opts.TimeoutOrDefault()
		if duration > 5*time.Second {
			duration = 5 * time.Second
		}
		if duration < 200*time.Millisecond {
			duration = 200 * time.Millisecond
		}
	}
	if v := opts.ExtraValue("tunnel_window", ""); v != "" {
		if d, derr := time.ParseDuration(v); derr == nil && d >= 50*time.Millisecond && d <= 30*time.Second {
			duration = d
		}
	}
	timer := time.NewTimer(duration)
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	timer.Stop()
	close(stop)
	_ = pc.Close()
	wg.Wait()

	mu.Lock()
	decodedList := append([]string(nil), decoded...)
	mu.Unlock()
	joined := strings.Join(decodedList, "")
	if selfTest && selftestErr == nil {
		roundTrip = strings.Contains(joined, payload) && txtGot == txtResponse
	}

	findings := []models.Finding{}
	if selfTest && roundTrip {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"DNS tunnel channel carried encoded data and returned TXT payload",
			fmt.Sprintf("The controlled harness on %s decoded %d Base32 chunk(s) from query labels, reconstructed the %d-byte test payload, and received the TXT response %q. This validates that DNS egress/ingress is sufficient for tunneling or C2 in this environment; it is a lab proof, not evidence of a real compromise.", serverAddr, decodedChunks.Load(), len(payload), txtGot)).
			WithStatus("verified").
			WithEvidence(utilities.Evidence(serverAddr, "TXT tunnel", fmt.Sprintf("chunks=%d decoded=%q txt=%q", decodedChunks.Load(), joined, txtGot))).
			WithReference("MITRE ATT&CK T1071.004", "CWE-200").
			WithRemediation("Monitor DNS for high-entropy/long labels, restrict outbound DNS to approved resolvers, block direct egress UDP/TCP 53, and inspect TXT responses.").
			WithTag("attack", "tunnel", "exfiltration", "c2"))
	} else if len(decodedList) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNS tunnel harness received encoded data",
			fmt.Sprintf("The harness on %s decoded %d Base32 chunk(s) from in-scope query labels.", serverAddr, len(decodedList))).
			WithEvidence(utilities.Evidence(serverAddr, "TXT tunnel", fmt.Sprintf("chunks=%d", len(decodedList)))).
			WithTag("attack", "tunnel", "exfiltration"))
	} else {
		detail := fmt.Sprintf("The harness listened on %s for %s and served %d query(ies) without decoded tunnel data.", serverAddr, duration, queries.Load())
		if selftestErr != nil {
			detail += " Self-test error: " + selftestErr.Error()
		}
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNS tunnel harness executed without round-trip", detail).
			WithEvidence(utilities.EvidenceDetail(serverAddr, "UDP", "harness window", fmt.Sprintf("queries=%d chunks=%d", queries.Load(), decodedChunks.Load()))).
			WithTag("attack", "tunnel", "harness"))
	}

	data := map[string]any{
		"listen":         serverAddr,
		"queries":        queries.Load(),
		"decoded_chunks": decodedChunks.Load(),
		"decoded":        decodedList,
		"a_response":     aResponse,
		"txt_response":   txtResponse,
		"chunk_size":     chunkSize,
		"self_test":      selfTest,
		"sent_chunks":    sentChunks,
		"round_trip":     roundTrip,
		"txt_received":   txtGot,
		"duration":       duration.String(),
	}
	if selftestErr != nil {
		data["self_test_error"] = selftestErr.Error()
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func sendSelfTest(ctx context.Context, server, domain, payload string, chunkSize int, sent *int, txtGot *string) error {
	raw := []byte(payload)
	client := &dns.Client{Net: "udp", Timeout: 800 * time.Millisecond}
	seq := 0
	for off := 0; off < len(raw); off += chunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := off + chunkSize
		if end > len(raw) {
			end = len(raw)
		}
		chunk := b32.EncodeToString(raw[off:end])
		qname := strings.ToLower(fmt.Sprintf("%s.%d.%s.", chunk, seq, domain))
		q := new(dns.Msg)
		q.SetQuestion(qname, dns.TypeTXT)
		resp, _, err := client.ExchangeContext(ctx, q, server)
		if err != nil {
			return fmt.Errorf("chunk %d: %w", seq, err)
		}
		*sent++
		for _, rr := range resp.Answer {
			if t, ok := rr.(*dns.TXT); ok && len(t.Txt) > 0 {
				*txtGot = strings.Join(t.Txt, "")
			}
		}
		seq++
	}
	return nil
}
