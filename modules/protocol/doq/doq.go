// Package doq implements protocol.doq: DNS-over-QUIC (RFC 9250) endpoint
// probing using ALPN "doq" and length-prefixed stream messages.
package doq

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.doq.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.doq" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNS-over-QUIC probing: QUIC handshake with ALPN doq, stream query exchange and response validation."
}

// Run probes DoQ endpoints.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.doq: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	hosts := []string{}
	if v := opts.ExtraValue("doq_hosts", ""); v != "" {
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
	}
	hosts = utilities.UniqueStrings(hosts)
	if len(hosts) == 0 {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{"skipped": "no NS hosts to probe"}), nil
	}

	timeout := opts.TimeoutOrDefault()
	findings := []models.Finding{}
	results := []map[string]any{}
	for _, host := range hosts {
		if err := ctx.Err(); err != nil {
			break
		}
		ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA)
		if qerr != nil {
			continue
		}
		for _, rr := range ans {
			a, ok := rr.(*dns.A)
			if !ok {
				continue
			}
			if err := deps.Guard.ValidateIP(a.A.String()); err != nil {
				continue
			}
			addr := net.JoinHostPort(a.A.String(), "853")
			r := probe(ctx, host, addr, domain, timeout)
			r["host"] = host
			results = append(results, r)
			if ok, _ := r["ok"].(bool); ok {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
					"DoQ endpoint available",
					fmt.Sprintf("The nameserver %s (%s) answered a DNS-over-QUIC query on UDP/853.", host, addr)).
					WithEvidence(utilities.Evidence(host+":853/udp", "DoQ", fmt.Sprint(r["answers"]))).
					WithReference("RFC 9250").WithTag("protocol", "doq"))
			}
		}
	}
	data := map[string]any{"hosts_tested": len(hosts), "results": results}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func probe(ctx context.Context, host, addr, domain string, timeout time.Duration) map[string]any {
	res := map[string]any{"ok": false, "addr": addr}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tlsConf := &tls.Config{
		ServerName: host,
		NextProtos: []string{"doq"},
		MinVersion: tls.VersionTLS13,
	}
	conn, err := quic.DialAddr(pctx, addr, tlsConf, &quic.Config{HandshakeIdleTimeout: timeout})
	if err != nil {
		res["error"] = err.Error()
		return res
	}
	defer conn.CloseWithError(0, "done")

	stream, err := conn.OpenStreamSync(pctx)
	if err != nil {
		res["error"] = "open stream: " + err.Error()
		return res
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	// RFC 9250: message ID MUST be 0 on DoQ.
	msg.Id = 0
	raw, err := msg.Pack()
	if err != nil {
		res["error"] = err.Error()
		return res
	}
	buf := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(raw)))
	copy(buf[2:], raw)
	_ = stream.SetDeadline(time.Now().Add(timeout))
	if _, err := stream.Write(buf); err != nil {
		res["error"] = "write: " + err.Error()
		return res
	}
	if err := stream.Close(); err != nil {
		res["error"] = "close: " + err.Error()
		return res
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		res["error"] = "read length: " + err.Error()
		return res
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 || respLen > 65535 {
		res["error"] = fmt.Sprintf("invalid response length %d", respLen)
		return res
	}
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(stream, respBuf); err != nil {
		res["error"] = "read response: " + err.Error()
		return res
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(respBuf); err != nil {
		res["error"] = "unpack: " + err.Error()
		return res
	}
	res["ok"] = true
	res["rcode"] = dns.RcodeToString[resp.Rcode]
	res["answers"] = utilities.RRsString(resp.Answer)
	return res
}
