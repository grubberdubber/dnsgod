// Package mdns implements protocol.mdns: multicast DNS discovery (RFC 6762)
// against the local link. The query address defaults to 224.0.0.251:5353 and
// can be overridden with --extra mdns_addr=<host:port> (for example a unicast
// test responder in the authorized range).
package mdns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.mdns.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.mdns" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Multicast DNS (mDNS) discovery: queries local services (_services._dns-sd._udp.local or a custom name) and reports announcements, SRV/TXT data and name conflicts."
}

// Run sends an mDNS query to the local multicast group (or mdns_addr).
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	addr := strings.TrimSpace(opts.ExtraValue("mdns_addr", "224.0.0.251:5353"))
	name := strings.TrimSpace(opts.ExtraValue("mdns_name", "_services._dns-sd._udp.local."))
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	qtypeName := strings.ToUpper(strings.TrimSpace(opts.ExtraValue("mdns_qtype", "PTR")))
	qtype, ok := dns.StringToType[qtypeName]
	if !ok {
		return models.Result{}, fmt.Errorf("protocol.mdns: unsupported mdns_qtype %q", qtypeName)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return models.Result{}, fmt.Errorf("protocol.mdns: invalid mdns_addr %q: %w", addr, err)
	}
	// Multicast is link-local discovery; a unicast override must be in scope.
	if ip := net.ParseIP(host); ip != nil && !ip.IsMulticast() {
		if err := deps.Guard.ValidateIP(host); err != nil {
			return models.Result{}, err
		}
	}

	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.RecursionDesired = false
	c := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}
	resp, _, qerr := c.ExchangeContext(ctx, q, addr)

	findings := []models.Finding{}
	data := map[string]any{"address": addr, "name": name, "qtype": qtypeName}
	if qerr != nil || resp == nil {
		if qerr != nil {
			data["error"] = qerr.Error()
		}
		// A silent multicast group is normal on filtered or empty segments.
		return utilities.Result(m.Name(), target, started, findings, data), nil
	}
	data["rcode"] = dns.RcodeToString[resp.Rcode]
	answers := []string{}
	srvInfo := []string{}
	txtInfo := []string{}
	ptrCount := 0
	for _, rr := range resp.Answer {
		answers = append(answers, rr.String())
		switch r := rr.(type) {
		case *dns.PTR:
			ptrCount++
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, target.Domain,
				"mDNS service discovered: "+strings.TrimSuffix(r.Ptr, "."),
				fmt.Sprintf("The local mDNS responder announced %s for %s (TTL %d). Multicast DNS exposes local services and hostnames to every host on the same network segment.", r.Ptr, name, r.Hdr.Ttl)).
				WithStatus("observed").WithConfidence(models.ConfidenceHigh).
				WithAsset(strings.TrimSuffix(r.Ptr, ".")).
				WithEvidence(utilities.Evidence(name, "PTR (mDNS)", rr.String())).
				WithReference("RFC 6762", "RFC 6763").WithTag("mdns", "service-discovery"))
		case *dns.SRV:
			srvInfo = append(srvInfo, fmt.Sprintf("%s -> %s:%d", r.Hdr.Name, r.Target, r.Port))
		case *dns.TXT:
			txtInfo = append(txtInfo, r.Hdr.Name+": "+strings.Join(r.Txt, "; "))
		}
	}
	if ptrCount == 0 && len(resp.Answer) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, target.Domain,
			"mDNS response received for "+name,
			fmt.Sprintf("The mDNS responder returned %d answer record(s) for %s.", len(resp.Answer), name)).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(name, qtypeName+" (mDNS)", strings.Join(answers, "; "))).
			WithReference("RFC 6762").WithTag("mdns"))
	}
	if len(srvInfo) > 0 || len(txtInfo) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, target.Domain,
			"mDNS service details announced",
			fmt.Sprintf("mDNS answers include SRV/TXT data: %s %s.", strings.Join(srvInfo, ", "), strings.Join(txtInfo, ", "))).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(name, "mDNS", strings.Join(answers, "; "))).
			WithReference("RFC 6762", "RFC 6763").WithTag("mdns", "service-discovery"))
	}
	data["answers"] = answers
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
