// Package llmnr implements protocol.llmnr: Link-Local Multicast Name
// Resolution discovery (RFC 4795) on the local link. Queries 224.0.0.252:5355
// by default; override with --extra llmnr_addr=<host:port>.
package llmnr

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

// Module implements protocol.llmnr.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.llmnr" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "LLMNR discovery: checks whether local responders answer multicast name queries (credential-relay/poisoning precondition)."
}

// Run sends an LLMNR query on the local link.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	addr := strings.TrimSpace(opts.ExtraValue("llmnr_addr", "224.0.0.252:5355"))
	name := strings.TrimSpace(opts.ExtraValue("llmnr_name", ""))
	if name == "" {
		d := strings.TrimSuffix(strings.ToLower(target.Domain), ".")
		name = d
		if i := strings.Index(name, "."); i > 0 {
			name = name[:i]
		}
		if name == "" {
			name = "localhost"
		}
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return models.Result{}, fmt.Errorf("protocol.llmnr: invalid llmnr_addr %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsMulticast() {
		if err := deps.Guard.ValidateIP(host); err != nil {
			return models.Result{}, err
		}
	}

	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	q.RecursionDesired = false
	c := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}
	resp, _, qerr := c.ExchangeContext(ctx, q, addr)

	findings := []models.Finding{}
	data := map[string]any{"address": addr, "name": name}
	if qerr != nil || resp == nil {
		if qerr != nil {
			data["error"] = qerr.Error()
		}
		return utilities.Result(m.Name(), target, started, findings, data), nil
	}
	data["rcode"] = dns.RcodeToString[resp.Rcode]
	answers := []string{}
	ips := []string{}
	for _, rr := range resp.Answer {
		answers = append(answers, rr.String())
		switch r := rr.(type) {
		case *dns.A:
			ips = append(ips, r.A.String())
		case *dns.AAAA:
			ips = append(ips, r.AAAA.String())
		}
	}
	if len(resp.Answer) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, target.Domain,
			"LLMNR responder answered a local name query",
			fmt.Sprintf("A host responded to the LLMNR query for %s (%d answer record(s): %s). LLMNR is unauthenticated multicast name resolution: a local attacker can spoof responses (LLMNR poisoning) and relay captured NTLMv2 hashes. This is an exposure/precondition, not a confirmed compromise.", name, len(resp.Answer), strings.Join(ips, ", "))).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithAsset(name).
			WithEvidence(utilities.Evidence(name, "A (LLMNR)", strings.Join(answers, "; "))).
			WithRemediation("Disable LLMNR via policy where not required and restrict local network access (802.1X, segmentation). Monitor for rogue LLMNR responders.").
			WithReference("RFC 4795", "CWE-350", "ATT&CK T1557.001").WithTag("llmnr", "poisoning", "precondition"))
	}
	data["answers"] = answers
	data["ips"] = ips
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
