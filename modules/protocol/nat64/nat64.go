// Package nat64 implements protocol.nat64: DNS64/NAT64 detection using the
// RFC 6052 well-known prefix and the RFC 7050 ipv4only.arpa detection name.
package nat64

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.nat64.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.nat64" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierPassive }
func (m *Module) Description() string {
	return "DNS64/NAT64 detection: identifies synthesized IPv6 addresses (RFC 6052) and resolver synthesis via ipv4only.arpa (RFC 7050)."
}

var synthPrefixes = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

func synthesized(rrs []dns.RR) []string {
	var out []string
	for _, rr := range rrs {
		a, ok := rr.(*dns.AAAA)
		if !ok {
			continue
		}
		addr, err := netip.ParseAddr(a.AAAA.String())
		if err != nil {
			continue
		}
		for _, p := range synthPrefixes {
			if p.Contains(addr) {
				out = append(out, addr.String())
				break
			}
		}
	}
	return out
}

// Run checks for DNS64 synthesis on the target and on the resolver.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.nat64: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	targetAAAA, _ := deps.Resolver.Query(ctx, domain, dns.TypeAAAA)
	targetSynth := synthesized(targetAAAA)

	// RFC 7050: ipv4only.arpa is a well-known detection name (192.0.0.170/171).
	// It is only queried through the already configured resolver.
	probeAAAA, _ := deps.Resolver.Query(ctx, "ipv4only.arpa.", dns.TypeAAAA)
	probeSynth := synthesized(probeAAAA)

	if len(targetSynth) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"DNS64 synthesis detected for target",
			fmt.Sprintf("The AAAA answer for %s contains DNS64-synthesized IPv6 address(es) in a well-known prefix: %s. DNSSEC validation of the original response does not cover synthesized addresses, and reachability depends on a working NAT64 gateway.", domain, strings.Join(targetSynth, ", "))).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(domain, "AAAA", strings.Join(targetSynth, ", "))).
			WithReference("RFC 6052", "RFC 6147").WithTag("nat64", "dns64", "ipv6"))
	}
	if len(probeSynth) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNS64/NAT64 resolver detected (ipv4only.arpa)",
			fmt.Sprintf("The resolver synthesizes AAAA records for the RFC 7050 detection name (IPv6 answers: %s). IPv4-only hosts may be reachable through the DNS64/NAT64 path.", strings.Join(probeSynth, ", "))).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence("ipv4only.arpa.", "AAAA", strings.Join(probeSynth, ", "))).
			WithReference("RFC 7050", "RFC 6147").WithTag("nat64", "dns64", "ipv6"))
	}
	data := map[string]any{
		"target_aaaa":        utilities.RRsString(targetAAAA),
		"target_synth_ips":   targetSynth,
		"ipv4only_aaaa":      utilities.RRsString(probeAAAA),
		"resolver_synth_ips": probeSynth,
		"dns64_detected":     len(targetSynth) > 0 || len(probeSynth) > 0,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
