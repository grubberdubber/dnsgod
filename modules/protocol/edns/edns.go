// Package edns implements protocol.edns: EDNS0 buffer size, version handling,
// DNS Cookies and EDNS Client Subnet behaviour.
package edns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.edns.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.edns" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "EDNS0 analysis: advertised UDP size, EDNS version handling, DNS Cookie support and EDNS Client Subnet behaviour."
}

// Run executes EDNS probes.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.edns: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}

	// Advertised UDP buffer size.
	base := new(dns.Msg)
	base.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	base.RecursionDesired = true
	base.SetEdns0(4096, true)
	if resp, rerr := deps.Resolver.Exchange(ctx, base); rerr == nil && resp != nil {
		udpSize := uint16(0)
		if opt := resp.IsEdns0(); opt != nil {
			udpSize = opt.UDPSize()
		}
		data["udp_size"] = udpSize
		data["rcode"] = dns.RcodeToString[resp.Rcode]
		if udpSize == 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"EDNS0 OPT record not returned",
				"The resolver did not return an OPT record for a 4096-byte EDNS0 query. Large answers and DNSSEC may require TCP fallback.").
				WithEvidence(utilities.Evidence(domain, "A+EDNS0", "no OPT record")).
				WithTag("protocol", "edns"))
		}
	}

	// EDNS version 1 handling.
	v1 := new(dns.Msg)
	v1.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	v1.RecursionDesired = true
	v1.SetEdns0(1232, false)
	if opt := v1.IsEdns0(); opt != nil {
		opt.SetVersion(1)
	}
	if resp, rerr := deps.Resolver.Exchange(ctx, v1); rerr == nil && resp != nil {
		data["edns1_rcode"] = rcodeName(resp.Rcode)
		if resp.Rcode == dns.RcodeBadVers {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"EDNS version 1 rejected with BADVERS",
				"The resolver correctly reports BADVERS for an unsupported EDNS version (RFC 6891).").
				WithEvidence(utilities.Evidence(domain, "A+EDNS1", dns.RcodeToString[resp.Rcode])).
				WithTag("protocol", "edns").
				WithClassification(models.ClassificationObservation).WithAssetType("infrastructure").WithRecordType("OPT"))
		}
	}

	// DNS Cookie support (RFC 7873).
	if cookieSupported, detail := probeCookie(ctx, deps, domain); cookieSupported {
		data["dns_cookie"] = true
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNS Cookies supported",
			"The resolver returns a server cookie. DNS Cookies add spoofing resistance to UDP queries.").
			WithEvidence(utilities.Evidence(domain, "A+COOKIE", detail)).
			WithReference("RFC 7873").WithTag("protocol", "edns", "spoofing"))
	} else {
		data["dns_cookie"] = false
	}

	// EDNS Client Subnet behaviour.
	if scope, detail := probeECS(ctx, deps, domain); scope > 0 {
		data["ecs_scope"] = scope
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"EDNS Client Subnet honoured by resolver",
			fmt.Sprintf("The resolver accepted an ECS option with scope /%d. Client subnet information can leak client addressing to authoritative servers and affects cache partitioning.", scope)).
			WithEvidence(utilities.Evidence(domain, "A+ECS 203.0.113.0/24", detail)).
			WithReference("RFC 7871", "CWE-200").WithTag("protocol", "edns", "privacy"))
	} else {
		data["ecs_scope"] = 0
	}

	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func rcodeName(rcode int) string {
	if rcode == dns.RcodeBadVers {
		return "BADVERS"
	}
	if s, ok := dns.RcodeToString[rcode]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", rcode)
}

func probeCookie(ctx context.Context, deps core.Deps, domain string) (bool, string) {
	clientCookie := make([]byte, 8)
	if _, err := rand.Read(clientCookie); err != nil {
		return false, ""
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, false)
	if opt := msg.IsEdns0(); opt != nil {
		opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{
			Code:   dns.EDNS0COOKIE,
			Cookie: hex.EncodeToString(clientCookie),
		})
	}
	resp, err := deps.Resolver.Exchange(ctx, msg)
	if err != nil || resp == nil {
		return false, ""
	}
	opt := resp.IsEdns0()
	if opt == nil {
		return false, ""
	}
	for _, o := range opt.Option {
		if c, ok := o.(*dns.EDNS0_COOKIE); ok && len(c.Cookie) >= 16 {
			return true, c.Cookie
		}
	}
	return false, ""
}

func probeECS(ctx context.Context, deps core.Deps, domain string) (uint8, string) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, false)
	opt := msg.IsEdns0()
	if opt == nil {
		return 0, ""
	}
	addr := net.ParseIP("203.0.113.0").To4()
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		SourceScope:   0,
		Address:       addr,
	})
	resp, err := deps.Resolver.Exchange(ctx, msg)
	if err != nil || resp == nil {
		return 0, ""
	}
	ropt := resp.IsEdns0()
	if ropt == nil {
		return 0, ""
	}
	for _, o := range ropt.Option {
		if s, ok := o.(*dns.EDNS0_SUBNET); ok {
			return s.SourceScope, fmt.Sprintf("scope=/%d family=%d", s.SourceScope, s.Family)
		}
	}
	return 0, ""
}
