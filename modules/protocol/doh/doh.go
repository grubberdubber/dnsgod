// Package doh implements protocol.doh: DNS-over-HTTPS endpoint probing.
package doh

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.doh.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.doh" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNS-over-HTTPS probing: endpoint availability, answer consistency and DNSSEC AD flag."
}

// Run probes DoH endpoints for the target domain.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.doh: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	endpoints := []string{}
	if v := opts.ExtraValue("doh_endpoints", ""); v != "" {
		for _, e := range strings.Split(v, ",") {
			if e = strings.TrimSpace(e); e != "" {
				endpoints = append(endpoints, e)
			}
		}
	}
	if len(endpoints) == 0 {
		endpoints = append(endpoints, "https://"+domain+"/dns-query")
	}
	if opts.ExtraValue("doh_public", "") == "true" {
		endpoints = append(endpoints,
			"https://cloudflare-dns.com/dns-query",
			"https://dns.google/dns-query",
			"https://dns.quad9.net/dns-query",
		)
	}

	findings := []models.Finding{}
	results := []map[string]any{}
	timeout := opts.TimeoutOrDefault()

	for _, endpoint := range endpoints {
		if err := ctx.Err(); err != nil {
			break
		}
		res := probe(ctx, timeout, endpoint, domain)
		results = append(results, res)
		if ok, _ := res["ok"].(bool); !ok {
			continue
		}
		endpointStr, _ := res["endpoint"].(string)
		answers, _ := res["answers"].(string)
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DoH endpoint available",
			fmt.Sprintf("The endpoint %s answered a DoH query for %s.", endpointStr, domain)).
			WithEvidence(utilities.Evidence(endpointStr+"?dns=<query>", "DoH", answers)).
			WithReference("RFC 8484").WithTag("protocol", "doh"))
		if ad, _ := res["ad"].(bool); ad {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"DoH endpoint validates DNSSEC (AD flag)",
				fmt.Sprintf("The endpoint %s returned the Authenticated Data flag for %s.", endpointStr, domain)).
				WithEvidence(utilities.Evidence(endpointStr, "DoH", "AD flag set")).
				WithTag("protocol", "doh", "dnssec"))
		}
	}

	data := map[string]any{
		"endpoints_tested": len(endpoints),
		"results":          results,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func probe(ctx context.Context, timeout time.Duration, endpoint, domain string) map[string]any {
	res := map[string]any{"endpoint": endpoint, "ok": false}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.Id = 0 // RFC 8484: ID 0 keeps GET requests cache-friendly.
	msg.RecursionDesired = true
	msg.SetEdns0(1232, true)
	raw, err := msg.Pack()
	if err != nil {
		res["error"] = err.Error()
		return res
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "https://" + endpoint
		res["endpoint"] = endpoint
	}
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	queryURL := endpoint + sep + "dns=" + base64.RawURLEncoding.EncodeToString(raw)
	httpRes, err := utilities.HTTPGet(ctx, queryURL, utilities.HTTPOptions{
		Timeout:  timeout,
		Attempts: 2,
		MaxBytes: 64 << 10,
		Headers:  map[string]string{"Accept": "application/dns-message"},
	})
	if err != nil {
		res["error"] = err.Error()
		return res
	}
	if httpRes.StatusCode != http.StatusOK {
		res["error"] = fmt.Sprintf("HTTP %d", httpRes.StatusCode)
		return res
	}
	answer := new(dns.Msg)
	if err := answer.Unpack(httpRes.Body); err != nil {
		res["error"] = "invalid DNS message: " + err.Error()
		return res
	}
	if err := validateDoHAnswer(msg, answer); err != nil {
		res["error"] = err.Error()
		return res
	}
	res["ok"] = true
	res["rcode"] = dns.RcodeToString[answer.Rcode]
	res["ad"] = answer.AuthenticatedData
	res["answers"] = utilities.RRsString(answer.Answer)
	res["content_type"] = httpRes.Header.Get("Content-Type")
	return res
}

func validateDoHAnswer(req, answer *dns.Msg) error {
	if answer.Id != req.Id {
		return fmt.Errorf("DNS response ID mismatch: sent %d, got %d", req.Id, answer.Id)
	}
	if len(req.Question) != 1 || len(answer.Question) != 1 {
		return fmt.Errorf("DNS response question count mismatch")
	}
	q, r := req.Question[0], answer.Question[0]
	if !strings.EqualFold(q.Name, r.Name) || q.Qtype != r.Qtype || q.Qclass != r.Qclass {
		return fmt.Errorf("DNS response question mismatch: asked %s %s, got %s %s",
			q.Name, dns.TypeToString[q.Qtype], r.Name, dns.TypeToString[r.Qtype])
	}
	return nil
}
