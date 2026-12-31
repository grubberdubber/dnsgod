// Package resolver_bench implements assessment.resolver_bench: a bounded,
// dnsperf-style latency and throughput benchmark against authorized resolvers.
package resolver_bench

import (
	"context"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.resolver_bench.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.resolver_bench" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Resolver benchmark (dnsperf-style): measures latency percentiles, QPS, timeouts and response codes against authorized resolvers (extra resolver=IP[:port], queries=N, concurrency=N)."
}

// Run benchmarks the configured resolvers or the domain's nameservers.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.resolver_bench: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	serverAddrs, err := collectServers(ctx, deps, domain, opts)
	if err != nil {
		return models.Result{}, fmt.Errorf("assessment.resolver_bench: %w", err)
	}
	if len(serverAddrs) == 0 {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Resolver benchmark skipped",
				"No authorized resolver available. Pass --resolvers or --extra resolver=<IP[:port]>.").
				WithTag("assessment", "benchmark", "skipped"),
		}, map[string]any{"skipped": "no resolvers"}), nil
	}

	queries := 40
	if v := opts.ExtraValue("queries", ""); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n > 0 {
			queries = n
		}
	}
	concurrency := 5
	if v := opts.ExtraValue("concurrency", ""); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n > 0 {
			concurrency = n
		}
	}
	if concurrency > queries {
		concurrency = queries
	}
	timeout := opts.TimeoutOrDefault()
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	network := strings.ToLower(opts.ExtraValue("network", "udp"))
	if network != "tcp" {
		network = "udp"
	}

	findings := []models.Finding{}
	results := []map[string]any{}
	for _, addr := range serverAddrs {
		if err := ctx.Err(); err != nil {
			break
		}
		stat := bench(ctx, addr, domain, queries, concurrency, timeout, network)
		results = append(results, stat)
		answered, _ := stat["answered"].(int)
		sent, _ := stat["sent"].(int)
		malformed, _ := stat["malformed"].(int)
		rcodes, _ := stat["rcodes"].(map[string]int)
		summary := fmt.Sprintf("Benchmark of %s with %d query(ies), concurrency %d: %d answered in %.2f ms, %.1f qps, p50 %.2f ms, p95 %.2f ms, max %.2f ms.",
			addr, sent, concurrency, answered, stat["elapsed_ms"], stat["qps"], stat["p50_ms"], stat["p95_ms"], stat["max_ms"])
		evidence := utilities.EvidenceDetail(addr, "A (bench)", "benchmark summary", fmt.Sprintf("sent=%d answered=%d rcodes=%v p50=%.2fms p95=%.2fms qps=%.1f",
			sent, answered, rcodes, stat["p50_ms"], stat["p95_ms"], stat["qps"]))
		if sent > 0 && answered == 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Authorized resolver did not answer benchmark queries",
				fmt.Sprintf("%s answered 0 of %d benchmark queries within %s. The resolver may be down, rate-limiting or unreachable from this network.", addr, sent, timeout)).
				WithEvidence(evidence).WithTag("assessment", "benchmark", "resolver"))
			continue
		}
		lossPct := 0.0
		if sent > 0 {
			lossPct = float64(sent-answered) / float64(sent) * 100
		}
		if lossPct > 0 {
			severity := models.SeverityLow
			if lossPct >= 20 {
				severity = models.SeverityMedium
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), severity, domain,
				"Resolver benchmark observed query loss",
				fmt.Sprintf("%s answered %d of %d queries (%.1f%% loss) within %s. High loss can indicate overload, rate limiting or an unreliable path.", addr, answered, sent, lossPct, timeout)).
				WithEvidence(evidence).WithTag("assessment", "benchmark", "loss"))
		}
		if malformed > 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Resolver benchmark received invalid DNS responses",
				fmt.Sprintf("%s returned %d response(s) with a mismatched transaction ID or question section.", addr, malformed)).
				WithEvidence(evidence).WithTag("assessment", "benchmark", "malformed"))
		}
		if fail := rcodes["SERVFAIL"] + rcodes["REFUSED"] + rcodes["FORMERR"] + rcodes["NOTIMP"]; fail > 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"Resolver benchmark returned failure rcodes",
				fmt.Sprintf("%s returned failure response codes for %d of %d benchmark queries: %v.", addr, fail, answered, rcodes)).
				WithEvidence(evidence).WithTag("assessment", "benchmark", "rcode"))
		}
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Resolver benchmark completed", summary).
			WithEvidence(evidence).WithTag("assessment", "benchmark"))
	}

	data := map[string]any{
		"domain":      domain,
		"queries":     queries,
		"concurrency": concurrency,
		"network":     network,
		"results":     results,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func collectServers(ctx context.Context, deps core.Deps, domain string, opts models.Options) ([]string, error) {
	var specs []string
	for _, r := range opts.Resolvers {
		if strings.TrimSpace(r) != "" {
			specs = append(specs, strings.TrimSpace(r))
		}
	}
	if v := opts.ExtraValue("resolver", ""); v != "" {
		specs = append(specs, strings.TrimSpace(v))
	}
	addrs := []string{}
	for _, spec := range specs {
		host, port, err := net.SplitHostPort(spec)
		if err != nil {
			host, port = spec, "53"
		}
		if ip := net.ParseIP(host); ip == nil {
			ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA)
			if qerr != nil {
				continue
			}
			for _, rr := range ans {
				if a, ok := rr.(*dns.A); ok {
					host = a.A.String()
					break
				}
			}
		}
		if net.ParseIP(host) == nil {
			continue
		}
		if err := deps.Guard.ValidateIP(host); err != nil {
			return nil, err
		}
		addrs = append(addrs, net.JoinHostPort(host, port))
	}
	if len(addrs) > 0 {
		return utilities.UniqueStrings(addrs), nil
	}
	nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	for _, rr := range nsAns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(ns.Ns), ".")
		ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA)
		if qerr != nil {
			continue
		}
		for _, arr := range ans {
			if a, ok := arr.(*dns.A); ok {
				if err := deps.Guard.ValidateIP(a.A.String()); err == nil {
					addrs = append(addrs, net.JoinHostPort(a.A.String(), "53"))
				}
			}
		}
	}
	return utilities.UniqueStrings(addrs), nil
}

func bench(ctx context.Context, server, domain string, queries, concurrency int, timeout time.Duration, network string) map[string]any {
	type outcome struct {
		lat       float64
		rcode     string
		ok        bool
		malformed bool
	}
	jobs := make(chan int)
	outcomes := make(chan outcome, queries)
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := &dns.Client{Net: network, Timeout: timeout}
			for i := range jobs {
				if ctx.Err() != nil {
					outcomes <- outcome{}
					continue
				}
				qname := fmt.Sprintf("dnsgod-bench-%d-%d.%s.", i, time.Now().UnixNano()%1000000, domain)
				q := new(dns.Msg)
				q.SetQuestion(qname, dns.TypeA)
				q.RecursionDesired = true
				t0 := time.Now()
				resp, _, err := client.ExchangeContext(ctx, q, server)
				lat := float64(time.Since(t0).Microseconds()) / 1000.0
				if err != nil || resp == nil {
					outcomes <- outcome{lat: lat}
					continue
				}
				malformed := resp.Id != q.Id || len(resp.Question) == 0 || strings.TrimSuffix(strings.ToLower(resp.Question[0].Name), ".") != strings.TrimSuffix(strings.ToLower(qname), ".")
				if malformed {
					outcomes <- outcome{lat: lat, malformed: true}
					continue
				}
				outcomes <- outcome{lat: lat, rcode: dns.RcodeToString[resp.Rcode], ok: true}
			}
		}()
	}
	start := time.Now()
	go func() {
		for i := 0; i < queries; i++ {
			jobs <- i
		}
		close(jobs)
	}()
	wg.Wait()
	close(outcomes)
	elapsed := time.Since(start)

	lats := []float64{}
	rcodes := map[string]int{}
	answered := 0
	malformed := 0
	for o := range outcomes {
		if o.malformed {
			malformed++
			continue
		}
		if !o.ok {
			continue
		}
		answered++
		lats = append(lats, o.lat)
		rcodes[o.rcode]++
	}
	sort.Float64s(lats)
	elapsedMS := float64(elapsed.Microseconds()) / 1000.0
	qps := 0.0
	if elapsed.Seconds() > 0 {
		qps = float64(answered) / elapsed.Seconds()
	}
	stat := map[string]any{
		"server":     server,
		"sent":       queries,
		"answered":   answered,
		"malformed":  malformed,
		"rcodes":     rcodes,
		"elapsed_ms": round2(elapsedMS),
		"qps":        round2(qps),
		"min_ms":     0.0,
		"avg_ms":     0.0,
		"p50_ms":     0.0,
		"p95_ms":     0.0,
		"p99_ms":     0.0,
		"max_ms":     0.0,
	}
	if len(lats) > 0 {
		sum := 0.0
		for _, l := range lats {
			sum += l
		}
		stat["min_ms"] = round2(lats[0])
		stat["avg_ms"] = round2(sum / float64(len(lats)))
		stat["p50_ms"] = round2(percentile(lats, 50))
		stat["p95_ms"] = round2(percentile(lats, 95))
		stat["p99_ms"] = round2(percentile(lats, 99))
		stat["max_ms"] = round2(lats[len(lats)-1])
	}
	return stat
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
