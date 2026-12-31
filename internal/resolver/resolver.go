// Package resolver provides a shared DNS resolver pool and the Querier
// abstraction used by all modules.
package resolver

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
)

// Querier is the DNS transport abstraction modules depend on.
type Querier interface {
	Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error)
	Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
}

// Config configures a Pool.
type Config struct {
	Servers  []string      `yaml:"servers"`
	Timeout  time.Duration `yaml:"timeout"`
	Attempts int           `yaml:"attempts"`
	TCP      bool          `yaml:"tcp"`
	Port     int           `yaml:"port"`
	EDNS0    bool          `yaml:"edns0"`
	// EDNS0Size is the advertised UDP payload size (default 1232).
	EDNS0Size uint16 `yaml:"edns0_size"`
	// CacheTTL caps successful query caching (default 5m). A record TTL smaller
	// than CacheTTL wins; TTL 0 answers are not cached.
	CacheTTL time.Duration `yaml:"cache_ttl"`
	// NegativeTTL caches empty (NXDOMAIN/NODATA) answers (default 30s).
	NegativeTTL time.Duration `yaml:"negative_ttl"`
	// DisableCache turns off per-pool query caching and in-flight coalescing.
	DisableCache bool `yaml:"disable_cache"`
}

// Pool is a round-robin resolver pool with TCP fallback on truncation and a
// small shared query cache with in-flight request coalescing.
type Pool struct {
	cfg Config
	rr  uint64

	cacheMu  sync.Mutex
	cache    map[string]cacheEntry
	inflight map[string]*inflightQuery
}

type cacheEntry struct {
	answer  []dns.RR
	expires time.Time
}

type inflightQuery struct {
	done   chan struct{}
	answer []dns.RR
	err    error
}

// New creates a Pool with sane defaults.
func New(cfg Config) *Pool {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Attempts <= 0 {
		cfg.Attempts = 2
	}
	if cfg.Port <= 0 {
		cfg.Port = 53
	}
	if cfg.EDNS0Size == 0 {
		cfg.EDNS0Size = 1232
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 5 * time.Minute
	}
	if cfg.NegativeTTL == 0 {
		cfg.NegativeTTL = 30 * time.Second
	}
	return &Pool{
		cfg:      cfg,
		cache:    make(map[string]cacheEntry),
		inflight: make(map[string]*inflightQuery),
	}
}

// Config returns a copy of the pool configuration.
func (p *Pool) Config() Config { return p.cfg }

// Servers returns the upstream server addresses used by the pool, resolving
// /etc/resolv.conf when no explicit servers were configured.
func (p *Pool) Servers() []string { return p.servers() }

// IsLocalResolver reports whether server addresses a loopback or unspecified
// stub resolver (for example 127.0.0.53 from systemd-resolved). Responses from
// such a resolver may be filtered or truncated and must not be treated as
// authoritative evidence about a remote zone.
func IsLocalResolver(server string) bool {
	server = strings.TrimSpace(server)
	if server == "" {
		return false
	}
	host := server
	if h, _, err := net.SplitHostPort(server); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// FlushCache clears cached query answers. In-flight queries complete normally
// and later queries are re-issued.
func (p *Pool) FlushCache() {
	if p == nil {
		return
	}
	p.cacheMu.Lock()
	p.cache = make(map[string]cacheEntry)
	p.cacheMu.Unlock()
}

func (p *Pool) servers() []string {
	if len(p.cfg.Servers) > 0 {
		out := make([]string, 0, len(p.cfg.Servers))
		for _, s := range p.cfg.Servers {
			out = append(out, ensurePort(strings.TrimSpace(s), p.cfg.Port))
		}
		return out
	}
	if c, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(c.Servers) > 0 {
		port := p.cfg.Port
		out := make([]string, 0, len(c.Servers))
		for _, s := range c.Servers {
			out = append(out, ensurePort(s, port))
		}
		return out
	}
	return []string{fmt.Sprintf("1.1.1.1:%d", p.cfg.Port)}
}

func ensurePort(server string, port int) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		return fmt.Sprintf("%s:%d", server, port)
	}
	return net.JoinHostPort(strings.Trim(server, "[]"), fmt.Sprintf("%d", port))
}

func validateResponse(req, resp *dns.Msg) error {
	if req == nil || resp == nil {
		return fmt.Errorf("nil DNS message")
	}
	if !resp.Response {
		return fmt.Errorf("message is not marked as a DNS response")
	}
	if resp.Id != req.Id {
		return fmt.Errorf("response ID mismatch: asked %d, got %d", req.Id, resp.Id)
	}
	if len(req.Question) > 0 {
		if len(resp.Question) == 0 {
			return fmt.Errorf("response has no question section")
		}
		q, r := req.Question[0], resp.Question[0]
		if !strings.EqualFold(dns.Fqdn(q.Name), dns.Fqdn(r.Name)) ||
			q.Qtype != r.Qtype || q.Qclass != r.Qclass {
			return fmt.Errorf("response question mismatch: asked %s %s, got %s %s",
				q.Name, dns.TypeToString[q.Qtype], r.Name, dns.TypeToString[r.Qtype])
		}
	}
	return nil
}

func retryableRcode(rcode int) bool {
	return rcode == dns.RcodeServerFailure || rcode == dns.RcodeRefused
}

// exchangeOnce performs one DNS exchange on network against server. When
// fallback is true and a UDP response is truncated it retries the same server
// over TCP.
func (p *Pool) exchangeOnce(ctx context.Context, server string, msg *dns.Msg, network string, fallback bool) (*dns.Msg, error) {
	c := &dns.Client{Net: network, Timeout: p.cfg.Timeout}
	resp, _, err := c.ExchangeContext(ctx, msg, server)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("empty response from %s", server)
	}
	if err := validateResponse(msg, resp); err != nil {
		return nil, fmt.Errorf("%s: %w", server, err)
	}
	if resp.Truncated && network == "udp" && fallback {
		tcp := &dns.Client{Net: "tcp", Timeout: p.cfg.Timeout}
		tresp, _, terr := tcp.ExchangeContext(ctx, msg, server)
		if terr != nil {
			return nil, fmt.Errorf("TCP retry after truncated UDP from %s: %w", server, terr)
		}
		if tresp == nil {
			return nil, fmt.Errorf("empty TCP response from %s", server)
		}
		if err := validateResponse(msg, tresp); err != nil {
			return nil, fmt.Errorf("%s: %w", server, err)
		}
		return tresp, nil
	}
	return resp, nil
}

func (p *Pool) exchange(ctx context.Context, msg *dns.Msg, network string, fallback bool) (*dns.Msg, error) {
	if msg == nil {
		return nil, fmt.Errorf("resolver: nil message")
	}
	srvs := p.servers()
	if len(srvs) == 0 {
		return nil, fmt.Errorf("resolver: no servers available")
	}
	start := atomic.AddUint64(&p.rr, 1)
	var lastErr error
	for i := 0; i < p.cfg.Attempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		server := srvs[(int(start)+i)%len(srvs)]
		attempt := msg.Copy()
		if attempt.Id == 0 {
			attempt.Id = dns.Id()
		}
		resp, err := p.exchangeOnce(ctx, server, attempt, network, fallback)
		if err == nil && retryableRcode(resp.Rcode) {
			err = fmt.Errorf("%s from %s", dns.RcodeToString[resp.Rcode], server)
		}
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no servers available")
	}
	return nil, fmt.Errorf("resolver: exchange failed: %w", lastErr)
}

// Exchange sends msg round-robin across the pool, retrying on failure and
// retrying over TCP when a UDP response is truncated.
func (p *Pool) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	network := "udp"
	fallback := true
	if p.cfg.TCP {
		network = "tcp"
		fallback = false
	}
	return p.exchange(ctx, msg, network, fallback)
}

// ExchangeUDP sends msg over UDP only. Unlike Exchange it does not retry a
// truncated response over TCP, which lets protocol probes inspect the TC bit.
func (p *Pool) ExchangeUDP(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	return p.exchange(ctx, msg, "udp", false)
}

// Query performs a recursive query for name/qtype and returns the answer RRs.
// Results are cached up to the answer TTL (capped by CacheTTL) and concurrent
// identical queries share a single in-flight exchange.
func (p *Pool) Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	key := strings.ToLower(dns.Fqdn(name)) + "|" + strconv.Itoa(int(qtype))
	useCache := !p.cfg.DisableCache && p.cache != nil

	if useCache {
		if answer, ok := p.cached(key); ok {
			return answer, nil
		}
	}

	var call *inflightQuery
	var leader bool
	if useCache {
		p.cacheMu.Lock()
		if answer, ok := p.cacheLookupLocked(key); ok {
			p.cacheMu.Unlock()
			return answer, nil
		}
		if existing, ok := p.inflight[key]; ok {
			call = existing
			p.cacheMu.Unlock()
		} else {
			call = &inflightQuery{done: make(chan struct{})}
			p.inflight[key] = call
			leader = true
			p.cacheMu.Unlock()
		}
	} else {
		leader = true
	}

	if !leader {
		select {
		case <-call.done:
			return cloneRRs(call.answer), call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = true
	if p.cfg.EDNS0 {
		msg.SetEdns0(p.cfg.EDNS0Size, true)
	}
	answer, err := p.queryExchange(ctx, msg)

	if useCache {
		p.cacheMu.Lock()
		if err == nil {
			p.storeCacheLocked(key, answer)
		}
		call.answer = cloneRRs(answer)
		call.err = err
		delete(p.inflight, key)
		close(call.done)
		p.cacheMu.Unlock()
	}
	return cloneRRs(answer), err
}

func (p *Pool) queryExchange(ctx context.Context, msg *dns.Msg) ([]dns.RR, error) {
	resp, err := p.Exchange(ctx, msg)
	if err != nil {
		return nil, err
	}
	return cloneRRs(resp.Answer), nil
}

func (p *Pool) cached(key string) ([]dns.RR, bool) {
	if p == nil {
		return nil, false
	}
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	return p.cacheLookupLocked(key)
}

func (p *Pool) cacheLookupLocked(key string) ([]dns.RR, bool) {
	entry, ok := p.cache[key]
	if !ok {
		return nil, false
	}
	if !time.Now().Before(entry.expires) {
		delete(p.cache, key)
		return nil, false
	}
	return cloneRRs(entry.answer), true
}

func (p *Pool) storeCacheLocked(key string, answer []dns.RR) {
	if p.cfg.CacheTTL <= 0 {
		return
	}
	ttl := p.cfg.NegativeTTL
	if len(answer) > 0 {
		ttl = p.cfg.CacheTTL
		for _, rr := range answer {
			if rr == nil || rr.Header() == nil {
				continue
			}
			rttl := time.Duration(rr.Header().Ttl) * time.Second
			if rttl < ttl {
				ttl = rttl
			}
		}
		// TTL 0 means the record must not be cached.
		if ttl <= 0 {
			return
		}
	}
	if ttl <= 0 {
		return
	}
	p.cache[key] = cacheEntry{answer: cloneRRs(answer), expires: time.Now().Add(ttl)}
}

func cloneRRs(in []dns.RR) []dns.RR {
	if in == nil {
		return nil
	}
	out := make([]dns.RR, len(in))
	copy(out, in)
	return out
}

// ExchangeTCP sends msg to the pool over TCP.
func (p *Pool) ExchangeTCP(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	return p.exchange(ctx, msg, "tcp", false)
}

// ExchangeTo sends msg directly to a single server (host:port or host). A
// truncated UDP response is retried over TCP against the same server.
func (p *Pool) ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error) {
	if msg == nil {
		return nil, fmt.Errorf("resolver: nil message")
	}
	if network == "" {
		network = "udp"
	}
	attempt := msg.Copy()
	if attempt.Id == 0 {
		attempt.Id = dns.Id()
	}
	resp, err := p.exchangeOnce(ctx, ensurePort(server, p.cfg.Port), attempt, network, true)
	if err != nil {
		return nil, fmt.Errorf("resolver: exchange to %s: %w", server, err)
	}
	return resp, nil
}

// QType maps a record type name to its DNS type code.
func QType(name string) (uint16, bool) {
	t, ok := dns.StringToType[strings.ToUpper(strings.TrimSpace(name))]
	return t, ok
}

// TypeName maps a DNS type code to its mnemonic.
func TypeName(qtype uint16) string {
	if s, ok := dns.TypeToString[qtype]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", qtype)
}
