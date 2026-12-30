// Package resolver provides a shared DNS resolver pool and the Querier
// abstraction used by all modules.
package resolver

import (
	"context"
	"fmt"
	"net"
	"strings"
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
}

// Pool is a round-robin resolver pool.
type Pool struct {
	cfg Config
	rr  uint64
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
	return &Pool{cfg: cfg}
}

// Config returns a copy of the pool configuration.
func (p *Pool) Config() Config { return p.cfg }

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

// Exchange sends msg round-robin across the pool, retrying on failure.
func (p *Pool) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if msg == nil {
		return nil, fmt.Errorf("resolver: nil message")
	}
	srvs := p.servers()
	start := new(int64)
	*start = int64(atomic.AddUint64(&p.rr, 1))
	var lastErr error
	for i := 0; i < p.cfg.Attempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		server := srvs[(int(*start)+i)%len(srvs)]
		if msg.Id == 0 {
			msg.Id = dns.Id()
		}
		network := "udp"
		if p.cfg.TCP {
			network = "tcp"
		}
		c := &dns.Client{Net: network, Timeout: p.cfg.Timeout}
		resp, _, err := c.ExchangeContext(ctx, msg, server)
		if err == nil && resp != nil {
			return resp, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("empty response from %s", server)
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no servers available")
	}
	return nil, fmt.Errorf("resolver: exchange failed: %w", lastErr)
}

// Query performs a recursive query for name/qtype and returns the answer RRs.
func (p *Pool) Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = true
	if p.cfg.EDNS0 {
		msg.SetEdns0(p.cfg.EDNS0Size, true)
	}
	resp, err := p.Exchange(ctx, msg)
	if err != nil {
		return nil, err
	}
	return resp.Answer, nil
}

// ExchangeTCP sends msg to the pool over TCP.
func (p *Pool) ExchangeTCP(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	tcpPool := &Pool{cfg: p.cfg}
	tcpPool.cfg.TCP = true
	return tcpPool.Exchange(ctx, msg)
}

// ExchangeTo sends msg directly to a single server (host:port or host).
func (p *Pool) ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error) {
	if network == "" {
		network = "udp"
	}
	if msg.Id == 0 {
		msg.Id = dns.Id()
	}
	c := &dns.Client{Net: network, Timeout: p.cfg.Timeout}
	resp, _, err := c.ExchangeContext(ctx, msg, ensurePort(server, p.cfg.Port))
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
