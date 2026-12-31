package query

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DoHClient queries a DNS-over-HTTPS endpoint (RFC 8484) using POST.
type DoHClient struct {
	Endpoint string
	Timeout  time.Duration
	Client   *http.Client
}

// NewDoHClient builds a DoH client for endpoint.
func NewDoHClient(endpoint string, timeout time.Duration) *DoHClient {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	endpoint = strings.TrimSpace(endpoint)
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	return &DoHClient{Endpoint: endpoint, Timeout: timeout, Client: &http.Client{Timeout: timeout}}
}

func (c *DoHClient) httpClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{Timeout: c.Timeout}
}

// Exchange sends msg to the DoH endpoint and returns the DNS response.
func (c *DoHClient) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	reqMsg := msg.Copy()
	// RFC 8484 recommends ID 0 for cache friendliness; restore after unpacking.
	origID := reqMsg.Id
	reqMsg.Id = 0
	raw, err := reqMsg.Pack()
	if err != nil {
		return nil, fmt.Errorf("doh: pack query: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("doh: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh: request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("doh: read body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: HTTP %d from %s", resp.StatusCode, c.Endpoint)
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh: unpack response: %w", err)
	}
	out.Id = origID
	return out, nil
}

// Query answers name/qtype through DoH.
func (c *DoHClient) Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, true)
	resp, err := c.Exchange(ctx, msg)
	if err != nil {
		return nil, err
	}
	return resp.Answer, nil
}

// DoTClient queries a DNS-over-TLS server (RFC 7858).
type DoTClient struct {
	Addr       string
	ServerName string
	Timeout    time.Duration
	client     *dns.Client
}

// NewDoTClient builds a DoT client. addr may be host, host:853, or host:port.
func NewDoTClient(addr string, timeout time.Duration) *DoTClient {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	addr = strings.TrimSpace(addr)
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	} else {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "853")
	}
	serverName := strings.Trim(host, "[]")
	if net.ParseIP(serverName) != nil {
		serverName = ""
	}
	c := &DoTClient{
		Addr:       addr,
		ServerName: serverName,
		Timeout:    timeout,
		client: &dns.Client{
			Net:     "tcp-tls",
			Timeout: timeout,
			TLSConfig: &tls.Config{
				ServerName: serverName,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
	return c
}

// Exchange sends msg over DoT and returns the DNS response.
func (c *DoTClient) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	resp, _, err := c.client.ExchangeContext(ctx, msg, c.Addr)
	if err != nil {
		return nil, fmt.Errorf("dot: exchange with %s: %w", c.Addr, err)
	}
	return resp, nil
}

// Query answers name/qtype through DoT.
func (c *DoTClient) Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, true)
	resp, err := c.Exchange(ctx, msg)
	if err != nil {
		return nil, err
	}
	return resp.Answer, nil
}
