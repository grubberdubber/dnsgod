package query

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
)

// DoQClient queries a DNS-over-QUIC server (RFC 9250).
type DoQClient struct {
	Addr       string
	ServerName string
	Timeout    time.Duration
}

// NewDoQClient builds a DoQ client. addr may be host, host:853 or host:port.
func NewDoQClient(addr string, timeout time.Duration) *DoQClient {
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
	return &DoQClient{Addr: addr, ServerName: strings.Trim(host, "[]"), Timeout: timeout}
}

// Exchange sends msg over DoQ and returns the DNS response.
func (c *DoQClient) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tlsConf := &tls.Config{
		ServerName: c.ServerName,
		NextProtos: []string{"doq"},
		MinVersion: tls.VersionTLS13,
	}
	conn, err := quic.DialAddr(pctx, c.Addr, tlsConf, &quic.Config{HandshakeIdleTimeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("doq: dial %s: %w", c.Addr, err)
	}
	defer conn.CloseWithError(0, "done")

	stream, err := conn.OpenStreamSync(pctx)
	if err != nil {
		return nil, fmt.Errorf("doq: open stream: %w", err)
	}
	req := msg.Copy()
	origID := req.Id
	// RFC 9250: message ID MUST be 0 on DoQ.
	req.Id = 0
	raw, err := req.Pack()
	if err != nil {
		return nil, fmt.Errorf("doq: pack query: %w", err)
	}
	buf := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(raw)))
	copy(buf[2:], raw)
	_ = stream.SetDeadline(time.Now().Add(timeout))
	if _, err := stream.Write(buf); err != nil {
		return nil, fmt.Errorf("doq: write: %w", err)
	}
	if err := stream.Close(); err != nil {
		return nil, fmt.Errorf("doq: close stream: %w", err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("doq: read length: %w", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 || respLen > 65535 {
		return nil, fmt.Errorf("doq: invalid response length %d", respLen)
	}
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(stream, respBuf); err != nil {
		return nil, fmt.Errorf("doq: read response: %w", err)
	}
	out := new(dns.Msg)
	if err := out.Unpack(respBuf); err != nil {
		return nil, fmt.Errorf("doq: unpack response: %w", err)
	}
	out.Id = origID
	return out, nil
}

// Query answers name/qtype through DoQ.
func (c *DoQClient) Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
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
