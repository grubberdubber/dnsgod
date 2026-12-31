// Package scope implements the mandatory authorization guard. Every module
// validates its target against the Guard before any network activity.
package scope

import (
	"fmt"
	"net"
	"strings"
	"sync"
)

// Guard enforces the operator-supplied authorized scope.
type Guard struct {
	mu           sync.RWMutex
	domains      []string
	cidrs        []*net.IPNet
	allowPrivate bool
}

// New builds a Guard from authorized domains and CIDRs.
func New(domains, cidrs []string, allowPrivate bool) (*Guard, error) {
	g := &Guard{allowPrivate: allowPrivate}
	for _, raw := range domains {
		d := NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if strings.Contains(d, "/") {
			return nil, fmt.Errorf("scope: %q looks like a CIDR, pass it as a CIDR scope", raw)
		}
		g.domains = append(g.domains, d)
	}
	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if ip := net.ParseIP(c); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			c = fmt.Sprintf("%s/%d", ip.String(), bits)
		}
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("scope: invalid CIDR %q: %w", raw, err)
		}
		g.cidrs = append(g.cidrs, ipnet)
	}
	return g, nil
}

// NormalizeDomain lowercases and trims a domain name.
func NormalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.TrimSuffix(d, ".")
	return d
}

// HasScope reports whether at least one authorized domain or CIDR is defined.
func (g *Guard) HasScope() bool {
	if g == nil {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.domains) > 0 || len(g.cidrs) > 0
}

// Domains returns a copy of the authorized domains.
func (g *Guard) Domains() []string {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return append([]string(nil), g.domains...)
}

// CIDRs returns string representations of the authorized CIDRs.
func (g *Guard) CIDRs() []string {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.cidrs))
	for _, n := range g.cidrs {
		out = append(out, n.String())
	}
	return out
}

// DomainAllowed reports whether d is inside the authorized domain scope.
func (g *Guard) DomainAllowed(d string) bool {
	if g == nil {
		return false
	}
	d = NormalizeDomain(d)
	if d == "" {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, allowed := range g.domains {
		if d == allowed || strings.HasSuffix(d, "."+allowed) {
			return true
		}
	}
	return false
}

// ValidateDomain returns an error when d is outside the authorized scope.
func (g *Guard) ValidateDomain(d string) error {
	if g == nil || !g.HasScope() {
		return fmt.Errorf("scope: no authorized scope defined (use --scope)")
	}
	d = NormalizeDomain(d)
	if d == "" {
		return fmt.Errorf("scope: empty domain")
	}
	if !g.DomainAllowed(d) {
		return fmt.Errorf("scope: domain %q is outside the authorized scope", d)
	}
	return nil
}

// ValidateIP returns an error when ip is outside the authorized scope.
// Public IPs resolved from an authorized domain are permitted when the guard
// has domain scope and no CIDR scope.
func (g *Guard) ValidateIP(ipStr string) error {
	if g == nil || !g.HasScope() {
		return fmt.Errorf("scope: no authorized scope defined (use --scope)")
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return fmt.Errorf("scope: invalid IP %q", ipStr)
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, n := range g.cidrs {
		if n.Contains(ip) {
			return nil
		}
	}
	if isSpecial(ip) {
		if g.allowPrivate {
			return nil
		}
		return fmt.Errorf("scope: special/private IP %s not allowed (add CIDR scope or --allow-private)", ipStr)
	}
	if len(g.cidrs) > 0 {
		return fmt.Errorf("scope: IP %s is outside the authorized CIDR scope", ipStr)
	}
	if len(g.domains) > 0 {
		return nil
	}
	return fmt.Errorf("scope: IP %s is outside the authorized scope", ipStr)
}

// ValidateTarget validates every element of a target.
func (g *Guard) ValidateTarget(domain string, ips, cidrs []string) error {
	if g == nil || !g.HasScope() {
		return fmt.Errorf("scope: no authorized scope defined (use --scope)")
	}
	if NormalizeDomain(domain) != "" {
		if err := g.ValidateDomain(domain); err != nil {
			return err
		}
	}
	for _, ip := range ips {
		if err := g.ValidateIP(ip); err != nil {
			return err
		}
	}
	for _, c := range cidrs {
		if err := g.ValidateCIDR(c); err != nil {
			return err
		}
	}
	return nil
}

// ValidateCIDR checks that c is fully contained in an authorized CIDR. A
// target supernet (for example 10.0.0.0/7 when only 10.0.0.0/8 is authorized)
// is rejected so a scan cannot expand the authorized range.
func (g *Guard) ValidateCIDR(c string) error {
	if g == nil || !g.HasScope() {
		return fmt.Errorf("scope: no authorized scope defined (use --scope)")
	}
	_, target, err := net.ParseCIDR(strings.TrimSpace(c))
	if err != nil {
		if ip := net.ParseIP(strings.TrimSpace(c)); ip != nil {
			return g.ValidateIP(ip.String())
		}
		return fmt.Errorf("scope: invalid CIDR %q: %w", c, err)
	}
	tOnes, tBits := target.Mask.Size()
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, n := range g.cidrs {
		nOnes, nBits := n.Mask.Size()
		if nBits != tBits || tOnes < nOnes {
			continue
		}
		if n.Contains(target.IP) {
			return nil
		}
	}
	return fmt.Errorf("scope: CIDR %s is outside the authorized CIDR scope", c)
}

// AllowPrivate reports whether private/special IPs are permitted.
func (g *Guard) AllowPrivate() bool {
	if g == nil {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.allowPrivate
}

// Describe returns a human-readable scope summary.
func (g *Guard) Describe() string {
	if g == nil {
		return "no scope"
	}
	parts := append([]string(nil), g.Domains()...)
	parts = append(parts, g.CIDRs()...)
	if len(parts) == 0 {
		return "no scope"
	}
	return strings.Join(parts, ", ")
}

func isSpecial(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}
