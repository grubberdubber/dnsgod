// Package nbtns implements protocol.nbtns: NetBIOS Name Service (NBT-NS, UDP
// 137) discovery on the local link. Queries are sent to 255.255.255.255:137 by
// default; override with --extra nbtns_addr=<host:port> for a lab responder.
package nbtns

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.nbtns.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.nbtns" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "NetBIOS Name Service (NBT-NS, UDP 137) discovery: checks local responders for node status / name answers (NTLM relay and poisoning precondition)."
}

// Run sends an NBT-NS node status query for a short name derived from the target.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	addr := strings.TrimSpace(opts.ExtraValue("nbtns_addr", "255.255.255.255:137"))
	name := strings.TrimSpace(opts.ExtraValue("nbtns_name", ""))
	if name == "" {
		d := strings.TrimSuffix(strings.ToLower(target.Domain), ".")
		if i := strings.Index(d, "."); i > 0 {
			d = d[:i]
		}
		name = d
	}
	name = strings.ToUpper(name)
	if len(name) > 15 {
		name = name[:15]
	}
	if name == "" {
		name = "WORKGROUP"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return models.Result{}, fmt.Errorf("protocol.nbtns: invalid nbtns_addr %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast) {
		if err := deps.Guard.ValidateIP(host); err != nil {
			return models.Result{}, err
		}
	}

	txid := uint16(time.Now().UnixNano())
	query := buildNodeStatusQuery(txid, name)
	conn, err := net.DialTimeout("udp", addr, 1500*time.Millisecond)
	if err != nil {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{
			"address": addr, "name": name, "error": err.Error(),
		}), nil
	}
	defer conn.Close()
	deadline := time.Now().Add(1500 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{
			"address": addr, "name": name, "error": err.Error(),
		}), nil
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	findings := []models.Finding{}
	data := map[string]any{"address": addr, "name": name}
	if err != nil {
		data["error"] = err.Error()
		return utilities.Result(m.Name(), target, started, findings, data), nil
	}
	raw := buf[:n]
	names, answerCount := parseResponse(raw)
	data["response_bytes"] = n
	data["answer_count"] = answerCount
	data["names"] = names
	if len(names) > 0 || answerCount > 0 {
		detail := fmt.Sprintf("A host answered an NBT-NS node status query for %s from %s (%d answer record(s)).", name, conn.RemoteAddr(), answerCount)
		if len(names) > 0 {
			detail += " Names: " + strings.Join(names, ", ") + "."
		}
		detail += " NBT-NS is unauthenticated broadcast name resolution: a local attacker can spoof responses (NBT-NS poisoning) and relay NTLM hashes. This is an exposure precondition, not a confirmed compromise."
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, target.Domain,
			"NBT-NS responder answered a local name query", detail).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithAsset(name).
			WithEvidence(utilities.Evidence(name, "NBSTAT (NBT-NS/UDP 137)", fmt.Sprintf("answers=%d names=%s addr=%s raw_bytes=%d", answerCount, strings.Join(names, ","), conn.RemoteAddr(), n))).
			WithRemediation("Disable NetBIOS over TCP/IP where not required, block UDP 137/138 at network boundaries, enforce SMB signing and 802.1X/segmentation, and monitor for rogue NBT-NS responders.").
			WithReference("RFC 1001", "RFC 1002", "CWE-350", "ATT&CK T1557.001").WithTag("nbtns", "poisoning", "precondition"))
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

// buildNodeStatusQuery builds an NBT-NS node status (NBSTAT) query for name.
func buildNodeStatusQuery(txid uint16, name string) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], txid)
	binary.BigEndian.PutUint16(out[2:4], 0x0000) // query flags
	binary.BigEndian.PutUint16(out[4:6], 1)      // QDCOUNT
	// Encoded NetBIOS name: 32 nibbles (15-char name + 0x00 suffix), A-P alphabet.
	padded := make([]byte, 16)
	copy(padded, []byte(name))
	encoded := make([]byte, 34)
	encoded[0] = 32
	for i := 0; i < 16; i++ {
		b := padded[i]
		encoded[1+i*2] = 'A' + (b >> 4)
		encoded[2+i*2] = 'A' + (b & 0x0f)
	}
	encoded[33] = 0
	out = append(out, encoded...)
	out = append(out, 0x00, 0x21) // NBSTAT
	out = append(out, 0x00, 0x01) // IN
	return out
}

// parseResponse extracts answer count and printable NetBIOS names from an
// NBT-NS response. It is intentionally tolerant: malformed tails are ignored.
func parseResponse(raw []byte) ([]string, int) {
	if len(raw) < 12 {
		return nil, 0
	}
	qd := int(binary.BigEndian.Uint16(raw[4:6]))
	an := int(binary.BigEndian.Uint16(raw[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		var ok bool
		off, ok = skipName(raw, off)
		if !ok || off+4 > len(raw) {
			return nil, an
		}
		off += 4
	}
	names := []string{}
	for i := 0; i < an; i++ {
		var ok bool
		off, ok = skipName(raw, off)
		if !ok || off+10 > len(raw) {
			break
		}
		typ := binary.BigEndian.Uint16(raw[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(raw[off+8 : off+10]))
		off += 10
		if off+rdlen > len(raw) {
			break
		}
		rdata := raw[off : off+rdlen]
		off += rdlen
		// NBSTAT answer: first byte is the number of names; each entry is 18 bytes.
		if typ == 0x0021 && len(rdata) >= 1 {
			num := int(rdata[0])
			for j := 0; j < num && 1+j*18+15 <= len(rdata); j++ {
				rawName := strings.TrimSpace(string(rdata[1+j*18 : 1+j*18+15]))
				rawName = strings.TrimRight(rawName, "\x00 ")
				if isPrintableName(rawName) {
					names = append(names, rawName)
				}
			}
		} else {
			for _, s := range printableStrings(rdata) {
				names = append(names, s)
			}
		}
	}
	return unique(names), an
}

func skipName(b []byte, off int) (int, bool) {
	if off >= len(b) {
		return off, false
	}
	for off < len(b) {
		l := int(b[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xc0 == 0xc0 {
			if off+2 > len(b) {
				return off, false
			}
			// Compressed name is 2 bytes total.
			return off + 2, true
		}
		off += 1 + l
	}
	return off, false
}

func printableStrings(b []byte) []string {
	out := []string{}
	start := -1
	for i, c := range b {
		if c >= 0x20 && c < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 2 {
			out = append(out, strings.TrimSpace(string(b[start:i])))
		}
		start = -1
	}
	if start >= 0 && len(b)-start >= 2 {
		out = append(out, strings.TrimSpace(string(b[start:])))
	}
	return out
}

func isPrintableName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r >= 0x7f {
			return false
		}
	}
	return true
}

func unique(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
