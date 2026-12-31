package nbtns

import (
	"context"
	"encoding/binary"
	"net"
	"testing"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestBuildNodeStatusQuery(t *testing.T) {
	q := buildNodeStatusQuery(0x1234, "CORP")
	if len(q) != 12+34+4 {
		t.Fatalf("query length = %d, want 50", len(q))
	}
	// "C" is 0x43 -> nibbles 4,3 -> 'E','D'
	if q[13] != 'E' || q[14] != 'D' {
		t.Errorf("encoded first nibble = %c%c, want ED", q[13], q[14])
	}
	// Name is padded with NUL -> encoded as 'A','A'.
	if q[12+1+4*2] != 'A' || q[12+2+4*2] != 'A' {
		t.Errorf("padding encoding wrong")
	}
}

func TestParseResponseExtractsNBSTATNames(t *testing.T) {
	// Response header: response flag, 1 answer, QB=0, AN=1.
	raw := []byte{
		0x12, 0x34, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		// answer name: pointer to offset 12 (we just use a root name for parsing)
		0x00,
		// type NBSTAT 0x0021, class IN, ttl, rdlen
		0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25,
		// rdata: 2 names * 18 = 36 + 1 = 37 (0x25)
		0x02,
	}
	name1 := make([]byte, 15)
	copy(name1, []byte("FILESERVER"))
	name2 := make([]byte, 15)
	copy(name2, []byte("CORP"))
	raw = append(raw, name1...)
	raw = append(raw, 0x20, 0x00, 0x00)
	raw = append(raw, name2...)
	raw = append(raw, 0x1c, 0x00, 0x00)
	names, an := parseResponse(raw)
	if an != 1 {
		t.Errorf("answers = %d, want 1", an)
	}
	if len(names) != 2 || names[0] != "FILESERVER" || names[1] != "CORP" {
		t.Errorf("names = %v", names)
	}
}

func TestNBTNSModuleFindsLocalResponder(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		_, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		// Build a minimal response with one NBSTAT answer naming WORKGROUP.
		resp := []byte{
			0x12, 0x34, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13,
			0x01,
		}
		n := make([]byte, 15)
		copy(n, []byte("WORKGROUP"))
		resp = append(resp, n...)
		resp = append(resp, 0x00, 0x00, 0x00)
		_, _ = pc.WriteTo(resp, addr)
	}()

	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.1/32"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"nbtns_addr": pc.LocalAddr().String()},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != models.SeverityLow {
		t.Errorf("findings = %+v, want one low finding", res.Findings)
	}
	names, _ := res.Data["names"].([]string)
	if len(names) != 1 || names[0] != "WORKGROUP" {
		t.Errorf("names = %v", names)
	}
	_ = binary.BigEndian
}
