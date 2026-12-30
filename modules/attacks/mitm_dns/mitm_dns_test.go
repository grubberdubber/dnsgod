package mitm_dns

import (
	"testing"

	"github.com/miekg/dns"
)

func TestBuildReplyInScopeAndOverride(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("api.example.com.", dns.TypeA)
	reply := buildReply(req, "example.com", map[string]string{"api.example.com": "10.1.2.3"}, "127.0.0.1", 30)
	if reply == nil {
		t.Fatal("expected reply for in-scope name")
	}
	if len(reply.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(reply.Answer))
	}
	a, ok := reply.Answer[0].(*dns.A)
	if !ok || a.A.String() != "10.1.2.3" {
		t.Fatalf("unexpected answer %v", reply.Answer[0])
	}
	if a.Hdr.Ttl != 30 {
		t.Errorf("ttl = %d, want 30", a.Hdr.Ttl)
	}

	// Default answer for another in-scope name.
	req2 := new(dns.Msg)
	req2.SetQuestion("www.example.com.", dns.TypeA)
	reply2 := buildReply(req2, "example.com", nil, "127.0.0.1", 60)
	if reply2 == nil || len(reply2.Answer) != 1 || reply2.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
		t.Fatalf("unexpected default reply %v", reply2)
	}

	// Out-of-scope names are ignored.
	req3 := new(dns.Msg)
	req3.SetQuestion("api.evil.com.", dns.TypeA)
	if r := buildReply(req3, "example.com", nil, "127.0.0.1", 60); r != nil {
		t.Fatalf("expected nil reply for out-of-scope name, got %v", r)
	}

	// Sibling suffix must not match.
	req4 := new(dns.Msg)
	req4.SetQuestion("notexample.com.", dns.TypeA)
	if r := buildReply(req4, "example.com", nil, "127.0.0.1", 60); r != nil {
		t.Fatalf("sibling suffix must be ignored, got %v", r)
	}
}
