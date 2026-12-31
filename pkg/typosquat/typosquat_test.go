package typosquat

import (
	"strings"
	"testing"
)

func TestGenerateProducesVariantsAndNoDuplicates(t *testing.T) {
	vs := Generate("example.com", Options{IncludeSubdomains: true})
	if len(vs) < 50 {
		t.Fatalf("expected many variants, got %d", len(vs))
	}
	seen := map[string]bool{"example.com": true}
	fuzzers := map[string]int{}
	for _, v := range vs {
		if strings.Contains(v.Domain, " ") || strings.HasPrefix(v.Domain, ".") {
			t.Errorf("invalid variant %q", v.Domain)
		}
		if !strings.HasSuffix(v.Domain, ".com") && !strings.Contains(v.Domain, ".") {
			t.Errorf("variant without TLD: %q", v.Domain)
		}
		if seen[v.Domain] {
			t.Errorf("duplicate variant %q", v.Domain)
		}
		seen[v.Domain] = true
		fuzzers[v.Fuzzer]++
	}
	for _, f := range []string{"homoglyph", "bitsquatting", "omission", "repetition", "replacement", "transposition", "hyphenation", "tld-swap", "subdomain", "idn-homograph", "combosquatting"} {
		if fuzzers[f] == 0 {
			t.Errorf("fuzzer %q produced no variants", f)
		}
	}
}

func TestGenerateIDNVariantsUsePunycode(t *testing.T) {
	vs := Generate("example.com", Options{})
	found := false
	for _, v := range vs {
		if v.Fuzzer == "idn-homograph" {
			if !strings.HasPrefix(v.Domain, "xn--") || v.Unicode == "" {
				t.Errorf("idn variant = %+v, want punycode domain and unicode field", v)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("no idn-homograph variants generated")
	}
}

func TestGenerateLimitsAndInvalidInput(t *testing.T) {
	if got := Generate("", Options{}); len(got) != 0 {
		t.Errorf("empty domain must produce no variants: %v", got)
	}
	vs := Generate("a.io", Options{MaxPerFuzzer: 1})
	if len(vs) == 0 {
		t.Fatal("expected variants")
	}
	counts := map[string]int{}
	for _, v := range vs {
		counts[v.Fuzzer]++
		if counts[v.Fuzzer] > 1 {
			t.Errorf("fuzzer %s exceeded max 1", v.Fuzzer)
		}
	}
}

func TestPunycodeKnownVectors(t *testing.T) {
	cases := map[string]string{"bücher": "bcher-kva", "münchen": "mnchen-3ya"}
	for in, want := range cases {
		if got := punycodeEncode(in); got != want {
			t.Errorf("punycodeEncode(%q) = %q, want %q", in, got, want)
		}
	}
	if got := toASCII("example.com"); got != "example.com" {
		t.Errorf("ASCII domain changed: %q", got)
	}
}
