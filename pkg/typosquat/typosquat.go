// Package typosquat generates lookalike domain candidates in the style of
// dnstwist: homoglyphs, bitsquatting, omission, repetition, replacement,
// transposition, insertion, hyphenation, TLD swaps and common subdomains.
package typosquat

import (
	"sort"
	"strings"
)

// Variant is one generated lookalike domain.
type Variant struct {
	Domain  string `json:"domain"`
	Fuzzer  string `json:"fuzzer"`
	Unicode string `json:"unicode,omitempty"`
}

// Options limits generation noise.
type Options struct {
	IncludeSubdomains bool
	MaxPerFuzzer      int
}

var tlds = []string{
	"com", "net", "org", "io", "co", "info", "biz", "xyz", "online", "site",
	"app", "dev", "cloud", "me", "us", "uk", "de", "ru", "cn", "tech",
}

var homoglyphs = []struct{ from, to string }{
	{"rn", "m"}, {"m", "rn"}, {"vv", "w"}, {"w", "vv"}, {"cl", "d"},
	{"0", "o"}, {"o", "0"}, {"1", "l"}, {"l", "1"}, {"1", "i"},
	{"i", "1"}, {"l", "i"}, {"i", "l"}, {"e", "3"}, {"a", "4"},
	{"s", "5"}, {"g", "9"}, {"b", "6"}, {"q", "g"}, {"d", "cl"},
}

var keyboard = map[rune]string{
	'a': "sqzw", 'b': "vgh", 'c': "xdfv", 'd': "sfer", 'e': "wrds",
	'f': "dgtr", 'g': "fhty", 'h': "gjuy", 'i': "uojk", 'j': "hkin",
	'k': "jlim", 'l': "kopm", 'm': "njk", 'n': "bmhj", 'o': "ipkl",
	'p': "ol", 'q': "wa", 'r': "etdf", 's': "adwx", 't': "ryfg",
	'u': "yijh", 'v': "cbf", 'w': "qesa", 'x': "zcs", 'y': "tuhg",
	'z': "asx", '0': "9", '1': "2", '2': "13", '3': "24", '4': "35",
	'5': "46", '6': "57", '7': "68", '8': "79", '9': "80",
}

var insertChars = []rune("abcdefghijklmnopqrstuvwxyz0123456789-")

// idnConfusables maps Latin letters to visually similar Cyrillic letters.
var idnConfusables = map[rune]rune{
	'a': 'а', 'e': 'е', 'o': 'о', 'p': 'р', 'c': 'с', 'y': 'у',
	'x': 'х', 'i': 'і', 'j': 'ј', 's': 'ѕ', 'd': 'ԁ', 'q': 'ԛ', 'w': 'ԝ',
}

var comboKeywords = []string{
	"login", "secure", "verify", "account", "update", "support", "pay",
	"auth", "app", "online", "shop", "portal", "admin",
}

// Generate returns unique variants of domain preserving deterministic order.
func Generate(domain string, opts Options) []Variant {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return nil
	}
	labels := strings.Split(domain, ".")
	base := labels[0]
	tld := strings.Join(labels[1:], ".")
	if tld == "" {
		tld = "com"
	}
	seen := map[string]bool{domain: true}
	out := []Variant{}
	add := func(candidate, fuzzer string, count map[string]int) {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		candidate = strings.Trim(candidate, ".-")
		if candidate == "" || candidate == domain || strings.Contains(candidate, "..") {
			return
		}
		if !strings.Contains(candidate, ".") {
			candidate += "." + tld
		}
		if seen[candidate] {
			return
		}
		if opts.MaxPerFuzzer > 0 && count[fuzzer] >= opts.MaxPerFuzzer {
			return
		}
		seen[candidate] = true
		count[fuzzer]++
		out = append(out, Variant{Domain: candidate, Fuzzer: fuzzer})
	}
	counts := map[string]int{}
	addIDN := func(unicodeDomain string) {
		if opts.MaxPerFuzzer > 0 && counts["idn-homograph"] >= opts.MaxPerFuzzer {
			return
		}
		ascii := toASCII(unicodeDomain)
		if ascii == "" || ascii == unicodeDomain {
			return
		}
		candidate := strings.ToLower(strings.TrimSpace(ascii))
		if candidate == domain || seen[candidate] || strings.Contains(candidate, "..") {
			return
		}
		seen[candidate] = true
		counts["idn-homograph"]++
		out = append(out, Variant{Domain: candidate, Fuzzer: "idn-homograph", Unicode: unicodeDomain})
	}

	runes := []rune(base)
	// Homoglyphs.
	for _, hg := range homoglyphs {
		if strings.Contains(base, hg.from) {
			add(strings.ReplaceAll(base, hg.from, hg.to)+"."+tld, "homoglyph", counts)
		}
	}
	// Bitsquatting: flip low bits in ASCII letters/digits.
	for i, r := range runes {
		for _, mask := range []rune{1, 2, 4, 8, 16, 32} {
			c := r ^ mask
			if c == r || !isAlnum(c) {
				continue
			}
			cp := append([]rune(nil), runes...)
			cp[i] = c
			add(string(cp)+"."+tld, "bitsquatting", counts)
		}
	}
	// Omission, repetition, replacement, transposition, hyphenation.
	for i, r := range runes {
		if len(runes) > 2 {
			cp := append([]rune(nil), runes[:i]...)
			cp = append(cp, runes[i+1:]...)
			add(string(cp)+"."+tld, "omission", counts)
		}
		cp := append([]rune(nil), runes...)
		cp = append(cp[:i+1], append([]rune{r}, runes[i+1:]...)...)
		add(string(cp)+"."+tld, "repetition", counts)
		for _, repl := range keyboard[r] {
			cp := append([]rune(nil), runes...)
			cp[i] = repl
			add(string(cp)+"."+tld, "replacement", counts)
		}
		if i < len(runes)-1 && runes[i] != runes[i+1] {
			cp := append([]rune(nil), runes...)
			cp[i], cp[i+1] = cp[i+1], cp[i]
			add(string(cp)+"."+tld, "transposition", counts)
		}
		if i > 0 && len(runes) > 2 {
			cp := append([]rune(nil), runes[:i]...)
			cp = append(cp, '-')
			cp = append(cp, runes[i:]...)
			add(string(cp)+"."+tld, "hyphenation", counts)
		}
		for _, ins := range insertChars {
			cp := append([]rune(nil), runes[:i]...)
			cp = append(cp, ins)
			cp = append(cp, runes[i:]...)
			cand := strings.ReplaceAll(string(cp)+"."+tld, "--", "-")
			add(cand, "insertion", counts)
		}
	}
	// IDN homograph variants using confusable characters and punycode.
	for i, r := range runes {
		if cyr, ok := idnConfusables[r]; ok {
			cp := append([]rune(nil), runes...)
			cp[i] = cyr
			addIDN(string(cp) + "." + tld)
		}
	}
	allCyr := make([]rune, len(runes))
	changed := false
	for i, r := range runes {
		if cyr, ok := idnConfusables[r]; ok {
			allCyr[i] = cyr
			changed = true
		} else {
			allCyr[i] = r
		}
	}
	if changed {
		addIDN(string(allCyr) + "." + tld)
	}
	// Combosquatting: brand combined with common bait words.
	for _, kw := range comboKeywords {
		add(base+"-"+kw+"."+tld, "combosquatting", counts)
		add(kw+"-"+base+"."+tld, "combosquatting", counts)
	}
	// TLD swaps.
	for _, t := range tlds {
		if t == tld {
			continue
		}
		add(base+"."+t, "tld-swap", counts)
	}
	// Common subdomain lookalikes.
	if opts.IncludeSubdomains {
		for _, prefix := range []string{"www", "login", "secure", "account", "mail", "admin", "portal", "support", "signin"} {
			add(prefix+"-"+base+"."+tld, "subdomain", counts)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Fuzzer == out[j].Fuzzer {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Fuzzer < out[j].Fuzzer
	})
	return out
}

func isAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}
