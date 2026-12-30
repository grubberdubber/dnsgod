package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

// CategoryInfo describes a module category and its CLI aliases.
type CategoryInfo struct {
	Category    models.Category `json:"category"`
	Aliases     []string        `json:"aliases"`
	Description string          `json:"description"`
}

// Categories lists module categories in display order.
var Categories = []CategoryInfo{
	{models.CategoryEnumeration, []string{"enum", "enumeration"}, "Subdomain, service and record discovery."},
	{models.CategoryProtocol, []string{"proto", "protocol"}, "DNS protocol behaviour (EDNS, DNSSEC, DoH/DoT/DoQ)."},
	{models.CategoryAssessment, []string{"assess", "eval"}, "Misconfiguration, takeover, mail and DANE assessment."},
	{models.CategoryAttacks, []string{"attack", "atk"}, "Controlled attack harnesses (profile attack only)."},
	{models.CategoryIntelligence, []string{"intel", "intelligence"}, "ASN, CT, cloud and infrastructure intelligence."},
}

// ParseCategory maps a category alias to a Category. "all" returns "" (no
// filter).
func ParseCategory(input string) (models.Category, error) {
	key := strings.ToLower(strings.TrimSpace(input))
	if key == "" || key == "all" {
		return "", nil
	}
	for _, c := range Categories {
		if string(c.Category) == key {
			return c.Category, nil
		}
		for _, a := range c.Aliases {
			if a == key {
				return c.Category, nil
			}
		}
	}
	return "", fmt.Errorf("engine: unknown category %q (valid: enum, protocol, assessment, attack, intelligence, all)", input)
}

// Preset is a named group of modules targeting a weakness area.
type Preset struct {
	Name        string   `json:"name"`
	Modules     []string `json:"modules"`
	Description string   `json:"description"`
}

// Presets maps preset names to their definitions.
var Presets = map[string]Preset{
	"mail": {
		Name:        "mail",
		Modules:     []string{"assessment.mail", "assessment.dane", "protocol.dns"},
		Description: "Email authentication and transport: SPF, DMARC, DKIM, MX, DANE, MTA-STS, TLS-RPT, BIMI.",
	},
	"dnssec": {
		Name:        "dnssec",
		Modules:     []string{"protocol.dnssec", "assessment.dane", "enumeration.nsec3", "enumeration.hygiene"},
		Description: "DNSSEC signing, TLSA/DANE, NSEC3 and nameserver signing hygiene.",
	},
	"takeover": {
		Name:        "takeover",
		Modules:     []string{"assessment.takeover", "assessment.cname_chain", "enumeration.active", "enumeration.passive", "enumeration.permutation", "enumeration.wildcard"},
		Description: "Dangling CNAME/NS takeover checks plus enumeration sources and wildcard detection.",
	},
	"zone": {
		Name:        "zone",
		Modules:     []string{"assessment.zone_transfer", "enumeration.active", "enumeration.reverse", "enumeration.bruteforce"},
		Description: "Zone transfer attempts with supporting enumeration and reverse sweep.",
	},
	"hygiene": {
		Name:        "hygiene",
		Modules:     []string{"enumeration.hygiene", "assessment.cache_security", "assessment.spoofing", "assessment.rebinding", "protocol.edns"},
		Description: "Open resolvers, version disclosure, spoofing preconditions and EDNS behaviour.",
	},
	"enum": {
		Name:        "enum",
		Modules:     []string{"enumeration.active", "enumeration.dnssd", "enumeration.records", "enumeration.srv", "enumeration.reverse", "enumeration.permutation", "enumeration.bruteforce", "enumeration.wildcard"},
		Description: "Active enumeration, SRV services, reverse PTR, permutations, brute force and wildcard detection.",
	},
	"hijack": {
		Name:        "hijack",
		Modules:     []string{"assessment.registrar", "assessment.delegation", "assessment.caa", "assessment.takeover", "assessment.spoofing"},
		Description: "Domain hijacking exposure: RDAP transfer/delete locks and expiry, NS delegation integrity, dangling CNAMEs/NS, CAA policy and spoofing preconditions.",
	},
	"amplification": {
		Name:        "amplification",
		Modules:     []string{"assessment.amplification", "assessment.cache_security", "assessment.spoofing", "protocol.edns"},
		Description: "DNS amplification and resolver abuse exposure: ANY/TXT/DNSSEC response-size ratios, recursion, spoofing preconditions and EDNS behaviour.",
	},
	"cert": {
		Name:        "cert",
		Modules:     []string{"assessment.caa", "assessment.dane"},
		Description: "Certificate issuance controls: CAA policy and TLSA/DANE records.",
	},
	"protocol": {
		Name:        "protocol",
		Modules:     []string{"protocol.dns", "protocol.dnssec", "protocol.doh", "protocol.dot", "protocol.doq", "protocol.edns", "protocol.https", "protocol.mdns", "protocol.llmnr", "protocol.nat64"},
		Description: "DNS, DNSSEC, DoH, DoT, DoQ, EDNS, SVCB/HTTPS, mDNS, LLMNR and DNS64/NAT64 protocol checks.",
	},
	"local": {
		Name:        "local",
		Modules:     []string{"protocol.mdns", "protocol.llmnr", "enumeration.dnssd"},
		Description: "Local network naming: multicast DNS, LLMNR responder exposure and unicast DNS-SD service enumeration.",
	},
	"intel": {
		Name:        "intel",
		Modules:     []string{"intelligence.asn", "intelligence.certificates", "intelligence.cloud", "intelligence.infrastructure"},
		Description: "ASN, certificate transparency, cloud and infrastructure mapping.",
	},
	"attack": {
		Name:        "attack",
		Modules:     []string{"attacks.mitm_dns", "attacks.spoofing_sim", "attacks.cache_poison", "attacks.rebinding"},
		Description: "Controlled attack harnesses (requires --profile attack and explicit scope).",
	},
}

// PresetNames returns the preset names sorted.
func PresetNames() []string {
	out := make([]string, 0, len(Presets))
	for n := range Presets {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func resolvePreset(input string) (Preset, bool) {
	key := strings.ToLower(strings.TrimSpace(input))
	switch key {
	case "email", "email-auth", "emails":
		key = "mail"
	case "axfr":
		key = "zone"
	case "takeovers":
		key = "takeover"
	case "enumeration":
		key = "enum"
	case "proto":
		key = "protocol"
	case "intelligence":
		key = "intel"
	case "attacks":
		key = "attack"
	}
	p, ok := Presets[key]
	return p, ok
}

// Selection describes how modules are chosen for a scan.
type Selection struct {
	// Modules explicitly selects module names (with or without Presets).
	Modules []string
	// Categories keeps only modules in these categories (aliases accepted).
	Categories []string
	// Presets adds the modules of named weakness presets.
	Presets []string
	// Exclude removes module names from the final selection.
	Exclude []string
}

// IsEmpty reports whether the selection has no filters.
func (s Selection) IsEmpty() bool {
	return len(s.Modules) == 0 && len(s.Categories) == 0 && len(s.Presets) == 0 && len(s.Exclude) == 0
}

// SelectFiltered returns the modules matching the profile, presets, explicit
// names, category filters and exclusions, sorted by name.
func SelectFiltered(reg *core.Registry, profile string, sel Selection) ([]core.Module, error) {
	if reg == nil {
		return nil, fmt.Errorf("engine: nil registry")
	}
	p, ok := Profiles[profile]
	if !ok {
		return nil, fmt.Errorf("engine: unknown profile %q (valid: %v)", profile, ProfileNames())
	}

	// Parse category filters first so typos fail before any work.
	var cats map[models.Category]bool
	if len(sel.Categories) > 0 {
		cats = map[models.Category]bool{}
		all := false
		for _, raw := range sel.Categories {
			c, cerr := ParseCategory(raw)
			if cerr != nil {
				return nil, cerr
			}
			if c == "" {
				all = true
				continue
			}
			cats[c] = true
		}
		if all {
			cats = nil
		}
	}

	// Resolve explicit module lists (modules + presets).
	var explicit []string
	seen := map[string]bool{}
	addExplicit := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		explicit = append(explicit, name)
	}
	for _, name := range sel.Modules {
		addExplicit(name)
	}
	for _, raw := range sel.Presets {
		preset, ok := resolvePreset(raw)
		if !ok {
			return nil, fmt.Errorf("engine: unknown preset %q (valid: %v)", raw, PresetNames())
		}
		for _, name := range preset.Modules {
			addExplicit(name)
		}
	}

	var mods []core.Module
	if len(explicit) > 0 {
		for _, name := range explicit {
			m, ok := reg.Get(name)
			if !ok {
				return nil, fmt.Errorf("engine: unknown module %q", name)
			}
			if m.Mode() == models.ModeControlledAttack && !p.Attack {
				return nil, fmt.Errorf("engine: module %q is a controlled-attack module; use --profile attack", name)
			}
			mods = append(mods, m)
		}
	} else {
		tiers := make(map[models.Tier]bool, len(p.Tiers))
		for _, t := range p.Tiers {
			tiers[t] = true
		}
		for _, m := range reg.List() {
			if m.Mode() == models.ModeControlledAttack && !p.Attack {
				continue
			}
			if !tiers[m.Tier()] {
				continue
			}
			mods = append(mods, m)
		}
	}

	if cats != nil {
		filtered := make([]core.Module, 0, len(mods))
		for _, m := range mods {
			if cats[m.Category()] {
				filtered = append(filtered, m)
			}
		}
		mods = filtered
	}

	if len(sel.Exclude) > 0 {
		excl := map[string]bool{}
		for _, raw := range sel.Exclude {
			name := strings.TrimSpace(raw)
			if name == "" {
				continue
			}
			if _, ok := reg.Get(name); !ok {
				return nil, fmt.Errorf("engine: unknown module %q in exclude list", name)
			}
			excl[name] = true
		}
		filtered := make([]core.Module, 0, len(mods))
		for _, m := range mods {
			if !excl[m.Name()] {
				filtered = append(filtered, m)
			}
		}
		mods = filtered
	}

	if len(mods) == 0 {
		return nil, fmt.Errorf("engine: no modules selected (profile %q, categories %v, presets %v)", profile, sel.Categories, sel.Presets)
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].Name() < mods[j].Name() })
	return mods, nil
}
