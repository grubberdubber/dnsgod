# AGENTS.md — DNSGod

> Guidance for any AI coding agent (or human contributor) working in this repository.
> DNSGod is a DNS-first enumeration, protocol analysis, assessment, and controlled-attack framework for **legally authorized** penetration testing, red/purple-team engagements, bug bounty programs, and lab environments.

**Status:** greenfield — nothing is built yet. Don't assume any existing code beyond what's described here; §12 gives the intended build order.

## Table of Contents

1. [What DNSGod Is (and Isn't)](https://www.google.com/search?q=%231-what-dnsgod-is-and-isnt)
2. [Non-Negotiable Ground Rules](https://www.google.com/search?q=%232-non-negotiable-ground-rules)
3. [Architecture & Language Split](https://www.google.com/search?q=%233-architecture--language-split)
4. [Repository Layout](https://www.google.com/search?q=%234-repository-layout)
5. [Module Reference](https://www.google.com/search?q=%235-module-reference)
6. [Plugin Interface Contract](https://www.google.com/search?q=%236-plugin-interface-contract)
7. [Coding Conventions](https://www.google.com/search?q=%237-coding-conventions)
8. [Testing Requirements](https://www.google.com/search?q=%238-testing-requirements)
9. [Build & Dev Commands](https://www.google.com/search?q=%239-build--dev-commands)
10. [Adding a New Module — Checklist](https://www.google.com/search?q=%2310-adding-a-new-module--checklist-for-an-agent)
11. [Explicit Non-Goals](https://www.google.com/search?q=%2311-explicit-non-goals)
12. [Build Order](https://www.google.com/search?q=%2312-build-order)

---

## 1. What DNSGod Is (and Isn't)

DNSGod treats DNS as the primary subject: deep enumeration, external intelligence correlation, protocol analysis, exposure checks, and full-strength controlled DNS attacks within authorized boundaries.

**DNSGod is:**

- A DNS-first offensive and defensive framework covering enumeration, intelligence correlation, assessment, and controlled attacks.
- Built for legal engagements: signed scope, explicit rules of engagement, authorized ranges, or operator-owned labs.
- Configurable for throughput and depth: agents and operators control concurrency, targets, and attack profiles without arbitrary artificial handicaps.

**DNSGod is not:**

- A tool for unauthorized attacks against third-party infrastructure.
- A replacement for general port scanners or web vulnerability suites (Nmap, Nuclei, Burp).
- A framework that runs offensive modules silently without an operator-supplied target/scope.

Optimize for **capability, accuracy, and engineering quality**.

## 2. Non-Negotiable Ground Rules

1. **Legal authorization is mandatory.** Every active or attack module must require an explicit operator target/scope definition before execution.
2. **Scope enforcement lives in `internal/scope.Guard`.** Validate targets, domains, CIDRs, or interfaces through the guard; do not scatter ad-hoc bypasses across modules.
3. **Controlled, not artificially throttled.** Support configurable concurrency, resolver pools, and per-profile tuning (`passive`, `active`, `deep`, `attack`, `custom`). Do not hardcode artificial packet ceilings, mandatory dry-run gates, or aggressive auto-abort thresholds unless explicitly requested in the profile.
4. **Explicit mode selection.** Separate read/recon/assessment workflows from controlled-attack modules by profile/flag so default runs stay predictable.
5. **Evidence-backed reporting.** Attach queries/packets, responses or observed outcomes, timestamps, and scope metadata to outputs when available.
6. **No silent telemetry.** No hidden phone-home beacons or automatic third-party uploads.

## 3. Architecture & Language Split

| Layer               | Language         | Responsibility                                                         |
| ------------------- | ---------------- | ---------------------------------------------------------------------- |
| Core Engine         | Go               | CLI, scheduler, concurrency, scope guard, plugin manager, API          |
| DNS Modules         | Go (`miekg/dns`) | Protocol queries, DNSSEC validation, resolution                        |
| Enumeration & Intel | Go               | Subdomains, brute-force, permutations, CT/PDNS/ASN/history correlation |
| Assessment          | Go               | Misconfigurations, takeovers, exposure checks                          |
| Controlled Attacks  | Go / helpers     | DNS MITM, spoofing, cache-poisoning, rebinding harnesses               |
| Research Engine     | Python           | PoCs, `scapy`/`dnspython` scripts, lab experiments                     |
| Performance Engine  | Rust (optional)  | High-throughput plugins when needed                                    |
| Output Engine       | Go               | JSON, JSONL, HTML, Markdown, terminal                                  |

## 4. Repository Layout

```text
DNSGod/
├── cmd/dnsgod/main.go
├── internal/
│   ├── core/              # plugin manager, module registry
│   ├── engine/            # orchestration, scan profiles
│   ├── scheduler/
│   ├── resolver/          # resolver pool, transports, test doubles
│   ├── concurrency/       # worker pools, configurable rate/pool controls
│   ├── scope/             # ScopeGuard — legal target/scope enforcement
│   ├── plugins/           # plugin loading/versioning
│   └── reporting/         # evidence engine, diffing, rendering
├── modules/
│   ├── enumeration/{passive,active,bruteforce,permutation,reverse}/
│   ├── protocol/{dns,dnssec,doh,dot,doq}/
│   ├── assessment/{zone_transfer,cache_security,rebinding,spoofing,takeover}/
│   ├── attacks/{mitm_dns,spoofing_sim,cache_poison,rebinding}/
│   └── intelligence/{asn,certificates,cloud,infrastructure}/
├── pkg/{api,models,fingerprint,utilities}/
├── integrations/{python,external_tools}/
├── configs/                # YAML profiles, resolver lists
├── dictionaries/           # wordlists
├── profiles/               # passive / active / deep / attack / custom
├── tests/
│   └── fixtures/           # local mock DNS zones & transport fixtures
├── docs/
│   └── modules/
├── scripts/
├── go.mod
└── Makefile

```

## 5. Module Reference

### 5.1 Enumeration (`modules/enumeration/`)

- Direct and reverse (`PTR`) queries, record sweeps (`NS`, `MX`, `TXT`, `SOA`, `CAA`, `SRV`)
- Wordlist brute-force, permutations, wildcard detection
- NSEC walking, cache snooping, SOA/TTL correlation

### 5.2 Protocol Analysis (`modules/protocol/`)

- UDP/TCP truncation, EDNS0, DNSSEC chain validation
- DoH / DoT / DoQ probing and downgrade checks
- CHAOS queries, ECS behavior, TTL fingerprinting

### 5.3 Assessment (`modules/assessment/`)

- AXFR/IXFR checks, open resolvers, dangling CNAME / takeover checks
- DNSSEC misconfigurations, cache hygiene, rebinding/spoofing preconditions

### 5.4 Controlled Attacks (`modules/attacks/`)

- **DNS MITM (`mitm_dns/`):** Interception, proxying, rule-based overrides, clean teardown on exit/cancellation.
- **Spoofing (`spoofing_sim/`):** Forged/raced response testing against authorized targets or lab resolvers.
- **Cache Poisoning (`cache_poison/`):** Active TXID/port/timing testing and controlled poisoning workflows in scope.
- **Rebinding (`rebinding/`):** Low-TTL / dual-record responders for validating client, proxy, and SSRF defenses.

### 5.5 Intelligence (`modules/intelligence/`)

- CT logs, PDNS, ASN/IP blocks, historical DNS diffs, hosting/cloud mapping, dependency graphs.

### 5.6 Reporting & Automation (`internal/reporting/`)

- Evidence capture, correlation engine, differential scans, CWE/CVE/ATT&CK tags, JSON/JSONL/HTML/Markdown/terminal output.

## 6. Plugin Interface Contract

```go
type Mode string

const (
    ModeAssessment       Mode = "assessment"
    ModeControlledAttack Mode = "controlled_attack"
)

type Module interface {
    Name() string
    Category() Category          // Enumeration | Protocol | Assessment | Attacks | Intelligence
    Mode() Mode                  // Assessment | ControlledAttack
    Description() string
    Tier() Tier                  // Passive | Active | Deep | Attack
    Run(ctx context.Context, target Target, opts Options) (Result, error)
}

```

- Respect `context.Context` cancellation for deterministic socket/listener/state cleanup.
- Use shared resolver and transport abstractions from `internal/resolver` whenever possible so scope checks and logging stay consistent.

## 7. Coding Conventions

- **Go:** `gofmt`/`goimports` and `golangci-lint` clean; wrap errors with `%w`; `context.Context` as first argument on network calls; table-driven tests for branching logic.
- **CLI:** Cobra with category commands and profile/mode flags.
- **TUI:** Bubble Tea thin layer over core `Module`/`Result` types.
- **Logging:** `zerolog` with structured fields.

## 8. Testing Requirements

- Unit tests use local fixtures in `tests/fixtures/` and mocks in `internal/resolver/testutil` (no live external calls in CI).
- Include positive, negative, and scope-validation cases for assessment and attack modules.
- `go test ./...` and lint must pass before merging.

## 9. Build & Dev Commands

```text
make build       # builds bin/dnsgod
make test        # go test -race ./...
make lint        # golangci-lint run
make fixtures    # regenerates local mock fixtures

```

## 10. Adding a New Module — Checklist

1. Place the module in its category folder under `modules/`.
2. Implement `Module` with accurate `Mode()`, `Tier()`, and cleanup logic.
3. Route through `internal/scope.Guard` and shared transports.
4. Add fixtures and tests under `tests/fixtures/`.
5. Document usage, scope expectations, and outputs in `docs/modules/<name>.md`.
6. Register in `internal/core` and verify with `make test && make lint`.

## 11. Explicit Non-Goals

- Unauthorized targeting outside legal scope.
- General port scanning or web app vulnerability scanning.
- Bundling scraped credential dumps or silent telemetry.

## 12. Build Order

1. Core engine, plugin registry, `ScopeGuard`, resolver pool, concurrency controls (`internal/`).
2. One end-to-end enumeration module (`scope -> query -> evidence -> report`).
3. Remaining enumeration and intelligence correlation modules.
4. Protocol analysis modules.
5. Assessment modules.
6. Controlled attack modules (`modules/attacks/`).
7. Reporting, diffing, and correlation polish.
