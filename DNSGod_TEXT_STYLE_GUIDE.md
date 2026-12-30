# DNSGod Text & Output Style Guide

This document is the contract for every surface that emits text: terminal, CLI help,
Markdown, HTML, JSON/JSONL, SARIF, CSV, logs and the HTTP API.

## 1. Naming and terminology

| Element        | Convention                                              |
| -------------- | ------------------------------------------------------- |
| Tool name      | `DNSGod`                                               |
| Finding IDs    | `UPPERCASE` (for example `DNS-AMP-0001`)                |
| Module IDs     | `lowercase.dot.notation` (for example `protocol.dnssec`)|
| Titles         | Sentence case                                           |
| Severity       | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`             |
| Confidence     | `HIGH`, `MEDIUM`, `LOW`                                 |
| Status         | `verified`, `potential`, `observed`, `inconclusive`     |
| Dates          | ISO 8601 UTC (`2026-12-30T15:00:00Z`)                   |
| Addresses      | Standard IPv4/IPv6 notation                             |
| Durations      | Explicit units: `ms`, `s`, `min`                        |

Use one term per concept (`DNS rebinding`, not `rebinding`, `dns_rebinding` and
`rebinding vulnerability` in the same surface).

## 2. Meaning of severity, confidence and status

- **Severity** is potential impact, not certainty.
- **Confidence** is how sure DNSGod is that the observation is correct.
- **Status** is what the test actually demonstrated:
  - `verified` – a concrete, repeatable response proves the condition.
  - `potential` – conditions are consistent with the issue, exploitation is not proven.
  - `observed` – a configuration or property was seen (may be a hardening recommendation).
  - `inconclusive` – the test could not complete (timeout, network error, missing reachability).

Rules:
- A timeout is **never** a vulnerability; report it as `inconclusive` with low confidence.
- Amplification ratios are `potential` or `observed` surfaces; they are not confirmed DoS.
- Rebinding preconditions (low TTL, multiple records) are `observed` with `INFO`.
- Missing hardening records (CAA, DMARC, MTA-STS, TLSA, HTTPS/SVCB) are recommendations,
  not automatic vulnerabilities.
- DNSSEC: missing DS with published DNSKEY is an **insecure delegation**, not a broken chain.
  A broken chain requires a DS/DNSKEY mismatch, orphaned DS or invalid/expired signatures.

## 3. Finding structure (fixed field order)

1. ID
2. Title
3. Affected asset
4. Category
5. Module
6. Severity
7. Confidence
8. Verification status
9. Description
10. Evidence
11. Remediation
12. References
13. Occurrences (optional)

Optional fields are omitted, never reordered. Markdown and HTML reports follow the same
order. JSON keeps the `models.Finding` field names: `affected_asset`, `confidence`,
`status`, `occurrences`, `remediation`, `fingerprint`-stable identity via module+title+target.

## 4. Deduplication and identity

- Equivalent findings share `module + title + target` and are merged by the engine.
- Merged findings sum `occurrences`, union evidence/references/tags, keep the highest
  severity and confidence, and prefer the strongest verification status.
- Distinct servers, protocols or assets must remain visible in the evidence list, never
  silently dropped.

## 5. Terminal output

- Severity badges come first: `[HIGH]`, `[MEDIUM]`, `[LOW]`, `[INFO]`.
- Color is never the only signal; the severity word is always printed (use `--no-color`
  or `NO_COLOR=1` to disable ANSI).
- Palette: critical/high red, medium yellow, low green/cyan, info blue/gray, metadata dim,
  IDs/technical values cyan.
- Module errors are printed under `Module errors:` and are separate from security findings.
- Untrusted data (DNS names, TXT strings, remote error text) is stripped of control and
  ANSI escape characters before printing.

## 6. Reports

- Markdown/HTML/JSON/JSONL/SARIF/CSV are generated from the same `Report` structure.
- HTML uses `html/template` auto-escaping; CSV neutralizes formula-injection prefixes.
- Findings are ordered by severity (critical → info), then module, then title.
- JSON/JSONL/SARIF remain machine-readable and stable; new fields are additive and
  `omitempty`.
- SARIF results include `severity`, `confidence`, `status`, `occurrences`,
  `affected_asset` and `evidence` in `properties`.

## 7. Errors, warnings and progress

Use explicit labels: `[OK]`, `[WARN]`, `[ERROR]`, `[INFO]`. State the subsystem and the
operation (for example `[WARN] resolv.conf: ...`). External provider timeouts are execution
warnings; they never become security findings and must not abort the rest of the scan.

## 8. CLI conventions

- Positional target or `--target`; authorized scope via `-s/--scope` and `--cidr`.
- Mode separation: controlled-attack modules require `--profile attack`.
- Commands: `scan`, `modules list|inspect|search|run`, `categories`, `presets`, `profiles`,
  `findings list|export`, `report inspect`, `diff`, `doctor`, `validate`, `serve`, `version`.
- `diff <old.json> <new.json>` classifies findings as `[NEW]`, `[CHANGED]` or `[REMOVED]`.
- The HTTP API listens on localhost; `--api-key` and `--tls-cert/--tls-key` protect remote use.
- Terminal finding line: `[SEVERITY] [STATUS] module | asset | title`.
- Terminal sections: `SECURITY FINDINGS`, `RECOMMENDATIONS`, `OBSERVATIONS & INVENTORY`;
  provider/module failures appear separately under `Execution warnings`.
- `--display-severity`, `--max-console-findings`, `--group-by type|severity` and
  `--show-evidence` change only the terminal. The report keeps all findings.
- `--min-severity` filters the report. `--fail-on` sets the exit code.
- `--progress auto|always|never` writes progress to stderr (TTY only on `auto`).
- Exit codes: `0` success; `1` execution failure; `2` threshold/usage failure
  (`--fail-on` or invalid flags).

## 9. Data hygiene

- Never include credentials, tokens or local file paths of the operator in reports.
- Scope metadata and timestamps are attached to results when available.
- No silent telemetry; no automatic uploads.
