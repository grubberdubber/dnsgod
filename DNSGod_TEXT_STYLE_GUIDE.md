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
| Status         | `verified`, `potential`, `observed`, `inconclusive`, `not_applicable` |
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
  - `inconclusive` – the test could not complete (timeout, network error, filtered/truncated reply, local stub resolver limitation).
  - `not_applicable` – the check does not apply to the asset (for example delegation assessment on an IP target, or on a leaf name whose NS query returns the parent SOA in AUTHORITY).

Rules:
- A timeout, transport error, filtered/truncated reply or local resolver failure is **never** a vulnerability; report it as `inconclusive` with low confidence and emit an execution warning.
- Delegation findings require explicit NS delegation (or an explicit referral/glue); absence of NS for an IP or a leaf subdomain is `not_applicable`/`INFO`, never a high-severity failure.
- `target` is the scanned zone or input; `affected_asset` is the specific IP, nameserver, subdomain or infrastructure affected. Distinct assets must not be collapsed by deduplication.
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
`status`, `occurrences`, `remediation` and `fingerprint` (normalized title + affected
asset, independent of module and target).

## 4. Deduplication and identity

- Equivalent findings share normalized `title + affected_asset` and are merged by the
  engine across modules and observations.
- Merged findings sum `occurrences`, union sources/evidence/references/tags, keep the
  highest severity and confidence, and prefer the strongest verification status.
- Distinct affected assets (different IPs, nameservers, subdomains or infrastructure)
  remain separate findings even when they share the same scanned `target`.

## 5. Terminal output

- Severity badges come first: `[HIGH]`, `[MEDIUM]`, `[LOW]`, `[INFO]`; verification status
  is printed only when present (`[HIGH] [VERIFIED] module | asset | title`), never as an
  `UNSPECIFIED` placeholder.
- Findings are ordered by severity (critical → info), then module, then asset, then title.
  `--max-console-findings` truncates after this ordering, so the most severe findings stay
  visible.
- Color is never the only signal; the severity word is always printed (use `--no-color`
  or `NO_COLOR=1` to disable ANSI). Color is only emitted when the report goes to an
  interactive stdout; `-o file` output is plain text.
- Palette: critical/high red, medium yellow, low green/cyan, info blue/gray, metadata dim,
  IDs/technical values cyan.
- Provider/module errors are printed under `Execution warnings:` and are separate from
  security findings.
- Untrusted data (DNS names, TXT strings, remote error text) is stripped of control and
  ANSI escape characters before printing.

## 6. Reports

- Markdown/HTML/JSON/JSONL/SARIF/CSV are generated from the same `Report` structure.
- HTML uses `html/template` auto-escaping; CSV neutralizes formula-injection prefixes and
  strips control characters from all text cells.
- Markdown and HTML include remediation, impact, reproduction, evidence and summary totals.
- Findings are ordered by severity (critical → info), then module, then title.
- JSON/JSONL/SARIF remain machine-readable and stable; new fields are additive and
  `omitempty`.
- SARIF rules include `defaultConfiguration.level`, `help`, `helpUri` (derived from CWE/CVE/
  RFC/URL references) and `properties.security-severity`; results include
  `partialFingerprints["dnsgodFindingFingerprint/v1"]` and `severity`, `confidence`,
  `status`, `occurrences`, `affected_asset` and `evidence` in `properties`.
- `validate` checks required fields, canonical identity/timestamps and that
  `summary.total` matches the number of findings.
- `findings list` sorts by severity/module/asset/title and validates `--min-severity` and
  `--status`; `diff` matches findings by canonical fingerprint; `report inspect` reports
  occurrences, unique assets and classification.

## 7. Errors, warnings and progress

Use explicit labels: `[OK]`, `[WARN]`, `[ERROR]`, `[INFO]`. State the subsystem and the
operation (for example `[WARN] resolv.conf: ...`). External provider timeouts, local/loopback
stub resolver limitations and inconclusive transport probes are execution warnings
(`Result.Warnings` / `Report.warnings`); they must not become confirmed vulnerabilities or
abort the rest of the scan.

## 8. CLI conventions

- Positional target or `--target`; authorized scope via `-s/--scope` and `--cidr`.
- Mode separation: controlled-attack modules require `--profile attack`.
- Commands: `scan`, `modules list|inspect|search|run`, `categories`, `presets`, `profiles`,
  `findings list|export`, `report inspect`, `diff`, `doctor`, `validate`, `serve`, `version`.
- `diff <old.json> <new.json>` classifies findings as `[NEW]`, `[CHANGED]` or `[REMOVED]`.
- The HTTP API listens on localhost; `--api-key` and `--tls-cert/--tls-key` protect remote use.
  Responses set `X-Content-Type-Options: nosniff` and the correct `Content-Type` per format
  (including `text/csv; charset=utf-8`).
- Terminal finding line: `[SEVERITY] [STATUS] module | asset | title` (status omitted when empty).
- Terminal sections: `SECURITY FINDINGS`, `RECOMMENDATIONS`, `OBSERVATIONS & INVENTORY`;
  `AFFECTED ASSETS` lists every finding asset with per-severity counts and asset type;
  additional discovered subdomains/hosts appear under `DISCOVERED DOMAINS & HOSTS`;
  provider/module failures appear separately under `Execution warnings`.
- `--display-severity`, `--max-console-findings`, `--group-by type|severity`,
  `--show-evidence` and `--details` change only the terminal. The report keeps all findings.
- `--details` expands each finding with description, impact, evidence, remediation,
  reproduction and references, adds `NETWORK PREFIXES`, `IP ADDRESSES` and
  `MODULE DETAILS` sections, and raises the console asset list cap (the JSON report remains
  the full-fidelity export).
- `--min-severity` filters the report. `--fail-on` sets the exit code.
- `--progress auto|always|never` writes progress to stderr (TTY only on `auto`).
- Exit codes: `0` success; `1` execution failure; `2` threshold/usage failure
  (`--fail-on` or invalid flags).

## 9. Data hygiene

- Never include credentials, tokens or local file paths of the operator in reports.
- Scope metadata and timestamps are attached to results when available.
- No silent telemetry; no automatic uploads.
