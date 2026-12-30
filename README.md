# DNSGod

framework DNS-first de enumeración, análisis de protocolo, evaluación de seguridad y ataques DNS controlados, para **pentesting legalmente autorizado**, bug bounty, red/purple team y laboratorios propios.

> Uso exclusivo en infraestructura autorizada. DNSGod exige un scope explícito (`--scope` / `--cidr`) para cualquier perfil activo, deep o attack. Los módulos de ataque solo se ejecutan con `--profile attack`.

## Características

- **Núcleo Go-first**: CLI Cobra, motor concurrente con límites configurables, resolver pool compartido (`miekg/dns`), logging estructurado (`zerolog`).
- **ScopeGuard obligatorio** en `internal/scope`: todo target, dominio, IP o CIDR se valida antes de cualquier actividad de red.
- **29 módulos** en 5 categorías: enumeración, protocolo, evaluación, ataques controlados e inteligencia.
- **Evidencia reproducible**: cada hallazgo incluye query, tipo, respuesta/detalle y timestamp; severidad, estado (`potential`/`verified`), CWE/CVE/RFC/ATT&CK y tags.
- **Reporting**: terminal, JSON, JSONL, Markdown, HTML y SARIF 2.1 (para pipelines y visores de seguridad).
- **Perfiles**: `passive`, `active`, `deep`, `attack`, `custom`.
- **API HTTP** para automatización e integración.
- **Tests sin red**: fixtures locales y mock del resolver (`internal/resolver/testutil`).
- **Extensible**: contrato `core.Module` + registro en `internal/registry`.
- **DoH / DoT / DoQ** (QUIC con `quic-go`), DNSSEC, AXFR, takeover, ASN, CT logs, infraestructura.

## Instalación

Requisitos: Go 1.27+.

```bash
go mod download
make build           # bin/dnsgod
./bin/dnsgod version
./bin/dnsgod modules list
./bin/dnsgod profiles
```

## Uso rápido

```bash
# Solo fuentes externas (no toca la infraestructura objetivo)
./bin/dnsgod scan example.com --profile passive --format terminal

# Enumeración + protocolo + evaluación (requiere scope explícito)
./bin/dnsgod scan example.com --profile active --scope example.com

# Enumeración profunda con wordlist
./bin/dnsgod scan example.com --profile deep --scope example.com \
  --wordlist dictionaries/subdomains.txt --concurrency 30

# Informe HTML
./bin/dnsgod scan example.com --profile active --scope example.com \
  --format html --output report.html

# Informe SARIF 2.1 para pipelines
./bin/dnsgod scan example.com --profile active --scope example.com \
  --format sarif --output report.sarif

# Validar un informe JSON
./bin/dnsgod validate report.json

# Ver qué módulos se ejecutarían y excluir algunos
./bin/dnsgod scan example.com --profile active --scope example.com --list
./bin/dnsgod scan example.com --profile active --scope example.com \
  --exclude enumeration.bruteforce,assessment.mail

# Ejecutar un módulo concreto
./bin/dnsgod modules run assessment.takeover example.com \
  --scope example.com --extra subdomains=www,api,dev

# Arnés MITM local (perfil attack + scope explícito)
./bin/dnsgod scan example.com --profile attack --scope example.com \
  --modules attacks.mitm_dns --extra listen=127.0.0.1:5353 \
  --extra rules=api.example.com=10.1.2.3 --timeout 10s

# API HTTP
./bin/dnsgod serve --addr 127.0.0.1:8080
```

### Flags principales de `scan`

| Flag | Descripción |
| --- | --- |
| `--profile` | `passive`, `active`, `deep`, `attack`, `custom` (default `active`) |
| `--scope` | Dominios autorizados, separados por coma o repetidos |
| `--cidr` | CIDRs autorizados (para `enumeration.reverse`, ataques a resolvers en scope) |
| `--allow-private` | Permite IPs privadas/loopback en scope |
| `--resolvers` | Resolvers a usar (`IP[:port]`) |
| `--tcp`, `--edns0` | Transporte/EDNS0 del resolver pool |
| `--timeout` | Timeout por query y ventana de arneses |
| `--module-timeout` | Tiempo máximo por módulo (0 = sin límite) |
| `--rate` | Límite global de queries por segundo entre módulos (0 = sin límite) |
| `--concurrency` | Concurrencia (0 = default del perfil) |
| `--wordlist` | Archivo de palabras para bruteforce/permutación |
| `--depth` | Pista de profundidad (p.ej. límite del NSEC walk) |
| `--modules` | Lista explícita de módulos |
| `--exclude` | Módulos a excluir del perfil |
| `--list` | Lista los módulos que se ejecutarían y sale |
| `--extra k=v` | Opciones de módulo (ver docs/modules/README.md) |
| `--format` | `terminal`, `json`, `jsonl`, `md`, `html`, `sarif` |
| `--output` | Archivo de salida (default stdout) |
| `--log-level` | `debug`, `info`, `warn`, `error` |

### API HTTP

```bash
curl -s http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/api/v1/modules
curl -s http://127.0.0.1:8080/api/v1/profiles

curl -s -X POST http://127.0.0.1:8080/api/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"target":"example.com","profile":"active","scope":["example.com"],"format":"json"}'
```

`POST /api/v1/scan` requiere `scope` o `cidrs` explícitos. Devuelve el informe en el formato solicitado (`json`, `jsonl`, `md`, `html`, `sarif`, `terminal`). Acepta además `rate` (queries/s), `module_timeout_seconds` y `concurrency`.

## Arquitectura

```text
cmd/dnsgod/main.go          CLI entry point
internal/
  core/                     Module contract, dependency injection, registry
  engine/                   Orquestación y perfiles de scan
  scheduler/                (reservado; el pool de workers vive en concurrency/)
  resolver/                 Pool de resolvers + Querier + testutil
  concurrency/              Fan-out acotado con rate limit opcional
  scope/                    ScopeGuard (autorización obligatoria)
  plugins/                  (reservado para plugins externos JSON-RPC)
  reporting/                Render JSON/JSONL/MD/HTML/SARIF/terminal + Validate
  registry/                 Registro de los 29 módulos built-in
  cli/                      Comandos Cobra
modules/
  enumeration/{passive,active,bruteforce,permutation,reverse}/
  protocol/{dns,dnssec,doh,dot,doq}/
  assessment/{zone_transfer,cache_security,rebinding,spoofing,takeover}/
  attacks/{mitm_dns,spoofing_sim,cache_poison,rebinding}/
  intelligence/{asn,certificates,cloud,infrastructure}/
pkg/
  models/                   Target, Options, Finding, Evidence, Result
  fingerprint/              Firmas de proveedores (takeover/cloud)
  utilities/                Helpers de módulos
  api/                      Servidor HTTP
integrations/               (reservado para scripts Python / herramientas externas)
configs/                    Resolvers de ejemplo
dictionaries/               Wordlist de subdominios
profiles/                   Descripción de perfiles
tests/fixtures/             Fixtures locales
docs/modules/               Documentación de módulos y extras
```

Flujo de ejecución: `CLI/API -> ScopeGuard -> engine.Select -> módulos (con Querier inyectado) -> Result/Finding -> reporting`.

### Añadir un módulo

1. Crear el paquete en `modules/<categoria>/<nombre>/` implementando `core.Module`.
2. Obtener dependencias con `core.DepsFrom(ctx)` (resolver, guard, logger).
3. Validar el target con `deps.Guard` antes de cualquier operación de red.
4. Registrar en `internal/registry/registry.go`.
5. Añadir tests con `internal/resolver/testutil` y documentar en `docs/modules/README.md`.

## Módulos

Ver la tabla completa en [docs/modules/README.md](docs/modules/README.md).

| Categoría | Módulos |
| --- | --- |
| Enumeración | `enumeration.passive`, `enumeration.active`, `enumeration.bruteforce`, `enumeration.permutation`, `enumeration.reverse`, `enumeration.srv`, `enumeration.nsec3`, `enumeration.hygiene` |
| Protocolo | `protocol.dns`, `protocol.dnssec`, `protocol.doh`, `protocol.dot`, `protocol.doq`, `protocol.edns` |
| Evaluación | `assessment.zone_transfer`, `assessment.cache_security`, `assessment.rebinding`, `assessment.spoofing`, `assessment.takeover`, `assessment.dane`, `assessment.mail` |
| Ataques | `attacks.mitm_dns`, `attacks.spoofing_sim`, `attacks.cache_poison`, `attacks.rebinding` |
| Inteligencia | `intelligence.asn`, `intelligence.certificates`, `intelligence.cloud`, `intelligence.infrastructure` |

## Perfiles

| Perfil | Tiers | Ataques | Notas |
| --- | --- | --- | --- |
| `passive` | passive | No | Solo fuentes externas/CT. Scope implícito = target. |
| `active` | passive + active | No | Queries directas y evaluación. Requiere `--scope`. |
| `deep` | passive + active + deep | No | Añade permutaciones y NSEC walk ampliado. |
| `attack` | todos | Sí | Único perfil que ejecuta módulos `controlled_attack`. |
| `custom` | passive + active + deep | No | Selección explícita con `--modules` (ataques siguen necesitando `attack`). |

## Seguridad y legalidad

- Autorización obligatoria: los módulos activos/ataque fallan sin scope válido.
- Los hallazgos de takeover se marcan `potential`; nunca se confirma un takeover automáticamente.
- Los arneses `attacks.*` solo operan contra el scope y cierran sockets/listeners al cancelar (`context.Context`) o al terminar la ventana `--timeout`.
- `attacks.spoofing_sim` y `attacks.cache_poison` requieren `--extra resolver=<IP[:port]>` dentro del scope; si no se indica, se marcan como omitidos.
- Sin telemetría silenciosa. Sin llamadas a terceros salvo `crt.sh` (módulos pasivos/CT), Team Cymru (ASN) y los endpoints DoH/DoT/DoQ que el operador configure o los NS del target.

## Desarrollo

```bash
make build       # bin/dnsgod
make test        # go test -race ./...
make vet         # go vet ./...
make lint        # golangci-lint run
make fixtures    # valida fixtures locales
make fmt         # gofmt -s -w .
```

CI: `.github/workflows/ci.yml` (GitHub Actions) y `.gitlab-ci.yml` (GitLab CI) ejecutan build, vet y tests con `-race`.

### Roadmap de extensiones

- `integrations/python/`: PoCs y experimentos de laboratorio con `scapy`/`dnspython` (opcional).
- `internal/plugins/`: carga de plugins externos vía JSON-RPC por stdin/stdout.
- Rust: plugin de alto rendimiento para fuerza bruta masiva (opcional).

## Licencia

MIT — ver [LICENSE](LICENSE).
