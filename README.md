# DNSGod

framework DNS-first de enumeración, análisis de protocolo, evaluación de seguridad y ataques DNS controlados, para **pentesting legalmente autorizado**, bug bounty, red/purple team y laboratorios propios.

> Uso exclusivo en infraestructura autorizada. DNSGod exige un scope explícito (`--scope` / `--cidr`) para cualquier perfil activo, deep o attack. Los módulos de ataque solo se ejecutan con `--profile attack`.

## Características

- **Núcleo Go-first**: CLI Cobra, motor concurrente con límites configurables, resolver pool compartido (`miekg/dns`), logging estructurado (`zerolog`).
- **ScopeGuard obligatorio** en `internal/scope`: todo target, dominio, IP o CIDR se valida antes de cualquier actividad de red.
- **41 módulos** en 5 categorías: enumeración, protocolo, evaluación, ataques controlados e inteligencia.
- **Hallazgos con activo, confianza y estado**: cada finding indica `affected_asset` (distinto del `target`), `asset_type`, `record_type`, `classification` (`security`, `recommendation`, `observation`, `inventory`), `confidence`, `status`, `sources` y `remediation`. La deduplicación es canónica entre módulos (mismo título normalizado y activo): suma `occurrences`, conserva todas las fuentes y evidencias y no oculta el origen.
- **Módulos críticos**: delegación NS (lame/glue/seriales), CAA, RDAP del registrador (transfer lock/expiry), amplificación DNS y wildcard.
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

Flags cortas estilo nmap (`-p`, `-s`, `-C`, `-m`, `-x`, `-t`, `-T`, `-f`, `-o`, `-l`...).
Si pasas `-s/--scope`, el target posicional es opcional (se usa el primer dominio del scope).

```bash
# Solo fuentes externas (no toca la infraestructura objetivo)
./bin/dnsgod scan example.com -p passive

# Enumeración + protocolo + evaluación (requiere scope explícito)
./bin/dnsgod scan example.com -p active -s example.com
./bin/dnsgod scan -s example.com -p active          # target omitido: usa el scope

# Empezar por una categoría o por una debilidad concreta
./bin/dnsgod scan -s example.com -C assessment      # solo evaluación
./bin/dnsgod scan -s example.com --preset mail      # SPF/DMARC/DKIM/MX/DANE/MTA-STS/TLS-RPT
./bin/dnsgod scan -s example.com --preset takeover  # dangling CNAME/NS
./bin/dnsgod scan -s example.com --preset hijack    # RDAP locks/expiry, delegación, CAA, takeover
./bin/dnsgod scan -s example.com --preset amplification # amplificación DNS y resolvers
./bin/dnsgod scan example.com -p active -s example.com --preset dnssec,hygiene

# Elegir un solo módulo, o excluir módulos
./bin/dnsgod scan example.com -p active -s example.com -m assessment.mail
./bin/dnsgod scan example.com -p active -s example.com -C enum -x enumeration.bruteforce

# Enumeración profunda con wordlist
./bin/dnsgod scan example.com -p deep -s example.com -w dictionaries/subdomains.txt -T 30

# Informes
./bin/dnsgod scan example.com -p active -s example.com -f html -o report.html
./bin/dnsgod scan example.com -p active -s example.com -f sarif -o report.sarif
./bin/dnsgod scan example.com -p active -s example.com -f csv -o findings.csv
./bin/dnsgod modules inspect protocol.dnssec
./bin/dnsgod modules search mdns
./bin/dnsgod findings list report.json --min-severity medium
./bin/dnsgod findings export report.json -f csv -o findings.csv
./bin/dnsgod report inspect report.json
./bin/dnsgod diff before.json after.json
./bin/dnsgod doctor
./bin/dnsgod validate report.json

# Pipeline: filtrar ruido y fallar con exit code 2 si hay findings >= high
./bin/dnsgod scan example.com -p active -s example.com --min-severity medium --fail-on high -q

# Ver qué módulos se ejecutarían / catálogo
./bin/dnsgod scan example.com -p active -s example.com -l
./bin/dnsgod scan -s example.com -C assessment -l
./bin/dnsgod scan -s example.com --preset mail -l
./bin/dnsgod modules list -C assessment
./bin/dnsgod modules list -j
./bin/dnsgod categories
./bin/dnsgod presets

# Ejecutar un módulo concreto
./bin/dnsgod modules run assessment.takeover example.com \
  -s example.com --extra subdomains=www,api,dev

# Arnés MITM local (perfil attack + scope explícito)
./bin/dnsgod scan example.com -p attack -s example.com \
  -m attacks.mitm_dns --extra listen=127.0.0.1:5353 \
  --extra rules=api.example.com=10.1.2.3 -t 10

# API HTTP
./bin/dnsgod serve --addr 127.0.0.1:8080
```

### Flags de `scan`

| Corta | Larga | Descripción |
| --- | --- | --- |
| `-p` | `--profile` | `passive`, `active`, `deep`, `attack`, `custom` (default `active`) |
| `-s` | `--scope` | Dominios autorizados, separados por coma o repetidos |
| | `--cidr` | CIDRs autorizados (para `enumeration.reverse`, ataques a resolvers en scope) |
| | `--allow-private` | Permite IPs privadas/loopback en scope |
| `-C` | `--category` | Solo módulos de la categoría: `enum`/`enumeration`, `protocol`/`proto`, `assessment`/`assess`, `attack`, `intelligence`/`intel`, `all` |
| | `--preset` | Preset de debilidades: `mail`, `dnssec`, `takeover`, `hijack`, `amplification`, `cert`, `zone`, `hygiene`, `enum`, `protocol`, `local`, `intel`, `attack` (ver `dnsgod presets`) |
| `-m` | `--modules` | Módulos explícitos (uno solo o lista); se valida contra el perfil |
| `-x` | `--exclude` | Módulos a excluir de la selección |
| `-l` | `--list` | Lista los módulos que se ejecutarían y sale |
| `-t` | `--timeout` | Timeout por query/arnés: `5s`, `500ms` o segundos planos (`5`) |
| | `--module-timeout` | Tiempo máximo por módulo (0 = sin límite) |
| | `--rate` | Límite global de queries por segundo entre módulos (0 = sin límite) |
| `-T` | `--concurrency` | Concurrencia (0 = default del perfil) |
| `-r` | `--resolvers` | Resolvers a usar (`IP[:port]`) |
| | `--tcp`, `--edns0` | Transporte/EDNS0 del resolver pool |
| `-w` | `--wordlist` | Archivo de palabras para bruteforce/permutación |
| `-d` | `--depth` | Pista de profundidad (p.ej. límite del NSEC walk) |
| `-f` | `--format` | `terminal`, `json`, `jsonl`, `md`, `html`, `sarif`, `csv` |
| | `--target` | Objetivo principal explícito (alternativa al argumento posicional) |
| `-o` | `--output` | Archivo de salida (default stdout; `-` = stdout) |
| | `--min-severity` | Solo conserva findings con severidad >= `info`/`low`/`medium`/`high`/`critical` |
| | `--fail-on` | Sale con código 2 si hay algún finding con severidad >= el valor indicado |
| `-q` | `--quiet` / `--silent` | Salida terminal mínima: solo líneas de findings (sin cabecera, progreso ni resumen) |
| | `--display-severity` | Filtra solo lo que se muestra en terminal (`info|low|medium|high|critical`); el informe y el resumen no cambian |
| | `--max-console-findings` | Límite de líneas/grupos mostrados en terminal (`0` = sin límite); el informe conserva todo |
| | `--group-by` | Agrupa la salida terminal por `type` (módulo+título, con activos afectados y ejemplos) o `severity` |
| | `--show-evidence` | Muestra una línea corta de evidencia bajo cada finding en terminal |
| | `--progress` | Progreso en stderr: `auto` (solo TTY), `always`, `never` |
| | `--no-progress` | Desactiva el progreso |
| | `--no-color` | Desactiva colores ANSI (también respeta `NO_COLOR`; el color solo se usa en TTY) |
| `-v` | `--verbose` | Logging `debug` |
| | `--log-level` | `debug`, `info`, `warn`, `error` |
| | `--extra k=v` | Opciones de módulo (ver docs/modules/README.md) |

Alias: `dnsgod s` = `scan`, `dnsgod mod` = `modules`, `dnsgod cats` = `categories`.
La terminal colorea severidades (info dim, low cian, medium amarillo, high/critical rojo) y muestra duración, módulos completados, errores, resumen por severidad, verificación (`verified`/`potential`/`observed`/`inconclusive`) y totales (`unique findings`, `occurrences`, `unique assets`).
Cada finding se imprime en una línea: `[SEVERIDAD] [ESTADO] módulo | activo | título`, con metadatos de `asset_type`, `record`, confianza, occurrences y fuentes. La salida se separa en `SECURITY FINDINGS`, `RECOMMENDATIONS` y `OBSERVATIONS & INVENTORY`; los errores de proveedores van aparte como `Execution warnings`. Los filtros `--display-severity`, `--max-console-findings` y `--group-by` solo afectan la terminal; `--min-severity` filtra el informe y `--fail-on` controla el código de salida.
Los códigos de salida son: `0` OK, `1` error, `2` umbral `--fail-on` alcanzado.

### API HTTP

```bash
curl -s http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/api/v1/modules
curl -s http://127.0.0.1:8080/api/v1/profiles

curl -s -X POST http://127.0.0.1:8080/api/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"target":"example.com","profile":"active","scope":["example.com"],"format":"json"}'
```

`POST /api/v1/scan` requiere `scope` o `cidrs` explícitos. Devuelve el informe en el formato solicitado (`json`, `jsonl`, `md`, `html`, `sarif`, `csv`, `terminal`). Acepta además `rate` (queries/s), `module_timeout_seconds`, `concurrency`, `categories`, `presets`, `exclude` y `min_severity`.

La API escucha en `127.0.0.1:8080` por defecto. Para exigir autenticación:

```bash
./bin/dnsgod serve --api-key "$SECRET"
curl -H "Authorization: Bearer $SECRET" http://127.0.0.1:8080/api/v1/modules
# o con HTTPS:
./bin/dnsgod serve --addr 0.0.0.0:8443 --api-key "$SECRET" --tls-cert cert.pem --tls-key key.pem
```

`/health` queda abierto; el resto de `/api/v1` exige `Authorization: Bearer <clave>` o `X-API-Key: <clave>`. También se puede definir `DNSGOD_API_KEY`.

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
  registry/                 Registro de los 41 módulos built-in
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
