# DNSGod — Módulos

Todos los módulos implementan `core.Module` y validan el target mediante `internal/scope.Guard` (`deps.Guard`) antes de realizar actividad de red. Las opciones se pasan con `--extra clave=valor` (repetible).

## Resumen

| Módulo | Categoría | Tier | Modo | Descripción |
| --- | --- | --- | --- | --- |
| `enumeration.passive` | enumeration | passive | assessment | Subdominios vía Certificate Transparency (`crt.sh`). |
| `enumeration.active` | enumeration | active | assessment | Barrido A/AAAA/NS/MX/TXT/SOA/CAA + SPF/DMARC/DKIM/CAA y exposición de IPs privadas/secretos. |
| `enumeration.bruteforce` | enumeration | active | assessment | Fuerza bruta con wordlist y filtrado de wildcard. |
| `enumeration.permutation` | enumeration | deep | assessment | Genera variantes (afijos) a partir de palabras base y las resuelve. |
| `enumeration.reverse` | enumeration | active | assessment | Barrido PTR para IPs del target y CIDRs pequeños (≤256 hosts), con forward-confirmation. |
| `protocol.dns` | protocol | active | assessment | UDP/TCP, EDNS0, truncación (TC) y divulgación por clase CHAOS. |
| `protocol.dnssec` | protocol | active | assessment | DNSKEY/DS/RRSIG, algoritmos débiles, firmas expiradas/prematuras, NSEC walking. |
| `protocol.doh` | protocol | active | assessment | Sondeo de endpoints DoH (GET `?dns=`), flag AD y consistencia. |
| `protocol.dot` | protocol | active | assessment | Sondeo DoT en 853 de los NS del target, certificado y respuesta. |
| `protocol.doq` | protocol | active | assessment | Sondeo DoQ (QUIC, ALPN `doq`, mensajes con prefijo de longitud). |
| `assessment.zone_transfer` | assessment | active | assessment | AXFR contra cada NS autoritativo; reporta transferencias abiertas (`verified`). |
| `assessment.cache_security` | assessment | active | assessment | Exposición de recursión (RA), CHAOS `version.bind` en resolvers/NS. |
| `assessment.rebinding` | assessment | active | assessment | TTL muy bajo, múltiples A, IPs privadas/especiales y wildcard. |
| `assessment.spoofing` | assessment | active | assessment | Preservación de 0x20, consistencia entre resolvers y registros additional fuera de bailiwick. |
| `assessment.takeover` | assessment | active | assessment | CNAME/NS colgantes + fingerprint de proveedor; estado `potential`. |
| `attacks.mitm_dns` | attacks | attack | controlled_attack | Arnés local UDP con overrides por regla y teardown limpio. |
| `attacks.spoofing_sim` | attacks | attack | controlled_attack | Simulación acotada de respuesta falsificada contra resolver autorizado. |
| `attacks.cache_poison` | attacks | attack | controlled_attack | Pruebas acotadas de TXID/question matching/0x20/timing contra resolver autorizado. |
| `attacks.rebinding` | attacks | attack | controlled_attack | Respondedor local de TTL bajo con dos A alternantes. |
| `intelligence.asn` | intelligence | active | assessment | ASN/prefijo/país/organización vía Team Cymru (`origin.asn.cymru.com`). |
| `intelligence.certificates` | intelligence | passive | assessment | Inventario CT: emisores, hostnames, certificados que expiran en ≤30 días. |
| `intelligence.cloud` | intelligence | active | assessment | Proveedor cloud/hosting por CNAME y TXT de verificación. |
| `intelligence.infrastructure` | intelligence | active | assessment | Mapa NS/MX/SOA + IPs + grafo de `include:` de SPF y límite de lookups. |

## Detalle y opciones

### Enumeración

- **`enumeration.passive`** — Consulta `https://crt.sh/?q=%.<dominio>&output=json`. No envía consultas DNS al target. Salida: `subdomains`, `ct_entries`, `source`, `hostnames_found`. Hallazgos info por hostname + resumen. Requiere dominio en scope.
- **`enumeration.active`** — Consultas `A, AAAA, NS, MX, TXT, SOA, CAA`, `_dmarc.<dominio>` y selectores DKIM comunes (`default, google, selector1, selector2, k1, k2, mail, dkim, s1, s2`). Hallazgos: SPF ausente/múltiple/`+all`/`~all`, DMARC ausente/`p=none`, CAA ausente, NS/SOA/MX ausentes, IPs privadas en DNS público, secretos en TXT, verificaciones de proveedores, selectores DKIM. Salida: `records`, `spf`, `dmarc`, `dkim_selectors`. Evidencia: query + RRs.
- **`enumeration.bruteforce`** — Necesita `--wordlist`. Detecta wildcard con una etiqueta aleatoria y filtra respuestas idénticas al wildcard. Salida: `subdomains`, `wildcard`, `wordlist`. Cada hit es un hallazgo info con evidencia `A`.
- **`enumeration.permutation`** — Genera prefijos (`dev-`, `staging-`, `admin-`, `api-`, `prod-`, `internal-`, `test-`) y sufijos (`-dev`, `-staging`, `-test`, `-admin`, `-api`, `-prod`, `-backup`, `-old`, `-new`, `-internal`, `1`, `2`) sobre `--wordlist` (o base por defecto). Filtra wildcard. Salida: `subdomains`, `tested`, `wildcard`.
- **`enumeration.reverse`** — Consulta PTR para `target.IPs` y expansión de `target.CIDRs` IPv4 con tope de 256 direcciones; verifica forward-confirmation con A. Hallazgos: PTR descubierto (info) y PTR no confirmado (low). Salida: `ips_tested`, `records`, `skipped_cidrs`, `max_cidr_hosts`.

### Protocolo

- **`protocol.dns`** — Mide RTT UDP, prueba EDNS0 (OPT), TCP (si el resolver soporta `ExchangeTCP`), truncación con buffer EDNS 512 en TXT y consultas CHAOS (`version.bind`, `hostname.bind`, `authors.bind`, `id.server`). Hallazgos: EDNS0 ausente (info), TCP no disponible (info), truncación observada (info), divulgación CHAOS (low). Salida: `udp_rtt_ms`, `rcode`, `answers`, `edns0`, `tcp`, `truncated_512`, claves `chaos_*`.
- **`protocol.dnssec`** — DNSKEY en el apex, DS en el padre, algoritmos (marca 1/3/5/6/7/10 y claves RSA <1024 bits), ventana de RRSIG con DO=true, NSEC walk (límite `30`, o `--depth*10` si es menor). Hallazgos: DNSSEC no habilitado (medium), DS ausente con DNSKEY (high), DS huérfano (high), algoritmo/clave débil (medium), RRSIG expirado (high), RRSIG prematuro (medium), NSEC walking (medium). Salida: `dnskey_count`, `ds_count`, `algorithms`, `rrsig_count`, `nsec_walked_names`, `dnssec_enabled`. Referencias: RFC 4035, RFC 8624, CWE-345, CWE-200.
- **`protocol.doh`** — Endpoints: `--extra doh_endpoints=https://a/dns-query,https://b/dns-query` o, por defecto, `https://<dominio>/dns-query`. Con `--extra doh_public=true` añade Cloudflare, Google y Quad9. Consulta GET con `?dns=` base64url, `Accept: application/dns-message`. Hallazgos info si responde, y si el flag AD está presente. Salida: `endpoints_tested`, `results` (`endpoint`, `ok`, `rcode`, `ad`, `answers`, `content_type`, `error`).
- **`protocol.dot`** — Hosts: `--extra dot_hosts=...` o los NS del dominio + el dominio. Resuelve IPs vía el resolver compartido, valida con ScopeGuard y prueba TLS/853 con `ServerName=host`, envía una query A por la misma conexión e inspecciona el certificado (SAN). Hallazgos: endpoint disponible (info), mismatch de certificado (low). Salida: `hosts_tested`, `results` (`ok`, `addr`, `cert_subject`, `cert_issuer`, `cert_not_after`, `cert_mismatch`, `rcode`, `answers`, `error`).
- **`protocol.doq`** — Hosts: `--extra doq_hosts=...` o los NS del dominio. QUIC con ALPN `doq`, TLS 1.3, mensaje DNS con ID 0 y prefijo de longitud de 2 bytes; lee la respuesta con el mismo framing. Hallazgo info si responde. Salida: `hosts_tested`, `results` (`ok`, `addr`, `rcode`, `answers`, `error`).

### Evaluación

- **`assessment.zone_transfer`** — Resuelve los NS del dominio a IPs en scope y ejecuta AXFR con `dns.Transfer`. Si recibe registros: hallazgo high `Unrestricted zone transfer (AXFR)` con estado `verified` y muestra de registros (máx. 10 en evidencia, hasta 10000 en memoria). Salida: `nameservers`, `servers_tested`, `results`, `max_records_kept`.
- **`assessment.cache_security`** — Resolvers: `--resolvers` (IP o host en scope) o las IPs de los NS del dominio. Envía una query RD=1 a un nombre aleatorio en scope y `version.bind` CHAOS. Hallazgos: recursión aceptada (medium), versión CHAOS divulgada (low). Salida: `resolvers`, `results`, `exchanges_done`.
- **`assessment.rebinding`** — Consulta A/AAAA y una etiqueta aleatoria. Hallazgos: TTL ≤5s (medium), TTL ≤30s (low), IP privada/especial publicada (high), múltiples direcciones (info), wildcard (info). Salida: `ips`, `min_ttl`, `a`, `aaaa`.
- **`assessment.spoofing`** — Query con nombre en mayúsculas/minúsculas alternadas para comprobar si el resolver preserva 0x20; revisa registros `Additional` fuera del dominio; si se pasan ≥2 `--resolvers`, compara las respuestas A. Hallazgos: 0x20 no preservado (low), additional fuera de bailiwick (medium), respuestas inconsistentes (medium). Salida: `case_0x20`, `question_echoed`, `out_of_bailiwick_additional`, `resolver_answers`.
- **`assessment.takeover`** — Nombres: el dominio, `--extra subdomains=a,b` (se completa `.dominio` si falta) y `--wordlist` como etiquetas. Sigue cadenas CNAME (máx. 10 saltos), comprueba si el destino final resuelve A/AAAA, y aplica `pkg/fingerprint.MatchCNAME`. Hallazgos: high `Potential subdomain takeover via dangling CNAME (<Proveedor>)` si hay fingerprint, medium `Dangling CNAME target` si no; medium `Dangling NS delegation` si un NS no resuelve. Todos con estado `potential`. Salida: `names_checked`, `cnames`, `dangling_ns`.

### Ataques controlados (solo `--profile attack`)

Solo se ejecutan con perfil `attack` y scope explícito. Escuchan/operan en local o contra un resolver indicado dentro del scope. Se cierran limpiamente al terminar `--timeout` o al cancelar.

- **`attacks.mitm_dns`** — `--extra listen=127.0.0.1:5353` (default `127.0.0.1:5353`), `--extra rules=api.example.com=10.1.2.3,*.example.com=10.0.0.9` (se guardan si la IP es válida), `--extra default_ip=127.0.0.1`, `--extra ttl=60`. Responde solo a nombres dentro del dominio autorizado; ignora nombres fuera de scope y sufijos hermanos (`notexample.com`). Hallazgo info con contador de respuestas servidas. Salida: `listen`, `served`, `duration`, `rules`, `default_ip`, `ttl`.
- **`attacks.spoofing_sim`** — Requiere `--extra resolver=<IP[:port]>` (o hostname resoluble) dentro del scope; si falta, devuelve hallazgo info `Spoofing simulation skipped`. `--extra attempts=N` (default 3, máximo 25). Por intento: envía query A para un nombre aleatorio en scope, envía una respuesta falsificada (A `127.0.0.1`) desde otro socket y verifica con una nueva query si el resolver devolvió la respuesta falsa. Hallazgo high `Spoofed response accepted by resolver` (`verified`) si se acepta; si no, info. Salida: `resolver`, `attempts`, `accepted`, `attempt_errors`.
- **`attacks.cache_poison`** — Requiere `--extra resolver=<IP[:port]>`; `--extra attempts=N` (default 5, máximo 50). Pruebas de solo lectura: compara TXID de la respuesta con el de la query, comprueba si se preserva el casing mixto (0x20) y mide RTT. Hallazgos: TXID no coincide (high), 0x20 no preservado (low), resumen info. Salida: `resolver`, `attempts`, `answered`, `valid_txid`, `case_echo`, `avg_rtt_ms`, `probes`.
- **`attacks.rebinding`** — `--extra listen=127.0.0.1:5354`, `--extra ips=127.0.0.1,127.0.0.2`, `--extra ttl=1`. Alterna las IPs en cada respuesta A con TTL bajo para nombres en scope. Hallazgo info. Salida: `listen`, `served`, `duration`, `ips`, `ttl`.

### Inteligencia

- **`intelligence.asn`** — Resuelve A del dominio y consulta `TXT <ip-invertida>.origin.asn.cymru.com` y `TXT AS<asn>.asn.cymru.com`. Hallazgos info por IP (`ASN mapping: AS… (org)`). Salida: `ips`, `asn_map` (`ip`, `asn`, `prefix`, `country`, `registry`, `date`, `org`).
- **`intelligence.certificates`** — `crt.sh` igual que `enumeration.passive`. Agrupa emisores y detecta certificados que expiran en ≤30 días. Hallazgos: inventario CT (info), expiración cercana (low). Salida: `entries`, `hostnames`, `issuers`, `issuer_names`, `expiring_soon`.
- **`intelligence.cloud`** — Consulta CNAME para el dominio, etiquetas de `--wordlist` y `--extra subdomains`. Aplica `fingerprint.MatchCNAME` y `fingerprint.MatchVerification` sobre TXT del apex. Hallazgos info por proveedor. Salida: `names_checked`, `providers`, `provider_names`, `cnames`.
- **`intelligence.infrastructure`** — NS/MX/SOA + resolución A de NS/MX; analiza SPF y resuelve los TXT de cada `include:`. Hallazgos: mapa de infraestructura (info), límite SPF >10 lookups (medium). Salida: `ns`, `ns_ips`, `mx`, `mx_ips`, `soa`, `spf`, `spf_includes`, `spf_include_txt`, `spf_lookup_count`.

## Variables y estado

- **Severidad**: `info`, `low`, `medium`, `high`, `critical`.
- **Estado**: vacío (observación directa), `potential` (takeover/dangling pendiente de verificación), `verified` (comprobado: AXFR abierto, respuesta falsificada aceptada).
- **Evidencia**: `query`, `type`, `response`, `detail`, `observed_at` (UTC).
- **Referencias**: CWE, RFC, ATT&CK y notas OWASP cuando aplica.

## Notas de diseño

- `internal/scope.Guard` es el único punto de autorización: dominios (exactos o subdominios), CIDRs y `--allow-private`. Un guard vacío deniega todo.
- Los módulos usan el `resolver.Querier` inyectado (`deps.Resolver`); en tests se sustituye por `internal/resolver/testutil.MockQuerier`.
- No hay límites artificiales de paquetes; la concurrencia, resolución y timeouts los controla el operador. Algunos módulos aplican cotas de seguridad locales documentadas (p. ej. expansión CIDR ≤256 hosts, 10000 registros AXFR, 25 intentos de spoofing, 50 de cache_poison, 30 pasos NSEC).
