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
| `enumeration.srv` | enumeration | deep | assessment | Descubrimiento de servicios SRV comunes (`_sip._tcp`, `_imap._tcp`, `_kerberos._udp`, …) y comprobación de targets colgantes. |
| `enumeration.nsec3` | enumeration | deep | assessment | Enumeración de hashes NSEC3 a partir de wordlist (SHA-1, RFC 5155) y detección de opt-out. |
| `enumeration.hygiene` | enumeration | deep | assessment | Higiene de nameservers: recursión abierta, versión CHAOS, wildcard/hijack NXDOMAIN, consistencia de respuestas y DNSSEC. |
| `enumeration.wildcard` | enumeration | active | assessment | Detección de wildcard DNS con etiquetas aleatorias y comprobación de IPs privadas/especiales en el catch-all. |
| `protocol.dns` | protocol | active | assessment | UDP/TCP, EDNS0, truncación (TC) y divulgación por clase CHAOS. |
| `protocol.edns` | protocol | active | assessment | Tamaño UDP EDNS0, versión EDNS (BADVERS), DNS Cookies (RFC 7873) y EDNS Client Subnet (RFC 7871). |
| `protocol.dnssec` | protocol | active | assessment | DNSKEY/DS/RRSIG, algoritmos débiles, firmas expiradas/prematuras, NSEC walking. |
| `protocol.doh` | protocol | active | assessment | Sondeo de endpoints DoH (GET `?dns=`), flag AD y consistencia. |
| `protocol.dot` | protocol | active | assessment | Sondeo DoT en 853 de los NS del target, certificado y respuesta. |
| `protocol.doq` | protocol | active | assessment | Sondeo DoQ (QUIC, ALPN `doq`, mensajes con prefijo de longitud). |
| `assessment.zone_transfer` | assessment | active | assessment | AXFR contra cada NS autoritativo; reporta transferencias abiertas (`verified`). |
| `assessment.delegation` | assessment | active | assessment | Integridad de delegación: redundancia de NS, glue, lame delegation, SOA MNAME y seriales desincronizados. |
| `assessment.caa` | assessment | active | assessment | Política CAA (RFC 8659): ausencia, emisión no restringida, tag crítico desconocido e `iodef`. |
| `assessment.registrar` | assessment | active | assessment | Postura de registro vía RDAP: bloqueo de transferencia/borrado, expiración, estados pendientes, registrador y DNSSEC. |
| `assessment.amplification` | assessment | active | assessment | Exposición a amplificación DNS: ratio de tamaño de respuesta en ANY/TXT/DNSSEC contra los NS. |
| `assessment.cache_security` | assessment | active | assessment | Exposición de recursión (RA), CHAOS `version.bind` en resolvers/NS. |
| `assessment.rebinding` | assessment | active | assessment | TTL muy bajo, múltiples A, IPs privadas/especiales y wildcard. |
| `assessment.spoofing` | assessment | active | assessment | Preservación de 0x20, consistencia entre resolvers y registros additional fuera de bailiwick. |
| `assessment.takeover` | assessment | active | assessment | CNAME/NS colgantes + fingerprint de proveedor; estado `potential`. |
| `assessment.dane` | assessment | active | assessment | Registros TLSA (`_443._tcp`, puertos configurables), validación de usage/selector/matching y DNSSEC de la zona. |
| `assessment.mail` | assessment | active | assessment | Seguridad de correo: MX, SPF, DMARC, selectores DKIM, MTA-STS, TLS-RPT y BIMI. |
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
- **`enumeration.srv`** — Consulta SRV para una lista de servicios comunes (`_sip._tcp`, `_sip._udp`, `_sips._tcp`, `_xmpp-server._tcp`, `_xmpp-client._tcp`, `_imap._tcp`, `_imaps._tcp`, `_pop3._tcp`, `_pop3s._tcp`, `_smtp._tcp`, `_submission._tcp`, `_submissions._tcp`, `_ldap._tcp`, `_ldaps._tcp`, `_kerberos._tcp`, `_kerberos._udp`, `_autodiscover._tcp`, `_caldavs._tcp`, `_carddavs._tcp`, `_matrix._tcp`, `_minecraft._tcp`, `_http._tcp`, `_https._tcp`, `_jabber._tcp`, `_presence._tcp`, `_finger._tcp`, `_whois._tcp`) o lista propia con `--extra srv_services=_sip._tcp,_imap._tcp`. Resuelve el target de cada SRV. Hallazgos: servicio descubierto (info) y target SRV que no resuelve (low). Salida: `services` (mapa servicio → registros con target, port, priority, weight, ips), `services_found`, `services_tested`.
- **`enumeration.nsec3`** — Lee `NSEC3PARAM` del apex. Si no hay NSEC3, retorna `skipped`. Calcula el hash RFC 5155 (SHA-1, salt e iteraciones del parámetro) para cada palabra de `--wordlist` y consulta `<hash>.<dominio>` NSEC3 con DO=true. Un NSEC3 cuyo owner coincide con el hash confirma que el nombre existe. Hallazgos: opt-out activo (low, RFC 5155), nombre recuperado (info), resumen de enumeración exitosa (medium, CWE-200). Salida: `nsec3param`, `hash_algorithm`, `iterations`, `salt`, `opt_out`, `words_tested`, `probes_answered`, `recovered`.
- **`enumeration.hygiene`** — Prueba cada NS del dominio (y los `--resolvers` indicados) contra su IP, validada por el ScopeGuard. Por servidor: consulta A con RD=1, DNSKEY (DO), `version.bind` CHAOS y una etiqueta aleatoria. Hallazgos: recursión abierta (high, `potential`, RA=1, AA=0 y NXDOMAIN para la etiqueta aleatoria), wildcard/hijack NXDOMAIN (medium), versión CHAOS divulgada (low), respuestas A inconsistentes entre nameservers (medium), zona sin DNSKEY (info), NS que no resuelve (low). Salida: `servers`, `results` (`server`, `ip`, `ra`, `aa`, `rcode`, `a`, `dnskey`, `version`, `random_rcode`, `wildcard_a`, `recursion_candidate`, `error`), `a_by_server`, `any_dnssec`, `random_label`.

### Protocolo

- **`protocol.dns`** — Mide RTT UDP, prueba EDNS0 (OPT), TCP (si el resolver soporta `ExchangeTCP`), truncación con buffer EDNS 512 en TXT y consultas CHAOS (`version.bind`, `hostname.bind`, `authors.bind`, `id.server`). Hallazgos: EDNS0 ausente (info), TCP no disponible (info), truncación observada (info), divulgación CHAOS (low). Salida: `udp_rtt_ms`, `rcode`, `answers`, `edns0`, `tcp`, `truncated_512`, claves `chaos_*`.
- **`protocol.dnssec`** — DNSKEY en el apex, DS en el padre, algoritmos (marca 1/3/5/6/7/10 y claves RSA <1024 bits), ventana de RRSIG con DO=true, NSEC walk (límite `30`, o `--depth*10` si es menor). Hallazgos: DNSSEC no habilitado (medium), DS ausente con DNSKEY (high), DS huérfano (high), algoritmo/clave débil (medium), RRSIG expirado (high), RRSIG prematuro (medium), NSEC walking (medium). Salida: `dnskey_count`, `ds_count`, `algorithms`, `rrsig_count`, `nsec_walked_names`, `dnssec_enabled`. Referencias: RFC 4035, RFC 8624, CWE-345, CWE-200.
- **`protocol.edns`** — Envía una query A con EDNS0 (tamaño 4096, DO) y lee el tamaño UDP anunciado por el servidor; envía una query con EDNS versión 1 (espera BADVERS); envía una cookie aleatoria de 8 bytes (soporte de DNS Cookies si el servidor devuelve cookie de servidor ≥16 hex); envía la opción ECS `203.0.113.0/24` y lee el `SourceScope` de la respuesta. Hallazgos: OPT ausente (info), EDNS v1 rechazado con BADVERS (info), DNS Cookies soportadas (info), ECS respetado con scope > 0 (medium). Salida: `udp_size`, `rcode`, `edns1_rcode`, `dns_cookie`, `ecs_scope`.
- **`protocol.doh`** — Endpoints: `--extra doh_endpoints=https://a/dns-query,https://b/dns-query` o, por defecto, `https://<dominio>/dns-query`. Con `--extra doh_public=true` añade Cloudflare, Google y Quad9. Consulta GET con `?dns=` base64url, `Accept: application/dns-message`. Hallazgos info si responde, y si el flag AD está presente. Salida: `endpoints_tested`, `results` (`endpoint`, `ok`, `rcode`, `ad`, `answers`, `content_type`, `error`).
- **`protocol.dot`** — Hosts: `--extra dot_hosts=...` o los NS del dominio + el dominio. Resuelve IPs vía el resolver compartido, valida con ScopeGuard y prueba TLS/853 con `ServerName=host`, envía una query A por la misma conexión e inspecciona el certificado (SAN). Hallazgos: endpoint disponible (info), mismatch de certificado (low). Salida: `hosts_tested`, `results` (`ok`, `addr`, `cert_subject`, `cert_issuer`, `cert_not_after`, `cert_mismatch`, `rcode`, `answers`, `error`).
- **`protocol.doq`** — Hosts: `--extra doq_hosts=...` o los NS del dominio. QUIC con ALPN `doq`, TLS 1.3, mensaje DNS con ID 0 y prefijo de longitud de 2 bytes; lee la respuesta con el mismo framing. Hallazgo info si responde. Salida: `hosts_tested`, `results` (`ok`, `addr`, `rcode`, `answers`, `error`).

### Evaluación

- **`assessment.zone_transfer`** — Resuelve los NS del dominio a IPs en scope y ejecuta AXFR con `dns.Transfer`. Si recibe registros: hallazgo high `Unrestricted zone transfer (AXFR)` con estado `verified` y muestra de registros (máx. 10 en evidencia, hasta 10000 en memoria). Salida: `nameservers`, `servers_tested`, `results`, `max_records_kept`.
- **`assessment.cache_security`** — Resolvers: `--resolvers` (IP o host en scope) o las IPs de los NS del dominio. Envía una query RD=1 a un nombre aleatorio en scope y `version.bind` CHAOS. Hallazgos: recursión aceptada (medium), versión CHAOS divulgada (low). Salida: `resolvers`, `results`, `exchanges_done`.
- **`assessment.rebinding`** — Consulta A/AAAA y una etiqueta aleatoria. Hallazgos: TTL ≤5s (medium), TTL ≤30s (low), IP privada/especial publicada (high), múltiples direcciones (info), wildcard (info). Salida: `ips`, `min_ttl`, `a`, `aaaa`.
- **`assessment.spoofing`** — Query con nombre en mayúsculas/minúsculas alternadas para comprobar si el resolver preserva 0x20; revisa registros `Additional` fuera del dominio; si se pasan ≥2 `--resolvers`, compara las respuestas A. Hallazgos: 0x20 no preservado (low), additional fuera de bailiwick (medium), respuestas inconsistentes (medium). Salida: `case_0x20`, `question_echoed`, `out_of_bailiwick_additional`, `resolver_answers`.
- **`assessment.takeover`** — Nombres: el dominio, `--extra subdomains=a,b` (se completa `.dominio` si falta) y `--wordlist` como etiquetas. Sigue cadenas CNAME (máx. 10 saltos), comprueba si el destino final resuelve A/AAAA, y aplica `pkg/fingerprint.MatchCNAME`. Hallazgos: high `Potential subdomain takeover via dangling CNAME (<Proveedor>)` si hay fingerprint, medium `Dangling CNAME target` si no; medium `Dangling NS delegation` si un NS no resuelve. Todos con estado `potential`. Salida: `names_checked`, `cnames`, `dangling_ns`.

- **`assessment.dane`** — Consulta TLSA en `_<puerto>._tcp.<dominio>` (por defecto 443; `--extra dane_ports=443,25,8443`). Valida `usage` (0-3), `selector` (0-1) y `matching_type` (0-2) y la presencia de datos de certificado. Comprueba DNSKEY en el apex (DO=true). Hallazgos: TLSA publicado (info), uso/selector/matching desconocido (medium), datos de certificado vacíos (low), TLSA sin DNSSEC (high, RFC 6698/7671), sin TLSA (info). Salida: `names_tested`, `records` (`usage`, `selector`, `matching_type`, nombres, prefijo, raw), `record_count`, `dnskey`.
- **`assessment.mail`** — Evalúa: MX (resolución A/AAAA, IP privada, Null MX `0 .`, MX inexistente); SPF en el apex (ausente medium, múltiple medium, `+all` high, `~all`/`?all` low, >10 mecanismos de lookup medium); DMARC en `_dmarc.<dominio>` (ausente medium, `p=none` low, política inválida medium, `pct=0` low); selectores DKIM comunes o `--extra dkim_selectors=...` (solo claves con `p=` no vacío); MTA-STS (`_mta-sts` y resolución de `mta-sts.<dominio>`); TLS-RPT (`_smtp._tls`); BIMI (`default._bimi`). Salida: `mx`, `mx_ips`, `null_mx`, `spf`, `spf_lookups`, `dmarc`, `dkim_selectors`, `mta_sts`, `tls_rpt`, `bimi`.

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

### Módulos críticos (delegación, registro, amplificación, wildcard)

- **`enumeration.wildcard`** — Envía etiquetas aleatorias `dnsgod-wc-<hex>.<dominio>` (A/AAAA/CNAME; `--extra probes=N`, 1–10, default 3). Hallazgos: medium `Wildcard DNS response detected` (enmascara enumeración y takeovers), high `Wildcard resolves to private or special IP addresses` (riesgo SSRF/rebinding). Sin wildcard emite info. Salida: `wildcard`, `probes`, `probes_sent`, `probes_matched`, `answers`, `wildcard_ips`, `cnames`.
- **`assessment.delegation`** — Consulta NS y resuelve cada host; comprueba NS único, host sin A/AAAA, glue ausente para NS in-bailiwick, todos los NS en un solo /24 IPv4, SOA MNAME fuera del conjunto NS, ausencia de SOA y, si el resolver soporta exchange directo y la IP está en scope (`--cidr`), sonda SOA `RD=0` contra cada NS para detectar lame delegation y seriales SOA distintos. Salida: `nameservers`, `ns_ips`, `soa`, `probes`, `serials`, `exchanges_done`.
- **`assessment.caa`** — Consulta CAA del apex. Hallazgos: low `CAA record missing`, medium `CAA policy does not restrict certificate issuance` (sin `issue`/`issuewild`), medium `CAA record sets the critical flag on an unknown tag`, low `CAA has no iodef reporting address`, info cuando `issue ";"` o `issuewild ";"` prohíben emisión. Salida: `caa`, `count`, `issuers`, `has_issue`, `has_issuewild`, `has_iodef`, `issue_values`, `issuewild_values`.
- **`assessment.registrar`** — Consulta RDAP (`--extra rdap_base=...`, default `https://rdap.org/domain/`; o `--extra rdap_url=<url completa>` para registros/entornos locales). Hallazgos: critical `Domain registration has expired`, critical `Domain expires within 30 days`, high `Domain expires within 90 days`, critical por estado `pending transfer`/`pending delete`/`redemption period`, high `Domain transfer lock is not set (clientTransferProhibited missing)`, low `Domain delete lock is not set (clientDeleteProhibited missing)`. Salida: `rdap_url`, `registrar`, `statuses`, `events`, `expiration`, `days_left`, `nameservers`, `dnssec_signed`.
- **`assessment.amplification`** — Sonda directamente los NS del dominio (solo IPs en scope vía `--cidr`; requiere resolver con exchange directo). Mide bytes de petición y respuesta para ANY (`RD=0`), TXT (`RD=0`) y A con DO=1. ANY con registros que no son HINFO (RFC 8482) o factor ≥10 → high/medium; TXT factor ≥10 → high, ≥3 → medium; DNSSEC con RRSIG y factor ≥10 → medium. Salida: `servers`, `results` (`server`, `any_records`, `any_factor`, `txt_factor`, `dnssec_rrsigs`, `dnssec_factor`, `rcode`, `error`), `skipped` si no hay IPs en scope.

## Notas de diseño

- `internal/scope.Guard` es el único punto de autorización: dominios (exactos o subdominios), CIDRs y `--allow-private`. Un guard vacío deniega todo.
- Los módulos usan el `resolver.Querier` inyectado (`deps.Resolver`); en tests se sustituye por `internal/resolver/testutil.MockQuerier`.
- No hay límites artificiales de paquetes; la concurrencia, resolución y timeouts los controla el operador. Algunos módulos aplican cotas de seguridad locales documentadas (p. ej. expansión CIDR ≤256 hosts, 10000 registros AXFR, 25 intentos de spoofing, 50 de cache_poison, 30 pasos NSEC).
