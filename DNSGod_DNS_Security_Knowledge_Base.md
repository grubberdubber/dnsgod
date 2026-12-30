# **DNSGod — Mega catálogo de vulnerabilidades, técnicas y enumeración DNS**

# **DNSGod Security Knowledge Base**

Catálogo técnico para construir un framework especializado en Domain Name System, Multicast DNS, DNS-Based Service Discovery y protocolos relacionados.

Reconnaissance

Vulnerability Assessment

Protocol Analysis

DNS Intelligence

# **15**

Grandes familias temáticas

# **200+**

Técnicas, comprobaciones y hallazgos catalogados

Esta es una base de conocimiento amplia, no una afirmación de que exista un inventario finito de todas las vulnerabilidades posibles. Continuamente aparecen nuevos CVE, defectos de implementación y variantes de ataques.

**Convención del catálogo:**

-

VULN

&#x20;Vulnerabilidad o familia de ataques.

-

MISCONFIG

&#x20;Configuración débil o incorrecta.

-

ENUM

&#x20;Enumeración y reconocimiento.

-

TECH

&#x20;Técnica de investigación, análisis o validación.

-

ADVANCED

&#x20;Técnica especializada o poco común.

Las pruebas activas deben limitarse a infraestructura autorizada. Los tests de denegación de servicio, inundación, poisoning y manipulación de respuestas deben contar con un entorno de laboratorio o un procedimiento de validación no disruptivo.

# **I. DNS Core Protocol Vulnerabilities**

Las vulnerabilidades relacionadas con el funcionamiento fundamental del protocolo DNS: consultas, respuestas, cachés, transacciones, identificadores y procesamiento de registros.

## **1. Cache Poisoning & Response Injection**

| Técnica                       | Descripción                                                                                                                  |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| DNS Cache Poisoning           | Introducción de registros DNS falsos en una caché recursiva.                                                                 |
| DNS Response Spoofing         | Suplantación de respuestas DNS para alterar la resolución.                                                                   |
| Off-Path Cache Poisoning      | Manipulación de una caché sin estar directamente en la ruta de comunicación.                                                 |
| On-Path DNS Poisoning         | Manipulación de respuestas por un atacante situado en la ruta de red.                                                        |
| Kaminsky Attack               | Familia histórica de ataques de poisoning mediante múltiples consultas y respuestas falsificadas.                            |
| Birthday Attack               | Aprovechamiento de múltiples transacciones pendientes para incrementar las posibilidades de coincidencia de identificadores. |
| SAD DNS                       | Ataque de canal lateral que permite inferir información sobre puertos UDP utilizados por resolvers.                          |
| SAD DNS 2.0                   | Investigaciones y variantes posteriores de ataques de canal lateral relacionados con DNS.                                    |
| DNS Transaction ID Prediction | Explotación de identificadores de transacción previsibles.                                                                   |
| Source Port Entropy Weakness  | Insuficiente aleatorización del puerto de origen de las consultas.                                                           |
| Query Matching Weakness       | Validación incompleta de los atributos de una respuesta frente a la consulta original.                                       |
| DNS ID Collision              | Colisiones de identificadores de transacción en implementaciones vulnerables.                                                |
| 0x20 Encoding Weakness        | Debilidad en la aleatorización de mayúsculas y minúsculas de los nombres DNS.                                                |
| Bailiwick Checking Failure    | Aceptación incorrecta de información fuera de la autoridad correspondiente.                                                  |
| Additional Section Injection  | Aceptación indebida de registros adicionales incluidos en respuestas DNS.                                                    |
| Glue Record Poisoning         | Manipulación de registros glue utilizados durante delegaciones.                                                              |
| NS Record Cache Poisoning     | Envenenamiento de registros de servidores de nombres almacenados en caché.                                                   |
| CNAME Cache Poisoning         | Introducción de asociaciones falsas mediante cadenas CNAME.                                                                  |
| Negative Cache Poisoning      | Manipulación de respuestas negativas almacenadas en caché.                                                                   |
| DNS Cache Corruption          | Corrupción de entradas de una caché debido a errores de protocolo o implementación.                                          |

## **2. DNS Hijacking, Spoofing & Redirection**

| Técnica                     | Descripción                                                                               |
| --------------------------- | ----------------------------------------------------------------------------------------- |
| DNS Hijacking               | Alteración del resolver o de la infraestructura responsable de resolver nombres.          |
| Rogue DNS Resolver          | Resolver no autorizado que proporciona respuestas manipuladas.                            |
| Rogue Authoritative Server  | Servidor autoritativo malicioso o comprometido.                                           |
| DNS Interception            | Interceptación y modificación de consultas o respuestas DNS.                              |
| DNS Redirection             | Redirección de nombres legítimos hacia destinos distintos de los previstos.               |
| DNS Registrar Hijacking     | Compromiso de la cuenta del registrador y modificación de delegaciones.                   |
| Nameserver Hijacking        | Alteración no autorizada de los servidores NS de un dominio.                              |
| DNS Configuration Tampering | Modificación maliciosa de la configuración DNS de equipos o routers.                      |
| DHCP DNS Manipulation       | Entrega de servidores DNS maliciosos a través de DHCP.                                    |
| Hosts File Manipulation     | Manipulación de resoluciones mediante archivos locales de hosts.                          |
| DNS Search Suffix Abuse     | Abuso de sufijos de búsqueda DNS mal configurados.                                        |
| DNS Downgrade               | Degradación de mecanismos de seguridad o transporte cuando una implementación lo permite. |
| Resolver Substitution       | Sustitución de un resolver confiable por otro controlado por terceros.                    |

## **3. DNS Rebinding & DNS Pinning**

Una familia especialmente interesante para DNSGod, porque conecta DNS con seguridad de navegadores y aplicaciones web.

| Técnica                     | Descripción                                                                                           |
| --------------------------- | ----------------------------------------------------------------------------------------------------- |
| DNS Rebinding               | Cambio de las direcciones devueltas por un dominio para alterar el destino de conexiones posteriores. |
| DNS Pinning Bypass          | Superación de mecanismos que intentan mantener una resolución estable.                                |
| Multiple A Record Rebinding | Utilización de múltiples registros A en escenarios de rebinding.                                      |
| AAAA Rebinding              | Investigación de variantes que utilizan direcciones IPv6.                                             |
| Short TTL Rebinding         | Uso de TTL reducidos para favorecer cambios frecuentes de resolución.                                 |
| Fast Rebinding              | Cambios rápidos de asociaciones DNS en escenarios vulnerables.                                        |
| Cross-Origin Rebinding      | Abuso de diferencias entre el origen del navegador y el destino de red resuelto.                      |
| Internal IP Rebinding       | Riesgo de que un nombre controlado termine resolviendo hacia direcciones privadas.                    |
| Localhost Rebinding         | Variantes relacionadas con servicios accesibles a través de loopback.                                 |
| IPv6 Local Rebinding        | Escenarios relacionados con direcciones IPv6 locales o especiales.                                    |
| DNS Resolver Inconsistency  | Resultados diferentes entre resolvers que pueden afectar controles de seguridad.                      |
| DNS Cache Lifetime Abuse    | Explotación de diferencias en la duración de las asociaciones almacenadas.                            |

## **4. DNS Implementation Vulnerabilities**

No todos los problemas están en el diseño del protocolo: algunos aparecen en parsers, resolvers, servidores autoritativos y bibliotecas DNS.

| Vulnerabilidad                      | Descripción                                                                      |
| ----------------------------------- | -------------------------------------------------------------------------------- |
| DNS Buffer Overflow                 | Escritura fuera de los límites de buffers al procesar mensajes DNS.              |
| DNS Heap Overflow                   | Corrupción de memoria dinámica durante el procesamiento de registros.            |
| DNS Stack Overflow                  | Desbordamiento de pila provocado por estructuras o recursiones anómalas.         |
| DNS Integer Overflow                | Errores aritméticos en cálculos de tamaños y longitudes.                         |
| DNS Integer Underflow               | Valores negativos o inesperados que producen cálculos incorrectos.               |
| DNS Use-After-Free                  | Acceso a memoria que ya ha sido liberada.                                        |
| DNS Double-Free                     | Liberación repetida de una misma región de memoria.                              |
| DNS Out-of-Bounds Read              | Lectura fuera de los límites de una estructura.                                  |
| DNS Out-of-Bounds Write             | Escritura fuera de los límites de una estructura.                                |
| DNS Compression Pointer Abuse       | Procesamiento inseguro de punteros de compresión DNS.                            |
| Compression Pointer Loop            | Referencias circulares durante la descompresión de nombres.                      |
| Recursive Parser Exhaustion         | Consumo excesivo de recursos por estructuras profundamente anidadas.             |
| Malformed RDATA Processing          | Manejo incorrecto de datos específicos de un tipo de registro.                   |
| Malformed Label Processing          | Errores al procesar etiquetas DNS mal formadas.                                  |
| Oversized Label Handling            | Tratamiento incorrecto de etiquetas excesivamente largas.                        |
| Malformed EDNS Parsing              | Errores al interpretar opciones EDNS.                                            |
| RRset Sorting Vulnerability         | Fallos durante el ordenamiento de conjuntos de registros.                        |
| DNSSEC Validation Memory Corruption | Corrupción de memoria relacionada con datos usados durante la validación DNSSEC. |
| Parser Differential                 | Interpretación distinta de un mismo mensaje entre implementaciones.              |
| Ambiguous Name Parsing              | Diferencias de interpretación en la normalización y procesamiento de nombres.    |

Una referencia fundamental para DNSGod es **RFC 9267**, que documenta patrones de implementación problemáticos en el procesamiento de registros DNS, algunos con posibilidades de provocar DoS o ejecución remota de código.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

rfc-editor.org+1

### **Vulnerabilidades conocidas que conviene incorporar al conocimiento de DNSGod**

| Nombre               | Identificador / referencia      | Descripción                                                                             |
| -------------------- | ------------------------------- | --------------------------------------------------------------------------------------- |
| SIGRed               | CVE-2020-1350                   | Vulnerabilidad crítica de ejecución remota de código en Windows DNS Server.             |
| DNSpooq              | CVE-2020-25681 a CVE-2020-25687 | Familia de fallos de dnsmasq relacionada con memory corruption y cache poisoning.       |
| KeyTrap              | CVE-2023-50387                  | Consumo extremo de CPU durante validación DNSSEC.                                       |
| NSEC3 CPU Exhaustion | CVE-2023-50868                  | Consumo de CPU durante procesamiento de pruebas NSEC3.                                  |
| NXNSAttack           | Investigación de 2020           | Amplificación de trabajo entre resolvers y servidores autoritativos.                    |
| SAD DNS              | Investigación de 2020           | Ataque de canal lateral relacionado con cache poisoning.                                |
| TsuNAME              | Investigación de 2021           | Ciclos de dependencias DNS que pueden incrementar drásticamente el tráfico.             |
| DNSBomb              | Investigación de 2024           | Denegación de servicio mediante acumulación y liberación concentrada de respuestas DNS. |

Referencias:&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.csa.gov.sg&sz=32)

Cyber Security Agency of Singapore+7

# **II. DNS Denial of Service & Resource Exhaustion**

Esta familia es especialmente importante para evaluar disponibilidad, pero sus pruebas deben realizarse de forma controlada.

| Técnica                           | Descripción                                                                               |
| --------------------------------- | ----------------------------------------------------------------------------------------- |
| DNS Amplification                 | Amplificación de tráfico mediante respuestas considerablemente mayores que las consultas. |
| DNS Reflection                    | Utilización de resolvers como intermediarios para dirigir respuestas a terceros.          |
| Open Resolver Abuse               | Abuso de servidores recursivos accesibles desde redes no autorizadas.                     |
| ANY Query Amplification           | Riesgos de respuestas grandes ante consultas ANY en determinadas implementaciones.        |
| DNSSEC Amplification              | Respuestas de gran tamaño relacionadas con DNSSEC.                                        |
| Random Subdomain Attack           | Consultas a nombres aleatorios que reducen la utilidad de la caché.                       |
| NXDOMAIN Flood                    | Gran cantidad de consultas que producen respuestas NXDOMAIN.                              |
| DNS Water Torture                 | Presión sobre infraestructura autoritativa mediante consultas a nombres inexistentes.     |
| DNS Query Flood                   | Saturación mediante grandes volúmenes de consultas.                                       |
| DNS Response Flood                | Saturación del destinatario mediante grandes cantidades de respuestas.                    |
| DNS Reflection Flood              | Uso abusivo de respuestas reflejadas para consumir recursos de un tercero.                |
| DNS TCP Exhaustion                | Agotamiento de recursos asociados a conexiones DNS por TCP.                               |
| DNS Connection Exhaustion         | Consumo excesivo de conexiones y estados de red.                                          |
| Resolver Cache Exhaustion         | Consumo de entradas disponibles en cachés recursivas.                                     |
| Negative Cache Exhaustion         | Agotamiento asociado a respuestas negativas almacenadas.                                  |
| DNS Thread Exhaustion             | Saturación de hilos de ejecución en implementaciones vulnerables.                         |
| DNS Worker Exhaustion             | Consumo de procesos o workers de resolución.                                              |
| DNS File Descriptor Exhaustion    | Agotamiento de descriptores de archivos o sockets.                                        |
| DNS CPU Exhaustion                | Consumo desproporcionado de CPU durante procesamiento o validación.                       |
| DNS Memory Exhaustion             | Consumo excesivo de memoria por consultas y registros.                                    |
| NXNSAttack                        | Amplificación de consultas causada por respuestas de delegación con demasiados NS.        |
| TsuNAME                           | Amplificación de consultas por dependencias cíclicas entre nombres y delegaciones.        |
| DNSBomb                           | Ataque de DoS pulsante basado en mecanismos de agregación, timeout y respuesta.           |
| KeyTrap                           | Agotamiento de CPU provocado por casos complejos de validación DNSSEC.                    |
| NSEC3 Closest-Encloser Exhaustion | Consumo de recursos en la evaluación de pruebas de existencia DNSSEC.                     |
| Fragmentation-Based DoS           | Problemas de disponibilidad derivados de datagramas DNS fragmentados.                     |

NXNSAttack, TsuNAME y DNSBomb merecen módulos de análisis específicos: no son simplemente inundaciones convencionales, sino problemas relacionados con comportamientos internos de los resolvers y las dependencias DNS.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.usenix.org&sz=32)

USENIX+2

# **III. DNSSEC Vulnerabilities & Misconfigurations**

DNSSEC es uno de los subsistemas más interesantes que podría desarrollar DNSGod. Su función es aportar autenticidad e integridad criptográfica a los datos DNS.

## **1. Configuración DNSSEC**

| Hallazgo                           | Descripción                                                                                        |
| ---------------------------------- | -------------------------------------------------------------------------------------------------- |
| DNSSEC Not Enabled                 | Zona sin firmas DNSSEC. No siempre es una vulnerabilidad, pero elimina esta capa de autenticación. |
| DNSSEC Validation Disabled         | Resolver que no valida firmas DNSSEC.                                                              |
| Broken Trust Chain                 | Cadena de confianza incompleta o inválida.                                                         |
| Missing DS Record                  | Ausencia del registro DS necesario en la delegación firmada.                                       |
| Orphaned DS Record                 | Registro DS que no corresponde con las claves activas de la zona hija.                             |
| DS/DNSKEY Mismatch                 | Incompatibilidad entre DS y DNSKEY.                                                                |
| Invalid RRSIG                      | Firma criptográfica inválida.                                                                      |
| Expired RRSIG                      | Firma expirada.                                                                                    |
| Premature RRSIG                    | Firma cuya ventana de validez todavía no comienza.                                                 |
| Incorrect Signature Inception      | Problemas con el tiempo inicial de validez.                                                        |
| Incorrect Signature Expiration     | Problemas con la fecha de expiración.                                                              |
| Missing DNSKEY                     | Ausencia de una clave pública necesaria.                                                           |
| Stale DNSKEY                       | Claves obsoletas que permanecen publicadas.                                                        |
| KSK Rollover Failure               | Error en la renovación de la Key Signing Key.                                                      |
| ZSK Rollover Failure               | Error en la renovación de la Zone Signing Key.                                                     |
| Double-DS Rollover Failure         | Problemas durante una transición de DS.                                                            |
| Algorithm Rollover Error           | Migración criptográfica incompleta o inconsistente.                                                |
| Weak Algorithm Selection           | Uso de algoritmos que ya no cumplen el nivel de seguridad esperado.                                |
| Insufficient Key Strength          | Tamaños de claves inadecuados para la política criptográfica.                                      |
| Incorrect NSEC Chain               | Cadena de pruebas de inexistencia inconsistente.                                                   |
| Incorrect NSEC3 Chain              | Problemas con la construcción o verificación NSEC3.                                                |
| NSEC3 Opt-Out Exposure             | Posibles diferencias de cobertura en delegaciones no firmadas.                                     |
| Wildcard Denial-of-Existence Error | Pruebas incorrectas sobre nombres inexistentes y comodines.                                        |
| DNSSEC Bogus State                 | Respuestas consideradas inválidas por un validador.                                                |
| DNSSEC Insecure Delegation         | Delegación que no ofrece validación criptográfica completa.                                        |

## **2. Ataques y técnicas relacionadas con DNSSEC**

| Técnica                      | Descripción                                                                           |
| ---------------------------- | ------------------------------------------------------------------------------------- |
| NSEC Zone Walking            | Reconstrucción de nombres de una zona a partir de registros NSEC.                     |
| NSEC3 Enumeration            | Investigación de nombres mediante registros NSEC3.                                    |
| NSEC3 Hash Cracking          | Recuperación de posibles nombres a partir de hashes NSEC3.                            |
| DNSSEC Downgrade             | Intento de degradar la protección criptográfica o aprovechar una delegación insegura. |
| Signature Validation Abuse   | Aprovechamiento de comportamientos de validación costosos o incorrectos.              |
| DNSSEC CPU Exhaustion        | Agotamiento de CPU durante la validación de firmas.                                   |
| KeyTrap                      | Caso especialmente complejo de agotamiento por combinaciones de claves y firmas.      |
| NSEC3 Closest-Encloser Abuse | Explotación de la complejidad al evaluar pruebas de inexistencia.                     |
| RRSIG Collection             | Inventario de firmas publicadas y sus características.                                |
| Key Reuse Analysis           | Identificación de reutilización de material criptográfico.                            |
| Key Lifecycle Analysis       | Análisis de creación, publicación, renovación y retirada de claves.                   |
| Denial-of-Existence Analysis | Comprobación de pruebas NSEC/NSEC3.                                                   |
| DNSSEC Chain Consistency     | Comparación de la información entre registrador, padre y zona hija.                   |

**Nota de actualidad:** el RFC 9824, publicado en septiembre de 2025, introduce una técnica de denegación compacta de existencia que también está diseñada para impedir la divulgación del contenido de una zona mediante estas pruebas. DNSGod debería conocer este estándar para no confundir comportamientos nuevos y válidos con defectos.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+2

# **IV. DNS Authoritative Server Misconfigurations**

Configuraciones incorrectas en servidores responsables de publicar información DNS.

| Misconfiguration                             | Descripción                                                                           |
| -------------------------------------------- | ------------------------------------------------------------------------------------- |
| Unrestricted AXFR                            | Transferencia completa de zona permitida desde orígenes no autorizados.               |
| Unrestricted IXFR                            | Transferencia incremental de zona sin controles apropiados.                           |
| Missing AXFR ACL                             | Ausencia de restricciones de origen para transferencias.                              |
| Missing TSIG Authentication                  | Falta de autenticación criptográfica en operaciones que deberían protegerse con TSIG. |
| Weak TSIG Key Management                     | Gestión deficiente de claves TSIG.                                                    |
| Unauthorized DNS Notify                      | Notificaciones de cambios aceptadas desde fuentes no autorizadas.                     |
| Unauthorized Dynamic Updates                 | Actualizaciones dinámicas sin controles adecuados.                                    |
| Insecure RFC 2136 Updates                    | Actualización de registros sin autenticación o autorización apropiada.                |
| Open Recursive Authoritative Server          | Servidor autoritativo que también ofrece recursión innecesaria.                       |
| Excessive Recursion                          | Recursión habilitada para redes que no deberían utilizarla.                           |
| Missing Recursion ACL                        | Ausencia de restricciones de acceso a la recursión.                                   |
| Missing Rate Limiting                        | Ausencia de límites de respuesta o consultas.                                         |
| Poor Response Rate Limiting                  | Limitación insuficiente contra patrones abusivos.                                     |
| Version Disclosure                           | Exposición de la versión del software DNS.                                            |
| CHAOS Information Disclosure                 | Exposición de información mediante registros de clase CHAOS.                          |
| Internal Hostname Disclosure                 | Divulgación de nombres internos del servidor.                                         |
| Server ID Disclosure                         | Exposición del identificador del servidor.                                            |
| Excessive TXT Disclosure                     | Exposición innecesaria de información en registros TXT.                               |
| Weak Zone Isolation                          | Separación insuficiente entre zonas y servicios.                                      |
| Authoritative Server Single Point of Failure | Dependencia de una sola instancia o ubicación.                                        |
| Unpatched DNS Server                         | Software DNS desactualizado con vulnerabilidades conocidas.                           |
| Default Configuration Exposure               | Uso de configuraciones predeterminadas inseguras.                                     |
| Unnecessary Listening Interfaces             | Servicio escuchando en interfaces que no necesita.                                    |
| Public Management Interface                  | Exposición de paneles administrativos o servicios de gestión.                         |

## **1. Delegation & Nameserver Problems**

| Hallazgo                            | Descripción                                                                      |
| ----------------------------------- | -------------------------------------------------------------------------------- |
| Lame Delegation                     | Delegación hacia un servidor que no responde autoritativamente como corresponde. |
| Broken NS Delegation                | Registros NS incorrectos o inconsistentes.                                       |
| Missing Glue Records                | Ausencia de glue necesario en determinados escenarios.                           |
| Stale Glue Records                  | Glue obsoleto que apunta a direcciones incorrectas.                              |
| Incorrect Glue Records              | Direcciones glue que no coinciden con la infraestructura prevista.               |
| Glue Record Inconsistency           | Diferencias entre la información glue y la información autoritativa.             |
| Dangling NS                         | Delegación hacia infraestructura o cuenta que ya no existe.                      |
| Orphaned Nameserver                 | Nameserver abandonado pero todavía referenciado.                                 |
| Circular NS Dependencies            | Dependencias cíclicas entre servidores y delegaciones.                           |
| Excessive Delegation Depth          | Estructuras de delegación demasiado complejas.                                   |
| NS Set Inconsistency                | Conjuntos de NS diferentes entre servidores.                                     |
| Primary/Secondary Desynchronization | Diferencias de datos entre servidores primarios y secundarios.                   |
| Serial Number Inconsistency         | Números de serie SOA inconsistentes.                                             |
| SOA Misconfiguration                | Parámetros SOA inapropiados o incoherentes.                                      |
| Incorrect Negative Caching          | Configuración inadecuada de caché negativa.                                      |

TsuNAME es especialmente importante en esta sección debido a que las dependencias cíclicas pueden provocar tráfico anormalmente elevado.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://ant.isi.edu&sz=32)

ant.isi.edu+1

# **V. DNS Records & Domain Configuration Weaknesses**

Un módulo potente de DNSGod debe analizar individualmente los registros, sus relaciones, sus valores, su coherencia y sus implicaciones de seguridad.

## **1. A, AAAA, CNAME y direcciones**

| Hallazgo                         | Descripción                                                                                          |
| -------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Stale A Record                   | Registro A obsoleto que apunta a una infraestructura antigua.                                        |
| Stale AAAA Record                | Registro IPv6 que apunta a un destino que ya no se utiliza.                                          |
| Private IP Exposure              | Divulgación de direcciones privadas en DNS público.                                                  |
| Internal IP Disclosure           | Exposición de direccionamiento interno de la organización.                                           |
| Multiple A Record Inconsistency  | Diferencias inesperadas entre direcciones asociadas a un mismo nombre.                               |
| IPv4/IPv6 Inconsistency          | Comportamientos distintos o incoherentes entre A y AAAA.                                             |
| Dangling A Record                | Registro que apunta a una dirección liberada o reasignada.                                           |
| Dangling AAAA Record             | Situación equivalente utilizando IPv6.                                                               |
| Dangling CNAME                   | Alias que apunta a un recurso externo inexistente.                                                   |
| CNAME Chain Abuse                | Riesgos relacionados con cadenas de alias controladas por terceros.                                  |
| CNAME Loop                       | Dependencia circular entre registros CNAME.                                                          |
| Excessive CNAME Chain            | Cadena excesivamente larga de resoluciones.                                                          |
| CNAME Target Exposure            | Divulgación de infraestructura externa mediante objetivos CNAME.                                     |
| CNAME Provider Mismatch          | Diferencia entre el proveedor esperado y el proveedor realmente utilizado.                           |
| CNAME at Zone Apex               | Uso incompatible o dependiente de extensiones de proveedor cuando se configura un CNAME en el ápice. |
| CNAME Conflict                   | Configuración conflictiva entre CNAME y otros registros del mismo nombre.                            |
| Wildcard A Record                | Comodín que responde a nombres no definidos explícitamente.                                          |
| Wildcard AAAA Record             | Comodín IPv6 que puede ocultar errores de descubrimiento.                                            |
| Wildcard CNAME                   | Alias comodín que puede producir asociaciones no previstas.                                          |
| Round-Robin DNS Misconfiguration | Distribución inconsistente o incorrecta de respuestas.                                               |
| Split A/AAAA Behavior            | Resultados diferentes según familia de direcciones y resolver.                                       |
| Unintended External Exposure     | Publicación accidental de servicios mediante registros DNS.                                          |

## **2. MX, SPF, DKIM y DMARC**

Esta sección resulta importante porque DNS almacena información fundamental para la seguridad del correo electrónico.

| Hallazgo                               | Descripción                                                                    |
| -------------------------------------- | ------------------------------------------------------------------------------ |
| Missing MX                             | Ausencia de registros MX cuando se necesita recibir correo.                    |
| Dangling MX                            | MX que apunta a un servicio inexistente o abandonado.                          |
| MX Priority Misconfiguration           | Prioridades incorrectas entre servidores de correo.                            |
| External MX Exposure                   | Dependencia de servicios de correo externos no documentada.                    |
| SPF Missing                            | Ausencia de una política SPF.                                                  |
| SPF Permissive Policy                  | Política SPF excesivamente permisiva.                                          |
| SPF `+all`                             | Política que autoriza explícitamente cualquier remitente.                      |
| SPF Softfail Policy                    | Política que utiliza un resultado softfail y puede no rechazar mensajes.       |
| Multiple SPF Records                   | Publicación de múltiples registros SPF que puede causar errores de evaluación. |
| SPF Lookup Limit Exceeded              | Superación del límite de consultas DNS durante la evaluación SPF.              |
| SPF Void Lookup Problems               | Demasiadas consultas DNS que producen respuestas negativas o vacías.           |
| SPF Include Abuse                      | Dependencias excesivas o no controladas mediante `include`.                    |
| SPF Redirect Misconfiguration          | Uso incorrecto de mecanismos `redirect`.                                       |
| DKIM Missing                           | Ausencia de firmas DKIM.                                                       |
| Weak DKIM Key                          | Uso de una clave criptográfica insuficiente.                                   |
| DKIM Selector Exposure                 | Divulgación de selectores DKIM y metadatos de configuración.                   |
| DKIM Key Reuse                         | Reutilización inadecuada de claves.                                            |
| Stale DKIM Selector                    | Selectores antiguos que permanecen publicados.                                 |
| DKIM DNS Inconsistency                 | Diferencias entre claves publicadas y claves utilizadas para firmar.           |
| DMARC Missing                          | Ausencia de política DMARC.                                                    |
| DMARC `p=none`                         | Política que solamente supervisa y no solicita cuarentena ni rechazo.          |
| DMARC Relaxed Alignment                | Alineación relajada cuando se requiere una política más estricta.              |
| DMARC Subdomain Policy Weakness        | Política de subdominios insuficiente.                                          |
| DMARC Reporting Misconfiguration       | Configuración incorrecta de informes agregados o forenses.                     |
| DMARC External Reporting Configuration | Problemas con las autorizaciones para recibir informes externos.               |
| Inconsistent SPF/DKIM/DMARC            | Desacuerdo entre las políticas publicadas y la autenticación real.             |

## **3. Otros registros y configuraciones**

| Registro / problema           | Descripción                                                                     |
| ----------------------------- | ------------------------------------------------------------------------------- |
| CAA Missing                   | Ausencia de restricciones DNS sobre las autoridades certificadoras permitidas.  |
| CAA Misconfiguration          | Restricciones incorrectas o demasiado amplias para emisión de certificados.     |
| CAA Wildcard Policy           | Diferencias entre permisos de certificados normales y wildcard.                 |
| TLSA Misconfiguration         | Asociación DANE/TLS incorrecta.                                                 |
| DANE Validation Failure       | Problemas al validar asociaciones criptográficas mediante DNSSEC.               |
| SSHFP Exposure                | Publicación de huellas digitales SSH que revela información de infraestructura. |
| SRV Information Disclosure    | Divulgación de servidores y puertos de servicios internos.                      |
| SRV Dangling Target           | Destino SRV inexistente o abandonado.                                           |
| SRV Priority Misconfiguration | Prioridades o pesos inapropiados.                                               |
| TXT Secret Exposure           | Secretos, tokens o datos internos publicados accidentalmente en TXT.            |
| TXT Verification Residue      | Restos de verificaciones de proveedores antiguos.                               |
| ACME Challenge Residue        | Registros de validación de certificados que ya no son necesarios.               |
| NAPTR Misconfiguration        | Configuración incorrecta de reglas de traducción de nombres y servicios.        |
| HTTPS Record Misconfiguration | Parámetros incorrectos de registros HTTPS.                                      |
| SVCB Misconfiguration         | Configuración incorrecta de Service Binding.                                    |
| DNAME Misconfiguration        | Redirección incorrecta de subárboles de nombres.                                |
| PTR Inconsistency             | Inconsistencia entre resolución directa e inversa.                              |
| Reverse DNS Exposure          | Divulgación de nombres de hosts mediante registros PTR.                         |
| LOC Information Disclosure    | Exposición de información geográfica mediante registros LOC.                    |
| HINFO Information Disclosure  | Exposición de información sobre hardware o sistemas mediante HINFO.             |
| CERT Record Exposure          | Publicación de material de certificados o metadatos innecesarios.               |

# **VI. Domain Takeover & Cloud DNS Vulnerabilities**

Esta debería ser una de las familias principales de DNSGod, especialmente por su relevancia en auditorías y bug bounty.

Alta prioridad para DNSGod

| Técnica                             | Descripción                                                                                |
| ----------------------------------- | ------------------------------------------------------------------------------------------ |
| Subdomain Takeover                  | Apropiación de un subdominio cuyo registro apunta a un recurso abandonado.                 |
| Dangling CNAME Takeover             | Apropiación potencial mediante un CNAME hacia un servicio inexistente.                     |
| Dangling NS Takeover                | Riesgo de control de una zona delegada hacia un nameserver abandonado.                     |
| Dangling A Record Takeover          | Riesgo por direcciones IP liberadas y posteriormente reasignadas.                          |
| Dangling AAAA Takeover              | Riesgo equivalente asociado a IPv6.                                                        |
| Dangling MX Takeover                | Riesgo de apropiación de destinos de correo abandonados.                                   |
| Dangling CDN Record                 | Registro que apunta a infraestructura CDN desactivada.                                     |
| Cloud Resource Takeover             | Riesgo de apropiación de servicios cloud eliminados o mal configurados.                    |
| Unclaimed Hosted Zone               | Zona DNS que quedó sin propietario operativo.                                              |
| Orphaned Cloud DNS                  | Infraestructura DNS abandonada en una plataforma cloud.                                    |
| Third-Party DNS Dependency          | Dependencia de servicios DNS externos cuyo ciclo de vida no está controlado.               |
| SaaS Custom Domain Misconfiguration | Configuración de dominios personalizados en SaaS que permite posibles apropiaciones.       |
| Expired Hosting Dependency          | Registro que referencia infraestructura de hosting expirada.                               |
| IP Reassignment Risk                | Riesgo asociado a una dirección pública que ha vuelto al pool de un proveedor.             |
| Delegation to Uncontrolled Provider | Delegación hacia un proveedor o cuenta que ya no controla la organización.                 |
| Wildcard Cloud Mapping              | Comportamientos de wildcard que pueden ocultar recursos huérfanos.                         |
| Stale Verification Records          | Registros de validación que permanecen después de retirar servicios.                       |
| Domain Shadowing                    | Abuso de subdominios legítimos por actores que consiguen modificar la infraestructura DNS. |
| DNS Record Ownership Mismatch       | Diferencias entre el responsable del dominio y el administrador del recurso externo.       |
| Provider Fingerprint Exposure       | Identificación de servicios cloud a partir de patrones de DNS.                             |

DNSGod debería tener un motor de fingerprints de proveedores. No basta con detectar un CNAME roto: debe correlacionar el destino, el proveedor, el estado del recurso y la posibilidad real de reclamarlo.

La detección no debe etiquetar automáticamente un destino inexistente como takeover confirmado. Debe distinguir `potential`, `verified` y `not vulnerable`.

OWASP y Microsoft documentan este problema y sus variantes con CNAME, A y NS, entre otros.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://cheatsheetseries.owasp.org&sz=32)

OWASP Cheat Sheet Series+1

# **VII. DNS Tunneling, Covert Channels & Information Leakage**

Otra familia muy interesante: DNS puede transportar metadatos, datos codificados y canales de comunicación que pasan desapercibidos en redes donde se permite la resolución.

| Técnica                             | Descripción                                                                                                             |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| DNS Tunneling                       | Transporte de información mediante consultas y respuestas DNS.                                                          |
| DNS Data Exfiltration               | Extracción de información a través de tráfico DNS.                                                                      |
| DNS-Based C2                        | Comunicación de command and control mediante DNS.                                                                       |
| DNS Beaconing                       | Consultas periódicas que funcionan como señales de comunicación con infraestructura externa.                            |
| DNS TXT Covert Channel              | Utilización de registros TXT como medio de intercambio de información.                                                  |
| DNS A Record Covert Channel         | Codificación de información en respuestas A.                                                                            |
| DNS AAAA Covert Channel             | Uso de respuestas IPv6 para transportar información codificada.                                                         |
| DNS CNAME Covert Channel            | Aprovechamiento de asociaciones CNAME como portadoras de información.                                                   |
| DNS NULL Record Abuse               | Investigación de usos anómalos o experimentales de tipos de registro.                                                   |
| DNS Label Encoding                  | Codificación de información dentro de etiquetas de nombres.                                                             |
| Base32 DNS Payload Patterns         | Detección de cadenas compatibles con codificación Base32.                                                               |
| Base64 DNS Payload Patterns         | Detección de cadenas compatibles con Base64.                                                                            |
| Hexadecimal DNS Encoding            | Transporte de datos codificados en hexadecimal.                                                                         |
| High-Entropy Subdomains             | Etiquetas con alta entropía que pueden representar datos codificados.                                                   |
| Long DNS Labels                     | Etiquetas anormalmente largas.                                                                                          |
| High Query Frequency                | Frecuencia de consultas superior al comportamiento esperado.                                                            |
| Randomized Subdomain Patterns       | Nombres aleatorios que pueden indicar canales automatizados.                                                            |
| DNS Exfiltration Through Delegation | Abuso de delegaciones para transportar información.                                                                     |
| DNS over HTTPS Abuse                | Uso de DoH para ocultar consultas a observadores de red.                                                                |
| DNS over TLS Abuse                  | Uso de DoT para reducir la visibilidad de consultas.                                                                    |
| DNS over QUIC Abuse                 | Utilización de DoQ como transporte cifrado de resolución.                                                               |
| DNS Resolver Bypass                 | Evitación de los resolvers corporativos autorizados.                                                                    |
| DNS Policy Evasion                  | Uso de canales DNS alternativos para evadir políticas de filtrado.                                                      |
| Domain Fronting Adjacent Patterns   | Correlación de DNS con técnicas de ocultación de infraestructura, sin confundirlas con un ataque DNS propiamente dicho. |
| DGA Detection                       | Detección de nombres generados algorítmicamente.                                                                        |
| Fast-Flux DNS                       | Rotación rápida de direcciones para ocultar infraestructura.                                                            |
| Double-Flux DNS                     | Rotación de direcciones y servidores de nombres.                                                                        |
| DNS Domain Generation Analysis      | Identificación de patrones estadísticos de nombres generados.                                                           |
| Low-and-Slow DNS Beaconing          | Comunicación DNS de baja frecuencia diseñada para parecer tráfico normal.                                               |
| NXDOMAIN Covert Patterns            | Patrones anormales de consultas a dominios inexistentes.                                                                |

MITRE ATT&CK clasifica el abuso de DNS para comunicaciones C2 como `T1071.004` y documenta indicadores conductuales útiles para detectar tunneling, como nombres largos, frecuencia anormal y consultas originadas por procesos inesperados.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://attack.mitre.org&sz=32)

MITRE ATT&CK®+1

## **Análisis estadístico que debería incluir DNSGod**

Para esta familia, no utilizaría exclusivamente firmas estáticas.

Implementaría:

- Entropy analysis de QNAME.
- Shannon entropy por etiqueta.
- Longitud media de los nombres.
- Ratio de caracteres alfanuméricos.
- Ratio de consultas NXDOMAIN.
- Frecuencia por dominio.
- Frecuencia por cliente.
- Número de subdominios únicos.
- Volumen de bytes por consulta.
- Relación entre solicitudes y respuestas.
- Distribución de tipos DNS.
- Periodicidad de las consultas.
- Detección de patrones Base32/Base64/hexadecimales.
- Identificación de clientes que no utilizan el resolver corporativo.
- Correlación con procesos y registros del endpoint cuando estén disponibles.

# **VIII. Multicast DNS (mDNS) Vulnerabilities & Security Assessment**

Subsistema especializado recomendado

Esta sección merece un motor independiente en DNSGod. mDNS no es simplemente DNS convencional ejecutándose en multicast: tiene reglas de funcionamiento, resolución local, anuncios y mecanismos de descubrimiento particulares.

Según RFC 6762, mDNS utiliza UDP 5353 y las direcciones multicast IPv4 `224.0.0.251` e IPv6 `FF02::FB`. El espacio `.local` tiene significado local al enlace de red.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

[\[Enterprise Switch\] How to rate limiting for Multicast DNS (MDNS) – Edgecore Help Center](https://images.openai.com/static-rsc-4/yctqkF1iX7wFwP5a3oHmEUgykcYqHg2SKKVxkw0WDkDbeexOTffMp7dg8HhxIAqFpoC40bB8JaL9etyz6PtDqgWCPmTYnQwCeHUHfsXE55_UKAiIvNOWIfmRcVyuB-n4Dptj6dR6AvUxN1o5AqI25gQmC2DYcxCMX8R4lDLDHTw?purpose=inline)

[support.edge-core.com](https://support.edge-core.com/hc/en-us/articles/50331288847257--Enterprise-Switch-How-to-rate-limiting-for-Multicast-DNS-MDNS?utm_source=chatgpt.com)

## **1. mDNS Vulnerabilities**

| Vulnerabilidad                            | Descripción                                                                                |
| ----------------------------------------- | ------------------------------------------------------------------------------------------ |
| mDNS Spoofing                             | Suplantación de anuncios o respuestas mDNS.                                                |
| mDNS Cache Poisoning                      | Introducción de información falsa en cachés mDNS.                                          |
| Rogue mDNS Responder                      | Dispositivo que anuncia respuestas o servicios no autorizados.                             |
| mDNS Name Squatting                       | Apropiación o disputa de nombres utilizados en la red local.                               |
| mDNS Name Collision Abuse                 | Aprovechamiento de conflictos de nombres entre dispositivos.                               |
| mDNS Hostname Impersonation               | Suplantación de la identidad de un dispositivo local.                                      |
| mDNS Service Impersonation                | Publicación de un servicio que imita a otro legítimo.                                      |
| mDNS Service Hijacking                    | Riesgo de desviar descubrimientos hacia un servicio controlado por terceros.               |
| mDNS Response Injection                   | Inyección de respuestas que pueden afectar a los participantes locales.                    |
| mDNS Announcement Spoofing                | Anuncios falsos de direcciones y servicios.                                                |
| mDNS Goodbye Spoofing                     | Manipulación de anuncios de retirada de registros.                                         |
| mDNS Cache Inconsistency                  | Diferencias entre información almacenada por los participantes.                            |
| mDNS TTL Manipulation                     | Alteración o abuso de duraciones de registros.                                             |
| mDNS Cache Staleness                      | Persistencia de registros antiguos.                                                        |
| mDNS Record Conflict                      | Inconsistencias entre anuncios de un mismo nombre.                                         |
| mDNS Hostname Disclosure                  | Exposición de nombres de dispositivos de la red.                                           |
| mDNS Device Discovery Exposure            | Divulgación de dispositivos presentes.                                                     |
| mDNS Service Discovery Exposure           | Exposición de servicios locales anunciados.                                                |
| mDNS Metadata Leakage                     | Divulgación de modelos, características y metadatos.                                       |
| mDNS Privacy Leakage                      | Exposición de identidades, intereses y servicios utilizados.                               |
| mDNS Cross-VLAN Leakage                   | Exposición de información entre segmentos por reflectores o proxies mal configurados.      |
| mDNS Reflection/Repeater Misconfiguration | Reenvío de multicast entre interfaces no previstas.                                        |
| mDNS Multicast Flooding                   | Tráfico multicast excesivo que afecta a la disponibilidad.                                 |
| mDNS Query Flooding                       | Consultas repetitivas que consumen recursos.                                               |
| mDNS Announcement Flooding                | Exceso de anuncios de servicios.                                                           |
| mDNS Parser Vulnerability                 | Errores de implementación al procesar mensajes multicast.                                  |
| mDNS IPv4/IPv6 Inconsistency              | Comportamientos diferentes entre las implementaciones IPv4 e IPv6.                         |
| mDNS Source Validation Failure            | Validación inadecuada del origen de las respuestas.                                        |
| mDNS Hop-Limit Validation Failure         | Aceptación incorrecta de paquetes cuyo TTL o Hop Limit no cumple los requisitos esperados. |
| mDNS Multicast Scope Leakage              | Propagación de descubrimientos fuera de su ámbito previsto.                                |
| mDNS Forwarding Misconfiguration          | Reenvío de mDNS hacia interfaces o redes no autorizadas.                                   |
| mDNS Disabled Segmentation                | Ausencia de controles entre redes de invitados, usuarios e IoT.                            |
| mDNS Responder Information Disclosure     | Exposición innecesaria de detalles mediante respuestas.                                    |

Una distinción importante: mDNS está diseñado para funcionar dentro de un enlace local y dispone de controles de origen y alcance. DNSGod debe comprobar si las implementaciones respetan esos controles; no debería clasificar automáticamente cualquier respuesta multicast como vulnerable.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

## **2. DNS-SD (DNS-Based Service Discovery)**

DNS-SD permite descubrir servicios a través de registros DNS, generalmente combinando PTR, SRV y TXT.

[mDNS in action with the home automation Matter protocol | by Paul Otto | Medium](https://images.openai.com/static-rsc-4/yoLwGM7JEBemq5NVi7LYc_Q51NGpAbP0TRvtGn7eP-PxnSWc2ZGTXehZacFt3Z5sA0qqeUmGpZRum5mhICi-_ja0awFWORYdKthomUySsyt1xcv0v80lAfXC_By5lm3tA0utb8VEwOipF0Y18a4vzXPT6cDSvzfiCWxoUJK_UYk?purpose=inline)

[medium.com](https://medium.com/%40potto_94870/mdns-in-action-with-the-home-automation-matter-protocol-ae38359ec59b?utm_source=chatgpt.com)

| Hallazgo                       | Descripción                                                 |
| ------------------------------ | ----------------------------------------------------------- |
| DNS-SD Enumeration             | Descubrimiento de servicios anunciados.                     |
| DNS-SD Service Disclosure      | Exposición de servicios internos.                           |
| DNS-SD Instance Disclosure     | Exposición de nombres de instancias.                        |
| DNS-SD TXT Information Leakage | Divulgación de configuraciones mediante TXT.                |
| DNS-SD SRV Target Exposure     | Descubrimiento de hosts y puertos.                          |
| DNS-SD Service Impersonation   | Anuncio de servicios que imitan instancias legítimas.       |
| DNS-SD Registration Abuse      | Uso indebido de anuncios y registros de servicios.          |
| DNS-SD Service Type Exposure   | Revelación de tipos de servicios presentes.                 |
| DNS-SD Domain Enumeration      | Descubrimiento de dominios de browsing y registro.          |
| DNS-SD Privacy Leakage         | Exposición de identidades y preferencias de descubrimiento. |
| DNS-SD TXT Parsing Issues      | Problemas de interpretación de parámetros TXT.              |
| DNS-SD Conflicting Instances   | Conflictos entre instancias de servicios.                   |
| DNS-SD Stale Advertisements    | Anuncios de servicios que ya no existen.                    |
| DNS-SD Excessive Disclosure    | Publicación de información técnica innecesaria.             |

RFC 6763 documenta el modelo DNS-SD y RFC 8882 estudia específicamente las implicaciones de privacidad y seguridad de DNS-SD sobre mDNS.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

## **3. Servicios que DNSGod debería descubrir**

No todos son vulnerabilidades: constituyen objetivos de enumeración de superficie local.

| Tipo de servicio        | Qué puede revelar                             |
| ----------------------- | --------------------------------------------- |
| `_http._tcp`            | Servidores HTTP locales.                      |
| `_https._tcp`           | Servicios HTTPS.                              |
| `_ssh._tcp`             | Hosts que anuncian SSH.                       |
| `_sftp-ssh._tcp`        | Servicios SFTP sobre SSH.                     |
| `_ipp._tcp`             | Impresoras IPP.                               |
| `_ipps._tcp`            | Impresión IPP cifrada.                        |
| `_printer._tcp`         | Servicios de impresión.                       |
| `_pdl-datastream._tcp`  | Servicios relacionados con impresión.         |
| `_airplay._tcp`         | Dispositivos con AirPlay.                     |
| `_raop._tcp`            | Servicios de audio AirPlay.                   |
| `_googlecast._tcp`      | Dispositivos Google Cast.                     |
| `_workstation._tcp`     | Anuncios de estaciones de trabajo.            |
| `_smb._tcp`             | Servicios SMB anunciados.                     |
| `_device-info._tcp`     | Información de dispositivos.                  |
| `_companion-link._tcp`  | Servicios de comunicación entre dispositivos. |
| `_homekit._tcp`         | Servicios HomeKit.                            |
| `_hap._tcp`             | Servicios HomeKit Accessory Protocol.         |
| `_matter._tcp`          | Servicios relacionados con Matter.            |
| `_spotify-connect._tcp` | Servicios Spotify Connect.                    |
| `_airdrop._tcp`         | Servicios relacionados con AirDrop.           |
| `_sleep-proxy._udp`     | Servicios de Sleep Proxy.                     |
| `_dns-sd._udp`          | Funciones de descubrimiento DNS-SD.           |

DNSGod debería mantener un catálogo versionado de tipos de servicio y su descripción; no tratar cada servicio descubierto como automáticamente explotable.

## **4. mDNS Enumeration Techniques**

| Técnica                            | Descripción                                                |
| ---------------------------------- | ---------------------------------------------------------- |
| mDNS Host Discovery                | Descubrimiento de nombres de dispositivos.                 |
| mDNS IPv4 Discovery                | Identificación de direcciones IPv4.                        |
| mDNS IPv6 Discovery                | Identificación de direcciones IPv6.                        |
| `.local` Enumeration               | Investigación de nombres locales.                          |
| Reverse mDNS Enumeration           | Búsqueda de asociaciones de direcciones locales y nombres. |
| Service Type Enumeration           | Inventario de tipos de servicios.                          |
| Service Instance Enumeration       | Inventario de instancias de servicios.                     |
| PTR Record Enumeration             | Descubrimiento de servicios a través de PTR.               |
| SRV Record Enumeration             | Descubrimiento de destinos y puertos.                      |
| TXT Record Enumeration             | Identificación de parámetros adicionales publicados.       |
| Service Metadata Extraction        | Extracción de metadatos de servicios.                      |
| Multicast Announcement Analysis    | Análisis de anuncios periódicos.                           |
| Passive mDNS Monitoring            | Observación pasiva del tráfico multicast.                  |
| mDNS Cache Inspection              | Análisis de registros almacenados por el sistema local.    |
| IPv4/IPv6 Correlation              | Relación de identidades entre ambas familias IP.           |
| mDNS Conflict Detection            | Detección de conflictos de nombres.                        |
| mDNS Network Segmentation Analysis | Evaluación de los límites entre redes.                     |
| mDNS Service Change Tracking       | Identificación de servicios que aparecen o desaparecen.    |

## **5. mDNS Configuration Assessment**

DNSGod también debería revisar:

- mDNS habilitado innecesariamente en servidores.
- mDNS disponible en redes Wi-Fi de invitados.
- Anuncios de servicios sensibles en redes compartidas.
- Reflectores mDNS que conectan VLAN que deberían permanecer aisladas.
- Avahi configurado para escuchar en interfaces innecesarias.
- Servicios Bonjour anunciados accidentalmente.
- Interfaces de red no previstas participando en descubrimiento.
- Diferencias de comportamiento entre interfaces Ethernet y Wi-Fi.
- Servicios locales publicados sin autenticación propia.
- TXT con información que no debería ser pública dentro de la LAN.
- Nombres de host predecibles.
- Conflictos entre DNS unicast y `.local`.
- Aceptación incorrecta de anuncios de origen remoto.
- Falta de controles sobre dispositivos desconocidos.

**Una consideración importante:** no existe una transferencia AXFR convencional de una zona mDNS; RFC 6762 indica expresamente que las transferencias de zona no son posibles para estas zonas. Por tanto, el descubrimiento debe basarse en mecanismos multicast y análisis de los servicios anunciados.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

# **IX. DNS Resolver & Recursive Server Security**

Esta categoría evalúa la infraestructura responsable de resolver consultas y almacenar resultados en caché.

| Hallazgo / técnica                | Descripción                                                                                  |
| --------------------------------- | -------------------------------------------------------------------------------------------- |
| Open Recursive Resolver           | Resolver recursivo accesible desde redes no autorizadas.                                     |
| Unauthorized Recursion            | Recursión disponible para clientes que no deberían utilizarla.                               |
| Cache Snooping                    | Inferencia sobre consultas realizadas anteriormente a partir del comportamiento de la caché. |
| Cache Harvesting                  | Obtención de información sobre nombres consultados y estado de caché.                        |
| Cache Side-Channel                | Inferencia de actividad a través de diferencias temporales o de respuesta.                   |
| Shared Cache Leakage              | Exposición de información entre usuarios que comparten una caché.                            |
| Cache Isolation Failure           | Separación insuficiente de usuarios, tenants o redes.                                        |
| Cache Poisonability               | Evaluación de las protecciones contra poisoning.                                             |
| Cache Lifetime Weakness           | TTL y duración de caché inadecuados.                                                         |
| Negative Caching Misconfiguration | Manejo incorrecto de NXDOMAIN y otras respuestas negativas.                                  |
| Serve-Stale Misconfiguration      | Política inadecuada para servir respuestas expiradas.                                        |
| QNAME Minimization Disabled       | Ausencia de minimización de nombres consultados hacia servidores superiores.                 |
| QNAME Privacy Leakage             | Divulgación innecesaria de nombres completos.                                                |
| ECS Privacy Leakage               | Divulgación de información de subred mediante EDNS Client Subnet.                            |
| DNS Cookie Misconfiguration       | Falta o uso incorrecto de mecanismos DNS Cookies.                                            |
| Resolver Fingerprinting           | Identificación de implementación y comportamiento de un resolver.                            |
| Resolver Policy Bypass            | Evitación de controles aplicados por el resolver corporativo.                                |
| Upstream Resolver Exposure        | Divulgación de servidores DNS superiores.                                                    |
| Forwarder Misconfiguration        | Configuración insegura de reenviadores.                                                      |
| Forwarding Loop                   | Dependencia circular entre forwarders.                                                       |
| DNSSEC Validation Bypass          | Fallo en la aplicación de políticas de validación.                                           |
| Resolver Failover Weakness        | Conmutación de respaldo incorrecta o insuficientemente protegida.                            |
| Resolver ACL Failure              | Controles de acceso inadecuados.                                                             |
| Excessive Upstream Queries        | Consultas ascendentes excesivas o anómalas.                                                  |
| Query Coalescing Abuse            | Uso abusivo o defectos en la agregación de consultas equivalentes.                           |
| Resolver Rate Limiting Failure    | Límites insuficientes de solicitudes.                                                        |
| Uncontrolled Outbound DNS         | Equipos capaces de consultar resolvers externos sin controles.                               |

# **X. DNS Transport, EDNS & Modern DNS Protocols**

DNSGod no debería limitarse a UDP/53. Debería tener un módulo que evalúe los diferentes mecanismos de transporte y extensión del protocolo.

[EP24: Jenis-Jenis DNS Queries - by Syafiyullah Yahya](https://images.openai.com/static-rsc-4/RewRpC6A3tBeruEFuZyGu4siLmjZZpvZhvzvsXtXQ1v_keLkhFt2q9adlOeQEaK-Fqve7gf1rEYRNih5u-zJ68bGEtNwR1gOsvXXsgO9ej1-X8MF0c1_MIL_rdxLPHHq9fPje-IBAII1f0BlH8oDrcldk6rd3ZOCEg70L4YCGD4?purpose=inline)

[notainfra.com](https://www.notainfra.com/p/ep24-jenis-jenis-dns-queries?utm_source=chatgpt.com)

## **1. UDP y TCP DNS**

| Hallazgo                         | Descripción                                                              |
| -------------------------------- | ------------------------------------------------------------------------ |
| DNS UDP Exposure                 | Servicio DNS UDP accesible donde no debería.                             |
| DNS TCP Exposure                 | Servicio TCP DNS accesible desde redes no autorizadas.                   |
| TCP Fallback Failure             | Incapacidad de continuar por TCP cuando una respuesta UDP está truncada. |
| UDP Truncation Mishandling       | Manejo incorrecto del bit TC.                                            |
| UDP Fragmentation                | Dependencia de respuestas UDP fragmentadas.                              |
| DNS Fragment Injection           | Riesgos de inyección relacionados con paquetes fragmentados.             |
| DNS Fragment Reassembly Problems | Errores de reconstrucción de datagramas fragmentados.                    |
| TCP Connection Reuse Issues      | Problemas con conexiones TCP DNS persistentes.                           |
| DNS-over-TCP Framing Bugs        | Errores en el encuadre de mensajes TCP.                                  |
| TCP Head-of-Line Blocking        | Problemas de rendimiento por bloqueo en conexiones TCP.                  |
| TCP Session Exhaustion           | Agotamiento de estados de conexión.                                      |
| Inconsistent Transport Policy    | Diferencias entre lo permitido por UDP y TCP.                            |
| IPv6 DNS Transport Exposure      | Exposición no prevista de servicios DNS sobre IPv6.                      |
| IPv4/IPv6 Policy Asymmetry       | Políticas de red inconsistentes entre IPv4 e IPv6.                       |

## **2. EDNS(0)**

| Hallazgo                          | Descripción                                                         |
| --------------------------------- | ------------------------------------------------------------------- |
| EDNS Unsupported                  | Ausencia de soporte cuando es necesario para el entorno.            |
| EDNS Parsing Failure              | Errores durante el análisis de opciones EDNS.                       |
| EDNS Buffer Size Misconfiguration | Tamaño UDP anunciado inadecuado.                                    |
| EDNS Oversized Response           | Respuestas grandes que incrementan problemas de fragmentación.      |
| EDNS Option Leakage               | Exposición de información a través de opciones EDNS.                |
| ECS Privacy Exposure              | Exposición de información de ubicación o subred mediante ECS.       |
| EDNS Cookie Misconfiguration      | Configuración incorrecta de cookies DNS.                            |
| EDNS Padding Misconfiguration     | Padding incorrecto o insuficiente para los objetivos de privacidad. |
| Unknown EDNS Option Handling      | Procesamiento inadecuado de opciones desconocidas.                  |
| EDNS Version Handling             | Manejo incorrecto de versiones EDNS.                                |
| EDNS Downgrade Behavior           | Inconsistencias al negociar o procesar extensiones.                 |

## **3. DNS over HTTPS (DoH)**

| Hallazgo                         | Descripción                                                         |
| -------------------------------- | ------------------------------------------------------------------- |
| DoH Endpoint Discovery           | Identificación de endpoints DoH.                                    |
| DoH TLS Validation Failure       | Validación incorrecta del certificado TLS.                          |
| DoH Endpoint Misconfiguration    | Configuración deficiente del servicio.                              |
| DoH Resolver Identity Disclosure | Revelación del proveedor utilizado.                                 |
| DoH Policy Bypass                | Evitación del filtrado DNS tradicional mediante resoluciones HTTPS. |
| DoH Split-Horizon Inconsistency  | Diferencias en resolución de redes internas y externas.             |
| DoH Endpoint Availability        | Problemas de disponibilidad del servicio.                           |
| DoH Logging Exposure             | Retención o exposición inadecuada de consultas.                     |
| DoH HTTP Header Leakage          | Divulgación de información mediante metadatos HTTP.                 |
| DoH Content-Type Handling        | Errores al manejar los formatos de consulta y respuesta.            |

## **4. DNS over TLS (DoT)**

| Hallazgo                           | Descripción                                           |
| ---------------------------------- | ----------------------------------------------------- |
| DoT Certificate Validation Failure | Validación inadecuada de certificados.                |
| DoT Certificate Expiration         | Certificados expirados.                               |
| DoT Hostname Mismatch              | Diferencia entre el nombre esperado y el certificado. |
| DoT Downgrade Exposure             | Posibilidad de recurrir a transporte no cifrado.      |
| DoT Endpoint Misconfiguration      | Endpoint mal configurado.                             |
| DoT Server Identity Disclosure     | Revelación de la identidad del resolver.              |
| DoT Logging Privacy Exposure       | Exposición de registros de consultas.                 |
| DoT Unrestricted Access            | Acceso al servicio sin controles apropiados.          |

## **5. DNS over QUIC (DoQ)**

| Hallazgo                           | Descripción                                           |
| ---------------------------------- | ----------------------------------------------------- |
| DoQ Endpoint Discovery             | Descubrimiento de servicios DoQ.                      |
| DoQ Certificate Validation Failure | Fallos de validación TLS dentro del transporte QUIC.  |
| DoQ Connection Handling            | Problemas al procesar conexiones.                     |
| DoQ Stream Isolation               | Errores relacionados con el aislamiento de streams.   |
| DoQ Downgrade Exposure             | Dependencia accidental de transportes menos seguros.  |
| DoQ Availability Problems          | Problemas de disponibilidad y gestión de conexiones.  |
| DoQ Resolver Policy Bypass         | Evitación de políticas mediante un resolver externo.  |
| DoQ Implementation Vulnerabilities | Errores específicos de bibliotecas o servidores QUIC. |

La fragmentación merece una categoría propia. RFC 9715, publicado en enero de 2025, documenta medidas para evitar la fragmentación IP en DNS sobre UDP y favorecer TCP cuando sea necesario.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

# **XI. DNS Enumeration & Reconnaissance Techniques**

Esta sería una de las partes más grandes de DNSGod. No debe limitarse a buscar subdominios: debería construir un inventario relacional de toda la infraestructura DNS visible.

[Attack Surface Discovery - Netlas Use Cases](https://images.openai.com/static-rsc-4/ah26uM1UzGkMdP20RRs73tRclPbLRmJ0HD-MFBiUQtlZgF3yCvQRYoH_uBbt8w5I9lRFRhjYxDTim9Sc7vDWUPHhonNorolYwIKQJa-sdyrjDyZdA2O078NWWRiINKVAWov-ihpZ5k2yJfPqo15i5Mh76QFtiZBSVbFUoqTZRSA?purpose=inline)

[netlas.io](https://netlas.io/use-cases/attack_surface_discovery/?utm_source=chatgpt.com)

## **1. Passive DNS Enumeration**

Técnicas que recopilan información sin realizar pruebas activas directamente contra la infraestructura objetivo.

| Técnica                              | Descripción                                                              |
| ------------------------------------ | ------------------------------------------------------------------------ |
| Passive DNS Lookup                   | Consulta de bases históricas y observaciones DNS.                        |
| Historical DNS Analysis              | Identificación de registros utilizados anteriormente.                    |
| Historical A Enumeration             | Recuperación de direcciones IPv4 históricas.                             |
| Historical AAAA Enumeration          | Recuperación de direcciones IPv6 históricas.                             |
| Historical NS Enumeration            | Descubrimiento de antiguos nameservers.                                  |
| Historical MX Enumeration            | Identificación de servidores de correo anteriores.                       |
| Historical CNAME Analysis            | Reconstrucción de antiguas dependencias de alias.                        |
| Certificate Transparency Enumeration | Descubrimiento de nombres mediante certificados públicos.                |
| CT Log Correlation                   | Correlación de dominios y subdominios en registros CT.                   |
| SAN Enumeration                      | Extracción de nombres presentes en extensiones Subject Alternative Name. |
| Common Name Enumeration              | Identificación de nombres mediante Common Name de certificados.          |
| WHOIS Lookup                         | Obtención de información de registro del dominio cuando está disponible. |
| RDAP Lookup                          | Recuperación de información registral mediante RDAP.                     |
| DNS Search Engine Discovery          | Descubrimiento de infraestructura mediante motores de búsqueda.          |
| Public Dataset Correlation           | Correlación con conjuntos de datos públicos.                             |
| OSINT Domain Discovery               | Identificación de dominios relacionados con una organización.            |
| Public Repository Enumeration        | Búsqueda de nombres DNS publicados en repositorios.                      |
| GitHub DNS Discovery                 | Descubrimiento de dominios y endpoints en repositorios públicos.         |
| Web Archive Correlation              | Identificación de dominios usados históricamente en sitios web.          |
| Search Engine Dorking                | Localización de información pública indexada.                            |
| Public TXT Intelligence              | Extracción de información de TXT públicos.                               |
| Public SPF Intelligence              | Descubrimiento de relaciones entre dominios mediante SPF.                |
| Public DKIM Enumeration              | Identificación de selectores y claves públicas DKIM conocidos.           |
| Public SRV Discovery                 | Identificación de servicios publicados mediante SRV.                     |
| Public DNSSEC Intelligence           | Inventario de claves, firmas y delegaciones DNSSEC.                      |
| ASN Correlation                      | Correlación de direcciones obtenidas con sistemas autónomos.             |
| BGP Prefix Correlation               | Relación entre infraestructura DNS y prefijos de red.                    |
| RIR Data Correlation                 | Identificación de propietarios registrales de bloques IP.                |
| Cloud Provider Correlation           | Identificación de proveedores de infraestructura.                        |
| Third-Party Dependency Mapping       | Identificación de dependencias DNS externas.                             |

## **2. Active DNS Enumeration**

Consultas directas al DNS para descubrir información publicada.

| Técnica                  | Descripción                                                                    |
| ------------------------ | ------------------------------------------------------------------------------ |
| A Record Enumeration     | Identificación de direcciones IPv4.                                            |
| AAAA Record Enumeration  | Identificación de direcciones IPv6.                                            |
| CNAME Enumeration        | Identificación de alias y destinos canónicos.                                  |
| NS Enumeration           | Identificación de servidores autoritativos.                                    |
| SOA Enumeration          | Obtención de metadatos de la zona.                                             |
| MX Enumeration           | Descubrimiento de infraestructura de correo.                                   |
| TXT Enumeration          | Obtención de información textual publicada.                                    |
| PTR Enumeration          | Resolución inversa de direcciones.                                             |
| SRV Enumeration          | Identificación de servicios y destinos.                                        |
| CAA Enumeration          | Identificación de políticas de autoridades certificadoras.                     |
| DNSKEY Enumeration       | Inventario de claves DNSSEC.                                                   |
| DS Enumeration           | Descubrimiento de delegaciones criptográficas.                                 |
| RRSIG Enumeration        | Inventario de firmas DNSSEC.                                                   |
| NSEC Enumeration         | Observación de registros de inexistencia.                                      |
| NSEC3 Enumeration        | Identificación de parámetros y registros NSEC3.                                |
| TLSA Enumeration         | Descubrimiento de asociaciones DANE.                                           |
| SSHFP Enumeration        | Identificación de huellas SSH publicadas.                                      |
| NAPTR Enumeration        | Investigación de traducción de nombres y servicios.                            |
| HTTPS Record Enumeration | Inventario de registros HTTPS.                                                 |
| SVCB Enumeration         | Inventario de Service Binding.                                                 |
| DNAME Enumeration        | Descubrimiento de delegaciones y alias de subárbol.                            |
| LOC Enumeration          | Descubrimiento de información geográfica publicada.                            |
| CERT Enumeration         | Inventario de certificados publicados mediante DNS.                            |
| HINFO Enumeration        | Identificación de metadatos de hosts.                                          |
| ANY Behavior Analysis    | Estudio del comportamiento de respuestas ANY.                                  |
| CHAOS Class Enumeration  | Análisis de respuestas de la clase CHAOS.                                      |
| Reverse IPv4 Enumeration | Identificación de registros PTR en rangos IPv4 autorizados.                    |
| Reverse IPv6 Enumeration | Investigación de registros PTR de bloques IPv6 autorizados.                    |
| Wildcard DNS Detection   | Determinación de si la zona responde a nombres inexistentes mediante wildcard. |
| DNS Record Consistency   | Comparación de respuestas entre registros relacionados.                        |

## **3. Subdomain Enumeration**

Aquí es donde DNSGod puede tener una cantidad enorme de módulos independientes.

| Técnica                                | Descripción                                                           |
| -------------------------------------- | --------------------------------------------------------------------- |
| Passive Subdomain Discovery            | Descubrimiento pasivo de subdominios.                                 |
| Active Subdomain Discovery             | Descubrimiento mediante consultas DNS.                                |
| Dictionary-Based Enumeration           | Uso de diccionarios para identificar nombres conocidos.               |
| Recursive Subdomain Enumeration        | Enumeración de niveles adicionales de subdominios encontrados.        |
| Multi-Level Enumeration                | Investigación de nombres con múltiples etiquetas.                     |
| Permutation Generation                 | Generación de variaciones de nombres existentes.                      |
| Mutation-Based Enumeration             | Alteración de nombres mediante patrones y reglas.                     |
| Prefix Enumeration                     | Investigación de prefijos comunes.                                    |
| Suffix Enumeration                     | Investigación de sufijos comunes.                                     |
| Environment Enumeration                | Identificación de nombres relacionados con dev, staging, prod y test. |
| Technology-Based Enumeration           | Inferencia de infraestructura mediante convenciones de nombres.       |
| Organization-Based Wordlists           | Diccionarios derivados de nombres de la organización.                 |
| Brand-Based Enumeration                | Investigación de nombres relacionados con marcas.                     |
| Department Enumeration                 | Identificación de nombres asociados a departamentos.                  |
| Geographic Enumeration                 | Investigación de nombres asociados a regiones o sedes.                |
| Numeric Pattern Enumeration            | Identificación de convenciones numéricas.                             |
| Sequential Host Enumeration            | Análisis de patrones secuenciales.                                    |
| API Subdomain Discovery                | Identificación de subdominios relacionados con APIs.                  |
| Authentication Subdomain Discovery     | Identificación de infraestructura de autenticación.                   |
| Infrastructure Subdomain Discovery     | Descubrimiento de servicios de infraestructura.                       |
| Administrative Subdomain Discovery     | Identificación de nombres potencialmente administrativos.             |
| Development Subdomain Discovery        | Identificación de entornos de desarrollo.                             |
| Legacy Subdomain Discovery             | Descubrimiento de subdominios antiguos.                               |
| Forgotten Subdomain Discovery          | Identificación de nombres aparentemente abandonados.                  |
| Wildcard-Aware Enumeration             | Enumeración que tiene en cuenta respuestas wildcard.                  |
| Cross-Source Subdomain Correlation     | Correlación de nombres encontrados en diferentes fuentes.             |
| Subdomain Deduplication                | Eliminación de nombres duplicados.                                    |
| Subdomain Relationship Graph           | Construcción de relaciones entre nombres.                             |
| Subdomain Change Tracking              | Identificación de cambios entre auditorías.                           |
| Subdomain Takeover Candidate Discovery | Identificación de posibles candidatos a takeover.                     |

## **4. DNS Brute Force & Advanced Discovery**

| Técnica                        | Descripción                                                          |
| ------------------------------ | -------------------------------------------------------------------- |
| DNS Brute Force                | Evaluación de nombres candidatos mediante consultas DNS autorizadas. |
| Adaptive Wordlist Enumeration  | Ajuste de diccionarios según resultados previos.                     |
| Smart Wordlist Generation      | Generación de diccionarios basados en convenciones observadas.       |
| Context-Aware Enumeration      | Enumeración condicionada por información contextual.                 |
| Pattern-Based Enumeration      | Descubrimiento mediante patrones de nombres.                         |
| Permutation Engine             | Motor especializado de permutaciones.                                |
| Mutation Engine                | Motor de mutaciones de nombres.                                      |
| Recursive Expansion            | Expansión de subdominios descubiertos.                               |
| Wildcard Filtering             | Eliminación de falsos positivos derivados de DNS wildcard.           |
| NXDOMAIN Filtering             | Gestión de respuestas negativas.                                     |
| False Positive Reduction       | Reducción de candidatos incorrectos.                                 |
| CNAME Resolution Correlation   | Correlación de resultados después de resolver CNAME.                 |
| Resolver Diversity Analysis    | Comparación utilizando diferentes resolvers autorizados.             |
| Multi-Resolver Enumeration     | Repetición controlada desde diferentes resolvers.                    |
| Geographical DNS Comparison    | Comparación de respuestas desde diferentes regiones disponibles.     |
| Split-Horizon Detection        | Identificación de vistas DNS diferentes según ubicación o red.       |
| DNS Response Differential      | Comparación detallada de respuestas entre consultas.                 |
| TTL-Based Change Detection     | Identificación de cambios mediante diferencias de TTL.               |
| DNS Record Versioning          | Conservación de estados históricos de registros.                     |
| Enumeration Confidence Scoring | Asignación de confianza a los resultados encontrados.                |

## **5. Zone Enumeration & Delegation Analysis**

| Técnica                        | Descripción                                                    |
| ------------------------------ | -------------------------------------------------------------- |
| Zone Transfer Assessment       | Evaluación controlada de posibilidad de transferencia de zona. |
| AXFR Assessment                | Comprobación de políticas de transferencia completa.           |
| IXFR Assessment                | Evaluación de transferencias incrementales.                    |
| Zone Boundary Discovery        | Identificación de límites entre zonas.                         |
| Delegation Tree Enumeration    | Reconstrucción del árbol de delegaciones.                      |
| Child Zone Discovery           | Identificación de zonas hijas.                                 |
| Parent Zone Analysis           | Análisis de información disponible en la zona padre.           |
| NS Dependency Mapping          | Identificación de dependencias entre nameservers.              |
| Glue Record Analysis           | Inspección de registros glue.                                  |
| Lame Delegation Detection      | Identificación de delegaciones incorrectas.                    |
| Circular Delegation Detection  | Detección de dependencias cíclicas.                            |
| SOA Serial Comparison          | Comparación de seriales entre servidores.                      |
| Authority Consistency Analysis | Comprobación de coherencia autoritativa.                       |
| DNSSEC Chain Enumeration       | Construcción de la cadena de confianza DNSSEC.                 |
| NSEC Zone Walking              | Análisis de exposición de nombres mediante NSEC.               |
| NSEC3 Zone Analysis            | Análisis de pruebas NSEC3.                                     |
| Zone Drift Detection           | Identificación de cambios no sincronizados.                    |
| Authoritative Server Discovery | Identificación de servidores autoritativos.                    |

## **6. Reverse DNS & Network Enumeration**

| Técnica                         | Descripción                                                  |
| ------------------------------- | ------------------------------------------------------------ |
| PTR Discovery                   | Identificación de nombres mediante PTR.                      |
| IPv4 Reverse Mapping            | Investigación de `in-addr.arpa`.                             |
| IPv6 Reverse Mapping            | Investigación de `ip6.arpa`.                                 |
| Reverse Zone Discovery          | Identificación de zonas inversas.                            |
| Reverse DNS Brute Force         | Evaluación de nombres inversos dentro de rangos autorizados. |
| PTR/A Consistency               | Comparación entre registros directos e inversos.             |
| PTR/AAAA Consistency            | Correlación de IPv6 y nombres.                               |
| Network Naming Pattern Analysis | Identificación de convenciones de nomenclatura.              |
| Hostname-to-ASN Mapping         | Correlación de nombres, direcciones y ASN.                   |
| IP-to-Domain Mapping            | Asociación de direcciones IP con dominios conocidos.         |
| Shared IP Domain Discovery      | Identificación de dominios asociados a una misma dirección.  |
| CDN Detection                   | Detección de infraestructura CDN.                            |
| Cloud Infrastructure Mapping    | Mapeo de infraestructura cloud.                              |
| Reverse DNS Historical Analysis | Correlación de nombres inversos históricos.                  |

# **XII. Advanced DNS Intelligence & Correlation**

Aquí introduciría algo diferencial: que DNSGod no solo enumere registros, sino que comprenda las relaciones entre ellos.

[Attack Surface Discovery Tool - Netlas](https://images.openai.com/static-rsc-4/1rfDvoVAIhTyQxOGIOMKXKz43865DohaftFsCsqWsCEUhViNdLeYEoL74vri5GK2eCAUq_k1kWm0CQJWefqmEPeu73dVVVITNFzzGtKaD8XFe49v6piJp_mn1-iSJB_smVSWEAyyIV6uRTc7zTotQHpTu4vWY7Gtq9cQWXVxTfI?purpose=inline)

[netlas.io](https://netlas.io/features/discovery/?utm_source=chatgpt.com)

| Técnica                               | Descripción                                                           |
| ------------------------------------- | --------------------------------------------------------------------- |
| Domain Relationship Graph             | Representación de relaciones entre dominios.                          |
| DNS Infrastructure Graph              | Mapa de servidores, registros, dominios y direcciones.                |
| CNAME Dependency Graph                | Reconstrucción de cadenas y dependencias CNAME.                       |
| NS Dependency Graph                   | Reconstrucción de dependencias entre NS.                              |
| MX Infrastructure Graph               | Relación entre dominios y proveedores de correo.                      |
| ASN Relationship Graph                | Agrupación de infraestructura por ASN.                                |
| Certificate-to-DNS Correlation        | Correlación entre certificados y registros DNS.                       |
| CT-to-Subdomain Correlation           | Relación entre nombres DNS y certificados públicos.                   |
| DNS-to-HTTP Correlation               | Correlación con hosts HTTP cuando el alcance lo permite.              |
| DNS-to-TLS Correlation                | Identificación de relaciones entre nombres y endpoints TLS.           |
| DNS-to-Cloud Correlation              | Relación con infraestructura cloud.                                   |
| DNS-to-CDN Correlation                | Identificación de dependencias CDN.                                   |
| Domain Ownership Clustering           | Agrupación de dominios potencialmente relacionados.                   |
| Infrastructure Fingerprinting         | Identificación de características de infraestructura.                 |
| DNS Provider Fingerprinting           | Identificación de proveedores de DNS.                                 |
| Resolver Fingerprinting               | Identificación de implementaciones recursivas.                        |
| Authoritative Server Fingerprinting   | Identificación de implementaciones autoritativas.                     |
| DNS Software Version Intelligence     | Correlación de respuestas con versiones conocidas.                    |
| Historical Infrastructure Diff        | Comparación de infraestructura entre periodos.                        |
| DNS Drift Detection                   | Detección de cambios imprevistos.                                     |
| Attack Surface Expansion              | Expansión del inventario mediante relaciones descubiertas.            |
| Hidden Infrastructure Correlation     | Identificación de sistemas relacionados indirectamente.               |
| Shared Hosting Correlation            | Identificación de dominios alojados conjuntamente.                    |
| Domain Lifecycle Analysis             | Análisis de creación, cambios, delegación y abandono.                 |
| DNS Ownership Anomaly Detection       | Detección de posibles inconsistencias en la propiedad administrativa. |
| Organizational Naming Analysis        | Identificación de patrones organizacionales.                          |
| Geographic Infrastructure Correlation | Correlación de infraestructura por regiones.                          |
| Provider Migration Detection          | Identificación de migraciones de proveedor.                           |
| DNS Data Provenance                   | Conservación del origen de cada dato recopilado.                      |

## **Análisis contextual avanzado**

DNSGod también debería considerar:

- Diferencias entre respuestas autoritativas y recursivas.
- Diferencias entre resolvers públicos y privados.
- Respuestas diferentes según ubicación.
- TTL diferentes entre servidores.
- Inconsistencia de SOA serial.
- Registros duplicados.
- Cambios inesperados de nameservers.
- Cambios inesperados de proveedores.
- Dependencias circulares.
- Servicios externos que ya no corresponden al inventario.
- Respuestas IPv4/IPv6 divergentes.
- Relaciones de dominios entre diferentes marcas.
- Cadenas largas de CNAME.
- Historial de infraestructura retirada.

# **XIII. IDN, Punycode & DNS Name Abuse**

Esta familia merece un módulo propio debido a que los nombres de dominio internacionales pueden producir confusión visual y problemas de interpretación.

| Técnica                          | Descripción                                                      |
| -------------------------------- | ---------------------------------------------------------------- |
| IDN Enumeration                  | Identificación de nombres internacionalizados.                   |
| Punycode Analysis                | Análisis de representaciones ASCII de dominios IDN.              |
| Homograph Domain Detection       | Identificación de nombres visualmente similares.                 |
| Unicode Confusable Detection     | Identificación de caracteres visualmente confundibles.           |
| Mixed-Script Domain Detection    | Identificación de nombres que mezclan sistemas de escritura.     |
| Unicode Normalization Analysis   | Análisis de normalización de caracteres.                         |
| IDNA Compatibility Analysis      | Evaluación de diferencias entre implementaciones IDNA.           |
| Punycode Encoding Edge Cases     | Investigación de casos límite de codificación.                   |
| Unicode Label Validation         | Validación de etiquetas internacionalizadas.                     |
| Homoglyph Detection              | Identificación de sustituciones de caracteres parecidos.         |
| Brand Impersonation Domains      | Descubrimiento de nombres que imitan marcas.                     |
| Typosquatting Discovery          | Identificación de dominios con errores ortográficos deliberados. |
| Bitsquatting Analysis            | Investigación de nombres generados mediante cambios de bits.     |
| Combosquatting Detection         | Identificación de marcas combinadas con palabras adicionales.    |
| TLD Impersonation                | Identificación de dominios engañosos por su terminación.         |
| Search-Suffix Confusion          | Problemas de resolución por sufijos de búsqueda.                 |
| DNS Label Boundary Analysis      | Análisis de separación y límites de etiquetas.                   |
| FQDN Normalization Inconsistency | Diferencias de normalización entre clientes y resolvers.         |

# **XIV. Protocolos relacionados que DNSGod debería contemplar**

No todos son técnicamente DNS, pero están muy relacionados con la resolución de nombres, el descubrimiento de infraestructura o la seguridad de redes. Los separaría en módulos complementarios para que DNSGod no pierda su especialización.

## **1. LLMNR — Link-Local Multicast Name Resolution**

Protocolo adyacente

LLMNR es un mecanismo de resolución local utilizado en algunos entornos, especialmente Windows.

| Vulnerabilidad / técnica      | Descripción                                       |
| ----------------------------- | ------------------------------------------------- |
| LLMNR Poisoning               | Suplantación de respuestas LLMNR.                 |
| Rogue LLMNR Responder         | Responder no autorizado en la red.                |
| LLMNR Name Spoofing           | Suplantación de nombres locales.                  |
| LLMNR Response Injection      | Inyección de respuestas de resolución.            |
| LLMNR Cache Manipulation      | Manipulación de información almacenada.           |
| LLMNR Broadcast Exposure      | Exposición de solicitudes de resolución.          |
| LLMNR Name Collision          | Conflictos entre nombres locales.                 |
| LLMNR Information Leakage     | Divulgación de información mediante consultas.    |
| LLMNR Downgrade Exposure      | Dependencia de resolución local cuando falla DNS. |
| LLMNR IPv4/IPv6 Inconsistency | Diferencias entre mecanismos de resolución.       |

## **2. NBT-NS — NetBIOS Name Service**

| Vulnerabilidad / técnica      | Descripción                                           |
| ----------------------------- | ----------------------------------------------------- |
| NBT-NS Poisoning              | Respuestas falsas para resolución de nombres NetBIOS. |
| Rogue NBNS Responder          | Servidor de respuestas NetBIOS no autorizado.         |
| NBNS Name Spoofing            | Suplantación de nombres NetBIOS.                      |
| NBNS Broadcast Enumeration    | Descubrimiento mediante solicitudes broadcast.        |
| NetBIOS Name Disclosure       | Exposición de nombres de dispositivos.                |
| NetBIOS Workstation Discovery | Identificación de estaciones de trabajo.              |
| NetBIOS Server Discovery      | Identificación de servidores.                         |
| NetBIOS Domain Enumeration    | Descubrimiento de nombres de dominio de red.          |
| NBNS Response Injection       | Respuestas manipuladas.                               |
| NetBIOS Name Conflict         | Conflictos de nombres.                                |

## **3. DHCP & DNS Integration**

DNSGod debería poder investigar cómo DHCP entrega y modifica información DNS.

| Técnica / hallazgo             | Descripción                                                  |
| ------------------------------ | ------------------------------------------------------------ |
| DHCP DNS Server Manipulation   | Entrega de resolvers DNS incorrectos mediante DHCP.          |
| DHCP Option 6 Analysis         | Inspección de los servidores DNS configurados.               |
| DHCP Option 15 Analysis        | Inspección del dominio DNS entregado a clientes.             |
| DHCP Option 119 Analysis       | Análisis de listas de sufijos de búsqueda.                   |
| DHCP Option 81 Analysis        | Análisis de actualizaciones dinámicas DNS mediante FQDN.     |
| DHCPv6 DNS Information Leakage | Exposición de configuración DNS por DHCPv6.                  |
| Rogue DHCP Server              | Servidor DHCP no autorizado que puede alterar resolvers.     |
| DHCP DNS Suffix Injection      | Introducción de sufijos DNS incorrectos.                     |
| DHCP Dynamic DNS Abuse         | Uso indebido de actualizaciones dinámicas.                   |
| DHCP/DDNS Ownership Conflict   | Conflictos de propiedad de registros dinámicos.              |
| Stale Dynamic DNS Records      | Registros antiguos que no se eliminan correctamente.         |
| DHCP DNS Registration Failure  | Problemas de sincronización entre DHCP y DNS.                |
| Insecure Dynamic Registration  | Registro dinámico sin controles de autenticación apropiados. |

## **4. DNS64 & NAT64**

| Técnica / hallazgo             | Descripción                                              |
| ------------------------------ | -------------------------------------------------------- |
| DNS64 Configuration Analysis   | Evaluación de configuraciones DNS64.                     |
| DNS64 Synthesis Inconsistency  | Diferencias en la síntesis de registros AAAA.            |
| DNS64 DNSSEC Interaction       | Evaluación de compatibilidad y validación DNSSEC.        |
| NAT64 Address Mapping Exposure | Exposición de direcciones traducidas.                    |
| NAT64 Resolver Dependency      | Dependencias entre resolvers y mecanismos de traducción. |
| IPv6 Translation Policy Bypass | Posibles diferencias de políticas entre IPv4 e IPv6.     |
| DNS64 Cache Inconsistency      | Diferencias entre entradas sintetizadas y originales.    |
| DNS64 Negative Answer Handling | Problemas al procesar respuestas negativas.              |

## **5. DNS Updates, TSIG & TKEY**

| Técnica / hallazgo             | Descripción                                          |
| ------------------------------ | ---------------------------------------------------- |
| Dynamic DNS Update Abuse       | Uso indebido de actualizaciones dinámicas.           |
| Unauthorized RFC 2136 Updates  | Actualizaciones sin autorización apropiada.          |
| TSIG Authentication Failure    | Fallos de autenticación TSIG.                        |
| TSIG Key Disclosure            | Exposición de claves TSIG.                           |
| TSIG Key Reuse                 | Reutilización inadecuada de claves.                  |
| TSIG Algorithm Weakness        | Uso de algoritmos inadecuados.                       |
| TSIG Time Validation Failure   | Problemas con la validación temporal de mensajes.    |
| TKEY Negotiation Issues        | Problemas durante la negociación de claves.          |
| GSS-TSIG Configuration Issues  | Configuración incorrecta de autenticación integrada. |
| Update Policy Misconfiguration | Políticas de actualización demasiado permisivas.     |

## **6. Otros estándares y tecnologías que merece conocer DNSGod**

| Tecnología            | Qué debería analizar                                   |
| --------------------- | ------------------------------------------------------ |
| DNSCrypt              | Transporte cifrado y configuración de resolvers.       |
| DNSSEC                | Autenticidad e integridad de registros.                |
| DNS64                 | Síntesis de respuestas IPv6.                           |
| DoH                   | Resolución DNS sobre HTTPS.                            |
| DoT                   | Resolución DNS sobre TLS.                              |
| DoQ                   | Resolución DNS sobre QUIC.                             |
| DNS-SD                | Descubrimiento de servicios.                           |
| mDNS                  | Resolución multicast local.                            |
| DHCP                  | Entrega de configuración de resolución.                |
| LLMNR                 | Resolución multicast de nombres locales.               |
| NBT-NS                | Resolución NetBIOS.                                    |
| TSIG                  | Autenticación de operaciones DNS.                      |
| TKEY                  | Negociación de claves DNS.                             |
| DANE                  | Asociaciones TLS almacenadas en DNS.                   |
| SVCB                  | Información de vinculación de servicios.               |
| HTTPS RR              | Configuración de servicios HTTPS publicada en DNS.     |
| EDNS Client Subnet    | Información de subred en consultas DNS.                |
| DNS Cookies           | Protección adicional frente a ciertas falsificaciones. |
| Response Policy Zones | Aplicación de políticas sobre respuestas DNS.          |
| Protective DNS        | Resolución con políticas de protección.                |

# **XV. Advanced DNS Testing & Research Techniques**

Esta es la sección para técnicas de investigación y comprobaciones avanzadas que pueden convertirse en módulos diferenciadores de DNSGod.

## **1. Protocol Fuzzing**

| Técnica                           | Descripción                                               |
| --------------------------------- | --------------------------------------------------------- |
| DNS Packet Fuzzing                | Generación de entradas DNS variadas para evaluar parsers. |
| DNS Header Fuzzing                | Evaluación de campos de cabecera.                         |
| DNS Question Fuzzing              | Evaluación de estructuras de preguntas.                   |
| DNS RR Fuzzing                    | Evaluación de registros de recursos.                      |
| RDATA Fuzzing                     | Evaluación específica de datos de registros.              |
| EDNS Option Fuzzing               | Evaluación de opciones EDNS.                              |
| Compression Pointer Fuzzing       | Evaluación de punteros de compresión.                     |
| DNSSEC Fuzzing                    | Evaluación de estructuras relacionadas con DNSSEC.        |
| mDNS Packet Fuzzing               | Evaluación de implementaciones mDNS.                      |
| DNS-SD TXT Fuzzing                | Evaluación de procesamiento de TXT de DNS-SD.             |
| Differential DNS Fuzzing          | Comparación del comportamiento entre implementaciones.    |
| Stateful DNS Fuzzing              | Evaluación de secuencias de operaciones y estados.        |
| Parser Differential Testing       | Búsqueda de diferencias entre parsers.                    |
| Malformed Packet Validation       | Comprobación de tratamiento de mensajes mal formados.     |
| DNS Library Compatibility Testing | Comparación de bibliotecas DNS.                           |

Estas pruebas deberían ejecutarse sobre implementaciones propias, laboratorios o sistemas expresamente autorizados, con límites de recursos y aislamiento.

## **2. DNS Behavioral Analysis**

| Técnica                         | Descripción                                              |
| ------------------------------- | -------------------------------------------------------- |
| Query Response Correlation      | Relación entre consultas y respuestas.                   |
| Resolver Behavior Analysis      | Estudio del comportamiento de resolvers.                 |
| Authoritative Behavior Analysis | Análisis de respuestas autoritativas.                    |
| TTL Differential Analysis       | Identificación de diferencias de TTL.                    |
| Response Timing Analysis        | Evaluación temporal de respuestas.                       |
| NXDOMAIN Behavior Analysis      | Análisis de respuestas negativas.                        |
| SERVFAIL Behavior Analysis      | Análisis de fallos de resolución.                        |
| REFUSED Behavior Analysis       | Análisis de rechazos.                                    |
| Truncation Behavior Analysis    | Evaluación del comportamiento ante respuestas truncadas. |
| TCP Fallback Analysis           | Validación de la transición UDP/TCP.                     |
| Negative Caching Analysis       | Evaluación de cachés negativas.                          |
| Wildcard Response Analysis      | Identificación de patrones wildcard.                     |
| Resolver Consistency Testing    | Comparación de respuestas entre resolvers.               |
| Authority Consistency Testing   | Comparación de datos entre servidores autoritativos.     |
| DNSSEC Validation Behavior      | Evaluación del comportamiento de validación.             |
| Multi-Transport Comparison      | Comparación de UDP, TCP, DoH, DoT y DoQ.                 |
| IPv4/IPv6 Response Differential | Comparación de respuestas por familia IP.                |

## **3. Advanced Security Validation**

| Técnica                                 | Descripción                                                |
| --------------------------------------- | ---------------------------------------------------------- |
| Cache Poisoning Resilience Assessment   | Evaluación de medidas contra poisoning.                    |
| DNS Rebinding Exposure Assessment       | Evaluación de protección contra rebinding.                 |
| Open Resolver Assessment                | Identificación de recursión expuesta.                      |
| DNSSEC Enforcement Assessment           | Evaluación de aplicación de DNSSEC.                        |
| Zone Transfer Access Assessment         | Evaluación de las restricciones AXFR/IXFR.                 |
| Dynamic Update Authorization Assessment | Evaluación de permisos de actualización.                   |
| DNS Amplification Exposure Assessment   | Identificación de condiciones de amplificación.            |
| Response Rate Limiting Assessment       | Evaluación de límites de respuestas.                       |
| Resolver Isolation Assessment           | Evaluación del aislamiento de cachés.                      |
| Internal Domain Disclosure Assessment   | Evaluación de información interna publicada.               |
| DNS Tunneling Detection Assessment      | Evaluación de capacidad de detectar tráfico anómalo.       |
| Subdomain Takeover Assessment           | Validación de posibles recursos abandonados.               |
| Dangling Record Assessment              | Identificación y clasificación de registros huérfanos.     |
| Delegation Integrity Assessment         | Evaluación de coherencia de delegaciones.                  |
| mDNS Trust Boundary Assessment          | Evaluación de límites de confianza mDNS.                   |
| DNS Privacy Assessment                  | Evaluación de fugas de consultas y metadatos.              |
| IDN Security Assessment                 | Evaluación de riesgos de nombres internacionalizados.      |
| DNS Infrastructure Exposure Assessment  | Inventario de servicios DNS expuestos.                     |
| DNS Change Detection                    | Detección de cambios de configuración.                     |
| DNS Supply Chain Assessment             | Evaluación de dependencias de proveedores y registradores. |

## **4. Fingerprinting avanzado**

| Técnica                              | Descripción                                                  |
| ------------------------------------ | ------------------------------------------------------------ |
| DNS Server Software Fingerprinting   | Identificación probable de software.                         |
| Resolver Version Fingerprinting      | Análisis de versiones cuando la información está disponible. |
| Authoritative Version Fingerprinting | Identificación de versiones autoritativas.                   |
| DNS Response Fingerprinting          | Identificación por diferencias en respuestas.                |
| EDNS Fingerprinting                  | Identificación por soporte y comportamiento EDNS.            |
| DNSSEC Capability Fingerprinting     | Identificación de capacidades DNSSEC.                        |
| Transport Fingerprinting             | Identificación de protocolos de transporte.                  |
| Error Message Fingerprinting         | Análisis de mensajes de error.                               |
| TTL Fingerprinting                   | Caracterización mediante comportamiento de TTL.              |
| Server Implementation Differential   | Comparación entre diferentes implementaciones.               |
| Resolver Provider Identification     | Identificación de proveedor de resolución.                   |
| DNS Hosting Provider Identification  | Identificación de proveedor de alojamiento DNS.              |
| mDNS Stack Fingerprinting            | Identificación de características de implementaciones mDNS.  |
| Service Advertisement Fingerprinting | Identificación de dispositivos por sus anuncios DNS-SD.      |

# **XVI. DNS Resource Record Master Catalog**

DNSGod debería reconocer todos los tipos de registros importantes, incluidos los poco habituales, históricos y especializados.

Esta es una lista de los principales tipos que conviene soportar en su parser y motor de enumeración.

| Tipo       | Función                           | Interés en seguridad                |
| ---------- | --------------------------------- | ----------------------------------- |
| A          | Dirección IPv4                    | Infraestructura y exposición        |
| AAAA       | Dirección IPv6                    | Infraestructura y exposición        |
| CNAME      | Alias de nombre                   | Dangling records y takeover         |
| NS         | Servidor de nombres               | Delegaciones                        |
| SOA        | Autoridad de zona                 | Información operativa               |
| MX         | Servidor de correo                | Seguridad de correo                 |
| TXT        | Información textual               | Secretos y políticas                |
| PTR        | Resolución inversa                | Descubrimiento de hosts             |
| SRV        | Descubrimiento de servicios       | Puertos y servicios                 |
| CAA        | Políticas de certificados         | Seguridad PKI                       |
| DS         | Delegación DNSSEC                 | Cadena de confianza                 |
| DNSKEY     | Clave pública DNSSEC              | Seguridad criptográfica             |
| RRSIG      | Firma DNSSEC                      | Validación                          |
| NSEC       | Prueba de inexistencia            | Zone walking                        |
| NSEC3      | Prueba de inexistencia con hashes | Enumeración y privacidad            |
| TLSA       | Asociación DANE                   | Seguridad TLS                       |
| SSHFP      | Huella SSH                        | Identidad de servidores             |
| NAPTR      | Traducción de nombres             | Descubrimiento de servicios         |
| DNAME      | Alias de subárbol                 | Delegaciones                        |
| SVCB       | Service Binding                   | Configuración de servicios          |
| HTTPS      | Configuración HTTPS               | Infraestructura web                 |
| URI        | Asociación de URI                 | Descubrimiento de recursos          |
| CERT       | Certificados y datos asociados    | PKI                                 |
| LOC        | Localización geográfica           | Privacidad                          |
| HINFO      | Información de host               | Fingerprinting                      |
| RP         | Responsible Person                | Información administrativa          |
| AFSDB      | Servicios AFS                     | Infraestructura                     |
| KX         | Intercambio de claves             | Infraestructura especializada       |
| PX         | X.400 mapping                     | Compatibilidad                      |
| NXT        | Antiguo mecanismo de inexistencia | Compatibilidad histórica            |
| SIG        | Antiguo formato de firma DNSSEC   | Compatibilidad histórica            |
| KEY        | Antiguo registro de claves        | Compatibilidad histórica            |
| SPF        | Antiguo tipo específico SPF       | Compatibilidad; SPF moderno usa TXT |
| MB         | Mailbox                           | Tipo histórico                      |
| MG         | Mail Group                        | Tipo histórico                      |
| MR         | Mail Rename                       | Tipo histórico                      |
| MINFO      | Mail Information                  | Tipo histórico                      |
| WKS        | Well Known Services               | Tipo histórico                      |
| NSAP       | Dirección NSAP                    | Infraestructura especializada       |
| NSAP-PTR   | PTR de NSAP                       | Infraestructura especializada       |
| EID        | Endpoint Identifier               | Experimental/histórico              |
| NIMLOC     | Nimrod Locator                    | Experimental                        |
| ATMA       | ATM Address                       | Histórico                           |
| GPOS       | Posición geográfica               | Histórico                           |
| IPSECKEY   | Clave para IPsec                  | Seguridad de red                    |
| NSEC3PARAM | Parámetros NSEC3                  | DNSSEC                              |
| DHCID      | Identificador DHCP                | Integración DDNS                    |
| HIP        | Host Identity Protocol            | Identidad                           |
| NINFO      | Información de nodo               | Especializado                       |
| TALINK     | Trust Anchor Link                 | Especializado                       |
| CDS        | Child DS                          | Gestión DNSSEC                      |
| CDNSKEY    | Child DNSKEY                      | Gestión DNSSEC                      |
| OPENPGPKEY | Clave OpenPGP                     | Criptografía                        |
| CSYNC      | Sincronización de delegación      | Gestión de zona                     |
| ZONEMD     | Digest de zona                    | Integridad                          |
| SVCB/HTTPS | Service binding                   | Descubrimiento y configuración      |

Para el reconocimiento de tipos desconocidos, el parser debe poder conservar y presentar el código numérico RR sin romper la ejecución. No debería rechazar un mensaje completo únicamente porque contiene un tipo que todavía no conoce.

# **XVII. Cómo convertir este catálogo en módulos reales de DNSGod**

Esta es la parte que más importancia tendría para la arquitectura del framework.

No desarrollaría 200 técnicas como 200 comandos independientes. Las agruparía en motores especializados que compartan infraestructura, modelos de datos y mecanismos de validación.

## **1. Organización de módulos**

```plaintext
dnsgod/
│
├── cmd/
│   └── dnsgod/
│
├── internal/
│   ├── core/
│   ├── engine/
│   ├── scheduler/
│   ├── resolver/
│   ├── transport/
│   ├── cache/
│   ├── scope/
│   ├── plugins/
│   ├── intelligence/
│   ├── evidence/
│   └── reporting/
│
├── modules/
│   │
│   ├── enumeration/
│   │   ├── passive/
│   │   ├── active/
│   │   ├── subdomains/
│   │   ├── brute_force/
│   │   ├── permutation/
│   │   ├── reverse/
│   │   ├── records/
│   │   ├── zone/
│   │   └── delegation/
│   │
│   ├── vulnerabilities/
│   │   ├── cache_poisoning/
│   │   ├── spoofing/
│   │   ├── rebinding/
│   │   ├── amplification/
│   │   ├── takeover/
│   │   ├── tunneling/
│   │   ├── dnssec/
│   │   └── implementation/
│   │
│   ├── misconfigurations/
│   │   ├── authoritative/
│   │   ├── recursive/
│   │   ├── records/
│   │   ├── delegation/
│   │   ├── email/
│   │   └── cloud/
│   │
│   ├── protocols/
│   │   ├── dns/
│   │   ├── mdns/
│   │   ├── dns_sd/
│   │   ├── dnssec/
│   │   ├── doh/
│   │   ├── dot/
│   │   ├── doq/
│   │   ├── dns64/
│   │   ├── llmnr/
│   │   └── nbt_ns/
│   │
│   ├── intelligence/
│   │   ├── fingerprinting/
│   │   ├── correlation/
│   │   ├── infrastructure/
│   │   ├── historical/
│   │   ├── idn/
│   │   └── analytics/
│   │
│   └── research/
│       ├── fuzzing/
│       ├── differential/
│       ├── behavioral/
│       ├── timing/
│       └── experimental/
│
├── databases/
│   ├── rr_types/
│   ├── service_types/
│   ├── fingerprints/
│   ├── vulnerability_signatures/
│   ├── wordlists/
│   └── references/
│
├── integrations/
│   ├── python/
│   └── external/
│
├── profiles/
│   ├── passive.yaml
│   ├── standard.yaml
│   ├── deep.yaml
│   ├── dnssec.yaml
│   └── mdns.yaml
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── fuzz/
│   ├── regression/
│   └── fixtures/
│
└── docs/
```

## **2. Clasificación de cada comprobación**

Cada módulo debería tener metadatos normalizados.

Por ejemplo:

| Campo               | Ejemplo                |
| ------------------- | ---------------------- |
| ID                  | `DNS-VULN-REBIND-001`  |
| Nombre              | DNS Rebinding Exposure |
| Categoría           | Vulnerability          |
| Protocolo           | DNS                    |
| Tipo de prueba      | Active                 |
| Riesgo operacional  | Controlled             |
| Severidad potencial | High                   |
| Evidencia requerida | Multiple resolutions   |
| Confidence          | Confidence score       |
| CVE                 | Opcional               |
| CWE                 | Opcional               |
| Referencias         | RFC / Research         |
| Remediation         | Mitigación técnica     |

También mantendría separados estos estados:

- `not_tested`
- `not_applicable`
- `not_vulnerable`
- `potential`
- `verified`
- `inconclusive`
- `error`

Esto evitará que DNSGod confunda una respuesta extraña con una vulnerabilidad confirmada.

## **3. Qué implementaría primero**

No empezaría por los ataques más exóticos. Implementaría un conjunto de fundamentos que dé resultados útiles desde la primera versión.

# **DNSGod — Development Roadmap**

1. **Fase 1 — DNS Foundation**

   Prioridad crítica

   DNS parser, resolver, UDP/TCP, registros, CLI, concurrencia, logging y modelo de resultados.

2. **Fase 2 — Enumeration Engine**

   Prioridad crítica

   Passive DNS, A/AAAA, NS, MX, TXT, PTR, CNAME, SRV, SOA, subdominios y wildcard detection.

3. **Fase 3 — DNS Security Assessment**

   Prioridad alta

   AXFR, recursión, DNSSEC, CAA, SPF, DKIM, DMARC, delegaciones y dangling records.

4. **Fase 4 — mDNS & DNS-SD**

   Prioridad alta

   Multicast, dispositivos, servicios, SRV, TXT, análisis de anuncios y detección de riesgos locales.

5. **Fase 5 — Advanced Protocol Analysis**

   EDNS, DoH, DoT, DoQ, DNS64, IPv6, comportamiento de resolvers y fingerprinting.

6. **Fase 6 — DNS Intelligence**

   Correlación, gráficos de infraestructura, análisis histórico, fingerprints y puntuación de confianza.

7. **Fase 7 — Advanced Research**

   Fuzzing, differential testing, análisis de comportamiento y validación experimental de vulnerabilidades.

8. **Fase 8 — Professional Framework**

   Plugins, API, TUI, reporting, documentación, benchmarks y CI/CD.

## **4. Fuentes técnicas que DNSGod debería incorporar**

Para mantener su base de conocimiento actualizada, utilizaría documentación primaria y publicaciones de investigación, no solo blogs o listas de herramientas.

[Request A Quote | Get Your Custom Quote Today — Method MFG](https://images.openai.com/static-rsc-4/A4zT1sTIk-uPnmCoIlqh5oGYlqtuE9mAysbYSKQFSQ4RDAn1jmUkxIvv_QDqqRn74WecPNxXd3FDxRlDPMSZwi7QSx52ilxuY2sv9qpVKb9FhaxF9mL-q7WaCqRxqqsyLqJ1coSwhsoukBCdmkpK1xQ444FHKmSAWEJJX3K7Vq4?purpose=inline)

**NIST SP 800-81 Rev. 3**

Guía de despliegue seguro de DNS publicada el 19 de marzo de 2026. Es especialmente importante para construir los controles de configuración y seguridad de DNSGod.

[Secure DNS Deployment Guide](https://csrc.nist.gov/pubs/sp/800/81/r3/final?utm_source=chatgpt.com)

[GitHub - ietf-tools/datatracker: The day-to-day front-end to the IETF database for people who work on IETF standards.](https://images.openai.com/static-rsc-4/w0IC1_yzRii9KfIraaBWWy3koUnSNOiK23dI67Wsn88K4KGm6inHf73d1z0zcYkyeLbz0pm4DNuRI6JeRHBWG3UGDXB2oiidt08mImINvslO_b12zTr8rcxezeBbbJT8GVahuyl_m2lHncRpAxvF1qa-ZABF7VBdb5ykyCkq-yA?purpose=inline)

**IETF RFC Editor**

Especificaciones fundamentales para DNS, DNSSEC, mDNS, DNS-SD, EDNS y transportes.

[RFC Editor](https://www.rfc-editor.org/?utm_source=chatgpt.com)

[OWASP Foundation | GSoC Organizations](https://images.openai.com/static-rsc-4/KfMtg_yuZzNGijqvFPMUDaHnCHT2r-8f7DJYeLXR_6SahRu6UZbHtW2nmLkzcJrQlLqyJOH3KExImpybGzV0qlVCxUMPrNgVKJw8VRnonLatTCVbNavQHZSPK_Ckwr6n8jIsQBo2Lqvb6ch48LVCPAC4D1PF6_c3CY3g-d8jGoA?purpose=inline)

**OWASP**

Investigación de superficie de ataque y riesgos de subdomain takeover.

[Subdomain Takeover Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html?utm_source=chatgpt.com)

[Understanding the MITRE ATT&CK Framework for Cybersecurity](https://images.openai.com/static-rsc-4/52xX5xvA7s7wdzZ5yCSk6ky-YmwBe7KCdp9GQ_PLN9IeA-b3_62LqQu1mtcO_GmRtNOriMoe2liuO4sXG582WiovRpD67bJyerinODstwyT0k0S-Zif0_nisG7IYto-zp18iIn-P0GQMa7CSGhwlkFYR1SsC3-MKbnjGcDCqpN4?purpose=inline)

**MITRE ATT&CK**

Modelos de amenazas y detección de DNS tunneling.

[DNS T1071.004](https://attack.mitre.org/techniques/T1071%2F004/?utm_source=chatgpt.com)

[USENIX Security '26 Registration Information | USENIX](https://images.openai.com/static-rsc-4/Km7opcXou2hu39hZ1OIP1luTyxT5Gi1qTqBe8tw7IYtE5hbIU_ucG0oc5ZV-J7u6vjzfHPH2J1_PvzjapYXRqxj5U4qJ0HEgROD9BSFwU_6cM_Ey9iR2SMDUeB21DqO9TDMkxoRmj4sZ2oC1K9oGnHGpc7jPG-7E0i8gwKDXABk?purpose=inline)

**USENIX Security**

Investigación técnica sobre NXNSAttack y otras vulnerabilidades de infraestructura DNS.

[NXNSAttack Research](https://www.usenix.org/conference/usenixsecurity20/presentation/afek?utm_source=chatgpt.com)

[NIST Misses 2024 Deadline to Clear NVD Backlog - Socket](https://images.openai.com/static-rsc-4/amiSlCXwDINX3T0upzzhzfTWbdj3jjDo-tw4gLXcWbNEYTRpVQ5QHbLrTX18tobJQTPXWlZcuKN_kQO7LuBLhYmAa7WesOBlP7u8H56DyrFnfEwLdCBCLH2_qVDnXhsL9xxckgf23LBi1UzADHvNZ4nTZu4WJyVWwW-BA8ee40k?purpose=inline)

**NVD**

CVE, CWE, puntuaciones de vulnerabilidad y referencias a implementaciones afectadas.

[National Vulnerability Database](https://nvd.nist.gov/?utm_source=chatgpt.com)

# **XVIII. Mi selección de los módulos más diferenciadores**

No todos los módulos tienen el mismo valor. Para darle una identidad reconocible a DNSGod, priorizaría especialmente estos:

# **DNSGod Signature Modules**

# **01**

**DNS Intelligence Graph**

Construcción de un grafo completo de dominios, resolvers, NS, IP, ASN, certificados y proveedores.

# **02**

**Advanced mDNS Inspector**

Descubrimiento de dispositivos y servicios, identificación de anuncios sospechosos y evaluación de separación de redes.

# **03**

**DNSSEC Deep Analyzer**

Análisis integral de claves, firmas, delegaciones, NSEC/NSEC3 y problemas criptográficos.

# **04**

**Domain Takeover Intelligence**

Detección y verificación de registros huérfanos y dependencias de proveedores externos.

# **05**

**DNS Behavioral Engine**

Análisis estadístico de consultas, resolvers, tunneling, beaconing y comportamientos anómalos.

# **06**

**DNS Differential Engine**

Comparación histórica y entre resolvers, identificando cambios, anomalías e inconsistencias.

# **07**

**DNS Protocol Research Lab**

Fuzzing, pruebas diferenciales y análisis avanzado de implementaciones DNS.

**Mi recomendación final:** conservaría este catálogo como la _DNSGod Knowledge Base_, con cada técnica registrada como un objeto independiente, incluyendo sus referencias RFC, CVE, CWE, requisitos, evidencia, severidad, controles de seguridad y estado de implementación.

Así podrás convertir este conocimiento en un framework verdaderamente extensible: no un conjunto de comandos que ejecutan consultas, sino un sistema capaz de descubrir infraestructura, comprender relaciones, detectar debilidades, verificar hallazgos y documentar resultados técnicamente reproducibles.
