# Hoja de ruta de Optimus Prime

Proyecto original de Enmanuel Adames (HackingByJT), en español latinoamericano, potencia máxima dentro del alcance autorizado. Cada fase se cierra con pruebas y verificación en laboratorio antes de pasar a la siguiente.

## Fase 0 — Fundación segura ✅

- Contrato de alcance JSON con validación estricta.
- Puerta de seguridad que deniega fuera de alcance, fuera de ventana o acción prohibida.
- Registro de evidencia append-only con cadena SHA-256 y verificación offline.
- CLI: validar contrato, registrar y verificar evidencia.
- Documentación: arquitectura, reglas de enfrentamiento y esta hoja de ruta.
- Sin capacidad ofensiva todavía, dicho honestamente.

## Fase 1 — Sandbox y laboratorio ✅ (preparada localmente; despliegue en Contabo pendiente)

- Sandbox en contenedores con red separada y allowlist de egress derivada del contrato.
- Blancos de laboratorio de uno en uno (Juice Shop, DVWA, WebGoat) en red interna sin internet.
- Sesiones interactivas persistentes con registro completo en la evidencia.
- Verificación automática: nada del laboratorio escucha hacia internet.

## Fase 2 — Orquestador y agentes por fase ✅

- Orquestador con plan por fases (recon → web → reporte), estado SQLite, parada global y reanudación desde el estado.
- Especialistas recon (parser nmap XML, inventario solo en alcance), web (comprobaciones y hallazgos con severidad/CWE) y reporte (`informe.md` en español), con contexto acotado por tarea y ejecutores inyectables.
- Toda acción pasa por la puerta; las denegaciones quedan en el estado y en la evidencia SHA-256.
- Pruebas automatizadas en verde. Detalle en [`fase-2-orquestador.md`](fase-2-orquestador.md).
- Post-explotación, movimiento lateral y C2 de laboratorio quedan para fases posteriores.

## Fase 3 — Modelos por niveles con tope de gasto ✅

- Perfiles `eco` (DeepSeek Flash), `pro` (DeepSeek V4 Pro) y `local` (Ollama qwen3:4b gratis), cliente OpenAI-compatible sin dependencias, clave solo desde `DEEPSEEK_API_KEY`.
- Presupuesto duro por encargo en USD estimado, degradación pro→eco→local al acercarse al tope, contexto acotado por llamada y registro en estado + evidencia.
- Ejecutor LLM: propone acciones en JSON y cada una pasa por la puerta; fuera del contrato, denegada.
- 80 pruebas automatizadas en verde. Detalle en [`fase-3-modelos.md`](fase-3-modelos.md).

## Fase 4 — Benchmark honesto A/B/C ✅

- Manifiesto de clases OWASP de Juice Shop con peso por severidad, importadores ARTEX (Markdown y calidad JSON) y Optimus JSON, deduplicación y clasificación por título.
- Puntuación: cobertura simple y ponderada, evidencia, falsos positivos, costo por hallazgo, duración e índice transparente 0-100; sin datos se dice «sin datos» y no hay ganador.
- Línea base real documentada: ARTEX + DeepSeek, 33 hallazgos, índice 91.2, ~US$1.43. Optimus y Decepticon, sin corrida comparable todavía.
- 93 pruebas automatizadas en verde. Detalle en [`fase-4-benchmark.md`](fase-4-benchmark.md).

## Fase 5 — MCP y ejecución real en el sandbox ✅

- Servidor MCP propio por stdio (JSON-RPC, sin dependencias): crear encargo exigiendo contrato válido, estado, parada global, acción propuesta por la puerta, presupuesto, tareas, hallazgos, informe y benchmark. Ejemplos de configuración para Claude Code y Codex CLI sin claves.
- Ejecutor sandbox sin shell libre: lista blanca curl/nmap/dig/nc con flags acotados, objetivo extraído del argv y pasado por la puerta antes de ejecutar; fuera de alcance no se ejecuta y queda registrado.
- Corrida completa plan → modelo → puerta → sandbox → hallazgos → informe + JSON propio para el benchmark; simulación segura por defecto, real solo con `--ejecutar`, tope duro que corta y deja la corrida parcial registrada.
- 108 pruebas automatizadas en verde. Detalle en [`fase-5-mcp-y-ejecucion.md`](fase-5-mcp-y-ejecucion.md).

## Fase 6 — Especialistas OWASP, arsenal ampliado e iteraciones ✅

- Primera corrida real medida: índice 45.7 (7 hallazgos, US$0.0068) frente al 91.2 de ARTEX; la brecha era lista blanca corta, 6 acciones/tarea y una sola pasada.
- Seis especialistas por clase OWASP (inyección, XSS, autenticación/JWT, control de acceso/IDOR, exposición, SSRF/subida) con prompt propio y acciones base deterministas; recon ampliado.
- Arsenal con lista blanca estricta por binario: whatweb, nikto, sqlmap acotado (sin volcado ni shell), gobuster con wordlist pequeña propia, scripts NSE de lista cerrada segura y curl con métodos/cabeceras/cuerpo acotados. Objetivo extraído del argv y puerta antes de ejecutar; sin exfiltración ni DoS.
- Iteraciones múltiples por tarea (`--iteraciones`, defecto 3) con contexto acumulado entre fases, deduplicación global y topes duros de gasto y de acciones totales (`--max-acciones`, defecto 120).
- 125 pruebas automatizadas en verde. Detalle en [`fase-6-especialistas.md`](fase-6-especialistas.md).

## Fase 6.1 — Distribuidor, plantillas, API, WiFi y forma de ataque ✅

- Distribuidor de agentes por función/clase y sub-agentes por técnica: cola, concurrencia acotada (`--concurrencia`), deduplicación global, contexto compartido acotado y parada global; cada acción pasa por la puerta.
- 12 plantillas propias (CORS, JWT alg-none/confusión, IDOR, mass assignment, open redirect, SSRF al contrato, subida, rutas sensibles, GraphQL, cabeceras, métodos API) que generan argv curl validados.
- Especialistas API REST/GraphQL con descubrimiento OpenAPI en alcance, BOLA, mass assignment y ritmo del contrato; encadenado de hallazgos dentro del contrato.
- Arsenal potente validado: hydra solo laboratorio con listas pequeñas, ffuf con `-rate` del contrato, testssl.sh de lectura, gobuster vhost. Navegador headless queda como gancho (Chromium no cabe sin disparar la imagen).
- WiFi autorizado: objetivos SSID/BSSID en contrato, inventario/cifrado/WPS/rogue/clientes y clave débil contra captura propia; sin deauth (prohibido siempre); captura en agente local con modo monitor porque el VPS no tiene adaptador.
- Informe y JSON con «Cómo se ataca» reproducible y «Cómo se corrige» por hallazgo.
- Aplicaciones: web y API ahora; móvil APK/IPA y escritorio/AD fases futuras con requisitos documentados.
- 146 pruebas automatizadas en verde. Detalle en [`fase-6-1-arsenal-y-distribuidor.md`](fase-6-1-arsenal-y-distribuidor.md).

## Fase 6.2 — Detectores deterministas ✅

- Corrida 6.1 medida: índice 43.0 (4 hallazgos, US$0.0358, cobertura 25%); el cuello de botella era el análisis del modelo, no la ejecución.
- `optimus/detectores.py`: parsers deterministas de salidas curl/nikto/whatweb/nmap/gobuster/ffuf/sqlmap/hydra/testssl y plantillas (cabeceras, CORS, rutas sensibles, JWT, SQLi/NoSQL, XSS, open redirect, métodos, TLS, credenciales por defecto, CVE), con evidencia acotada, severidad, CWE, clase de benchmark y forma de ataque/corrección. Solo dispara con patrón en la salida.
- Integración tras cada lote (ruta normal y distribuidor, incluido el lote encadenado), deduplicado por título+objetivo; el modelo sigue proponiendo acciones y hallazgos extra.
- Estudio aplicado de Decepticon (fork HackingByJT/Decepticon, Apache-2.0): patrones tomados como diseño propio sin copiar código — salida acotada cabeza/cola, parseo JSON defensivo, estado fuera de la memoria del agente, registro serializado con merge por deduplicación, control positivo/negativo por detector y clasificación de errores reintentable/fatal. Detalle y atribución en [`fase-6-2-detectores.md`](fase-6-2-detectores.md).
- 170 pruebas automatizadas en verde. Corrida medida: índice 67.2 (26 hallazgos, US$0.0375) frente al 91.2 de ARTEX.

## Fase 7 — Interfaz web en localhost ✅

- Panel web local tipo ARTEX servido solo en 127.0.0.1 (puerto 8790; túnel SSH en el VPS), biblioteca estándar sin dependencias ni recursos externos, diseño oscuro propio responsive y selector básico es/en.
- Token generado mostrado en consola al arrancar, como ARTEX: sin token solo login; cookie HttpOnly SameSite=Strict, CSRF en formularios, CSP y cabeceras de seguridad.
- Encargos con estado/presupuesto/gasto, hallazgos por severidad con forma de ataque y corrección, tareas, denegaciones, benchmark contra la línea base ARTEX 91.2 y la última corrida, evidencia SHA-256 verificada y modelos eco/pro/local.
- Acciones desde la web: crear encargo pegando o subiendo el contrato (inválido no crea), fijar presupuesto, lanzar corrida simulada o real en hilo, parada global, reanudar y generar/descargar informe. Misma puerta y topes del CLI/MCP; la web no amplía el alcance.
- 185 pruebas automatizadas en verde. Detalle en [`fase-7-web-localhost.md`](fase-7-web-localhost.md).

## Fase 8 — Cobertura de clases, grafo de activos y paquete de defensa ✅

- Cobertura de las clases sin detectar en la corrida 6.2 (índice 67.2, cobertura 50 %): XSS almacenado de laboratorio con marcador inocuo, NoSQL en búsqueda/API, SSRF diferencial solo a destinos del contrato, open redirect por Location/meta/JS, límite de ritmo con ráfaga acotada al contrato (máx. 5) y evasión X-Forwarded-For, criptografía débil (JWT HS256 de diccionario pequeño propio, sin expiración, MD5 sin salt redactado, TLS) y cabeceras restantes. Sin exfiltración ni DoS.
- Grafo de activos propio en SQLite sin Neo4j: nodos objetivo/servicio/endpoint/hallazgo/credencial-de-laboratorio (redactada) y aristas expone/sirve/tiene_hallazgo/afectado_por/usa_credencial; sincronización idempotente, CLI `grafo ver/exportar`, vista en la web Fase 7, sección en el informe y grafo en el JSON de la corrida.
- Paquete de defensa por hallazgo: prioridad de corrección P1–P4 y regla de detección sugerida estilo Sigma/WAF en texto propio, con verificación atacar → defender → verificar en el laboratorio.
- 202 pruebas automatizadas en verde. Detalle en [`fase-8-cobertura-grafo-defensa.md`](fase-8-cobertura-grafo-defensa.md). La cobertura real de la Fase 8 aún no está medida: lo dirá el benchmark de su corrida contra el 91.2 de ARTEX.

## Fase 9 — Interfaz web profesional ✅

- Rediseño completo del panel tras compararlo con ARTEX: barra lateral (Resumen, Encargos, Hallazgos, Activos/Grafo, Benchmark, Modelos, Evidencia, WiFi, Ajustes), cabecera con buscador y estado del sistema, diseño propio oscuro premium responsive sin copiar código ni marca.
- Resumen con KPI (encargos activos, hallazgos por severidad, nodos del grafo, gasto/tope, costo por hallazgo), gráficas SVG propias por severidad y clase, benchmark 91.2 vs última corrida, feed de actividad y estado del sistema.
- Hallazgos filtrables por severidad/clase/encargo/texto con evidencia, forma de ataque, corrección y defensa P1–P4; grafo visual SVG por tipo de nodo con tablas; benchmark con historial por encargo; modelos con uso acumulado real; evidencia con feed y denegaciones; WiFi autorizado y ajustes.
- Seguridad intacta: solo 127.0.0.1, token en consola, cookie HttpOnly SameSite=Strict, CSRF, CSP sin recursos externos. Selector es/en.
- 215 pruebas automatizadas en verde. Detalle en [`fase-9-web-profesional.md`](fase-9-web-profesional.md). Corrida Fase 8 medida después: índice 74.4, 30 hallazgos, cobertura 66.7 %.

## Fase 10 — Cuatro clases que faltaban y grafo web profesional ✅

- Cadena de laboratorio en la primera iteración web: registro de cuenta propia `.invalid` → login (token solo en memoria, redactado antes de persistir o ir al modelo) → captcha de la propia API → XSS almacenado en reseñas/feedback con marcador inocuo, SSRF autenticado al loopback del propio blanco con control inexistente; sin sesión, NoSQL diferencial en track-order, open redirect a marcador `.invalid` y JS del blanco para DOM XSS. Todo por la puerta y la lista blanca; sin exfiltración, robo de sesión ni DoS.
- Detectores deterministas para las cuatro clases con control negativo (limpio/error/0 modificados/interno no disparan), forma de ataque y defensa P1–P4.
- Grafo web rediseñado: red SVG con formas/colores por tipo, aristas curvas con flechas, leyenda, zoom/pan, filtros por tipo/severidad, agrupación de endpoints por prefijo y panel de detalle al clic. Seguridad intacta: solo 127.0.0.1, token, CSRF, CSP sin recursos externos.
- 239 pruebas automatizadas en verde. Detalle en [`fase-10-cuatro-clases-y-grafo.md`](fase-10-cuatro-clases-y-grafo.md). Corrida medida: índice 83.5, 30 hallazgos, cobertura 83.3 %; faltaban NoSQL y SSRF.

## Fase 10.1 — Cierre NoSQL/SSRF y auditoría de máquina/PC ✅

- NoSQL: conteo tolerante al JSON truncado a 8 000 caracteres (causa de que el diferencial track-order no disparara) y variante de payload sin espacios.
- SSRF: diferencial de la imagen guardada antes/después con marcador de versión interna; el control SPA devolvía index.html sin error.
- Módulo host: inventario nmap seguro contra la IP del contrato (SMBv1, firma SMB, SSH/RDP/WinRM, Telnet/FTP en claro, versiones antiguas, CVE citados) y agente local de solo lectura en la propia máquina (firewall, cifrado, antivirus, parches) con JSON `optimus-host/1` importable; CLI `host analizar/importar/agente-local` y sección web Máquina/PC. Sin explotación de terceros ni movimiento lateral no contratado.
- 250 pruebas automatizadas en verde. Detalle en [`fase-10-1-cierre-y-host.md`](fase-10-1-cierre-y-host.md). Corrida 12 medida: índice 83.2, 31 hallazgos, cobertura 83.3 %; seguían faltando NoSQL y SSRF.

## Fase 10.2 — Diagnóstico NoSQL/SSRF ✅

- SSRF: el id de usuario va anidado en `data.id` del JWT de Juice Shop; sin él las lecturas de la imagen guardada nunca se lanzaban. Arreglo con respaldo `whoami`.
- NoSQL: la segunda variante track-order sobrescribía el conteo de la primera; ahora máximo entre inyecciones y control `[null]` = cero.
- Diagnóstico de sondas en informe y JSON: HTTP, conteos redactados y dónde se corta la cadena. Web SaaS intacta.
- 257 pruebas automatizadas en verde. Detalle en [`fase-10-2-diagnostico-nosql-ssrf.md`](fase-10-2-diagnostico-nosql-ssrf.md). Corrida 13 medida: índice 83.3, 29 hallazgos, cobertura 83.3 %; faltaban NoSQL y SSRF.

## Fase 10.3 — Cierre real NoSQL/SSRF ✅

- Causa corrida 13: en contenedor Juice Shop sanea el id de track-order/reseñas y rellena placeholder `{orderId: id}` (1 y 1); la ruta SSRF lee `imageUrl` como formulario, no JSON (302 sin descargar).
- NoSQL: operador `$regex` anclado a la reseña propia de laboratorio frente a control escalar; nunca operador sin anclar. Conteo de pedidos reales sin placeholder.
- SSRF: `imageUrl` por formulario (`--data-urlencode`) validado solo a loopback/objetivo; diagnóstico con `Location` redactado, conteos por sonda y motivo de no disparo. Web SaaS intacta.
- 267 pruebas automatizadas en verde. Detalle en [`fase-10-3-cierre-real.md`](fase-10-3-cierre-real.md). Corrida 14 medida: índice 83.2, 31 hallazgos, cobertura 83.3 %; faltaban NoSQL y SSRF.

## Fase 10.4 — Cierre de sesión de laboratorio ✅

- Causa corrida 14: `imageUrl` urlencoded no llega a la ruta multipart de multer (302 a `/profile` sin descargar), las lecturas repetidas de la imagen guardada se deduplicaban por argv idéntico y la reseña propia se buscaba sin marcador único.
- SSRF multipart (`curl -F`) validado solo a loopback/objetivo; lecturas con intento distinto; reseña propia por marcador único de corrida, también en JSON truncado, nunca un `_id` ajeno.
- Reintentos acotados de login/captcha/listado y diagnóstico por paso (registro/login/captcha/whoami/reseña) sin cuerpos ni tokens. Web SaaS intacta.
- 273 pruebas automatizadas en verde. Detalle en [`fase-10-4-cierre-sesion.md`](fase-10-4-cierre-sesion.md). Corrida 15 medida: índice 88.7, 38 hallazgos, cobertura 91.7 %; SSRF entró y NoSQL fue denegado por el validador.


## Fase 10.5 — Validador NoSQL ✅

- Causa corrida 15: el operador `$regex` anclado a la reseña propia fue denegado por el validador antes de ejecutar y el resumen decía que no se resolvió el `_id`.
- `$` solo dentro de cuerpo curl JSON válido como operador NoSQL acotado (`$regex` anclado, `$ne`/`$gt` con escalar seguro); rechazo intacto de `$(...)`, backticks, `;`, `|`, `>`, saltos de línea y operadores sin anclar. Diagnóstico con la denegación real. Web SaaS intacta.
- 279 pruebas automatizadas en verde. Detalle en [`fase-10-5-nosql-validador.md`](fase-10-5-nosql-validador.md). Corrida 16 medida: índice **93.4**, 41 hallazgos, cobertura 100 %, evidencia 41/41, US$0.0386 en 2.877 minutos; superó la línea base ARTEX 91.2.

## Fase 11 — Móvil y escritorio ✅

- Análisis estático autorizado sin ejecutar binarios ni tocar terceros, solo biblioteca estándar y sin red: APK/AAB/IPA como ZIP seguro en memoria (anti zip-bomb, traversal rechazado sin extraer, inventario SHA-256, permisos/exportados/deep links, network security config/cleartext, ATS/entitlements iOS, endpoints y secretos redactados, «sin datos» honesto si el manifiesto binario no se lee) y PE/ELF/Mach-O por cabeceras con `struct` (arquitectura, secciones, imports, ASLR/DEP/NX/PIE/canary/RELRO, firma presente, funciones peligrosas).
- CLI bilingüe `movil analizar` / `mobile analyze` y `escritorio analizar` / `desktop analyze`, JSON e informe Markdown, forma de ataque y defensa por hallazgo. Web SaaS intacta.
- 290 pruebas automatizadas en verde. Detalle en [`fase-11-movil-escritorio.md`](fase-11-movil-escritorio.md). Benchmark previo registrado: corrida 16 índice 93.4.

## Futuro documentado

- Móvil dinámico con emulador/dispositivo propio y escritorio/AD con especialistas dedicados.
- Post-explotación, movimiento lateral y C2 solo en laboratorio.
- Comparación entre corridas (qué cambió, qué se cerró, qué sigue abierto) sobre el benchmark de la Fase 4.

## Fase W1 — Web en tiempo real ✅

- Sobre `aee9b5b` (cinco diseños animados del grafo de Claude Code, intactos).
- SSE `/api/eventos` con cursor `Last-Event-ID`, heartbeat y reconexión;
  detalle de encargo por pestañas Operación/Hallazgos/Tráfico-Evidencia/
  Activos/Presupuesto; buscador global Ctrl+K (`/api/buscar`); toasts y
  esqueletos; tráfico/evidencia enlazado a hallazgos con secretos redactados.
- 303 pruebas automatizadas en verde. Detalle en
  [`fase-w1-web-tiempo-real.md`](fase-w1-web-tiempo-real.md).

## Fase W2 — Aprobaciones, perfiles y temas ✅

- Sobre `b90cf7e` (Fase W1; cinco grafos, SSE y Ctrl+K intactos).
- Aprobaciones accionables: bandeja `/aprobaciones` y detalle de encargo,
  aprobar/denegar solo acciones dentro del contrato, expiración, un solo
  uso al consumir, auditoría en eventos/evidencia SHA-256 y puerta
  revalidada al solicitar, resolver y consumir. Lo prohibido o fuera de
  alcance nace denegado.
- Perfiles LLM administrables: eco/pro/local editables y personalizado
  OpenAI-compatible (modelo, URL base, precios, cadena de respaldo,
  probar conexión). Claves solo en memoria del proceso o variable de
  entorno; nunca persistidas en SQLite/logs/HTML ni mostradas.
- Cinco temas visuales persistentes, tablas profesionales con
  orden/filtro/paginación e i18n ES/EN por diccionarios con paridad.
- Detalle en
  [`fase-w2-aprobaciones-perfiles-temas.md`](fase-w2-aprobaciones-perfiles-temas.md).

## Fase W2.1 — Correcciones del panel ✅

- Tema estable: solo el botón alterna (el selector `[data-tema]`
  cazaba `<html>` y cualquier clic alternaba Claro/Oscuro).
- Lateral fijo pegado a la izquierda, altura completa, sin flotar;
  cajón móvil sin solape.
- Donut de Hallazgos con total filtrado, actividad agregada en SQL
  con escala entera, benchmark sin títulos duplicados, tarjetas y
  tablas sin textos cortados.
- Rendimiento: agregados SQL e índices, caché invalidada por huella,
  defensa perezosa, un solo grafo en Activos, detalle acotado,
  búsqueda SQL, SSE por cursor, gzip. Resumen 305→11 ms, Activos
  124→11 ms y 1.690→39 KiB (16/269/1.763/781).
- 322 pruebas automatizadas en verde. Detalle en
  `docs/fase-w2-1-correcciones.md`.

## Fase W3 — Pulido visual de producto ✅

- Sobre `a13bdc1`, por Claude Code (`5a8aaeb`): cabecera de página con
  descripción, miga en la barra superior, estados vacíos, tablas legibles,
  paginación en una línea, pestañas segmentadas y responsive en teléfono.
  Solo presentación; seguridad y lógica intactas. Verificado por Sasha:
  322/322 pruebas, rutas 2–13 ms. Detalle en
  [`fase-w3-pulido-visual.md`](fase-w3-pulido-visual.md).

## Fase L1.2 — Lanzador de un comando ✅

- Sobre `5a8aaeb` (diseño Claude intacto). En el VPS, `optimus-abrir`
  actualiza con `git pull --ff-only` sin pisar cambios locales, detiene
  solo el panel anterior verificado del puerto 8790, pide la clave
  DeepSeek oculta si no está en el entorno y arranca el panel en
  `127.0.0.1:8790`. Instalación única con
  `scripts/instalar-optimus-abrir.sh`.
- En Windows, `scripts/optimus-tuneles.ps1` abre los túneles ARTEX 8787
  y Optimus 8790 a la vez, con reapertura automática y sin guardar la
  contraseña. Servidor y puertos configurables.
- L1.1: el runtime del VPS (`estado.db`, evidencia, informes,
  resultados) ya no bloquea actualizar; solo bloquean cambios en
  archivos rastreados o sin rastrear que choquen con rutas del pull,
  listados en el error. `.gitignore` cubre ese runtime.
- L1.2: el instalador ya no hace `chmod +x` sobre el script rastreado
  (eso bloqueaba el `git pull` en el VPS): instala un envoltorio
  ejecutable fuera del repo que llama con `bash` al lanzador, y el
  lanzador tolera que su propio archivo difiera solo en el modo.
- 333 pruebas automatizadas en verde. Detalle en
  [`fase-l1-lanzador-un-comando.md`](fase-l1-lanzador-un-comando.md).

## Fase 12 — Red interna / AD ✅

- Sobre `7398574` (L1.2). Inventario solo de rangos del contrato:
  expansión CIDR con tope duro (256 defecto, 1024 máximo, truncado
  declarado), nmap seguro por host (DNS/Kerberos/LDAP/SMB/LDAPS/GC/
  RDP/WinRM, scripts `smb-security-mode`/`ldap-rootdse`) y DNS SRV
  de AD. `ldapsearch`/`smbclient` de solo lectura en la lista blanca
  del sandbox; credenciales solo en secreto montado, nunca en argv.
- Detectores: firma SMB, SMBv1, LDAP anónimo/simple sin TLS,
  SPN/Kerberoast y AS-REP sin solicitar hashes, delegación no
  restringida/restringida/transición, RBCD, cuentas privilegiadas y
  de servicio, GPO/ACEs peligrosas, derechos DCSync, confianza sin
  filtrado SID, RDP/WinRM, DNS recursivo.
- Importación BloodHound/SharpHound JSON, LDIF y nmap (texto/XML)
  con grafo AD (usuario/grupo/equipo/GPO/OU/dominio) y rutas más
  cortas a Domain Admins por BFS; registro en encargo sin duplicar.
  CLI bilingüe `red plan/analizar` y sección web `/red-ad`.
- Frontera: detección, validación segura y rutas. Sin relay,
  coerción, DCSync ni explotación destructiva automática; evidencia
  redactada sin hashes completos.
- 342 pruebas automatizadas en verde (fixtures sintéticos; sin
  laboratorio AD real en el VPS todavía). Detalle en
  [`fase-12-red-interna-ad.md`](fase-12-red-interna-ad.md).

## Fase S1 — Estabilidad ✅

- Sobre `af2c9db` (Fase 12). Comando `optimus diagnostico`
  (alias `diagnostic`, `--rapido`, `--json`, `--informe`,
  `--db`/`--evidencia` en solo lectura): auditoría E2E reproducible
  con datos sintéticos en directorio temporal, sin red ni gasto.
  Instalación limpia simulada, CLI ES/EN, flujo
  encargo→aprobación→parada→corrida simulada→informe/evidencia/
  grafo/benchmark, concurrencia SQLite/evidencia, datos grandes,
  17 rutas del panel con temas/idiomas/SSE/Ctrl+K/aprobaciones/
  perfiles/red-AD y tiempos, MCP, fixtures
  móvil/escritorio/host/WiFi/AD y persistencia tras reinicio.
- Fallos reales corregidos: secretos persistidos sin redactar en
  hallazgos/eventos/tareas/aprobaciones (redacción al persistir +
  claves `sk-…` sueltas y etiquetas en español), presupuesto
  NaN/infinito que anulaba el tope duro, manifiesto del benchmark
  dependiente del cwd (ahora también dentro del paquete) y versión
  de `pyproject.toml` desincronizada (ahora dinámica).
- 349 pruebas automatizadas en verde. Confirmación medida por el
  operador el 2026-12-17 en su VPS real: `optimus diagnostico`
  **10/10** con su base y evidencia reales en solo lectura, y
  corrida 17 contra Juice Shop con índice **94.2** (36 hallazgos:
  7 críticos, 15 altos, 11 medios y 3 bajos; cobertura 100 %,
  evidencia 100 %; US$0.0218 en 2.308 minutos), por encima del
  93.4 de la corrida 16. El laboratorio AD real sigue pendiente.
  Detalle y checklist en
  [`fase-s1-estabilidad.md`](fase-s1-estabilidad.md).

## Fase W4 — Empresas y reset seguro ✅

- Sobre `22fda18` (docs S1). Tabla `empresas` +
  `encargos.empresa_id`; migración automática de encargos existentes
  a **Laboratorio**. Selector visible, empresa activa en servidor y
  cookie HttpOnly/SameSite=Strict, crear/renombrar/archivar en
  Ajustes, encargo nuevo asignado a la empresa activa.
- Aislamiento total: Resumen, Encargos, Aprobaciones, Hallazgos,
  Activos/Grafo, Benchmark, uso en Modelos, Evidencia, WiFi, Host,
  Red AD, Ctrl+K, API y SSE filtran por empresa activa; detalle y
  acciones de otra empresa responden 404. Benchmark sin JSON global:
  última corrida derivada de la empresa activa.
- Panel en cero: empresa nueva, archivar sin destruir, o reset
  seguro por empresa/global con confirmación escrita, CSRF y
  respaldo previo verificable (JSON filtrado + SQLite íntegro +
  copia de evidencia + manifiesto SHA-256 en `respaldos/`); la
  evidencia retenida se reencadena y sigue verificando.
- Icono sol/luna: causa raíz CSS/JS contradictoria corregida; luna
  en claro, sol en oscuros, contraste/hover/focus en los 5 temas.
- CLI bilingüe `empresas listar/crear/renombrar/archivar/reset` y
  `encargo crear --empresa`. Diseño W3, velocidad W2.1 y seguridad
  localhost intactos.
- 359 pruebas automatizadas en verde. Detalle en
  [`fase-w4-empresas-reset.md`](fase-w4-empresas-reset.md).


## Fase W4.1 — CSRF de empresas ✅

- Causa raíz del 403 al crear empresa: los seis formularios W4
  (selector, crear, renombrar, archivar, reset y reset global)
  insertaban `{app.csrf}` —la representación del método— en vez de
  `{app.csrf()}`. Con cookie de sesión la validación rechazaba el
  envío; las pruebas anteriores inyectaban el CSRF correcto y no
  extraían el formulario servido.
- Auditoría de todos los POST renderizados (empresas, encargos,
  aprobaciones, modelos y detalle de encargo): cada formulario lleva
  ahora el valor CSRF válido. Login queda fuera por diseño (es el
  formulario que crea la sesión).
- Un CSRF inválido o caducado sigue recibiendo **403** y no muta
  nada, pero con página amable bilingüe para volver/recargar en vez
  de texto pelado. Tras reiniciar el panel, cookie/formulario viejos
  no pasan; al entrar de nuevo el formulario servido funciona.
- 364 pruebas automatizadas en verde. Detalle en
  [`fase-w4-1-csrf-empresas.md`](fase-w4-1-csrf-empresas.md).

## Fase W5 — Grafos hacker y login robot ✅

- Sobre `989cc33` (W4.1), por Claude Code (`e575c3f`), verificado por
  Sasha: ocho diseños de grafo (Terminal hacker, Núcleo Prime y Mapa
  de ataque nuevos) y login con robot mecánico original animado.
- Diff solo web/pruebas/docs; empresas, CSRF, cookies, token y
  autenticación intactos. 370 pruebas automatizadas en verde.
  Detalle en [`fase-w5-disenos-acceso.md`](fase-w5-disenos-acceso.md).

## Fase AD-Lab — Active Directory real ✅

- Samba AD DC reproducible para Contabo 4 vCPU/8 GB: red Docker
  interna `10.77.10.0/28`, DC `10.77.10.10`, dominio
  `lab.optimus.invalid`, sin puertos públicos y sandbox con egress
  solo al contrato AD.
- Semilla usuarios/grupos/equipos/SPN/AS-REP/delegación/GPO y
  configuraciones débiles controladas; secretos generados localmente
  e ignorados por Git. Scripts levantar/verificar/corrida/detener/reset.
- Benchmark esperado vs detectado: 15 hallazgos Fase 12 desde
  nmap/LDIF reales del sandbox. Primera corrida en el VPS por medir.
- AD-Lab.3: limpieza acotada de contenedores/red huérfanos tras
  fallo de red, sin borrar volúmenes ni secretos fuera del reset.
- AD-Lab.4: `samba-ad-provision` y recomendados del DC nombrados en
  el Dockerfile (con `--no-install-recommends` el provision fallaba
  sin el esquema AD).
- AD-Lab.5: nmap del sandbox sin file capabilities (`setcap -r` en
  build) y plan/corrida con `--unprivileged -sT`; con
  `no-new-privileges` + `cap_drop: ALL` el kernel rechazaba el exec.
  Sin NET_RAW ni privilegios amplios.
- AD-Lab.6: healthy solo tras semilla completa (marcador en el
  healthcheck), semilla con reintentos idempotentes, ventana de
  estabilidad en levantar y diagnóstico persistente redactado
  (`lab/ad/resultados/diagnostico-ad.log`) al fallar y antes de
  detener/reset; el DC ya no puede dar OK y salir en silencio.
- AD-Lab.7: semilla instrumentada por pasos (`[semilla]` en stderr,
  sin claves), UAC por LDAP autenticado en vez de modificar
  `sam.ldb` en directo con python-ldb mientras Samba corre (causa
  probable del "Aborted (core dumped)" en los 5 intentos), GPO con
  espera de SYSVOL, reintentos acotados y enlace verificado, y
  verificación de estado tras cada paso.
- AD-Lab.8: semilla idempotente al reintentar sobre el dominio ya
  sembrado a medias: miembro ya presente y equipo ya existente
  (`WS01$` en `computer list`, búsqueda LDAP por `sAMAccountName`)
  son éxito verificado, y SPN/delegaciones/GPO comprueban el estado
  antes de crear (GUID de GPO reutilizado, enlace no repetido).
- AD-Lab.9: GPO con credenciales de administrador (PASSWD_FILE,
  nunca en argv) y verificación GUID+nombre en listall/show
  antes de enlazar; un GUID fantasma se diagnostica
  (sysvolcheck + Policies), se descarta solo esa GPO de
  laboratorio y se recrea.
- 415 pruebas automatizadas en verde. Detalle en
  [`fase-ad-lab.md`](fase-ad-lab.md).

## Fase L1.3 — Túnel con keepalive ✅

- `scripts/optimus-tuneles.ps1` completa el keepalive SSH:
  `ServerAliveInterval=30`, `ServerAliveCountMax=3`,
  `TCPKeepAlive=yes` y `ExitOnForwardFailure=yes`, con la reapertura
  automática conservada. El latido cada 30 s evita que el NAT de un
  hotspot móvil mate el túnel sin tráfico a los pocos minutos.
- Comandos SSH de la guía de instalación y de las fases 7/9 con las
  mismas opciones. Versión 0.17.10, 415 pruebas.

## Fase W6 — Diseño S+ del panel ✅

- Sobre `689adaf` (AD-Lab.5): solo presentación en `optimus/web.py`.
  Incluye:
  - un sistema de diseño con tokens de color, tipografía, espaciado,
    radios, sombras y movimiento para los cinco temas;
  - un login en una sola escena, con robot original más grande y
    estados de carga y error;
  - una cabecera de una sola fila y la empresa activa en la barra
    lateral;
  - la "Postura de riesgo" con próximos pasos calculados del estado real;
  - hallazgos presentados como informe;
  - empresas con zona de peligro en Ajustes;
  - iconos SVG en lugar de emojis.
- Rutas, formularios, CSRF, cookies, token, SSE, grafos y empresas
  quedan intactos. La velocidad es igual a la de antes dentro del ruido.
  398 pruebas automatizadas en verde. Detalle en
  [`fase-w6-diseno-s-plus.md`](fase-w6-diseno-s-plus.md).

## Fase W7 — Más idiomas en el panel ✅

- Interfaz web en español, inglés, **chino simplificado (zh-CN)**,
  portugués de Brasil, francés y alemán, con paridad completa de
  claves y marcadores.
- Selector de idioma en la cabecera y en el acceso; severidades,
  paginación y rótulos fijos traducidos sin cambiar los valores
  guardados.
- La CLI y los informes siguen en ES/EN. Detalle en
  [`fase-w7-idiomas.md`](fase-w7-idiomas.md).

## Fase W9 — Asistente de nuevo encargo ✅ (actual)

- **Encargos → Nuevo encargo** pasa de formulario largo a un
  asistente de cinco pasos con progreso visible: Plantilla, Datos,
  Contrato, Configuración y Revisión.
- Tarjetas de plantillas con aplicar en un clic y eliminar con
  diálogo de confirmación; chips de categoría y contadores; zona
  para soltar el contrato JSON con validación en vivo y resumen del
  alcance; modelos con su precio real; barra de acciones fija con
  Guardar plantilla y Crear encargo.
- Sin cambios de lógica W8: mismos campos, rutas, CSRF y
  aislamiento por empresa; la contraseña de la cuenta de prueba
  sigue solo en memoria. Funciona sin JavaScript. Seis idiomas.
  430 pruebas. Detalle en
  [`fase-w9-asistente-encargo.md`](fase-w9-asistente-encargo.md).

## Pendientes explícitos

- **Ampliar idiomas de Optimus** ✅ hecho en el panel web (Fase W7:
  zh-CN, pt-BR, fr, de) y en la CLI (Fase W20: las 210 claves de la
  CLI en los seis idiomas, con paridad de claves y marcadores). El
  cuerpo del informe sigue en es/en por decisión: lo redacta el motor
  en español (títulos, pasos de ataque, defensa, cobertura), así que
  internacionalizarlo mezclaría idiomas; se deja para una fase aparte.
- **Guía de instalación limpia para terceros** ✅ hecha:
  [`guia-instalacion.md`](guia-instalacion.md), paso a paso completo
  —requisitos de Python/Docker, clonación, clave API propia, sandbox,
  panel localhost, laboratorio y solución de problemas—, enlazada
  desde el README en español e inglés.

- **AD-Lab.10** ✅: secreto LDAP/SMB del sandbox como secreto de
  Compose 0400 de `operador` (uid 1000 fijo); antes el bind mount
  600 de root dejaba a `ldapsearch` con «Permission denied».
  Versión 0.17.11, 416 pruebas.

- **Fase W8 plantillas guardadas** ✅: en Encargos se guarda una
  plantilla por empresa (nombre, descripción, contrato JSON, tope
  USD, concurrencia, iteraciones y modelo), se aplica para rellenar
  el formulario de nuevo encargo y se elimina con CSRF y
  confirmación. La descripción queda visible en la tarjeta y el
  detalle del encargo creado. Aislamiento total por empresa y
  textos en los seis idiomas. Versión 0.18.0, 420 pruebas.

- **AD-Lab.11** ✅: Compose fuera de Swarm ignoraba uid/gid/mode de
  los secretos; entrypoint del sandbox copia LDAP/SMB a tmpfs 0400
  de `operador` y baja privilegios, sin warnings. Versión 0.18.1,
  421 pruebas.

- **AD-Lab.12** ✅: el sandbox salía por `chmod` EPERM sobre la raíz
  del tmpfs (sin FOWNER tras cap_drop ALL); el tmpfs nace
  uid/gid 1000 mode 0700 desde Compose y el entrypoint no toca el
  mount. Versión 0.18.2, 431 pruebas.
- **AD-Lab.13** ✅: root sin DAC_OVERRIDE no entraba al tmpfs 0700
  de operador (`install: Permission denied`); el secreto pasa por
  pipe a un proceso setpriv operador que crea el destino 0400, sin
  capabilities nuevas y sin CHOWN. Versión 0.18.3, 432 pruebas.

- **AD-Lab.14** ✅: el ejecutor del agente (panel, CLI y
  diagnóstico) hacía `docker exec` sin `--user` y heredaba el
  `user: "0:0"` del compose AD: corría como root y, sin
  DAC_OVERRIDE, no leía los secretos 0400 de `operador`. Ahora
  ejecuta siempre con `--user operador`. Versión 0.18.4, 433
  pruebas.
- **AD-Lab.15** ✅: el entrypoint pedía `--bounding-set=-all` a
  setpriv, que exige SETPCAP (retirado por cap_drop ALL): EPERM y
  sandbox exit 127 en el VPS. Fuera el bounding-set; al bajar a
  operador las efectivas quedan en 0 y no-new-privileges impide
  recuperarlas. Versión 0.18.5, 434 pruebas.

- **AD-Lab benchmark real** ✅: corrida del operador en su VPS
  (2026-12-17, AD-Lab.15 v0.18.5): **15/15 (100%)**, DC sano,
  egress solo al contrato, sandbox sin internet, EXIT:0.
- **Fase 13 post-explotación de laboratorio** ✅: cadenas de
  impacto deterministas AD/web desde hallazgos, rutas de escalada
  y movimiento lateral, pruebas seguras con marcador/limpieza,
  puerta dura por contrato (`post_explotacion` + prohibir
  exfiltración/destrucción), evidencia SHA-256, CLI
  `post-explotacion plan|benchmark`, benchmark sintético 16/16.
  Sin exfiltración, destrucción ni persistencia real. Panel web
  intacto. Versión 0.19.0, 442 pruebas. Detalle en
  [`fase-13-post-explotacion.md`](fase-13-post-explotacion.md).
- **README limpio + egress automático** ✅: portada ES/EN corta
  (estado con tabla de métricas y capacidades en viñetas; el muro
  histórico fase por fase vive en
  [`historial.md`](historial.md) sin perderlo) y, al lanzar una
  corrida real desde el panel o la CLI, Optimus aplica y verifica
  el egress del contrato en el sandbox (argv fijos de Docker,
  script por stdin, sin shell libre, host intacto) antes de gastar
  modelo; si falla aborta con gasto cero, tareas pendientes y
  evento visible (`egress_aplicado`/`corrida_abortada_egress`).
  Manual equivalente: `optimus egress contrato.json --aplicar`.
  Versión 0.19.1, 450 pruebas.
- **Plantillas ejemplo W10** ✅: Website, PC/máquina, WiFi y
  Redes internas/AD integradas en el paso 1 del asistente;
  aplicar rellena datos/descripción/meta/configuración y genera
  contrato JSON válido editable (placeholders `.invalid`/IP de
  laboratorio, ventana vigente 30 días, acciones/límites
  conservadores); guardar copia a la empresa activa con CSRF y
  aislamiento W8. Seis idiomas. Versión 0.20.0, 456 pruebas.
  Detalle en
  [`fase-w10-plantillas-ejemplo.md`](fase-w10-plantillas-ejemplo.md).
- **Sandbox automático** ✅: la corrida real (web/CLI) y
  `optimus-abrir` levantan `optimus-sandbox` con Compose si está
  detenido, esperan a que responda como `operador` (salud) y solo
  entonces aplican el egress del contrato; si no arranca o no
  queda sano, aborta con gasto cero. Versión 0.21.0, 460 pruebas.
- **Guardarraíl de placeholders** ✅: crear un encargo desde una
  plantilla ejemplo sin sustituir (`ejemplo.invalid`,
  `RED-EJEMPLO`, BSSID de ejemplo, IP/CIDR de laboratorio,
  autorización de ejemplo) queda marcado y la simulación está
  permitida y marcada; la corrida real se bloquea antes de
  gastar modelo con el mensaje de qué sustituir por qué
  (evento `corrida_abortada_placeholders`). Un laboratorio real
  con esos valores se confirma en el contrato con
  `"placeholders_confirmados": true`. Versión 0.21.2, 472 pruebas.
- **Galería visual** ✅: capturas reales del panel con datos demo
  sintéticos (login, dashboard, nuevo encargo, grafo, hallazgos y
  red interna/AD; empresa «Empresa Demo», `ejemplo.invalid`, sin
  tokens ni datos de cliente), optimizadas en
  `assets/galeria/`, sección Ejemplos en README ES/EN y galería
  completa en [`galeria.md`](galeria.md) /
  [`galeria.en.md`](galeria.en.md). Versión 0.22.1, 479 pruebas.

- Informe Pulso (encargo 21): hallazgos equivalentes agrupados (HTTP/CSP), «cómo se ataca/corrige» específico por hallazgo, sin diagnóstico NoSQL/SSRF de Juice Shop cuando no aplica y aviso si la intensidad fue suave pese a contrato intenso. Versión 0.22.2, 482 pruebas.

- Fase 15 agente local WiFi/LAN: corre en la PC dentro de la red autorizada (Windows netsh / Linux nmcli, pasivo sin desautenticación), LAN acotada al CIDR/IP del contrato (máx. 256 hosts), JSON importable al encargo/panel/informe, guía PowerShell en `docs/agente-local-wifi-lan.md`. Versión 0.23.0, 486 pruebas.
- Fase 16 navegador headless: Chromium en la imagen sandbox tras envoltorio cerrado `optimus-navegador` (argv validado, ritmo del contrato, egress como frontera), crawl del DOM renderizado por JS/flujos SPA mismo host/puerto, DOM XSS confirmado con marcador inocuo `data-optimus-dom`, cobertura/evidencia en informe y degradación honesta sin Chromium. Guía en `docs/fase-16-navegador-headless.md`. Versión 0.24.0, 495 pruebas.
- Fase W10 contador en vivo y aprobar prueba desde hallazgo: en el detalle del encargo, junto a «en_curso», un contador muestra transcurrido/límite y «quedan mm:ss» cada segundo sin recargar, con estado real (trabajando / esperando modelo / detenido / terminado / inactivo), latido SSE y aviso «sin actividad hace X» tras 60 s sin eventos; al llegar al tiempo límite hay parada automática registrada como `parada_tiempo` en la evidencia SHA-256. Ruta de solo lectura `/api/corrida`. Cada hallazgo confirmado ofrece «Aprobar siguiente prueba»: crea una aprobación de un solo uso revalidada por la puerta (objetivo, acción, ritmo; lo prohibido o fuera de contrato nace denegado) y lanza la cadena de post-explotación de laboratorio (Fase 13) en segundo plano, con cada paso en la evidencia y el avance en vivo con el contador; botón de parada siempre visible, sin exfiltración ni destrucción. Contabilidad de iteraciones del crawl headless corregida (1 acción = 1 iteración). Textos nuevos en los seis idiomas. Versión 0.25.0, 507 pruebas.
- Fase W11 tráfico HTTP como evidencia: tabla `intercambios_http` en SQLite por encargo/empresa (método, URL, cabeceras y cuerpo de petición y respuesta acotados, estado, duración, tamaño, herramienta y hash de la cadena). Captura desde un único punto real (EjecutorSandbox.ejecutar): curl con petición/respuesta completas y el resto de herramientas HTTP (sqlmap, nikto, whatweb, gobuster, ffuf, testssl, navegador) con objetivo y salida; la simulación se marca sin tráfico real. Secretos (Authorization, Cookie, tokens, claves) redactados antes de persistir en base, panel e informe. Panel: pestaña Tráfico/Evidencia con lista filtrable (método, estado, host, texto), detalle petición/respuesta lado a lado, copiar como curl reproducible y enlace desde cada hallazgo a su intercambio probatorio. Informe: cada hallazgo cita su intercambio (método, URL, estado) y el curl de reproducción. Retención acotada por encargo (500 intercambios) y por cuerpo (8 KiB). Aislamiento por empresa, CSRF intacto, textos en los seis idiomas. Versión 0.26.0, 518 pruebas.
- Fase W12 más grafos hacker y tokens en Resumen: al selector de diseños del grafo se suman cuatro, cambiables sin recargar y con las animaciones, filtros, zoom, arrastre, pausa y `prefers-reduced-motion` ya existentes — **Matriz** (rejilla de terminales con barrido), **Circuito** (nodos chip con pistas y pulsos de energía), **Radar** (barrido circular continuo que ilumina los nodos) y **Telaraña viva** (física de resortes que mueve los nodos y los repele del cursor) —, hasta doce diseños. En Resumen vuelve la tarjeta **Tokens usados**: tokens de entrada/caché/salida y total, costo estimado y llamadas de la empresa activa, desglose por modelo (eco/pro/local) y por encargo con barra contra su tope, y avisos al 80% (aviso) y 95% (crítico) del tope de gasto; se actualiza en vivo por `/api/estado` mientras corre. Sin claves ni datos de otras empresas (aislamiento por `empresa_id`), CSRF/CSP/token intactos, panel solo en 127.0.0.1 sin recursos externos, textos nuevos en los seis idiomas. Versión 0.27.0, 528 pruebas.
- Fase W13 análisis dinámico móvil autorizado: sobre el análisis estático de la Fase 11 (APK/AAB/IPA) se añade una corrida dinámica Android por `adb` dentro del sandbox y su egress. El contrato gana el objetivo `movil` con paquete/bundle exacto, `plataforma` (android/ios), `binario_sha256` y `backend` (host/puerto) autorizado; sin contrato vigente no se instala ni ejecuta nada y la puerta exige coincidencia exacta de backend. Envoltorio cerrado `optimus-adb` (argv validado, ritmo del contrato, egress como frontera) instala, arranca y observa la app, verifica el hash del binario instalado y captura el tráfico hacia el backend autorizado, que se enlaza a la tabla `intercambios_http` (W11) y a los hallazgos. Pruebas dinámicas: almacenamiento local inseguro, logs con secretos, cleartext real, pinning ausente, componentes exportados invocables, deep links inseguros y WebView insegura; los secretos se redactan antes de persistir. Sin emulador/dispositivo degrada con mensaje claro (`movil_degradado`) y nunca finge corrida; iOS queda documentado como hueco sin prometer. Plantilla de ejemplo «App móvil Android» en los seis idiomas con guardarraíl de placeholders. Aislamiento por empresa, CSRF/CSP/token intactos, panel solo en 127.0.0.1, evidencia SHA-256. Versión 0.28.0, 543 pruebas.
- Fase W13.1 corrección del validador móvil del panel: el asistente de nuevo encargo rechazaba `objetivos[].tipo = "movil"` («tipo no válido (ip, cidr, dominio, wifi)») e impedía crear o simular la plantilla «App móvil Android». El validador cliente del asistente ahora toma la lista de tipos y plataformas y las expresiones de paquete/hash del servidor (`contrato.py`) por `asis-textos` —una sola fuente de verdad— y valida los campos móviles (paquete/bundle, plataforma android/ios, binario_sha256, backend host/puerto) con errores claros en los seis idiomas. Regresión: aplicar y simular cada plantilla ejemplo (incluida la móvil) sin error. Versión 0.28.1, 546 pruebas.
- Validación v0.24.0→v0.28.1 de punta a punta: suite completa (546) en verde y diagnóstico 10/10; validación en navegador real (Chromium headless) contra un laboratorio demo sembrado — los doce diseños de grafo (incluidos Matriz, Circuito, Radar y Telaraña viva) activan, dibujan nodos, pausan y respetan «reducir movimiento» sin errores de JavaScript; tarjeta Tokens en Resumen con valores por modelo/encargo; tráfico HTTP renderizado en el detalle con el `Authorization: Bearer` sustituido por `[REDACTADO]`; degradación honesta de móvil dinámico (`movil_degradado`) visible en la evidencia. Guía de validación para PC/VPS en [`docs/validacion-v0.28.md`](docs/validacion-v0.28.md), con comando exacto, qué ver y qué foto mandar por punto. Pendiente de hardware real (no disponible en el entorno de desarrollo): crawl headless real con Chromium en el sandbox, corrida Android real por adb y agente local sobre WiFi/LAN real.
- Fase W14 CVSS v3.1 calculado (idea de pentest-swarm, código propio): `optimus/cvss.py` calcula la puntuación base CVSS v3.1 con la fórmula oficial, sin dependencias. Cada hallazgo guarda vector y base (columnas nuevas con migración); sin vector se asigna uno orientativo por severidad y un vector explícito ajusta la severidad a su puntuación. Informe y panel citan CVSS. Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.29.0, 553 pruebas.
- Fase W15 oráculos de verificación con insignia VERIFICADO (idea de pentest-swarm, código propio): `optimus/verificacion.py` confirma hallazgos por medios no-LLM (respuesta diferencial, tiempo con separación total de muestras, fuera de banda por marcador único). Columnas `verificado`/`metodo_verificacion`/`detalle_verificacion` con migración; `marcar_verificado` pasa el hallazgo a confirmado. El DOM XSS del navegador headless se marca VERIFICADO automáticamente. Panel e informe muestran la insignia; seis idiomas. Versión 0.30.0, 561 pruebas.
- Fase W16 exportación SARIF 2.1.0 + acción CI (idea de pentest-swarm, código propio): `optimus/sarif.py` serializa los hallazgos de un encargo al estándar SARIF 2.1.0 con `logicalLocations` (host:puerto), `partialFingerprints` y `properties.security-severity` tomada de la base CVSS (W16 ordena los resultados en GitHub Code Scanning), más `verificado`/`metodo-verificacion`/`cvss-vector`. Mapeo de severidad a nivel: critica/alta→error, media→warning, baja→note, informativa→none. CLI `optimus sarif <id> [--salida]` (stdout por defecto) y ruta de panel `/encargo/<id>/sarif` con descarga adjunta y aislamiento por empresa (404 si es de otra). Ejemplo de flujo de trabajo en `deploy/github-action/optimus-sarif.yml` que exporta y sube con `github/codeql-action/upload-sarif`, sin ejecutar pentests en CI. Texto `sarif_descargar` en los seis idiomas. Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.31.0, 566 pruebas.
- Fase W17 vertical API BOLA/IDOR y BFLA diferenciales (idea de pentest-swarm, código propio): sobre la detección previa (IDOR sin sesión, mass assignment, introspección GraphQL) se añade autorización rota confirmada por diferencial con la sesión de laboratorio propia. `cadena.acciones_autorizacion` genera sondas de solo lectura marcadas con `X-Optimus-Probe` — BOLA/IDOR (CWE-639): objeto de otro id vs. control inexistente; BFLA (CWE-285): función de administración con token de usuario normal —; `_detectar_autorizacion_lote` confirma por diferencial y el hallazgo nace VERIFICADO (W15). Evidencia redactada a estados/tamaños, sin volcar datos ajenos; sondas acotadas al objetivo, por la misma puerta y lista blanca, solo con sesión propia. Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.32.0, 571 pruebas.
- Fase W18 playbooks por escenario (idea de pentest-swarm, código propio): presets que parten de una plantilla ejemplo y solo ajustan el enfoque (modo, cobertura, iteraciones, tope, tiempo) sin tocar las acciones prohibidas ni el objetivo placeholder. Cuatro: Bug bounty web (impacto alto, modo meta), OWASP Top 10 (cobertura completa), Seguridad de API (BOLA/BFLA/GraphQL/JWT sobre la plantilla API) y Resolver CTF (lab). Se aplican como cualquier ejemplo (?ejemplo=<clave>, /plantillas/ejemplo/<clave>); el asistente los muestra en su propia sección y en el desplegable, en los seis idiomas. Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.33.0, 576 pruebas.
- Fase W19 PoC reproducible por hallazgo (idea de pentest-swarm, código propio): `optimus/poc.py` arma un script bash autocontenido por hallazgo (cabecera de seguridad de uso autorizado y no destructivo, severidad/CWE/CVSS, HOST/PUERTO, pasos, comando de reproducción reusando forma_de_ataque, qué confirma y cómo se corrige; sin tokens). CLI `optimus poc <id> [--hallazgo N] [--salida]` (stdout por defecto) y ruta de panel `/encargo/<id>/poc` que entrega todos los PoC como un .sh aislado por empresa (404 si es de otra), más botón Descargar PoC en el detalle. Texto poc_descargar en los seis idiomas. Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.34.0, 582 pruebas. Con esto quedan aplicadas las seis ideas de pentest-swarm: CVSS v3.1 (W14), oráculos de verificación (W15), SARIF+CI (W16), vertical API BOLA/BFLA (W17), playbooks (W18) y PoC reproducible (W19).
- Fase W19.1 pulido del asistente: se sirve /favicon.ico (logo SVG, sin token, antes de la auth) para que la consola del navegador no muestre un 404; y la barra de acciones del asistente de nuevo encargo (Anterior/Guardar plantilla/Siguiente/Crear encargo) pasa a fondo opaco con sombra superior en vez de vidrio translúcido, para que se lea como un pie fijo y no parezca flotar sobre las tarjetas. Verificado en Chromium: consola sin errores y barra fija al fondo del panel. Versión 0.34.1, 583 pruebas.
- Fase W20 la CLI habla los seis idiomas: `optimus/i18n.py` suma `zh-CN`, `pt-BR`, `fr` y `de` a los `es`/`en` ya existentes, con las 210 claves traducidas y validadas por paridad de claves y de marcadores `{...}` (ninguna cadena pierde ni inventa un marcador de formato). `SUPPORTED_LANGUAGES` pasa a los seis y `normalize_language` ahora resuelve variantes regionales por coincidencia exacta y luego por idioma base (`zh`/`zh-TW`→`zh-CN`, `pt`/`pt-PT`→`pt-BR`, `fr-FR`→`fr`, `de-DE`→`de`; lo no soportado cae a `es`). El selector `--lang` acepta los seis y el texto de ayuda los lista. El cuerpo del informe del encargo se mantiene en es/en por decisión (lo genera el motor en español; internacionalizarlo mezclaría idiomas). Prueba de regresión `tests/test_fase_w20.py` (paridad, marcadores, formateo, normalización de variantes y que las traducciones nuevas no son copia del español). Versión 0.35.0, 592 pruebas.
- Fase W21 informe descargable (HTML autónomo e imprimible): `optimus/informe_html.py` convierte el informe Markdown del encargo a un documento HTML autocontenido —CSS embebido, tipografía del sistema, sin CDN, fuentes remotas ni scripts externos— con botón «Imprimir / Guardar como PDF» (la generación de PDF la hace el navegador; honesto, no se promete un PDF binario propio). El conversor reconoce solo un subconjunto seguro de Markdown (títulos, listas, tablas, bloques de código, cita, negrita y código en línea) y **escapa todo el contenido**: el texto no confiable de los hallazgos (títulos, evidencia, URLs) nunca puede inyectar HTML vivo. `Reporte.generar_informe_html(encargo_id, lang)` arma el documento con título y fecha; `guardar_informe` acepta `formato` (md/html). CLI `optimus informe generar <id> --salida x.html` (detecta html por la extensión) o `--formato html`. Ruta de panel `/encargo/<id>/informe.html?lang=<idioma>` servida inline y aislada por empresa (404 si es de otra), con botón «Informe HTML» en el detalle; las etiquetas del documento (encabezado, botón, nota) están en los seis idiomas. Prueba `tests/test_fase_w21.py` (conversor, escape anti-inyección, documento sin recursos externos, etiquetas por idioma, ruta imprimible, idioma por query, aislamiento por empresa y botón en el detalle). Versión 0.36.0, 601 pruebas.
- Fase W22 comparar corridas: cada corrida cierra con un evento `corrida_fin` que desde ahora lleva en sus datos una instantánea (`snapshot_hallazgos`) de los hallazgos y su estado en ese momento. `optimus/comparar.py` hace el diff entre dos corridas por **identidad** del hallazgo (título+host+puerto+CWE) y clasifica **nuevos** (en B y no en A), **corregidos** (estaban en A y en B figuran `corregido`) y **aún abiertos** (en ambas y siguen abiertos/confirmados); para corridas previas sin instantánea la reconstruye de forma aproximada por fecha y marca `aproximada`. CLI `optimus comparar <id> [--a ID --b ID]` (por defecto las dos últimas corridas) en los seis idiomas. Panel: tarjeta «Comparar corridas» en la pestaña Hallazgos del detalle, con selectores A/B por GET (`?cmp_a=&cmp_b=`), chips de resumen e insignias de severidad por grupo; sin selección compara las dos más recientes. Solo lectura, no toca la lógica de corrida. Prueba `tests/test_fase_w22.py` (identidad por contenido, diff nuevos/corregidos/abiertos, listado de corridas, corrida inexistente, fallback aproximado y la tarjeta/selección en el panel). Versión 0.37.0, 609 pruebas.
- Fase W23 re-test de corrección: `optimus/retest.py` relanza la prueba de un solo hallazgo para comprobar si sigue presente tras una corrección y, cuando queda cerrado, deja la **evidencia del cierre** en la cadena SHA-256. Siempre pasa por la puerta del contrato (objetivo/acción/ritmo; fuera de alcance nace denegado). Dos vías: **sonda automática** (en modo real re-ejecuta la prueba del hallazgo vía `sonda_sandbox` sobre el objetivo y decide por el resultado; si no se reproduce → `corregido`, si sigue → queda `confirmado`) y **atestiguado por el operador** (cuando no hay sonda real; el clic atestigua la corrección y queda registrado como tal, nunca se finge una sonda). Panel: botón «Re-probar corrección» en cada hallazgo abierto/confirmado del detalle (ruta `/hallazgo/<id>/retest`, CSRF, aislamiento por empresa 404), con confirmación; un hallazgo ya corregido muestra la insignia «Corregido (re-probado)». Enlaza con W22: lo que se cierra aquí aparece como «corregido» al comparar corridas. Nueve claves `retest_*` en los seis idiomas. Prueba `tests/test_fase_w23.py` (sonda cierra/mantiene, atestación, degradación sin sonda, estado no apto, denegación fuera de contrato, sonda que falla, y en el panel: botón, cierre atestiguado con evidencia, autenticación y aislamiento). Versión 0.38.0, 620 pruebas.
- Fase W24 portada estilo landing de producto: se rediseñó el README (`README.md` y `README.en.md`) a una presentación de producto —hero con eslogan, fila de badges, declaración «No solo escanea. Explota dentro del contrato — y lo prueba.», enlaces rápidos, secciones con diagramas, tabla comparativa frente a un escáner tradicional y tabla de casos de uso— inspirada en la densidad y claridad de un landing moderno, pero con **texto, marca, paleta y arte originales de Optimus Prime** (azul/rojo/acero/oro); nada copiado de otros proyectos. Cuatro gráficos SVG propios generados sin dependencias en `assets/landing/` (y su variante en inglés en `assets/landing/en/`): **velocidad** (curva honesta de pruebas acumuladas por versión, de 63 en v0.2 a 620 en v0.38, con los conteos reales de `def test_`), **arquitectura** (dos redes y ciclo de evidencia), **ciclo** (propone → puerta → ejecuta → evidencia → verifica) y **enjambre** (especialistas sobre el grafo compartido). Facts actualizados (v0.38.0, 620 pruebas, diagnóstico 10/10, doce diseños de grafo, seis idiomas, CVSS/SARIF/PoC/tráfico HTTP/informe descargable/comparar/re-test). Cada SVG verificado en Chromium. Solo documentación y recursos de portada; no se tocó la lógica de seguridad ni el panel. La prueba de portada de AD-Lab se actualizó de «ocho» a «doce» diseños de grafo (conteo real). Versión 0.38.0, 620 pruebas.
- Fase W25 pentest continuo y alertas (idea de pentest-swarm, código propio): corridas programadas recurrentes y una bandeja de avisos por empresa. `optimus/estado.py` suma tres tablas aisladas por empresa —`programaciones` (cadencia diaria/semanal/cada N horas, próxima/última, activa, simulación), `alertas` (tipo, severidad, título/detalle redactados, `clave` única para deduplicar, leída/entregada) y `ajustes_empresa` (clave/valor, para el webhook)—. `optimus/programacion.py` calcula la próxima ejecución y `correr_vencidas(estado, lanzar, …)` lanza las vencidas mediante un callback inyectado (real o simulado) sin demonio permanente: el operador las dispara con `optimus programar correr` desde un cron del sistema, y **cada corrida pasa por la misma puerta de contrato y el mismo tope de gasto** que una normal. `optimus/alertas.py` evalúa al cerrar cada corrida (enganche tras `corrida_fin`): compara con la corrida anterior vía W22 y crea un aviso de **hallazgos nuevos** (severidad = la más alta de los nuevos) o de línea base/sin cambios, y avisos de **gasto al 80 % y 95 %** del tope del encargo, todos deduplicados por `clave`. Entrega opcional por **webhook** (HTTP POST JSON por `urllib`, dentro del egress; secretos redactados, sin claves ni tokens). CLI: `optimus programar crear/listar/correr/eliminar` y `optimus alertas listar`. Panel: pestañas **Programaciones** (crear/pausar/eliminar con CSRF) y **Alertas** (bandeja con insignia de no leídas en la navegación, marcar leída/todas), más el campo de webhook en Ajustes; aislamiento por empresa (404 a lo ajeno), token/CSRF/CSP intactos, panel solo en 127.0.0.1. Textos nuevos en los seis idiomas (CLI y panel) con paridad de claves y marcadores. Prueba `tests/test_fase_w25.py` (próxima ejecución por cadencia, vencidas y reprogramación, fallo del lanzador sin detener, umbrales 80/95 con dedup, aviso de hallazgo nuevo entre corridas, webhook con abridor falso y fallo tolerado, redacción, aislamiento por empresa, enganche de la corrida, páginas del panel, CSRF/token y paridad i18n). Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.39.0, 646 pruebas.
- Fase W26 informe de cumplimiento (idea de pentest-swarm, código propio): `optimus/cumplimiento.py` relaciona cada hallazgo —por su **CWE**— con controles de cuatro marcos de uso común: **SOC 2** (Trust Services Criteria), **ISO/IEC 27001:2022** (Anexo A), **PCI DSS v4.0** y la **HIPAA Security Rule** (45 CFR Part 164). El catálogo va embebido (sin red ni dependencias); los identificadores de control son públicos de cada norma y las etiquetas son descriptivas propias (no se copia texto normativo). El mapeo es **orientativo** y se declara como tal: no sustituye a un auditor. `controles_de(cwe)` devuelve, por marco, los controles implicados (con respaldo de gestión de vulnerabilidades/codificación segura si el CWE no está mapeado o falta); `resumen_cumplimiento(estado, encargo_id)` agrega solo las **brechas abiertas** (hallazgos abiertos/confirmados) por marco y control, con la severidad más alta y los hallazgos que lo tocan. Informe: cada hallazgo añade una línea **Cumplimiento** con sus controles y hay una sección **## Cumplimiento (orientativo)** con una tabla por marco (control · severidad · nº de hallazgos). Panel: pestaña **Cumplimiento** con selector de encargo y una tarjeta por marco (tabla de controles con insignia de severidad y enlaces a los hallazgos), aislada por empresa. CLI `optimus cumplimiento <id> [--marco soc2|iso27001|pci|hipaa]`. Textos nuevos en los seis idiomas (CLI y panel). Prueba `tests/test_fase_w26.py` (cuatro marcos, mapeo por CWE y respaldo, agregación por severidad, solo brechas abiertas, sección e línea en el informe, página del panel, token, aislamiento por empresa y paridad i18n). Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.40.0, 660 pruebas.
- Fase W27 inteligencia CVE/KEV (idea de pentest-swarm, código propio): `optimus/cve_kev.py` correlaciona los servicios y versiones que el reconocimiento guarda en `objetivos[].servicios` (banners de nmap) con un catálogo **local y embebido** de CVEs públicas conocidas y del **catálogo KEV de CISA** (vulnerabilidades explotadas conocidas). Sin red ni dependencias: los identificadores CVE y la marca KEV son públicos y las descripciones son propias y breves (no se copia texto de terceros). La correspondencia es por **banner** (nombre de servicio + versión, todos los tokens como subcadena en minúsculas), con versión concreta siempre que es posible para reducir falsos positivos y alguna entrada por protocolo/servicio (EternalBlue por `microsoft-ds`, BlueKeep por `ms-wbt-server`); se declara como **señal para confirmar la versión exacta**, no un hallazgo probado, y no crea hallazgos ni toca la corrida. `correlacionar_texto(texto)` y `correlacionar_encargo(estado, encargo_id)` (ordena KEV primero, luego por severidad, con total y conteo KEV; `severidad_de(cvss)` por bandas CVSS v3.1). Informe: sección **## Inteligencia CVE/KEV** con una tabla (CVE · KEV · severidad · servicio · destino · detalle) o aviso de sin coincidencias. Panel: pestaña **Inteligencia CVE/KEV** (bajo Análisis) con selector de encargo, insignias de total/KEV y tabla con insignia de severidad, aislada por empresa (404 a lo ajeno), token/CSRF/CSP intactos, solo en 127.0.0.1. CLI `optimus cve <id> [--solo-kev]`. Textos nuevos en los seis idiomas (CLI y panel) con paridad de claves. Prueba `tests/test_fase_w27.py` (coincidencia Apache 2.4.49 → CVE-2021-41773 KEV, versión parcheada sin coincidencia, coincidencia por protocolo, texto vacío, bandas de severidad, catálogo sin duplicados y en minúsculas, orden KEV-primero, host/puerto en la coincidencia). Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.41.0, 669 pruebas.
- Fase W28 endurecimiento del acceso y empaquetado (idea de pentest-swarm, código propio): dos frentes sobre `optimus/web.py` y el empaquetado, sin tocar la lógica de seguridad del motor. **Acceso endurecido**: límite de intentos de inicio de sesión por origen (`AplicacionWeb.login_espera/registrar_login_fallido/limpiar_login`, bloqueo en memoria con candado; por defecto 5 intentos y 300 s) — superado el máximo, `POST /login` responde **429** con cabecera `Retry-After` y el token correcto también se rechaza mientras dura el bloqueo; el acierto limpia el contador. La cookie de sesión del panel pasa a llevar **vida acotada** (`cookie_sesion()` con `Max-Age`, por defecto 8 h; expira en el navegador y obliga a reautenticar) conservando `HttpOnly; SameSite=Strict` y el valor exacto `optimus_token=<token>` (compatibilidad). Nuevo **cierre de sesión** `POST /salir` (con CSRF) que borra la cookie (`Max-Age=0`) y vuelve al acceso, con botón «Cerrar sesión» en la barra superior (icono propio, seis idiomas). El token por cabecera/bearer (uso API/CLI) **no caduca ni se bloquea**: el endurecimiento afecta solo al formulario y la cookie del panel; escucha solo 127.0.0.1, CSP y X-Frame-Options intactos; nunca se expone el token. **Empaquetado**: `pyproject.toml` ya exponía el script de consola `optimus`, así que la instalación con **pipx** (`pipx install git+…`) queda verificada; nuevos `Dockerfile` (imagen oficial `python:3.12-slim`, solo stdlib, usuario no root `optimus`, volumen `/datos` para estado y evidencia, `ENTRYPOINT optimus`) y `.dockerignore`. El panel sigue atado a 127.0.0.1 también en el contenedor (se abre en Linux con `--network host`), documentado en ambos README con sección de instalación pipx/Docker. Prueba `tests/test_fase_w28.py` (bloqueo tras el máximo y `Retry-After`, token correcto rechazado durante el bloqueo, login bueno limpia y pone `Max-Age`, token API no afectado por el bloqueo, `/salir` borra la cookie y exige CSRF, métodos de conteo/limpieza por origen, vida de la cookie, y empaquetado: script de consola, Dockerfile sin dependencias externas con usuario no root y loopback, `.dockerignore`). Ver [`docs/ideas-de-pentest-swarm.md`](docs/ideas-de-pentest-swarm.md). Versión 0.42.0, 678 pruebas.
- Fase W29 importar captura del agente desde el panel WiFi (código propio): la pestaña **WiFi** (`/wifi`) deja de ser solo lectura y suma un formulario POST con CSRF para **subir el JSON del agente local** (equivalente a `optimus agente importar`) y/o un **CSV de airodump** (equivalente a `optimus wifi analizar-csv`) y registrarlos en el encargo elegido, sin usar la terminal. Reutiliza la lógica existente (`agente_local` para el JSON y `EspecialistaWiFi.analizar` para el CSV); selector de encargo destino aislado por empresa; revalida el contrato (ventana/acciones/objetivos) y lo fuera de alcance nace denegado, contado y en la cadena de evidencia. Parser multipart propio (sin `cgi`, retirado en Python 3.13); límite de tamaño de cuerpo ya existente; solo 127.0.0.1, token/CSRF/CSP/X-Frame-Options intactos; secretos redactados. i18n de las nuevas claves en los seis idiomas con paridad. Prueba `tests/test_fase_w29.py`. Versión 0.43.0.
- Fase W30 preparar el sandbox desde el panel y preflight de corrida real: para que el **modo real** no exija la terminal, el panel ahora construye/enciende el sandbox Docker por sí mismo. `AplicacionWeb` suma un runner de Docker inyectable (las pruebas inyectan uno falso; en producción llama a `docker compose`): `sandbox_disponible()` (comprueba Docker presente y el contenedor `optimus-sandbox` en marcha, con caché de la fase), `preparar_sandbox()` (lanza `docker compose -f docker-compose.sandbox.yml up -d --build` en un hilo en segundo plano, idempotente, guardando la fase listo/error y el final del log). Panel: tarjeta **Sandbox de ejecución** en el detalle del encargo, junto al formulario de corrida, con insignia de estado (listo/no preparado/preparando/sin Docker) y botón **Preparar sandbox**; ruta `GET /api/sandbox` (JSON de estado) y `POST /sandbox/preparar` (CSRF). Un pequeño script JS (`_JS_SANDBOX`) sondea `/api/sandbox` cada 3 s mientras prepara y actualiza la insignia sin recargar. **Preflight de corrida real**: `lanzar_corrida(..., simulacion=False)` con el ejecutor real (fábrica no inyectada) avisa con un mensaje claro si el sandbox no está listo, en vez de fallar acción por acción; en simulación no exige sandbox y las pruebas que inyectan fábrica no se ven afectadas. Recordatorio honesto: el **egress** hacia el objetivo del contrato ya se aplica solo en cada corrida real (enganche en `Corrida`), así que preparar el sandbox es el único paso de una sola vez. Nuevo `preparar-sandbox.sh` (un comando: `docker compose up -d --build` + estado) para quien prefiera CLI. Comandos Docker fijos, sin interpolar entrada del usuario; panel solo 127.0.0.1, token/CSRF/CSP intactos. Textos nuevos en los seis idiomas con paridad de claves. Prueba `tests/test_fase_w30.py` (estado inicial, preparar deja listo, `/api/sandbox`, `POST /sandbox/preparar` exige token/CSRF y lanza el runner, tarjeta en el detalle, preflight real sin sandbox avisa y simulación no lo exige). Versión 0.44.0, 702 pruebas (incluye la fusión con W29).
- Fase W30.1 arreglo del reset de empresa (clave foránea): `Estado._borrar_encargos` no borraba tres tablas hijas añadidas después —`intercambios_http` (W11, tráfico HTTP), `programaciones` y `alertas` (W25)— que referencian `encargos(id)`, así que un reset de una empresa con tráfico/programaciones/avisos fallaba con `sqlite3.IntegrityError: FOREIGN KEY constraint failed`. Se añaden en el orden correcto de claves foráneas (hijas primero: `intercambios_http` antes de `hallazgos`). `reset_global`, que además borra `empresas`, ahora vacía también `ajustes_empresa` y las alertas/programaciones a nivel de empresa (sin encargo) antes de borrar `empresas`. Prueba de regresión en `tests/test_fase_w4.py` que siembra las tablas nuevas y resetea sin violar la FK. Versión 0.44.1, 703 pruebas.
- Fase W30.2 arreglo del navegador headless en corrida real (timeout): el ejecutor del sandbox usaba un timeout fijo (`TIMEOUT_DEFECTO` 60 s) para toda acción. El crawl headless intenso (`optimus-navegador --max-paginas 20 --max-sondas 40 --espera-ms 5000`) tarda legítimamente más de 60 s, así que el proceso se cortaba y la salida dejaba de ser JSON → la corrida lo reportaba como «Navegador headless: no disponible» aunque Chromium funcionara (el `optimus-navegador` manual sí respondía). Se añade `TIMEOUT_NAVEGADOR` (300 s) y un parámetro opcional `timeout` en `EjecutorSandbox.ejecutar`; `corrida.py` se lo pasa solo al crawl headless, dejando el resto de acciones en 60 s. Prueba de regresión en `tests/test_fase16_navegador.py` que verifica que el navegador recibe el timeout largo y las demás acciones el de defecto. Versión 0.44.2, 704 pruebas.
- Fase W30.3 arreglo del crash de limpieza del navegador headless: el envoltorio `sandbox/optimus_navegador.py` creaba el perfil de Chromium con `tempfile.TemporaryDirectory`; con `--headless=new` Chromium deja procesos que siguen escribiendo en `Default/Cache` un instante tras el dump, así que el `rmtree` del `__exit__` lanzaba `OSError: [Errno 39] Directory not empty` y mataba el envoltorio DESPUÉS del crawl, sin imprimir el JSON → la corrida lo veía como «Navegador headless: no disponible». Se reemplaza por `mkdtemp` + `_limpiar_perfil` en `finally`, que borra el perfil con reintentos y tolera archivos bloqueados sin lanzar (el perfil vive en tmpfs acotado). Pruebas de regresión en `tests/test_fase16_navegador.py` (perfil con residuo se limpia y `visitar` no revienta; `_limpiar_perfil` no propaga aunque el borrado falle). Requiere reconstruir el sandbox (el envoltorio va en la imagen). Versión 0.44.3, 706 pruebas.
- Fase W30.4 holgura del timeout del navegador headless: medido en una SPA real (recorre360, 20 páginas) el crawl headless tarda ~4,5 min porque cada página lanza un Chromium nuevo (hasta 20 s c/u). El tope de W30.2 (300 s) quedaba demasiado justo y podía volver a cortar la corrida real. Se sube `TIMEOUT_NAVEGADOR` a 600 s, con holgura sobre el peor caso (~400 s). Sin cambios de pruebas (la regresión comprueba que el navegador recibe `TIMEOUT_NAVEGADOR`, mayor que el defecto). Versión 0.44.4, 706 pruebas.
- Fase W30.5 arreglo del agotamiento de PIDs del sandbox (procReady): tras un crawl headless, `docker exec optimus-sandbox` empezaba a fallar con `OCI runtime exec failed: ... procReady not received` (con RAM libre), abortando la corrida real al aplicar/verificar el egress. Causa: Chromium `--headless=new` deja procesos sueltos y el PID 1 del sandbox (`sleep infinity`) no recolecta zombies, así que se acumulaban hasta el `pids_limit` (512) y el contenedor ya no podía hacer `fork`. Arreglo: (1) `docker-compose.sandbox.yml` usa `init: true` (docker-init/tini como PID 1 recolecta zombies y reenvía señales) y sube `pids_limit` a 1024; (2) `sandbox/optimus_navegador.py` lanza Chromium en su propio grupo de procesos (`start_new_session`) y lo mata entero (`killpg`) tras cada página y en timeout. Pruebas de regresión en `tests/test_fase16_navegador.py` (compose con init y PIDs holgados; `visitar` mata el grupo). Requiere reconstruir el sandbox. Versión 0.44.5, 708 pruebas.
