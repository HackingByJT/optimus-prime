<p align="center">
  <strong>Español</strong> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="Optimus Prime — Agente autónomo de red team profesional" width="100%">
</p>

<h1 align="center">Optimus Prime</h1>

<p align="center"><strong>Agente autónomo de red team profesional</strong></p>

<p align="center">
  Orquestador con agentes especialistas por fase de la cadena de ataque,<br>
  sandbox aislado, puerta de seguridad dura y evidencia íntegra verificable.<br>
  Potencia completa <strong>dentro</strong> del alcance contratado.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-Apache--2.0-blue" alt="Licencia Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776ab" alt="Python 3.11 o superior">
  <img src="https://img.shields.io/badge/estado-Fase%20AD-Lab%20%C2%B7%20Samba%20AD-orange" alt="Estado: Fase AD-Lab, laboratorio Samba AD">
  <img src="https://img.shields.io/badge/pruebas-430%20OK-brightgreen" alt="Pruebas: 430 OK">
  <img src="https://img.shields.io/badge/idiomas-espa%C3%B1ol%20%C2%B7%20English-red" alt="Idiomas: español e inglés">
</p>

---

> ## ⚠️ Advertencia de uso autorizado — léala primero
>
> **Optimus Prime es una herramienta ofensiva de red team profesional. Solo puede usarse contra objetivos propios o con autorización explícita y por escrito del propietario del sistema.**
>
> - Uso profesional: una empresa contrata al operador para probar su ciberseguridad, con **contrato firmado y autorización escrita del cliente** antes de cualquier prueba, alcance y ventana temporal acordados. También: laboratorios propios y aislados, y programas de bug bounty dentro del alcance publicado.
> - Dentro del alcance contratado no hay frenos artificiales de capacidad: potencia completa de red team. La única frontera es el contrato.
> - **Está prohibido atacar, escanear o explotar sistemas de terceros sin autorización.** Hacerlo puede ser delito en su jurisdicción, además de causar daño real a personas y empresas.
> - Antes de cualquier operación debe existir un **contrato de alcance** válido (ver [`docs/reglas-de-enfrentamiento.md`](docs/reglas-de-enfrentamiento.md)): objetivos, ventana temporal, acciones permitidas y prohibidas, y referencia de la autorización escrita. Sin contrato válido, Optimus Prime no opera.
> - El operador es el único responsable de cómo usa esta herramienta y de cumplir las leyes de su país y del país del objetivo autorizado.
> - Este software se entrega **sin garantía** de ningún tipo, conforme a la licencia Apache-2.0.
>
> Si no acepta estas condiciones, no descargue ni utilice este proyecto.

## Qué hace

Optimus Prime ejecuta un encargo de red team como lo haría un equipo profesional, no como un escáner de lista de verificación:

1. **Planifica** la operación a partir del contrato de alcance firmado con el cliente.
2. **Reparte objetivos** entre agentes especialistas por fase: reconocimiento, explotación, post-explotación, movimiento lateral, C2 solo en laboratorio y reporte.
3. **Ejecuta herramientas reales** en un sandbox aislado, con sesiones interactivas persistentes.
4. **Impone el contrato por código**: cada acción pasa por la puerta de seguridad; lo que está fuera del alcance, fuera de ventana o prohibido se deniega y queda registrado.
5. **Acumula conocimiento** en un grafo de activos, identidades, hallazgos y cadenas de ataque.
6. **Entrega evidencia íntegra**: registro append-only con cadena SHA-256, verificable offline, que respalda cada afirmación del informe al cliente.

Multilingüe desde el inicio: español latinoamericano por defecto e inglés disponible en la portada y en la CLI (`--lang en` o `OPTIMUS_LANG=en`). Descripciones traducidas; comandos y código en inglés. Ver [`docs/i18n.md`](docs/i18n.md).

## Estado actual: Fase AD-Lab.1 (rutas de secretos AD, sobre AD-Lab)

La Fase 0 construyó la base segura, la Fase 1 el sandbox Kali (desplegado en Contabo con egress solo al contrato, verificado: objetivo 200, internet bloqueado), la Fase 2 el orquestador y la Fase 3 añadió el cerebro por niveles: DeepSeek Flash (`eco`) para recon/web, DeepSeek V4 Pro (`pro`) para planificación/reporte y Ollama local gratis de respaldo, con **tope duro de gasto por encargo**, degradación automática y contexto acotado. La clave va solo en la variable de entorno `DEEPSEEK_API_KEY`. La Fase 4 añadió el benchmark honesto y la **Fase 5 cierra el circuito**: servidor MCP propio por stdio para operar desde Claude Code o Codex CLI, ejecutor sandbox sin shell libre (lista blanca curl/nmap/dig/nc, objetivo extraído del argv y pasado por la puerta antes de ejecutar) y corrida completa plan → modelo → puerta → sandbox → hallazgos → informe + JSON para el benchmark, en simulación segura por defecto y real solo con `--ejecutar`. Su primera corrida real contra Juice Shop dio índice **45.7** (7 hallazgos, US$0.0068) frente al 91.2 de ARTEX: la **Fase 6** ataca esa brecha con seis especialistas por clase OWASP (inyección, XSS, autenticación/JWT, control de acceso/IDOR, exposición, SSRF/subida), arsenal ampliado con lista blanca estricta (whatweb, nikto, sqlmap acotado sin volcado, gobuster con wordlist pequeña, scripts NSE seguros, curl con métodos/cabeceras/cuerpo) e iteraciones múltiples por tarea (`--iteraciones`, defecto 3) con contexto acumulado y topes duros de gasto y de acciones. La **Fase 6.1** añade el distribuidor de agentes por función/técnica con concurrencia acotada y deduplicación global, 12 plantillas propias de comprobación, especialistas API REST/GraphQL, arsenal potente validado (hydra de laboratorio, ffuf con ritmo del contrato, testssl.sh), encadenado de hallazgos, módulo WiFi de auditoría autorizada sin desautenticación (agente local; el VPS no tiene adaptador) y forma de ataque/corrección por hallazgo en informe y JSON. Web y APIs se prueban ahora; móvil y escritorio/AD quedan como fases futuras documentadas. La corrida 6.1 midió índice **43.0** (4 hallazgos, US$0.0358): el cuello de botella era convertir salidas en hallazgos. La **Fase 6.2** añade detectores deterministas que registran hallazgos desde las salidas de cada acción (cabeceras, CORS, rutas sensibles, JWT, SQLi/NoSQL, XSS, IDOR, mass assignment, GraphQL, SSRF, subida, TLS, CVE, sqlmap/hydra/nikto/gobuster/ffuf/nmap/whatweb/testssl) con evidencia y forma de ataque, sin depender del análisis del modelo, más patrones aplicados del estudio de Decepticon (Apache-2.0, diseño propio sin copiar código): salida acotada cabeza/cola, parseo JSON defensivo y reintentos solo ante errores transitorios. Su corrida medida dio índice **67.2** (26 hallazgos, US$0.0375). La **Fase 7** añade la interfaz web en localhost tipo ARTEX: panel en español servido solo en `127.0.0.1` (puerto 8790, túnel SSH en el VPS) con token generado mostrado en consola, encargos/presupuesto/gasto, hallazgos por severidad con forma de ataque y corrección, tareas, denegaciones, benchmark contra la línea base ARTEX 91.2, evidencia verificada y modelos eco/pro/local; desde la web se crea el encargo pegando o subiendo el contrato (inválido no crea), se fija el tope, se lanza la corrida simulada o real en hilo con parada global y se genera el informe, todo por la misma puerta del CLI/MCP. La **Fase 8** cierra a máxima capacidad: cobertura de las clases que la corrida 6.2 no detectó (XSS almacenado de laboratorio con marcador inocuo, NoSQL en búsqueda/API, SSRF diferencial solo a destinos del contrato, open redirect por Location/meta/JS, límite de ritmo con ráfaga acotada al contrato y evasión X-Forwarded-For, criptografía débil —JWT HS256 de diccionario pequeño, sin expiración, MD5 sin salt redactado, TLS— y cabeceras restantes), grafo de activos propio en SQLite sin Neo4j (objetivo/servicio/endpoint/hallazgo/credencial de laboratorio redactada, CLI `grafo ver/exportar`, vista en la web y en el informe) y paquete de defensa por hallazgo (prioridad P1–P4 y regla de detección sugerida estilo Sigma/WAF en texto propio) en informe, JSON y web. Su corrida medida dio índice **74.4** (30 hallazgos, cobertura 66.7 %, US$0.0365); faltaban XSS, NoSQL, SSRF y open redirect. La **Fase 9** rediseña la interfaz web a nivel profesional vendible a un cliente, tras compararla con ARTEX: barra lateral con Resumen, Encargos, Hallazgos, Activos/Grafo, Benchmark, Modelos, Evidencia, WiFi y Ajustes, tarjetas KPI, gráficas SVG propias por severidad y clase, feed de actividad, hallazgos filtrables con forma de ataque y defensa P1–P4, grafo de activos visual por tipo de nodo, benchmark con historial por encargo, modelos con uso acumulado real y estado del sistema. Diseño propio oscuro premium, responsive, solo biblioteca estándar y sin recursos externos; token, CSRF, CSP y solo `127.0.0.1` intactos. La corrida de la Fase 8 midió índice **74.4** (30 hallazgos, cobertura 66.7 %) y faltaban XSS, NoSQL, SSRF y open redirect: la **Fase 10** las completa de verdad con una cadena autenticada de laboratorio (registro propio → login → captcha de la propia API → XSS almacenado en reseña/feedback y SSRF al loopback del blanco con lectura de la imagen guardada; NoSQL booleano en track-order con control inexistente y evidencia redactada a conteos; open redirect con bypass de lista blanca hacia marcador `.invalid`, nunca un tercero real), detectores diferenciales sin falsos positivos en el fixture limpio, validación en el ejecutor de que `imageUrl` solo apunte al propio objetivo o su loopback, y el grafo web rediseñado como red SVG profesional. La cobertura real de la Fase 10 la dirá la próxima corrida; no se promete índice. La **Fase 10** completa las cuatro clases que faltaban con una cadena de laboratorio (cuenta propia `.invalid`, token solo en memoria y redactado antes de persistir o ir al modelo): XSS almacenado en reseñas/feedback con marcador inocuo y DOM XSS por el JS servido, NoSQL diferencial en track-order, SSRF autenticado al loopback del propio blanco con control inexistente y open redirect a marcador `.invalid` sin visitar terceros; y rediseña la pestaña de grafos como red SVG profesional con aristas curvas y flechas, leyenda, zoom/pan, filtros por tipo/severidad, agrupación de endpoints y panel de detalle al clic. Su corrida midió índice **83.5** (30 hallazgos, cobertura 83.3 %, US$0.0368); faltaban NoSQL y SSRF. La **Fase 10.1** los cierra: el conteo NoSQL tolera el JSON truncado a 8 000 caracteres que impedía el diferencial, y el SSRF compara la imagen guardada antes/después con marcador de versión interna (el control SPA devolvía index.html sin error). Además añade el **módulo host** para analizar una PC/máquina autorizada: inventario nmap seguro contra la IP del contrato (SMBv1, firma SMB, SSH/RDP/WinRM, Telnet/FTP en claro, versiones antiguas) y agente local de solo lectura en la propia máquina (firewall, cifrado de disco, antivirus, parches) con JSON importable, CLI `host analizar/importar/agente-local` y sección web Máquina/PC. Sin explotación de terceros ni movimiento lateral no contratado. Su corrida 12 midió índice **83.2** (31 hallazgos, cobertura 83.3 %) y seguían faltando NoSQL y SSRF: la **Fase 10.2** encuentra las causas —el id de usuario va anidado en `data.id` del JWT y sin él las lecturas SSRF nunca se lanzaban, y la segunda variante track-order sobrescribía el conteo de la primera— y añade diagnóstico de sondas en informe y JSON (HTTP, conteos redactados, dónde se corta). Sin tocar la web SaaS. Su corrida 13 midió índice **83.3** (29 hallazgos, cobertura 83.3 %) y el diagnóstico dio la causa: en contenedor Juice Shop sanea el id de track-order/reseñas y rellena un placeholder `{orderId: id}` (control e inyección contaban 1 y 1), y la ruta SSRF lee `imageUrl` como formulario, no JSON (302 sin descargar). La **Fase 10.3** cierra de verdad: operador `$regex` anclado a la reseña propia de laboratorio frente a control escalar (nunca un operador sin anclar sobre datos ajenos), conteo de pedidos reales sin placeholder, SSRF con `imageUrl` por formulario validado solo a loopback/objetivo, y diagnóstico con `Location` redactado, conteos por sonda y motivo de no disparo. Web SaaS intacta. Su corrida 14 midió índice **83.2** (31 hallazgos, cobertura 83.3 %, US$0.0351) y el diagnóstico cortó exacto: no se resolvió el `_id` de la reseña propia y la imagen SSRF seguía sin marcador con `Location: /profile`. La **Fase 10.4** cierra la sesión de laboratorio: `imageUrl` como multipart (`curl -F`, como el formulario real de multer; JSON y urlencoded no llegaban), lecturas de la imagen guardada con intento distinto para que la deduplicación no las descarte, reseña propia localizada por marcador único de corrida (también en JSON truncado, nunca un `_id` ajeno), reintentos acotados de login/captcha/listado y diagnóstico por paso (registro/login/captcha/whoami/reseña: HTTP y ok, sin cuerpos ni tokens) en informe y JSON. Web SaaS intacta. Su corrida 15 midió índice **88.7** (38 hallazgos, cobertura 91.7 %) y SSRF entró; NoSQL quedó denegado por el validador antes de ejecutar. La **Fase 10.5** lo corrige: el `$` solo pasa dentro de un cuerpo curl JSON válido como operador NoSQL acotado (`$regex` anclado al `_id` propio o `$ne`/`$gt` con escalar seguro), manteniendo el rechazo de `$(...)`, backticks, `;`, `|`, `>`, saltos de línea y operadores sin anclar, y el diagnóstico refleja la denegación real en vez de decir que faltó el `_id`. Web SaaS intacta. Su corrida 16 midió índice **93.4** (41 hallazgos, cobertura 100 %, evidencia 41/41, US$0.0386 en 2.877 minutos), superando la línea base ARTEX 91.2. La **Fase 11** añade móvil y escritorio en análisis estático autorizado, sin ejecutar binarios ni tocar terceros: APK/AAB/IPA como ZIP seguro en memoria (límites anti zip-bomb, traversal rechazado sin extraer a disco, inventario con SHA-256, permisos/componentes exportados/deep links, network security config/cleartext, ATS y entitlements iOS, endpoints y secretos redactados; manifiesto binario no legible = «sin datos» honesto) y PE/ELF/Mach-O por cabeceras con `struct` (arquitectura, secciones, imports, ASLR/DEP/NX/PIE/canary/RELRO, firma presente, funciones peligrosas), CLI bilingüe `movil analizar` / `mobile analyze` y `escritorio analizar` / `desktop analyze` con JSON e informe Markdown, forma de ataque y defensa por hallazgo. Web SaaS intacta. Detalle en [`docs/fase-11-movil-escritorio.md`](docs/fase-11-movil-escritorio.md). La **Fase W1** lleva la web a consola viva sobre los cinco diseños animados del grafo (Flujo, Radial, Red viva, Árbol, Constelación): SSE de actividad por encargo con cursor `Last-Event-ID`, heartbeat y reconexión sin perder eventos, detalle de encargo por pestañas Operación/Hallazgos/Tráfico-Evidencia/Activos/Presupuesto, buscador global Ctrl+K, toasts, esqueletos y tráfico/evidencia enlazado a hallazgos con secretos redactados. Solo stdlib, solo `127.0.0.1`, token/CSRF/CSP intactos. Detalle en [`docs/fase-w1-web-tiempo-real.md`](docs/fase-w1-web-tiempo-real.md). La **Fase W2** añade aprobaciones accionables del operador (bandeja `/aprobaciones` y en el detalle del encargo: aprobar/denegar acciones ya dentro del contrato, expiración, un solo uso, auditoría en evidencia y puerta revalidada al solicitar/resolver/consumir; lo prohibido o fuera de alcance nace denegado, nunca pendiente), perfiles LLM administrables desde la web (eco/pro/local editables y personalizado OpenAI-compatible con modelo, URL base, precios y cadena de respaldo; probar conexión; claves solo en memoria del proceso o variable de entorno, nunca persistidas ni mostradas), cinco temas visuales persistentes (Claro, Oscuro, Medianoche, Esmeralda, Contraste alto), tablas profesionales con orden/filtro/paginación en hallazgos, encargos, aprobaciones y activos, e i18n ES/EN por diccionarios con paridad de claves probada. Cinco grafos, SSE, Ctrl+K y seguridad localhost intactos. Detalle en [`docs/fase-w2-aprobaciones-perfiles-temas.md`](docs/fase-w2-aprobaciones-perfiles-temas.md). La **Fase W2.1** corrige lo reportado con fotos de la v0.13.0: el tema ya no alterna al navegar (el selector `[data-tema]` cazaba también `<html>` y cualquier clic burbujeaba hasta ahí; ahora solo alterna el botón), el menú lateral va fijo pegado a la izquierda a altura completa sin flotar, el donut de Hallazgos muestra el total filtrado en el centro, y la web deja de cargar/verificar/sincronizar todo en cada pestaña (agregados SQL, caché invalidada por huella, defensa perezosa, un solo grafo en Activos, SSE por cursor, gzip): Resumen 305→11 ms y Activos 124→11 ms con 1.690→39 KiB en la semilla de 16 encargos/269 hallazgos/1.763 eventos/781 nodos. Detalle y tabla completa en [`docs/fase-w2-1-correcciones.md`](docs/fase-w2-1-correcciones.md).

La **Fase 12** añade red interna/AD autorizada: inventario solo de rangos del contrato (CIDR con tope duro, nmap seguro SMB/LDAP/Kerberos/RDP/WinRM/DNS y SRV de AD), `ldapsearch`/`smbclient` de solo lectura en el sandbox con credenciales solo en secreto montado, detectores deterministas (firma SMB, LDAP anónimo/simple sin TLS, SPN/Kerberoast y AS-REP sin solicitar hashes, delegaciones/RBCD, cuentas privilegiadas/de servicio, GPO/ACEs peligrosas, DCSync como derecho), importación BloodHound/SharpHound JSON + LDIF + nmap con grafo AD y rutas más cortas a Domain Admins, CLI `red plan/analizar` y sección web Red interna/AD. Sin relay, coerción ni explotación destructiva automática. Detalle en [`docs/fase-12-red-interna-ad.md`](docs/fase-12-red-interna-ad.md).

La **Fase S1** es la prueba de estabilidad completa: comando `optimus diagnostico` (alias `diagnostic`) que corre una auditoría E2E reproducible con datos sintéticos en un directorio temporal —instalación limpia simulada, CLI ES/EN, encargo→aprobación→parada→corrida simulada→informe/evidencia/grafo/benchmark, concurrencia SQLite/evidencia con 8 hilos, datos grandes, las 17 rutas del panel con temas/idiomas/SSE/Ctrl+K/aprobaciones/perfiles/red-AD y tiempos por ruta, MCP, fixtures móvil/escritorio/host/WiFi/AD y persistencia tras reinicio— sin red, sin gasto y sin tocar el estado del operador (con `--db`/`--evidencia` verifica el estado real en solo lectura). La auditoría destapó y corrigió fallos reales: secretos en hallazgos/eventos que se persistían sin redactar, presupuesto NaN/infinito que anulaba el tope duro, manifiesto del benchmark dependiente del cwd y versión de empaquetado desincronizada. Confirmación medida por el operador el 2026-12-17 en su VPS real: diagnóstico **10/10** con su base y evidencia reales, y corrida 17 contra Juice Shop con índice **94.2** (36 hallazgos: 7 críticos, 15 altos, 11 medios y 3 bajos; cobertura y evidencia 100 %; US$0.0218 en 2.308 min). Detalle, resultados y checklist VPS en [`docs/fase-s1-estabilidad.md`](docs/fase-s1-estabilidad.md).

La **Fase W4** divide los trabajos por **empresas**: selector visible en la barra superior, empresa activa persistente con cookie segura y aislamiento total del panel (Resumen, Encargos, Aprobaciones, Hallazgos, Activos, Benchmark, Modelos, Evidencia, búsqueda y SSE solo muestran la empresa activa; el detalle ajeno responde 404). Los encargos existentes migran automáticamente a **Laboratorio**. Para dejar el panel en cero: crear una empresa nueva, archivar la actual sin destruir datos, o reset seguro por empresa/global con confirmación escrita y respaldo verificable previo (JSON + SQLite + evidencia + manifiesto SHA-256). También corrige el icono sol/luna, invisible en tema claro por una contradicción CSS/JS, ahora con contraste en los 5 temas. Detalle en [`docs/fase-w4-empresas-reset.md`](docs/fase-w4-empresas-reset.md).

La **Fase W4.1** corrige el CSRF de los formularios de empresas: W4 insertaba la representación del método `csrf` en vez de su valor, así que crear/renombrar/archivar/reset y el selector recibían 403 con cookie. Ahora todos los POST renderizados llevan el token CSRF válido y un rechazo muestra una página amable para volver/recargar, sin debilitar la validación. Detalle en [`docs/fase-w4-1-csrf-empresas.md`](docs/fase-w4-1-csrf-empresas.md).

- ✅ Contrato de alcance en JSON con validación estricta (objetivos IP/CIDR/dominio, ventana temporal, acciones permitidas y prohibidas, límites de ritmo).
- ✅ Puerta de seguridad que deniega cualquier objetivo o acción fuera del contrato, con parada global.
- ✅ Registro de evidencia append-only con cadena de hashes SHA-256, redacción de secretos y verificación offline.
- ✅ CLI para validar contratos, registrar/verificar evidencia, sandbox y egress, en español e inglés.
- ✅ Sandbox Kali mínimo (2 GB, sin root, sin puertos publicados) con egress solo al contrato y sesiones tmux persistentes. Ver [`docs/fase-1-sandbox.md`](docs/fase-1-sandbox.md).
- ✅ Orquestador con plan por fases, estado SQLite (encargos, objetivos, tareas, hallazgos, eventos), puerta en cada acción, parada global y reanudación. Especialistas recon (parser nmap XML, inventario solo en alcance), web (hallazgos con severidad/CWE) y reporte (`informe.md` en español). Ver [`docs/fase-2-orquestador.md`](docs/fase-2-orquestador.md).
- ✅ Modelos por niveles con presupuesto duro, degradación eco/pro/local y ejecutor LLM cuyas acciones pasan por la puerta. Ver [`docs/fase-3-modelos.md`](docs/fase-3-modelos.md).
- ✅ Benchmark A/B/C con manifiesto Juice Shop y línea base real ARTEX + DeepSeek documentada. Ver [`docs/fase-4-benchmark.md`](docs/fase-4-benchmark.md).
- ✅ MCP propio (`python3 -m optimus mcp`) y corrida completa con ejecución real en el sandbox tras la puerta. Ver [`docs/fase-5-mcp-y-ejecucion.md`](docs/fase-5-mcp-y-ejecucion.md).
- ✅ Especialistas OWASP, arsenal ampliado validado e iteraciones con contexto acumulado. Ver [`docs/fase-6-especialistas.md`](docs/fase-6-especialistas.md).
- ✅ Distribuidor por función/técnica, plantillas propias, especialistas API, WiFi autorizado sin deauth, encadenado y forma de ataque por hallazgo. Ver [`docs/fase-6-1-arsenal-y-distribuidor.md`](docs/fase-6-1-arsenal-y-distribuidor.md).
- ✅ Detectores deterministas por herramienta con control positivo/negativo y estudio aplicado de Decepticon. Ver [`docs/fase-6-2-detectores.md`](docs/fase-6-2-detectores.md).
- ✅ Panel web local solo en 127.0.0.1 con token en consola, sin dependencias ni recursos externos. Ver [`docs/fase-7-web-localhost.md`](docs/fase-7-web-localhost.md).
- ✅ Cobertura de clases faltantes, grafo de activos SQLite y paquete de defensa por hallazgo. Ver [`docs/fase-8-cobertura-grafo-defensa.md`](docs/fase-8-cobertura-grafo-defensa.md).
- ✅ Panel web profesional con barra lateral, KPI, gráficas SVG, hallazgos filtrables y grafo visual. Ver [`docs/fase-9-web-profesional.md`](docs/fase-9-web-profesional.md).
- ✅ Cadena de laboratorio para XSS/NoSQL/SSRF/open redirect con token redactado y grafo web profesional interactivo. Ver [`docs/fase-10-cuatro-clases-y-grafo.md`](docs/fase-10-cuatro-clases-y-grafo.md).
- ✅ Red interna/AD autorizada: inventario acotado al contrato, BloodHound/LDAP/nmap, grafo AD y rutas a Domain Admins, sin relay/coerción/DCSync ni hashes completos. Ver [`docs/fase-12-red-interna-ad.md`](docs/fase-12-red-interna-ad.md).
- ✅ Diagnóstico de estabilidad E2E reproducible (`optimus diagnostico`) con correcciones de redacción, presupuesto finito y manifiesto empaquetado. Ver [`docs/fase-s1-estabilidad.md`](docs/fase-s1-estabilidad.md).
- ✅ **Empresas y reset seguro (W4)**: trabajos divididos por empresa con aislamiento total del panel (selector visible, cookie segura, detalle ajeno 404), migración automática de encargos existentes a Laboratorio, archivar para dejar el panel en cero sin destruir datos y reset por empresa/global solo tras respaldo verificable JSON + SQLite + evidencia con manifiesto SHA-256 y confirmación escrita. Icono sol/luna visible en tema claro y en los 5 temas. CLI `empresas listar/crear/renombrar/archivar/reset`. Ver [`docs/fase-w4-empresas-reset.md`](docs/fase-w4-empresas-reset.md).
- ✅ **Grafo hacker y login robot (W5, Claude Code `e575c3f`, verificado por Sasha)**: ocho diseños de grafo —Flujo, Radial, Red viva, Árbol, Constelación, Terminal hacker, Núcleo Prime y Mapa de ataque— y acceso con robot mecánico original animado, sin tocar empresas/CSRF/autenticación.
- ✅ **Laboratorio AD real (AD-Lab)**: Samba AD DC reproducible en red Docker interna `10.77.10.0/28`, sin puertos públicos, semilla de usuarios/grupos/equipos/SPN/AS-REP/delegación/GPO y configuraciones débiles controladas, secretos generados localmente, scripts levantar/verificar/corrida/detener/reset y benchmark esperado vs detectado de 15 hallazgos Fase 12. Detalle en [`docs/fase-ad-lab.md`](docs/fase-ad-lab.md).
- ✅ **381 pruebas automatizadas, todas pasando.**

Las fases siguientes están en el [`docs/roadmap.md`](docs/roadmap.md).

## Arquitectura

Diseño de **dos redes separadas**: el plano de gestión nunca toca al objetivo, y el sandbox solo tiene salida hacia lo que el contrato autoriza.

```mermaid
flowchart LR
    OP["Operador<br/>(CLI / MCP desde Claude Code o Codex)"]

    subgraph GESTION["Red de gestión (siempre encendida)"]
        ORQ["Orquestador<br/>plan de operación y estado"]
        PUERTA["Puerta de seguridad<br/>valida contra el contrato"]
        AGENTES["Agentes especialistas<br/>recon · explotación · post-explotación<br/>movimiento lateral · reporte"]
        MODELOS["Modelos por niveles<br/>alto / medio / bajo"]
        GRAFO[("Grafo de conocimiento<br/>activos · identidades · hallazgos")]
        EVIDENCIA[("Evidencia íntegra<br/>cadena SHA-256")]
    end

    subgraph SANDBOX["Red sandbox (aislada)"]
        CAJA["Sandbox de herramientas<br/>sesiones interactivas persistentes"]
        C2["C2 de laboratorio<br/>(solo entorno propio)"]
        OBJETIVO["Objetivos del contrato<br/>cliente autorizado / laboratorio"]
    end

    OP --> ORQ
    ORQ --> PUERTA
    PUERTA -- "permite / deniega" --> ORQ
    ORQ --> AGENTES
    AGENTES --> MODELOS
    AGENTES -- "solo acciones permitidas" --> CAJA
    CAJA --> OBJETIVO
    C2 -. "solo en laboratorio" .-> OBJETIVO
    AGENTES --> GRAFO
    AGENTES --> EVIDENCIA
    PUERTA -- "denegaciones registradas" --> EVIDENCIA
```

Reglas del diseño:

- **La puerta manda.** Ningún agente, prompt o contenido del objetivo puede ampliar el alcance: solo un contrato nuevo firmado por el operador.
- **Egress por allowlist.** El sandbox solo alcanza los objetivos del contrato; el resto de la red está bloqueado por defecto.
- **Contexto fresco por objetivo.** Cada agente trabaja su fase sin arrastrar ruido de las demás.
- **Parada global.** El operador detiene toda la operación en cualquier momento y la puerta deja de autorizar al instante.

Detalle completo en [`docs/arquitectura.md`](docs/arquitectura.md).

## ARTEX y Optimus Prime: dos armas, un encargo

|  | ARTEX (fork de Enmanuel) | Optimus Prime |
|---|---|---|
| Terreno | Aplicaciones web | Red interna, Active Directory, C2 |
| Cadena | Recon web → explotación web → hallazgos | Recon → explotación → post-explotación → movimiento lateral |
| Autorización | Contrato de alcance obligatorio | Contrato de alcance obligatorio |
| Evidencia | Paquete con cadena SHA-256 | Registro con cadena SHA-256 |
| Idiomas | Español latinoamericano | Español · English |

En un encargo típico: ARTEX prueba la superficie web del cliente y Optimus Prime prueba hasta dónde llega un atacante que ya entró a la red interna. Mismo contrato, misma disciplina de evidencia, dos terrenos distintos.

## Flujo de un encargo profesional

1. **Contrato comercial y autorización escrita** del cliente, antes de tocar nada.
2. **Contrato de alcance en JSON**: objetivos exactos, ventana, acciones permitidas y prohibidas, ritmo y referencia de la autorización.
3. **Ventana de ejecución** acordada, con contacto y parada de emergencia definidos.
4. **Ejecución a potencia completa** dentro del alcance, sin frenos artificiales de capacidad.
5. **Evidencia íntegra** de cada acción y hallazgo, verificable offline.
6. **Informe al cliente** en español claro: severidad, impacto, evidencia y endurecimiento.
7. **Limpieza y cierre** formal del encargo.

Detalle en [`docs/flujo-cliente.md`](docs/flujo-cliente.md).

## Benchmark

Benchmark A/B/C honesto en laboratorio propio, mismo blanco y contrato. Línea base real medida (diciembre de 2026); el resto, «sin datos» hasta que exista la corrida:

| Herramienta | Blanco | Resultado |
|---|---|---|
| ARTEX + DeepSeek | Juice Shop | 33 hallazgos (5 críticas), cobertura ponderada 96.4%, 32/33 con evidencia, ~US$1.43, índice 91.2 |
| Optimus Prime | Juice Shop | Fase 5: índice 45.7 · Fase 6.2: 67.2 · Fase 8: 74.4 · Fase 10: 83.5 · Fase 10.4: 88.7 · Fase 10.5 corrida 16: 41 hallazgos, cobertura 100 %, US$0.0386, índice 93.4 · Confirmación S1 corrida 17 (2026-12-17): 36 hallazgos (7 críticos, 15 altos, 11 medios, 3 bajos), cobertura 100 %, evidencia 100 %, US$0.0218 en 2.308 min, índice **94.2** |
| Decepticon (fork de referencia) | Juice Shop | Sin datos: corrida pendiente |

Metodología e índice en [`docs/fase-4-benchmark.md`](docs/fase-4-benchmark.md).

## Hoja de ruta

| Fase | Qué entrega | Estado |
|---|---|---|
| 0 | Fundación segura: contrato, puerta, evidencia, CLI | ✅ Hecha |
| 1 | Sandbox Kali y laboratorio aislado en Contabo | ✅ Preparada localmente; despliegue pendiente |
| 2 | Orquestador y agentes por fase | ✅ Hecha |
| 3 | Modelos por niveles y tope de gasto | ✅ Hecha |
| 4 | Benchmark honesto A/B/C | ✅ Hecha |
| 5 | MCP para Claude Code y Codex + ejecución en sandbox | ✅ Hecha |
| 6 | Especialistas OWASP, arsenal ampliado e iteraciones | ✅ Hecha |
| 6.1 | Distribuidor, plantillas, API, WiFi autorizado y forma de ataque | ✅ Hecha |
| 6.2 | Detectores deterministas y estudio aplicado de Decepticon | ✅ Hecha |
| 7 | Interfaz web en localhost (tipo ARTEX) | ✅ Hecha |
| 8 | Cobertura de clases, grafo de activos y paquete de defensa | ✅ Hecha (corrida por medir) |
| 9 | Interfaz web profesional vendible a un cliente | ✅ Hecha |
| 10 | Cuatro clases que faltaban (XSS/NoSQL/SSRF/open redirect) y grafo web | ✅ Hecha (corrida: 83.5) |
| 10.1 | Cierre NoSQL/SSRF y auditoría de máquina/PC autorizada | ✅ Hecha (corrida: 83.2) |
| 10.2 | Diagnóstico NoSQL/SSRF: id anidado JWT, variantes y sondas en informe/JSON | ✅ Hecha (corrida: 83.3) |
| 10.3 | Cierre real NoSQL/SSRF: operador anclado a reseña propia, SSRF por formulario, diagnóstico ampliado | ✅ Hecha (corrida 14: 83.2) |
| 10.4 | Cierre de sesión: SSRF multipart, reseña por marcador único, reintentos y diagnóstico por paso | ✅ Hecha (corrida 15: 88.7) |
| 10.5 | Validador NoSQL: operador acotado en cuerpo JSON, diagnóstico de denegación real | ✅ Hecha (corrida 16: índice 93.4) |
| 11 | Móvil y escritorio: análisis estático APK/AAB/IPA y PE/ELF/Mach-O autorizado, sin ejecutar | ✅ Hecha (290 pruebas OK) |
| W1 | Web en tiempo real: SSE con cursor, pestañas de encargo, Ctrl+K, toasts, tráfico enlazado | ✅ Hecha (303 pruebas OK) |
| W2 | Aprobaciones accionables, perfiles LLM administrables, temas, tablas profesionales, i18n ES/EN | ✅ Hecha |
| W2.1 | Tema estable, lateral fijo, consistencia visual y rendimiento del panel | ✅ Hecha (322 pruebas OK) |
| W3 | Pulido visual de producto (Claude Code) | ✅ Hecha (322 pruebas OK) |
| L1.2 | Lanzador de un comando: `optimus-abrir` en el VPS y túneles PowerShell en la PC; runtime y modo del propio script ya no bloquean actualizar | ✅ Hecha (333 pruebas OK) |
| 12 | Red interna/AD: inventario acotado al contrato, detectores SMB/LDAP/Kerberos/delegación/GPO, BloodHound/LDAP/nmap, grafo AD y rutas a DA | ✅ Hecha (342 pruebas OK; laboratorio AD por medir) |
| S1 | Estabilidad: `optimus diagnostico` E2E sintético y correcciones de la auditoría (secretos, presupuesto, manifiesto, empaquetado) | ✅ Hecha (349 pruebas OK; VPS real: diagnóstico 10/10 y corrida 17 índice 94.2) |
| W4 | Empresas: aislamiento total del panel por empresa, archivar/reset seguro con respaldo verificable, icono sol/luna en claro | ✅ Hecha (359 pruebas OK) |
| W4.1 | CSRF real en formularios de empresas y error 403 amable | ✅ Hecha (364 pruebas OK) |
| W5 | Ocho grafos (Terminal hacker/Núcleo Prime/Mapa de ataque) y login robot | ✅ Hecha (370 pruebas OK) |
| AD-Lab | Samba AD DC real aislado + benchmark Fase 12 esperado/detectado | ✅ Hecha (381 pruebas OK; corrida VPS por medir) |

Detalle en [`docs/roadmap.md`](docs/roadmap.md).

## Instalación y uso (Fase L1)

**¿Primera vez o instalación para otra persona?** Siga la
[guía de instalación limpia para terceros](docs/guia-instalacion.md):
requisitos, clave API propia, sandbox, panel localhost, primer encargo
y solución de problemas, paso a paso.

Requisitos: Python 3.11 o superior. Sin dependencias externas en esta fase.

```bash
git clone https://github.com/HackingByJT/optimus-prime.git
cd optimus-prime

# Validar el contrato de ejemplo (laboratorio Juice Shop local)
python -m optimus validar-contrato examples/contrato-laboratorio.json

# Registrar un evento de evidencia y verificar la cadena
python -m optimus registrar-evidencia evidencia.jsonl --tipo nota --detalle "inicio de laboratorio"
python -m optimus verificar-evidencia evidencia.jsonl

# Inglés en la CLI (también con OPTIMUS_LANG=en)
python -m optimus --lang en validate-contract examples/contrato-laboratorio.json

# Crear un encargo desde el contrato y ver su plan recon → web → reporte
python -m optimus encargo crear examples/contrato-laboratorio.json
python -m optimus encargo plan 1
python -m optimus tarea listar 1
python -m optimus hallazgo listar 1
python -m optimus informe generar 1 --salida informe.md

# Fase 6.1: plantillas, corrida distribuida y WiFi autorizado
python -m optimus plantillas listar
python -m optimus corrida ejecutar 1 --distribuidor --concurrencia 4
python -m optimus wifi analizar-csv captura.csv --ssid CasaLab --bssid AA:BB:CC:DD:EE:FF

# Fase 8: grafo de activos del encargo
python -m optimus grafo ver 1
python -m optimus grafo exportar 1 --salida grafo.json

# Fase L1: un comando por lado (instalación única en docs/fase-l1-lanzador-un-comando.md)
optimus-abrir              # en el VPS: actualiza, pide la clave oculta y abre el panel
.\optimus-tuneles.ps1      # en tu PC: túneles ARTEX 8787 + Optimus 8790

# Panel manual, si lo prefieres (token en consola; en el VPS, túnel SSH)
python -m optimus web --puerto 8790

# Fase 11: análisis estático de aplicación propia/contratada (sin ejecutar)
python -m optimus movil analizar <archivo-propio.apk> --json movil.json --informe movil.md
python -m optimus escritorio analizar <binario-propio> --json escritorio.json --informe escritorio.md

# Ejecutar las pruebas
python -m unittest discover -s tests -v
```

## Documentación

- [`docs/guia-instalacion.md`](docs/guia-instalacion.md) — instalación limpia para terceros, paso a paso: requisitos, clave API propia, sandbox, panel, primer encargo y problemas frecuentes.
- [`docs/i18n.md`](docs/i18n.md) — idiomas, uso en la CLI y cómo añadir un idioma nuevo.
- [`docs/arquitectura.md`](docs/arquitectura.md) — orquestador, agentes por fase, sandbox, grafo de conocimiento, modelos por niveles y MCP.
- [`docs/reglas-de-enfrentamiento.md`](docs/reglas-de-enfrentamiento.md) — reglas de enfrentamiento (RoE) y formato obligatorio del contrato de alcance.
- [`docs/flujo-cliente.md`](docs/flujo-cliente.md) — cómo se usa en un encargo real contratado, y cómo se complementa con ARTEX.
- [`docs/fase-6-1-arsenal-y-distribuidor.md`](docs/fase-6-1-arsenal-y-distribuidor.md) — distribuidor, plantillas, API, WiFi autorizado, forma de ataque y aplicaciones.
- [`docs/fase-6-2-detectores.md`](docs/fase-6-2-detectores.md) — detectores deterministas y estudio aplicado de Decepticon.
- [`docs/fase-7-web-localhost.md`](docs/fase-7-web-localhost.md) — panel web local con token, túnel SSH y límites.
- [`docs/fase-8-cobertura-grafo-defensa.md`](docs/fase-8-cobertura-grafo-defensa.md) — cobertura de clases, grafo de activos, paquete de defensa y corrida Fase 8.
- [`docs/fase-10-cuatro-clases-y-grafo.md`](docs/fase-10-cuatro-clases-y-grafo.md) — cadena de laboratorio para XSS/NoSQL/SSRF/open redirect y grafo web profesional.
- [`docs/fase-9-web-profesional.md`](docs/fase-9-web-profesional.md) — rediseño profesional del panel web: secciones, KPI, gráficas, grafo visual y cómo verlo.
- [`docs/fase-10-cuatro-clases-y-grafo.md`](docs/fase-10-cuatro-clases-y-grafo.md) — cadena autenticada de laboratorio para XSS/NoSQL/SSRF/open redirect, detectores diferenciales, grafo web y corrida Fase 10.
- [`docs/fase-10-1-cierre-y-host.md`](docs/fase-10-1-cierre-y-host.md) — cierre NoSQL/SSRF y auditoría de máquina/PC autorizada (nmap seguro + agente local de solo lectura).
- [`docs/fase-10-2-diagnostico-nosql-ssrf.md`](docs/fase-10-2-diagnostico-nosql-ssrf.md) — diagnóstico NoSQL/SSRF tras la corrida 12.
- [`docs/fase-10-3-cierre-real.md`](docs/fase-10-3-cierre-real.md) — cierre real NoSQL/SSRF tras la corrida 13: operador anclado, SSRF por formulario y diagnóstico ampliado.
- [`docs/fase-1-sandbox.md`](docs/fase-1-sandbox.md) — sandbox Kali, egress por contrato y sesiones tmux.
- [`docs/fase-2-orquestador.md`](docs/fase-2-orquestador.md) — orquestador, estado SQLite y especialistas recon/web/reporte.
- [`docs/fase-3-modelos.md`](docs/fase-3-modelos.md) — modelos por niveles y tope duro de gasto.
- [`docs/fase-4-benchmark.md`](docs/fase-4-benchmark.md) — benchmark honesto A/B/C y línea base ARTEX.
- [`docs/fase-5-mcp-y-ejecucion.md`](docs/fase-5-mcp-y-ejecucion.md) — MCP propio, ejecutor sandbox y corrida completa.
- [`docs/fase-l1-lanzador-un-comando.md`](docs/fase-l1-lanzador-un-comando.md) — lanzador de un comando: instalación única y uso diario en VPS y Windows.
- [`docs/roadmap.md`](docs/roadmap.md) — fases del proyecto.
- [`docs/evaluacion-decepticon-y-plan.md`](docs/evaluacion-decepticon-y-plan.md) — evaluación de referencia y plan por fases con costos.

## Principios de diseño

1. **Autorización verificable, no declarativa.** El alcance no es un texto que el modelo «promete» respetar: es un contrato validado por código que la puerta de seguridad impone en cada acción.
2. **Evidencia íntegra.** Cada evento queda encadenado por SHA-256; alterar un registro rompe la verificación.
3. **Multilingüe, español primero.** Interfaz, documentación e informes en el idioma elegido; comandos y código en inglés.
4. **Gratis y local cuando se pueda.** Modelos locales y APIs opcionales por niveles, sin obligar a pagar para operar el laboratorio.
5. **Defensa como destino.** Cada hallazgo debe poder convertirse en detección y endurecimiento verificables.

## Licencia

Apache-2.0. Ver [`LICENSE`](LICENSE).

## Nota sobre el nombre

«Optimus Prime» es una marca de Hasbro. Para uso interno y de laboratorio no hay problema práctico; si algún día este proyecto se comercializa, convendrá un nombre propio. Este proyecto es original —código, diseño y textos propios— y no está afiliado a Hasbro ni a ningún otro proyecto de red team.

<p align="center">
  <img src="assets/logo.svg" alt="Emblema de Optimus Prime" width="220">
</p>
