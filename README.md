<p align="center">
  <strong>Español</strong> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="Optimus Prime — Agente autónomo de red team profesional" width="100%">
</p>

<h1 align="center">Optimus Prime</h1>

<p align="center"><strong>Agente autónomo de red team profesional — potencia completa dentro del alcance contratado.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-Apache--2.0-2f7bff" alt="Licencia Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-0b2f6e" alt="Python 3.11 o superior">
  <img src="https://img.shields.io/badge/versión-0.44.0-4d0710" alt="Versión 0.44.0">
  <img src="https://img.shields.io/badge/pruebas-702%20OK-43d17a" alt="Pruebas: 702 OK">
  <img src="https://img.shields.io/badge/diagnóstico-10%2F10-43d17a" alt="Diagnóstico 10 de 10">
  <img src="https://img.shields.io/badge/idiomas-6-ffd23f" alt="Seis idiomas">
  <img src="https://img.shields.io/badge/stdlib-sin%20dependencias-9fb2c8" alt="Solo biblioteca estándar, sin dependencias">
</p>

---

<h2 align="center">No solo escanea. Explota <em>dentro del contrato</em> — y lo prueba.</h2>

<p align="center">
  Un escáner entrega una lista de <em>quizás</em>. Optimus Prime reparte un equipo de agentes<br>
  especialistas que reconocen, explotan y encadenan impacto <strong>solo donde el contrato lo autoriza</strong>,<br>
  y entregan hallazgos confirmados con evidencia íntegra en vez de ruido.
</p>

<p align="center">
  🛡️ <strong>Seguro para encargos reales.</strong> La puerta de alcance es dura y falla cerrada: egress controlado,<br>
  autorización por contrato y registro completo mantienen al equipo estrictamente dentro de los activos que autorizaste.
</p>

<p align="center">
  <a href="#instalación-y-uso">🚀 Empezar</a> ·
  <a href="docs/guia-instalacion.md">📖 Instalación limpia</a> ·
  <a href="docs/reglas-de-enfrentamiento.md">🔒 Reglas de enfrentamiento</a> ·
  <a href="docs/arquitectura.md">🏗️ Arquitectura</a> ·
  <a href="docs/roadmap.md">🗺️ Roadmap</a> ·
  <a href="docs/galeria.md">🖼️ Galería</a>
</p>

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

## Prueba, no promesas

Cada hallazgo confirmado llega con su evidencia reproducible: la acción que lo provocó, el tráfico HTTP capturado (con secretos redactados), su severidad con vector **CVSS**, el comando de reproducción y la forma de corrección y defensa. Nada se da por bueno sin verificación, y lo que queda fuera del contrato **nace denegado**.

<p align="center">
  <img src="assets/landing/ciclo.svg" alt="Ciclo de evidencia: el agente propone una acción, la puerta decide según el contrato, se ejecuta en sandbox aislado, se deja evidencia encadenada por SHA-256 y un oráculo o re-test verifica el hallazgo" width="100%">
</p>

## Cómo trabaja el equipo

No es un escáner que corre una lista en línea recta. Un **orquestador** reparte el encargo entre agentes especialistas por fase; cada uno lee y escribe en un **grafo de conocimiento compartido**, y de ahí emergen las cadenas de ataque que ningún paso aislado habría encontrado.

<p align="center">
  <img src="assets/landing/enjambre.svg" alt="El operador crea el encargo desde un contrato; los especialistas de recon, explotación, post-explotación y reporte leen y escriben en un grafo de conocimiento compartido con evidencia SHA-256" width="100%">
</p>

- **Especialistas por fase.** Recon, explotación web/API/AD, post-explotación de laboratorio, movimiento lateral y reporte, cada uno con contexto fresco por objetivo.
- **El grafo es la memoria común.** Activos, servicios, identidades, hallazgos, credenciales y rutas de ataque se acumulan y se cruzan entre fases.
- **Modelos por niveles con tope duro.** DeepSeek Flash (`eco`), DeepSeek V4 Pro (`pro`) y Ollama local gratis; degradación automática al acercarse al tope de gasto.
- **MCP propio.** Opera Optimus desde Claude Code o Codex con tus propias claves, sin salir de tu CLI.

## Arquitectura ofensiva

Diseño de **dos redes separadas**: el plano de gestión nunca toca al objetivo, y el sandbox solo tiene salida hacia lo que el contrato autoriza. Todo gira alrededor de un ciclo de evidencia íntegra.

<p align="center">
  <img src="assets/landing/arquitectura.svg" alt="Arquitectura ofensiva: contrato, puerta, agentes, sandbox y objetivo en cinco etapas sobre un ciclo de evidencia con grafo de conocimiento y registro SHA-256" width="100%">
</p>

- **La puerta manda.** Ningún agente, prompt o contenido del objetivo puede ampliar el alcance: solo un contrato nuevo firmado por el operador.
- **Egress por allowlist.** El sandbox solo alcanza los objetivos del contrato; el resto de la red está bloqueado por defecto, y se verifica al lanzar la corrida antes de gastar modelo.
- **Contexto fresco por objetivo.** Cada agente trabaja su fase sin arrastrar ruido de las demás.
- **Parada global.** El operador detiene toda la operación en cualquier momento y la puerta deja de autorizar al instante.

Detalle completo en [`docs/arquitectura.md`](docs/arquitectura.md).

## Construido por fases — con pruebas en cada una

Optimus Prime no es un volcado de una sola vez. Se construyó fase por fase, y **cada fase trae sus propias pruebas**: la suite creció de forma sostenida hasta las 702 actuales, con diagnóstico de extremo a extremo siempre en verde.

<p align="center">
  <img src="assets/landing/velocidad.svg" alt="Pruebas automatizadas acumuladas por versión, creciendo de 63 en la v0.2 a 702 en la v0.44" width="100%">
</p>

| Métrica | Resultado medido |
|---|---|
| Pruebas automatizadas | **702/702 OK** |
| Diagnóstico E2E (`optimus diagnostico`) | **10/10**, también en el VPS real |
| Benchmark web (Juice Shop, corrida 17) | Índice **94.2**, cobertura y evidencia 100 %, US$0.0218 |
| Línea base ARTEX (mismo blanco) | Índice 91.2, ~US$1.43 |
| Laboratorio AD real (Fase AD-Lab, Samba) | **15/15 hallazgos (100 %)** en el VPS del operador |
| Post-explotación (Fase 13) | 16 cadenas de impacto, benchmark sintético 16/16 |

El historial fase por fase está en [`docs/historial.md`](docs/historial.md) y el plan en [`docs/roadmap.md`](docs/roadmap.md).

## Capacidades

- ✅ **Contrato y puerta dura**: alcance en JSON validado por código; sin contrato vigente no opera. Parada global y aprobaciones de un solo uso revalidadas contra el contrato, incluida la de **«aprobar la siguiente prueba» desde un hallazgo**.
- ✅ **Sandbox Kali aislado**: egress solo al contrato, aplicado y verificado automáticamente al lanzar la corrida real (web o CLI) antes de gastar modelo; si falla, aborta sin gasto. Sin puertos publicados, herramientas reales tras lista blanca (nmap, curl, sqlmap acotado, ffuf, testssl…).
- ✅ **Web y API**: especialistas OWASP/API, detectores deterministas, cadena autenticada de laboratorio (XSS, NoSQL, SSRF, open redirect, IDOR, JWT…), navegador headless Chromium en el sandbox (crawl JS/flujos SPA y DOM XSS confirmado), forma de ataque/corrección/defensa por hallazgo.
- ✅ **Red interna y AD**: inventario acotado al contrato, detectores SMB/LDAP/Kerberos/delegaciones/GPO, importación BloodHound/LDIF/nmap, grafo AD y rutas a Domain Admins. Laboratorio Samba AD real reproducible (Fase AD-Lab).
- ✅ **Post-explotación de laboratorio (Fase 13)**: 16 cadenas de impacto AD/web con prueba segura y limpieza, solo con `post_explotacion` permitido en el contrato.
- ✅ **Móvil, escritorio y host**: análisis estático APK/AAB/IPA y PE/ELF/Mach-O sin ejecutar; análisis dinámico Android por `adb` dentro del sandbox; auditoría de máquina autorizada.
- ✅ **Evidencia de primera clase**: tráfico HTTP petición/respuesta persistido con secretos redactados, enlazado a hallazgos; severidad con vector **CVSS**; exportación **SARIF** y **PoC** reproducible; informe descargable autónomo (HTML/Markdown); comparación entre corridas y re-test de corrección; **mapeo de cumplimiento** (SOC 2 / ISO 27001 / PCI DSS / HIPAA) por hallazgo.
- ✅ **Pentest continuo y alertas**: programaciones recurrentes (diaria/semanal/cada N horas) que relanzan un encargo por la misma puerta y tope de gasto; bandeja de avisos por empresa de **hallazgos nuevos** frente a la corrida anterior y de **gasto al 80 % y 95 %**, con webhook opcional (secretos redactados).
- ✅ **Inteligencia CVE/KEV**: correlación local (sin red) de los servicios y versiones detectados con un catálogo de **CVEs públicas** y el **catálogo KEV de CISA**, para priorizar por vulnerabilidades explotadas conocidas y confirmar la versión exacta; en panel, informe y CLI.
- ✅ **Panel web profesional** solo en `127.0.0.1`: empresas con aislamiento total, asistente guiado de nuevo encargo, plantillas guardadas y ejemplos potentes, **doce diseños de grafo animados**, contador de corrida en vivo, tokens y costo en el Resumen, SSE, Ctrl+K, cinco temas y seis idiomas.
- ✅ **Acceso endurecido y empaquetado**: límite de intentos de inicio de sesión por origen (bloqueo temporal con `Retry-After`), cookie de sesión con expiración y cierre de sesión; instalación como herramienta con **pipx** e **imagen Docker** oficial (solo stdlib, usuario no root, panel siempre en 127.0.0.1); **preparación del sandbox desde el panel** (botón «Preparar sandbox») para correr en modo real sin usar la terminal.
- ✅ **Evidencia íntegra** con cadena SHA-256 y redacción de secretos; **MCP propio** para operar desde Claude Code o Codex.
- ✅ **Lanzador de un comando**: `optimus-abrir` en el servidor y túneles con keepalive en la PC.

## Optimus Prime frente a un escáner tradicional

|  | Escáner tradicional | **Optimus Prime** |
|---|---|---|
| Resultado | Lista de *posibles* | Hallazgos **confirmados** con evidencia |
| Autorización | Confía en que apuntes bien | **Contrato duro**, falla cerrada, cada acción validada |
| Alcance | Depende de la configuración | Egress por allowlist, verificado antes de gastar |
| Trabajo | Reglas en línea recta | **Equipo de especialistas** sobre un grafo compartido |
| Impacto | Se detiene en «vulnerable» | **Encadena** post-explotación de laboratorio con prueba y limpieza |
| Evidencia | Captura suelta | Registro **append-only** con cadena SHA-256, verificable offline |
| Despliegue | Caja cerrada o nube ajena | **Tu equipo, tu clave, tu laboratorio** · Apache-2.0 |

## Casos de uso

Cada tipo de encargo trae una **plantilla ejemplo** lista para editar en el asistente de nuevo encargo (solo simulación hasta que sustituyas los datos reales por tu contrato vigente).

| Caso de uso | Qué hace el equipo | Plantilla |
|---|---|---|
| **Web intensa autorizada** | Crawl JS/headless, detectores OWASP, sqlmap acotado en parámetros reales | Website intenso |
| **API REST/GraphQL** | Enumeración de endpoints, IDOR/BOLA, JWT, autorización a nivel de objeto y función | API intensa |
| **Red interna / AD** | SMB/LDAP/Kerberos, delegaciones, GPO, rutas a Domain Admins | Red interna/AD |
| **WiFi / LAN con agente local** | Inventario autorizado de la red local, importación sin salir del contrato | WiFi/LAN |
| **PC / máquina** | Auditoría de host autorizado, binarios y configuración | PC intenso |
| **App móvil Android** | Estático APK/AAB + dinámico por `adb` en sandbox, tráfico al backend autorizado | App móvil Android |

## Ejemplos

Capturas reales del panel con datos de demostración sintéticos (empresa «Empresa Demo», objetivo `ejemplo.invalid`, sin tokens ni datos de cliente). Galería completa en [`docs/galeria.md`](docs/galeria.md).

| Acceso | Resumen |
|---|---|
| ![Login del panel](assets/galeria/login.svg) | ![Dashboard del panel](assets/galeria/dashboard.svg) |
| **Nuevo encargo** | **Grafo de activos** |
| ![Asistente de nuevo encargo](assets/galeria/nuevo-encargo.svg) | ![Grafo de activos](assets/galeria/grafo.svg) |
| **Hallazgos** | **Red interna / AD** |
| ![Hallazgos con filtros](assets/galeria/hallazgos.svg) | ![Red interna y Active Directory](assets/galeria/red-ad.svg) |

## Instalación y uso

**¿Primera vez o instalación para otra persona?** Siga la [guía de instalación limpia para terceros](docs/guia-instalacion.md): requisitos, clave API propia, sandbox, panel localhost, primer encargo y solución de problemas, paso a paso. Cada quien usa su propia clave y su propio equipo; nada toca el saldo ni el servidor de otra persona.

Requisitos: **Python 3.11 o superior, sin dependencias externas** (solo biblioteca estándar).

```bash
git clone https://github.com/HackingByJT/optimus-prime.git
cd optimus-prime

# Validar el contrato de ejemplo (laboratorio Juice Shop local)
python3 -m optimus validar-contrato examples/contrato-laboratorio.json

# Diagnóstico E2E sin red ni gasto
python3 -m optimus diagnostico

# Crear un encargo y ver su plan
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus encargo plan 1

# Panel web local (token en consola; en un VPS, túnel SSH)
optimus-abrir              # actualiza, pide la clave oculta y abre el panel
python3 -m optimus web --puerto 8790

# Post-explotación de laboratorio (Fase 13, solo con contrato que lo permita)
python3 -m optimus post-explotacion benchmark examples/contrato-laboratorio.json

# Ejecutar las pruebas
python3 -m unittest discover -s tests
```

### Instalar como herramienta (pipx) o en contenedor (Docker)

Sin dependencias externas, el paquete se instala como herramienta aislada con **pipx** o se ejecuta en una **imagen Docker** oficial:

```bash
# pipx: deja el comando `optimus` disponible en el sistema
pipx install git+https://github.com/HackingByJT/optimus-prime.git
optimus --version
optimus diagnostico

# Docker: construir la imagen (solo stdlib, usuario no root)
docker build -t optimus-prime .
docker run --rm -v optimus-datos:/datos optimus-prime diagnostico

# Panel web desde el host en Linux (sigue escuchando solo en 127.0.0.1):
docker run --rm --network host -v optimus-datos:/datos optimus-prime web --puerto 8787
# El token sale por consola; abre http://127.0.0.1:8787/
```

El panel **solo escucha en 127.0.0.1**, también dentro del contenedor: nunca se expone a la red. El estado (SQLite) y la evidencia se guardan en el volumen `/datos`.

Español latinoamericano por defecto; la CLI (`--lang en`) y el panel hablan además inglés, chino simplificado, portugués, francés y alemán. Ver [`docs/i18n.md`](docs/i18n.md).

## ARTEX y Optimus Prime: dos armas, un encargo

|  | ARTEX (fork de Enmanuel) | Optimus Prime |
|---|---|---|
| Terreno | Aplicaciones web | Red interna, Active Directory, post-explotación |
| Cadena | Recon web → explotación web → hallazgos | Recon → explotación → post-explotación → movimiento lateral |
| Autorización | Contrato de alcance obligatorio | Contrato de alcance obligatorio |
| Evidencia | Paquete con cadena SHA-256 | Registro con cadena SHA-256 |
| Idiomas | Español latinoamericano | Español · English · panel en 6 idiomas |

En un encargo típico: ARTEX prueba la superficie web del cliente y Optimus Prime prueba hasta dónde llega un atacante que ya entró a la red interna. Mismo contrato, misma disciplina de evidencia, dos terrenos distintos. Detalle en [`docs/flujo-cliente.md`](docs/flujo-cliente.md).

## Documentación

- [`docs/galeria.md`](docs/galeria.md) — galería visual del panel con datos demo seguros.
- [`docs/guia-instalacion.md`](docs/guia-instalacion.md) — instalación limpia para terceros, paso a paso.
- [`docs/historial.md`](docs/historial.md) — historial completo fase por fase (el muro que antes vivía en esta portada).
- [`docs/roadmap.md`](docs/roadmap.md) — fases hechas y siguientes.
- [`docs/arquitectura.md`](docs/arquitectura.md) — orquestador, agentes, sandbox, grafo, modelos y MCP.
- [`docs/reglas-de-enfrentamiento.md`](docs/reglas-de-enfrentamiento.md) — reglas de enfrentamiento y formato del contrato de alcance.
- [`docs/flujo-cliente.md`](docs/flujo-cliente.md) — cómo se usa en un encargo real contratado, y cómo se complementa con ARTEX.
- [`docs/fase-12-red-interna-ad.md`](docs/fase-12-red-interna-ad.md) · [`docs/fase-ad-lab.md`](docs/fase-ad-lab.md) · [`docs/fase-13-post-explotacion.md`](docs/fase-13-post-explotacion.md) — red interna/AD, laboratorio Samba real y post-explotación.
- [`docs/fase-4-benchmark.md`](docs/fase-4-benchmark.md) — benchmark honesto A/B/C y línea base ARTEX.
- [`docs/i18n.md`](docs/i18n.md) — idiomas y cómo añadir uno nuevo.
- [`docs/claude-codex.md`](docs/claude-codex.md) — skill y plugin para Claude Code y Codex, con MCP y how-to use.
- El resto de fases tiene su documento propio en [`docs/`](docs/).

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
