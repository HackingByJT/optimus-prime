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
  <img src="https://img.shields.io/badge/estado-Fase%2013%20%C2%B7%20post-explotaci%C3%B3n-orange" alt="Estado: Fase 13, post-explotación de laboratorio">
  <img src="https://img.shields.io/badge/pruebas-592%20OK-brightgreen" alt="Pruebas: 592 OK">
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

Ejecuta un encargo de red team como un equipo profesional, no como un escáner de lista de verificación:

1. **Planifica** desde el contrato de alcance firmado con el cliente.
2. **Reparte objetivos** entre agentes especialistas: reconocimiento, explotación, post-explotación, movimiento lateral y reporte.
3. **Ejecuta herramientas reales** en un sandbox aislado, con egress solo hacia el contrato.
4. **Impone el contrato por código**: lo fuera de alcance, de ventana o prohibido se deniega y queda registrado.
5. **Acumula conocimiento** en un grafo de activos, identidades, hallazgos y cadenas de ataque.
6. **Entrega evidencia íntegra**: registro append-only con cadena SHA-256, verificable offline.

Español latinoamericano por defecto; inglés en la portada, la CLI (`--lang en`) y el panel, que además habla chino simplificado, portugués, francés y alemán. Ver [`docs/i18n.md`](docs/i18n.md).

## Estado actual

**Fase W13 móvil dinámico** (v0.28.0): análisis dinámico Android autorizado por `adb` dentro del sandbox/egress sobre el análisis estático de la Fase 11. El contrato define el objetivo `movil` (paquete, plataforma, hash del binario y backend host/puerto); el envoltorio cerrado `optimus-adb` instala, arranca y observa la app, verifica el hash y captura el tráfico al backend, enlazado a la tabla de tráfico (W11) y a los hallazgos (almacenamiento inseguro, logs con secretos, cleartext, pinning ausente, componentes exportados, deep links y WebView). Sin emulador degrada con mensaje claro y nunca finge corrida; iOS queda como hueco documentado. Guía en [`docs/fase-w13-movil-dinamico.md`](docs/fase-w13-movil-dinamico.md).

**Fase 16 navegador headless** (v0.24.0): Chromium dentro del sandbox con crawl del DOM renderizado por JavaScript y DOM XSS confirmado con marcador inocuo, solo dentro del contrato y su egress; sin Chromium degrada y sigue con curl. Guía en [`docs/fase-16-navegador-headless.md`](docs/fase-16-navegador-headless.md). El detalle fase por fase está en [`docs/historial.md`](docs/historial.md) y el plan en [`docs/roadmap.md`](docs/roadmap.md).

| Métrica | Resultado medido |
|---|---|
| Pruebas automatizadas | **592/592 OK** |
| Benchmark web (Juice Shop, corrida 17) | Índice **94.2**, cobertura y evidencia 100 %, US$0.0218 |
| Línea base ARTEX (mismo blanco) | Índice 91.2, ~US$1.43 |
| Laboratorio AD real (Fase AD-Lab, Samba) | **15/15 hallazgos (100 %)** en el VPS del operador |
| Diagnóstico E2E (`optimus diagnostico`) | **10/10**, también en el VPS real |
| Post-explotación (Fase 13) | 16 cadenas de impacto, benchmark sintético 16/16 |

## Ejemplos

Capturas reales del panel con datos de demostración sintéticos
(empresa «Empresa Demo», objetivo `ejemplo.invalid`, sin tokens ni
datos de cliente). Galería completa en
[`docs/galeria.md`](docs/galeria.md).

| Acceso | Resumen |
|---|---|
| ![Login del panel](assets/galeria/login.svg) | ![Dashboard del panel](assets/galeria/dashboard.svg) |
| **Nuevo encargo** | **Grafo de activos** |
| ![Asistente de nuevo encargo](assets/galeria/nuevo-encargo.svg) | ![Grafo de activos](assets/galeria/grafo.svg) |
| **Hallazgos** | **Red interna / AD** |
| ![Hallazgos con filtros](assets/galeria/hallazgos.svg) | ![Red interna y Active Directory](assets/galeria/red-ad.svg) |

## Capacidades

- ✅ **Contrato y puerta dura**: alcance en JSON validado por código; sin contrato vigente no opera. Parada global y aprobaciones de un solo uso revalidadas contra el contrato.
- ✅ **Sandbox Kali aislado**: egress solo al contrato, aplicado y verificado automáticamente al lanzar la corrida real (web o CLI) antes de gastar modelo; si falla, aborta sin gasto. Sin puertos publicados, herramientas reales tras lista blanca (nmap, curl, sqlmap acotado, ffuf, testssl…).
- ✅ **Web y API**: especialistas OWASP/API, detectores deterministas, cadena autenticada de laboratorio (XSS, NoSQL, SSRF, open redirect, IDOR, JWT…), navegador headless Chromium en el sandbox (crawl JS/flujos SPA y DOM XSS confirmado), forma de ataque/corrección/defensa por hallazgo.
- ✅ **Red interna y AD**: inventario acotado al contrato, detectores SMB/LDAP/Kerberos/delegaciones/GPO, importación BloodHound/LDIF/nmap, grafo AD y rutas a Domain Admins. Laboratorio Samba AD real reproducible (Fase AD-Lab).
- ✅ **Post-explotación de laboratorio (Fase 13)**: 16 cadenas de impacto AD/web con prueba segura y limpieza, solo con `post_explotacion` permitido en el contrato.
- ✅ **Móvil, escritorio y host**: análisis estático APK/AAB/IPA y PE/ELF/Mach-O sin ejecutar; auditoría de máquina autorizada.
- ✅ **Panel web profesional** solo en `127.0.0.1`: empresas con aislamiento total, asistente guiado de nuevo encargo, plantillas guardadas, ocho diseños de grafo, SSE en vivo, Ctrl+K, cinco temas y seis idiomas.
- ✅ **Modelos por niveles con tope duro de gasto**: DeepSeek Flash (`eco`), DeepSeek V4 Pro (`pro`) y Ollama local gratis; degradación automática al acercarse al tope.
- ✅ **Evidencia íntegra** con cadena SHA-256 y redacción de secretos; **MCP propio** para operar desde Claude Code o Codex.
- ✅ **Lanzador de un comando**: `optimus-abrir` en el servidor y túneles con keepalive en la PC.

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
| Terreno | Aplicaciones web | Red interna, Active Directory, post-explotación |
| Cadena | Recon web → explotación web → hallazgos | Recon → explotación → post-explotación → movimiento lateral |
| Autorización | Contrato de alcance obligatorio | Contrato de alcance obligatorio |
| Evidencia | Paquete con cadena SHA-256 | Registro con cadena SHA-256 |
| Idiomas | Español latinoamericano | Español · English · panel en 6 idiomas |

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

## Instalación y uso

**¿Primera vez o instalación para otra persona?** Siga la [guía de instalación limpia para terceros](docs/guia-instalacion.md): requisitos, clave API propia, sandbox, panel localhost, primer encargo y solución de problemas, paso a paso. Cada quien usa su propia clave y su propio equipo; nada toca el saldo ni el servidor de otra persona.

Requisitos: Python 3.11 o superior, sin dependencias externas.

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
