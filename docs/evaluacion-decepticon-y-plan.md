# Evaluación de Decepticon y plan para nuestro propio agente de red team

Fecha: 2026-12-16. Evaluación de solo lectura del repositorio público
BitterSecurity/Decepticon (Apache-2.0), clonado superficialmente para estudiar
funciones y arquitectura como referencia de categoría. **No se copia código,
textos, prompts ni marca**: Optimus Prime es un proyecto original en español.
Enmanuel ya tiene además el fork `HackingByJT/Decepticon` sin cambios, que
sirve como rival de benchmark y referencia viva.

Advertencia permanente: todo esto es para objetivos autorizados (laboratorio
propio, pentest contratado, bug bounty dentro de alcance), con autorización
escrita previa. Potencia máxima dentro del alcance; nada contra terceros.

## 1. Qué es Decepticon por dentro

No es «un script que corre nmap»: es una plataforma multiagente completa.
Magnitud real medida en el clon: **973 archivos Python, ~177.000 líneas solo
en `packages/`**, 330 skills en Markdown, compose de 869 líneas, 2.269 commits.
Replicarlo entero no es un fin de semana: es el trabajo de un equipo durante
meses. Nuestro plan por fases construye el equivalente útil sin copiarlo.

### Paquetes
- `packages/decepticon-core`: tipos, contratos, registros y protocolos (la
  parte sin dependencias pesadas; también el SDK público para construir encima).
- `packages/decepticon`: el motor — agentes, herramientas, middleware, CLI,
  servidor MCP, enrutado LLM, runtime.
- `packages/decepticon-sdk`: SDK para terceros (ejemplos de agente, skill,
  middleware, callback).
- `clients/` (CLI y launcher), `containers/` (Dockerfiles), `benchmark/`,
  `config/` (LiteLLM y handlers OAuth), `model-catalog/`.

### Agentes y orquestación (LangGraph)
- Orquestador principal que lee el **OPPLAN** (plan de operación con
  objetivos) y despacha objetivos a especialistas; planificador opcional
  («Soundwave») que prepara documentos junto a las RoE de solo lectura.
- Especialistas por fase y dominio: reconocimiento, explotación,
  post-explotación, analista, reversing, AD, nube, contratos inteligentes,
  phishing, móvil, wireless, OSINT, IoT, ICS, forense, cadena de suministro,
  verificador y reportero de hallazgos, más un pipeline de investigación de
  vulnerabilidades (scanner → detector → verificador → parcheador/explotador).
  La documentación actual ya no promete un número fijo de agentes: el registro
  de grafos define qué está disponible.
- **Contexto fresco por objetivo**: cada especialista nace con solo su
  objetivo, las RoE y los hallazgos relevantes en disco; devuelve
  PASSED/BLOCKED. El estado vive en archivos del workspace y en el grafo, no
  en la memoria del agente. Esto evita que el contexto se degrade en encargos
  largos y es una de las ideas más valiosas a adoptar (concepto, no código).
- **Middleware por slots**: cada agente arma su pila (seguridad, presupuesto,
  ventana temporal de RoE, cuarentena de salida no confiable contra inyección
  de prompts, registro de eventos, aprobación humana opcional para acciones de
  alto impacto, skills, sistema de archivos, OPPLAN). La red de alcance la
  impone la política del sandbox, no solo el prompt.

### Sandbox y redes
- Contenedor Kali con demonio HTTP (puerto interno 9999); LangGraph le habla
  por HTTP, sin socket Docker. El CLI del operador sí monta el socket Docker
  del host: frontera de confianza distinta, documentada con honestidad.
- Dos redes: gestión (`decepticon-net`) y operativa (`sandbox-net`). El
  sandbox no está en la red de gestión; LangGraph y Neo4j están en ambas.
- **Sesiones tmux persistentes** con detección de prompt: herramientas
  interactivas (msfconsole, evil-winrm, clientes C2) funcionan sin trucos.
- Cargas opcionales por perfiles de compose: Sliver (C2), REA/Ghidra
  (reversing), BloodHound CE con su propio Neo4j (AD), gateway OpenShell.
- Límite honesto que ellos mismos documentan: el sandbox por defecto se
  comparte dentro del stack; aislar por encargo es trabajo futuro.

### Grafo de conocimiento (Neo4j)
Nodos tipados (hosts, servicios, vulnerabilidades, hallazgos) y aristas de
cadena de ataque; herramientas para añadir/consultar vecinos, planificar
cadenas y sugerir objetivos; ingesta de artefactos SARIF, XML de nmap y JSONL
de nuclei. El mismo Neo4j aloja el catálogo de skills («Skillogy», servicio
REST de descubrimiento de skills). BloodHound usa otro Neo4j aparte.

### Modelos: niveles, perfiles y proveedores
- Todo pasa por un proxy **LiteLLM** propio: Anthropic, OpenAI, Google,
  DeepSeek, xAI, Mistral, OpenRouter, NVIDIA NIM, Ollama local, vLLM, y
  handlers OAuth de suscripciones (Claude, ChatGPT, Gemini, Copilot, Grok,
  Perplexity), entre muchos más.
- Tres ejes: **nivel** (HIGH/MID/LOW según agente), **método de autenticación**
  (tu inventario de credenciales en orden de preferencia) y **perfil**
  (`eco` por defecto, `max`, `test`). El sistema construye primario +
  respaldos automáticamente; si el primario falla, cae al siguiente.
- Ollama local colapsa los tres niveles en un solo modelo (ej. qwen3-coder).
- Presupuesto por encargo con middleware que pausa al llegar al tope.

### CLI, MCP, SDK, benchmark, telemetría
- CLI interactiva (comandos `/plan`, `/mode red|blue`, sesiones), launcher que
  levanta el stack con Docker Compose, asistente `onboard`.
- Servidor **MCP** para operarlo desde Claude Code/Codex.
- SDK Python en PyPI para construir productos encima (cliente; necesita los
  servicios corriendo).
- **Benchmark** modular: por defecto XBOW validation-benchmarks (cifra
  declarada 102/104) y otros proveedores (ExploitBench, Cybench, etc.);
  evidencia por corrida y reporte agregado.
- Telemetría anónima **opt-in, apagada por defecto**, sin prompts ni objetivos.

### Requisitos reales de hardware (según compose)
Límites de memoria declarados: PostgreSQL 2 GB, Neo4j 2 GB, sandbox Kali
4 GB, LangGraph 2 GB, REA/Ghidra 4 GB (opcional). Solo el núcleo suma
**10 GB de límites** sin contar LiteLLM, Skillogy, CLI ni el sistema. En la
práctica: stack completo cómodo en 16 GB; núcleo reducido puede correr en
8 GB bajando límites y sin cargas opcionales, pero justo y sin margen para un
blanco pesado a la vez. Disco: imágenes Kali + Ghidra + BloodHound son
decenas de GB.

## 2. Esencial vs prescindible para nuestro MVP

Esencial (sin esto no hay agente de red team serio):
1. Contrato de alcance + RoE obligatorios y puerta de seguridad en código
   (ya hecho en Optimus Prime Fase 0).
2. Sandbox aislado con egress solo a objetivos del contrato.
3. Orquestador con plan de objetivos (OPPLAN propio) y especialistas con
   contexto fresco por objetivo.
4. Ejecución de comandos con sesiones persistentes (tmux) y registro total.
5. Estado en disco + evidencia con cadena de hashes (ya hecho).
6. Enrutado de modelos por niveles con respaldo y tope de gasto.
7. Verificador de hallazgos independiente y reporte en español.

Prescindible al inicio (llega por fases o nunca):
- Neo4j/Skillogy (empezar con SQLite + archivos; grafo cuando duela).
- BloodHound, Sliver, Ghidra, phishing, wireless, IoT, ICS, móvil, contratos
  inteligentes: especialistas de dominio, uno por fase según necesidad real.
- SDK público, telemetría, app de escritorio, port a Rust.
- 330 skills: empezar con 10–20 skills propias bien hechas.

## 3. Nuestro equivalente: Optimus Prime por fases

Fase 0 — Fundación segura ✅ hecha: contrato de alcance, puerta, evidencia
SHA-256, CLI, 21 pruebas OK, docs y advertencias. Sin capacidad ofensiva aún.

Fase 1 — Sandbox y laboratorio (Contabo): contenedor Kali propio (o Debian +
herramientas) en red aislada, egress solo a `10.77.0.1` y objetivos del
contrato, sesiones tmux persistentes vía demonio HTTP mínimo, registro de
cada comando en la evidencia. Blanco: Juice Shop/DVWA/WebGoat de uno en uno.

Fase 2 — Orquestador + 3 especialistas: plan de objetivos propio, contexto
fresco por objetivo, agentes de reconocimiento, explotación web y reporte;
estado en archivos + SQLite. Primera corrida completa contra Juice Shop.

Fase 3 — Modelos por niveles: LiteLLM (gratis, self-hosted) o enrutador
propio mínimo; perfiles eco/max/local; respaldo entre proveedores; tope de
gasto por encargo; Ollama `qwen3:4b` como nivel local gratis.

Fase 4 — Verificación y calidad: verificador independiente con controles
negativos, benchmark propio contra el laboratorio (mismo blanco y modelo que
ARTEX y que el fork de Decepticon: comparación A/B/C con números), reporte
SARIF + informe en español.

Fase 5 — MCP y operación: servidor MCP para Claude Code/Codex, CLI
interactiva en español, parada global, aprobación humana para acciones de
alto impacto.

Fase 6 — Especialistas de dominio según demanda: AD/BloodHound, nube,
reversing/Ghidra, C2 de laboratorio (Sliver) — cada uno encendido bajo
demanda, nunca todo a la vez en 8 GB.

Fase 7 — Grafo y skills: Neo4j solo si SQLite se queda corto; catálogo de
skills propio en español; modo defensa (ataque → detección → verificación).

## 4. Servicios: qué contratar y qué no

Regla: coste cero primero. Nada de esto exige pagar para empezar.

| Servicio | Decisión | Coste |
|---|---|---|
| GitHub (repo, Actions, GHCR) | Ya lo tiene; gratis para repo público | 0 |
| VPS Contabo 4 vCPU / 8 GB / 100 GB | Ya lo tiene; alcanza Fases 0–5 de Optimus Prime y ARTEX, de uno en uno. No alcanza Decepticon completo + blanco a la vez | Ya pagado |
| Docker / Docker Compose | Gratis (open source) | 0 |
| PostgreSQL / SQLite / Neo4j Community | Gratis self-hosted; empezar SQLite | 0 |
| LiteLLM proxy | Gratis self-hosted | 0 |
| Ollama local `qwen3:4b` | Gratis; nivel local débil pero funcional para tareas simples | 0 |
| LLM por API (Claude/OpenAI) | **Pagar solo si** quiere corridas serias: es el único gasto que cambia la calidad de verdad | Ver abajo |
| Suscripción Claude/ChatGPT (OAuth) | Solo si ya la paga por otro motivo; no contratar solo para esto sin revisar términos de uso de cada proveedor | ~US$20/mes estimado |
| Dominio propio | No hace falta; GitHub basta. Solo si un día hay producto público | ~US$10–15/año estimado |
| Docker Hub / GHCR privado | No: GHCR público gratis con GitHub | 0 |
| Telemetría / analytics | No: sin telemetría, como debe ser en red team | 0 |
| VPS más grande (16 GB) | Solo si en Fase 6 quiere AD+Ghidra+C2 simultáneos o Decepticon completo cómodo | Estimado +US$10–25/mes sobre el actual; verificar en Contabo antes de decidir |
| GPU para LLM local fuerte | No: no compensa frente a API para este uso | — |

### Coste LLM por corrida (estimado, supuestos claros)
Precios no verificados hoy en la página de cada proveedor; órdenes de
magnitud habituales: modelo alto ≈ US$3–15 por millón de tokens de entrada y
US$15–75 de salida; modelo medio ≈ 5× menos; modelo bajo ≈ 20× menos.
Una corrida seria contra Juice Shop con contexto fresco por objetivo puede
consumir, estimado, 1–5 millones de tokens totales entre niveles.
- Perfil eco (alto solo en orquestador/explotación): **estimado US$2–15 por
  corrida completa**.
- Perfil max (todo en modelo alto): estimado US$15–60 por corrida.
- Solo Ollama local: US$0, pero calidad muy inferior: más vueltas, más
  falsos positivos, objetivos complejos probablemente bloqueados.
- Suscripción OAuth: coste fijo mensual si ya la tiene; límites de uso del
  plan aplican y los términos de cada proveedor mandan.

### Qué se pierde sin pagar nada
Con coste cero total (Contabo ya pagado + Ollama local) Optimus Prime funciona y
aprende, pero el cerebro es débil: sirve para construir y probar la
plataforma, no para medir potencia real. El salto de calidad llega con una
clave API y presupuesto pequeño por corrida con tope duro (nuestro middleware
de presupuesto lo impone). Todo lo demás —GitHub, Docker, bases de datos,
LiteLLM, benchmark— es gratis de verdad.

## 5. Conclusión

No hay que contratar nada para empezar. Lo único que algún día valdría la
pena pagar, en orden: (1) crédito API de LLM con tope por corrida cuando
Optimus Prime llegue a Fase 2–3 y queramos medir potencia real; (2) VPS de 16 GB
solo si Fase 6 lo exige. Dominio, telemetría y servicios gestionados: no.
