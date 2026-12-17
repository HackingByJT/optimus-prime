<p align="center">
  <a href="README.md">Español</a> · <strong>English</strong>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="Optimus Prime — Autonomous professional red team agent" width="100%">
</p>

<h1 align="center">Optimus Prime</h1>

<p align="center"><strong>Autonomous professional red team agent</strong></p>

<p align="center">
  An orchestrator with specialist agents for each phase of the attack chain,<br>
  an isolated sandbox, a hard security gate, and verifiable evidence integrity.<br>
  Full power <strong>inside</strong> the contracted scope.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0 license"></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776ab" alt="Python 3.11 or later">
  <img src="https://img.shields.io/badge/status-Phase%20AD-Lab.1%20%C2%B7%20AD%20paths-orange" alt="Status: Phase AD-Lab, Samba AD lab">
  <img src="https://img.shields.io/badge/tests-415%20OK-brightgreen" alt="Tests: 415 OK">
  <img src="https://img.shields.io/badge/languages-Spanish%20%C2%B7%20English-red" alt="Languages: Spanish and English">
</p>

---

> ## ⚠️ Authorized-use warning — read this first
>
> **Optimus Prime is a professional offensive red team tool. It may only be used against systems you own or with the system owner's explicit written authorization.**
>
> - Professional use: a company hires the operator to test its cybersecurity, with a **signed contract and the client's written authorization** before any testing, plus an agreed scope and time window. Own isolated labs and bug bounty programs within their published scope are also valid uses.
> - Inside the contracted scope there are no artificial capability brakes: full red team power. The contract is the only boundary.
> - **Attacking, scanning, or exploiting third-party systems without authorization is prohibited.** Doing so may be a crime in your jurisdiction, in addition to causing real harm to people and companies.
> - Before any operation there must be a valid **scope contract** (see [`docs/reglas-de-enfrentamiento.md`](docs/reglas-de-enfrentamiento.md), currently in Spanish): targets, time window, allowed and forbidden actions, and a reference to the written authorization. Without a valid contract, Optimus Prime does not operate.
> - The operator is solely responsible for how this tool is used and for complying with the laws of their country and of the authorized target's country.
> - This software is provided **without warranty** of any kind, under the Apache-2.0 license.
>
> If you do not accept these conditions, do not download or use this project.

## What it does

Optimus Prime runs a red team engagement the way a professional team would, not like a checklist scanner:

1. **Plans** the operation from the scope contract signed with the client.
2. **Assigns objectives** to specialist agents by phase: reconnaissance, exploitation, post-exploitation, lateral movement, lab-only C2, and reporting.
3. **Runs real tools** in an isolated sandbox, with persistent interactive sessions.
4. **Enforces the contract in code**: every action passes through the security gate; anything out of scope, outside the window, or forbidden is denied and recorded.
5. **Accumulates knowledge** in a graph of assets, identities, findings, and attack chains.
6. **Delivers evidence with integrity**: an append-only log with a SHA-256 chain, verifiable offline, backing every claim in the client report.

Multilingual by design: Spanish (Latin American) by default and English available in the README and the CLI (`--lang en` or `OPTIMUS_LANG=en`). Descriptions are translated; commands and code stay in English. See [`docs/i18n.md`](docs/i18n.md).

## Current status: Phase AD-Lab.1 (AD secret paths, on top of AD-Lab)

Phase 0 built the secure base, Phase 1 the Kali sandbox (deployed on Contabo with contract-only egress, verified: target 200, internet blocked), Phase 2 the orchestrator, and Phase 3 added the tiered brain: DeepSeek Flash (`eco`) for recon/web, DeepSeek V4 Pro (`pro`) for planning/report, and free local Ollama as fallback, with a **hard per-engagement spend cap**, automatic degradation, and bounded context. The key lives only in the `DEEPSEEK_API_KEY` environment variable. Phase 4 added the honest benchmark and **Phase 5 closes the loop**: a native MCP server over stdio to operate from Claude Code or Codex CLI, a sandbox executor with no free shell (curl/nmap/dig/nc allowlist, target extracted from argv and gated before execution), and a full run plan → model → gate → sandbox → findings → report + benchmark JSON, safe simulation by default and real only with `--ejecutar`. Its first real run against Juice Shop scored **45.7** (7 findings, US$0.0068) versus ARTEX at 91.2: **Phase 6** attacks that gap with six OWASP-class specialists (injection, XSS, authentication/JWT, access control/IDOR, exposure, SSRF/upload), a strictly allowlisted expanded arsenal (whatweb, nikto, bounded sqlmap with no dumping, gobuster with a small wordlist, safe NSE scripts, curl methods/headers/body), and multiple iterations per task (`--iteraciones`, default 3) with accumulated context and hard spend/action caps. **Phase 6.1** adds the agent dispatcher by function/technique with bounded concurrency and global deduplication, 12 built-in check templates, REST/GraphQL API specialists, a validated powerful arsenal (lab-only hydra, ffuf at contract rate, testssl.sh), finding chaining, an authorized WiFi audit module with no deauthentication (local agent; the VPS has no adapter), and attack/remediation steps per finding in the report and JSON. Web and APIs are tested now; mobile and desktop/AD remain documented future phases. The 6.1 run scored **43.0** (4 findings, US$0.0358): the bottleneck was turning tool output into findings. **Phase 6.2** adds deterministic detectors that register findings straight from each action's output (headers, CORS, sensitive routes, JWT, SQLi/NoSQL, XSS, IDOR, mass assignment, GraphQL, SSRF, upload, TLS, CVEs, sqlmap/hydra/nikto/gobuster/ffuf/nmap/whatweb/testssl) with evidence and attack steps, without depending on model analysis, plus patterns applied from studying Decepticon (Apache-2.0, original design, no copied code): head/tail bounded output, defensive JSON parsing, and retries only on transient errors. Its measured run scored **67.2** (26 findings, US$0.0375). **Phase 7** adds the ARTEX-style localhost web interface: a Spanish panel (basic English selector) served only on `127.0.0.1` (port 8790, SSH tunnel on the VPS) with a generated token printed in the console, engagements/budget/spend, findings by severity with attack and remediation steps, tasks, denials, benchmark against the ARTEX 91.2 baseline, verified evidence, and eco/pro/local models; from the web you create engagements by pasting or uploading the contract (invalid creates nothing), set the cap, launch simulated or real runs in a thread with global stop, and generate the report, all through the same gate as CLI/MCP. **Phase 8** closes at maximum capacity: coverage of the classes the 6.2 run missed (lab stored XSS with a harmless marker, NoSQL in search/API, differential SSRF only to contract destinations, open redirect via Location/meta/JS, rate limiting with a contract-bounded burst and X-Forwarded-For evasion, weak cryptography —small-dictionary HS256 JWT, no expiry, redacted unsalted MD5, TLS— and remaining headers), a native SQLite asset graph with no Neo4j (target/service/endpoint/finding/redacted lab credential, `grafo ver/exportar` CLI, web and report views), and a per-finding defense package (P1–P4 priority and an original Sigma/WAF-style suggested detection rule) in the report, JSON, and web. Its measured run scored **74.4** (30 findings, 66.7% coverage, US$0.0365); XSS, NoSQL, SSRF, and open redirect were missing. **Phase 9** redesigns the web interface to a client-ready professional level after comparing it with ARTEX: sidebar with Overview, Engagements, Findings, Assets/Graph, Benchmark, Models, Evidence, WiFi, and Settings, KPI cards, native SVG charts by severity and class, activity feed, filterable findings with attack steps and P1–P4 defense, visual asset graph by node type, benchmark with per-engagement history, models with real accumulated usage, and system status. Original premium dark design, responsive, standard library only, no external resources; token, CSRF, CSP, and `127.0.0.1`-only intact. The Phase 8 run scored **74.4** (30 findings, 66.7% coverage) and missed XSS, NoSQL, SSRF, and open redirect: **Phase 10** completes them for real with an authenticated lab chain (own registration → login → the API's own captcha → stored XSS in review/feedback and SSRF to the target's loopback reading back the stored image; boolean NoSQL in track-order against a nonexistent control with count-only redacted evidence; open redirect via allowlist bypass to an `.invalid` marker, never a real third party), differential detectors with no false positives on the clean fixture, executor validation that `imageUrl` only points at the target itself or its loopback, and the web graph redesigned as a professional SVG network. Real Phase 10 coverage will be told by the next run; no score is promised. **Phase 10** completes the four missing classes with a lab chain (own `.invalid` account, token only in memory and redacted before persisting or reaching the model): stored XSS in reviews/feedback with a harmless marker and DOM XSS from the served JS, differential NoSQL in track-order, authenticated SSRF to the target's own loopback with a nonexistent control, and open redirect to an `.invalid` marker without visiting third parties; and it redesigns the graph tab as a professional SVG network with curved arrowed edges, legend, zoom/pan, type/severity filters, endpoint grouping, and a click detail panel. Its run scored **83.5** (30 findings, 83.3% coverage, US$0.0368); NoSQL and SSRF were missing. **Phase 10.1** closes them: NoSQL counting tolerates the 8,000-character truncated JSON that blocked the differential, and SSRF compares the stored image before/after with an internal version marker (the SPA control returned index.html with no error). It also adds the **host module** to analyze an authorized PC/machine: safe nmap inventory against the contract IP (SMBv1, SMB signing, SSH/RDP/WinRM, cleartext Telnet/FTP, old versions) and a read-only local agent on your own machine (firewall, disk encryption, antivirus, patches) with importable JSON, `host analyze/import/local-agent` CLI, and a Machine/PC web section. No third-party exploitation or uncontracted lateral movement. Its run 12 scored **83.2** (31 findings, 83.3% coverage) and NoSQL/SSRF were still missing: **Phase 10.2** finds the causes —the user id is nested in the JWT `data.id` and without it the SSRF read-backs never launched, and the second track-order variant overwrote the first one's count— and adds probe diagnostics to the report and JSON (HTTP status, redacted counts, where it breaks). The SaaS web UI is untouched. Its run 13 scored **83.3** (29 findings, 83.3% coverage) and the diagnostics gave the cause: in a container Juice Shop sanitizes the track-order/review id and fills a `{orderId: id}` placeholder (control and injection both counted 1), and the SSRF route reads `imageUrl` as a form field, not JSON (302 with no download). **Phase 10.3** closes them for real: a `$regex` operator anchored to the lab's own review versus a scalar control (never an unanchored operator over other people's data), real-order counting without the placeholder, SSRF with form-encoded `imageUrl` validated to loopback/target only, and diagnostics with redacted `Location`, per-probe counts, and non-firing reasons. The SaaS web UI is untouched. Its run 14 scored **83.2** (31 findings, 83.3% coverage, US$0.0351) and the diagnostics pinpointed the break: the own-review `_id` was not resolved and the stored SSRF image still had no marker with `Location: /profile`. **Phase 10.4** closes the lab session: `imageUrl` as multipart (`curl -F`, like the real multer form; JSON and urlencoded never arrived), stored-image read-backs with distinct attempt markers so deduplication cannot drop them, own review located by a per-run unique marker (also in truncated JSON, never someone else's `_id`), bounded login/captcha/listing retries, and per-step diagnostics (register/login/captcha/whoami/review: HTTP and ok, no bodies or tokens) in the report and JSON. The SaaS web UI is untouched. Its run 15 scored **88.7** (38 findings, 91.7% coverage) and SSRF landed; NoSQL was denied by the validator before execution. **Phase 10.5** fixes it: `$` only passes inside a valid curl JSON body as a bounded NoSQL operator (`$regex` anchored to the own `_id`, or `$ne`/`$gt` with a safe scalar), still rejecting `$(...)`, backticks, `;`, `|`, `>`, newlines, and unanchored operators, and diagnostics now report the real denial instead of claiming the `_id` was missing. The SaaS web UI is untouched. Its run 16 scored **93.4** (41 findings, 100% coverage, 41/41 evidence, US$0.0386 in 2.877 minutes), beating the ARTEX 91.2 baseline. **Phase 11** adds mobile and desktop authorized static analysis, never executing binaries or touching third parties: APK/AAB/IPA as a safe in-memory ZIP (anti zip-bomb limits, traversal rejected with no disk extraction, SHA-256 inventory, permissions/exported components/deep links, network security config/cleartext, iOS ATS and entitlements, endpoints and redacted secrets; unreadable binary manifest = honest "no data") and PE/ELF/Mach-O headers via `struct` (architecture, sections, imports, ASLR/DEP/NX/PIE/canary/RELRO, signature presence, dangerous functions), bilingual `movil analizar` / `mobile analyze` and `escritorio analizar` / `desktop analyze` CLI with JSON and Markdown report, attack steps and defense per finding. SaaS web UI untouched. Detail in [`docs/fase-11-movil-escritorio.md`](docs/fase-11-movil-escritorio.md) (Spanish). **Phase W1** turns the panel into a live console on top of the five animated graph layouts (Flow, Radial, Live network, Tree, Constellation): per-engagement SSE activity with `Last-Event-ID` cursor, heartbeat and lossless reconnect, engagement detail tabs (Operation/Findings/Traffic-Evidence/Assets/Budget), global Ctrl+K search, toasts, loading skeletons, and traffic/evidence linked to findings with secrets redacted. Standard library only, `127.0.0.1` only, token/CSRF/CSP intact. Detail in [`docs/fase-w1-web-tiempo-real.md`](docs/fase-w1-web-tiempo-real.md) (Spanish). **Phase W2** adds actionable operator approvals (inbox at `/aprobaciones` and in the engagement detail: approve/deny actions already inside the contract, expiry, single use, evidence audit, and gate revalidation on request/resolve/consume; prohibited or out-of-scope actions are born denied, never pending), manageable LLM profiles from the web (editable eco/pro/local plus a custom OpenAI-compatible profile with model, base URL, prices and fallback chain; connection test; keys only in process memory or environment variable, never persisted or shown), five persistent visual themes (Light, Dark, Midnight, Emerald, High contrast), professional tables with sorting/filtering/pagination across findings, engagements, approvals and assets, and dictionary-based ES/EN i18n with tested key parity. Five graph layouts, SSE, Ctrl+K and localhost security intact. Detail in [`docs/fase-w2-aprobaciones-perfiles-temas.md`](docs/fase-w2-aprobaciones-perfiles-temas.md) (Spanish). **Phase W2.1** fixes what was reported with v0.13.0 screenshots: the theme no longer toggles when navigating (the `[data-tema]` selector also matched `<html>`, so any click bubbled up and toggled it; now only the button toggles), the sidebar is fixed flush left at full height instead of floating, the Findings donut center shows the filtered total, and the panel stops loading/verifying/syncing everything on every tab (SQL aggregates, fingerprint-invalidated cache, lazy defense packages, a single graph in Assets, cursor-based SSE, gzip): Overview 305→11 ms and Assets 124→11 ms with 1,690→39 KiB on the 16-engagement/269-finding/1,763-event/781-node seed. Detail and full table in [`docs/fase-w2-1-correcciones.md`](docs/fase-w2-1-correcciones.md) (Spanish).

**Phase 12** adds authorized internal network/AD: contract-range-only inventory (hard-capped CIDR expansion, safe nmap for SMB/LDAP/Kerberos/RDP/WinRM/DNS plus AD SRV lookups), read-only `ldapsearch`/`smbclient` in the sandbox with credentials only in a mounted secret, deterministic detectors (SMB signing, anonymous/simple LDAP without TLS, SPN/Kerberoast and AS-REP without requesting hashes, delegation/RBCD, privileged/service accounts, dangerous GPO/ACEs, DCSync rights), BloodHound/SharpHound JSON + LDIF + nmap import with an AD graph and shortest paths to Domain Admins, `network plan/analyze` CLI, and an Internal network/AD web section. No relay, coercion, or destructive automatic exploitation. Details in [`docs/fase-12-red-interna-ad.md`](docs/fase-12-red-interna-ad.md).

- ✅ JSON scope contract with strict validation (IP/CIDR/domain targets, time window, allowed and forbidden actions, rate limits).
- ✅ Security gate that denies any target or action outside the contract, with a global stop.
- ✅ Append-only evidence log with a SHA-256 hash chain, secret redaction, and offline verification.
- ✅ CLI to validate contracts and record/verify evidence, in Spanish and English.
- ✅ Kali sandbox with contract-only egress and persistent tmux sessions. See [`docs/fase-1-sandbox.md`](docs/fase-1-sandbox.md) (Spanish).
- ✅ Orchestrator with phase plan, SQLite state (engagements, targets, tasks, findings, events), gate on every action, global stop and resume. Recon (nmap XML parser, in-scope inventory only), web (findings with severity/CWE) and report (`informe.md` in Spanish) specialists. See [`docs/fase-2-orquestador.md`](docs/fase-2-orquestador.md) (Spanish).
- ✅ Tiered models with a hard budget, eco/pro/local degradation, and an LLM executor whose actions pass through the gate. See [`docs/fase-3-modelos.md`](docs/fase-3-modelos.md).
- ✅ A/B/C benchmark with a Juice Shop manifest and a documented real ARTEX + DeepSeek baseline. See [`docs/fase-4-benchmark.md`](docs/fase-4-benchmark.md) (Spanish).
- ✅ Native MCP (`python3 -m optimus mcp`) and full runs with real sandbox execution behind the gate. See [`docs/fase-5-mcp-y-ejecucion.md`](docs/fase-5-mcp-y-ejecucion.md) (Spanish).
- ✅ OWASP specialists, validated expanded arsenal, and iterations with accumulated context. See [`docs/fase-6-especialistas.md`](docs/fase-6-especialistas.md) (Spanish).
- ✅ Dispatcher by function/technique, built-in templates, API specialists, authorized WiFi with no deauth, chaining, and attack steps per finding. See [`docs/fase-6-1-arsenal-y-distribuidor.md`](docs/fase-6-1-arsenal-y-distribuidor.md) (Spanish).
- ✅ Deterministic per-tool detectors with positive/negative controls and the applied Decepticon study. See [`docs/fase-6-2-detectores.md`](docs/fase-6-2-detectores.md) (Spanish).
- ✅ Local web panel on 127.0.0.1 only, token in console, no dependencies or external resources. See [`docs/fase-7-web-localhost.md`](docs/fase-7-web-localhost.md) (Spanish).
- ✅ Missing-class coverage, SQLite asset graph, and per-finding defense package. See [`docs/fase-8-cobertura-grafo-defensa.md`](docs/fase-8-cobertura-grafo-defensa.md) (Spanish).
- ✅ Professional web panel with sidebar, KPIs, SVG charts, filterable findings, and visual graph. See [`docs/fase-9-web-profesional.md`](docs/fase-9-web-profesional.md) (Spanish).
- ✅ Lab chain for XSS/NoSQL/SSRF/open redirect with redacted token and interactive professional web graph. See [`docs/fase-10-cuatro-clases-y-grafo.md`](docs/fase-10-cuatro-clases-y-grafo.md) (Spanish).
- ✅ Authorized internal network/AD: contract-bounded inventory, BloodHound/LDAP/nmap import, AD graph and paths to Domain Admins, no relay/coercion/DCSync or full hashes. See [`docs/fase-12-red-interna-ad.md`](docs/fase-12-red-interna-ad.md).
- ✅ Reproducible E2E stability diagnostic (`optimus diagnostic`) with redaction, finite-budget, and packaged-manifest fixes. Operator confirmation on the real VPS on 2026-12-17: diagnostic **10/10** against the real database and evidence, and Juice Shop run 17 scored **94.2** (36 findings: 7 critical, 15 high, 11 medium, 3 low; 100% coverage and evidence; US$0.0218 in 2.308 min). See [`docs/fase-s1-estabilidad.md`](docs/fase-s1-estabilidad.md) (Spanish).
- ✅ **Companies and safe reset (W4)**: work split by company with full panel isolation (visible selector, secure cookie, foreign detail returns 404), automatic migration of existing engagements to Laboratorio, archiving to zero the panel without destroying data, and per-company/global reset only after a verified JSON + SQLite + evidence backup with a SHA-256 manifest and typed confirmation. Sun/moon theme icon visible in the light theme and across all 5 themes. CLI `companies list/create/rename/archive/reset`. See [`docs/fase-w4-empresas-reset.md`](docs/fase-w4-empresas-reset.md) (Spanish).

- ✅ **Company CSRF fix (W4.1)**: fixes CSRF in the company forms: W4 inserted the representation of the `csrf` method instead of its value, so create/rename/archive/reset and the selector received 403 with cookie auth. Every rendered POST now carries the valid CSRF token, and a rejection shows a friendly back/reload page without weakening validation. See [`docs/fase-w4-1-csrf-empresas.md`](docs/fase-w4-1-csrf-empresas.md) (Spanish).
- ✅ **Hacker graph and robot login (W5, Claude Code `e575c3f`, verified by Sasha)**: eight graph layouts —Flow, Radial, Live network, Tree, Constellation, Hacker terminal, Prime core, and Attack map— plus an original animated mechanical-robot login, without touching companies/CSRF/authentication.
- ✅ **Real AD lab (AD-Lab)**: reproducible Samba AD DC on internal Docker network `10.77.10.0/28`, no public ports, seeded users/groups/computers/SPN/AS-REP/delegation/GPO and controlled weak settings, locally generated secrets, start/verify/run/stop/reset scripts, and an expected-vs-detected Phase 12 benchmark of 15 findings. See [`docs/fase-ad-lab.md`](docs/fase-ad-lab.md) (Spanish).
- ✅ **381 automated tests, all passing.**

The following phases are in [`docs/roadmap.md`](docs/roadmap.md) (currently in Spanish).

## Architecture

A **two-network design**: the management plane never touches the target, and the sandbox can only reach what the contract authorizes.

```mermaid
flowchart LR
    OP["Operator<br/>(CLI / MCP from Claude Code or Codex)"]

    subgraph MANAGEMENT["Management network (always on)"]
        ORCH["Orchestrator<br/>operation plan and state"]
        GATE["Security gate<br/>validates against the contract"]
        AGENTS["Specialist agents<br/>recon · exploitation · post-exploitation<br/>lateral movement · reporting"]
        MODELS["Tiered models<br/>high / medium / low"]
        GRAPH[("Knowledge graph<br/>assets · identities · findings")]
        EVIDENCE[("Evidence integrity<br/>SHA-256 chain")]
    end

    subgraph SANDBOX["Sandbox network (isolated)"]
        BOX["Tool sandbox<br/>persistent interactive sessions"]
        C2["Lab C2<br/>(own environment only)"]
        TARGET["Contract targets<br/>authorized client / lab"]
    end

    OP --> ORCH
    ORCH --> GATE
    GATE -- "allow / deny" --> ORCH
    ORCH --> AGENTS
    AGENTS --> MODELS
    AGENTS -- "allowed actions only" --> BOX
    BOX --> TARGET
    C2 -. "lab only" .-> TARGET
    AGENTS --> GRAPH
    AGENTS --> EVIDENCE
    GATE -- "denials recorded" --> EVIDENCE
```

Design rules:

- **The gate rules.** No agent, prompt, or target content can widen the scope: only a new contract signed by the operator can.
- **Egress allowlist.** The sandbox only reaches contract targets; the rest of the network is blocked by default.
- **Fresh context per objective.** Each agent works its phase without dragging noise from the others.
- **Global stop.** The operator halts the whole operation at any time and the gate stops authorizing instantly.

Full detail in [`docs/arquitectura.md`](docs/arquitectura.md) (currently in Spanish).

## ARTEX and Optimus Prime: two weapons, one engagement

|  | ARTEX (Enmanuel's fork) | Optimus Prime |
|---|---|---|
| Terrain | Web applications | Internal network, Active Directory, C2 |
| Chain | Web recon → web exploitation → findings | Recon → exploitation → post-exploitation → lateral movement |
| Authorization | Mandatory scope contract | Mandatory scope contract |
| Evidence | Package with SHA-256 chain | Log with SHA-256 chain |
| Languages | Latin American Spanish | Spanish · English |

In a typical engagement: ARTEX tests the client's web surface and Optimus Prime tests how far an attacker who already entered the internal network can go. Same contract, same evidence discipline, two different terrains.

## Professional engagement flow

1. **Commercial contract and written authorization** from the client, before touching anything.
2. **JSON scope contract**: exact targets, window, allowed and forbidden actions, rate, and authorization reference.
3. **Execution window** agreed in advance, with contact and emergency stop defined.
4. **Full-power execution** inside the scope, with no artificial capability brakes.
5. **Evidence with integrity** for every action and finding, verifiable offline.
6. **Client report** in clear language: severity, impact, evidence, and hardening.
7. **Cleanup and formal closure** of the engagement.

Detail in [`docs/flujo-cliente.md`](docs/flujo-cliente.md) (currently in Spanish).

## Benchmark

Honest A/B/C benchmark in an owned lab, same target and contract. Real measured baseline (December 2026); the rest is "no data" until the run exists:

| Tool | Target | Result |
|---|---|---|
| ARTEX + DeepSeek | Juice Shop | 33 findings (5 critical), weighted coverage 96.4%, 32/33 with evidence, ~US$1.43, index 91.2 |
| Optimus Prime | Juice Shop | Phase 5: index 45.7 · Phase 6.2: 67.2 · Phase 8: 74.4 · Phase 10: 83.5 · Phase 10.4: 88.7 · Phase 10.5 run 16: 41 findings, 100% coverage, US$0.0386, index 93.4 · S1 confirmation run 17 (2026-12-17): 36 findings (7 critical, 15 high, 11 medium, 3 low), 100% coverage, 100% evidence, US$0.0218 in 2.308 min, index **94.2** |
| Decepticon (reference fork) | Juice Shop | No data: run pending |

Methodology and index in [`docs/fase-4-benchmark.md`](docs/fase-4-benchmark.md) (Spanish).

## Roadmap

| Phase | What it delivers | Status |
|---|---|---|
| 0 | Secure foundation: contract, gate, evidence, CLI | ✅ Done |
| 1 | Kali sandbox and isolated lab on Contabo | ✅ Prepared locally; deployment pending |
| 2 | Orchestrator and agents by phase | ✅ Done |
| 3 | Tiered models and spend cap | ✅ Done |
| 4 | Honest A/B/C benchmark | ✅ Done |
| 5 | MCP for Claude Code and Codex + sandbox execution | ✅ Done |
| 6 | OWASP specialists, expanded arsenal, and iterations | ✅ Done |
| 6.1 | Dispatcher, templates, API, authorized WiFi, attack steps | ✅ Done |
| 6.2 | Deterministic detectors and applied Decepticon study | ✅ Done |
| 7 | Localhost web interface (ARTEX-style) | ✅ Done |
| 8 | Class coverage, asset graph, and defense package | ✅ Done (run to be measured) |
| 9 | Client-ready professional web interface | ✅ Done |
| 10 | The four missing classes (XSS/NoSQL/SSRF/open redirect) and web graph | ✅ Done (run: 83.5) |
| 10.1 | NoSQL/SSRF closure and authorized machine/PC audit | ✅ Done (run: 83.2) |
| 10.2 | NoSQL/SSRF diagnosis: nested JWT id, variants, probe diagnostics | ✅ Done (run: 83.3) |
| 10.3 | Real NoSQL/SSRF closure: operator anchored to own review, form-encoded SSRF, expanded diagnostics | ✅ Done (run 14: 83.2) |
| 10.4 | Lab session closure: multipart SSRF, own review by unique marker, retries, per-step diagnostics | ✅ Done (run 15: 88.7) |
| 10.5 | NoSQL validator: bounded operator in JSON body, real-denial diagnostics | ✅ Done (run 16: index 93.4) |
| 11 | Mobile and desktop: authorized static APK/AAB/IPA and PE/ELF/Mach-O analysis, never executed | ✅ Done (290 tests OK) |
| W1 | Real-time web: SSE with cursor, engagement tabs, Ctrl+K, toasts, linked traffic | ✅ Done (303 tests OK) |
| W2 | Actionable approvals, manageable LLM profiles, themes, professional tables, ES/EN i18n | ✅ Done |
| W2.1 | Stable theme, fixed sidebar, visual consistency and panel performance | ✅ Done (322 tests OK) |
| W3 | Product visual polish (Claude Code) | ✅ Done (322 tests OK) |
| L1.2 | One-command launcher: `optimus-abrir` on the VPS and PowerShell tunnels on the PC; runtime files and the script mode no longer block updates | ✅ Done (333 tests OK) |
| 12 | Internal network/AD: contract-bounded inventory, SMB/LDAP/Kerberos/delegation/GPO detectors, BloodHound/LDAP/nmap, AD graph and paths to DA | ✅ Done (342 tests OK; AD lab run pending) |
| S1 | Stability: synthetic E2E `optimus diagnostic` plus audit fixes (secrets, budget, manifest, packaging) | ✅ Done (349 tests OK; real VPS: diagnostic 10/10 and run 17 index 94.2) |
| W4 | Companies: full panel isolation per company, archive/safe reset with verified backup, sun/moon icon in light theme | ✅ Done (359 tests OK) |
| W4.1 | Real CSRF in company forms and friendly 403 page | ✅ Done (364 tests OK) |
| W5 | Eight graphs (Hacker terminal/Prime core/Attack map) and robot login | ✅ Done (370 tests OK) |
| AD-Lab | Real isolated Samba AD DC + expected/detected Phase 12 benchmark | ✅ Done (381 tests OK; VPS run to be measured) |

Detail in [`docs/roadmap.md`](docs/roadmap.md) (currently in Spanish).

## Installation and use (Phase L1)

**First time, or installing for someone else?** Follow the
[clean-install guide](docs/guia-instalacion.md) (currently in Spanish):
requirements, your own API key, sandbox, localhost panel, first
engagement and troubleshooting, step by step.

Requirements: Python 3.11 or later. No external dependencies in this phase.

```bash
git clone https://github.com/HackingByJT/optimus-prime.git
cd optimus-prime

# Validate the example contract (local Juice Shop lab), in English
python -m optimus --lang en validate-contract examples/contrato-laboratorio.json

# Record an evidence event and verify the chain
python -m optimus --lang en record-evidence evidence.jsonl --type note --detail "lab start"
python -m optimus --lang en verify-evidence evidence.jsonl

# Spanish remains the default; OPTIMUS_LANG also works
OPTIMUS_LANG=en python -m optimus verify-evidence evidence.jsonl

# Create an engagement from the contract and see its recon → web → report plan
python -m optimus --lang en engagement create examples/contrato-laboratorio.json
python -m optimus --lang en engagement plan 1
python -m optimus --lang en task list 1
python -m optimus --lang en finding list 1
python -m optimus --lang en report generate 1 --output informe.md

# Phase 8: engagement asset graph
python -m optimus grafo ver 1
python -m optimus --lang en graph export 1 --output grafo.json

# Phase L1: one command per side (one-time setup in docs/fase-l1-lanzador-un-comando.md, Spanish)
optimus-abrir              # on the VPS: updates, asks for the hidden key, opens the panel
.\optimus-tuneles.ps1      # on your PC: ARTEX 8787 + Optimus 8790 tunnels

# Manual panel, if you prefer (token in console; SSH tunnel on the VPS)
python -m optimus web --puerto 8790

# Phase 11: static analysis of an owned/contracted app (never executed)
python -m optimus --lang en mobile analyze <your-own.apk> --json mobile.json --report mobile.md
python -m optimus --lang en desktop analyze <your-own-binary> --json desktop.json --report desktop.md

# Run the tests
python -m unittest discover -s tests -v
```

## Documentation

Most documents are currently in Spanish; translations follow the process in [`docs/i18n.md`](docs/i18n.md).

- [`docs/guia-instalacion.md`](docs/guia-instalacion.md) — clean-install guide for third parties, step by step (Spanish).
- [`docs/i18n.md`](docs/i18n.md) — languages, CLI usage, and how to add a new language.
- [`docs/arquitectura.md`](docs/arquitectura.md) — orchestrator, agents by phase, sandbox, knowledge graph, tiered models, and MCP.
- [`docs/reglas-de-enfrentamiento.md`](docs/reglas-de-enfrentamiento.md) — rules of engagement (RoE) and the mandatory scope-contract format.
- [`docs/flujo-cliente.md`](docs/flujo-cliente.md) — how it is used in a real contracted engagement, and how it complements ARTEX.
- [`docs/fase-1-sandbox.md`](docs/fase-1-sandbox.md) — Kali sandbox, contract egress and tmux sessions (Spanish).
- [`docs/fase-2-orquestador.md`](docs/fase-2-orquestador.md) — orchestrator, SQLite state and recon/web/report specialists (Spanish).
- [`docs/roadmap.md`](docs/roadmap.md) — project phases.
- [`docs/evaluacion-decepticon-y-plan.md`](docs/evaluacion-decepticon-y-plan.md) — reference evaluation and phased plan with costs.

## Design principles

1. **Verifiable authorization, not declarative.** The scope is not text the model "promises" to respect: it is a contract validated in code that the security gate enforces on every action.
2. **Evidence integrity.** Every event is chained with SHA-256; altering one record breaks verification.
3. **Multilingual, Spanish first.** Interface, documentation, and reports in the chosen language; commands and code in English.
4. **Free and local when possible.** Local models and optional tiered APIs, without forcing payment to run the lab.
5. **Defense as the destination.** Every finding should be convertible into verifiable detection and hardening.

## License

Apache-2.0. See [`LICENSE`](LICENSE).

## Note on the name

"Optimus Prime" is a Hasbro trademark. For internal and lab use there is no practical problem; if this project is ever commercialized, a name of its own will be advisable. This project is original —its own code, design, and texts— and is not affiliated with Hasbro or with any other red team project.

<p align="center">
  <img src="assets/logo.svg" alt="Optimus Prime emblem" width="220">
</p>
