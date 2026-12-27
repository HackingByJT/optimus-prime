<p align="center">
  <a href="README.md">Español</a> · <strong>English</strong>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="Optimus Prime — Autonomous professional red team agent" width="100%">
</p>

<h1 align="center">Optimus Prime</h1>

<p align="center"><strong>Autonomous professional red team agent — full power inside the contracted scope.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2f7bff" alt="Apache-2.0 license"></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-0b2f6e" alt="Python 3.11 or later">
  <img src="https://img.shields.io/badge/version-0.44.1-4d0710" alt="Version 0.44.1">
  <img src="https://img.shields.io/badge/tests-703%20OK-43d17a" alt="Tests: 703 OK">
  <img src="https://img.shields.io/badge/diagnostic-10%2F10-43d17a" alt="Diagnostic 10 of 10">
  <img src="https://img.shields.io/badge/languages-6-ffd23f" alt="Six languages">
  <img src="https://img.shields.io/badge/stdlib-no%20dependencies-9fb2c8" alt="Standard library only, no dependencies">
</p>

---

<h2 align="center">It doesn't just scan. It exploits <em>inside the contract</em> — and proves it.</h2>

<p align="center">
  A scanner hands you a list of <em>maybes</em>. Optimus Prime dispatches a team of specialist agents<br>
  that recon, exploit, and chain impact <strong>only where the contract authorizes it</strong>,<br>
  delivering confirmed findings with evidence integrity instead of noise.
</p>

<p align="center">
  🛡️ <strong>Safe for real engagements.</strong> The scope gate is hard and fails closed: controlled egress,<br>
  contract authorization, and a full audit trail keep the team strictly inside the assets you authorized.
</p>

<p align="center">
  <a href="#installation-and-use">🚀 Get started</a> ·
  <a href="docs/guia-instalacion.md">📖 Clean install</a> ·
  <a href="docs/reglas-de-enfrentamiento.md">🔒 Rules of engagement</a> ·
  <a href="docs/arquitectura.md">🏗️ Architecture</a> ·
  <a href="docs/roadmap.md">🗺️ Roadmap</a> ·
  <a href="docs/galeria.en.md">🖼️ Gallery</a>
</p>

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

## Proof, not promises

Every confirmed finding ships with reproducible evidence: the action that triggered it, the captured HTTP traffic (with secrets redacted), its severity with a **CVSS** vector, the reproduction command, and the fix and defense. Nothing is taken on faith, and anything outside the contract is **born denied**.

<p align="center">
  <img src="assets/landing/en/ciclo.svg" alt="Evidence loop: the agent proposes an action, the gate decides per the contract, it runs in an isolated sandbox, evidence is chained with SHA-256, and an oracle or re-test verifies the finding" width="100%">
</p>

## How the team works

It is not a scanner running a checklist in a straight line. An **orchestrator** splits the engagement among specialist agents by phase; each reads and writes on a **shared knowledge graph**, and from it emerge attack chains that no single step would have found.

<p align="center">
  <img src="assets/landing/en/enjambre.svg" alt="The operator creates an engagement from a contract; the recon, exploitation, post-exploitation, and reporting specialists read and write on a shared knowledge graph with SHA-256 evidence" width="100%">
</p>

- **Specialists by phase.** Recon, web/API/AD exploitation, lab post-exploitation, lateral movement, and reporting, each with fresh context per objective.
- **The graph is the shared memory.** Assets, services, identities, findings, credentials, and attack paths accumulate and cross between phases.
- **Tiered models with a hard cap.** DeepSeek Flash (`eco`), DeepSeek V4 Pro (`pro`), and free local Ollama; automatic downgrade near the spend cap.
- **Own MCP server.** Drive Optimus from Claude Code or Codex with your own keys, without leaving your CLI.

## Offensive architecture

A **two-network design**: the management plane never touches the target, and the sandbox can only reach what the contract authorizes. Everything turns around a loop of evidence integrity.

<p align="center">
  <img src="assets/landing/en/arquitectura.svg" alt="Offensive architecture: contract, gate, agents, sandbox, and target across five stages over an evidence loop with a knowledge graph and a SHA-256 log" width="100%">
</p>

- **The gate rules.** No agent, prompt, or target content can widen the scope: only a new contract signed by the operator can.
- **Egress allowlist.** The sandbox only reaches contract targets; the rest of the network is blocked by default, and it is verified when the run launches before spending any model.
- **Fresh context per objective.** Each agent works its phase without dragging noise from the others.
- **Global stop.** The operator halts the whole operation at any time and the gate stops authorizing instantly.

Full detail in [`docs/arquitectura.md`](docs/arquitectura.md) (currently in Spanish).

## Built phase by phase — with tests in every one

Optimus Prime is not a one-time drop. It was built phase by phase, and **each phase brings its own tests**: the suite grew steadily to the 703 of today, with an end-to-end diagnostic always in the green.

<p align="center">
  <img src="assets/landing/en/velocidad.svg" alt="Automated tests accumulated by version, growing from 63 in v0.2 to 703 in v0.44" width="100%">
</p>

| Metric | Measured result |
|---|---|
| Automated tests | **703/703 OK** |
| End-to-end diagnostic (`optimus diagnostico`) | **10/10**, also on the real VPS |
| Web benchmark (Juice Shop, run 17) | Index **94.2**, 100 % coverage and evidence, US$0.0218 |
| ARTEX baseline (same target) | Index 91.2, ~US$1.43 |
| Real AD lab (AD-Lab phase, Samba) | **15/15 findings (100 %)** on the operator's VPS |
| Post-exploitation (Phase 13) | 16 impact chains, synthetic benchmark 16/16 |

The phase-by-phase history lives in [`docs/historial.md`](docs/historial.md) and the plan in [`docs/roadmap.md`](docs/roadmap.md).

## Capabilities

- ✅ **Contract and hard gate**: scope in JSON, enforced in code; without a valid contract it does not operate. Global stop and single-use approvals revalidated against the contract, including **"approve the next test" from a finding**.
- ✅ **Isolated Kali sandbox**: egress only to the contract, applied and verified automatically when a real run launches (web or CLI) before spending model; if it fails, the run aborts at zero cost. No published ports, real tools behind an allowlist (nmap, curl, bounded sqlmap, ffuf, testssl…).
- ✅ **Web and API**: OWASP/API specialists, deterministic detectors, headless Chromium in the sandbox (JS/SPA crawl and confirmed DOM XSS), authenticated lab chain (XSS, NoSQL, SSRF, open redirect, IDOR, JWT…), attack/fix/defense shape per finding.
- ✅ **Internal network and AD**: contract-bounded inventory, SMB/LDAP/Kerberos/delegation/GPO detectors, BloodHound/LDIF/nmap import, AD graph and paths to Domain Admins. Reproducible real Samba AD lab (AD-Lab phase).
- ✅ **Lab post-exploitation (Phase 13)**: 16 AD/web impact chains with safe proof and cleanup, only when the contract allows `post_explotacion`.
- ✅ **Mobile, desktop, and host**: static analysis of APK/AAB/IPA and PE/ELF/Mach-O without executing; Android dynamic analysis over `adb` inside the sandbox; authorized machine audit.
- ✅ **First-class evidence**: HTTP request/response traffic persisted with secrets redacted and linked to findings; severity with a **CVSS** vector; **SARIF** and reproducible **PoC** export; self-contained downloadable report (HTML/Markdown); run comparison and remediation re-test; **compliance mapping** (SOC 2 / ISO 27001 / PCI DSS / HIPAA) per finding.
- ✅ **CVE/KEV intelligence**: local (offline) correlation of detected services and versions against a catalog of **public CVEs** and CISA's **KEV catalog**, to prioritize by known-exploited vulnerabilities and confirm the exact version; in the panel, report and CLI.
- ✅ **Continuous pentest and alerts**: recurring schedules (daily/weekly/every N hours) that re-launch an engagement through the same gate and budget cap; a per-company alert inbox for **new findings** vs the previous run and **spend at 80% and 95%**, with an optional webhook (secrets redacted).
- ✅ **Professional web panel** on `127.0.0.1` only: per-company total isolation, guided new-engagement wizard, saved templates and powerful examples, **twelve animated graph layouts**, live run counter, tokens and cost in the Summary, SSE, Ctrl+K, five themes, six languages.
- ✅ **Hardened access and packaging**: per-origin login attempt limit (temporary lockout with `Retry-After`), session cookie with expiry and sign-out; install as a tool with **pipx** and an official **Docker image** (standard library only, non-root user, panel always on 127.0.0.1); **prepare the sandbox from the panel** (a “Prepare sandbox” button) to run in real mode without touching the terminal.
- ✅ **Evidence integrity** with a SHA-256 chain and secret redaction; **own MCP server** to operate from Claude Code or Codex.
- ✅ **One-command launcher**: `optimus-abrir` on the server and keepalive tunnels on the PC.

## Optimus Prime vs. a traditional scanner

|  | Traditional scanner | **Optimus Prime** |
|---|---|---|
| Result | A list of *maybes* | **Confirmed** findings with evidence |
| Authorization | Trusts you aimed right | **Hard contract**, fails closed, every action validated |
| Scope | Depends on config | Egress allowlist, verified before spending |
| Work | Rules in a straight line | **Team of specialists** over a shared graph |
| Impact | Stops at "vulnerable" | **Chains** lab post-exploitation with proof and cleanup |
| Evidence | Loose capture | **Append-only** log with a SHA-256 chain, verifiable offline |
| Deployment | Closed box or someone else's cloud | **Your machine, your key, your lab** · Apache-2.0 |

## Use cases

Each kind of engagement ships an **example template** ready to edit in the new-engagement wizard (simulation only until you replace the sample data with your valid contract).

| Use case | What the team does | Template |
|---|---|---|
| **Authorized intensive web** | JS/headless crawl, OWASP detectors, bounded sqlmap on real parameters | Intensive website |
| **REST/GraphQL API** | Endpoint enumeration, IDOR/BOLA, JWT, object- and function-level authorization | Intensive API |
| **Internal network / AD** | SMB/LDAP/Kerberos, delegations, GPO, paths to Domain Admins | Internal network/AD |
| **WiFi / LAN with local agent** | Authorized inventory of the local network, import without leaving the contract | WiFi/LAN |
| **PC / machine** | Audit of an authorized host, binaries, and configuration | Intensive PC |
| **Android mobile app** | Static APK/AAB + dynamic over `adb` in the sandbox, traffic to the authorized backend | Android mobile app |

## Examples

Real panel screenshots with synthetic demo data (an "Empresa Demo" company, the `ejemplo.invalid` target, no tokens or client data). Full gallery in [`docs/galeria.en.md`](docs/galeria.en.md).

| Login | Dashboard |
|---|---|
| ![Panel login](assets/galeria/login.svg) | ![Panel dashboard](assets/galeria/dashboard.svg) |
| **New engagement** | **Asset graph** |
| ![New-engagement wizard](assets/galeria/nuevo-encargo.svg) | ![Asset graph](assets/galeria/grafo.svg) |
| **Findings** | **Internal network / AD** |
| ![Findings with filters](assets/galeria/hallazgos.svg) | ![Internal network and Active Directory](assets/galeria/red-ad.svg) |

## Installation and use

**First time, or installing for someone else?** Follow the [clean-install guide for third parties](docs/guia-instalacion.md) (Spanish): requirements, your own API key, sandbox, localhost panel, first engagement, and troubleshooting, step by step. Everyone uses their own key and their own machine; nothing touches anyone else's balance or server.

Requirements: **Python 3.11 or later, no external dependencies** (standard library only).

```bash
git clone https://github.com/HackingByJT/optimus-prime.git
cd optimus-prime

# Validate the example contract (local Juice Shop lab), in English
python3 -m optimus --lang en validate-contract examples/contrato-laboratorio.json

# End-to-end diagnostic, no network and no spend
python3 -m optimus diagnostico

# Create an engagement and see its plan
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus encargo plan 1

# Local web panel (token on console; SSH tunnel on a VPS)
optimus-abrir              # updates, asks for the hidden key, opens the panel
python3 -m optimus web --puerto 8790

# Lab post-exploitation (Phase 13, only with a contract that allows it)
python3 -m optimus post-explotacion benchmark examples/contrato-laboratorio.json

# Run the tests
python3 -m unittest discover -s tests
```

### Install as a tool (pipx) or run in a container (Docker)

With no external dependencies, the package installs as an isolated tool with **pipx** or runs in an official **Docker image**:

```bash
# pipx: makes the `optimus` command available system-wide
pipx install git+https://github.com/HackingByJT/optimus-prime.git
optimus --version
optimus diagnostico

# Docker: build the image (standard library only, non-root user)
docker build -t optimus-prime .
docker run --rm -v optimus-datos:/datos optimus-prime diagnostico

# Web panel from the host on Linux (still listens on 127.0.0.1 only):
docker run --rm --network host -v optimus-datos:/datos optimus-prime web --puerto 8787
# The token prints to the console; open http://127.0.0.1:8787/
```

The panel **listens on 127.0.0.1 only**, inside the container too: it is never exposed to the network. State (SQLite) and evidence live in the `/datos` volume.

Spanish (Latin American) by default; the CLI (`--lang en`) and the panel also speak English, Simplified Chinese, Portuguese, French, and German. See [`docs/i18n.md`](docs/i18n.md).

## ARTEX and Optimus Prime: two weapons, one engagement

|  | ARTEX (Enmanuel's fork) | Optimus Prime |
|---|---|---|
| Terrain | Web applications | Internal network, Active Directory, post-exploitation |
| Chain | Web recon → web exploitation → findings | Recon → exploitation → post-exploitation → lateral movement |
| Authorization | Mandatory scope contract | Mandatory scope contract |
| Evidence | Package with SHA-256 chain | Log with SHA-256 chain |
| Languages | Latin American Spanish | Spanish · English · panel in 6 languages |

In a typical engagement: ARTEX tests the client's web surface and Optimus Prime tests how far an attacker who already got inside the internal network can go. Same contract, same evidence discipline, two different terrains. Detail in [`docs/flujo-cliente.md`](docs/flujo-cliente.md) (Spanish).

## Documentation

Most documents are currently in Spanish; descriptions are translated, commands and code stay in English.

- [`docs/galeria.en.md`](docs/galeria.en.md) — visual gallery of the panel with safe demo data.
- [`docs/guia-instalacion.md`](docs/guia-instalacion.md) — clean install for third parties, step by step.
- [`docs/historial.md`](docs/historial.md) — full phase-by-phase history (the wall that used to live on this front page), in Spanish and English.
- [`docs/roadmap.md`](docs/roadmap.md) — phases done and next.
- [`docs/arquitectura.md`](docs/arquitectura.md) — orchestrator, agents, sandbox, graph, models, and MCP.
- [`docs/reglas-de-enfrentamiento.md`](docs/reglas-de-enfrentamiento.md) — rules of engagement and the scope-contract format.
- [`docs/flujo-cliente.md`](docs/flujo-cliente.md) — how it is used in a real contracted engagement, and how it complements ARTEX.
- [`docs/fase-12-red-interna-ad.md`](docs/fase-12-red-interna-ad.md) · [`docs/fase-ad-lab.md`](docs/fase-ad-lab.md) · [`docs/fase-13-post-explotacion.md`](docs/fase-13-post-explotacion.md) — internal network/AD, real Samba lab, and post-exploitation.
- [`docs/fase-4-benchmark.md`](docs/fase-4-benchmark.md) — honest A/B/C benchmark and the ARTEX baseline.
- [`docs/i18n.md`](docs/i18n.md) — languages and how to add a new one.
- [`docs/claude-codex.en.md`](docs/claude-codex.en.md) — skill and plugin for Claude Code and Codex, with MCP and how-to use.
- Every other phase has its own document in [`docs/`](docs/).

## Design principles

1. **Verifiable authorization, not declarative.** Scope is not a text the model "promises" to respect: it is a contract validated in code that the security gate enforces on every action.
2. **Evidence integrity.** Every event is chained with SHA-256; altering a record breaks verification.
3. **Multilingual, Spanish first.** Interface, documentation, and reports in the chosen language; commands and code in English.
4. **Free and local when possible.** Local models and optional tiered APIs, without forcing payment to run the lab.
5. **Defense as the destination.** Every finding should become verifiable detection and hardening.

## License

Apache-2.0. See [`LICENSE`](LICENSE).

## Note on the name

"Optimus Prime" is a Hasbro trademark. For internal and lab use there is no practical problem; if this project is ever commercialized, a name of its own will be advisable. This project is original — its own code, design, and texts — and is not affiliated with Hasbro or any other red team project.

<p align="center">
  <img src="assets/logo.svg" alt="Optimus Prime emblem" width="220">
</p>
