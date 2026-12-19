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
  <img src="https://img.shields.io/badge/status-Phase%2013%20%C2%B7%20post-exploitation-orange" alt="Status: Phase 13, lab post-exploitation">
  <img src="https://img.shields.io/badge/tests-561%20OK-brightgreen" alt="Tests: 561 OK">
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

It runs a red team engagement the way a professional team would, not like a checklist scanner:

1. **Plans** from the scope contract signed with the client.
2. **Assigns objectives** to specialist agents: reconnaissance, exploitation, post-exploitation, lateral movement, and reporting.
3. **Runs real tools** in an isolated sandbox, with egress only toward the contract.
4. **Enforces the contract in code**: anything out of scope, outside the window, or forbidden is denied and recorded.
5. **Accumulates knowledge** in a graph of assets, identities, findings, and attack chains.
6. **Delivers evidence with integrity**: an append-only log with a SHA-256 chain, verifiable offline.

Spanish (Latin American) by default; English in this README and the CLI (`--lang en`), and the panel also speaks Simplified Chinese, Portuguese, French, and German. See [`docs/i18n.md`](docs/i18n.md).

## Current status

**Phase W13 dynamic mobile** (v0.28.0): authorized Android dynamic analysis over `adb` inside the sandbox/egress, on top of the Phase 11 static analysis. The contract defines a `movil` target (package, platform, binary hash and backend host/port); the closed `optimus-adb` wrapper installs, launches and observes the app, verifies the hash and captures traffic to the backend, linked to the HTTP traffic table (W11) and to findings (insecure storage, secrets in logs, cleartext, missing pinning, exported components, deep links and WebView). Without an emulator it degrades with a clear message and never fakes a run; iOS stays a documented gap. Guide in [`docs/fase-w13-movil-dinamico.md`](docs/fase-w13-movil-dinamico.md) (Spanish).

**Phase 16 headless browser** (v0.24.0): Chromium inside the sandbox with JavaScript-rendered DOM crawling and DOM XSS confirmed by a harmless marker, only within the contract and its egress; without Chromium it degrades and continues with curl. Guide in [`docs/fase-16-navegador-headless.md`](docs/fase-16-navegador-headless.md) (Spanish). The phase-by-phase detail lives in [`docs/historial.md`](docs/historial.md) and the plan in [`docs/roadmap.md`](docs/roadmap.md) (currently in Spanish).

| Metric | Measured result |
|---|---|
| Automated tests | **561/561 OK** |
| Web benchmark (Juice Shop, run 17) | Index **94.2**, 100 % coverage and evidence, US$0.0218 |
| ARTEX baseline (same target) | Index 91.2, ~US$1.43 |
| Real AD lab (AD-Lab phase, Samba) | **15/15 findings (100 %)** on the operator's VPS |
| End-to-end diagnostic (`optimus diagnostico`) | **10/10**, also on the real VPS |
| Post-exploitation (Phase 13) | 16 impact chains, synthetic benchmark 16/16 |

## Examples

Real panel screenshots with synthetic demo data (an "Empresa Demo"
company, the `ejemplo.invalid` target, no tokens or client data).
Full gallery in [`docs/galeria.en.md`](docs/galeria.en.md).

| Login | Dashboard |
|---|---|
| ![Panel login](assets/galeria/login.svg) | ![Panel dashboard](assets/galeria/dashboard.svg) |
| **New engagement** | **Asset graph** |
| ![New-engagement wizard](assets/galeria/nuevo-encargo.svg) | ![Asset graph](assets/galeria/grafo.svg) |
| **Findings** | **Internal network / AD** |
| ![Findings with filters](assets/galeria/hallazgos.svg) | ![Internal network and Active Directory](assets/galeria/red-ad.svg) |

## Capabilities

- ✅ **Contract and hard gate**: scope in JSON, enforced in code; without a valid contract it does not operate. Global stop and single-use approvals revalidated against the contract.
- ✅ **Isolated Kali sandbox**: egress only to the contract, applied and verified automatically when a real run launches (web or CLI) before spending model; if it fails, the run aborts at zero cost. No published ports, real tools behind an allowlist (nmap, curl, bounded sqlmap, ffuf, testssl…).
- ✅ **Web and API**: OWASP/API specialists, deterministic detectors, headless Chromium in the sandbox (JS/SPA crawl and confirmed DOM XSS), authenticated lab chain (XSS, NoSQL, SSRF, open redirect, IDOR, JWT…), attack/fix/defense shape per finding.
- ✅ **Internal network and AD**: contract-bounded inventory, SMB/LDAP/Kerberos/delegation/GPO detectors, BloodHound/LDIF/nmap import, AD graph and paths to Domain Admins. Reproducible real Samba AD lab (AD-Lab phase).
- ✅ **Lab post-exploitation (Phase 13)**: 16 AD/web impact chains with safe proof and cleanup, only when the contract allows `post_explotacion`.
- ✅ **Mobile, desktop, and host**: static analysis of APK/AAB/IPA and PE/ELF/Mach-O without executing; authorized machine audit.
- ✅ **Professional web panel** on `127.0.0.1` only: per-company total isolation, guided new-engagement wizard, saved templates, eight graph layouts, live SSE, Ctrl+K, five themes, six languages.
- ✅ **Tiered models with a hard spend cap**: DeepSeek Flash (`eco`), DeepSeek V4 Pro (`pro`), and free local Ollama; automatic downgrade near the cap.
- ✅ **Evidence integrity** with a SHA-256 chain and secret redaction; **own MCP server** to operate from Claude Code or Codex.
- ✅ **One-command launcher**: `optimus-abrir` on the server and keepalive tunnels on the PC.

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
| Terrain | Web applications | Internal network, Active Directory, post-exploitation |
| Chain | Web recon → web exploitation → findings | Recon → exploitation → post-exploitation → lateral movement |
| Authorization | Mandatory scope contract | Mandatory scope contract |
| Evidence | Package with SHA-256 chain | Log with SHA-256 chain |
| Languages | Latin American Spanish | Spanish · English · panel in 6 languages |

In a typical engagement: ARTEX tests the client's web surface and Optimus Prime tests how far an attacker who already got inside the internal network can go. Same contract, same evidence discipline, two different terrains.

## Professional engagement flow

1. **Commercial contract and written authorization** from the client, before touching anything.
2. **Scope contract in JSON**: exact targets, window, allowed and forbidden actions, rate, and a reference to the authorization.
3. **Agreed execution window**, with contact and emergency stop defined.
4. **Full-power execution** inside the scope, with no artificial capability brakes.
5. **Evidence with integrity** for every action and finding, verifiable offline.
6. **Client report** in plain language: severity, impact, evidence, and hardening.
7. **Cleanup and formal closure** of the engagement.

Detail in [`docs/flujo-cliente.md`](docs/flujo-cliente.md) (Spanish).

## Installation and use

**First time, or installing for someone else?** Follow the [clean-install guide for third parties](docs/guia-instalacion.md) (Spanish): requirements, your own API key, sandbox, localhost panel, first engagement, and troubleshooting, step by step. Everyone uses their own key and their own machine; nothing touches anyone else's balance or server.

Requirements: Python 3.11 or later, no external dependencies.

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
