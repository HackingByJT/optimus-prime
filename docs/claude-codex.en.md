# Optimus Prime in Claude Code and Codex

Optimus Prime can be operated from **Claude Code** and **Codex** as a plugin:
a reusable skill (`skills/optimus-prime/SKILL.md`) that teaches the authorized
workflow, plus its own MCP server (`python3 -m optimus mcp`) to create
engagements, check actions against the gate, set budgets, and generate reports
without leaving the agent.

> Authorized targets only: your own lab, a client with written authorization,
> or in-scope bug bounty. Without a valid scope contract, Optimus does not
> operate. No DoS, data exfiltration, or data destruction.

## What ships in the repo

| Piece | Path | Purpose |
|---|---|---|
| Skill | `skills/optimus-prime/SKILL.md` | Reusable authorized workflow for both agents |
| Claude Code plugin | `.claude-plugin/plugin.json` | Plugin manifest |
| Claude Code marketplace | `.claude-plugin/marketplace.json` | Install from this repo |
| Codex plugin | `.codex-plugin/plugin.json` | Manifest pointing to skill and MCP |
| Codex marketplace | `.agents/plugins/marketplace.json` | Install from this repo |
| Plugin MCP | `.mcp.json` | MCP server when working from the repo root |
| Claude MCP example | `examples/mcp-claude-code.json` | Use it from another project |
| Codex MCP example | `examples/mcp-codex.toml` | Block for `~/.codex/config.toml` |

No file contains secrets: the model key lives only in your environment
(`DEEPSEEK_API_KEY`), never in the repo or the chat.

## Claude Code

From a clone of the repo, add this local marketplace and install the plugin:

```text
/plugin marketplace add /path/to/optimus-prime
/plugin install optimus-prime@optimus-prime
```

Or from GitHub:

```text
/plugin marketplace add HackingByJT/optimus-prime
/plugin install optimus-prime@optimus-prime
```

The skill is available as `/optimus-prime:optimus-prime` and the
`optimus-prime` MCP server starts with the plugin. The plugin `.mcp.json`
assumes you work from the clone root (`PYTHONPATH=.`); if you open Claude Code
in another project, copy `examples/mcp-claude-code.json` to your `.mcp.json`
and point `PYTHONPATH` at your clone.

## Codex

Add the repo marketplace and install the plugin from the Codex plugin
directory:

```bash
codex plugin marketplace add HackingByJT/optimus-prime
```

or with a local clone:

```bash
codex plugin marketplace add /path/to/optimus-prime
```

The `.codex-plugin/plugin.json` manifest points to `./skills/` and
`./.mcp.json`. Without the plugin, you can also register just the MCP server
by copying `examples/mcp-codex.toml` into `~/.codex/config.toml` and adjusting
the path.

## Daily use

1. Prepare the scope contract (or apply an example template in the panel:
   Website, PC/machine, WiFi, Internal network/AD) and replace every
   placeholder with the real authorized target.
2. Ask the agent to create the engagement with `encargo_crear` and set the
   cap with `presupuesto_fijar`.
3. Check doubtful actions with `accion_proponer` (gate check, no execution).
4. Launch the real run from the panel (`optimus-abrir`) or the CLI: the
   sandbox and contract egress come up on their own; on failure it aborts
   with zero spend.
5. Read findings with `hallazgo_listar` and generate the report with
   `informe_generar`. Always distinguish simulation from a real run.

## Troubleshooting

- **MCP does not start:** check that `python3` exists and `PYTHONPATH` points
  at the clone root (where the `optimus/` package lives).
- **"Placeholders not replaced":** the contract still carries example data
  (`.invalid`, template IPs/SSID); it can only simulate.
- **Action denied:** out of scope, out of window, or a prohibited action.
  That is the gate working; do not look for workarounds, fix the contract
  with the client.
