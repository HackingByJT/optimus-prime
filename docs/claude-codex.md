# Optimus Prime en Claude Code y Codex

Optimus Prime se puede operar desde **Claude Code** y **Codex** como plugin:
una skill reutilizable (`skills/optimus-prime/SKILL.md`) que enseña el flujo
autorizado, más el servidor MCP propio (`python3 -m optimus mcp`) para crear
encargos, verificar acciones contra la puerta, fijar presupuesto y generar
informes sin salir del agente.

> Solo objetivos autorizados: laboratorio propio, cliente con autorización
> escrita o bug bounty en alcance. Sin contrato de alcance válido, Optimus
> no opera. Sin DoS, exfiltración ni destrucción de datos.

## Qué trae el repo

| Pieza | Ruta | Para qué |
|---|---|---|
| Skill | `skills/optimus-prime/SKILL.md` | Flujo autorizado reutilizable en ambos agentes |
| Plugin Claude Code | `.claude-plugin/plugin.json` | Manifiesto del plugin |
| Marketplace Claude Code | `.claude-plugin/marketplace.json` | Instalar desde este repo |
| Plugin Codex | `.codex-plugin/plugin.json` | Manifiesto con punteros a skill y MCP |
| Marketplace Codex | `.agents/plugins/marketplace.json` | Instalar desde este repo |
| MCP del plugin | `.mcp.json` | Servidor MCP al trabajar desde la raíz del repo |
| Ejemplo MCP Claude | `examples/mcp-claude-code.json` | Usarlo desde otro proyecto |
| Ejemplo MCP Codex | `examples/mcp-codex.toml` | Bloque para `~/.codex/config.toml` |

Ningún archivo trae secretos: la clave del modelo vive solo en tu entorno
(`DEEPSEEK_API_KEY`), nunca en el repo ni en el chat.

## Claude Code

Desde un clon del repo, añade este marketplace local e instala el plugin:

```text
/plugin marketplace add /ruta/a/optimus-prime
/plugin install optimus-prime@optimus-prime
```

O desde GitHub:

```text
/plugin marketplace add HackingByJT/optimus-prime
/plugin install optimus-prime@optimus-prime
```

La skill queda disponible como `/optimus-prime:optimus-prime` y el servidor
MCP `optimus-prime` arranca con el plugin. El `.mcp.json` del plugin asume
que trabajas desde la raíz del clon (`PYTHONPATH=.`); si abres Claude Code
en otro proyecto, copia `examples/mcp-claude-code.json` a tu `.mcp.json` y
ajusta `PYTHONPATH` a la ruta de tu clon.

## Codex

Añade el marketplace del repo e instala el plugin desde el directorio de
plugins de Codex:

```bash
codex plugin marketplace add HackingByJT/optimus-prime
```

o con un clon local:

```bash
codex plugin marketplace add /ruta/a/optimus-prime
```

El manifiesto `.codex-plugin/plugin.json` apunta a `./skills/` y
`./.mcp.json`. Sin plugin, también puedes registrar solo el MCP copiando
`examples/mcp-codex.toml` en `~/.codex/config.toml` y ajustando la ruta.

## Uso diario

1. Prepara el contrato de alcance (o aplica una plantilla ejemplo del panel:
   Website, PC/máquina, WiFi, Redes internas/AD) y sustituye todo
   placeholder por el objetivo autorizado real.
2. Pide al agente que cree el encargo con `encargo_crear` y fije el tope
   con `presupuesto_fijar`.
3. Verifica acciones dudosas con `accion_proponer` (puerta sin ejecutar).
4. Lanza la corrida real desde el panel (`optimus-abrir`) o la CLI: el
   sandbox y el egress del contrato se levantan solos; si algo falla, aborta
   con gasto cero.
5. Lee hallazgos con `hallazgo_listar` y genera el informe con
   `informe_generar`. Distingue siempre simulación de corrida real.

## Problemas frecuentes

- **El MCP no arranca:** revisa que `python3` existe y que `PYTHONPATH`
  apunta a la raíz del clon (donde vive el paquete `optimus/`).
- **«Placeholders sin sustituir»:** el contrato aún trae datos de ejemplo
  (`.invalid`, IPs/SSID de plantilla); solo puede simular.
- **Acción denegada:** fuera de alcance, ventana o acción prohibida. Es la
  puerta funcionando; no busques rodeos, corrige el contrato con el cliente.
