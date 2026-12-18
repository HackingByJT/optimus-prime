---
name: optimus-prime
description: Use when planning or running authorized security testing with Optimus Prime (scope contract, sandbox runs, findings, evidence, reports) from Claude Code or Codex. Only for targets with written authorization.
---

# Optimus Prime — pruebas autorizadas

Optimus Prime es un red team profesional para objetivos **autorizados**:
laboratorio propio, cliente con autorización escrita o bug bounty en alcance.
Nunca lo uses contra terceros sin autorización.

## Reglas duras

1. **Contrato primero.** Sin contrato de alcance válido (objetivos exactos,
   puertos, ventana, acciones permitidas/prohibidas, ritmo y referencia de
   la autorización) no se crea encargo ni se propone ninguna acción.
2. **La puerta manda.** Cada acción pasa por la puerta del contrato. Si
   deniega, se registra y se sigue con otra cosa; nunca se busca un rodeo.
3. **Sin DoS, exfiltración ni destrucción de datos**, aunque el contrato
   los listara: se avisa al operador y se dejan prohibidos.
4. **Placeholders no corren en real.** Dominios `.invalid`, IPs/SSID/BSSID
   de ejemplo solo sirven para simulación; sustitúyelos por el objetivo
   autorizado real antes de una corrida real.
5. **Secretos fuera del chat y del repo.** Claves API solo en el entorno del
   operador (`DEEPSEEK_API_KEY`); nunca en contratos, plantillas ni commits.
6. **Gasto con tope.** Fija presupuesto USD antes de correr y reporta el
   costo real al terminar.

## Flujo con MCP (Claude Code / Codex)

El servidor MCP propio se levanta con `python3 -m optimus mcp` (ver
`docs/claude-codex.md`). Herramientas:

- `encargo_crear` — crea el encargo desde el contrato JSON y genera el plan.
- `presupuesto_fijar` / `presupuesto_ver` — tope duro y gasto.
- `tarea_listar`, `encargo_estado`, `hallazgo_listar` — seguimiento.
- `accion_proponer` — pasa una acción por la puerta **sin ejecutarla**;
  úsala para verificar alcance antes de proponer trabajo real.
- `encargo_detener` — parada global inmediata.
- `informe_generar` — informe Markdown desde estado y evidencia.
- `benchmark_puntuar` — puntúa una corrida contra el manifiesto Juice Shop.

La corrida real (sandbox + egress automático) se lanza desde el panel web
localhost o la CLI, no desde MCP: MCP planifica, verifica y reporta.

## Flujo por CLI

```bash
python3 -m optimus contrato validar contrato.json
python3 -m optimus diagnostico --db estado.db --evidencia evidencia.jsonl
optimus-abrir            # panel web localhost (actualiza y levanta sandbox)
python3 -m optimus web --puerto 8790
```

Plantillas ejemplo listas para aplicar: Website, PC/máquina, WiFi y
Redes internas/AD (paso 1 del asistente de Nuevo encargo).

## Al reportar

- Distingue **simulación** de **corrida real**; una simulación no prueba nada
  sobre el objetivo.
- Cita hallazgos con severidad, evidencia y corrección; «sin hallazgos» no
  prueba ausencia de vulnerabilidades, solo lo comprobado en el alcance.
- Reporta costo, duración y cobertura con números, sin inflar.
