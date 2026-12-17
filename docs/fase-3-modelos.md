# Fase 3 — Modelos por niveles con tope de gasto

> Solo pruebas autorizadas: laboratorio propio, pentest/red team
> contratado con autorización escrita o bug bounty en alcance.

## Por qué

En el laboratorio real (2026-12-16) la corrida profunda de ARTEX con
Claude API consumió todo el saldo sin terminar y OpenAI bloqueó la
tarea por política; con DeepSeek Flash la misma profundidad costó
~US$1.43 por 43 millones de tokens. Decisión del operador: **DeepSeek
es la API**, con un tope duro para que ninguna corrida vacíe el saldo
y contexto acotado para no quemar decenas de millones de tokens.

## Perfiles por nivel

Precios de referencia por millón de tokens, verificados el
**2026-12-16**; editables en `optimus/modelos.py`. El costo calculado
es una estimación para gobernar el tope, no una factura.

| Nivel | Modelo | Entrada | Caché | Salida | Uso |
|---|---|---:|---:|---:|---|
| `eco` | `deepseek-flash` | US$0.30 | US$0.006 | US$1.20 | recon y web, trabajo diario |
| `pro` | `deepseek-v4-pro` | US$1.32 | US$0.044 | US$3.96 | planificación y reporte |
| `local` | `qwen3:4b` (Ollama) | 0 | 0 | 0 | respaldo gratis, cierre sin gasto |

Cliente OpenAI-compatible con `urllib` (sin dependencias nuevas),
timeouts y reintentos acotados. La clave se lee **solo** de la
variable de entorno `DEEPSEEK_API_KEY`: nunca en código, estado ni
registros, y nunca se pega en el chat.

## Presupuesto duro por encargo

- Tope en USD por encargo, persistido en SQLite junto a cada llamada
  (nivel, modelo, tokens de entrada/caché/salida, costo estimado).
- Al alcanzar el tope, el orquestador **no llama más**: registra
  `presupuesto_agotado` en estado y evidencia SHA-256 y lanza
  `PresupuestoAgotado`.
- Degradación automática: con ≥80% gastado, `pro` baja a `eco`; con
  ≥95%, todo baja a `local` para cerrar sin gastar. Cada degradación
  queda registrada.
- Contexto acotado por llamada (24,000 caracteres por defecto,
  configurable): se conserva principio y final y se marca el recorte.
  Es la respuesta directa a la quema de 43M tokens vista en ARTEX.

## Ejecutor LLM y puerta

`Orquestador.ejecutor_llm(fase)` pide al modelo acciones en JSON y
pasa **cada una** por la puerta de seguridad: fuera del contrato,
denegada y registrada, nunca ejecutada. El ejecutor no toca la red
del blanco; las acciones permitidas quedan como plan para el
especialista dentro del sandbox (cuyo egress ya está limitado al
contrato, verificado en el VPS: objetivo 200, internet bloqueado).

## CLI

```bash
python3 -m optimus modelo listar
export DEEPSEEK_API_KEY=...        # solo en tu sesión, nunca en chat
python3 -m optimus modelo probar eco
python3 -m optimus presupuesto fijar 1 0.50
python3 -m optimus presupuesto ver 1
# English aliases: model list|test, budget show|set
```

## Límites honestos

- El costo es estimado con precios de referencia; el saldo real lo
  manda el panel del proveedor. Activa su alerta de saldo además.
- El tope corta **antes** de la llamada que lo cruzaría solo si el
  gasto previo ya lo alcanzó; una llamada individual puede pasarse
  del tope por su propio costo (acotado por contexto y salida).
- `local` exige Ollama corriendo con `qwen3:4b`; sin él, la
  degradación a local fallará con error claro de conexión.
- Sin benchmark todavía: la calidad eco vs pro se medirá en la fase
  de calidad contra el laboratorio, con costo por hallazgo.
