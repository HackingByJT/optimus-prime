# Fase 2 — Orquestador y agentes por fase

> ⚠️ Solo uso autorizado. Todo lo descrito aquí opera dentro de un
> contrato de alcance firmado; fuera del alcance, la puerta de
> seguridad deniega y registra. Ver la advertencia completa en el
> [README](../README.md).

La Fase 2 convierte el contrato de alcance en un **encargo vivo**: un
plan por fases (recon → web → reporte), estado persistente en SQLite,
especialistas con contexto acotado y la puerta de seguridad imponiendo
el contrato en cada acción. Diseño original, sin dependencias externas
(solo la biblioteca estándar de Python).

## Piezas

| Módulo | Qué hace |
|---|---|
| `optimus/estado.py` | SQLite: encargos, objetivos, tareas, hallazgos y eventos, con estados validados y resumen por conteos. |
| `optimus/orquestador.py` | Crea el encargo desde un contrato válido, genera el plan, reparte tareas con contexto acotado, puerta en cada acción, parada global y reanudación desde el estado. |
| `optimus/especialistas.py` | Recon (parser nmap XML + inventario solo en alcance), web (comprobaciones y hallazgos con severidad/CWE) y reporte (`informe.md` en español desde estado + evidencia). |

## Cómo fluye un encargo

1. **Crear**: `encargo crear contrato.json` valida el contrato (si no
   es válido no se crea nada), registra los objetivos y genera el plan:
   una tarea recon y una web por objetivo, y la tarea de reporte al
   final. Generar el plan dos veces no duplica tareas.
2. **Ejecutar**: cada tarea pasa primero por la puerta de seguridad
   (objetivo, ventana, acción permitida/prohibida, parada global). Si
   la puerta deniega, la tarea queda `denegada`, el ejecutor **no se
   llama** y la denegación queda en el estado y en la cadena de
   evidencia SHA-256.
3. **Especialistas**: reciben solo el contexto de su tarea (alcance,
   objetivos conocidos, hallazgos previos), no el historial completo.
   - *Recon* parsea la salida XML de nmap y registra el inventario;
     un host descubierto fuera del contrato no se registra y su
     denegación queda en la evidencia.
   - *Web* registra comprobaciones y hallazgos (severidad, CWE
     normalizado a `CWE-nnn`, evidencia) solo contra objetivos en
     alcance.
   - *Reporte* genera `informe.md`: autorización, alcance, resumen,
     inventario, tareas por fase, hallazgos ordenados por severidad,
     denegaciones y verificación de la cadena de evidencia.
4. **Parada y reanudación**: la parada global hace que la puerta
   deniegue todo al instante y persiste en el estado. Reanudar limpia
   la parada y devuelve a `pendiente` las tareas que quedaron
   `en_curso` por una interrupción.

Los ejecutores de herramientas son inyectables (como las sesiones tmux
de la Fase 1): en producción serán comandos dentro del sandbox Kali;
en pruebas, salidas fijas. El orquestador en sí no toca la red.

## CLI

```bash
# Crear el encargo y ver el plan
python -m optimus encargo crear examples/contrato-laboratorio.json
python -m optimus encargo plan 1
python -m optimus encargo estado 1

# Tareas y hallazgos
python -m optimus tarea listar 1
python -m optimus hallazgo listar 1

# Informe en español
python -m optimus informe generar 1 --salida informe.md

# English aliases
python -m optimus --lang en engagement create examples/contrato-laboratorio.json
python -m optimus --lang en task list 1
python -m optimus --lang en finding list 1
python -m optimus --lang en report generate 1 --output informe.md
```

Opciones comunes: `--db estado.db` (base SQLite) y
`--evidencia evidencia.jsonl` (cadena SHA-256).

## Evidencia

Cada evento relevante (encargo creado, plan, inicio/fin/fallo de
tarea, denegación, hallazgo, parada, reanudación, informe) se escribe
en la tabla de eventos **y** en el registro append-only con cadena
SHA-256 de la Fase 0; el hash queda guardado junto al evento y el
informe verifica la cadena antes de citarla.

## Límites honestos de esta fase

- Todavía **no hay cerebro LLM**: los especialistas ejecutan lo que un
  ejecutor inyectado les da (herramienta en el sandbox u operador). El
  enrutado de modelos por niveles es la Fase 4 del roadmap.
- El despliegue del sandbox de la Fase 1 en Contabo sigue pendiente de
  los comandos del operador en el VPS; la Fase 2 está verificada con
  pruebas locales sin red ni Docker.
- Especialistas de post-explotación, movimiento lateral y C2 de
  laboratorio quedan para fases posteriores; el plan actual cubre
  recon, web y reporte.
