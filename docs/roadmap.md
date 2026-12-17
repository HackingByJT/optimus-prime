# Hoja de ruta de Optimus Prime

Proyecto original de Enmanuel Adames (HackingByJT), en español latinoamericano, potencia máxima dentro del alcance autorizado. Cada fase se cierra con pruebas y verificación en laboratorio antes de pasar a la siguiente.

## Fase 0 — Fundación segura ✅

- Contrato de alcance JSON con validación estricta.
- Puerta de seguridad que deniega fuera de alcance, fuera de ventana o acción prohibida.
- Registro de evidencia append-only con cadena SHA-256 y verificación offline.
- CLI: validar contrato, registrar y verificar evidencia.
- Documentación: arquitectura, reglas de enfrentamiento y esta hoja de ruta.
- Sin capacidad ofensiva todavía, dicho honestamente.

## Fase 1 — Sandbox y laboratorio ✅ (preparada localmente; despliegue en Contabo pendiente)

- Sandbox en contenedores con red separada y allowlist de egress derivada del contrato.
- Blancos de laboratorio de uno en uno (Juice Shop, DVWA, WebGoat) en red interna sin internet.
- Sesiones interactivas persistentes con registro completo en la evidencia.
- Verificación automática: nada del laboratorio escucha hacia internet.

## Fase 2 — Orquestador y agentes por fase ✅

- Orquestador con plan por fases (recon → web → reporte), estado SQLite, parada global y reanudación desde el estado.
- Especialistas recon (parser nmap XML, inventario solo en alcance), web (comprobaciones y hallazgos con severidad/CWE) y reporte (`informe.md` en español), con contexto acotado por tarea y ejecutores inyectables.
- Toda acción pasa por la puerta; las denegaciones quedan en el estado y en la evidencia SHA-256.
- Pruebas automatizadas en verde. Detalle en [`fase-2-orquestador.md`](fase-2-orquestador.md).
- Post-explotación, movimiento lateral y C2 de laboratorio quedan para fases posteriores.

## Fase 3 — Modelos por niveles con tope de gasto ✅

- Perfiles `eco` (DeepSeek Flash), `pro` (DeepSeek V4 Pro) y `local` (Ollama qwen3:4b gratis), cliente OpenAI-compatible sin dependencias, clave solo desde `DEEPSEEK_API_KEY`.
- Presupuesto duro por encargo en USD estimado, degradación pro→eco→local al acercarse al tope, contexto acotado por llamada y registro en estado + evidencia.
- Ejecutor LLM: propone acciones en JSON y cada una pasa por la puerta; fuera del contrato, denegada.
- 80 pruebas automatizadas en verde. Detalle en [`fase-3-modelos.md`](fase-3-modelos.md).

## Fase 4 — Benchmark honesto A/B/C ✅

- Manifiesto de clases OWASP de Juice Shop con peso por severidad, importadores ARTEX (Markdown y calidad JSON) y Optimus JSON, deduplicación y clasificación por título.
- Puntuación: cobertura simple y ponderada, evidencia, falsos positivos, costo por hallazgo, duración e índice transparente 0-100; sin datos se dice «sin datos» y no hay ganador.
- Línea base real documentada: ARTEX + DeepSeek, 33 hallazgos, índice 91.2, ~US$1.43. Optimus y Decepticon, sin corrida comparable todavía.
- 93 pruebas automatizadas en verde. Detalle en [`fase-4-benchmark.md`](fase-4-benchmark.md).

## Fase 5 — MCP y ejecución real en el sandbox ✅ (actual)

- Servidor MCP propio por stdio (JSON-RPC, sin dependencias): crear encargo exigiendo contrato válido, estado, parada global, acción propuesta por la puerta, presupuesto, tareas, hallazgos, informe y benchmark. Ejemplos de configuración para Claude Code y Codex CLI sin claves.
- Ejecutor sandbox sin shell libre: lista blanca curl/nmap/dig/nc con flags acotados, objetivo extraído del argv y pasado por la puerta antes de ejecutar; fuera de alcance no se ejecuta y queda registrado.
- Corrida completa plan → modelo → puerta → sandbox → hallazgos → informe + JSON propio para el benchmark; simulación segura por defecto, real solo con `--ejecutar`, tope duro que corta y deja la corrida parcial registrada.
- 108 pruebas automatizadas en verde. Detalle en [`fase-5-mcp-y-ejecucion.md`](fase-5-mcp-y-ejecucion.md).

## Fase 6 — Grafo de conocimiento y calidad medible

- Grafo de activos, identidades, hallazgos y cadenas de ataque.
- Comparación entre corridas (qué cambió, qué se cerró, qué sigue abierto) sobre el benchmark de la Fase 4.

## Fase 7 — Defensa verificable

- Por cada hallazgo, regla o comprobación de detección y endurecimiento asociada.
- Ciclo atacar → defender → verificar en el laboratorio propio.
