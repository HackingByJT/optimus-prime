# Arquitectura de Optimus Prime

Documento de diseño. Describe la arquitectura objetivo; la Fase 0 implementa solo la fundación segura (contrato, puerta y evidencia). Ver [`roadmap.md`](roadmap.md).

## Visión general

Optimus Prime es un sistema de red team autónomo compuesto por un orquestador, agentes especialistas por fase de la cadena de ataque (kill chain), un sandbox aislado donde se ejecutan las herramientas, un grafo de conocimiento que acumula activos y hallazgos, y una puerta de seguridad que valida cada acción contra el contrato de alcance antes de ejecutarla.

```
Operador (CLI / MCP desde Claude Code o Codex)
        │
        ▼
┌─────────────────┐   contrato de alcance   ┌──────────────────┐
│   Orquestador   │ ───────────────────────▶│ Puerta de        │
│  (plan y estado)│ ◀───────────────────────│ seguridad        │
└────────┬────────┘   permite / deniega     └──────────────────┘
         │ tareas por fase
         ▼
┌──────────────────────────────────────────────────────────────┐
│ Agentes especialistas (reconocimiento, explotación,          │
│ post-explotación, movimiento lateral, C2 de laboratorio,     │
│ reporte) — cada uno con contexto fresco por objetivo         │
└────────┬─────────────────────────────────────────────────────┘
         │ comandos (solo tras pasar la puerta)
         ▼
┌─────────────────┐        ┌──────────────────┐   ┌────────────────┐
│ Sandbox aislado │───────▶│ Grafo de         │   │ Registro de    │
│ (red separada)  │        │ conocimiento     │   │ evidencia      │
└─────────────────┘        └──────────────────┘   │ (cadena SHA-256)│
                                                  └────────────────┘
```

## Orquestador

- Recibe el objetivo de la operación y el contrato de alcance; sin contrato válido no arranca.
- Mantiene el plan de operación (OPPLAN): objetivos, fases, estado y criterios de parada.
- Asigna tareas a los agentes especialistas y decide cuándo una fase está agotada o un objetivo se cumplió.
- Aplica la parada global: el operador puede detener toda la operación en cualquier momento, y la puerta deja de autorizar acciones de inmediato.

## Agentes por fase de la cadena de ataque

Cada agente tiene un rol acotado, herramientas propias y contexto fresco por objetivo para no arrastrar ruido entre fases:

1. **Reconocimiento** — descubrimiento de activos y servicios dentro del alcance, enumeración pasiva y activa según el contrato.
2. **Explotación** — validación de vulnerabilidades y explotación controlada de lo autorizado, con límites de ritmo y acciones prohibidas impuestos por la puerta.
3. **Post-explotación** — enumeración local, escalada de privilegios y recolección mínima de evidencia en el objetivo autorizado.
4. **Movimiento lateral** — pivote solo hacia activos incluidos en el contrato; cualquier destino nuevo exige ampliar el contrato por escrito, nunca decisión del agente.
5. **C2 solo en laboratorio** — canal de comando y control únicamente dentro de entornos de laboratorio aislados y propios; fuera de laboratorio, esta fase no se habilita.
6. **Reporte** — informe en español con hallazgos, evidencia verificable, severidad, y recomendaciones de detección y endurecimiento por hallazgo.

## Puerta de seguridad

Es el componente que separa a Optimus Prime de un agente «sin restricciones»:

- Toda acción propuesta por un agente pasa por la puerta antes de ejecutarse.
- La puerta valida: objetivo dentro del contrato (IP, CIDR o dominio, y puerto si el contrato lo acota), ventana temporal vigente, acción permitida y no prohibida, y límites de ritmo.
- Lo que no está explícitamente permitido se deniega. La denegación queda registrada en la evidencia.
- Ningún prompt, instrucción del modelo o contenido del objetivo puede ampliar el alcance: solo un contrato nuevo firmado por el operador.

## Sandbox aislado

- Las herramientas ofensivas corren en contenedores con red separada del plano de gestión.
- El sandbox solo tiene salida hacia los objetivos del contrato; el resto de la red está bloqueado por defecto (allowlist de egress derivada del contrato).
- Sesiones interactivas persistentes para herramientas que lo requieren, con registro completo de comandos y salidas en la evidencia.
- Los blancos de laboratorio (p. ej. Juice Shop, DVWA, WebGoat) viven en una red interna sin salida a internet, de uno en uno según los recursos.

## Grafo de conocimiento

- Nodos: activos (dominio, IP, servicio, endpoint), identidades, hallazgos y cadenas de ataque.
- Aristas: relaciones de descubrimiento, explotación y movimiento entre activos.
- Permite consultar cómo se llegó a cada hallazgo y qué activos quedan sin probar, y alimenta el reporte y la comparación entre corridas.

## Enrutado de modelos por niveles

- Tres niveles: **alto** (orquestador, explotación, reporte), **medio** (ejecución) y **bajo** (reconocimiento y tareas mecánicas).
- Proveedores intercambiables: APIs de Anthropic/OpenAI u otros compatibles, y modelos locales (p. ej. Ollama) para operar gratis en laboratorio.
- Perfiles: `eco` (por defecto, mezcla por niveles), `max` (todo en nivel alto) y `local` (solo modelos locales).
- Estimación de costo por operación antes de arrancar.

## MCP para Claude Code y Codex

- Servidor MCP propio para operar Optimus Prime desde Claude Code o Codex CLI con la suscripción del operador, sin clave de API adicional para la orquestación.
- Herramientas MCP mínimas: crear operación (exige contrato de alcance), consultar estado, detener operación, leer hallazgos y exportar evidencia.
- El MCP no salta la puerta: crear una operación sin contrato válido es rechazado por el servidor.

## Evidencia

- Registro append-only en JSONL, cada evento encadenado con SHA-256 al anterior.
- Redacción automática de secretos conocidos antes de persistir.
- Verificación offline: cualquiera puede comprobar que la cadena no fue alterada sin confiar en el servidor.
