# Fase W1 — Web en tiempo real

Sobre el commit `aee9b5b` de Claude Code (cinco diseños animados del
grafo: Flujo, Radial, Red viva, Árbol y Constelación), sin tocar ese
diseño ni el SaaS existente. Patrones de producto del análisis
[`analisis-web-artex-vs-optimus.md`](analisis-web-artex-vs-optimus.md),
reimplementados propios; sin copiar código, textos ni marca de ARTEX.

## Qué añade

- **SSE de actividad** `GET /api/eventos?encargo=<id>` (sin `encargo`,
  todos): eventos de la tabla SQLite con `id:` como cursor,
  reanudación por cabecera `Last-Event-ID` o `?desde=`, `retry: 3000`
  y heartbeat `: latido` cada 15 s. El cliente usa `fetch` con la
  sesión existente (cookie HttpOnly SameSite=Strict o cabecera de
  token); el token nunca va en la URL. Reconexión automática a los 3 s
  conservando el cursor, sin perder ni duplicar eventos.
- **Detalle de encargo por pestañas**: Operación (corrida, actividad
  en vivo SSE, objetivos, tareas, denegaciones), Hallazgos,
  Tráfico/Evidencia, Activos (grafo con sus cinco diseños) y
  Presupuesto. Un enlace `#h-<id>` abre Hallazgos y despliega el
  hallazgo.
- **Buscador global Ctrl+K** (o Cmd+K): overlay con `GET /api/buscar?q=`
  sobre secciones, encargos, hallazgos (título/CWE/clase/severidad) y
  endpoints del grafo; flechas + Enter + Esc, esqueleto de carga.
- **Toasts** para mensajes de formulario y eventos en vivo de
  hallazgo/denegación/corrida; esqueletos de carga en la paleta.
- **Tráfico/Evidencia enlazado**: eventos de acción/corrida/
  denegación/detectores con hash de evidencia y la evidencia de cada
  hallazgo, con salto al hallazgo enlazado por tarea o título.

## Seguridad

- Solo `127.0.0.1`, token/cookie, CSRF en formularios, CSP estricta,
  `X-Frame-Options: DENY`, sin recursos externos: intactos.
- SSE y búsqueda exigen la misma autenticación; encargo inexistente
  responde 404 y sin sesión 401.
- **Redacción de secretos** antes de salir por SSE, búsqueda, tráfico
  y evidencia del hallazgo: claves `sk-…`, `Bearer …`, JWT y pares
  `token/clave/password/secret/api_key=…` se sustituyen por
  `[redactado]`; los datos de evento solo pasan claves escalares y
  nunca `token/clave/password/secret/api_key/authorization/cookie`.

## Límites honestos

- No hay tabla de intercambios HTTP petición/respuesta: el tráfico se
  reconstruye de los eventos y la evidencia registrados. Registrar
  intercambios estructurados en la corrida queda para W3.
- El SSE sondea SQLite cada 0,5 s por cliente conectado; suficiente
  para operador único en localhost, no para multiusuario.
- La búsqueda es por subcadena sobre el estado local, sin índice
  invertido; con miles de hallazgos convendría paginar (W2).
