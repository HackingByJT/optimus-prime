# Fase W2 — Aprobaciones, perfiles LLM y temas

Sobre `b90cf7e` (Fase W1), conservando los cinco diseños del grafo
(Flujo, Radial, Red viva, Árbol, Constelación), el SSE con cursor, el
buscador Ctrl+K y el diseño SaaS. Patrones de producto del análisis
[`analisis-web-artex-vs-optimus.md`](analisis-web-artex-vs-optimus.md),
reimplementados propios; sin copiar código, textos ni marca de ARTEX.

## Aprobaciones accionables

- Bandeja `/aprobaciones` (con conteo de pendientes en la barra
  lateral) y sección en el detalle del encargo, con solicitud manual
  limitada a objetivos y acciones del contrato.
- Una aprobación es un permiso humano de **un solo uso** para una
  acción que ya está dentro del contrato, con expiración configurable
  (1–1440 minutos). Estados: pendiente, aprobada, denegada, expirada,
  consumida.
- **Aprobar nunca amplía el alcance**: la puerta se revalida al
  solicitar, al resolver y al consumir (`consumir_aprobacion`). Lo
  prohibido (DoS/deauth siempre), lo fuera de contrato, lo fuera de
  ventana o con parada global nace o queda **denegado**, jamás
  pendiente aprobable.
- Auditoría completa: cada solicitud, aprobación, denegación,
  expiración y consumo va a eventos del encargo y a la cadena de
  evidencia SHA-256, visible en vivo por el SSE de W1.
- La aprobación no ejecuta nada por sí sola: el ejecutor debe consumir
  el permiso justo antes de la acción sensible.

## Perfiles LLM administrables

- Desde `/modelos`: editar `eco`/`pro`/`local` y crear perfiles
  personalizados OpenAI-compatibles con modelo, URL base, precios
  entrada/caché/salida y variable de entorno de la clave.
- **Cadena de respaldo** por nivel (p. ej. `eco → local`): si el nivel
  falla, `ClienteModelo.completar` prueba el siguiente en orden; la
  degradación por presupuesto y el tope duro siguen mandando.
- **Probar conexión** con llamada mínima; el resultado se muestra
  redactado y acotado.
- Claves: solo en **memoria del proceso** (se pierden al reiniciar el
  panel) o en la variable de entorno del perfil. Nunca se persisten en
  SQLite, eventos, evidencia, logs ni HTML, y nunca se muestran; la
  web solo dice si hay clave presente.
- URL base `http` solo en loopback; fuera, `https` obligatorio y sin
  credenciales embebidas en la URL.

## Temas, tablas e i18n

- Cinco temas visuales con selector en la barra superior y en Ajustes:
  Claro, Oscuro, Medianoche, Esmeralda y Contraste alto. Se guardan en
  `localStorage` del navegador, se aplican antes de pintar y afectan a
  todo el panel, grafo incluido. Los temas oscuros conservan la clase
  `.oscuro` del diseño SaaS.
- Tablas profesionales con orden por columna (`?orden=&direccion=`),
  filtro y paginación (`?pagina=&por_pagina=`) en hallazgos, encargos,
  aprobaciones y nodos/aristas de activos.
- i18n ES/EN por diccionarios ampliado con todos los textos de W2 y
  prueba de paridad de claves entre idiomas.

## Seguridad

- Solo `127.0.0.1`, token/cookie HttpOnly SameSite=Strict, CSRF en
  todos los formularios nuevos, CSP estricta, `X-Frame-Options: DENY`,
  stdlib sin recursos externos: intactos.
- Secretos redactados en mensajes, resultados de prueba y bandeja.

## Límites honestos

- Perfiles y claves en memoria se pierden al reiniciar el panel; la
  vía persistente sigue siendo la variable de entorno.
- La cadena de respaldo reintenta ante cualquier `ErrorModelo` del
  nivel (incluida clave ausente); el costo de cada intento exitoso se
  registra como siempre y el tope duro no se salta.
- Las aprobaciones cubren acciones declaradas por host/acción/puerto;
  no interceptan tráfico HTTP en vivo (eso sería otra fase).
- Temas e idioma se guardan por navegador, no por usuario (operador
  único en localhost).
