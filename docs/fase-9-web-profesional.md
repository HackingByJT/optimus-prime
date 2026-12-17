# Fase 9 — Interfaz web profesional

Rediseño completo del panel local de la Fase 7. Enmanuel lo comparó
con la web de ARTEX —barra lateral, tarjetas KPI, gráficas, feed de
actividad, hallazgos por severidad, distribución de activos y estado
del sistema— y la nuestra se veía básica y mínima, difícil de vender
a un cliente. Tenía razón.

La referencia es solo visual y de estructura: **diseño propio de
Optimus Prime, sin copiar código ni marca de ARTEX**, oscuro premium,
responsive, solo biblioteca estándar y sin recursos externos.

## Qué cambia

- **Layout con barra lateral**: Resumen, Encargos, Hallazgos,
  Activos/Grafo, Benchmark, Modelos, Evidencia, WiFi y Ajustes, con
  iconos SVG propios, conteos en vivo y sello «Solo uso autorizado».
  Cabecera con buscador de hallazgos, estado del sistema y selector
  Español/English. En pantallas estrechas la barra pasa arriba y el
  menú se envuelve; las tablas se desplazan en horizontal.
- **Resumen**: tarjetas KPI (encargos activos, hallazgos confirmados
  con insignias por severidad, nodos del grafo, gasto/tope con barra
  y costo por hallazgo), gráficas de barras SVG propias de hallazgos
  por severidad y por clase, benchmark 91.2 vs última corrida, feed
  de actividad reciente, estado del sistema (sandbox, egress solo al
  contrato, clave presente sin mostrar valor, evidencia íntegra),
  hallazgos más graves y encargos recientes con progreso.
- **Encargos**: tarjetas con estado, severidades, progreso de tareas
  y gasto/tope, tabla completa y el formulario de nuevo encargo desde
  contrato (pegar o subir `.json`; inválido no crea nada).
- **Hallazgos**: filtros por severidad, clase, encargo y texto libre
  (título, CWE, destino), tabla resumen y detalle desplegable con
  evidencia, «Cómo se ataca», «Cómo se corrige» y paquete de defensa
  con prioridad P1–P4 y regla de detección sugerida.
- **Activos/Grafo**: selector por encargo, visualización SVG por tipo
  de nodo (objetivo → servicio → endpoint → hallazgo → credencial de
  laboratorio redactada), distribución por tipo y tablas de nodos y
  aristas.
- **Benchmark**: línea base ARTEX 91.2 contra la última corrida con
  barras, severidades, clases detectadas, cobertura ponderada,
  evidencia, costo por hallazgo, metodología del índice e historial
  de índice por encargo.
- **Modelos**: tarjetas eco/pro/local con precios y uso acumulado
  real desde `uso_llm` (llamadas, tokens de entrada/caché/salida y
  gasto), más tabla completa. La clave solo se indica presente o
  ausente; nunca su valor.
- **Evidencia**: estado de la cadena SHA-256 con conteo de registros,
  denegaciones de la puerta y feed completo de eventos.
- **WiFi**: objetivos WiFi del contrato y sus hallazgos, con el límite
  honesto de siempre: captura en agente local con modo monitor, el
  VPS no tiene adaptador y la desautenticación está prohibida.
- **Ajustes**: versión, escucha en loopback, contenedor, rutas y
  seguridad del panel. El token nunca se muestra en la web.
- **Detalle de encargo** integrado en el nuevo diseño: KPI de estado,
  hallazgos, progreso y presupuesto, acciones existentes (fijar tope,
  corrida simulada/real con iteraciones/concurrencia/distribuidor,
  parada global, reanudar, informe descargable), hallazgos con forma
  de ataque y defensa, grafo SVG, objetivos, tareas, denegaciones y
  eventos.
- **API**: `GET /api/estado` ahora incluye también KPI, hallazgos con
  clase y prioridad, y estado del sistema.

## Seguridad intacta

- Solo escucha en `127.0.0.1`; otro host se rechaza por código.
- Token generado al arrancar y mostrado en consola; sin token solo
  login, en todas las secciones nuevas también.
- Cookie `HttpOnly` `SameSite=Strict`, CSRF en formularios con
  cookie, CSP `default-src 'self'` sin recursos externos,
  `X-Frame-Options: DENY`, `nosniff`, `no-store`.
- La web no amplía el alcance: misma puerta, mismos topes y mismo
  contrato que CLI/MCP. El egress se verifica al aplicarlo en el
  sandbox; la web no toca la red para «comprobarlo».

## Cómo verla

Tras publicar y hacer `git pull` en el VPS, hay que **reiniciar el
panel** (el proceso anterior sirve el diseño viejo): `Ctrl+C` en la
ventana donde corre y volver a lanzarlo. El token cambia al
reiniciar; se lee en la consola, como siempre.

```bash
cd /opt/optimus-prime
git pull
read -s DEEPSEEK_API_KEY && export DEEPSEEK_API_KEY; echo
python3 -m optimus web --puerto 8790
```

Desde la PC, en otra ventana, el túnel de siempre y el navegador en
`http://localhost:8790` pegando el token nuevo:

```bash
ssh -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o TCPKeepAlive=yes -o ExitOnForwardFailure=yes -L 8790:127.0.0.1:8790 root@IP-DEL-VPS
```

## Límites honestos

- HTTP plano sobre loopback/túnel SSH: no publicar detrás de un proxy
  público; multiusuario/TLS sería otra fase.
- El indicador de corrida en curso vive en memoria del panel; al
  reiniciarlo, encargos y hallazgos siguen en SQLite/evidencia.
- El grafo SVG muestra hasta 60 nodos por encargo para no saturar la
  pantalla; las tablas llevan el listado completo.
- Los títulos de hallazgos e informes siguen en español aunque el
  panel esté en inglés.
- Es un rediseño de presentación: no cambia la capacidad ofensiva ni
  el índice del benchmark. La corrida de Fase 8 sigue por medir.
