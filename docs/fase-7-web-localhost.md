# Fase 7 — Interfaz web en localhost (tipo ARTEX)

Panel web propio en español (selector básico a inglés), servido **solo en `127.0.0.1`** con la biblioteca estándar de Python: sin dependencias y sin recursos externos. Pedido por Enmanuel para operar Optimus Prime como ARTEX, desde el navegador, sin exponer nada a internet.

## Arranque y acceso

En el VPS (o en local), desde la carpeta del proyecto:

```bash
cd /opt/optimus-prime
git pull
python3 -m optimus web --puerto 8790
```

La consola muestra la URL y un **token generado al arrancar**, como ARTEX:

```text
Optimus Prime — panel local (solo 127.0.0.1)
  URL:   http://127.0.0.1:8790/
  Token: <token generado>
```

Desde tu PC, túnel SSH y navegador:

```bash
ssh -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o TCPKeepAlive=yes -o ExitOnForwardFailure=yes -L 8790:127.0.0.1:8790 root@IP-DEL-VPS
```

Deja esa ventana abierta y entra en `http://localhost:8790`, pegando el token de la consola. Sin token solo se sirve la pantalla de acceso; el token también se acepta por cabecera `X-Optimus-Token` o `Authorization: Bearer` para automatización local. La sesión va en cookie `HttpOnly` con `SameSite=Strict`, y los formularios llevan protección CSRF.

Para una corrida real desde la web, la clave DeepSeek debe estar en el entorno del proceso que arranca el panel (igual que en el CLI):

```bash
read -s DEEPSEEK_API_KEY && export DEEPSEEK_API_KEY; echo
python3 -m optimus web --puerto 8790
```

La clave nunca se muestra en el panel: solo si existe en el entorno.

## Qué muestra y qué hace

- **Encargos** con estado, hallazgos, tope, gasto estimado y denegaciones.
- **Crear encargo** pegando el contrato JSON o subiendo el archivo `.json`, con presupuesto opcional. Validación dura: contrato inválido no crea nada y el error se muestra en el panel.
- **Detalle del encargo**: presupuesto (tope/gastado/restante), fijar tope, lanzar corrida simulada o real en hilo (iteraciones, concurrencia, distribuidor), parada global, reanudar y generar/descargar `informe-<id>.md`.
- **Hallazgos por severidad** con evidencia, «Cómo se ataca» reproducible en el laboratorio autorizado y «Cómo se corrige».
- **Objetivos, tareas, denegaciones de la puerta y eventos recientes.**
- **Benchmark honesto**: línea base real ARTEX + DeepSeek (índice 91.2, 33 hallazgos, ~US$1.43) contra la última corrida Optimus medible (`optimus-resultado.json` o el último encargo con hallazgos). La corrida 6.2 medida dio índice 67.2 (26 hallazgos, US$0.0375).
- **Modelos** eco/pro/local con precios de referencia y presencia de clave en el entorno.
- **Evidencia** con verificación de la cadena SHA-256.
- `GET /api/estado` en JSON para automatización local, también con token.

## Seguridad y límites honestos

- Escucha únicamente en `127.0.0.1`; pedir otro host se rechaza por código. En el VPS el acceso es por túnel SSH, nunca abriendo el puerto en el firewall.
- La web **no amplía el alcance**: mismo contrato, misma puerta, mismos topes de gasto y de acciones que CLI/MCP. Una corrida real sigue necesitando el sandbox con egress solo al contrato ya aplicado.
- Diseño oscuro propio con el logo del proyecto, responsive para teléfono, sin CDN ni fuentes externas; cabeceras CSP/`X-Frame-Options: DENY`/`nosniff` y `Cache-Control: no-store`.
- Una corrida por encargo a la vez; si ya hay una en curso, el panel lo dice en vez de duplicarla. El estado de la corrida vive en memoria del proceso: si el panel se reinicia, el encargo y sus hallazgos siguen en SQLite/evidencia, pero el indicador «en curso» se pierde.
- HTTP plano sobre loopback/túnel SSH: no publicar este panel detrás de un proxy público. Si algún día se necesita acceso multiusuario, eso es otra fase con TLS y cuentas, no un ajuste de esta.
- El selector de idioma traduce el panel; los títulos de hallazgos y el informe siguen en español, como el resto del proyecto.

## Pruebas

`tests/test_fase7.py` levanta el servidor real en un puerto efímero de loopback: sin token solo login, token malo/bueno con cookie, rechazo de host no loopback, cabeceras de seguridad, dashboard con benchmark/modelos/evidencia, API JSON, selector inglés, contrato inválido que no crea, CSRF con cookie, presupuesto, detalle con forma de ataque, corrida simulada en hilo, parada global/reanudar e informe descargable.
