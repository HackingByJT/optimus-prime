# Fase 8 — Cobertura de clases, grafo de activos y paquete de defensa

Cierre a máxima capacidad pedido por Enmanuel. Punto de partida medido:
la corrida 6.2 dio índice **67.2** con cobertura de clases del **50 %**
frente al 91.2 de ARTEX. Las clases sin detectar eran XSS, NoSQL (más
allá del login), SSRF, open redirect, límites de ritmo y criptografía
débil. Esta fase ataca esas clases con acciones base + detectores
deterministas, añade el grafo de activos y cierra el ciclo con el
paquete de defensa por hallazgo.

Todo sigue dentro del contrato de alcance: sin exfiltración, sin DoS,
sin fuerza bruta general y sin destinos fuera del contrato.

## Cobertura de clases faltantes

| Clase | Acción base nueva | Detector determinista |
|---|---|---|
| XSS | Marcador inocuo `<optimus-xss-7f3a>` en búsqueda y comentario de laboratorio (`POST /api/Feedbacks` + listado) | Marcador persistido/devuelto sin codificar en feedback/quejas/reseñas → XSS almacenado (alta si aparece en el listado) |
| NoSQL | Operadores en búsqueda/API: `q[$ne]=…`, reseñas `id[$ne]=-1` | Operador fuera del login que devuelve registros (diferencial frente al literal) |
| SSRF | `imageUrl` al `robots.txt` del propio objetivo y a un destino inexistente del mismo objetivo | La respuesta contiene el contenido del `robots.txt` pedido: descarga interna confirmada, no un «success» genérico |
| Open redirect | `redirect?to=<base>/robots.txt`, `login?returnUrl=<base>/robots.txt` | 3xx con `Location` al destino indicado y redirección por meta refresh/JS |
| Límites de ritmo | Ráfaga acotada al ritmo del contrato (máx. 5) de login fallido de laboratorio variando `X-Forwarded-For` | ≥5 fallos sin 429 ni bloqueo → límite ausente; con XFF variados, evasión. Si hay 429, no hay hallazgo |
| Criptografía débil | Login de laboratorio que emite JWT, listados de usuarios, `testssl.sh` en 443 | JWT HS256 verificable con el diccionario pequeño propio, JWT sin `exp`, hashes MD5 sin salt en campos de clave/hash (valor redactado), TLS débil |
| Cabeceras restantes | Portada `HEAD`, `whoami` | Faltan también Referrer-Policy, Permissions-Policy y Cross-Origin-Opener-Policy; respuesta sensible sin `Cache-Control: no-store` |

Notas honestas:

- El marcador XSS es una etiqueta propia sin script: prueba
  persistencia/reflexión sin codificar, no robo de sesión. El DOM XSS
  puro de una SPA sigue necesitando navegador headless (gancho de la
  Fase 6.1; Chromium no cabe sin disparar la imagen del VPS).
- SSRF solo se confirma con contenido diferencial del propio objetivo.
  Si el endpoint exige sesión, la acción sin autenticación no lo
  confirmará y no se inventa el hallazgo.
- La ráfaga de ritmo es de 5 intentos como máximo, diferenciados y con
  cuenta de laboratorio inexistente: detecta ausencia de límite, no es
  fuerza bruta.
- El diccionario JWT es pequeño y propio (15 secretos típicos de
  laboratorio); un secreto fuerte no se rompe aquí y no se registra el
  secreto ni el token en la evidencia (se redacta).
- Los títulos se verificaron contra el manifiesto del benchmark para
  que cada hallazgo clasifique en su clase (ojo: «servidor» contiene
  «idor» y clasificaba SSRF como control de acceso; los títulos SSRF
  ya no usan esa palabra).

## Grafo de activos (SQLite, sin Neo4j)

`optimus/grafo.py` sincroniza el grafo desde lo ya registrado
(objetivos, eventos de acción y hallazgos) en dos tablas del mismo
SQLite del estado: `grafo_nodos` y `grafo_aristas`. Sin Neo4j: el VPS
de 8 GB comparte con el blanco y no necesita otro servicio.

- Nodos: `objetivo`, `servicio`, `endpoint`, `hallazgo` y
  `credencial_laboratorio` (valor siempre redactado, nunca la
  contraseña ni el token).
- Aristas: `expone` (objetivo→servicio), `sirve`
  (servicio→endpoint), `tiene_hallazgo` (servicio→hallazgo),
  `afectado_por` (endpoint→hallazgo) y `usa_credencial`
  (hallazgo→credencial de laboratorio).
- Sincronización idempotente: nodos y aristas únicos por clave;
  sincronizar dos veces no duplica.
- CLI bilingüe: `grafo ver <id>` / `graph show <id>` y
  `grafo exportar <id> --salida grafo.json` / `graph export`.
- Vista en la web de la Fase 7 (detalle del encargo) y sección
  «Grafo de activos» en el informe; el JSON de la corrida incluye el
  grafo exportado.

## Paquete de defensa

`optimus/defensa.py`: por cada hallazgo, en informe, JSON y web:

- **Prioridad de corrección** P1–P4 desde la severidad, subida un
  nivel en clases de explotación directa (JWT, inyección, IDOR,
  autenticación, SSRF), con plazo sugerido.
- **Regla de detección sugerida** en texto propio estilo Sigma/WAF:
  fuente de log, campo, patrones de la técnica, condición, nivel,
  falsos positivos esperados y etiquetas de clase/CWE. Es un borrador
  para el equipo defensor: no se despliega sola y exige probarla con
  tráfico legítimo antes de bloquear.
- **Verificación**: repetir la comprobación en el laboratorio tras
  corregir; la regla debe alertar con la prueba autorizada y el
  hallazgo debe dejar de confirmarse. Ciclo atacar → defender →
  verificar.

La regla nunca incluye credenciales ni datos del blanco, solo patrones
de la técnica.

## Comandos de la corrida Fase 8 (VPS, concurrencia 2)

Sin reconstruir el sandbox (no cambia la imagen):

```bash
cd /opt/optimus-prime
git pull
curl -s -o /dev/null -w "host %{http_code}\n" http://10.77.0.1:3000/
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus presupuesto fijar <id> 0.50
python3 -m optimus corrida ejecutar <id> --ejecutar --distribuidor --concurrencia 2 --iteraciones 3
python3 -m optimus benchmark puntuar optimus-resultado.json --nombre "Optimus Prime"
python3 -m optimus grafo ver <id>
python3 -m optimus grafo exportar <id> --salida grafo.json
python3 -m optimus hallazgo listar <id>
```

Sustituir `<id>` por el número que devuelva `encargo crear`. Juice Shop
levantado y egress verificado (`objetivo 200`, `internet bloqueado`)
antes de correr; si el blanco cayó, la verificación previa aborta sin
gastar modelo.

## Límites honestos

- La cobertura real de la Fase 8 aún no está medida: lo dirá el
  benchmark de la corrida, sin prometer el 91.2 de ARTEX.
- XSS DOM puro y SSRF tras autenticación pueden seguir sin confirmarse
  con curl; se documenta en vez de inventarse.
- El grafo refleja lo registrado (objetivos, endpoints vistos,
  hallazgos); no descubre activos por su cuenta ni sustituye un CMDB.
- Las reglas de defensa son borradores experimentales: sin ajuste con
  tráfico legítimo pueden dar falsos positivos.
- Móvil (APK/IPA), escritorio/AD, post-explotación y C2 de laboratorio
  siguen como fases futuras documentadas, fuera de este cierre web/API.
