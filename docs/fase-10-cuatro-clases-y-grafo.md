# Fase 10 — Cuatro clases que faltaban y grafo web profesional

> **Solo uso autorizado.** Todo lo descrito ocurre dentro del
> contrato de alcance firmado, contra el objetivo del laboratorio.
> Sin exfiltración, sin robo de sesión, sin DoS y sin shell libre.

La corrida de la Fase 8 midió índice **74.4** (30 hallazgos,
cobertura 66.7 %) frente al 91.2 de ARTEX. Faltaban cuatro clases
del manifiesto: **XSS, NoSQL, SSRF y open redirect**. El diagnóstico
no era el detector: las sondas no llegaban a la evidencia.

- **XSS**: se buscaba en `/search` y `/rest/products/search` (SPA
  Angular: el marcador no vuelve en HTML del servidor) y se enviaba
  feedback sin captcha (Juice Shop lo rechaza).
- **NoSQL**: `q[$ne]` en búsqueda es SQL, no Mongo, y
  `GET /rest/products/reviews?id[$ne]=-1` no es la ruta real.
- **SSRF**: `POST /profile/image/url` sin autenticación (exige
  sesión, cookie `token`) y con `imageUrl` a la IP del contrato.
- **Open redirect**: redirigir al propio blanco no prueba open
  redirect a terceros; Juice Shop además tiene lista blanca.

## Cadena de laboratorio (`optimus/cadena.py`)

En la primera iteración de la tarea web (ruta normal y distribuidor)
la corrida ejecuta una cadena acotada, siempre por la misma puerta
del contrato y la lista blanca del sandbox. El token vive **solo en
memoria** del proceso: argv y salidas se redactan antes de persistir
en estado/evidencia y antes de ir al modelo
(`optimus/evidencia.py: redactar/redactar_argv`). Hay prueba de que
el token no aparece en evidencia, eventos ni resultados de tarea, y
de que un token legítimo de laboratorio no dispara un falso
«JWT forjado».

1. **Registro propio** `POST /api/Users` con cuenta de laboratorio
   `optimus-lab-fase10@example.invalid` (sin rol inyectado; si ya
   existe de una corrida anterior, el login sigue funcionando) →
   **login** `POST /rest/user/login` → **captcha**
   `GET /rest/captcha` (la API devuelve la respuesta junto al reto;
   si otra app no la devuelve, la sonda de feedback se omite, no se
   adivina).
2. **XSS almacenado (vías servidor reales)**: marcador inocuo
   `<optimus-xss-7f3a>` (etiqueta propia, sin script ni robo de
   sesión; viaja como `\u003c` en JSON para la lista blanca) en
   reseña de producto `PUT /rest/products/1/reviews` con sesión y
   en feedback `POST /api/Feedbacks` con el captcha resuelto;
   después se leen ambos listados y se confirma persistencia sin
   codificar.
3. **SSRF autenticado**: `POST /profile/image/url` con sesión
   (Bearer + cookie `token`) e
   `imageUrl=http://localhost:<puerto>/robots.txt` —el loopback del
   propio blanco se descarga a sí mismo—; luego se lee la imagen
   pública guardada del usuario de laboratorio
   (`/assets/public/images/uploads/<id>.jpg`), cuyo contenido es el
   robots interno descargado (full-read), y solo después va el
   control inexistente del mismo loopback. El ejecutor valida que
   cualquier `imageUrl` solo apunte al propio objetivo o su
   loopback en el mismo puerto: terceros y metadata cloud se
   rechazan antes de ejecutar, aunque el modelo los proponga.
4. **NoSQL de lectura**: control
   `GET /rest/track-order/optimus-inexistente-7f3a` (cero pedidos)
   frente a la inyección booleana
   `GET /rest/track-order/' || true || '` codificada en URL.
   Diferencial de nº de pedidos; la evidencia se redacta a conteos,
   nunca se vuelcan pedidos. No se usa el operador en
   `PATCH /rest/products/reviews` porque modificaría todas las
   reseñas: no hace falta para confirmar la clase.
5. **Open redirect**: la lista blanca se comprueba por subcadena,
   así que tres variantes llevan el destino marcador
   `https://optimus.invalid/optimus-lab` con la URL permitida como
   parámetro (`?pwned=…`), fragmento (`#…`) o ruta. `curl` no sigue
   redirecciones (sin `-L` en la lista blanca): el destino nunca se
   visita y ningún tercero real es destino.
6. **DOM XSS**: descarga del JS del blanco (`/main.js`) para buscar
   sumideros HTML (`bypassSecurityTrustHtml`/`innerHTML`)
   alimentados por parámetros.

Las acciones base de los especialistas y las plantillas se
actualizaron a las mismas sondas (track-order diferencial, captcha
y listados, `imageUrl` a loopback, redirect a `.invalid`), para que
también la ruta sin cadena apunte a las rutas reales.

## Detectores (`optimus/detectores.py`)

Deterministas, con control negativo/diferencial; el fixture limpio
no dispara ninguno de los cuatro:

- **XSS almacenado** (CWE-79): marcador persistido y servido sin
  codificar en reseñas/feedback. **DOM XSS potencial**: sumidero
  HTML en el JS servido (solo respuestas `.js`).
- **NoSQL en track-order** (CWE-943, por lote): la inyección
  devuelve pedidos donde el control devuelve cero. Se suma a los de
  login y búsqueda/API; el de reseñas exige `modified/matched ≥ 1`.
- **SSRF autenticado** (CWE-918): contenido del robots interno en la
  imagen guardada, o diferencial por lote (robots aceptado y
  control inexistente fallando). Un «success» genérico ya **no**
  confirma SSRF.
- **Open redirect** (CWE-601): solo si `Location` (o meta/JS) sale
  a un host distinto del objetivo y coincide con el destino
  pedido. Redirigir al propio blanco ya no es hallazgo.

Cada hallazgo lleva severidad, CWE, clase de benchmark (verificada
contra el manifiesto), evidencia acotada/redactada, «Cómo se ataca»
y «Cómo se corrige» actualizados por clase (`optimus/ataque.py`) y
paquete de defensa P1–P4 (`optimus/defensa.py`), como el resto.

## Grafo web rediseñado (`optimus/web.py`)

239 pruebas automatizadas en verde (215 de la Fase 9 + 15 de las
cuatro clases/cadena + 9 del grafo).

La pestaña de grafos de la Fase 9 era columnas de círculos con
líneas rectas. Ahora es una red SVG profesional sin recursos
externos: nodos por tipo con color y tamaño según conexiones,
aristas curvas con flechas, leyenda, zoom/pan con JS propio, clic
en un nodo con panel de detalle, filtros por tipo y severidad y
agrupación de endpoints por prefijo de ruta. Seguridad intacta:
solo `127.0.0.1`, token, CSRF y CSP.

## Límites honestos

- La cobertura real aún no está medida: la dirá el benchmark de la
  corrida Fase 10. No se promete índice ni superar el 91.2.
- El XSS almacenado se confirma por persistencia sin codificar en
  la respuesta del servidor con marcador inocuo; no se ejecuta un
  navegador ni se roba ninguna sesión. El XSS DOM puro sigue
  necesitando navegador (Chromium no cabe en la imagen sin disparar
  la RAM del VPS): por análisis del JS servido, y el título dice
  «potencial». Si el bundle lleva hash y `/main.js` no existe, esa
  vía no confirma nada.
- La cadena crea una cuenta de laboratorio y deja una reseña, un
  feedback y una imagen de perfil en el blanco: solo contra el
  objetivo contratado/laboratorio, como el resto de la corrida.
- SSRF se prueba solo hacia el loopback/propio objetivo del
  contrato, nunca a terceros ni a metadata cloud; el ejecutor lo
  impone también a las acciones que proponga el modelo.
- NoSQL se confirma por conteos diferenciales sin volcar pedidos;
  no se modifican reseñas ajenas.

## Corrida Fase 10 (concurrencia 2, sin reconstruir sandbox)

```bash
cd /opt/optimus-prime
git pull
curl -s -o /dev/null -w "host %{http_code}\n" http://10.77.0.1:3000/
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus presupuesto fijar <id> 0.50
python3 -m optimus corrida ejecutar <id> --ejecutar --distribuidor --concurrencia 2 --iteraciones 3
python3 -m optimus benchmark puntuar optimus-resultado.json --nombre "Optimus Prime"
python3 -m optimus grafo ver <id>
python3 -m optimus hallazgo listar <id>
```

Sustituir `<id>` por el que devuelva `encargo crear`; Juice Shop
levantado y egress verificado (`objetivo 200`, `internet
bloqueado`) antes de correr. Para ver el grafo nuevo hay que
reiniciar el panel web (`python3 -m optimus web --puerto 8790`) y
pegar el token nuevo.
