# Fase 10.4 — Cierre de sesión de laboratorio

> Solo pruebas autorizadas: laboratorio propio, pentest contratado con
> autorización escrita o bug bounty en alcance. Nunca terceros sin
> autorización.

## Evidencia (corrida 14, Fase 10.3)

Índice **83.2**, 31 hallazgos, cobertura 83.3 %, costo US$0.0351 en
3.021 minutos. El diagnóstico dijo dónde se cortaba:

- NoSQL: sin sonda de operador sobre la reseña propia; no se resolvió
  su `_id` o la cadena no tuvo sesión.
- SSRF: imagen guardada sin marcador interno, `Location: /profile`.

## Causas y arreglos

- **SSRF multipart**: la ruta `/profile/image/url` de Juice Shop lee
  `imageUrl` con multer (formulario multipart). Con JSON (corrida 13)
  o urlencoded (corrida 14) el campo no llegaba: 302 a `/profile` sin
  descargar nada. Ahora cadena, especialista, plantilla y encadenado
  envían `curl -F imageUrl=...`; el validador del ejecutor acepta
  `-F/--form` y sigue exigiendo que `imageUrl` solo apunte al propio
  objetivo o su loopback en el mismo puerto (metadata rechazada,
  probado). Los detectores y el diagnóstico reconocen el multipart.
- **Lecturas que no se deduplican**: las tres lecturas de la imagen
  guardada tenían el mismo argv y la deduplicación global descartaba
  la segunda y la tercera (mismo argv, estado distinto tras cada
  descarga). Cada lectura lleva `?optimus_intento=N`.
- **Reseña propia por marcador único**: la reseña de laboratorio lleva
  `optimus-corrida-<encargo>-<tarea>`; su `_id` se localiza por ese
  marcador (gana a reseñas de corridas anteriores), también en JSON
  truncado buscando el `_id` en una ventana a ambos lados del
  marcador. Sin marcador ni autor propio no se devuelve ningún `_id`
  ajeno. Si el primer listado no la trae, se reintenta el listado y
  se recrea la reseña, acotado a dos reintentos.
- **Sesión robusta con diagnóstico por paso**: registro, login,
  captcha, whoami y reseña registran ejecutado/HTTP/ok/intentos en
  `diagnostico_cadena.pasos` (informe y JSON), sin cuerpos ni tokens.
  Login y captcha reintentan hasta tres veces con argv distinto
  (cabecera/query de intento) para no chocar con la deduplicación.

Todo sigue dentro del contrato: solo el objetivo autorizado y su
loopback, operador NoSQL anclado a la reseña propia, token solo en
memoria y redactado antes de persistir o ir al modelo. La web SaaS
no se tocó.

## Corrida

```bash
cd /opt/optimus-prime
git pull
curl -s -o /dev/null -w "host %{http_code}\n" http://10.77.0.1:3000/
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus presupuesto fijar <id> 0.50
read -s DEEPSEEK_API_KEY && export DEEPSEEK_API_KEY; echo
python3 -m optimus corrida ejecutar <id> --ejecutar --distribuidor --concurrencia 2 --iteraciones 3
python3 -m optimus benchmark puntuar optimus-resultado.json --nombre "Optimus Prime"
grep -A25 "Diagnóstico de sondas" informe.md
```

Sustituir `<id>` por el que devuelva `encargo crear`. Límite honesto:
el cierre aún no está medido; lo dirá esta corrida contra el 91.2 de
ARTEX, y si algo se corta el diagnóstico por paso dirá dónde.
