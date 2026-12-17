# Fase 10.2 — Diagnóstico NoSQL/SSRF tras la corrida 12

Corrida real 12 (Fase 10.1): índice **83.2**, 31 hallazgos,
cobertura 83.3 %, US$0.0342. Seguían faltando NoSQL y SSRF. Las
sondas track-order sí corrieron (endpoints en el informe) y el XSS
autenticado sí entró, así que había sesión. Diagnóstico en código:

## Causas raíz

- **SSRF — id anidado en el JWT.** Juice Shop anida el id en
  `data.id` del payload; `extraer_id_usuario` solo miraba `id` plano.
  Con la cuenta de laboratorio ya existente, el registro devuelve
  error sin id, así que `usuario_id` quedaba `None` y las lecturas de
  la imagen guardada (`/assets/public/images/uploads/<id>.jpg`)
  nunca se lanzaban: sin lectura no hay diferencial. Arreglo: id
  anidado + respaldo `GET /rest/user/whoami` si registro/JWT no dan id.
- **NoSQL — la segunda variante sobrescribía a la primera.** Hay dos
  payloads track-order (con y sin espacios); el detector asignaba el
  conteo de cada uno y el último ganaba. Si la variante sin espacios
  devuelve cero, borraba el diferencial positivo de la primera.
  Arreglo: máximo entre inyecciones, mínimo entre controles, y
  control `[null]` cuenta como cero pedidos.

## Diagnóstico en informe y JSON

Cada corrida registra `diagnostico_sondas` (informe: sección
«Diagnóstico de sondas NoSQL/SSRF»; JSON: `diagnostico_sondas` y
`diagnostico_cadena`): sonda, autenticada o no, estado de ejecución,
HTTP, conteo de pedidos redactado, truncado y marcador interno.
Nunca cuerpos, pedidos ni tokens. Si la cadena autenticada o la
lectura de imagen no corren, el diagnóstico lo dice con el motivo
(token, id o presupuesto), para que la próxima corrida diga
exactamente dónde se corta.

## Límites honestos

- El cierre aún no está medido: lo dirá la corrida 10.2 contra el
  91.2 de ARTEX, sin prometer el 100 %.
- `optimus/web.py` no se tocó: el diseño SaaS de Claude Code sobre
  `project` queda intacto.
- SSRF solo al loopback del propio blanco; NoSQL evidencia solo con
  conteos. Sin exfiltración, robo de sesión ni DoS.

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
grep -A20 "Diagnóstico de sondas" informe.md
```
