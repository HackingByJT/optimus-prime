# Fase 10.3 — Cierre real NoSQL/SSRF

La corrida 13 midió índice **83.3** (29 hallazgos, cobertura 83.3 %,
US$0.0386); faltaban NoSQL y SSRF. La cadena estaba bien (token, id
y captcha presentes) y el diagnóstico de la Fase 10.2 dio los datos
para encontrar las causas reales:

## Causas (corrida 13)

- **NoSQL**: control e inyección en `track-order` devolvieron
  `conteo_pedidos=1` y `1`, sin truncado. Juice Shop sanea el id en
  entorno contenedor (`[^\w-]` fuera: la inyección queda en `true`)
  y, si no hay pedidos, rellena `data[0] = {orderId: id}`. El «1»
  era ese placeholder, no un pedido. La lectura de reseñas
  (`this.product == id`) se sanea igual a número en contenedor.
- **SSRF**: descarga interna y control respondieron **302** y la
  imagen guardada no traía marcador. La ruta `/profile/image/url`
  lee `imageUrl` como formulario (multer/urlencoded); enviado como
  JSON el campo no llega, no descarga nada y redirige a `/profile`.

## Arreglos

- **NoSQL con diferencial real**: operador `$regex` anclado al `_id`
  de la reseña propia de laboratorio en
  `PATCH /rest/products/reviews`, frente a control escalar
  inexistente. Si el servidor evalúa operadores en el filtro de
  documentos sin validar el tipo, modifica exactamente la reseña
  propia (1) y el control modifica 0. Nunca un operador sin anclar
  (`$ne` tocaría todas las reseñas: no se hace). Se mantienen la
  lectura diferencial de reseñas y track-order contando solo
  pedidos reales (sin el placeholder), útiles fuera de contenedor.
- **SSRF por formulario**: `imageUrl` viaja con
  `--data-urlencode` en cadena, especialista, plantilla y
  encadenado. El validador del ejecutor también valida el destino
  en formato formulario: solo el propio objetivo o su loopback,
  mismo puerto; metadata cloud y terceros se rechazan igual.
- **Diagnóstico ampliado**: `Location` redactado (sin query) de los
  302, conteos por sonda (pedidos reales, reseñas, modificados) y
  `motivo_no_disparo` por clase cuando no dispara.

## Límites honestos

El cierre aún no está medido: lo dirá la corrida 10.3 contra el
91.2 de ARTEX, sin prometer el 100 %. Si el `_id` de la reseña
propia no se resuelve, la sonda de operador no corre y el
diagnóstico lo dice. La respuesta de actualización se lee por
conteo de modificados (`n`/`modified`); si otra app no lo devuelve,
no se inventa el hallazgo.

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

Sustituir `<id>` por el que devuelva `encargo crear`; Juice Shop
levantado y egress verificado antes de correr. Sin reconstruir el
sandbox. La clave se pega solo en el `read -s`, sin foto de esa
pantalla.

267 pruebas automatizadas en verde (257 previas + 10 nuevas en
`tests/test_fase10_3.py`), sin red ni Docker. `optimus/web.py` no
se tocó.
