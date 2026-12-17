# Fase 10.5 — Validador NoSQL y diagnóstico honesto

> Solo pruebas autorizadas: laboratorio propio, pentest/red team
> contratado con autorización escrita o bug bounty en alcance. La
> puerta del contrato sigue gobernando cada acción.

## Evidencia: corrida 15 (Fase 10.4)

Índice **88.7**, **38 hallazgos**, cobertura **91.7 %** y **SSRF
entró**. Quedaba NoSQL: la sonda de operador sobre la reseña propia
fue denegada antes de ejecutar por el validador («metacarácter de
shell no permitido en argv»), y el resumen del diagnóstico decía que
no se resolvió el `_id`, aunque la sonda sí se había construido con
el `_id` propio resuelto.

## Causa

El cuerpo JSON del PATCH llevaba el operador `$regex` anclado al
`_id` propio y un mensaje con el marcador XSS entre ángulos. El
validador rechazaba `<`/`>` en cualquier cuerpo, sin distinguir el
operador NoSQL acotado de un metacarácter de shell.

## Arreglo

- El validador del ejecutor acepta `$` solo dentro de un cuerpo curl
  JSON válido y solo como operador NoSQL acotado: `$regex` con
  patrón anclado `^...$` de caracteres seguros, o
  `$ne`/`$gt`/`$gte`/`$lt`/`$lte` con escalar seguro.
- Siguen rechazados `$(...)`, backticks, `;`, `|`, `>`, saltos de
  línea, operadores sin anclar (`.*`), `$where`, `$` en texto libre,
  `$` fuera del cuerpo y shell libre. Sin shell: el argv nunca se
  interpreta.
- El mensaje del PATCH NoSQL ya no lleva el marcador XSS entre
  ángulos; es texto plano de laboratorio.
- El diagnóstico de sondas refleja la denegación real: si la sonda de
  operador fue denegada, `motivo_no_disparo` lo dice con su motivo,
  sin afirmar que faltó el `_id`.
- La web SaaS no se tocó.

## Corrida de medición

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

Sustituir `<id>` por el que devuelva `encargo crear`. El cierre NoSQL
aún no está medido; lo dirá esta corrida contra el 91.2 de ARTEX.
