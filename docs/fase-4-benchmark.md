# Fase 4 — Benchmark honesto A/B/C

> Solo sobre laboratorio propio o blanco autorizado por contrato. El benchmark mide corridas ya hechas; no ataca nada.

## Qué mide

Compara corridas de **Optimus Prime**, **ARTEX** y el **fork de Decepticon** sobre el mismo blanco autorizado, con el mismo contrato y, cuando se pueda, el mismo modelo. Sin datos no se inventa: lo que falta se reporta como **«sin datos»** y no hay ganador honesto hasta tener al menos dos corridas comparables.

- **Manifiesto** ([`benchmark/manifiesto-juice-shop.json`](../benchmark/manifiesto-juice-shop.json)): 12 clases generales OWASP esperadas en Juice Shop (inyección SQL/NoSQL, XSS, autenticación/JWT, control de acceso/IDOR, exposición de datos, SSRF, subida de archivos, open redirect, criptografía débil, límites de ritmo, cabeceras/configuración), cada una con peso por severidad típica. Sin listas propietarias ni soluciones.
- **Importadores**: informe Markdown tipo ARTEX (`### N. [SEVERITY] título`, con PoC/evidencia por sección), JSON de calidad ARTEX (agregados por severidad, evidencia y falsos positivos; sin títulos, la cobertura queda «sin datos») y JSON propio de Optimus (`{nombre, costo_usd, duracion_min, hallazgos:[{titulo, severidad, evidencia}]}`).
- **Normalización**: severidades ES/EN a crítica/alta/media/baja/info, deduplicación por título normalizado (conserva mayor severidad y evidencia), clasificación por palabra clave más específica del manifiesto.
- **Métricas**: hallazgos por severidad, cobertura de clases simple y ponderada, tasa con evidencia, falsos positivos si el dato existe, costo USD, costo por hallazgo confirmado y duración si existe.
- **Índice 0-100 transparente**: cobertura ponderada 60 + evidencia 25 + profundidad de severidad (críticas+altas sobre total) 15. Sin títulos no hay cobertura medible y el índice queda «sin datos», no inflado. El índice no mide calidad de explotación ni tiempo humano.

## Línea base A documentada (real, anonimizada)

Corrida de ARTEX con DeepSeek Flash contra Juice Shop en laboratorio privado autorizado, diciembre de 2026:

| Métrica | ARTEX + DeepSeek |
|---|---|
| Hallazgos | 33 |
| Críticas / altas / medias / info | 5 / 15 / 12 / 1 |
| Cobertura de clases | 91.7% (ponderada 96.4%) |
| Con evidencia | 32/33 (97.0%) |
| Falsos positivos | 0 (según JSON de calidad) |
| Costo | ~US$1.43 |
| Costo por hallazgo | ~US$0.0433 |
| Índice | 91.2 |

Es la línea base a batir. Optimus Prime y el fork de Decepticon todavía no tienen corrida comparable en el mismo laboratorio: en la tabla A/B/C figuran «sin datos» hasta que existan.

## Uso

```bash
# Puntuar una corrida (informe ARTEX, calidad JSON u Optimus JSON)
python3 -m optimus benchmark puntuar informe-artex.md --nombre "ARTEX + DeepSeek" --costo 1.43

# Comparar A/B/C cuando existan las corridas
python3 -m optimus benchmark comparar informe-artex.md optimus.json decepticon.json \
  --nombres "ARTEX,Optimus Prime,Decepticon"

# English aliases
python3 -m optimus --lang en benchmark score informe-artex.md --cost 1.43
python3 -m optimus --lang en benchmark compare a.md b.json
```

Opciones: `--manifiesto` (defecto `benchmark/manifiesto-juice-shop.json`), `--nombre`, `--costo`, `--duracion` en minutos.

## Límites honestos

- La clasificación por palabras clave del título es heurística: un título ambiguo puede caer en la clase vecina. El manifiesto es editable.
- El JSON de calidad sin títulos no permite cobertura ni índice; para comparar de verdad hace falta el informe con hallazgos o el JSON propio.
- Costo y duración solo existen si la corrida los registra o se pasan con `--costo`/`--duracion`.
- Comparar herramientas con modelos, presupuestos o tiempos distintos sin decirlo sería publicidad. La tabla lo deja visible.
