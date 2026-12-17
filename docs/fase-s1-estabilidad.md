# Fase S1 — Prueba de estabilidad completa

Sobre `af2c9db` (Fase 12). Auditoría E2E reproducible con datos
sintéticos y corrección de los fallos reales que destapó. No se
inventó ninguna corrida real: la corrida contra Juice Shop sigue
siendo del operador en su VPS, con su clave y su sandbox.

## Comando nuevo: `optimus diagnostico`

```bash
python3 -m optimus diagnostico
python3 -m optimus diagnostico --rapido
python3 -m optimus diagnostico --json diagnostico.json --informe diagnostico.md
python3 -m optimus diagnostico --db estado.db --evidencia evidencia.jsonl
python3 -m optimus --lang en diagnostic --quick
```

Corre solo en un directorio temporal con un modelo falso local:
cero red, cero gasto, cero sandbox, y no modifica el estado del
operador. Con `--db`/`--evidencia` además verifica el estado
existente en solo lectura (integridad SQLite y cadena SHA-256).
Devuelve código 0 solo si las 10 comprobaciones pasan:

1. Entorno y manifiesto del benchmark.
2. Instalación limpia simulada (proceso nuevo, cwd ajeno al repo) y
   CLI en español e inglés.
3. Encargo → presupuesto → aprobación de un solo uso → parada
   global → reanudación → corrida simulada con distribuidor →
   informe, JSON, evidencia, grafo y benchmark.
4. Concurrencia: 8 hilos con instancias SQLite separadas escribiendo
   eventos y evidencia; la cadena sigue íntegra.
5. Datos grandes: 16 encargos, 321 hallazgos y miles de eventos.
6. Panel: 17 rutas (incluidas `/aprobaciones`, `/modelos` y
   `/red-ad`), idiomas ES/EN, cinco temas, Ctrl+K, SSE con cursor,
   401 sin token y 403 con cookie sin CSRF; perfiles LLM con clave
   solo en memoria. Tiempos por ruta medidos (mediana de 3).
7. MCP: handshake, herramientas y denegación fuera de alcance.
8. Fixtures sintéticos móvil (APK), escritorio (ELF), host, WiFi y
   red interna/AD.
9. Persistencia tras reinicio: encargos, hallazgos y presupuesto se
   conservan; `PRAGMA integrity_check` en verde.
10. Estado existente en solo lectura, si se pide.

## Fallos reales corregidos

- **Secretos persistidos sin redactar.** Un hallazgo (manual o del
  modelo) con `Authorization: Bearer sk-…` o `password=…` en la
  descripción/evidencia llegaba tal cual a SQLite, al informe y al
  JSON de la corrida. Ahora `Estado` redacta al persistir hallazgos,
  eventos, tareas, resultados y aprobaciones, y el redactor también
  caza claves sueltas estilo `sk-…` y etiquetas en español
  (`contraseña=`, `clave=`).
- **Presupuesto NaN/infinito aceptado.** `fijar_presupuesto` con
  `nan` guardaba NULL (sin tope) y con `inf` un tope infinito: el
  tope duro de gasto quedaba anulado desde la web o la CLI. Ahora el
  tope debe ser finito, mayor que cero y no mayor que US$1,000,000.
- **Manifiesto del benchmark dependiente del cwd.** Fuera del repo
  (instalado o lanzado desde otra carpeta) `cargar_manifiesto()`
  fallaba y el panel degradaba el benchmark a «sin datos». El
  manifiesto viaja ahora también dentro del paquete
  (`optimus/manifiesto-juice-shop.json`, igualdad con el del repo
  probada) y se resuelve desde ahí.
- **Versión de empaquetado desincronizada.** `pyproject.toml` decía
  0.1.0 con el paquete en 0.15.x. Ahora la versión es dinámica desde
  `optimus.__version__` y el manifiesto va como package-data.

## Resultados medidos (esta máquina)

- Suite completa: ver README (conteo actualizado tras la fase).
- `optimus diagnostico`: 10/10 en verde en ~4.7 s.
- Panel con datos grandes (mediana de 3): `/` ~11-13 ms,
  `/encargo/1` ~12-17 ms, `/hallazgos` ~6-9 ms, `/api/estado`
  ~9 ms, resto de rutas 2-7 ms. Sin regresión frente a W2.1/W3.

## Confirmación medida en el VPS real (2026-12-17)

- `optimus diagnostico --db estado.db --evidencia evidencia.jsonl`:
  **10/10 en verde** en el VPS real del operador, incluida la
  verificación en solo lectura de su base de 16 encargos y de su
  cadena de evidencia, ambas íntegras.
- Corrida de confirmación 17 contra Juice Shop (concurrencia 2,
  3 iteraciones, tope US$0.50): índice **94.2**, 36 hallazgos
  (7 críticos, 15 altos, 11 medios y 3 bajos), cobertura de clases
  100 %, evidencia 36/36 (100 %), costo US$0.0218 y duración
  2.308 minutos. Supera el 93.4 de la corrida 16 y la línea base
  ARTEX de 91.2.

## Límites honestos

- El diagnóstico en sí no ejecuta corrida real ni sandbox; la
  corrida 17 de arriba la midió el operador en su VPS con su clave
  y su laboratorio.
- No prueba un AD real ni hardware WiFi: fixtures sintéticos.
- El lanzador `optimus-abrir` se valida por su suite (L1.2) y por la
  instalación limpia simulada; su actualización/reinicio real se
  confirma en el VPS con la checklist de abajo.

## Checklist VPS para el operador

```bash
optimus-abrir
cd /opt/optimus-prime
python3 -m optimus diagnostico --db estado.db --evidencia evidencia.jsonl
```

1. `optimus-abrir` actualiza sin bloquear y el panel abre en
   `http://localhost:8790` con token nuevo (sin fotografiarlo).
2. El diagnóstico da 10/10 en verde, incluida tu DB y tu evidencia
   reales en solo lectura. ✅ Medido el 2026-12-17.
3. En el panel: tema quieto al navegar, Resumen/Hallazgos/Activos
   rápidos, sección Red interna/AD visible.
4. Corrida real Juice Shop (concurrencia 2) y benchmark: el índice
   se compara contra el 93.4 de la corrida 16. ✅ Corrida 17 medida
   el 2026-12-17: índice 94.2.
5. Al quedar estable: rotar la clave DeepSeek, como se acordó.
