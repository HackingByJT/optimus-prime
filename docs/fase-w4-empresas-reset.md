# Fase W4 — Empresas y reset seguro

Sobre `22fda18` (docs de confirmación S1). Versión **0.16.0**.
Petición del operador tras usar el panel en tema claro:

1. Dividir los trabajos por empresas y poder dejar el panel en cero.
2. El icono sol/luna de cambio de tema no se veía en tema claro.

## Empresas

- Tabla `empresas` y `encargos.empresa_id`. Al abrir una base anterior,
  la migración crea la empresa **Laboratorio** (id 1) y le asigna todos
  los encargos existentes, sin tocar hallazgos, eventos ni evidencia.
- Selector de empresa visible en la barra superior y empresa activa en
  el menú lateral. La activa se guarda en el servidor (operador único) y
  en cookie `optimus_empresa` HttpOnly + SameSite=Strict.
- En **Ajustes → Empresas**: crear, renombrar, archivar/desarchivar y
  reset por empresa o global. Crear una empresa la deja activa.
- Crear un encargo lo asigna a la empresa activa. En CLI:
  `encargo crear contrato.json --empresa "Cliente Uno"` (id o nombre).

### Aislamiento

Todo el panel filtra por la empresa activa: Resumen, Encargos,
Aprobaciones, Hallazgos, Activos/Grafo, Benchmark, uso en Modelos,
Evidencia (conteo), WiFi, Máquina/PC, Red interna/AD, búsqueda Ctrl+K,
`/api/estado`, `/api/grafo`, `/api/actividad`, `/api/buscar` y SSE.
El detalle y las acciones POST de un encargo de otra empresa responden
**404**, igual que una aprobación ajena. Las cachés del panel incluyen
la empresa en la clave.

El benchmark ya no usa el JSON global `optimus-resultado.json` (no
lleva empresa): la última corrida se deriva del último encargo con
hallazgos de la empresa activa. Sin encargos con hallazgos, «sin
datos», aunque otra empresa tenga corridas.

## Dejar el panel en cero

Tres caminos, de menos a más destructivo:

1. **Crear una empresa nueva** y trabajar ahí: panel en cero al
   instante, sin tocar lo anterior.
2. **Archivar** la empresa actual: desaparece del selector, el panel
   pasa a otra empresa activa y los datos quedan intactos para
   desarchivar cuando haga falta.
3. **Reset seguro** (por empresa o global), con respaldo previo.

### Reset seguro

Antes de borrar nada se crea y verifica un respaldo en la carpeta
`respaldos/` junto a la base de datos:

- JSON exportado (filtrado a la empresa, o global), releído y validado.
- Copia SQLite completa con la API de backup e `integrity_check` OK.
- Copia de la evidencia JSONL con SHA-256 idéntico al original.
- Manifiesto con SHA-256 de cada archivo.

Si el respaldo falla, el reset no continúa. La confirmación exige
escribir el **nombre exacto** de la empresa, o `RESET` para el global,
y el formulario lleva CSRF como el resto del panel. Con corridas en
curso en los encargos afectados, el reset se rechaza hasta detenerlas.

- Reset por empresa: borra sus encargos y datos hijos; la empresa
  queda vacía (panel en cero) y las demás no se tocan.
- Reset global: borra todo y deja solo **Laboratorio** vacía.
- Evidencia: tras el respaldo se quitan los registros de los encargos
  borrados y la cadena retenida se reencadena SHA-256, actualizando
  `eventos.hash_evidencia`; la verificación sigue en verde. Los
  registros sin encargo (sistema) se conservan.

## CLI

```bash
python3 -m optimus empresas listar
python3 -m optimus empresas crear "Cliente Uno"
python3 -m optimus empresas renombrar 2 "Cliente Renombrado"
python3 -m optimus empresas archivar 2
python3 -m optimus empresas archivar 2 --desarchivar
python3 -m optimus empresas reset 2 --confirmacion "Cliente Uno"
python3 -m optimus empresas reset --global --confirmacion RESET
```

Alias en inglés: `companies list/create/rename/archive/reset`,
`--confirmation`, `--backup`, `--unarchive`. Opciones `--db`,
`--evidencia` y `--respaldo` como en el resto de la CLI.

## Icono sol/luna en tema claro

Causa raíz: CSS y JS se contradecían. El CSS ocultaba siempre el sol
salvo en `html.oscuro`, y el JS en claro mostraba el sol y ocultaba la
luna; resultado: en claro ambos iconos quedaban invisibles.

Arreglo: una sola fuente de verdad (`hidden` desde JS, con
`[hidden]{display:none!important}`), luna visible en claro y sol en
temas oscuros, color `var(--texto)` con fondo/borde de contraste,
hover y `focus-visible` visibles en los 5 temas (claro, oscuro,
medianoche, esmeralda, contraste alto), con `aria-label`, `title` y
`aria-pressed`. El diseño W3 y la velocidad W2.1 se conservan.

## Pruebas

`tests/test_fase_w4.py` (10 pruebas): migración desde base pre-W4,
CRUD/duplicados/archivar, asignación a empresa activa, aislamiento en
páginas/API/búsqueda/SSE y 404 fuera de empresa, cookie segura,
archivar sin destruir, reset con confirmación y respaldo verificable
(JSON/SQLite/evidencia/manifiesto) antes de borrar, reset global,
icono/temas/paridad ES-EN y CLI empresas/reset. La regresión W2.1 de
caché de evidencia se ajustó a la semántica nueva (conteo por empresa).

Suite completa: **359 pruebas OK**.

## Uso en el VPS

Actualizar como siempre con `optimus-abrir`: la migración a Laboratorio
es automática al abrir el panel y los 17 encargos quedan en
Laboratorio. Para un cliente nuevo, crear su empresa en Ajustes (queda
activa) o elegirla en el selector superior antes de crear el encargo.
