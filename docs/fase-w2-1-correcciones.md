# Fase W2.1 — Correcciones del panel (tema, velocidad, layout)

Sobre W2 (`0192114`, v0.13.0). Reporte de Enmanuel con fotos:
al pulsar cualquier pestaña el panel alternaba Oscuro/Claro, la web
iba súper lenta entre pestañas, había fallos visuales y el menú
lateral flotaba. Versión **0.13.1**, **322 pruebas** en verde.

## Causa raíz del tema

El JS buscaba el botón con `querySelectorAll('[data-tema]')`, pero el
propio `<html>` lleva `data-tema="claro|oscuro|…"` (puesto antes de
pintar). El listener de alternar quedaba también en `<html>` y
cualquier clic —incluido navegar por las pestañas— burbujeaba hasta
ahí y alternaba el tema. Arreglo: el botón usa
`data-tema-alternar` y el selector es `button[data-tema-alternar]`,
con `preventDefault`/`stopPropagation`. El tema sigue en
`localStorage` (`op-tema`), se aplica antes de pintar, el selector de
la barra superior y el de Ajustes quedan sincronizados y el icono
sol/luna y `aria-pressed` reflejan el tema actual. Navegar o recargar
ya no cambia el tema.

## Menú lateral fijo

Era literalmente una tarjeta flotante: `position:sticky` con margen,
borde completo, radio y sombra. Ahora la disposición es una rejilla
`16rem minmax(0,1fr)` (mini: `4.25rem`), el lateral va pegado a la
izquierda con `top:0`, altura `100dvh`, sin margen ni radio exterior
y solo borde derecho; el contenido ocupa la segunda columna con
ancho estable y `min-width:0` (tablas con scroll propio, sin solape).
En móvil (≤1024 px) el lateral es un cajón fijo de altura completa
que entra/sale con la cubierta, sin flotar.

## Consistencia visual

- Donut de Hallazgos: el centro mostraba el tamaño de página (25) y
  la leyenda el total filtrado (269). Ahora el centro es el total
  filtrado, igual que leyenda y contador.
- Actividad por día: se agrega en SQL por ventana de 14 días UTC
  (antes cargaba los 1.763 eventos y contaba en Python); la escala
  de columnas usa máximo «bonito» (1/2/2,5/5×10ⁿ) y etiquetas
  enteras, sin decimales raros.
- Benchmark: las dos tarjetas «historial» ahora se distinguen
  (índice en barras / encargos en tabla); línea base ARTEX, última
  corrida, severidad/clase, cobertura, evidencia y costo intactos.
- Tarjetas/tablas/filtros: `min-width:0`, envoltura con scroll
  horizontal propio, texto que envuelve sin cortarse, etiquetas de
  barras con título completo y elipsis visible.

## Rendimiento

Causas: cada página sumaba hallazgos cargando los de cada encargo,
verificaba la cadena SHA-256 completa de evidencia, sincronizaba los
grafos de todos los encargos (reescribiendo nodos/aristas), calculaba
la defensa de los 269 hallazgos para mostrar 25, Activos renderizaba
los 16 grafos SVG completos, el detalle renderizaba todas las
pestañas con todo, la búsqueda Ctrl+K sincronizaba grafos y cargaba
todo, y el SSE cargaba todos los eventos cada 0,5 s por cliente.

Arreglos: agregados SQL con índices (conteos, hallazgos con JOIN y
LIMIT/OFFSET, eventos recientes y por cursor, actividad por día, uso
por encargo, nodos por encargo, objetivos WiFi); caché de KPI,
benchmark y evidencia invalidada por huella barata de SQLite
(conteos/máximos/actualizaciones) + stat del archivo de evidencia;
defensa perezosa solo para filas visibles; grafo sincronizado solo
cuando cambia la huella y Activos con un solo grafo (el encargo más
reciente, selector para cambiar); detalle acotado (50 hallazgos,
50 de tráfico, 20 eventos, enlace a ver todo); búsqueda SQL acotada
sin sincronizar; SSE por cursor con LIMIT; polling del feed pausado
fuera de vista y cada 8 s; gzip nivel 3 cuando el navegador lo
acepta (CSP/token/no-store intactos).

Medido en loopback, mediana de 3, semilla realista de 16 encargos,
269 hallazgos, 1.763 eventos y 781 nodos. Antes: sin gzip. Después:
con gzip, como viaja por el túnel SSH al navegador.

| Ruta | Antes | Después | Tamaño antes → después |
| --- | ---: | ---: | ---: |
| `/` | 305,4 ms | 10,9 ms | 81,3 → 21,5 KiB |
| `/encargos` | 52,9 ms | 6,0 ms | 76,5 → 18,4 KiB |
| `/aprobaciones` | 31,8 ms | 3,7 ms | 59,8 → 17,5 KiB |
| `/hallazgos` | 93,2 ms | 8,7 ms | 123,1 → 23,8 KiB |
| `/activos` | 124,1 ms | 10,9 ms | 1.689,6 → 38,9 KiB |
| `/benchmark` | 85,4 ms | 7,4 ms | 67,5 → 18,7 KiB |
| `/modelos` | 29,7 ms | 3,8 ms | 69,9 → 18,5 KiB |
| `/evidencia` | 138,9 ms | 6,0 ms | 78,0 → 19,2 KiB |
| `/wifi` | 88,2 ms | 4,3 ms | 58,3 → 17,2 KiB |
| `/host` | 90,0 ms | 3,9 ms | 59,1 → 17,3 KiB |
| `/ajustes` | 78,7 ms | 3,5 ms | 60,1 → 17,5 KiB |
| `/encargo/16` | 101,2 ms | 14,2 ms | 222,1 → 42,6 KiB |
| `/api/estado` | 239,2 ms | 8,6 ms | 52,8 → 2,8 KiB |
| `/api/buscar?q=sql` | 100,0 ms | 2,9 ms | 4,6 → 0,4 KiB |
| `/api/grafo?encargo=16` | 4,9 ms | 1,6 ms | 0,1 → 0,1 KiB |

Se conservan los cinco diseños del grafo, aprobaciones, perfiles
LLM, SSE, Ctrl+K y la seguridad localhost (solo 127.0.0.1, token,
cookie HttpOnly SameSite=Strict, CSRF, CSP). Regresiones en
`tests/test_fase_w2_1.py` (tema, lateral, donut, paginación, un solo
grafo, cursor SSE, búsqueda sin sincronizar, caché de evidencia,
gzip y rutas rápidas).
