# Fase W3 — pulido visual del panel

Solo presentación (`optimus/web.py`): CSS adicional y ajustes mínimos de render.
No cambia rutas, acciones, contrato, puerta, corrida, benchmark ni evidencia.
Seguridad sin cambios: solo 127.0.0.1, token, cookie HttpOnly SameSite=Strict,
CSRF, CSP y `X-Frame-Options: DENY`.

## Qué cambió

- **Cabecera de página** en todas las vistas: título grande y una línea que
  explica para qué sirve la página (ES/EN). La barra superior muestra una miga
  `Sección / Página`.
- **Barra superior**: buscador con el atajo `Ctrl K` integrado, selector de tema
  compacto, selects con flecha propia.
- **Barra lateral** (sigue fija, sin flotar): indicador azul en la sección activa
  y contadores en píldora.
- **Tarjetas y KPI**: espaciado uniforme (`--esp`), bordes y elevación suaves al
  pasar el cursor; una KPI sola ya no ocupa todo el ancho.
- **Tablas**: encabezados en versalitas, números tabulares, insignias, código y
  chips sin cortes a mitad de palabra; aprobaciones pendientes marcadas con borde
  ámbar y botones Aprobar/Denegar en una sola fila.
- **Estados vacíos** con icono, título y texto explicativo, y filas vacías
  centradas en las tablas.
- **Paginación** en una sola línea, con «Por página» a la derecha.
- **Pestañas del encargo** como control segmentado, con transición suave.
- **Formularios**: botón de archivo estilizado, botón Filtrar alineado con los
  campos, realce al pasar el cursor.
- **Responsive**: KPI en dos columnas en teléfono, sin desborde horizontal en
  ninguna ruta a 390 px.
- Respeta `prefers-reduced-motion`.

## Medición (servidor local, 16 encargos, 274 hallazgos, mediana de 6)

| Ruta | Antes | Después | gzip después |
| --- | --- | --- | --- |
| `/` | 7.6 ms | 7.9 ms | 24.0 KiB |
| `/encargos` | 5.3 ms | 5.1 ms | 21.1 KiB |
| `/aprobaciones` | 3.4 ms | 3.7 ms | 20.3 KiB |
| `/hallazgos` | 6.3 ms | 7.0 ms | 25.5 KiB |
| `/activos` | 7.5 ms | 7.8 ms | 45.9 KiB |
| `/encargo/1` | 12.6 ms | 11.7 ms | 50.1 KiB |

Las diferencias están dentro del ruido. El CSS añade unos 2.5 KiB comprimidos por
página.
