# Fase W5 — nuevos diseños del grafo y pantalla de acceso

Sobre `989cc33` (W4.1, CSRF de empresas). Solo presentación e interacción
en `optimus/web.py`, más pruebas y documentación. No cambian contrato,
puerta, corrida, empresas, reset, benchmark, evidencia ni autenticación.

## Grafo: tres diseños más (ocho en total)

**Terminal hacker**, **Núcleo Prime** y **Mapa de ataque** se suman al
selector, junto a Flujo, Radial, Red viva, Árbol y Constelación. Se
cambian sin recargar, con transición animada. Detalle en
[grafo-disenos.md](grafo-disenos.md).

Se mantienen:

- filtros por tipo, severidad y relación;
- agrupación de endpoints;
- zoom con rueda o pinza, arrastre y pantalla completa;
- panel de detalle y camino iluminado;
- recarga en vivo sin perder diseño, zoom ni selección;
- pausa/reanudar y `prefers-reduced-motion`.

## Pantalla de acceso

- Un robot mecánico **original**, dibujado con SVG/CSS en el propio
  archivo (rojo, azul y plata del panel), se ensambla pieza a pieza.
  Después se enciende el núcleo de energía, se ilumina el visor y una
  línea de escaneo lo recorre. Al terminar aparece «Núcleo en línea · solo
  127.0.0.1». Todo dura unos 2,5 s y luego solo late el núcleo.
- El formulario se ve y se puede usar desde el primer instante: foco en
  el campo del token, Enter envía y la animación de entrada no oculta
  nada (solo un leve desplazamiento).
- El botón «Saltar animación» se convierte en «Ver animación» y la
  elección se recuerda en `localStorage` (`op-acceso-anim`). Con
  movimiento reducido no hay animación ni botón.
- Si el token es incorrecto, el error aparece con `role="alert"` y el
  campo queda marcado (`aria-invalid`). El robot ya se muestra armado,
  sin repetir el ensamblaje.
- En teléfono el arte queda como franja superior y el formulario cabe
  debajo, sin desplazamiento horizontal.
- El CSS del acceso solo se sirve en esa página.

No usa imágenes, fuentes ni recursos externos. No incluye personajes,
logotipos ni tipografía de terceros. El formulario, la ruta `/login`, el
token, la cookie HttpOnly SameSite=Strict y la CSP no cambian.

## Verificación

- Suite completa: 370 pruebas en verde, más 10 subpruebas.
- Chromium, escritorio y 390 px:
  - token incorrecto con Enter: error y foco en el campo;
  - token correcto: entra; la cookie es HttpOnly y SameSite=Strict, y el
    token no aparece en el HTML;
  - movimiento reducido: sin animación;
  - crear empresa desde Ajustes: sin error CSRF;
  - tema claro con icono visible, y el tema elegido se mantiene al navegar;
  - los ocho diseños, zoom, arrastre, detalle y pausa;
  - la animación se detiene fuera de vista;
  - sin errores de JavaScript.

## Medición

Datos de demostración con 6 encargos y un grafo de 151 nodos. Mediana de
9 peticiones con gzip.

| Ruta | 989cc33 | W5 |
| --- | --- | --- |
| `/` | 3.6 ms · 23.8 KiB | 3.6 ms · 25.1 KiB |
| `/hallazgos` | 3.4 ms · 23.2 KiB | 3.4 ms · 24.5 KiB |
| `/activos?encargo=6` | 11.8 ms · 62.1 KiB | 11.7 ms · 66.7 KiB |
| `/encargo/6` | 13.9 ms · 65.8 KiB | 14.4 ms · 70.3 KiB |
| `/ajustes` | 2.1 ms · 21.1 KiB | 2.0 ms · 22.4 KiB |

Los tiempos son iguales dentro del ruido. El tamaño crece unos 1,2 KiB por
página (CSS de los diseños) y unos 4,5 KiB en las páginas con grafo (motor
de los tres diseños nuevos).
