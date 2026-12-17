# Fase W6 — Diseño S+ del panel web

Solo presentación, sobre `689adaf` (AD-Lab.5). AD-Lab.4 y .5 no tocaron `web.py`. No cambia rutas, métodos,
campos, formularios, CSRF, cookies, token, SSE, contratos, puerta,
sandbox, modelos, presupuesto, evidencia, empresas ni el aislamiento
entre empresas. Todo el trabajo está en `optimus/web.py`, más las
pruebas de `tests/test_fase_w6.py`.

## 1. Auditoría del estado anterior

| Pantalla | Problema concreto |
| --- | --- |
| Acceso | Robot pequeño en un panel oscuro y formulario en otro panel claro: no formaban una sola escena. El robot se veía cuadrado y el botón de entrar no tenía estado de carga. |
| Cabecera | Siete controles juntos: empresa, buscador, estado, idioma, selector de tema, botón de tema y avatar decorativo. En el teléfono ocupaba tres filas. |
| Resumen | Cinco tarjetas KPI idénticas, sin una lectura ejecutiva del riesgo ni de los próximos pasos. El aviso legal usaba un emoji. |
| Hallazgos | La lista de detalle repetía el título "Hallazgos" y el detalle era texto corrido, no un informe. |
| Encargo | "Denegaciones" vacías mostraban una viñeta suelta con "sin datos". |
| Ajustes | La tabla de empresas mezclaba renombrar, archivar y reset destructivo en la misma celda. En el teléfono quedaba recortada. |
| General | Emojis como iconos de aviso. Texto secundario en algunos casos por debajo de 4.5:1. El botón verde con texto blanco no llegaba al contraste mínimo. |

## 2. Sistema de diseño

- **Color:** neutros fríos tipo acero en claro (`--fondo #f5f6f8`, `--texto #0c111b`, `--suave #556070`) y en oscuro (`#08090c` / `#eceff4` / `#9aa3b2`). Hay dos acentos de identidad: `--marca` (rojo del núcleo, solo en la marca y en el riesgo) y `--energia` (azul, para la navegación activa y los datos). `--foco` es el anillo de foco. Los temas Medianoche, Esmeralda y Contraste alto redefinen sus acentos.
- **Tipografía:** fuente del sistema (Geist si está instalada, sin descargas). Escala `--t-xs .75rem`, `--t-sm .8125rem`, `--t-base .875rem`, `--t-md 1rem`, `--t-xl 1.625rem`. Los rótulos de sección van en versalitas de 11 px con tracking. Las cifras usan números tabulares.
- **Espaciado:** rejilla de 4 px (`--e1` … `--e8`). Las tarjetas y las rejillas usan 1.25 rem entre sí.
- **Radios:** 6 / 10 / 14 px (`--r-s`, `--r-m`, `--radio`).
- **Sombras:** `--sombra`, `--sombra2` (tarjetas) y `--sombra3` (capas flotantes), más un brillo interior sutil (`--brillo`).
- **Iconos:** SVG propios de trazo de 1.8, sin emojis. Se añadieron empresa, alerta, info, check, flecha, candado, ojo, cadena y selector.
- **Movimiento:** `--dur .18s` con curva `cubic-bezier(.2,.7,.3,1)`. Solo se animan `opacity` y `transform`. Con `prefers-reduced-motion` todo queda quieto.

## 3. Qué cambió

- **Acceso:** una sola escena oscura con retícula, suelo en perspectiva y halos.
  - El robot original es más grande (hasta 460 px) y tiene 29 piezas que se ensamblan de abajo arriba en unos 1.6 s. Luego se encienden el núcleo y el visor y pasa un escaneo una sola vez. Después solo late el núcleo y giran despacio dos guías del halo.
  - El formulario es una tarjeta de vidrio con marca, titular, botón para mostrar u ocultar el token, botón principal con estado "Verificando…", error amable con ayuda y tres señales de confianza reales (solo 127.0.0.1, sesión HttpOnly, evidencia encadenada).
  - "Saltar animación" se conserva.
- **Estructura:**
  - La barra lateral lleva la marca, la tarjeta "Empresa activa" con el selector, una navegación con indicador azul y contadores, y un pie con "Solo uso autorizado", la versión, el estado y la dirección de escucha.
  - La cabecera queda en una sola fila: miga de pan, buscador con Ctrl K, estado, idioma, tema y botón sol/luna.
  - En tableta y teléfono aparecen un botón de búsqueda (abre Ctrl K) y una ficha con la empresa activa que abre el menú.
  - Se añadió un enlace "Saltar al contenido".
- **Resumen:** nuevo bloque "Postura de riesgo".
  - Nivel (Crítico, Alto, Moderado, Bajo o Sin hallazgos) con icono y texto, para no depender solo del color.
  - Barra segmentada por severidad con conteos.
  - Cobertura de tareas.
  - Próximos pasos enlazados, calculados del estado real: aprobaciones pendientes, críticos, altos, evidencia rota, encargos sin tope o primer encargo.
- **Hallazgos:** cada detalle es un informe con:
  - ficha (encargo, destino, CWE, clase, prioridad y estado);
  - descripción e impacto, y evidencia;
  - "Cómo se ataca" (en rojo) y "Cómo se corrige" (en verde) lado a lado;
  - paquete de defensa con la detección sugerida.

  Un enlace de la tabla abre el informe correspondiente.
- **Ajustes:**
  - Cada empresa es una fila propia, con la activa marcada.
  - El reset por empresa queda dentro de una "zona de peligro" plegable.
  - El reset global va en un bloque rojo separado.
  - Las muestras de tema están actualizadas.
- **Grafo:** los filtros son fichas que se pueden activar y desactivar. Los ocho diseños, el zoom, el arrastre, el detalle, la pausa y la recarga en vivo no cambian.
- **Global:**
  - Las tablas tienen encabezados en versalitas y números tabulares.
  - Los avisos llevan icono SVG.
  - Los estados vacíos tienen diseño propio.
  - Los botones muestran un estado de carga al enviar un formulario POST.
  - Los toasts y la paleta Ctrl K entran con una animación breve.
  - Las páginas aparecen con un fundido de 0.2 s.
  - El contraste de los botones de peligro y de éxito sube a 4.5:1 o más.

## 4. Verificación

- La suite completa pasa: **398 pruebas**, más 10 subpruebas. Son 8 más que las 390 de AD-Lab.5, en `tests/test_fase_w6.py`.
- Lo revisé en Chromium a 1440×900 en claro y oscuro, y a 390×844 en teléfono, en las 12 rutas principales. No hay desborde horizontal ni errores de JavaScript. Los temas Medianoche, Esmeralda y Contraste alto los revisé en Resumen, Hallazgos y Aprobaciones.
- Recorrido manual:
  - **Acceso:** el foco inicial cae en el token. Mostrar token funciona. Con token incorrecto aparece el error con `aria-invalid`; con el correcto se entra, y la cookie es HttpOnly y SameSite=Strict. El token no aparece en el HTML.
  - **Tema:** el tema elegido se mantiene al navegar.
  - **Teclado:** el primer Tab lleva a "Saltar al contenido".
  - **Búsqueda:** Ctrl K devuelve resultados, y en el teléfono también abre desde su botón.
  - **Empresas:** crear una empresa desde Ajustes no da error de CSRF. Al cambiarla desde la barra lateral, el Resumen queda vacío y se ve bien.
  - **Menú del teléfono:** abre.
- **Grafo** (encargo con 76 nodos y 116 aristas visibles): los ocho diseños van a unos 60 fps. Zoom, arrastre, detalle con camino iluminado, diseño recordado al recargar y pausa funcionan.
- **Velocidad:** mediana de 9 peticiones con gzip, frente a `97a62a6`, con el mismo `web.py` de base que AD-Lab.5, y los mismos datos. Todas las rutas quedan entre +0.1 y +0.7 ms, dentro del ruido; por ejemplo, `/` pasa de 4.1 a 4.8 ms y `/encargo/7` de 10.9 a 11.2 ms. Cada página pesa unos 5–6 KiB más comprimida por la hoja de estilos W6.

## 5. Límites honestos

- No hay una revisión con lector de pantalla real (VoiceOver o NVDA). La auditoría de accesibilidad se hizo con estructura, foco, contraste y teclado.
- La gráfica "Actividad (14 días)" y el donut de Hallazgos siguen igual en su forma. La barra segmentada nueva solo está en la postura del Resumen.
- El CSS W6 es una capa que se superpone a las de W1–W5. No se eliminaron las reglas antiguas para no romper las pruebas de regresión que las comprueban.
