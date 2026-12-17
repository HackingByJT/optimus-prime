# Fase W9: asistente de nuevo encargo

En el panel, **Encargos → Nuevo encargo** deja de ser un formulario
largo y plano y pasa a ser un asistente guiado de cinco pasos. Es un
cambio de presentación: la lógica de la Fase W8 (plantillas por
empresa, configuración persistida, tiempo límite, cuenta de prueba
solo en memoria) no cambia.

## Auditoría de partida

- Las plantillas vivían en una tarjeta aparte, vacía en la mayoría de
  las empresas, con botones apilados.
- Quince campos seguidos, sin agrupar ni indicar el progreso.
- **Crear encargo** quedaba abajo a la izquierda y **Guardar
  plantilla** desalineado con su campo de nombre.
- En el teléfono había unos 3000 px de desplazamiento y el botón
  nativo de archivo rompía el estilo.

## Los cinco pasos

1. **Plantilla.** Tarjetas de las plantillas de la empresa activa con
   nombre, categoría, descripción corta, tope, modelo, concurrencia e
   iteraciones. **Aplicar** rellena el asistente y salta a Datos con
   un aviso «Plantilla aplicada». **Gestionar** muestra el botón de
   eliminar, que abre un diálogo de confirmación; el borrado sigue
   exigiendo CSRF y `confirmar=1`. Sin plantillas se muestra un estado
   vacío con una llamada a la acción. Se mantienen el selector rápido
   `sel-plantilla` y la opción de empezar en blanco.
2. **Datos.** Nombre, categoría con chips (web, API, red interna, AD,
   móvil, que también aceptan texto libre), descripción y
   objetivo/meta con contador de caracteres y una nota de por qué
   importan para la planificación.
3. **Contrato.** Pegar el JSON o soltar/elegir un archivo `.json`.
   Validación en vivo con errores claros por campo (falta un campo,
   tipo o puerto no válido, fecha sin zona horaria, ventana invertida,
   acciones solapadas, ritmo no válido) y un resumen del alcance:
   objetivos y puertos, autorización, ventana, ritmo y acciones. El
   botón «Formatear JSON» ordena el texto. El servidor sigue siendo
   quien valida de verdad al crear o guardar.
4. **Configuración.** Tope en USD con una estimación de tokens según
   el modelo; modelos eco/pro/local en tarjetas con su precio real
   tomado de `optimus.modelos.PERFILES`; concurrencia e iteraciones
   con botones −/+. Opciones avanzadas plegables: tiempo límite, modo
   equilibrado/meta/cobertura, cobertura de activos y cuenta de prueba
   opcional.
5. **Revisión.** Resumen completo por bloques con enlaces «Editar» a
   cada paso, y «Guardar como plantilla» con su nombre y botón en la
   misma línea. La contraseña de la cuenta de prueba nunca se muestra:
   aparece «Definida · solo en memoria».

## Navegación y acciones

- Índice de pasos lateral (horizontal en tableta y teléfono) con
  estado listo/con error, barra de progreso y salto directo a
  cualquier paso sin perder lo escrito.
- **Anterior / Siguiente** y Enter avanzan de paso validando el paso
  actual; los mensajes aparecen junto al campo (`aria-describedby`,
  `aria-invalid`).
- Barra de acciones fija abajo: Anterior, estado, **Guardar plantilla**
  (secundario) y **Crear encargo** (primario). Crear valida todos los
  pasos y lleva al primero con error.
- Indicadores de carga al guardar, crear y aplicar; avisos (toast) al
  aplicar o guardar.

## Accesibilidad y diseño adaptable

- Objetivos táctiles de 44 px en pantallas táctiles, foco visible,
  navegación completa con teclado y diálogo nativo `<dialog>`.
- `prefers-reduced-motion` desactiva las transiciones.
- Probado en 1440, 1180, 900, 640, 480 y 390 px, en los cinco temas y
  en los seis idiomas, sin desbordes horizontales.
- **Sin JavaScript** se ven los cinco pasos seguidos y crear o guardar
  plantilla funciona igual que antes.

## Seguridad y rendimiento

- Mismas rutas, métodos, nombres de campo y formularios; CSRF,
  cookies, CSP, SSE, empresas y escucha solo en 127.0.0.1 sin
  cambios. Solo biblioteca estándar y sin recursos externos.
- El JavaScript del asistente no usa `innerHTML`; los textos viajan en
  un bloque JSON con `</` escapado.
- El CSS y el JS del asistente solo se envían en `/encargos`. Esa
  página pesa unos 17 KiB más comprimida y tarda unos 0,8 ms más; el
  resto de rutas no cambia.

## Pruebas

`tests/test_fase_w9_asistente.py`: estructura de cinco pasos y barra,
campos W8 conservados, precios reales, escape del bloque JSON,
tarjetas, aplicar y eliminar con CSRF fuera del formulario principal,
contraseña nunca renderizada ni guardada, render en seis idiomas,
paridad de textos y ausencia de `innerHTML`.
