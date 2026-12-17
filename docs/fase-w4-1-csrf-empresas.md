# Fase W4.1 — CSRF de empresas

Sobre W4 (`d7f5d7c`). Versión **0.16.1**.

## Fallo reportado

Al crear una empresa desde Ajustes, el panel respondía una página de
texto pelado con `CSRF` (HTTP 403) y no creaba nada.

## Causa raíz

Los seis formularios nuevos de W4 insertaban `{app.csrf}` en el campo
oculto, es decir, la representación del método enlazado
(`<bound method AplicacionWeb.csrf ...>`), en vez de `{app.csrf()}`,
el valor hexadecimal válido. Afectaba a:

- selector de empresa (`/empresas/activar`),
- crear empresa (`/empresas/crear`),
- renombrar (`/empresas/<id>/renombrar`),
- archivar/desarchivar (`/empresas/<id>/archivar`),
- reset por empresa (`/empresas/<id>/reset`),
- reset global (`/empresas/reset-global`).

Con autenticación por cookie —el uso normal en el navegador— la
validación CSRF rechazaba correctamente ese valor inválido. Las
pruebas W4 no lo vieron porque inyectaban `app.csrf()` directamente
en vez de extraer el formulario servido y enviarlo tal cual.

## Corrección

- Los seis formularios usan `{app.csrf()}`.
- Auditoría de todos los formularios POST renderizados: empresas,
  crear encargo, aprobaciones (aprobar/denegar/solicitar), modelos
  (perfil/cadena/probar) y detalle de encargo (informe, reanudar,
  detener, corrida, presupuesto). Todos llevan el valor CSRF válido.
  El formulario de login queda fuera por diseño: es el que crea la
  sesión y exige el token de consola.
- Un CSRF inválido o caducado sigue recibiendo **403** y no muta
  nada, pero ahora con página amable bilingüe («La sesión del
  formulario caducó») con enlace para volver/recargar la página
  anterior y enlace al resumen, en vez de texto pelado.
- Tras reiniciar el panel, la cookie y el formulario del proceso
  anterior no pasan (token nuevo); al entrar de nuevo, el formulario
  recién servido funciona. La validación CSRF no se debilitó:
  cookie HttpOnly/SameSite=Strict, comparación en tiempo constante y
  solo loopback siguen intactos.

## Pruebas

`tests/test_fase_w4_1.py` (5 pruebas), todas por HTTP real en
loopback y solo con cookie de sesión tras login real:

- crear empresa desde Ajustes extrayendo el formulario servido y
  enviándolo tal cual (303, empresa creada y activa, cookie segura);
- auditoría de todos los POST renderizados en Resumen, Encargos,
  Aprobaciones, Modelos, Ajustes y detalle: CSRF válido en cada uno
  y ninguna representación de método en el HTML;
- selector, renombrar y archivar con los formularios reales;
- CSRF inválido: 403 HTML amable con volver/recargar y sin mutación;
- reinicio: cookie/formulario viejos rechazados sin mutar; tras
  login nuevo, el formulario servido crea la empresa.

Suite completa: **364 pruebas OK**.

## Uso en el VPS

Actualizar como siempre con `optimus-abrir`, entrar con el token
nuevo y crear la empresa desde Ajustes. Si una pestaña quedó abierta
de antes del reinicio, recargarla primero.
