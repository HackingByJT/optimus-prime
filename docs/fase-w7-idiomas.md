# Fase W7 — Más idiomas en el panel web

Pedido de Enmanuel (2026-12-17): ampliar los idiomas de la interfaz,
incluido chino simplificado.

## Qué cambia

- **Idiomas del panel:** español (predeterminado), inglés, **chino
  simplificado (zh-CN)**, portugués de Brasil (pt-BR), francés (fr) y
  alemán (de).
- **Paridad completa:** cada idioma tiene exactamente las mismas claves
  que el español, con los mismos marcadores (`{n}`, `{total}`, …). Lo
  comprueba `tests/test_fase_w7.py`.
- **Selector de idioma** en la cabecera (desplegable con el nombre
  nativo de cada idioma) y en la pantalla de acceso. Es un formulario
  GET normal: funciona sin JavaScript (botón en `<noscript>`); con JS
  cambia al elegir. En Ajustes → Idioma están todos como enlaces.
- **Severidades traducidas** en insignias, chips, barra de severidad,
  donuts, leyenda y filtros del grafo. El valor guardado (`critica`,
  `alta`, …) no cambia: clases CSS, filtros y URLs siguen igual.
- **Paginación** con orden natural por idioma ("第 1 / 2 页",
  "Seite 1 von 2", …).
- Rótulos que estaban fijos en español (Iteraciones, Concurrencia,
  Distribuidor, Objetivo, Puertos, Fase, Tarea, Contrato JSON) pasan a
  claves traducidas.
- Fuentes CJK del sistema añadidas a la pila tipográfica (PingFang SC,
  Microsoft YaHei, Noto Sans CJK SC). Sin fuentes remotas.

## Cómo cambiar de idioma

- Desplegable de la cabecera (escritorio) o de la pantalla de acceso.
- Ajustes → Idioma (también en teléfono).
- Directamente: `?lang=zh-CN`, `?lang=pt-BR`, `?lang=fr`, `?lang=de`,
  `?lang=en`, `?lang=es`. Se recuerda en la cookie `optimus_lang`
  (`SameSite=Strict`). Un código desconocido cae a español.

## Archivos

- `optimus/web_idiomas.py`: traducciones nuevas y registro en
  `_TEXTOS`.
- `optimus/web.py`: selector, severidades, paginación, rótulos y CSS.
- `tests/test_fase_w7.py`: paridad, marcadores, selector, cookie y las
  rutas principales en los seis idiomas.

## Límites

- Solo la interfaz web. La CLI (`optimus/i18n.py`) y los informes
  siguen en ES/EN.
- Los datos guardados (títulos de hallazgos, nombres de encargos,
  eventos) se muestran tal como se registraron.
- En teléfono el desplegable de la cabecera se oculta por espacio; el
  idioma se cambia en Ajustes o en la pantalla de acceso.

## Seguridad y rendimiento

Sin cambios en rutas, métodos, formularios, CSRF, cookies de sesión,
token, CSP ni escucha en 127.0.0.1. Sin recursos externos. Velocidad
igual dentro del ruido; unos 0,4 KiB más por página comprimida.
