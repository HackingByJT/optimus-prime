# -*- coding: utf-8 -*-
"""Fase W21: informe del encargo como HTML autónomo e imprimible.

El cuerpo del informe se genera en Markdown (``Reporte.generar_informe``);
aquí se convierte a un documento HTML autocontenido, sin recursos externos
(CSS embebido, tipografía del sistema, sin CDN ni fuentes remotas), listo
para leer en el navegador y para «Imprimir / Guardar como PDF».

El Markdown proviene del motor pero cita datos de hallazgos no confiables
(títulos, evidencia, URLs). Por eso el conversor escapa TODO el contenido
y nunca permite HTML en crudo: no hay forma de inyectar marcado desde un
hallazgo. Solo se reconoce un subconjunto seguro de Markdown.
"""

from __future__ import annotations

import html
import re

__all__ = ["markdown_a_html", "informe_html"]

_H = re.compile(r"^(#{1,6})\s+(.*)$")
_ULI = re.compile(r"^[-*]\s+(.*)$")
_OLI = re.compile(r"^(\d+)\.\s+(.*)$")
_FENCE = re.compile(r"^```\s*([A-Za-z0-9_+-]*)\s*$")
_CODE_SPAN = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*([^*]+)\*\*")


def _inline(texto: str) -> str:
    """Escapa y aplica negrita y código en línea sobre texto escapado.

    El escape va primero, de modo que cualquier ``<``/``>``/``&`` del
    contenido queda inerte; luego los marcadores Markdown se sustituyen
    por etiquetas conocidas sobre texto ya seguro.
    """

    escapado = html.escape(texto, quote=False)
    # Código en línea primero (no se procesa negrita dentro).
    partes: list[str] = []
    ultimo = 0
    for m in _CODE_SPAN.finditer(escapado):
        partes.append(_BOLD.sub(r"<strong>\1</strong>",
                                escapado[ultimo:m.start()]))
        partes.append(f"<code>{m.group(1)}</code>")
        ultimo = m.end()
    partes.append(_BOLD.sub(r"<strong>\1</strong>", escapado[ultimo:]))
    return "".join(partes)


def _celdas(fila: str) -> list[str]:
    fila = fila.strip()
    if fila.startswith("|"):
        fila = fila[1:]
    if fila.endswith("|"):
        fila = fila[:-1]
    return [c.strip() for c in fila.split("|")]


def _es_separador(fila: str) -> bool:
    return bool(_celdas(fila)) and all(
        set(c) <= set("-: ") and "-" in c for c in _celdas(fila))


def markdown_a_html(md: str) -> str:
    """Convierte el subconjunto de Markdown del informe a HTML seguro."""

    lineas = md.replace("\r\n", "\n").split("\n")
    salida: list[str] = []
    i = 0
    n = len(lineas)
    parrafo: list[str] = []

    def cerrar_parrafo() -> None:
        if parrafo:
            salida.append("<p>" + "<br>".join(parrafo) + "</p>")
            parrafo.clear()

    while i < n:
        linea = lineas[i]

        fence = _FENCE.match(linea)
        if fence:
            cerrar_parrafo()
            idioma = fence.group(1)
            cuerpo: list[str] = []
            i += 1
            while i < n and not lineas[i].startswith("```"):
                cuerpo.append(html.escape(lineas[i], quote=False))
                i += 1
            i += 1  # salta el cierre
            clase = f' class="lang-{html.escape(idioma)}"' if idioma else ""
            salida.append(
                f"<pre><code{clase}>" + "\n".join(cuerpo) + "</code></pre>")
            continue

        if not linea.strip():
            cerrar_parrafo()
            i += 1
            continue

        h = _H.match(linea)
        if h:
            cerrar_parrafo()
            nivel = len(h.group(1))
            salida.append(f"<h{nivel}>{_inline(h.group(2).strip())}</h{nivel}>")
            i += 1
            continue

        if linea.lstrip().startswith(">"):
            cerrar_parrafo()
            bloque: list[str] = []
            while i < n and lineas[i].lstrip().startswith(">"):
                bloque.append(_inline(lineas[i].lstrip()[1:].strip()))
                i += 1
            salida.append("<blockquote>" + "<br>".join(bloque)
                          + "</blockquote>")
            continue

        # Tabla: fila con | seguida de separador |---|.
        if "|" in linea and i + 1 < n and _es_separador(lineas[i + 1]):
            cerrar_parrafo()
            cabecera = _celdas(linea)
            i += 2
            filas: list[list[str]] = []
            while i < n and "|" in lineas[i] and lineas[i].strip():
                filas.append(_celdas(lineas[i]))
                i += 1
            th = "".join(f"<th>{_inline(c)}</th>" for c in cabecera)
            cuerpo_tabla = []
            for fila in filas:
                tds = "".join(f"<td>{_inline(c)}</td>" for c in fila)
                cuerpo_tabla.append(f"<tr>{tds}</tr>")
            salida.append(
                "<table><thead><tr>" + th + "</tr></thead><tbody>"
                + "".join(cuerpo_tabla) + "</tbody></table>")
            continue

        uli = _ULI.match(linea)
        if uli:
            cerrar_parrafo()
            items: list[str] = []
            while i < n:
                m = _ULI.match(lineas[i])
                if not m:
                    break
                items.append(f"<li>{_inline(m.group(1))}</li>")
                i += 1
            salida.append("<ul>" + "".join(items) + "</ul>")
            continue

        oli = _OLI.match(linea)
        if oli:
            cerrar_parrafo()
            inicio = oli.group(1)
            items = []
            while i < n:
                m = _OLI.match(lineas[i])
                if not m:
                    break
                items.append(f"<li>{_inline(m.group(2))}</li>")
                i += 1
            attr = f' start="{int(inicio)}"' if inicio != "1" else ""
            salida.append(f"<ol{attr}>" + "".join(items) + "</ol>")
            continue

        parrafo.append(_inline(linea.strip()))
        i += 1

    cerrar_parrafo()
    return "\n".join(salida)


_CSS = """
:root{color-scheme:light;--tinta:#0f172a;--suave:#475569;--borde:#e2e8f0;
--panel:#ffffff;--fondo:#f1f5f9;--azul:#2563eb;--verde:#059669;
--critica:#b91c1c;--alta:#c2410c;--media:#b45309;--baja:#0369a1;--info:#475569;}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--fondo);color:var(--tinta);
font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,
"Noto Sans",sans-serif;line-height:1.6;font-size:15px}
.hoja{max-width:860px;margin:2rem auto;background:var(--panel);
border:1px solid var(--borde);border-radius:14px;
box-shadow:0 10px 40px -20px rgba(15,23,42,.35);overflow:hidden}
.cab{padding:2rem 2.4rem 1.4rem;border-bottom:1px solid var(--borde);
background:linear-gradient(180deg,#f8fafc,#ffffff)}
.cab .marca{display:flex;align-items:center;gap:.7rem;font-weight:700;
letter-spacing:.02em;color:var(--azul)}
.cab .marca .punto{width:12px;height:12px;border-radius:50%;
background:var(--azul);box-shadow:0 0 0 4px rgba(37,99,235,.15)}
.cab .fecha{color:var(--suave);font-size:.82rem;margin-top:.3rem}
.cuerpo{padding:1.4rem 2.4rem 2.6rem}
h1{font-size:1.7rem;margin:.2rem 0 1rem;line-height:1.25}
h2{font-size:1.2rem;margin:2rem 0 .7rem;padding-bottom:.35rem;
border-bottom:2px solid var(--borde)}
h3{font-size:1.02rem;margin:1.4rem 0 .5rem}
h4,h5{font-size:.92rem;margin:1rem 0 .35rem;color:var(--suave)}
p{margin:.55rem 0}
ul,ol{margin:.5rem 0;padding-left:1.4rem}
li{margin:.25rem 0}
code{font-family:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace;
background:#f1f5f9;border:1px solid var(--borde);border-radius:5px;
padding:.08em .4em;font-size:.88em;overflow-wrap:anywhere}
pre{background:#0f172a;color:#e2e8f0;border-radius:10px;padding:1rem 1.1rem;
overflow:auto;font-size:.82rem;line-height:1.5}
pre code{background:none;border:none;color:inherit;padding:0}
blockquote{margin:1rem 0;padding:.7rem 1.1rem;border-left:4px solid var(--azul);
background:#eff6ff;border-radius:0 10px 10px 0;color:#1e3a5f}
table{border-collapse:collapse;width:100%;margin:.8rem 0;font-size:.88rem}
th,td{border:1px solid var(--borde);padding:.45rem .6rem;text-align:left;
vertical-align:top;overflow-wrap:anywhere}
th{background:#f8fafc;font-weight:650}
tr:nth-child(even) td{background:#fcfdfe}
.barra{position:sticky;top:0;z-index:5;display:flex;justify-content:flex-end;
gap:.6rem;padding:.7rem 2.4rem;background:rgba(241,245,249,.9);
backdrop-filter:blur(6px);border-bottom:1px solid var(--borde)}
.barra button{font:inherit;font-weight:600;cursor:pointer;border:1px solid var(--azul);
background:var(--azul);color:#fff;border-radius:9px;padding:.5rem 1rem;min-height:40px}
.barra button:hover{filter:brightness(1.07)}
.pie{margin-top:2.4rem;padding-top:1.2rem;border-top:1px solid var(--borde);
color:var(--suave);font-size:.8rem}
h3:has(+*) .sev,.sev{display:inline-block;font-size:.72rem;font-weight:700;
text-transform:uppercase;letter-spacing:.04em;padding:.12em .5em;border-radius:6px;
color:#fff;margin-right:.4em}
@media (max-width:640px){.hoja{margin:0;border:none;border-radius:0}
.cab,.cuerpo,.barra{padding-left:1.1rem;padding-right:1.1rem}}
@media print{body{background:#fff}.hoja{margin:0;border:none;box-shadow:none;
max-width:none}.barra{display:none}pre{border:1px solid #cbd5e1}
h2{break-after:avoid}h3{break-after:avoid}tr,li,pre,blockquote{break-inside:avoid}}
@media (prefers-reduced-motion:reduce){*{scroll-behavior:auto}}
"""


def informe_html(markdown: str, titulo: str, fecha: str,
                 lang: str = "es") -> str:
    """Envuelve el Markdown del informe en un documento HTML autónomo."""

    etiquetas = {
        "es": ("Informe de seguridad", "Generado por Optimus Prime",
               "Imprimir / Guardar como PDF",
               "Documento autónomo, sin recursos externos. Solo uso "
               "autorizado dentro del contrato de alcance."),
        "en": ("Security report", "Generated by Optimus Prime",
               "Print / Save as PDF",
               "Self-contained document, no external resources. Authorized "
               "use only, within the scope contract."),
        "zh-CN": ("安全报告", "由 Optimus Prime 生成", "打印 / 另存为 PDF",
                  "自包含文档，无外部资源。仅限在范围合同内的授权使用。"),
        "pt-BR": ("Relatório de segurança", "Gerado pelo Optimus Prime",
                  "Imprimir / Salvar como PDF",
                  "Documento autônomo, sem recursos externos. Uso autorizado "
                  "apenas, dentro do contrato de escopo."),
        "fr": ("Rapport de sécurité", "Généré par Optimus Prime",
               "Imprimer / Enregistrer en PDF",
               "Document autonome, sans ressources externes. Usage autorisé "
               "uniquement, dans le cadre du contrat de périmètre."),
        "de": ("Sicherheitsbericht", "Erzeugt von Optimus Prime",
               "Drucken / Als PDF speichern",
               "Eigenständiges Dokument, keine externen Ressourcen. Nur "
               "autorisierte Nutzung im Rahmen des Umfangsvertrags."),
    }
    kicker, generado, imprimir, nota = etiquetas.get(lang, etiquetas["es"])
    cuerpo = markdown_a_html(markdown)
    lang_attr = html.escape(lang)
    titulo_e = html.escape(titulo)
    fecha_e = html.escape(fecha)
    return f"""<!DOCTYPE html>
<html lang="{lang_attr}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{titulo_e}</title>
<style>{_CSS}</style>
</head>
<body>
<nav class="barra"><button type="button" onclick="window.print()">{
    html.escape(imprimir)}</button></nav>
<article class="hoja">
<header class="cab">
<div class="marca"><span class="punto"></span>Optimus Prime</div>
<div class="fecha">{html.escape(kicker)} · {fecha_e}</div>
</header>
<div class="cuerpo">
{cuerpo}
<div class="pie">{html.escape(generado)} · {fecha_e}<br>{html.escape(nota)}</div>
</div>
</article>
</body>
</html>
"""
