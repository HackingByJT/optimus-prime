# -*- coding: utf-8 -*-
"""Fase W21: informe del encargo como HTML autónomo e imprimible."""

from __future__ import annotations

import http.client
import unittest

from optimus.estado import Estado
from optimus.especialistas import Reporte
from optimus.informe_html import informe_html, markdown_a_html
from optimus.orquestador import Orquestador
from tests import test_fase9 as _f9
from tests.ayudantes import contrato_prueba


class TestConversorMarkdown(unittest.TestCase):
    def test_subconjunto_basico(self):
        md = (
            "# Título\n\n"
            "## Sección\n\n"
            "Texto con **negrita** y `código`.\n\n"
            "- uno\n- dos\n\n"
            "1. primero\n2. segundo\n\n"
            "> cita\n\n"
            "| A | B |\n|---|---|\n| 1 | 2 |\n\n"
            "```yaml\nclave: valor\n```\n"
        )
        h = markdown_a_html(md)
        self.assertIn("<h1>Título</h1>", h)
        self.assertIn("<h2>Sección</h2>", h)
        self.assertIn("<strong>negrita</strong>", h)
        self.assertIn("<code>código</code>", h)
        self.assertIn("<ul><li>uno</li><li>dos</li></ul>", h)
        self.assertIn("<ol><li>primero</li><li>segundo</li></ol>", h)
        self.assertIn("<blockquote>cita</blockquote>", h)
        self.assertIn("<table>", h)
        self.assertIn("<th>A</th>", h)
        self.assertIn("<td>1</td>", h)
        self.assertIn("<pre><code", h)

    def test_escapa_contenido_no_confiable(self):
        # Un título de hallazgo malicioso nunca debe producir HTML vivo.
        md = (
            "### [critica] XSS <script>alert(1)</script>\n\n"
            "- **Evidencia:** <img src=x onerror=alert(2)> & <b>\n\n"
            "| <b>c | d |\n|---|---|\n| <i>x | y |\n"
        )
        h = markdown_a_html(md)
        self.assertNotIn("<script>alert", h)
        self.assertNotIn("<img src=x", h)
        self.assertNotIn("<b>c", h)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", h)
        self.assertIn("&lt;img src=x onerror=alert(2)&gt;", h)
        self.assertIn("&amp;", h)

    def test_documento_autonomo_sin_recursos_externos(self):
        doc = informe_html("# Hola\n\nMundo.", "Demo", "2026-12-19", "es")
        self.assertTrue(doc.startswith("<!DOCTYPE html>"))
        self.assertIn('lang="es"', doc)
        self.assertIn("<style>", doc)
        # sin CDN, fuentes remotas ni scripts externos
        for prohibido in ("http://", "https://", "<link", "src=", "@import",
                          "cdn", "googleapis"):
            self.assertNotIn(prohibido, doc.lower(),
                             f"recurso externo prohibido: {prohibido}")

    def test_etiquetas_por_idioma(self):
        self.assertIn("Imprimir / Guardar como PDF",
                      informe_html("# x", "t", "f", "es"))
        self.assertIn("Print / Save as PDF",
                      informe_html("# x", "t", "f", "en"))
        self.assertIn("打印 / 另存为 PDF",
                      informe_html("# x", "t", "f", "zh-CN"))
        self.assertIn("Imprimer / Enregistrer en PDF",
                      informe_html("# x", "t", "f", "fr"))


class TestInformeHtmlReporte(unittest.TestCase):
    def test_reporte_genera_html_del_encargo(self):
        est = Estado(":memory:")
        est.empresa_activa_defecto()
        orq = Orquestador(est, None)
        encargo_id = orq.crear_encargo(contrato_prueba())
        est.registrar_hallazgo(encargo_id, "SQLi en login", "critica",
                               cwe="CWE-89", host="10.77.0.1",
                               puerto=3000, estado="confirmado")
        doc = Reporte(orq).generar_informe_html(encargo_id, "es")
        self.assertTrue(doc.startswith("<!DOCTYPE html>"))
        self.assertIn("Optimus Prime", doc)
        self.assertIn("SQLi en login", doc)
        est.cerrar()


class TestInformeHtmlWeb(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown

    def _get(self, ruta):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", ruta, headers={"X-Optimus-Token": _f9.TOKEN})
        r = c.getresponse()
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r, cuerpo

    def test_ruta_sirve_html_imprimible(self):
        r, cuerpo = self._get(f"/encargo/{self.encargo_id}/informe.html")
        self.assertEqual(r.status, 200)
        self.assertTrue(r.getheader("Content-Type", "").startswith("text/html"))
        self.assertTrue(cuerpo.startswith("<!DOCTYPE html>"))
        self.assertIn("JWT alg=none", cuerpo)  # hallazgo sembrado
        self.assertIn("window.print()", cuerpo)

    def test_idioma_por_query(self):
        r, cuerpo = self._get(
            f"/encargo/{self.encargo_id}/informe.html?lang=fr")
        self.assertEqual(r.status, 200)
        self.assertIn('lang="fr"', cuerpo)
        self.assertIn("Imprimer / Enregistrer en PDF", cuerpo)

    def test_aislamiento_por_empresa_404(self):
        otra = self.estado.crear_empresa("Otra W21")
        enc = self.estado.crear_encargo("x", {"objetivos": []},
                                        empresa_id=otra.id)
        r, _ = self._get(f"/encargo/{enc.id}/informe.html")
        self.assertEqual(r.status, 404)

    def test_boton_descarga_en_detalle(self):
        r, cuerpo = self._get(f"/encargo/{self.encargo_id}")
        self.assertEqual(r.status, 200)
        self.assertIn(f"/encargo/{self.encargo_id}/informe.html", cuerpo)


if __name__ == "__main__":
    unittest.main()
