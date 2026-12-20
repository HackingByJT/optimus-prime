# -*- coding: utf-8 -*-
"""Fase W26: informe de cumplimiento (SOC 2 / ISO 27001 / PCI / HIPAA)."""

from __future__ import annotations

import http.client
import unittest
import urllib.parse

from optimus import cumplimiento as C
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.especialistas import Reporte
from optimus.i18n import SUPPORTED_LANGUAGES
from optimus.web import _TEXTOS
from tests import test_fase9 as _f9
from tests.ayudantes import contrato_prueba


class TestMapeoUnidad(unittest.TestCase):
    def test_marcos_son_cuatro(self):
        claves = [m for m, _ in C.MARCOS]
        self.assertEqual(claves, ["soc2", "iso27001", "pci", "hipaa"])

    def test_cada_cwe_mapea_los_cuatro_marcos(self):
        d = C.controles_de("CWE-89")
        for marco, _ in C.MARCOS:
            self.assertIn(marco, d)
        self.assertTrue(any(cid == "6.2.4" for cid, _ in d["pci"]))

    def test_cwe_desconocido_usa_fallback(self):
        d = C.controles_de("CWE-99999")
        self.assertEqual([c for c, _ in d["soc2"]], ["CC7.1"])
        self.assertEqual([c for c, _ in d["pci"]], ["6.3.1"])

    def test_cwe_none_usa_fallback(self):
        d = C.controles_de(None)
        self.assertTrue(d["iso27001"])

    def test_controles_traen_etiqueta(self):
        d = C.controles_de("CWE-319")
        cid, etiqueta = d["hipaa"][0]
        self.assertEqual(cid, "164.312(e)(1)")
        self.assertTrue(etiqueta)


class TestResumenCumplimiento(unittest.TestCase):
    def setUp(self):
        self.est = Estado(":memory:")
        self.est.empresa_activa_defecto()
        self.orq = Orquestador(self.est, None)
        self.eid = self.orq.crear_encargo(contrato_prueba())

    def tearDown(self):
        self.est.cerrar()

    def _sembrar(self):
        self.est.registrar_hallazgo(
            self.eid, "SQLi", "critica", cwe="CWE-89",
            host="10.77.0.1", puerto=3000, estado="confirmado")
        self.est.registrar_hallazgo(
            self.eid, "Cleartext", "alta", cwe="CWE-319",
            host="10.77.0.1", puerto=3000, estado="abierto")

    def test_agrega_por_marco_y_severidad_max(self):
        self._sembrar()
        r = C.resumen_cumplimiento(self.est, self.eid)
        self.assertEqual(r["total_hallazgos"], 2)
        soc2 = r["marcos"]["soc2"]["controles"]
        self.assertTrue(soc2)
        # el primer control ordena por severidad más alta
        self.assertEqual(soc2[0]["severidad_max"], "critica")

    def test_solo_cuenta_brechas_abiertas(self):
        self.est.registrar_hallazgo(
            self.eid, "XSS corregido", "alta", cwe="CWE-79",
            host="10.77.0.1", puerto=3000, estado="corregido")
        r = C.resumen_cumplimiento(self.est, self.eid)
        self.assertEqual(r["total_hallazgos"], 0)

    def test_informe_incluye_seccion_y_linea(self):
        self._sembrar()
        informe = Reporte(self.orq).generar_informe(self.eid)
        self.assertIn("## Cumplimiento", informe)
        self.assertIn("- **Cumplimiento:**", informe)
        self.assertIn("SOC 2", informe)

    def test_informe_sin_brechas_texto_claro(self):
        informe = Reporte(self.orq).generar_informe(self.eid)
        self.assertIn("## Cumplimiento", informe)
        self.assertIn("Sin brechas", informe)


class TestWebW26(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown

    def _get(self, ruta, token=True):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        cab = {"X-Optimus-Token": _f9.TOKEN} if token else {}
        c.request("GET", ruta, headers=cab)
        r = c.getresponse()
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r, cuerpo

    def test_pagina_cumplimiento_carga(self):
        r, cuerpo = self._get(
            f"/cumplimiento?encargo={self.encargo_id}")
        self.assertEqual(r.status, 200)
        # el setUp siembra hallazgos → hay controles mapeados
        self.assertTrue("SOC 2" in cuerpo or "Cumplimiento" in cuerpo)

    def test_cumplimiento_requiere_token(self):
        r, _ = self._get("/cumplimiento", token=False)
        self.assertEqual(r.status, 401)

    def test_cumplimiento_en_nav(self):
        _r, cuerpo = self._get("/")
        self.assertIn('href="/cumplimiento"', cuerpo)

    def test_aislamiento_por_empresa(self):
        otra = self.estado.crear_empresa("Otra W26")
        enc = self.estado.crear_encargo("x", {"objetivos": []},
                                        empresa_id=otra.id)
        self.estado.registrar_hallazgo(
            enc.id, "SQLi ajena", "critica", cwe="CWE-89",
            host="10.0.0.9", puerto=80, estado="confirmado")
        # la empresa activa (1) no ve el encargo de 'otra'
        r, cuerpo = self._get(f"/cumplimiento?encargo={enc.id}")
        self.assertEqual(r.status, 200)
        self.assertNotIn("SQLi ajena", cuerpo)


class TestI18nW26(unittest.TestCase):
    CLAVES = ("cumplimiento", "cumpl_ayuda", "cumpl_sin_brechas",
              "cumpl_sin_controles", "cumpl_control")

    def test_paridad_seis_idiomas(self):
        for lang in SUPPORTED_LANGUAGES:
            for clave in self.CLAVES:
                self.assertIn(clave, _TEXTOS[lang],
                              f"falta {clave} en {lang}")


if __name__ == "__main__":
    unittest.main()
