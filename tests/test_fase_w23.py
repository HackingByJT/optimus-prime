# -*- coding: utf-8 -*-
"""Fase W23: re-test de corrección de un hallazgo."""

from __future__ import annotations

import http.client
import unittest
import urllib.parse

from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.retest import retest_hallazgo
from tests import test_fase9 as _f9
from tests.ayudantes import contrato_prueba


class TestRetestUnidad(unittest.TestCase):
    def setUp(self):
        self.est = Estado(":memory:")
        self.est.empresa_activa_defecto()
        self.orq = Orquestador(self.est, None)
        self.eid = self.orq.crear_encargo(contrato_prueba())
        self.h = self.est.registrar_hallazgo(
            self.eid, "SQLi en login", "critica", cwe="CWE-89",
            host="10.77.0.1", puerto=3000, estado="confirmado",
            evidencia="error SQL")

    def tearDown(self):
        self.est.cerrar()

    def _eventos_retest(self):
        return [e for e in self.est.listar_eventos(self.eid)
                if e.tipo == "retest"]

    def test_sonda_cierra_cuando_no_reproduce(self):
        res = retest_hallazgo(
            self.est, self.orq, self.h.id,
            sonda=lambda h: {"reproduce": False, "detalle": "404 ahora"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["resultado"], "corregido")
        self.assertEqual(self.est.obtener_hallazgo(self.h.id).estado,
                         "corregido")
        ev = self._eventos_retest()[-1]
        self.assertEqual(ev.datos["resultado"], "corregido")
        self.assertEqual(ev.datos["metodo"], "sonda")

    def test_sonda_mantiene_cuando_sigue(self):
        res = retest_hallazgo(
            self.est, self.orq, self.h.id,
            sonda=lambda h: {"reproduce": True, "detalle": "200 aún"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["resultado"], "sigue_abierto")
        self.assertEqual(self.est.obtener_hallazgo(self.h.id).estado,
                         "confirmado")
        self.assertEqual(self._eventos_retest()[-1].datos["resultado"],
                         "sigue_abierto")

    def test_atestiguado_por_operador_cierra(self):
        res = retest_hallazgo(self.est, self.orq, self.h.id,
                              atestiguado=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["resultado"], "corregido")
        self.assertEqual(res["metodo"], "operador")
        self.assertEqual(self.est.obtener_hallazgo(self.h.id).estado,
                         "corregido")

    def test_degrada_sin_sonda_ni_atestacion(self):
        res = retest_hallazgo(self.est, self.orq, self.h.id)
        self.assertFalse(res["ok"])
        self.assertEqual(res["motivo"], "requiere_sonda")
        # no cambia el estado, pero deja constancia
        self.assertEqual(self.est.obtener_hallazgo(self.h.id).estado,
                         "confirmado")
        self.assertEqual(self._eventos_retest()[-1].datos["resultado"],
                         "requiere_sonda")

    def test_estado_no_apto(self):
        self.est.actualizar_hallazgo(self.h.id, estado="corregido")
        res = retest_hallazgo(self.est, self.orq, self.h.id,
                              atestiguado=True)
        self.assertFalse(res["ok"])
        self.assertEqual(res["motivo"], "estado_no_apto")

    def test_fuera_de_contrato_denegado(self):
        h2 = self.est.registrar_hallazgo(
            self.eid, "SSRF", "alta", cwe="CWE-918",
            host="8.8.8.8", puerto=80, estado="confirmado")
        res = retest_hallazgo(self.est, self.orq, h2.id, atestiguado=True)
        self.assertFalse(res["ok"])
        self.assertEqual(res["motivo"], "denegada")
        self.assertEqual(self.est.obtener_hallazgo(h2.id).estado,
                         "confirmado")

    def test_sonda_que_falla_no_cierra(self):
        def _boom(h):
            raise RuntimeError("sin red")
        res = retest_hallazgo(self.est, self.orq, self.h.id, sonda=_boom)
        self.assertFalse(res["ok"])
        self.assertEqual(res["motivo"], "error_sonda")
        self.assertEqual(self.est.obtener_hallazgo(self.h.id).estado,
                         "confirmado")


class TestRetestWeb(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown

    def _get(self, ruta):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", ruta, headers={"X-Optimus-Token": _f9.TOKEN})
        r = c.getresponse()
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r, cuerpo

    def _post(self, ruta, datos):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        cuerpo = urllib.parse.urlencode(datos)
        c.request("POST", ruta, body=cuerpo, headers={
            "X-Optimus-Token": _f9.TOKEN,
            "Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        r.read()
        c.close()
        return r

    def test_boton_retest_en_detalle(self):
        r, cuerpo = self._get(f"/encargo/{self.encargo_id}")
        self.assertEqual(r.status, 200)
        # hay hallazgos confirmados sembrados por el setUp
        self.assertIn("/retest", cuerpo)
        self.assertIn("Re-probar", cuerpo)

    def test_retest_cierra_atestiguado(self):
        h = self.estado.listar_hallazgos(self.encargo_id)[0]
        r = self._post(f"/hallazgo/{h.id}/retest",
                       {"csrf": self.app.csrf()})
        self.assertIn(r.status, (303, 302))
        self.assertEqual(self.estado.obtener_hallazgo(h.id).estado,
                         "corregido")
        # evidencia del cierre
        evs = [e for e in self.estado.listar_eventos(self.encargo_id)
               if e.tipo == "retest"]
        self.assertTrue(evs)
        self.assertEqual(evs[-1].datos["resultado"], "corregido")
        self.assertEqual(evs[-1].datos["metodo"], "operador")

    def test_retest_requiere_autenticacion(self):
        # Sin token (ni cabecera ni cookie) la acción no se ejecuta.
        h = self.estado.listar_hallazgos(self.encargo_id)[0]
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        cuerpo = urllib.parse.urlencode({"csrf": self.app.csrf()})
        c.request("POST", f"/hallazgo/{h.id}/retest", body=cuerpo,
                  headers={"Content-Type":
                           "application/x-www-form-urlencoded"})
        r = c.getresponse()
        r.read()
        c.close()
        self.assertEqual(r.status, 401)
        self.assertEqual(self.estado.obtener_hallazgo(h.id).estado,
                         "confirmado")

    def test_retest_aislamiento_por_empresa(self):
        otra = self.estado.crear_empresa("Otra W23")
        enc = self.estado.crear_encargo("x", {"objetivos": []},
                                        empresa_id=otra.id)
        h = self.estado.registrar_hallazgo(
            enc.id, "X", "alta", host="10.77.0.1", puerto=3000,
            estado="confirmado")
        r = self._post(f"/hallazgo/{h.id}/retest",
                       {"csrf": self.app.csrf()})
        self.assertEqual(r.status, 404)


if __name__ == "__main__":
    unittest.main()
