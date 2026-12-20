# -*- coding: utf-8 -*-
"""Fase W25: pentest continuo (programaciones) y alertas."""

from __future__ import annotations

import datetime as dt
import http.client
import json
import unittest
import urllib.parse

from optimus import alertas as A
from optimus import programacion as P
from optimus.comparar import snapshot_hallazgos
from optimus.estado import CADENCIAS, UMBRALES_GASTO, Estado
from optimus.orquestador import Orquestador
from optimus.i18n import SUPPORTED_LANGUAGES
from optimus.web import _TEXTOS
from tests import test_fase9 as _f9
from tests.ayudantes import contrato_prueba


class TestProgramacionUnidad(unittest.TestCase):
    def test_proxima_ejecucion_por_cadencia(self):
        base = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
        self.assertTrue(P.proxima_ejecucion("diaria", 24, base)
                        .startswith("2020-01-02"))
        self.assertTrue(P.proxima_ejecucion("semanal", 24, base)
                        .startswith("2020-01-08"))
        self.assertTrue(P.proxima_ejecucion("horas", 6, base)
                        .startswith("2020-01-01T06:00"))

    def test_proxima_cadencia_invalida(self):
        with self.assertRaises(ValueError):
            P.proxima_ejecucion("mensual", 1)


class TestProgramacionEstado(unittest.TestCase):
    def setUp(self):
        self.est = Estado(":memory:")
        self.est.empresa_activa_defecto()
        self.orq = Orquestador(self.est, None)
        self.eid = self.orq.crear_encargo(contrato_prueba())

    def tearDown(self):
        self.est.cerrar()

    def test_crear_listar_eliminar(self):
        p = self.est.crear_programacion(
            1, self.eid, "diaria", 24, "2020-01-01T00:00:00+00:00")
        self.assertTrue(p.activa)
        self.assertEqual([x.id for x in self.est.listar_programaciones(1)],
                         [p.id])
        self.est.eliminar_programacion(p.id)
        self.assertEqual(self.est.listar_programaciones(1), [])

    def test_cadencias_validas(self):
        self.assertEqual(CADENCIAS, ("diaria", "semanal", "horas"))
        with self.assertRaises(ValueError):
            self.est.crear_programacion(
                1, self.eid, "cada-rato", 1, "2020-01-01T00:00:00+00:00")

    def test_intervalo_fuera_de_rango(self):
        with self.assertRaises(ValueError):
            self.est.crear_programacion(
                1, self.eid, "horas", 0, "2020-01-01T00:00:00+00:00")

    def test_programacion_aislada_por_empresa(self):
        otra = self.est.crear_empresa("Otra W25")
        with self.assertRaises(ValueError):
            # el encargo es de la empresa 1, no de 'otra'
            self.est.crear_programacion(
                otra.id, self.eid, "diaria", 24,
                "2020-01-01T00:00:00+00:00")

    def test_vencidas_y_correr(self):
        self.est.crear_programacion(
            1, self.eid, "horas", 1, "2000-01-01T00:00:00+00:00")
        vencidas = P.vencidas(self.est, 1)
        self.assertEqual(len(vencidas), 1)
        lanzados = []
        res = P.correr_vencidas(
            self.est, lambda pr: lanzados.append(pr.encargo_id), 1,
            alertar=False)
        self.assertEqual(lanzados, [self.eid])
        self.assertEqual(res[0]["ok"], True)
        # tras correr, se reprograma al futuro → ya no está vencida
        self.assertEqual(P.vencidas(self.est, 1), [])

    def test_correr_registra_fallo_sin_detener(self):
        self.est.crear_programacion(
            1, self.eid, "diaria", 24, "2000-01-01T00:00:00+00:00")

        def explota(_pr):
            raise RuntimeError("falla simulada")

        res = P.correr_vencidas(self.est, explota, 1, alertar=False)
        self.assertEqual(res[0]["ok"], False)
        tipos = [a.tipo for a in self.est.listar_alertas(1)]
        self.assertIn("programacion_error", tipos)
        # se reprograma igual (no bucle apretado)
        self.assertEqual(P.vencidas(self.est, 1), [])


class TestAlertasUnidad(unittest.TestCase):
    def setUp(self):
        self.est = Estado(":memory:")
        self.est.empresa_activa_defecto()
        self.orq = Orquestador(self.est, None)
        self.eid = self.orq.crear_encargo(contrato_prueba())

    def tearDown(self):
        self.est.cerrar()

    def test_umbrales_gasto_80_95_con_dedup(self):
        self.est.fijar_presupuesto(self.eid, 1.0)
        self.est.registrar_uso_llm(self.eid, "eco", "m", 100, 0, 50, 0.97)
        creadas = A.generar_alertas_corrida(self.est, self.eid,
                                            entregar=False)
        tipos = sorted(a.tipo for a in creadas)
        self.assertEqual(tipos, ["gasto_80", "gasto_95"])
        sev = {a.tipo: a.severidad for a in creadas}
        self.assertEqual(sev["gasto_95"], "alta")
        # segunda evaluación no duplica
        self.assertEqual(
            A.generar_alertas_corrida(self.est, self.eid, entregar=False),
            [])

    def test_umbrales_constante(self):
        self.assertEqual(UMBRALES_GASTO, (0.80, 0.95))

    def test_alerta_hallazgo_nuevo_entre_corridas(self):
        # corrida 1: sin hallazgos
        self.est.registrar_evento(
            self.eid, "corrida_fin", "c1",
            {"snapshot_hallazgos": snapshot_hallazgos(self.est, self.eid)})
        # aparece un hallazgo y corre de nuevo
        self.est.registrar_hallazgo(
            self.eid, "SQLi en login", "critica", cwe="CWE-89",
            host="10.77.0.1", puerto=3000, estado="confirmado")
        self.est.registrar_evento(
            self.eid, "corrida_fin", "c2",
            {"snapshot_hallazgos": snapshot_hallazgos(self.est, self.eid)})
        creadas = A.generar_alertas_corrida(self.est, self.eid,
                                            entregar=False)
        nuevos = [a for a in creadas if a.tipo == "hallazgo_nuevo"]
        self.assertEqual(len(nuevos), 1)
        self.assertEqual(nuevos[0].severidad, "critica")

    def test_webhook_entrega_con_abridor_falso(self):
        enviados = []

        class _Resp:
            status = 200

            def close(self):
                pass

        def abridor(pedido, timeout=0):
            enviados.append(json.loads(pedido.data.decode("utf-8")))
            return _Resp()

        alerta = self.est.crear_alerta(
            1, "hallazgo_nuevo", "Aviso prueba", "detalle",
            severidad="alta", encargo_id=self.eid)
        ok, detalle = A.entregar_alerta(
            alerta, "https://ejemplo.test/wh", abridor=abridor)
        self.assertTrue(ok)
        self.assertEqual(enviados[0]["tipo"], "hallazgo_nuevo")
        self.assertEqual(enviados[0]["fuente"], "optimus-prime")

    def test_webhook_falla_sin_romper(self):
        def abridor(pedido, timeout=0):
            raise OSError("sin ruta")

        alerta = self.est.crear_alerta(1, "x", "t", "d", encargo_id=self.eid)
        ok, _ = A.entregar_alerta(
            alerta, "https://ejemplo.test/wh", abridor=abridor)
        self.assertFalse(ok)

    def test_alerta_redacta_secretos(self):
        alerta = self.est.crear_alerta(
            1, "x", "token Authorization: Bearer abc123def",
            "Cookie: s=secreto", encargo_id=self.eid)
        self.assertNotIn("abc123def", alerta.titulo)
        self.assertNotIn("secreto", alerta.detalle)

    def test_dedup_por_clave(self):
        a1 = self.est.crear_alerta(1, "x", "t", clave="k1")
        a2 = self.est.crear_alerta(1, "x", "t", clave="k1")
        self.assertIsNotNone(a1)
        self.assertIsNone(a2)


class TestAjustesEmpresa(unittest.TestCase):
    def test_get_set_ajuste(self):
        est = Estado(":memory:")
        est.empresa_activa_defecto()
        self.assertEqual(est.obtener_ajuste(1, "webhook_url", "x"), "x")
        est.fijar_ajuste(1, "webhook_url", "https://a.test")
        self.assertEqual(est.obtener_ajuste(1, "webhook_url"),
                         "https://a.test")
        est.cerrar()


class TestCorridaGeneraAlertas(unittest.TestCase):
    def test_hook_corrida_fin_crea_alerta(self):
        import tempfile
        from pathlib import Path
        from optimus.corrida import Corrida
        from optimus.ejecutor_sandbox import EjecutorSandbox
        tmp = tempfile.TemporaryDirectory()
        est = Estado(":memory:")
        est.empresa_activa_defecto()
        orq = Orquestador(est, Path(tmp.name) / "ev.jsonl")
        eid = orq.crear_encargo(contrato_prueba())
        Corrida(orq, EjecutorSandbox(orq, contenedor="demo")).ejecutar(
            eid, simulacion=True,
            ruta_informe=str(Path(tmp.name) / "i.md"),
            ruta_json=str(Path(tmp.name) / "r.json"),
            iteraciones=1, max_acciones_total=10)
        # al cerrar la corrida se generó al menos un aviso (línea base)
        self.assertTrue(est.listar_alertas(1))
        est.cerrar()
        tmp.cleanup()


class TestWebW25(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown

    def _get(self, ruta):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", ruta, headers={"X-Optimus-Token": _f9.TOKEN})
        r = c.getresponse()
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r, cuerpo

    def _post(self, ruta, datos, token=True):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        cab = {"Content-Type": "application/x-www-form-urlencoded"}
        if token:
            cab["X-Optimus-Token"] = _f9.TOKEN
        c.request("POST", ruta, body=urllib.parse.urlencode(datos),
                  headers=cab)
        r = c.getresponse()
        r.read()
        c.close()
        return r

    def test_paginas_cargan(self):
        for ruta in ("/programaciones", "/alertas"):
            r, cuerpo = self._get(ruta)
            self.assertEqual(r.status, 200, ruta)
            self.assertIn("<html", cuerpo)

    def test_crear_y_eliminar_programacion(self):
        r = self._post("/programaciones/crear", {
            "csrf": self.app.csrf(), "encargo_id": str(self.encargo_id),
            "cadencia": "diaria", "horas": "24"})
        self.assertIn(r.status, (302, 303))
        progs = self.estado.listar_programaciones(
            self.app.empresa_activa().id)
        self.assertEqual(len(progs), 1)
        # alternar (pausar)
        r = self._post(f"/programaciones/{progs[0].id}/alternar",
                       {"csrf": self.app.csrf()})
        self.assertIn(r.status, (302, 303))
        self.assertFalse(self.estado.obtener_programacion(
            progs[0].id).activa)
        # eliminar
        r = self._post(f"/programaciones/{progs[0].id}/eliminar",
                       {"csrf": self.app.csrf()})
        self.assertIn(r.status, (302, 303))
        self.assertEqual(self.estado.listar_programaciones(
            self.app.empresa_activa().id), [])

    def test_programacion_requiere_token(self):
        r = self._post("/programaciones/crear", {
            "csrf": self.app.csrf(), "encargo_id": str(self.encargo_id),
            "cadencia": "diaria", "horas": "24"}, token=False)
        self.assertEqual(r.status, 401)
        self.assertEqual(self.estado.listar_programaciones(
            self.app.empresa_activa().id), [])

    def test_programacion_aislamiento_empresa(self):
        otra = self.estado.crear_empresa("Otra W25 web")
        enc = self.estado.crear_encargo("x", {"objetivos": []},
                                        empresa_id=otra.id)
        prog = self.estado.crear_programacion(
            otra.id, enc.id, "diaria", 24, "2020-01-01T00:00:00+00:00")
        # la empresa activa (1) no puede eliminar la de 'otra'
        r = self._post(f"/programaciones/{prog.id}/eliminar",
                       {"csrf": self.app.csrf()})
        self.assertEqual(r.status, 404)
        self.assertIsNotNone(self.estado.obtener_programacion(prog.id))

    def test_alertas_marcar_leidas(self):
        self.estado.crear_alerta(
            self.app.empresa_activa().id, "hallazgo_nuevo", "Aviso",
            "detalle", severidad="alta", encargo_id=self.encargo_id)
        self.assertEqual(
            self.app.alertas_no_leidas(), 1)
        r = self._post("/alertas/leidas", {"csrf": self.app.csrf()})
        self.assertIn(r.status, (302, 303))
        self.assertEqual(self.app.alertas_no_leidas(), 0)

    def test_guardar_webhook(self):
        r = self._post("/ajustes/webhook", {
            "csrf": self.app.csrf(), "webhook": "https://ejemplo.test/wh"})
        self.assertIn(r.status, (302, 303))
        self.assertEqual(self.app.webhook(), "https://ejemplo.test/wh")

    def test_webhook_rechaza_esquema(self):
        r = self._post("/ajustes/webhook", {
            "csrf": self.app.csrf(), "webhook": "ftp://malo"})
        self.assertIn(r.status, (302, 303))
        self.assertEqual(self.app.webhook(), "")

    def test_badge_no_leidas_en_nav(self):
        self.estado.crear_alerta(
            self.app.empresa_activa().id, "x", "A", severidad="alta",
            encargo_id=self.encargo_id)
        _r, cuerpo = self._get("/")
        self.assertIn('href="/alertas"', cuerpo)


class TestI18nW25(unittest.TestCase):
    CLAVES = ("programaciones", "alertas", "cadencia", "proxima", "ultima",
              "prog_nueva", "prog_ayuda", "prog_creada", "no_leidas",
              "marcar_todas", "alerts_ayuda", "webhook_titulo",
              "webhook_guardado", "schedule_active_ui")

    def test_paridad_seis_idiomas(self):
        for lang in SUPPORTED_LANGUAGES:
            self.assertIn(lang, _TEXTOS)
            for clave in self.CLAVES:
                self.assertIn(clave, _TEXTOS[lang],
                              f"falta {clave} en {lang}")


if __name__ == "__main__":
    unittest.main()
