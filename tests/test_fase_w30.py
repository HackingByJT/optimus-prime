"""Fase W30: preparar el sandbox desde el panel y preflight de corrida real."""

import http.client
import json
import threading
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode

from optimus.contrato import validar_contrato
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, crear_servidor
from tests.ayudantes import contrato_prueba

TOKEN = "token-w30"


def _runner_factory(estado):
    """Runner falso de Docker; `estado['listo']` controla `docker ps`."""
    def runner(argv, timeout):
        estado["llamadas"].append(argv)
        if argv[:2] == ["docker", "ps"]:
            return (0, "optimus-sandbox\n" if estado["listo"] else "otro\n")
        if "up" in argv:  # docker compose up -d --build
            estado["listo"] = True
            return (0, "Container optimus-sandbox Started")
        return (0, "")
    return runner


class SandboxPanel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.est = Estado(":memory:")
        self.orq = Orquestador(self.est, Path(self.tmp.name) / "ev.jsonl")
        self.eid = self.orq.crear_encargo(
            validar_contrato(contrato_prueba()),
            empresa_id=self.est.empresa_activa_defecto().id)
        self.sb = {"listo": False, "llamadas": []}
        self.app = AplicacionWeb(
            self.est, self.orq, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "r.json",
            directorio_salida=self.tmp.name,
            sandbox_runner=_runner_factory(self.sb))
        self.srv = crear_servidor(self.app, puerto=0)
        self.puerto = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.est.cerrar()
        self.tmp.cleanup()

    def _get(self, ruta, token=True):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        h = {"X-Optimus-Token": TOKEN} if token else {}
        c.request("GET", ruta, headers=h)
        r = c.getresponse()
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r.status, cuerpo

    def _post(self, ruta, body, token=True):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        h = {"Content-Type": "application/x-www-form-urlencoded"}
        if token:
            h["X-Optimus-Token"] = TOKEN
        c.request("POST", ruta, urlencode(body), h)
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def test_estado_inicial_no_preparado(self):
        est = self.app.sandbox_disponible()
        self.assertFalse(est["listo"])
        self.assertEqual(est["fase"], "no_preparado")

    def test_preparar_deja_listo(self):
        self.app.preparar_sandbox()
        for _ in range(50):
            if self.app.sandbox_disponible()["listo"]:
                break
            time.sleep(0.05)
        est = self.app.sandbox_disponible()
        self.assertTrue(est["listo"])
        self.assertEqual(est["fase"], "listo")
        self.assertTrue(any("up" in a for a in self.sb["llamadas"]))

    def test_api_sandbox_json(self):
        estado, cuerpo = self._get(f"/api/sandbox")
        self.assertEqual(estado, 200)
        datos = json.loads(cuerpo)
        self.assertIn("fase", datos)
        self.assertIn("listo", datos)

    def test_post_preparar_exige_csrf(self):
        # Con cabecera de token no hay CSRF; sin token ni cookie → 401.
        self.assertEqual(
            self._post("/sandbox/preparar", {}, token=False), 401)

    def test_post_preparar_lanza_runner(self):
        estado = self._post("/sandbox/preparar", {})
        self.assertIn(estado, (303, 200))
        for _ in range(50):
            if self.sb["listo"]:
                break
            time.sleep(0.05)
        self.assertTrue(self.sb["listo"])

    def test_tarjeta_sandbox_en_detalle(self):
        estado, html = self._get(f"/encargo/{self.eid}")
        self.assertEqual(estado, 200)
        self.assertIn("data-sandbox", html)
        self.assertIn("/sandbox/preparar", html)

    def test_preflight_real_sin_sandbox_avisa(self):
        # Ejecutor real (fábrica no inyectada), sandbox no listo → avisa.
        est = Estado(":memory:")
        orq = Orquestador(est, Path(self.tmp.name) / "ev2.jsonl")
        eid = orq.crear_encargo(
            validar_contrato(contrato_prueba()),
            empresa_id=est.empresa_activa_defecto().id)
        sb = {"listo": False, "llamadas": []}
        app = AplicacionWeb(est, orq, token=TOKEN,
                            ruta_resultado=Path(self.tmp.name) / "r2.json",
                            directorio_salida=self.tmp.name,
                            sandbox_runner=_runner_factory(sb))
        with self.assertRaises(ValueError):
            app.lanzar_corrida(eid, simulacion=False)
        # En simulación no exige sandbox.
        registro = app.lanzar_corrida(eid, simulacion=True)
        self.assertEqual(registro["modo"], "simulacion")
        est.cerrar()


if __name__ == "__main__":
    unittest.main()
