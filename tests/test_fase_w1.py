"""Pruebas Fase W1: SSE, pestañas, Ctrl+K, toasts y tráfico.

Sin red externa: servidor real en loopback puerto efímero.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, _redactar, crear_servidor

from tests.ayudantes import contrato_prueba

TOKEN = "token-w1-de-prueba"


class TestFaseW1(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(":memory:")
        self.orquestador = Orquestador(
            self.estado, Path(self.tmp.name) / "evidencia.jsonl")
        self.app = AplicacionWeb(
            self.estado, self.orquestador, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "optimus-resultado.json",
            directorio_salida=self.tmp.name)
        self.app.sse_latido_s = 0.2
        self.app.sse_sondeo_s = 0.05
        self.encargo_id = self.app.crear_encargo(
            json.dumps(contrato_prueba()), presupuesto=0.50)
        self.hallazgo = self.estado.registrar_hallazgo(
            self.encargo_id, "JWT alg=none aceptado", "critica",
            evidencia="HTTP 200 con token sin firma; api_key=sk-secreto123456",
            cwe="CWE-347", host="10.77.0.1", puerto=3000,
            estado="confirmado")
        self.ev1 = self.estado.registrar_evento(
            self.encargo_id, "accion",
            "GET /rest/user/whoami con Bearer abcdefgh12345678",
            datos={"tarea_id": 999, "token": "no-debe-salir"},
            hash_evidencia="a" * 64)
        self.ev2 = self.estado.registrar_evento(
            self.encargo_id, "hallazgo", "JWT alg=none aceptado",
            hash_evidencia="b" * 64)
        self.servidor = crear_servidor(self.app, puerto=0)
        self.puerto = self.servidor.server_address[1]
        self.hilo = threading.Thread(
            target=self.servidor.serve_forever, daemon=True)
        self.hilo.start()

    def tearDown(self):
        self.servidor.shutdown()
        self.servidor.server_close()
        self.estado.cerrar()
        self.tmp.cleanup()

    def _pedir(self, ruta, token=TOKEN, cabeceras=None):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        cab = dict(cabeceras or {})
        if token:
            cab.setdefault("X-Optimus-Token", TOKEN)
        conexion.request("GET", ruta, headers=cab)
        respuesta = conexion.getresponse()
        texto = respuesta.read().decode("utf-8", "replace")
        cabeceras_resp = {k.lower(): v
                          for k, v in respuesta.getheaders()}
        conexion.close()
        return respuesta.status, texto, cabeceras_resp

    def _leer_sse(self, ruta, cabeceras=None, lineas=12):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=5)
        cab = {"X-Optimus-Token": TOKEN}
        cab.update(cabeceras or {})
        conexion.request("GET", ruta, headers=cab)
        respuesta = conexion.getresponse()
        leidas = []
        try:
            for _ in range(lineas):
                linea = respuesta.readline().decode("utf-8", "replace")
                if not linea:
                    break
                leidas.append(linea)
                if any(x.startswith("data:") for x in leidas) and \
                        ": latido" in "".join(leidas):
                    break
        finally:
            conexion.close()
        return respuesta.status, "".join(leidas), {
            k.lower(): v for k, v in respuesta.getheaders()}

    def test_redaccion_secretos(self):
        texto = _redactar(
            "sk-abcdefgh12345678 Bearer abcdefgh1234 "
            "password=hunter2 token: abc123")
        self.assertNotIn("abcdefgh12345678", texto)
        self.assertNotIn("hunter2", texto)
        self.assertNotIn("abc123", texto)
        self.assertIn("[redactado]", texto)

    def test_sse_cursor_heartbeat_y_sin_secretos(self):
        estado, texto, cab = self._leer_sse(
            f"/api/eventos?encargo={self.encargo_id}&desde={self.ev1.id}")
        self.assertEqual(estado, 200)
        self.assertIn("text/event-stream", cab["content-type"])
        self.assertIn(f"id: {self.ev2.id}", texto)
        self.assertNotIn(f"id: {self.ev1.id}\n", texto)
        self.assertIn(": latido", texto)
        self.assertNotIn("no-debe-salir", texto)
        self.assertNotIn(TOKEN, texto)

    def test_sse_reanudacion_last_event_id(self):
        estado, texto, _ = self._leer_sse(
            f"/api/eventos?encargo={self.encargo_id}",
            cabeceras={"Last-Event-ID": str(self.ev2.id)})
        self.assertEqual(estado, 200)
        self.assertNotIn("data:", texto)  # nada nuevo tras el cursor
        self.assertIn(": latido", texto)

    def test_sse_exige_autenticacion_y_encargo_existente(self):
        estado, _, _ = self._pedir("/api/eventos?encargo=1", token=None)
        self.assertEqual(estado, 401)
        estado, _, _ = self._pedir("/api/eventos?encargo=9999")
        self.assertEqual(estado, 404)
        estado, _, _ = self._pedir("/api/buscar?q=jwt", token=None)
        self.assertEqual(estado, 401)

    def test_buscar_global_ctrl_k(self):
        estado, texto, _ = self._pedir("/api/buscar?q=CWE-347")
        self.assertEqual(estado, 200)
        datos = json.loads(texto)
        titulos = [r["titulo"] for r in datos["resultados"]]
        self.assertTrue(any("JWT" in t for t in titulos))
        self.assertNotIn("sk-secreto", texto)
        estado, texto, _ = self._pedir("/")
        self.assertEqual(estado, 200)
        for esperado in ('id="paleta-fondo"', 'id="paleta-entrada"',
                         "Ctrl K", 'id="toasts"', "esqueleto"):
            self.assertIn(esperado, texto)

    def test_detalle_pestanas_y_trafico_enlazado(self):
        estado, texto, cab = self._pedir(f"/encargo/{self.encargo_id}")
        self.assertEqual(estado, 200)
        for esperado in ('data-pestana="operacion"',
                         'data-pestana="hallazgos"',
                         'data-pestana="trafico"',
                         'data-pestana="activos"',
                         'data-pestana="presupuesto"',
                         'id="actividad-vivo"',
                         "Tráfico / Evidencia",
                         f'href="#h-{self.hallazgo.id}"',
                         "Hash de evidencia"):
            self.assertIn(esperado, texto)
        self.assertNotIn("sk-secreto123456", texto)
        self.assertNotIn("no-debe-salir", texto)
        self.assertIn("frame-ancestors 'none'",
                      cab["content-security-policy"])
        self.assertEqual(cab["x-frame-options"], "DENY")

    def test_trafico_evidencia_enlaza_hallazgo(self):
        items = self.app.trafico_evidencia(self.encargo_id)
        enlazados = [i for i in items
                     if i["hallazgo_id"] == self.hallazgo.id]
        self.assertGreaterEqual(len(enlazados), 2)
        self.assertTrue(any(i["hash_evidencia"] for i in enlazados))

    def test_cinco_disenos_grafo_intactos(self):
        estado, texto, _ = self._pedir(
            f"/activos?encargo={self.encargo_id}")
        self.assertEqual(estado, 200)
        for diseno in ("Flujo", "Radial", "Red viva", "Árbol",
                       "Constelación"):
            self.assertIn(diseno, texto)


if __name__ == "__main__":
    unittest.main()
