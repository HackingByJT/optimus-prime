"""Pruebas Fase 7: panel web en localhost (sin red externa).

Servidor real en puerto efímero de loopback, token, listados, crear
encargo inválido/válido, presupuesto, corrida simulada en hilo,
parada global e informe descargable.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path

from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, crear_servidor

from tests.ayudantes import contrato_prueba

TOKEN = "token-de-prueba-fase7"


class _CorridaFalsa:
    def __init__(self, registro):
        self.registro = registro

    def ejecutar(self, encargo_id, **kwargs):
        self.registro.append((encargo_id, kwargs))
        return {"hallazgos": 2, "costo_usd": 0.01, "duracion_min": 0.1,
                "parcial": False, "informe": "informe.md",
                "json": "optimus-resultado.json"}


class TestWebLocalhost(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(":memory:")
        self.orquestador = Orquestador(
            self.estado, Path(self.tmp.name) / "evidencia.jsonl")
        self.corridas = []
        self.app = AplicacionWeb(
            self.estado, self.orquestador, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "optimus-resultado.json",
            directorio_salida=self.tmp.name,
            fabrica_corrida=lambda orq: _CorridaFalsa(self.corridas))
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

    def _pedir(self, metodo, ruta, cuerpo=None, cabeceras=None,
               token=True):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        cab = dict(cabeceras or {})
        if token:
            cab.setdefault("X-Optimus-Token", TOKEN)
        datos = None
        if cuerpo is not None:
            datos = urllib.parse.urlencode(cuerpo)
            cab.setdefault("Content-Type",
                           "application/x-www-form-urlencoded")
        conexion.request(metodo, ruta, body=datos, headers=cab)
        respuesta = conexion.getresponse()
        texto = respuesta.read().decode("utf-8", "replace")
        cabeceras_resp = {k.lower(): v for k, v in respuesta.getheaders()}
        conexion.close()
        return respuesta.status, texto, cabeceras_resp

    def _crear_encargo(self):
        estado, _, cab = self._pedir("POST", "/encargos", {
            "csrf": self.app.csrf(),
            "contrato": json.dumps(contrato_prueba()),
            "presupuesto": "0.50"})
        self.assertEqual(estado, 303)
        return int(cab["location"].rsplit("/", 1)[1])

    # -- acceso y loopback ---------------------------------------------------

    def test_sin_token_solo_login(self):
        estado, texto, _ = self._pedir("GET", "/", token=False)
        self.assertEqual(estado, 401)
        self.assertIn("Acceso", texto)
        self.assertNotIn("Nuevo encargo", texto)
        estado, _, _ = self._pedir("GET", "/api/estado", token=False)
        self.assertEqual(estado, 401)

    def test_token_malo_rechazado_y_bueno_pone_cookie(self):
        estado, texto, _ = self._pedir(
            "POST", "/login", {"token": "malo"}, token=False)
        self.assertEqual(estado, 401)
        self.assertIn("Token no válido", texto)
        estado, _, cab = self._pedir(
            "POST", "/login", {"token": TOKEN}, token=False)
        self.assertEqual(estado, 303)
        self.assertIn("optimus_token=", cab["set-cookie"])
        self.assertIn("HttpOnly", cab["set-cookie"])
        galleta = cab["set-cookie"].split(";")[0]
        estado, texto, _ = self._pedir(
            "GET", "/", cabeceras={"Cookie": galleta}, token=False)
        self.assertEqual(estado, 200)
        self.assertIn("Encargos", texto)

    def test_solo_loopback(self):
        self.assertEqual(self.servidor.server_address[0], "127.0.0.1")
        with self.assertRaises(ValueError):
            crear_servidor(self.app, puerto=0, host="0.0.0.0")

    def test_cabeceras_seguridad_y_sin_recursos_externos(self):
        estado, texto, cab = self._pedir("GET", "/")
        self.assertEqual(estado, 200)
        self.assertIn("default-src 'self'", cab["content-security-policy"])
        self.assertEqual(cab["x-frame-options"], "DENY")
        self.assertNotIn("http://", texto.replace(
            "http://127.0.0.1", ""))
        self.assertNotIn("https://cdn", texto)

    # -- panel -----------------------------------------------------------------

    def test_dashboard_benchmark_modelos_y_evidencia(self):
        self._crear_encargo()
        estado, texto, _ = self._pedir("GET", "/")
        self.assertEqual(estado, 200)
        for esperado in ("Laboratorio de prueba", "91.2", "ARTEX",
                         "deepseek-flash", "deepseek-v4-pro", "qwen3:4b",
                         "Benchmark honesto", "Evidencia"):
            self.assertIn(esperado, texto)

    def test_api_estado_json(self):
        encargo_id = self._crear_encargo()
        estado, texto, cab = self._pedir("GET", "/api/estado")
        self.assertEqual(estado, 200)
        self.assertIn("application/json", cab["content-type"])
        datos = json.loads(texto)
        self.assertEqual(datos["encargos"][0]["id"], encargo_id)
        self.assertEqual(datos["encargos"][0]["presupuesto_usd"], 0.50)
        self.assertEqual(datos["benchmark"]["linea_base"]["indice"], 91.2)
        self.assertEqual(
            {m["nivel"] for m in datos["modelos"]},
            {"eco", "pro", "local"})

    def test_selector_ingles(self):
        estado, texto, _ = self._pedir("GET", "/?lang=en")
        self.assertEqual(estado, 200)
        self.assertIn("Engagements", texto)
        self.assertIn("Honest benchmark", texto)

    # -- acciones ----------------------------------------------------------------

    def test_contrato_invalido_no_crea(self):
        estado, texto, _ = self._pedir("POST", "/encargos", {
            "csrf": self.app.csrf(), "contrato": '{"nombre": 1}'})
        self.assertEqual(estado, 400)
        self.assertIn("Contrato NO válido", texto)
        self.assertEqual(self.estado.listar_encargos(), [])
        estado, _, _ = self._pedir("POST", "/encargos", {
            "csrf": self.app.csrf(), "contrato": "no es json"})
        self.assertEqual(estado, 400)
        self.assertEqual(self.estado.listar_encargos(), [])

    def test_csrf_exigido_con_cookie(self):
        encargo_id = self._crear_encargo()
        estado, _, _ = self._pedir(
            "POST", f"/encargo/{encargo_id}/presupuesto",
            {"tope": "9.99"},
            cabeceras={"Cookie": f"optimus_token={TOKEN}"}, token=False)
        self.assertEqual(estado, 403)
        self.assertEqual(
            self.estado.obtener_encargo(encargo_id).presupuesto_usd, 0.50)

    def test_presupuesto_desde_web(self):
        encargo_id = self._crear_encargo()
        estado, _, _ = self._pedir(
            "POST", f"/encargo/{encargo_id}/presupuesto",
            {"csrf": self.app.csrf(), "tope": "1.25"})
        self.assertEqual(estado, 303)
        self.assertEqual(
            self.estado.obtener_encargo(encargo_id).presupuesto_usd, 1.25)
        estado, texto, _ = self._pedir("GET", f"/encargo/{encargo_id}")
        self.assertIn("US$1.25", texto)

    def test_detalle_hallazgos_con_forma_de_ataque(self):
        encargo_id = self._crear_encargo()
        self.estado.registrar_hallazgo(
            encargo_id, "JWT alg=none aceptado (autenticación)",
            "critica", descripcion="Token sin firma aceptado.",
            evidencia="HTTP 200 whoami", cwe="CWE-347",
            host="10.77.0.1", puerto=3000, estado="confirmado")
        estado, texto, _ = self._pedir("GET", f"/encargo/{encargo_id}")
        self.assertEqual(estado, 200)
        for esperado in ("critica 1", "Cómo se ataca", "Cómo se corrige",
                         "CWE-347", "Tareas", "Denegaciones"):
            self.assertIn(esperado, texto)

    def test_corrida_simulada_en_hilo(self):
        encargo_id = self._crear_encargo()
        estado, _, _ = self._pedir(
            "POST", f"/encargo/{encargo_id}/corrida",
            {"csrf": self.app.csrf(), "modo": "simulacion",
             "iteraciones": "3", "concurrencia": "2",
             "distribuidor": "1"})
        self.assertEqual(estado, 303)
        for _ in range(100):
            if self.app._corridas[encargo_id]["estado"] != "en_curso":
                break
            time.sleep(0.02)
        registro = self.app._corridas[encargo_id]
        self.assertEqual(registro["estado"], "completada")
        self.assertTrue(self.corridas[0][1]["simulacion"])
        estado, texto, _ = self._pedir("GET", f"/encargo/{encargo_id}")
        self.assertIn("completada", texto)

    def test_parada_global_y_reanudar(self):
        encargo_id = self._crear_encargo()
        estado, _, _ = self._pedir(
            "POST", f"/encargo/{encargo_id}/detener",
            {"csrf": self.app.csrf()})
        self.assertEqual(estado, 303)
        self.assertTrue(self.estado.obtener_encargo(encargo_id).detenido)
        estado, _, _ = self._pedir(
            "POST", f"/encargo/{encargo_id}/reanudar",
            {"csrf": self.app.csrf()})
        self.assertEqual(estado, 303)
        self.assertFalse(self.estado.obtener_encargo(encargo_id).detenido)

    def test_informe_descargable(self):
        encargo_id = self._crear_encargo()
        estado, texto, cab = self._pedir(
            "POST", f"/encargo/{encargo_id}/informe",
            {"csrf": self.app.csrf()})
        self.assertEqual(estado, 200)
        self.assertIn("attachment", cab["content-disposition"])
        self.assertIn("# Informe de encargo", texto)
        self.assertTrue(
            (Path(self.tmp.name) / f"informe-{encargo_id}.md").exists())

    def test_encargo_inexistente_404(self):
        estado, _, _ = self._pedir("GET", "/encargo/999")
        self.assertEqual(estado, 404)


if __name__ == "__main__":
    unittest.main()
