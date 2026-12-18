"""Fase W10: contador de corrida en vivo y «Aprobar siguiente prueba».

Cubre el punto 1 (estado_corrida / /api/corrida / parada por tiempo en la
evidencia) y el punto 3 (aprobación de un solo uso desde un hallazgo
confirmado que lanza la cadena de post-explotación de laboratorio, con
todo en la cadena SHA-256 y el aislamiento por empresa intacto).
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
from optimus.evidencia import verificar as verificar_evidencia
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, crear_servidor
from tests.ayudantes import contrato_prueba

TOKEN = "token-de-prueba-w10"


def _contrato_post():
    """Contrato que habilita la post-explotación: vigente, permite
    post_explotacion y prohíbe exfiltración y destrucción de datos."""
    return contrato_prueba(
        acciones_prohibidas=["dos", "exfiltracion", "destruccion_datos"])


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(":memory:")
        self.evidencia = Path(self.tmp.name) / "evidencia.jsonl"
        self.orquestador = Orquestador(self.estado, self.evidencia)
        self.app = AplicacionWeb(
            self.estado, self.orquestador, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "resultado.json",
            directorio_salida=self.tmp.name)
        self.app._post_paso_s = 0  # sin esperas en las pruebas
        self.encargo_id = self.app.crear_encargo(
            json.dumps(_contrato_post()), presupuesto=0.50)
        self.hid = self.estado.registrar_hallazgo(
            self.encargo_id, "JWT alg=none aceptado (autenticación)",
            "critica", descripcion="Token sin firma aceptado.",
            evidencia="HTTP 200 whoami", cwe="CWE-347",
            host="10.77.0.1", puerto=3000, estado="confirmado").id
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

    def _get(self, ruta):
        con = http.client.HTTPConnection("127.0.0.1", self.puerto,
                                          timeout=10)
        con.request("GET", ruta, headers={"X-Optimus-Token": TOKEN})
        resp = con.getresponse()
        cuerpo = resp.read().decode("utf-8", "replace")
        con.close()
        return resp.status, cuerpo

    def _post(self, ruta, datos, token=True, csrf=True, cookie=False):
        cab = {"Content-Type": "application/x-www-form-urlencoded"}
        if token:
            cab["X-Optimus-Token"] = TOKEN
        if cookie:
            cab["Cookie"] = f"optimus_token={self.app.token}"
        if csrf:
            datos = {**datos, "csrf": self.app.csrf()}
        con = http.client.HTTPConnection("127.0.0.1", self.puerto,
                                          timeout=10)
        con.request("POST", ruta, urllib.parse.urlencode(datos), cab)
        resp = con.getresponse()
        resp.read()
        con.close()
        return resp.status, resp.getheader("Location")

    def _esperar_cadena(self):
        hilo = getattr(self.app, "_hilo_post", None)
        if hilo is not None:
            hilo.join(timeout=10)


class TestContador(_Base):
    def test_estado_inactivo_recien_creado(self):
        snap = self.app.estado_corrida(self.encargo_id)
        self.assertEqual(snap["estado"], "inactivo")
        self.assertFalse(snap["en_curso"])
        self.assertIsNone(snap["transcurrido_s"])

    def test_estado_trabajando_tras_accion_sandbox(self):
        self.estado.registrar_evento(
            self.encargo_id, "accion_sandbox", "nmap -sV en curso")
        snap = self.app.estado_corrida(self.encargo_id)
        self.assertEqual(snap["estado"], "trabajando")
        self.assertFalse(snap["sin_actividad"])

    def test_estado_detenido_tras_parada(self):
        self.orquestador.parada_global(self.encargo_id)
        snap = self.app.estado_corrida(self.encargo_id)
        self.assertEqual(snap["estado"], "detenido")

    def test_api_corrida_json(self):
        estado, cuerpo = self._get(
            f"/api/corrida?encargo={self.encargo_id}")
        self.assertEqual(estado, 200)
        datos = json.loads(cuerpo)
        self.assertEqual(datos["encargo_id"], self.encargo_id)
        for clave in ("estado", "en_curso", "transcurrido_s", "limite_s",
                      "ultimo_hace_s", "sin_actividad"):
            self.assertIn(clave, datos)
        self.assertNotIn(TOKEN, cuerpo)

    def test_contador_en_detalle(self):
        estado, cuerpo = self._get(f"/encargo/{self.encargo_id}")
        self.assertEqual(estado, 200)
        self.assertIn('id="corrida-contador"', cuerpo)
        self.assertIn("data-cc-textos", cuerpo)

    def test_parada_por_tiempo_queda_en_evidencia(self):
        self.orquestador.parada_global(self.encargo_id, motivo="tiempo")
        tipos = [e["evento"].tipo for e in
                 self.estado.eventos_recientes(20,
                                               encargo_id=self.encargo_id)]
        self.assertIn("parada_tiempo", tipos)
        ok, errores = verificar_evidencia(self.evidencia)
        self.assertTrue(ok, errores)


class TestAprobarPrueba(_Base):
    def test_aprobar_lanza_cadena_y_evidencia(self):
        res = self.app.aprobar_prueba_hallazgo(self.hid)
        self.assertTrue(res["ok"], res)
        self.assertIn("aprobacion_id", res)
        self._esperar_cadena()
        tipos = [e["evento"].tipo for e in
                 self.estado.eventos_recientes(50,
                                               encargo_id=self.encargo_id)]
        self.assertIn("aprobacion_aprobada", tipos)
        self.assertIn("aprobacion_consumida", tipos)
        self.assertIn("post_explotacion", tipos)
        # Un hallazgo resumen de la cadena quedó registrado.
        titulos = [h.titulo for h in
                   self.estado.listar_hallazgos(self.encargo_id)]
        self.assertTrue(any("Post-explotación" in t for t in titulos),
                        titulos)
        # Aprobación de un solo uso: queda consumida.
        aprob = self.estado.obtener_aprobacion(res["aprobacion_id"])
        self.assertEqual(aprob.estado, "consumida")
        # La cadena de evidencia SHA-256 sigue íntegra.
        ok, errores = verificar_evidencia(self.evidencia)
        self.assertTrue(ok, errores)

    def test_hallazgo_no_confirmado_no_aprueba(self):
        hid = self.estado.registrar_hallazgo(
            self.encargo_id, "XSS reflejado sin codificar", "alta",
            evidencia="marcador reflejado", cwe="CWE-79",
            host="10.77.0.1", puerto=3000, estado="abierto").id
        res = self.app.aprobar_prueba_hallazgo(hid)
        self.assertFalse(res["ok"])
        self.assertEqual(res["motivo"], "no_confirmado")
        self.assertEqual(self.estado.listar_aprobaciones(self.encargo_id),
                         [])

    def test_fuera_de_contrato_nace_denegada(self):
        # Encargo cuyo contrato NO permite post_explotacion.
        enc2 = self.app.crear_encargo(json.dumps(contrato_prueba(
            acciones_permitidas=["reconocimiento", "reporte"],
            acciones_prohibidas=["dos", "exfiltracion",
                                 "destruccion_datos"])),
            presupuesto=0.50)
        hid = self.estado.registrar_hallazgo(
            enc2, "JWT alg=none aceptado (autenticación)", "critica",
            evidencia="x", host="10.77.0.1", puerto=3000,
            estado="confirmado").id
        res = self.app.aprobar_prueba_hallazgo(hid)
        self.assertFalse(res["ok"])
        self.assertEqual(res["motivo"], "denegada")
        tipos = [e["evento"].tipo for e in
                 self.estado.eventos_recientes(20, encargo_id=enc2)]
        self.assertIn("denegacion", tipos)
        self.assertNotIn("post_explotacion", tipos)

    def test_post_sin_csrf_rechazado(self):
        # Autenticado por cookie (como el navegador) pero sin token CSRF.
        estado, _ = self._post(
            f"/hallazgo/{self.hid}/aprobar", {},
            token=False, csrf=False, cookie=True)
        self.assertEqual(estado, 403)
        # No se creó ninguna aprobación.
        self.assertEqual(self.estado.listar_aprobaciones(self.encargo_id),
                         [])

    def test_post_con_csrf_redirige_al_encargo(self):
        estado, location = self._post(
            f"/hallazgo/{self.hid}/aprobar", {},
            token=False, csrf=True, cookie=True)
        self.assertEqual(estado, 303)
        self.assertIn(f"/encargo/{self.encargo_id}", location)
        self._esperar_cadena()

    def test_aislamiento_por_empresa_404(self):
        otra = self.estado.crear_empresa("Otra S.A.")
        self.app.fijar_empresa(otra.id)
        with self.assertRaises(KeyError):
            self.app.aprobar_prueba_hallazgo(self.hid)


if __name__ == "__main__":
    unittest.main()
