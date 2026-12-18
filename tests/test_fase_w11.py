"""Fase W11: tráfico HTTP petición/respuesta como evidencia de primera
clase, redactado, acotado, enlazado a hallazgos y citado en el informe.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from optimus import estado as mod_estado
from optimus.contrato import validar_contrato
from optimus.ejecutor_sandbox import EjecutorSandbox
from optimus.especialistas import Reporte
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, crear_servidor
from tests.ayudantes import contrato_prueba

TOKEN = "token-w11"


def _montar():
    tmp = tempfile.TemporaryDirectory()
    est = Estado(":memory:")
    emp = est.empresa_activa_defecto()
    orq = Orquestador(est, Path(tmp.name) / "ev.jsonl")
    eid = orq.crear_encargo(validar_contrato(contrato_prueba()),
                            empresa_id=emp.id)
    return tmp, est, emp, orq, eid


class TestEstadoIntercambios(unittest.TestCase):
    def setUp(self):
        self.tmp, self.est, self.emp, self.orq, self.eid = _montar()

    def tearDown(self):
        self.est.cerrar()
        self.tmp.cleanup()

    def _reg(self, **kw):
        base = dict(herramienta="curl", url="http://10.77.0.1:3000/x",
                    metodo="GET", host="10.77.0.1", puerto=3000,
                    estado_codigo=200)
        base.update(kw)
        return self.est.registrar_intercambio(self.eid, **base)

    def test_redaccion_secretos_en_cabeceras_y_cuerpo(self):
        x = self._reg(
            req_cabeceras="Authorization: Bearer SECRETO123\nAccept: */*",
            req_cuerpo="password=hunter2",
            resp_cabeceras="HTTP/1.1 200 OK\nSet-Cookie: token=abc.def.ghi")
        self.assertNotIn("SECRETO123", x.req_cabeceras)
        self.assertNotIn("hunter2", x.req_cuerpo)
        self.assertNotIn("abc.def.ghi", x.resp_cabeceras)
        self.assertIn("[REDACTADO]", x.req_cabeceras)

    def test_filtros_y_aislamiento(self):
        self._reg(metodo="GET", estado_codigo=200)
        self._reg(metodo="POST", estado_codigo=404, host="10.77.0.9")
        self.assertEqual(len(self.est.listar_intercambios(
            self.eid, empresa_id=self.emp.id)), 2)
        self.assertEqual(len(self.est.listar_intercambios(
            self.eid, metodo="POST", empresa_id=self.emp.id)), 1)
        self.assertEqual(len(self.est.listar_intercambios(
            self.eid, estado=404, empresa_id=self.emp.id)), 1)
        self.assertEqual(len(self.est.listar_intercambios(
            self.eid, host="10.77.0.9", empresa_id=self.emp.id)), 1)
        # Otra empresa no ve nada.
        self.assertEqual(self.est.listar_intercambios(
            self.eid, empresa_id=self.emp.id + 999), [])

    def test_cuerpo_acotado_por_bytes(self):
        grande = "A" * (mod_estado.MAX_BYTES_CUERPO_INTERCAMBIO + 500)
        x = self._reg(resp_cuerpo=grande)
        self.assertLessEqual(
            len(x.resp_cuerpo.encode("utf-8")),
            mod_estado.MAX_BYTES_CUERPO_INTERCAMBIO + 32)
        self.assertIn("recortado", x.resp_cuerpo)

    def test_retencion_por_encargo(self):
        tope = mod_estado.MAX_INTERCAMBIOS_POR_ENCARGO
        mod_estado.MAX_INTERCAMBIOS_POR_ENCARGO = 5
        try:
            for i in range(8):
                self._reg(url=f"http://10.77.0.1:3000/x{i}")
            self.assertEqual(self.est.contar_intercambios(
                self.eid, empresa_id=self.emp.id), 5)
        finally:
            mod_estado.MAX_INTERCAMBIOS_POR_ENCARGO = tope

    def test_vinculo_por_tarea_al_registrar_hallazgo(self):
        tarea = self.est.crear_tarea(
            self.eid, "reconocimiento", "web", "Probar login",
            "reconocimiento")
        self._reg(tarea_id=tarea.id)
        h = self.est.registrar_hallazgo(
            self.eid, "JWT alg=none", "critica", host="10.77.0.1",
            puerto=3000, tarea_id=tarea.id, estado="confirmado")
        enlazados = self.est.listar_intercambios(
            self.eid, hallazgo_id=h.id, empresa_id=self.emp.id)
        self.assertEqual(len(enlazados), 1)


class TestCapturaSandbox(unittest.TestCase):
    def setUp(self):
        self.tmp, self.est, self.emp, self.orq, self.eid = _montar()
        self.ej = EjecutorSandbox(self.orq, contenedor="x")

    def tearDown(self):
        self.est.cerrar()
        self.tmp.cleanup()

    def test_curl_captura_peticion_respuesta_y_redacta(self):
        salida = ("HTTP/1.1 200 OK\r\nSet-Cookie: token=zzz.yyy.xxx\r\n"
                  "\r\n{\"user\":\"admin\"}")
        self.ej.proceso = lambda cmd, t: (0, salida)
        argv = ["curl", "-s", "-i", "-X", "POST", "-H",
                "Authorization: Bearer SECRETO", "-d", "q=1",
                "http://10.77.0.1:3000/rest/login"]
        r = self.ej.ejecutar(self.eid, argv, accion="explotacion")
        self.assertEqual(r["estado"], "ejecutado")
        xs = self.est.listar_intercambios(self.eid, empresa_id=self.emp.id)
        self.assertEqual(len(xs), 1)
        x = xs[0]
        self.assertEqual(x.metodo, "POST")
        self.assertEqual(x.estado_codigo, 200)
        self.assertIsNotNone(x.duracion_ms)
        self.assertNotIn("SECRETO", x.req_cabeceras)
        self.assertNotIn("zzz.yyy.xxx", x.resp_cabeceras)
        self.assertIn("admin", x.resp_cuerpo)
        self.assertFalse(x.simulado)

    def test_simulacion_se_marca_sin_trafico_real(self):
        argv = ["curl", "-s", "-i", "http://10.77.0.1:3000/"]
        self.ej.ejecutar(self.eid, argv, accion="explotacion",
                         simulacion=True)
        xs = self.est.listar_intercambios(self.eid, empresa_id=self.emp.id)
        self.assertEqual(len(xs), 1)
        self.assertTrue(xs[0].simulado)

    def test_nmap_no_genera_intercambio_http(self):
        self.ej.proceso = lambda cmd, t: (0, "Nmap scan report")
        self.ej.ejecutar(self.eid, ["nmap", "-sV", "10.77.0.1"],
                         accion="reconocimiento")
        self.assertEqual(self.est.listar_intercambios(
            self.eid, empresa_id=self.emp.id), [])


class TestPanelTrafico(unittest.TestCase):
    def setUp(self):
        self.tmp, self.est, self.emp, self.orq, self.eid = _montar()
        self.app = AplicacionWeb(
            self.est, self.orq, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "r.json",
            directorio_salida=self.tmp.name)
        self.est.registrar_intercambio(
            self.eid, herramienta="curl", metodo="GET",
            url="http://10.77.0.1:3000/rest/user",
            host="10.77.0.1", puerto=3000, estado_codigo=200,
            req_cabeceras="Authorization: Bearer SECRETO",
            resp_cuerpo='{"ok":true}')
        self.srv = crear_servidor(self.app, puerto=0)
        self.puerto = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever,
                         daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.est.cerrar()
        self.tmp.cleanup()

    def _get(self, ruta):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", ruta, headers={"X-Optimus-Token": TOKEN})
        r = c.getresponse()
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r.status, cuerpo

    def test_detalle_muestra_intercambios_sin_secreto(self):
        estado, cuerpo = self._get(f"/encargo/{self.eid}")
        self.assertEqual(estado, 200)
        self.assertIn("data-intercambios", cuerpo)
        self.assertIn("/rest/user", cuerpo)
        self.assertNotIn("SECRETO", cuerpo)
        self.assertIn("[REDACTADO]", cuerpo)

    def test_api_intercambios_del_app(self):
        datos = self.app.intercambios_http(self.eid)
        self.assertEqual(len(datos), 1)
        self.assertEqual(datos[0]["metodo"], "GET")
        self.assertEqual(datos[0]["estado"], 200)


class TestInformeCitaIntercambio(unittest.TestCase):
    def test_informe_cita_intercambio_y_curl(self):
        tmp, est, emp, orq, eid = _montar()
        try:
            tarea = est.crear_tarea(eid, "explotacion", "web", "Login", "explotacion")
            est.registrar_intercambio(
                eid, herramienta="curl", metodo="POST",
                url="http://10.77.0.1:3000/rest/login",
                host="10.77.0.1", puerto=3000, estado_codigo=200,
                tarea_id=tarea.id, req_cuerpo="q=1")
            est.registrar_hallazgo(
                eid, "JWT alg=none aceptado", "critica",
                host="10.77.0.1", puerto=3000, tarea_id=tarea.id,
                estado="confirmado")
            informe = Reporte(orq).generar_informe(eid)
            self.assertIn("Intercambio probatorio", informe)
            self.assertIn("POST http://10.77.0.1:3000/rest/login", informe)
            self.assertIn("curl", informe)
        finally:
            est.cerrar()
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
