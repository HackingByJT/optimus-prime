"""Fase W29: importar capturas del agente desde el panel WiFi.

Añade al panel (pestaña WiFi, ruta /wifi) un formulario POST con CSRF
para subir el JSON del agente local (``optimus agente importar``) y/o un
CSV de airodump (``optimus wifi analizar-csv``) y registrarlos en el
encargo elegido, reutilizando la lógica existente, aislado por empresa,
validando contra el contrato (fuera de alcance nace denegado) y sin
tocar la seguridad del panel (solo 127.0.0.1, token, CSRF, CSP,
X-Frame-Options).
"""

from __future__ import annotations

import http.client
import json
import threading
import unittest
import uuid
from pathlib import Path

from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import (AplicacionWeb, _parsear_multipart, _TEXTOS,
                         crear_servidor)
from optimus.web_idiomas import IDIOMAS

from tests.ayudantes import contrato_prueba

TOKEN = "token-w29"

WIFI_BSSID = "AA:BB:CC:DD:EE:FF"
WIFI_SSID = "CasaLab"

CSV_AIRODUMP = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, "
    "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, "
    "ESSID, Key\r\n"
    f"{WIFI_BSSID}, 2026-01-01 00:00:00, 2026-01-01 00:01:00, 6, 54, WEP, "
    f"WEP, , -40, 120, 0, 0.0.0.0, 7, {WIFI_SSID}, \r\n"
    "11:22:33:44:55:66, 2026-01-01 00:00:00, 2026-01-01 00:01:00, 11, 54, "
    "WPA2, CCMP, PSK, -60, 80, 0, 0.0.0.0, 6, VecinoX, \r\n")


def _agente_json(hosts_hallazgos: list[dict]) -> str:
    return json.dumps({
        "esquema": "optimus-agente-local/1",
        "contrato": "Laboratorio de prueba",
        "generado": "2026-01-01T00:00:00+00:00",
        "sistema": "Linux",
        "hosts": [], "aps_propios": [], "aps_ajenos_no_auditados": 0,
        "hallazgos": hosts_hallazgos,
        "resumen": {"hosts": 0, "aps_propios": 0,
                    "hallazgos": len(hosts_hallazgos)},
    })


def _multipart(campos: dict[str, str]) -> tuple[bytes, str]:
    """Construye un cuerpo multipart/form-data con los campos dados."""
    limite = "----w29-" + uuid.uuid4().hex
    partes = []
    for nombre, valor in campos.items():
        partes.append(f"--{limite}\r\n".encode())
        if nombre in ("agente_json", "captura_csv"):
            partes.append(
                f'Content-Disposition: form-data; name="{nombre}"; '
                f'filename="{nombre}.dat"\r\n'
                "Content-Type: text/plain\r\n\r\n".encode())
        else:
            partes.append(
                f'Content-Disposition: form-data; name="{nombre}"\r\n\r\n'
                .encode())
        partes.append(valor.encode("utf-8") + b"\r\n")
    partes.append(f"--{limite}--\r\n".encode())
    return b"".join(partes), f"multipart/form-data; boundary={limite}"


class _Base(unittest.TestCase):
    def setUp(self):
        self.estado = Estado(":memory:")
        self.ruta_ev = Path("/tmp") / f"w29-{uuid.uuid4().hex}.jsonl"
        self.orq = Orquestador(self.estado, self.ruta_ev)
        self.app = AplicacionWeb(
            self.estado, self.orq, token=TOKEN,
            ruta_resultado=Path("/tmp") / f"w29-{uuid.uuid4().hex}.json",
            directorio_salida="/tmp")
        contrato = contrato_prueba(objetivos=[
            {"tipo": "ip", "valor": "10.77.0.1", "puertos": [3000]},
            {"tipo": "wifi", "valor": WIFI_SSID, "bssid": WIFI_BSSID},
        ])
        self.encargo_id = self.app.crear_encargo(
            json.dumps(contrato), presupuesto=0.50)
        self.srv = crear_servidor(self.app, puerto=0)
        self.puerto = self.srv.server_address[1]
        self.hilo = threading.Thread(
            target=self.srv.serve_forever, daemon=True)
        self.hilo.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.estado.cerrar()
        self.ruta_ev.unlink(missing_ok=True)

    def _get(self, ruta, cookie=None, token=True):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        cab = {}
        if token:
            cab["X-Optimus-Token"] = TOKEN
        if cookie:
            cab["Cookie"] = cookie
        c.request("GET", ruta, headers=cab)
        r = c.getresponse()
        texto = r.read().decode("utf-8", "replace")
        hdr = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        return r.status, texto, hdr

    def _post_multipart(self, ruta, campos, token=True, cookie=None,
                        cuerpo=None, tipo=None):
        if cuerpo is None:
            cuerpo, tipo = _multipart(campos)
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        cab = {"Content-Type": tipo}
        if token:
            cab["X-Optimus-Token"] = TOKEN
        if cookie:
            cab["Cookie"] = cookie
        c.request("POST", ruta, cuerpo, cab)
        r = c.getresponse()
        texto = r.read().decode("utf-8", "replace")
        hdr = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        return r.status, texto, hdr


class TestMultipart(unittest.TestCase):
    def test_parsea_campos_y_archivos(self):
        cuerpo, tipo = _multipart({
            "csrf": "tok", "encargo_id": "7",
            "agente_json": '{"a":1}'})
        d = _parsear_multipart(cuerpo, tipo)
        self.assertEqual(d["csrf"], "tok")
        self.assertEqual(d["encargo_id"], "7")
        self.assertEqual(d["agente_json"], '{"a":1}')

    def test_sin_boundary_devuelve_vacio(self):
        self.assertEqual(_parsear_multipart(b"x", "multipart/form-data"), {})

    def test_primer_valor_gana_y_ignora_sin_nombre(self):
        cuerpo = (b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"
                  b"1\r\n--B\r\nContent-Disposition: form-data; "
                  b"name=\"a\"\r\n\r\n2\r\n--B--\r\n")
        self.assertEqual(
            _parsear_multipart(cuerpo, "multipart/form-data; boundary=B"),
            {"a": "1"})


class TestFormularioWifi(_Base):
    def test_get_muestra_formulario_de_importar(self):
        estado, texto, _ = self._get("/wifi")
        self.assertEqual(estado, 200)
        self.assertIn('action="/wifi/importar"', texto)
        self.assertIn('enctype="multipart/form-data"', texto)
        self.assertIn('name="csrf"', texto)
        self.assertIn('name="agente_json"', texto)
        self.assertIn('name="captura_csv"', texto)
        self.assertIn(_TEXTOS["es"]["wifi_importar_boton"], texto)
        self.assertIn(f'value="{self.encargo_id}"', texto)

    def test_cabeceras_de_seguridad_intactas(self):
        _, _, hdr = self._get("/wifi")
        self.assertEqual(hdr.get("x-frame-options"), "DENY")
        self.assertIn("frame-ancestors 'none'",
                      hdr.get("content-security-policy", ""))
        self.assertIn("form-action 'self'",
                      hdr.get("content-security-policy", ""))
        self.assertEqual(hdr.get("x-content-type-options"), "nosniff")


class TestImportarJSON(_Base):
    def test_importa_json_en_alcance_y_deniega_fuera(self):
        texto = _agente_json([
            {"titulo": "RDP expuesto en 10.77.0.1:3000", "severidad": "media",
             "cwe": "CWE-200", "host": "10.77.0.1", "puerto": 3000,
             "descripcion": "x", "evidencia": "TCP abierto"},
            {"titulo": "Telnet en 8.8.8.8:23", "severidad": "alta",
             "cwe": "CWE-200", "host": "8.8.8.8", "puerto": 23,
             "descripcion": "x", "evidencia": "fuera de alcance"},
        ])
        estado, cuerpo, hdr = self._post_multipart(
            "/wifi/importar",
            {"csrf": self.app.csrf(), "encargo_id": str(self.encargo_id),
             "agente_json": texto})
        self.assertEqual(estado, 303)
        self.assertEqual(hdr["location"].split("?")[0], "/wifi")
        hallazgos = self.estado.listar_hallazgos(self.encargo_id)
        titulos = [h.titulo for h in hallazgos]
        self.assertIn("RDP expuesto en 10.77.0.1:3000", titulos)
        self.assertNotIn("Telnet en 8.8.8.8:23", titulos)
        # El fuera de alcance quedó como denegación en la evidencia.
        deneg = self.estado.listar_eventos(self.encargo_id, "denegacion")
        self.assertTrue(deneg)

    def test_json_invalido_redirige_con_error(self):
        estado, _, hdr = self._post_multipart(
            "/wifi/importar",
            {"csrf": self.app.csrf(), "encargo_id": str(self.encargo_id),
             "agente_json": "{no es json"})
        self.assertEqual(estado, 303)
        self.assertIn("error=", hdr["location"])

    def test_esquema_no_valido_redirige_con_error(self):
        estado, _, hdr = self._post_multipart(
            "/wifi/importar",
            {"csrf": self.app.csrf(), "encargo_id": str(self.encargo_id),
             "agente_json": json.dumps({"esquema": "otro", "hallazgos": []})})
        self.assertEqual(estado, 303)
        self.assertIn("error=", hdr["location"])


class TestImportarCSV(_Base):
    def test_importa_csv_airodump_y_cuenta_ajenos_como_denegados(self):
        estado, _, hdr = self._post_multipart(
            "/wifi/importar",
            {"csrf": self.app.csrf(), "encargo_id": str(self.encargo_id),
             "captura_csv": CSV_AIRODUMP})
        self.assertEqual(estado, 303)
        hallazgos = self.estado.listar_hallazgos(self.encargo_id)
        # El AP propio WEP genera hallazgo; el ajeno no se audita.
        self.assertTrue(any("WEP" in h.titulo or "Cifrado" in h.titulo
                            for h in hallazgos))
        self.assertFalse(any("VecinoX" in h.titulo for h in hallazgos))
        deneg = self.estado.listar_eventos(self.encargo_id, "denegacion")
        self.assertTrue(deneg)

    def test_metodo_directo_reutiliza_logica(self):
        resumen = self.app.importar_captura_wifi(
            self.encargo_id, csv_texto=CSV_AIRODUMP)
        self.assertGreaterEqual(resumen["registrados"], 1)
        self.assertEqual(resumen["denegados"], 1)
        self.assertIn("airodump", resumen["fuentes"])


class TestValidaciones(_Base):
    def test_sin_archivos_muestra_mensaje(self):
        estado, _, hdr = self._post_multipart(
            "/wifi/importar",
            {"csrf": self.app.csrf(), "encargo_id": str(self.encargo_id)})
        self.assertEqual(estado, 303)
        self.assertIn("error=", hdr["location"])

    def test_sin_encargo_muestra_mensaje(self):
        estado, _, hdr = self._post_multipart(
            "/wifi/importar",
            {"csrf": self.app.csrf(), "encargo_id": "",
             "agente_json": _agente_json([])})
        self.assertEqual(estado, 303)
        self.assertIn("error=", hdr["location"])

    def test_csrf_obligatorio_con_cookie(self):
        cuerpo, tipo = _multipart({
            "encargo_id": str(self.encargo_id),
            "agente_json": _agente_json([])})
        estado, _, _ = self._post_multipart(
            "/wifi/importar", {}, token=False,
            cookie=f"optimus_token={TOKEN}", cuerpo=cuerpo, tipo=tipo)
        self.assertEqual(estado, 403)

    def test_sin_token_rechaza(self):
        estado, _, _ = self._post_multipart(
            "/wifi/importar",
            {"csrf": self.app.csrf(), "encargo_id": str(self.encargo_id),
             "agente_json": _agente_json([])}, token=False)
        self.assertEqual(estado, 401)


class TestAislamientoEmpresa(_Base):
    def test_encargo_de_otra_empresa_da_404(self):
        otra = self.estado.crear_empresa("Otra empresa")
        self.app.fijar_empresa(otra.id)
        contrato = contrato_prueba(objetivos=[
            {"tipo": "wifi", "valor": WIFI_SSID, "bssid": WIFI_BSSID}])
        ajeno = self.app.crear_encargo(json.dumps(contrato))
        # Volvemos a la empresa 1 y pedimos importar al encargo ajeno.
        self.app.fijar_empresa(1)
        estado, _, _ = self._post_multipart(
            "/wifi/importar",
            {"csrf": self.app.csrf(), "encargo_id": str(ajeno),
             "agente_json": _agente_json([])},
            cookie="optimus_empresa=1")
        self.assertEqual(estado, 404)

    def test_metodo_directo_aisla_por_empresa(self):
        otra = self.estado.crear_empresa("Otra empresa 2")
        self.app.fijar_empresa(otra.id)
        ajeno = self.app.crear_encargo(json.dumps(contrato_prueba()))
        self.app.fijar_empresa(1)
        with self.assertRaises(KeyError):
            self.app.importar_captura_wifi(
                ajeno, csv_texto=CSV_AIRODUMP)


class TestI18n(unittest.TestCase):
    def test_claves_nuevas_en_los_seis_idiomas(self):
        claves = ("wifi_importar_titulo", "wifi_importar_boton",
                  "wifi_importar_ok", "wifi_importar_denegado",
                  "wifi_importar_sin_encargo", "wifi_importar_formatos")
        for codigo, _ in IDIOMAS:
            for clave in claves:
                self.assertIn(clave, _TEXTOS[codigo], (codigo, clave))
        # Marcadores con paridad entre idiomas.
        for codigo, _ in IDIOMAS:
            self.assertIn("{hallazgos}", _TEXTOS[codigo]["wifi_importar_ok"])
            self.assertIn("{n}", _TEXTOS[codigo]["wifi_importar_denegado"])


if __name__ == "__main__":
    unittest.main()
