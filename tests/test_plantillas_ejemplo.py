"""Plantillas ejemplo integradas: Website, API, Red interna/AD, WiFi y PC."""

from __future__ import annotations

import http.client
import json
import unittest
import urllib.parse

from optimus.contrato import validar_contrato
from optimus.plantillas_ejemplo import (CLAVES_EJEMPLO,
                                       plantilla_ejemplo,
                                       plantillas_ejemplo)
from tests import test_fase9 as _f9


class TestPlantillasEjemploUnidad(unittest.TestCase):
    def test_seis_ejemplos_con_contrato_valido_y_vigente(self):
        self.assertEqual(CLAVES_EJEMPLO,
                         ("website", "api", "red-ad", "wifi", "pc",
                          "movil"))
        for ejemplo in plantillas_ejemplo("es"):
            contrato = validar_contrato(ejemplo.contrato)
            self.assertTrue(contrato.vigente(), ejemplo.nombre)
            self.assertTrue(ejemplo.descripcion)
            self.assertTrue(ejemplo.configuracion["objetivo"])
            self.assertTrue(ejemplo.configuracion["categoria"])
            self.assertGreater(ejemplo.presupuesto_usd, 0)
            self.assertIn("dos", contrato.acciones_prohibidas)
            self.assertIn("exfiltracion",
                          contrato.acciones_prohibidas)

    def test_placeholders_seguros(self):
        website = plantilla_ejemplo("website")
        self.assertEqual(website.contrato["objetivos"][0]["valor"],
                         "ejemplo.invalid")
        pc = plantilla_ejemplo("pc")
        self.assertTrue(pc.contrato["objetivos"][0]["valor"]
                        .startswith("10.77."))
        wifi = plantilla_ejemplo("wifi")
        objetivo = wifi.contrato["objetivos"][0]
        self.assertTrue(objetivo["valor"].endswith(".invalid"))
        self.assertTrue(objetivo["bssid"].startswith("02:"))
        self.assertIn("desautenticacion",
                      wifi.contrato["acciones_prohibidas"])
        red = plantilla_ejemplo("red-ad")
        valores = [o["valor"] for o in red.contrato["objetivos"]]
        self.assertIn("lab.optimus.invalid", valores)

    def test_seis_idiomas_y_clave_invalida(self):
        for lang in ("es", "en", "zh-CN", "pt-BR", "fr", "de"):
            ejemplos = plantillas_ejemplo(lang)
            self.assertEqual(len(ejemplos), 6, lang)
            for ejemplo in ejemplos:
                validar_contrato(ejemplo.contrato)
                self.assertTrue(ejemplo.nombre, lang)
        with self.assertRaises(KeyError):
            plantilla_ejemplo("no-existe")


class TestPlantillasEjemploWeb(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown
    _pedir = _f9.TestWebProfesional._pedir

    def _post(self, ruta, datos):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        conexion.request("POST", ruta, urllib.parse.urlencode(datos), {
            "X-Optimus-Token": _f9.TOKEN,
            "Content-Type": "application/x-www-form-urlencoded"})
        respuesta = conexion.getresponse()
        respuesta.read()
        conexion.close()
        return respuesta.status

    def test_tarjetas_ejemplo_siempre_visibles(self):
        estado, texto, _ = self._pedir("/encargos")
        self.assertEqual(estado, 200)
        self.assertIn("Plantillas ejemplo", texto)
        for clave in CLAVES_EJEMPLO:
            self.assertIn(f"/encargos?ejemplo={clave}#nuevo", texto)
            self.assertIn(f'action="/plantillas/ejemplo/{clave}"',
                          texto)
        # Formularios de guardar fuera del formulario principal.
        principal = texto.split('id="form-encargo"', 1)[1].split(
            "</form>", 1)[0]
        self.assertNotIn("/plantillas/ejemplo/", principal)

    def test_aplicar_rellena_datos_contrato_y_config(self):
        _, texto, _ = self._pedir("/encargos?ejemplo=website")
        self.assertIn("Plantilla aplicada", texto)
        self.assertIn('data-paso-inicial="2"', texto)
        self.assertIn("ejemplo.invalid", texto)
        self.assertIn("Ejemplo · Website", texto)
        self.assertIn('value="1.50"', texto)
        _, texto, _ = self._pedir("/encargos?ejemplo=red-ad&lang=en")
        self.assertIn("lab.optimus.invalid", texto)
        self.assertIn("Internal network", texto)

    def test_guardar_en_empresa_con_csrf_y_aislamiento(self):
        # Sin CSRF (sesión por cookie) no guarda nada.
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        conexion.request("POST", "/plantillas/ejemplo/wifi", "", {
            "Cookie": f"optimus_token={_f9.TOKEN}",
            "Content-Type": "application/x-www-form-urlencoded"})
        respuesta = conexion.getresponse()
        respuesta.read()
        conexion.close()
        self.assertEqual(respuesta.status, 403)
        self.assertEqual(self.app.plantillas(), [])
        self.assertEqual(self._post("/plantillas/ejemplo/wifi", {
            "csrf": self.app.csrf()}), 303)
        guardadas = self.app.plantillas()
        self.assertEqual(len(guardadas), 1)
        self.assertEqual(guardadas[0].nombre, "Ejemplo · WiFi / LAN con agente local")
        validar_contrato(guardadas[0].contrato)
        # Otra empresa no la ve.
        otra = self.estado.crear_empresa("Otra")
        self.app.fijar_empresa(otra.id)
        self.assertEqual(self.app.plantillas(), [])
        # Clave inválida: 404 y nada guardado.
        self.assertEqual(self._post("/plantillas/ejemplo/nope", {
            "csrf": self.app.csrf()}), 404)
        self.assertEqual(self.app.plantillas(), [])


if __name__ == "__main__":
    unittest.main()
