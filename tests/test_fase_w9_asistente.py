"""Fase W9: asistente guiado de Nuevo encargo (presentación sobre W8)."""

from __future__ import annotations

import http.client
import json
import re
import unittest
import urllib.parse

from optimus import web
from optimus.web_asistente_textos import ASISTENTE
from tests import test_fase9 as _f9
from tests.ayudantes import contrato_prueba


class TestAsistenteEstatico(unittest.TestCase):
    def test_js_sin_innerhtml_ni_cierre_de_script(self):
        self.assertNotIn("innerHTML", web._JS_ASISTENTE)
        self.assertNotIn("</script", web._JS_ASISTENTE.lower())
        self.assertNotIn("eval(", web._JS_ASISTENTE)

    def test_css_respeta_movimiento_reducido_y_tactil(self):
        css = web._CSS_ASISTENTE
        self.assertIn("prefers-reduced-motion", css)
        self.assertIn("pointer:coarse", css.replace(" ", ""))
        self.assertIn("44px", css)
        self.assertNotIn("http://", css)
        self.assertNotIn("https://", css)
        self.assertNotIn("@import", css)

    def test_textos_en_los_seis_idiomas_con_mismas_claves(self):
        self.assertEqual(set(ASISTENTE),
                         {"es", "en", "zh-CN", "pt-BR", "fr", "de"})
        base = ASISTENTE["es"]
        for codigo, textos in ASISTENTE.items():
            self.assertEqual(set(textos), set(base), codigo)
            for clave, valor in base.items():
                self.assertEqual(
                    set(re.findall(r"\{(\w+)\}", valor)),
                    set(re.findall(r"\{(\w+)\}", textos[clave])),
                    f"{codigo}:{clave}")


class TestAsistenteWeb(unittest.TestCase):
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

    def _guardar(self, nombre="Pulso web"):
        return self._post("/plantillas", {
            "csrf": self.app.csrf(), "plantilla_nombre": nombre,
            "nombre_encargo": nombre, "categoria": "web",
            "descripcion": "Prueba autorizada",
            "contrato": json.dumps(contrato_prueba()),
            "presupuesto": "0.50", "concurrencia": "2",
            "iteraciones": "3", "modelo": "eco",
            "cuenta_usuario": "auditor",
            "cuenta_clave": "clave-que-no-se-guarda"})

    def test_estructura_de_cinco_pasos_y_barra(self):
        estado, texto, _ = self._pedir("/encargos")
        self.assertEqual(estado, 200)
        self.assertIn("data-asistente", texto)
        for n in range(1, 6):
            self.assertIn(f'id="asis-paso-{n}"', texto)
            self.assertIn(f'href="#asis-paso-{n}"', texto)
        self.assertIn('role="progressbar"', texto)
        self.assertIn('class="asis-barra"', texto)
        self.assertIn("data-crear", texto)
        self.assertIn('data-guardar-barra', texto)
        self.assertGreaterEqual(texto.count('formaction="/plantillas"'), 2)
        self.assertIn('id="asis-dialogo"', texto)
        self.assertIn('class="zona-soltar"', texto)
        # Sin plantillas: estado vacío con llamada a la acción.
        self.assertIn("asis-vacio", texto)
        # El CSS del asistente solo viaja en /encargos.
        self.assertIn(".asis-barra", texto)
        _, resumen, _ = self._pedir("/")
        self.assertNotIn(".asis-barra", resumen)

    def test_campos_w8_conservados(self):
        _, texto, _ = self._pedir("/encargos")
        formulario = texto.split('id="form-encargo"', 1)[1].split(
            "</form>", 1)[0]
        for campo in ("csrf", "nombre_encargo", "categoria",
                      "descripcion", "objetivo", "contrato",
                      "presupuesto", "modelo", "concurrencia",
                      "iteraciones", "tiempo_limite_min", "modo",
                      "cobertura_activos", "cuenta_usuario", "cuenta_rol",
                      "cuenta_clave", "plantilla_nombre"):
            self.assertIn(f'name="{campo}"', formulario, campo)
        self.assertIn('action="/encargos"', texto)
        # El archivo se lee en el navegador y rellena el textarea.
        self.assertIn('id="archivo" type="file"', formulario)

    def test_precios_reales_de_los_perfiles(self):
        from optimus.modelos import PERFILES
        _, texto, _ = self._pedir("/encargos")
        for nivel in ("eco", "pro", "local"):
            self.assertIn(PERFILES[nivel].modelo, texto)
        bloque = texto.split('id="asis-textos">', 1)[1].split(
            "</script>", 1)[0]
        datos = json.loads(bloque)
        self.assertIn("precios", datos)

    def test_bloque_json_escapa_cierre_de_script(self):
        self.assertEqual(self._guardar("x</script><b>"), 303)
        _, texto, _ = self._pedir("/encargos")
        bloque = texto.split('id="asis-textos">', 1)[1].split(
            "</script>", 1)[0]
        json.loads(bloque)
        self.assertNotIn("</script><b>", texto)

    def test_tarjetas_aplicar_y_eliminar_con_csrf(self):
        self.assertEqual(self._guardar(), 303)
        plantilla = self.app.plantillas()[0]
        _, texto, _ = self._pedir("/encargos")
        self.assertIn("plantilla-card", texto)
        self.assertIn(f"/encargos?plantilla={plantilla.id}#nuevo", texto)
        # Formulario de eliminar fuera del formulario principal.
        principal = texto.split('id="form-encargo"', 1)[1].split(
            "</form>", 1)[0]
        self.assertNotIn(f"/plantillas/{plantilla.id}/eliminar", principal)
        borrar = re.search(
            rf'<form id="borrar-plantilla-{plantilla.id}"[^>]*>(.*?)</form>',
            texto, re.S)
        self.assertIsNotNone(borrar)
        self.assertIn('name="csrf"', borrar.group(1))
        self.assertIn('name="confirmar" value="1"', borrar.group(1))

        _, texto, _ = self._pedir(f"/encargos?plantilla={plantilla.id}")
        self.assertIn("Plantilla aplicada", texto)
        self.assertIn('data-paso-inicial="2"', texto)
        # La contraseña nunca se guarda ni se vuelve a mostrar.
        self.assertNotIn("clave-que-no-se-guarda", texto)
        self.assertNotIn("clave-que-no-se-guarda",
                         json.dumps(plantilla.configuracion))

    def test_render_en_seis_idiomas(self):
        for codigo in ("es", "en", "zh-CN", "pt-BR", "fr", "de"):
            estado, texto, _ = self._pedir(f"/encargos?lang={codigo}")
            self.assertEqual(estado, 200, codigo)
            self.assertIn(ASISTENTE[codigo]["asis_p3"], texto, codigo)
            self.assertNotIn("asis_", texto.split(
                'id="asis-textos"', 1)[0], codigo)


if __name__ == "__main__":
    unittest.main()
