"""Fase W7: más idiomas en la interfaz web (zh-CN, pt-BR, fr, de)."""

from __future__ import annotations

import re
import unittest

from tests import test_fase9 as _f9
from optimus.web import _TEXTOS, _login
from optimus.web_idiomas import IDIOMAS

_MARCAS = re.compile(r"\{[a-z_]*\}")


class TestParidadIdiomas(unittest.TestCase):
    def test_idiomas_registrados(self):
        codigos = [c for c, _ in IDIOMAS]
        self.assertEqual(codigos, ["es", "en", "zh-CN", "pt-BR", "fr", "de"])
        for codigo in codigos:
            self.assertIn(codigo, _TEXTOS)

    def test_paridad_de_claves_y_marcadores(self):
        base = _TEXTOS["es"]
        for codigo, _ in IDIOMAS:
            textos = _TEXTOS[codigo]
            with self.subTest(idioma=codigo):
                self.assertEqual(set(textos), set(base))
                for clave, valor in base.items():
                    self.assertEqual(
                        sorted(_MARCAS.findall(textos[clave])),
                        sorted(_MARCAS.findall(valor)), clave)
                    self.assertTrue(textos[clave].strip(), clave)

    def test_traducciones_propias(self):
        # Las claves visibles principales no son el inglés de respaldo.
        for codigo in ("zh-CN", "pt-BR", "fr", "de"):
            with self.subTest(idioma=codigo):
                for clave in ("resumen", "hallazgos", "ajustes", "entrar",
                              "sev_critica", "idioma_cambiar"):
                    self.assertNotEqual(_TEXTOS[codigo][clave],
                                        _TEXTOS["en"][clave], clave)

    def test_login_traducido_con_selector(self):
        html = _login(None, "zh-CN").decode()
        self.assertIn('<html lang="zh-CN">', html)
        self.assertIn(_TEXTOS["zh-CN"]["entrar"], html)
        self.assertIn('name="lang" data-idioma', html)
        self.assertIn('<option value="de" lang="de">Deutsch</option>', html)
        self.assertIn('<form method="post" action="/login">', html)


class TestPanelIdiomas(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown
    _pedir = _f9.TestWebProfesional._pedir

    def test_chino_simplificado_y_cookie(self):
        estado, texto, cab = self._pedir("/hallazgos?lang=zh-CN")
        self.assertEqual(estado, 200)
        self.assertIn('<html lang="zh-CN">', texto)
        self.assertIn(_TEXTOS["zh-CN"]["hallazgos"], texto)
        self.assertIn('class="insignia sev-critica">严重</span>', texto)
        self.assertIn('<option value="zh-CN" lang="zh-CN" selected>',
                      texto)
        self.assertIn("optimus_lang=zh-CN", cab.get("set-cookie", ""))
        self.assertIn("SameSite=Strict", cab["set-cookie"])
        # La cookie de idioma se respeta sin ?lang.
        _, texto, _ = self._pedir(
            "/", cabeceras={"Cookie": "optimus_lang=de"})
        self.assertIn('<html lang="de">', texto)
        self.assertIn(_TEXTOS["de"]["resumen"], texto)

    def test_idioma_desconocido_cae_a_espanol(self):
        estado, texto, cab = self._pedir("/?lang=xx")
        self.assertEqual(estado, 200)
        self.assertIn('<html lang="es">', texto)
        self.assertNotIn("optimus_lang", cab.get("set-cookie", ""))

    def test_todas_las_rutas_en_cada_idioma(self):
        for codigo, _ in IDIOMAS:
            for ruta in ("/", "/encargos", "/hallazgos", "/activos",
                         "/benchmark", "/ajustes", "/aprobaciones",
                         f"/encargo/{self.encargo_id}"):
                with self.subTest(idioma=codigo, ruta=ruta):
                    sep = "&" if "?" in ruta else "?"
                    estado, texto, _ = self._pedir(f"{ruta}{sep}lang={codigo}")
                    self.assertEqual(estado, 200)
                    self.assertIn(f'<html lang="{codigo}">', texto)
                    self.assertNotIn("KeyError", texto)
                    self.assertIsNone(
                        re.search(r'(?:src|href|action)="(?:https?:)?//',
                                  texto))


if __name__ == "__main__":
    unittest.main()
