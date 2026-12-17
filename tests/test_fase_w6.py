"""Fase W6: rediseño S+ (solo presentación). Estructura y garantías."""

from __future__ import annotations

import unittest

from tests import test_fase9 as _f9
from optimus.web import (_CSS, _CSS_ACCESO, _JS_ACCESO, _JS_W6, _TEXTOS,
                         _barra_severidad, _login)


class TestAccesoW6(unittest.TestCase):
    def test_escena_unica_y_formulario_intacto(self):
        html = _login(None, "es").decode()
        self.assertIn('<main class="acceso-robot">', html)
        self.assertIn('<form method="post" action="/login">', html)
        self.assertIn('id="token" name="token" type="password"', html)
        self.assertIn('data-ver-token aria-pressed="false"', html)
        self.assertIn('aria-controls="token"', html)
        self.assertIn('data-cargando="Verificando…"', html)
        for js in (_JS_ACCESO, _JS_W6):
            self.assertNotIn("innerHTML", js)
            self.assertNotIn("</script", js)
        self.assertNotIn("acceso-robot", _CSS)
        self.assertIn("prefers-reduced-motion", _CSS_ACCESO)

    def test_error_amable_con_ayuda(self):
        html = _login(None, "es", "Token no válido.").decode()
        self.assertIn('role="alert" id="error-token">Token no válido.', html)
        self.assertIn('class="error-ayuda"', html)


class TestSistemaDisenoW6(unittest.TestCase):
    def test_tokens_y_temas(self):
        for token in ("--t-base:", "--r-m:", "--dur:", "--foco:",
                      "--sombra3:", "--marca:"):
            self.assertIn(token, _CSS)
        for tema in ("oscuro", "medianoche", "esmeralda", "contraste"):
            self.assertIn(f'html[data-tema="{tema}"]', _CSS)

    def test_accesibilidad_base(self):
        self.assertIn(":focus-visible{outline:2px solid var(--foco)", _CSS)
        self.assertIn(".saltar-contenido", _CSS)
        self.assertIn("@media(prefers-reduced-motion:reduce){main", _CSS)
        for lang in ("es", "en"):
            self.assertIn("ir_contenido", _TEXTOS[lang])
            self.assertIn("postura_riesgo", _TEXTOS[lang])

    def test_barra_severidad_con_texto_y_hover(self):
        html = _barra_severidad({"critica": 2, "alta": 1, "media": 0,
                                 "baja": 0, "informativa": 1}, "es")
        self.assertIn('role="img"', html)
        self.assertIn('title="critica: 2 (50%)"', html)
        self.assertIn("<span>critica</span><b>2</b>", html)
        self.assertIn("vacia", _barra_severidad({}, "es"))


class TestPanelW6(unittest.TestCase):
    """Reutiliza el panel de prueba de la Fase 9 (servidor real)."""
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown
    _pedir = _f9.TestWebProfesional._pedir

    def test_resumen_ejecutivo_con_datos_reales(self):
        estado, texto, _ = self._pedir("/")
        self.assertEqual(estado, 200)
        self.assertIn('class="postura nivel-critico"', texto)
        self.assertIn("Corregir 1 hallazgos críticos (P1)", texto)
        self.assertIn('href="/hallazgos?severidad=critica"', texto)
        self.assertNotIn("⚠️", texto)

    def test_cabecera_y_lateral(self):
        _, texto, _ = self._pedir("/hallazgos")
        lateral = texto[texto.index('<aside class="lateral"'):
                        texto.index("</aside>")]
        self.assertIn('action="/empresas/activar"', lateral)
        self.assertIn('class="empresa-chip"', texto)
        self.assertIn("data-abrir-paleta", texto)
        self.assertIn('<a class="saltar-contenido" href="#contenido">', texto)
        self.assertIn('<main id="contenido">', texto)
        self.assertIn('class="informe-meta"', texto)
        for prohibido in ("http://", "https://", "@import", "font-face"):
            self.assertNotIn(prohibido, texto.split("<body", 1)[0])

    def test_ajustes_empresas_y_zona_de_peligro(self):
        _, texto, _ = self._pedir("/ajustes")
        self.assertIn('class="empresa-fila es-activa"', texto)
        self.assertIn('class="zona-peligro-global"', texto)
        self.assertIn('action="/empresas/reset-global"', texto)
        self.assertIn('action="/empresas/crear"', texto)


if __name__ == "__main__":
    unittest.main()
