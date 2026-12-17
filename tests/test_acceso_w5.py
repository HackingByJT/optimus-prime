"""Pantalla de acceso W5: robot SVG propio, sin bloquear el formulario."""

from __future__ import annotations

import unittest

from optimus.web import _JS_ACCESO, _JS_ACCESO_INICIO, _login


class TestAccesoRobot(unittest.TestCase):
    def setUp(self):
        self.html = _login(None, "es").decode()

    def test_formulario_igual_y_usable(self):
        self.assertIn('<form method="post" action="/login">', self.html)
        self.assertIn('id="token" name="token" type="password"', self.html)
        self.assertIn("required autofocus", self.html)
        # El formulario va antes del script y fuera del arte animado.
        self.assertLess(self.html.index('class="acceso-arte"'),
                        self.html.index('<form method="post"'))

    def test_robot_vectorial_propio_y_sin_recursos_externos(self):
        self.assertIn('<svg class="robot" viewBox="0 0 300 340" '
                      'aria-hidden="true"', self.html)
        self.assertGreaterEqual(self.html.count('class="pieza '), 15)
        self.assertIn('class="nucleo-luz"', self.html)
        self.assertIn('class="robot-escaneo"', self.html)
        for prohibido in ("http://", "https://", "<img src=\"http",
                          "@import", "url(http", "font-face"):
            self.assertNotIn(prohibido, self.html)
        for js in (_JS_ACCESO, _JS_ACCESO_INICIO):
            self.assertNotIn("</script", js)
            self.assertNotIn("innerHTML", js)

    def test_saltar_animacion_y_movimiento_reducido(self):
        self.assertIn("data-saltar", self.html)
        self.assertIn("Saltar animación", self.html)
        self.assertIn("op-acceso-anim", _JS_ACCESO_INICIO)
        self.assertIn("html.sin-animacion .acceso-robot *", self.html)
        # El CSS del acceso solo viaja en la página de acceso.
        from optimus.web import _CSS
        self.assertNotIn("acceso-robot", _CSS)
        self.assertIn("prefers-reduced-motion", self.html)

    def test_error_accesible_y_en_ingles(self):
        html = _login(None, "es", "Token no válido.").decode()
        self.assertIn('role="alert" id="error-token">Token no válido.',
                      html)
        self.assertIn('aria-invalid="true" aria-describedby="error-token"',
                      html)
        ingles = _login(None, "en").decode()
        self.assertIn("Skip animation", ingles)
        self.assertIn("Core online", ingles)


if __name__ == "__main__":
    unittest.main()
