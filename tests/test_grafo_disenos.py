"""Diseños intercambiables del grafo de activos (sin red externa).

El servidor dibuja el diseño «flujo» (columnas, determinista, Fase 10)
y entrega lo necesario para que el navegador calcule los otros cuatro
(radial, red viva, árbol, constelación) sin recargar: selector visible,
botón de pausa, radio por nodo, molde de partículas y capa de guías.
"""

from __future__ import annotations

import json
import re
import unittest

from optimus.web import _DISENOS_GRAFO, _JS_GRAFO, _grafo_svg
from tests.test_fase10_grafo import grafo_sintetico


def _detalle(html: str) -> dict:
    return json.loads(re.search(
        r'class="grafo-datos">(.*?)</script>', html, re.S).group(1))


class TestSelectorDisenos(unittest.TestCase):
    def test_doce_disenos_con_selector_visible(self):
        html = _grafo_svg(grafo_sintetico(), "es")
        self.assertEqual(_DISENOS_GRAFO, ("flujo", "radial", "viva",
                                          "arbol", "constelacion",
                                          "terminal", "nucleo", "ataque",
                                          "matriz", "circuito", "radar",
                                          "telarana"))
        self.assertIn('class="grafo-disenos" role="group" '
                      'aria-label="Diseño del grafo"', html)
        for clave, nombre in (("flujo", "Flujo"), ("radial", "Radial"),
                              ("viva", "Red viva"), ("arbol", "Árbol"),
                              ("constelacion", "Constelación"),
                              ("terminal", "Terminal hacker"),
                              ("nucleo", "Núcleo Prime"),
                              ("ataque", "Mapa de ataque"),
                              ("matriz", "Matriz"),
                              ("circuito", "Circuito"),
                              ("radar", "Radar"),
                              ("telarana", "Telaraña viva")):
            self.assertIn(f'data-diseno="{clave}"', html)
            self.assertIn(f"<span>{nombre}</span>", html)
        # El servidor siempre entrega «flujo» como diseño activo.
        self.assertIn('data-diseno="flujo" aria-pressed="true"', html)
        self.assertEqual(html.count('aria-pressed="true"'), 1)

    def test_pausa_y_textos(self):
        html = _grafo_svg(grafo_sintetico(), "es")
        self.assertIn("data-pausa", html)
        self.assertIn("Pausar animaciones", html)
        textos = _detalle(html)["textos"]
        self.assertEqual(textos["pausar"], "Pausar animaciones")
        self.assertEqual(textos["reanudar"], "Reanudar animaciones")
        ingles = _grafo_svg(grafo_sintetico(), "en")
        for esperado in ("Graph layout", "Flow", "Live network", "Tree",
                         "Constellation", "Pause animations"):
            self.assertIn(esperado, ingles)

    def test_nodos_con_radio_y_capas_de_animacion(self):
        html = _grafo_svg(grafo_sintetico(), "es")
        radios = re.findall(r'class="nodo(?: miembro)?" data-id="[^"]+" '
                            r'data-tipo="[^"]+" data-r="([\d.]+)"', html)
        # 76 nodos + 5 grupos de endpoints sintéticos.
        self.assertEqual(len(radios), 81)
        self.assertTrue(all(float(r) > 0 for r in radios))
        self.assertIn('<g class="grafo-guias"></g>', html)
        self.assertIn('<circle class="particula molde" r="2.6"/>', html)
        # Partículas entre aristas y nodos (los nodos quedan encima).
        self.assertLess(html.index("grafo-particulas"),
                        html.index('class="nodo'))
        self.assertGreater(html.index("grafo-particulas"),
                           html.index('class="arista'))


class TestDisenosW5(unittest.TestCase):
    def test_hexagono_por_nodo_y_etapas_del_mapa(self):
        html = _grafo_svg(grafo_sintetico(), "es")
        # Un solo molde: los hexágonos se crean en el navegador al elegir
        # «Terminal hacker», así el HTML de Activos no crece.
        self.assertEqual(html.count('<polygon class="hex'), 1)
        self.assertIn('<polygon class="hex molde"/>', html)
        self.assertIn('<g class="grafo-etapas" aria-hidden="true">', html)
        for titulo in ("1 · Objetivo", "2 · Servicio", "3 · Endpoint",
                       "4 · Hallazgo", "5 · Credencial"):
            self.assertIn(titulo, html)
        # Las bandas quedan detrás de aristas y nodos.
        self.assertLess(html.index("grafo-etapas"),
                        html.index('class="arista'))
        ingles = _grafo_svg(grafo_sintetico(), "en")
        for esperado in ("Hacker terminal", "Prime core", "Attack map",
                         "4 · Finding"):
            self.assertIn(esperado, ingles)

    def test_motor_calcula_los_disenos_nuevos(self):
        for esperado in ("function disenoTerminal(", "function disenoNucleo(",
                         "function disenoAtaque(", "function marcarRutas(",
                         "function dibujarEtapas(", "IntersectionObserver",
                         "function asegurarHex(",
                         "document.hidden", "ruta-ataque"):
            self.assertIn(esperado, _JS_GRAFO)


class TestMotorJs(unittest.TestCase):
    def test_motor_sin_recursos_externos_ni_namespaces(self):
        for prohibido in ("http://", "https://", "createElementNS",
                          "</script", "<!--", "eval(", "innerHTML"):
            self.assertNotIn(prohibido, _JS_GRAFO)

    def test_motor_cubre_requisitos(self):
        for esperado in (
                # cinco diseños y memoria en la sesión del panel
                '"flujo", "radial", "viva", "arbol", "constelacion"',
                "sessionStorage", "op-grafo-diseno",
                # transición animada y accesibilidad de movimiento
                "requestAnimationFrame", "prefers-reduced-motion",
                # recarga en sitio sin perder vista ni selección
                "DOMParser", "capturar", "replaceWith",
                # etiquetas según zoom y camino iluminado
                "programarEtiquetas", "function camino(",
                # interacción ya existente
                'addEventListener("wheel"', "requestFullscreen",
                "data-agrupar", "data-filtro-"):
            self.assertIn(esperado, _JS_GRAFO)


if __name__ == "__main__":
    unittest.main()
