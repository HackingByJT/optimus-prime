"""Pruebas Fase 10: rediseño del grafo web (sin red externa).

Red SVG interactiva: leyenda, filtros por tipo/severidad, aristas
curvas con flecha, endpoints agrupados por prefijo y expandibles,
panel de detalle, zoom/pan con JS inline y escape de etiquetas,
manteniendo token/CSP/solo loopback de las Fases 7 y 9.
"""

from __future__ import annotations

import http.client
import json
import math
import re
import tempfile
import threading
import unittest
from collections import defaultdict
from pathlib import Path

from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import (AplicacionWeb, _grafo_svg, _grupos_endpoints,
                         crear_servidor)

from tests.ayudantes import contrato_prueba

TOKEN = "token-de-prueba-fase10"


def grafo_sintetico() -> dict:
    """76 nodos / 114 aristas, como la corrida real de la Fase 8."""
    nodos = [
        {"id": 1, "tipo": "objetivo", "clave": "10.77.0.1",
         "etiqueta": "10.77.0.1", "datos": {}},
        {"id": 2, "tipo": "servicio", "clave": "10.77.0.1:3000",
         "etiqueta": "10.77.0.1:3000 (http)",
         "datos": {"host": "10.77.0.1", "puerto": 3000}},
        {"id": 3, "tipo": "servicio", "clave": "10.77.0.1:22",
         "etiqueta": "10.77.0.1:22 (ssh)",
         "datos": {"host": "10.77.0.1", "puerto": 22}},
    ]
    rutas = ([f"/rest/user/{i}" for i in range(8)]
             + [f"/rest/products/{i}" for i in range(7)]
             + [f"/api/Items/{i}" for i in range(9)]
             + [f"/ftp/file{i}.md" for i in range(5)]
             + [f"/assets/img{i}.png" for i in range(4)]
             + ["/login", "/admin", "/search", "/basket", "/profile",
                "/score-board", "/robots.txt"])
    for i, ruta in enumerate(rutas):
        nodos.append({
            "id": 10 + i, "tipo": "endpoint",
            "clave": f"10.77.0.1:3000{ruta}", "etiqueta": ruta,
            "datos": {"host_puerto": "10.77.0.1:3000", "ruta": ruta}})
    severidades = ["critica", "alta", "media", "baja", "informativa"]
    for i in range(32):
        nodos.append({
            "id": 100 + i, "tipo": "hallazgo",
            "clave": f"hallazgo:{i}",
            "etiqueta": f"Hallazgo de prueba número {i}",
            "datos": {"severidad": severidades[i % 5],
                      "cwe": "CWE-79", "estado": "confirmado",
                      "host": "10.77.0.1", "puerto": 3000}})
    nodos.append({
        "id": 200, "tipo": "credencial_laboratorio",
        "clave": "credencial:hallazgo:0",
        "etiqueta": "credencial/token de laboratorio confirmado "
                    "(valor redactado)",
        "datos": {"valor": "[redactada]"}})
    aristas = []

    def arista(origen, destino, relacion):
        aristas.append({
            "id": len(aristas) + 1, "origen_id": origen,
            "destino_id": destino, "relacion": relacion,
            "origen": "", "destino": "", "datos": {}})

    arista(1, 2, "expone")
    arista(1, 3, "expone")
    for i in range(len(rutas)):
        arista(2, 10 + i, "sirve")
    for i in range(32):
        arista(2, 100 + i, "tiene_hallazgo")
    for i in range(32):
        arista(10 + i % len(rutas), 100 + i, "afectado_por")
    for i in range(7):
        arista(10 + i, 100 + i, "afectado_por")
    arista(100, 200, "usa_credencial")
    assert len(nodos) == 76 and len(aristas) == 114
    return {"encargo_id": 1, "nodos": nodos, "aristas": aristas,
            "resumen": {}, "total_nodos": len(nodos),
            "total_aristas": len(aristas)}


def _detalle_json(html: str) -> dict:
    coincidencia = re.search(
        r'class="grafo-datos">(.*?)</script>', html, re.S)
    assert coincidencia, "sin JSON de detalle"
    return json.loads(coincidencia.group(1))


def _posiciones_visibles(html: str) -> dict:
    posiciones = {}
    for m in re.finditer(
            r'class="nodo( miembro)?" data-id="([^"]+)" '
            r'data-tipo="([^"]+)"[^>]*'
            r'transform="translate\(([\d.]+) ([\d.]+)\)"', html):
        if not m.group(1):
            posiciones[m.group(2)] = (m.group(3), float(m.group(4)),
                                      float(m.group(5)))
    return posiciones


class TestGrafoRender(unittest.TestCase):
    def test_leyenda_filtros_flechas_y_curvas(self):
        html = _grafo_svg(grafo_sintetico(), "es")
        for esperado in (
                'class="grafo-red"', 'class="grafo-svg"',
                "Leyenda", "Objetivo (1)", "Endpoint (40)",
                "Hallazgo (32)", "critica (7)",
                'data-filtro-tipo value="objetivo"',
                'data-filtro-tipo value="hallazgo"',
                'data-filtro-severidad value="critica"',
                'data-filtro-severidad value="informativa"',
                "data-agrupar", "Agrupar endpoints por prefijo",
                'data-zoom="mas"', 'data-zoom="menos"',
                'data-zoom="restablecer"',
                "Detalle del nodo",
                "Haz clic en un nodo para ver su detalle",
                "<marker ", "marker-end=\"url(#flecha-grafo-",
                'class="arista"', 'data-relacion="tiene_hallazgo"'):
            self.assertIn(esperado, html)
        # Aristas curvas Bézier, ya no líneas rectas de columnas.
        self.assertRegex(html, r'<path d="M[\d.]+ [\d.]+ Q')
        self.assertNotIn("<line ", html)
        # JS propio inline, sin recursos externos.
        self.assertIn("grafo-lienzo", html)
        self.assertIn("addEventListener(\"wheel\"", html)
        self.assertNotIn('src="http', html)
        self.assertNotIn('href="http', html)
        self.assertNotIn("https://cdn", html)

    def test_agrupacion_endpoints_expandible(self):
        html = _grafo_svg(grafo_sintetico(), "es")
        detalle = _detalle_json(html)["nodos"]
        grupo = detalle["grupo:10.77.0.1:3000:/rest/user"]
        self.assertEqual(grupo["tipo"], "grupo_endpoint")
        self.assertEqual(grupo["etiqueta"], "/rest/user/*")
        self.assertEqual(len(grupo["miembros"]), 8)
        # El grupo se dibuja con conteo y los miembros quedan
        # pre-renderizados ocultos, listos para expandir al clic.
        self.assertIn('data-grupo-propio="grupo:10.77.0.1:3000:'
                      '/rest/user"', html)
        self.assertIn('class="conteo-grupo"', html)
        self.assertIn('class="nodo miembro"', html)
        self.assertIn('style="display:none"', html)
        miembro = detalle[grupo["miembros"][0]]
        self.assertEqual(miembro["grupo"],
                         "grupo:10.77.0.1:3000:/rest/user")
        # Arista agregada servicio -> grupo con su conteo ×8.
        self.assertIn('data-agregada="1"', html)
        self.assertIn("×8", html)
        conexiones = {(c["dir"], c["relacion"]): c
                      for c in grupo["conexiones"]}
        self.assertEqual(
            conexiones[("entrada", "sirve")]["conteo"], 8)

    def test_grupos_subdividen_y_respetan_umbral(self):
        def endpoint(i, ruta):
            return {"id": i, "tipo": "endpoint", "clave": ruta,
                    "etiqueta": ruta,
                    "datos": {"host_puerto": "h:80", "ruta": ruta}}

        muchos = ([endpoint(i, f"/rest/a/{i}") for i in range(10)]
                  + [endpoint(20 + i, f"/rest/b/{i}")
                     for i in range(10)])
        grupos, miembro_de = _grupos_endpoints(muchos)
        self.assertEqual({g["etiqueta"] for g in grupos},
                         {"/rest/a/*", "/rest/b/*"})
        self.assertEqual(len(miembro_de), 20)
        pocos = [endpoint(i, f"/api/{i}") for i in range(2)]
        grupos, miembro_de = _grupos_endpoints(pocos)
        self.assertEqual(grupos, [])
        self.assertEqual(miembro_de, {})

    def test_detalle_json_hallazgo_y_conexiones(self):
        html = _grafo_svg(grafo_sintetico(), "es")
        datos = _detalle_json(html)
        hallazgo = datos["nodos"]["100"]
        self.assertEqual(hallazgo["tipo"], "hallazgo")
        self.assertEqual(hallazgo["severidad"], "critica")
        self.assertEqual(hallazgo["clave"], "hallazgo:0")
        self.assertEqual(hallazgo["datos"]["cwe"], "CWE-79")
        relaciones = {(c["dir"], c["relacion"])
                      for c in hallazgo["conexiones"]}
        self.assertIn(("entrada", "tiene_hallazgo"), relaciones)
        self.assertIn(("entrada", "afectado_por"), relaciones)
        self.assertIn(("salida", "usa_credencial"), relaciones)
        self.assertEqual(datos["tipos"]["hallazgo"], "Hallazgo")
        self.assertIn("conexiones", datos["textos"])

    def test_escape_de_etiquetas_claves_y_relaciones(self):
        grafo = grafo_sintetico()
        maliciosa = ('</script><script>alert(1)</script>'
                     '<img src=x onerror=alert(2)>')
        grafo["nodos"][3] = dict(
            grafo["nodos"][3], etiqueta=maliciosa,
            clave='"><svg onload=alert(3)>')
        grafo["aristas"][0] = dict(
            grafo["aristas"][0], relacion='x"><script>alert(4)')
        html = _grafo_svg(grafo, "es")
        self.assertNotIn("</script><script>alert", html)
        self.assertNotIn("<img src=x onerror", html)
        self.assertNotIn('"><svg onload', html)
        self.assertNotIn('x"><script>alert', html)
        self.assertIn("&lt;img", html)
        # El JSON sigue parseando y conserva el texto original como
        # dato (el panel lo pinta con textContent, no innerHTML).
        detalle = _detalle_json(html)["nodos"]
        self.assertEqual(detalle["10"]["etiqueta"], maliciosa)

    def test_layout_76_nodos_sin_solape_y_en_flujo(self):
        html = _grafo_svg(grafo_sintetico(), "es")
        posiciones = _posiciones_visibles(html)
        # 76 nodos, 33 endpoints colapsados en 5 grupos: 48 visibles.
        self.assertEqual(len(posiciones), 48)
        puntos = list(posiciones.values())
        minima = min(
            math.hypot(a[1] - b[1], a[2] - b[2])
            for i, a in enumerate(puntos) for b in puntos[i + 1:])
        self.assertGreaterEqual(minima, 40.0)
        # Flujo izquierda -> derecha por tipo (media de x).
        por_tipo = defaultdict(list)
        for tipo, x, _ in puntos:
            por_tipo[tipo].append(x)
        medias = [sum(por_tipo[t]) / len(por_tipo[t]) for t in (
            "objetivo", "servicio", "endpoint", "hallazgo",
            "credencial_laboratorio")]
        self.assertEqual(medias, sorted(medias))
        # Determinista: mismo grafo, mismas posiciones.
        otra = _posiciones_visibles(_grafo_svg(grafo_sintetico(), "es"))
        self.assertEqual(posiciones, otra)

    def test_ingles_y_grafo_vacio(self):
        html = _grafo_svg(grafo_sintetico(), "en")
        for esperado in ("Legend", "Node detail", "Target (1)",
                         "Finding (32)", "Lab credential",
                         "Group endpoints by prefix",
                         "Click a node to see its detail"):
            self.assertIn(esperado, html)
        self.assertEqual(
            _grafo_svg({"nodos": [], "aristas": []}, "es"),
            '<p class="suave">—</p>')


class TestGrafoServidor(unittest.TestCase):
    """Mismo patrón loopback de la Fase 9, sobre /activos y detalle."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(":memory:")
        self.orquestador = Orquestador(
            self.estado, Path(self.tmp.name) / "evidencia.jsonl")
        self.app = AplicacionWeb(
            self.estado, self.orquestador, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "optimus-resultado.json",
            directorio_salida=self.tmp.name)
        self.encargo_id = self.app.crear_encargo(
            json.dumps(contrato_prueba()), presupuesto=0.50)
        self.estado.registrar_hallazgo(
            self.encargo_id, "JWT alg=none aceptado", "critica",
            evidencia="HTTP 200", cwe="CWE-347",
            host="10.77.0.1", puerto=3000, estado="confirmado")
        self.estado.registrar_evento(
            self.encargo_id, "accion", "sondeo de endpoints",
            datos={"argv": ["curl"] + [
                f"http://10.77.0.1:3000/rest/user/{i}"
                for i in range(5)]})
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

    def _pedir(self, ruta, token=True):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        cabeceras = {"X-Optimus-Token": TOKEN} if token else {}
        conexion.request("GET", ruta, headers=cabeceras)
        respuesta = conexion.getresponse()
        texto = respuesta.read().decode("utf-8", "replace")
        cabeceras_resp = {k.lower(): v
                          for k, v in respuesta.getheaders()}
        conexion.close()
        return respuesta.status, texto, cabeceras_resp

    def test_activos_y_detalle_con_red_interactiva(self):
        for ruta in (f"/activos?encargo={self.encargo_id}",
                     f"/encargo/{self.encargo_id}"):
            estado, texto, cab = self._pedir(ruta)
            self.assertEqual(estado, 200, ruta)
            for esperado in (
                    'class="grafo-red"', 'class="grafo-svg"',
                    "Leyenda", "Detalle del nodo",
                    'data-filtro-tipo value="endpoint"',
                    'data-filtro-severidad value="critica"',
                    "/rest/*", "marker-end=\"url(#flecha-"):
                self.assertIn(esperado, texto, ruta)
            self.assertIn("default-src 'self'",
                          cab["content-security-policy"])
            self.assertNotIn(TOKEN, texto)

    def test_sin_token_no_filtra_grafo(self):
        estado, texto, _ = self._pedir("/activos", token=False)
        self.assertEqual(estado, 401)
        self.assertNotIn('class="grafo-red"', texto)
        self.assertNotIn("/rest/user", texto)


if __name__ == "__main__":
    unittest.main()
