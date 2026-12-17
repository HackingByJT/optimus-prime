"""Regresiones W2.1: tema estable, lateral fijo y rendimiento web."""

from __future__ import annotations

import gzip
import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from optimus.estado import Estado
from optimus.evidencia import registrar as registrar_evidencia
from optimus.modelos import ClienteModelo
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, crear_servidor

from tests.ayudantes import contrato_prueba


class TestFaseW21(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(":memory:")
        cliente = ClienteModelo(transporte=lambda *a: {}, reintentos=0,
                                espera_s=0, entorno={})
        self.evidencia = Path(self.tmp.name) / "evidencia.jsonl"
        self.orquestador = Orquestador(
            self.estado, self.evidencia, cliente_modelo=cliente)
        self.app = AplicacionWeb(
            self.estado, self.orquestador, token="token-w21",
            ruta_resultado=Path(self.tmp.name) / "resultado.json",
            directorio_salida=self.tmp.name)
        self.encargo = self.app.crear_encargo(
            json.dumps(contrato_prueba()), presupuesto=0.50)
        for i in range(60):
            self.estado.registrar_hallazgo(
                self.encargo, f"Inyección SQL número {i}", "alta",
                cwe="CWE-89", evidencia="evidencia")
        self.servidor = crear_servidor(self.app, puerto=0)
        self.puerto = self.servidor.server_address[1]
        threading.Thread(target=self.servidor.serve_forever,
                         daemon=True).start()

    def tearDown(self):
        self.servidor.shutdown()
        self.servidor.server_close()
        self.estado.cerrar()
        self.tmp.cleanup()

    def pedir(self, ruta, cabeceras=None):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        conexion.request("GET", ruta, headers={
            "X-Optimus-Token": "token-w21", **(cabeceras or {})})
        respuesta = conexion.getresponse()
        cuerpo = respuesta.read()
        conexion.close()
        return respuesta, cuerpo

    def test_tema_solo_alterna_el_boton_no_html(self):
        _, cuerpo = self.pedir("/")
        texto = cuerpo.decode()
        self.assertIn("button[data-tema-alternar]", texto)
        self.assertIn("data-tema-alternar", texto)
        self.assertNotIn("querySelectorAll('[data-tema]')", texto)
        self.assertNotIn('class="icono-btn" data-tema ', texto)
        self.assertIn("localStorage.getItem('op-tema')", texto)
        self.assertIn("data-tema-selector", texto)
        self.assertIn('data-icono-tema="sol"', texto)
        self.assertIn('data-icono-tema="luna"', texto)

    def test_lateral_fijo_sin_flotar(self):
        _, cuerpo = self.pedir("/")
        texto = cuerpo.decode()
        self.assertIn("grid-template-columns:16rem minmax(0,1fr)", texto)
        self.assertIn(".lateral{position:sticky;top:0;left:0", texto)
        self.assertIn("height:100dvh", texto)
        self.assertIn("border-radius:0", texto)
        self.assertIn("@media(max-width:1024px)", texto)
        self.assertIn("transform:translateX(-102%)", texto)

    def test_donut_hallazgos_centro_es_total_filtrado(self):
        _, cuerpo = self.pedir("/hallazgos?por_pagina=25")
        texto = cuerpo.decode()
        self.assertIn(">60</text>", texto)
        self.assertNotIn(">25</text>", texto)
        self.assertIn("60 / 60", texto)

    def test_hallazgos_pagina_en_servidor(self):
        pagina = self.app.hallazgos_pagina(limite=25, desplazamiento=25)
        self.assertEqual(pagina["total"], 60)
        self.assertEqual(len(pagina["filas"]), 25)
        self.assertEqual(pagina["por_severidad"]["alta"], 60)

    def test_activos_un_solo_grafo_por_defecto(self):
        otro = self.app.crear_encargo(json.dumps(contrato_prueba()))
        _, cuerpo = self.pedir("/activos")
        texto = cuerpo.decode()
        self.assertEqual(texto.count("data-grafo"), 1)
        self.assertIn(f"#{otro}", texto)

    def test_eventos_desde_cursor_acotado(self):
        for i in range(20):
            self.estado.registrar_evento(self.encargo, "accion", f"e{i}")
        eventos = self.app.eventos_desde(self.encargo, 0, limite=5)
        self.assertEqual(len(eventos), 5)
        siguientes = self.app.eventos_desde(
            self.encargo, eventos[-1]["id"], limite=5)
        self.assertGreater(siguientes[0]["id"], eventos[-1]["id"])

    def test_busqueda_no_sincroniza_grafos(self):
        antes = self.estado.totales_grafo()["nodos"]
        resultados = self.app.buscar_global("sql")
        self.assertTrue(any(r["tipo"] == "hallazgo" for r in resultados))
        self.assertEqual(self.estado.totales_grafo()["nodos"], antes)

    def test_cache_evidencia_invalida_por_stat(self):
        primera = self.app.evidencia()
        segunda = self.app.evidencia()
        self.assertEqual(primera, segunda)
        # W4: el conteo de evidencia es de la empresa activa; el
        # registro nuevo debe pertenecer a su encargo.
        registrar_evidencia(
            self.evidencia, "prueba", "registro de caché",
            datos={"encargo_id": self.encargo})
        tercera = self.app.evidencia()
        self.assertNotEqual(tercera["registros"], primera["registros"])

    def test_gzip_cuando_el_navegador_lo_acepta(self):
        respuesta, cuerpo = self.pedir(
            "/", {"Accept-Encoding": "gzip"})
        self.assertEqual(respuesta.getheader("Content-Encoding"), "gzip")
        self.assertIn("Optimus Prime", gzip.decompress(cuerpo).decode())

    def test_rutas_principales_rapidas_con_datos(self):
        for ruta in ("/", "/hallazgos", "/activos", "/benchmark",
                     "/evidencia", f"/encargo/{self.encargo}"):
            inicio = time.perf_counter()
            respuesta, _ = self.pedir(ruta)
            ms = (time.perf_counter() - inicio) * 1000
            self.assertEqual(respuesta.status, 200, ruta)
            self.assertLess(ms, 1000, f"{ruta}: {ms:.1f} ms")


if __name__ == "__main__":
    unittest.main()
