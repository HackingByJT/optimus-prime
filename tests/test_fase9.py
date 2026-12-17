"""Pruebas Fase 9: panel web profesional (sin red externa).

Barra lateral, KPI, gráficas SVG, hallazgos filtrables, grafo visual,
benchmark, modelos con uso acumulado, evidencia, WiFi y ajustes,
manteniendo token/CSRF/CSP y solo loopback de la Fase 7.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, crear_servidor

from tests.ayudantes import contrato_prueba

TOKEN = "token-de-prueba-fase9"


class TestWebProfesional(unittest.TestCase):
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
            self.encargo_id, "JWT alg=none aceptado (autenticación)",
            "critica", descripcion="Token sin firma aceptado.",
            evidencia="HTTP 200 whoami", cwe="CWE-347",
            host="10.77.0.1", puerto=3000, estado="confirmado")
        self.estado.registrar_hallazgo(
            self.encargo_id, "XSS reflejado sin codificar en búsqueda",
            "alta", evidencia="marcador reflejado", cwe="CWE-79",
            host="10.77.0.1", puerto=3000, estado="confirmado")
        self.estado.registrar_hallazgo(
            self.encargo_id, "Cabeceras de seguridad ausentes (CSP)",
            "media", evidencia="sin CSP", cwe="CWE-693",
            host="10.77.0.1", puerto=3000, estado="confirmado")
        self.estado.registrar_uso_llm(
            self.encargo_id, "eco", "deepseek-flash",
            1000, 800, 100, 0.03)
        self.estado.registrar_evento(
            self.encargo_id, "corrida", "corrida de prueba completada")
        self.estado.registrar_objetivo(
            self.encargo_id, "wifi", "CasaLab",
            servicios={"bssid": "AA:BB:CC:DD:EE:FF"})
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

    def _pedir(self, ruta, token=True, cabeceras=None):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        cab = dict(cabeceras or {})
        if token:
            cab.setdefault("X-Optimus-Token", TOKEN)
        conexion.request("GET", ruta, headers=cab)
        respuesta = conexion.getresponse()
        texto = respuesta.read().decode("utf-8", "replace")
        cabeceras_resp = {k.lower(): v
                          for k, v in respuesta.getheaders()}
        conexion.close()
        return respuesta.status, texto, cabeceras_resp

    def test_resumen_sidebar_kpi_y_graficas(self):
        estado, texto, _ = self._pedir("/")
        self.assertEqual(estado, 200)
        for esperado in (
                'class="lateral"', 'class="menu"', "Resumen",
                "Activos / Grafo", "Benchmark", "Modelos", "Evidencia",
                "WiFi", "Ajustes", "Encargos activos",
                "Hallazgos confirmados", "Nodos del grafo",
                "Gasto / tope", "Costo por hallazgo",
                "Hallazgos por severidad", "Hallazgos por clase",
                'class="grafico"', "Actividad reciente",
                "Estado del sistema", "91.2", "Buscar hallazgos"):
            self.assertIn(esperado, texto)

    def test_sin_token_no_filtra_panel(self):
        for ruta in ("/", "/hallazgos", "/activos", "/benchmark",
                     "/modelos", "/evidencia", "/wifi", "/ajustes"):
            estado, texto, _ = self._pedir(ruta, token=False)
            self.assertEqual(estado, 401, ruta)
            self.assertIn("Acceso", texto)
            self.assertNotIn("JWT alg=none", texto)

    def test_encargos_tarjetas_y_formulario(self):
        estado, texto, _ = self._pedir("/encargos")
        self.assertEqual(estado, 200)
        for esperado in ("encargo-card", "Laboratorio de prueba",
                         "Nuevo encargo desde contrato", "US$0.50",
                         "Progreso"):
            self.assertIn(esperado, texto)

    def test_hallazgos_filtros(self):
        estado, texto, _ = self._pedir("/hallazgos")
        self.assertEqual(estado, 200)
        self.assertIn("3 / 3", texto)
        estado, texto, _ = self._pedir("/hallazgos?severidad=critica")
        self.assertIn("1 / 3", texto)
        self.assertIn("JWT alg=none", texto)
        self.assertNotIn("XSS reflejado", texto)
        estado, texto, _ = self._pedir("/hallazgos?q=CWE-79")
        self.assertIn("XSS reflejado", texto)
        self.assertNotIn("Cabeceras de seguridad", texto)
        estado, texto, _ = self._pedir(
            f"/hallazgos?encargo={self.encargo_id}&clase=xss")
        self.assertIn("1 / 3", texto)
        self.assertIn("Cómo se ataca", texto)
        self.assertIn("Paquete de defensa", texto)
        self.assertIn("P2", texto)
        estado, texto, _ = self._pedir("/hallazgos?severidad=critica")
        self.assertIn("P1", texto)

    def test_activos_grafo_svg_y_tablas(self):
        estado, texto, _ = self._pedir(
            f"/activos?encargo={self.encargo_id}")
        self.assertEqual(estado, 200)
        for esperado in ("Grafo de activos", 'class="grafo-svg"',
                         "Distribución por tipo", "Nodos", "Aristas",
                         "10.77.0.1"):
            self.assertIn(esperado, texto)

    def test_benchmark_completo(self):
        estado, texto, _ = self._pedir("/benchmark")
        self.assertEqual(estado, 200)
        for esperado in ("Benchmark honesto", "91.2", "ARTEX",
                         "Índice por encargo", "Cobertura ponderada",
                         "Índice transparente"):
            self.assertIn(esperado, texto)

    def test_modelos_uso_acumulado_sin_clave(self):
        estado, texto, _ = self._pedir("/modelos")
        self.assertEqual(estado, 200)
        for esperado in ("deepseek-flash", "deepseek-v4-pro", "qwen3:4b",
                         "Uso acumulado", "US$0.0300", "1 llamadas"):
            self.assertIn(esperado, texto)
        self.assertNotIn(TOKEN, texto)

    def test_evidencia_feed_y_denegaciones(self):
        estado, texto, _ = self._pedir("/evidencia")
        self.assertEqual(estado, 200)
        for esperado in ("Estado del sistema", "Actividad reciente",
                         "Denegaciones de la puerta",
                         "registros encadenados"):
            self.assertIn(esperado, texto)

    def test_wifi_solo_autorizado_sin_deauth(self):
        estado, texto, _ = self._pedir("/wifi")
        self.assertEqual(estado, 200)
        for esperado in ("Auditoría WiFi autorizada", "CasaLab",
                         "Sin desautenticación", "agente local",
                         "wifi analizar-csv"):
            self.assertIn(esperado, texto)

    def test_ajustes_seguridad_sin_token(self):
        estado, texto, _ = self._pedir("/ajustes")
        self.assertEqual(estado, 200)
        for esperado in ("Ajustes del panel", "127.0.0.1",
                         "Seguridad del panel", "CSRF", "CSP"):
            self.assertIn(esperado, texto)
        self.assertNotIn(TOKEN, texto)

    def test_ingles_en_secciones(self):
        estado, texto, _ = self._pedir("/?lang=en")
        self.assertEqual(estado, 200)
        for esperado in ("Overview", "Engagements", "Findings",
                         "Assets / Graph", "Honest benchmark",
                         "Active engagements", "System status"):
            self.assertIn(esperado, texto)

    def test_api_estado_kpis_y_hallazgos(self):
        estado, texto, cab = self._pedir("/api/estado")
        self.assertEqual(estado, 200)
        self.assertIn("application/json", cab["content-type"])
        datos = json.loads(texto)
        self.assertEqual(datos["kpis"]["hallazgos_total"], 3)
        self.assertEqual(datos["kpis"]["por_severidad"]["critica"], 1)
        self.assertEqual(len(datos["hallazgos"]), 3)
        self.assertIn("sistema", datos)
        eco = [m for m in datos["modelos"] if m["nivel"] == "eco"][0]
        self.assertEqual(eco["uso"]["llamadas"], 1)

    def test_sin_recursos_externos_ni_http_plano(self):
        for ruta in ("/", "/encargos", "/hallazgos", "/activos",
                     "/benchmark", "/modelos", "/evidencia", "/wifi",
                     "/ajustes"):
            estado, texto, cab = self._pedir(ruta)
            self.assertEqual(estado, 200, ruta)
            self.assertIn("default-src 'self'",
                          cab["content-security-policy"])
            self.assertNotIn("https://cdn", texto)
            self.assertNotIn('src="http', texto)
            self.assertNotIn('href="http', texto)


if __name__ == "__main__":
    unittest.main()
