"""Fase W15: oráculos de verificación no-LLM con insignia VERIFICADO.

Idea tomada de pentest-swarm (código propio). Cubre los tres oráculos, el
estado del hallazgo y el cableado real del DOM XSS del navegador headless.
"""
from __future__ import annotations

import unittest

from optimus import verificacion as v
from optimus.estado import Estado
from optimus.navegador import hallazgos_navegador


class TestOraculos(unittest.TestCase):
    def test_fuera_de_banda(self):
        r = v.verificar_fuera_de_banda("m-123", ["dns m-123.lab.invalid"])
        self.assertTrue(r.verificado)
        self.assertEqual(r.metodo, "fuera_de_banda")
        self.assertFalse(v.verificar_fuera_de_banda("m-123", ["otra"]).verificado)

    def test_diferencial_marcador_y_codigo_y_tamano(self):
        self.assertTrue(v.verificar_diferencial(
            {"cuerpo": "ok"}, {"cuerpo": "ok MARCA"},
            marcador="MARCA").verificado)
        self.assertTrue(v.verificar_diferencial(
            {"estado_codigo": 200}, {"estado_codigo": 500}).verificado)
        self.assertTrue(v.verificar_diferencial(
            {"tam_bytes": 100}, {"tam_bytes": 400}).verificado)
        self.assertFalse(v.verificar_diferencial(
            {"tam_bytes": 100}, {"tam_bytes": 110}).verificado)

    def test_tiempo_separacion_total_y_jitter(self):
        self.assertTrue(v.verificar_tiempo(
            [0.1, 0.12, 0.11], [5.1, 5.0, 5.2], retardo_s=5).verificado)
        # Jitter / solape: no debe marcar.
        self.assertFalse(v.verificar_tiempo(
            [0.1, 4.9], [5.0, 5.1], retardo_s=5).verificado)
        self.assertFalse(v.verificar_tiempo(
            [0.1], [5.0], retardo_s=5).verificado)  # muestras insuficientes

    def test_evaluar_prioriza_mayor_confianza(self):
        r = v.evaluar({"marcador": "Z", "interacciones": ["hit Z"],
                       "control": {"tam_bytes": 1}, "carga": {"tam_bytes": 999}})
        self.assertEqual(r.metodo, "fuera_de_banda")


class TestEstadoVerificado(unittest.TestCase):
    def _estado(self):
        est = Estado(":memory:")
        est.empresa_activa_defecto()
        enc = est.crear_encargo("x", {"objetivos": []})
        return est, enc.id

    def test_marcar_verificado_pasa_a_confirmado(self):
        est, eid = self._estado()
        h = est.registrar_hallazgo(eid, "SQLi tiempo", "alta", cwe="CWE-89")
        self.assertFalse(h.verificado)
        h2 = est.marcar_verificado(h.id, "tiempo", "retardo +5s")
        self.assertTrue(h2.verificado)
        self.assertEqual(h2.metodo_verificacion, "tiempo")
        self.assertEqual(h2.estado, "confirmado")
        self.assertEqual(est.obtener_hallazgo(h.id).detalle_verificacion,
                         "retardo +5s")

    def test_metodo_invalido_rechazado(self):
        est, eid = self._estado()
        h = est.registrar_hallazgo(eid, "x", "baja")
        with self.assertRaises(ValueError):
            est.marcar_verificado(h.id, "ouija")

    def test_detalle_redactado(self):
        est, eid = self._estado()
        h = est.registrar_hallazgo(eid, "x", "baja")
        h2 = est.marcar_verificado(
            est.obtener_hallazgo(h.id).id, "diferencial",
            "Authorization: Bearer SECRETO123 en respuesta")
        self.assertIn("[REDACTADO]", h2.detalle_verificacion)
        self.assertNotIn("SECRETO123", h2.detalle_verificacion)


class TestDOMXSSTraeVerificacion(unittest.TestCase):
    def test_hallazgo_navegador_marca_verificacion(self):
        resultado = {"marcador": "optimus-x", "sondas": [
            {"confirmado": True, "url": "http://lab.invalid/p?q=1",
             "fuente": "query", "parametro": "q"}]}
        hs = hallazgos_navegador(resultado, "lab.invalid", 80)
        self.assertEqual(len(hs), 1)
        self.assertEqual(hs[0]["verificacion"]["metodo"], "fuera_de_banda")


if __name__ == "__main__":
    unittest.main()
