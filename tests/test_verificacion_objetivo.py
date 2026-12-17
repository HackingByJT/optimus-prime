"""Verificación previa del objetivo: no gastar modelo contra el vacío.

Regresión del laboratorio 2026-12-16: Juice Shop caído, la corrida
real gastó 4.6 minutos y saldo y cerró con 0 hallazgos. Ahora la
sonda nc -z aborta antes de la primera llamada al modelo.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from optimus.corrida import Corrida
from optimus.ejecutor_sandbox import EjecutorSandbox
from optimus.estado import Estado
from optimus.orquestador import Orquestador

from tests.ayudantes import contrato_prueba


def _entorno():
    estado = Estado(":memory:")
    orquestador = Orquestador(estado)
    encargo_id = orquestador.crear_encargo(contrato_prueba())
    orquestador.fijar_presupuesto(encargo_id, 0.50)
    return estado, orquestador, encargo_id


class TestVerificacionObjetivo(unittest.TestCase):
    def test_objetivo_caido_aborta_sin_gastar(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutados = []

        def proceso(argv, timeout):
            ejecutados.append(argv)
            return 1, ""  # nc -z: puerto cerrado / sin respuesta

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "no responde"):
                Corrida(orquestador, ejecutor).ejecutar(
                    encargo_id, simulacion=False,
                    ruta_informe=Path(tmp) / "informe.md",
                    ruta_json=Path(tmp) / "optimus.json")
        # Solo la sonda: ni una acción más, ni un token de modelo.
        self.assertEqual(len(ejecutados), 1)
        self.assertIn("nc", ejecutados[0])
        self.assertEqual(estado.uso_llm(encargo_id)["gastado_usd"], 0)
        # Las tareas quedan pendientes para reintentar tal cual.
        estados = {t.estado for t in estado.listar_tareas(encargo_id)
                   if t.fase in ("recon", "web")}
        self.assertEqual(estados, {"pendiente"})

    def test_objetivo_vivo_sigue_la_corrida(self):
        estado, orquestador, encargo_id = _entorno()

        def proceso(argv, timeout):
            return 0, "HTTP/1.1 200 OK"

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=True,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
        self.assertFalse(resumen["parcial"])

    def test_simulacion_no_sondea(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutados = []

        def proceso(argv, timeout):
            ejecutados.append(argv)
            return 1, ""

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=True,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
        self.assertEqual(ejecutados, [])


if __name__ == "__main__":
    unittest.main()
