"""Guardarraíl de placeholders: real bloqueada, simulación marcada."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from optimus.contrato import ContratoInvalido, validar_contrato
from optimus.corrida import Corrida
from optimus.ejecutor_sandbox import EjecutorSandbox
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.placeholders import (detectar_placeholders,
                                  mensaje_placeholders,
                                  placeholders_sin_confirmar)
from optimus.plantillas_ejemplo import plantilla_ejemplo
from tests.ayudantes import contrato_prueba


def _entorno(clave="website"):
    estado = Estado(":memory:")
    orquestador = Orquestador(estado)
    ejemplo = plantilla_ejemplo(clave)
    encargo_id = orquestador.crear_encargo(
        copy.deepcopy(ejemplo.contrato),
        configuracion=dict(ejemplo.configuracion))
    return estado, orquestador, encargo_id


class TestDeteccionPlaceholders(unittest.TestCase):
    def test_los_cuatro_ejemplos_se_detectan(self):
        esperados = {
            "website": "ejemplo.invalid",
            "pc": "10.77.20.10",
            "wifi": "02:00:00:00:00:01",
            "red-ad": "10.77.10.0/28",
        }
        for clave, valor in esperados.items():
            contrato = validar_contrato(
                plantilla_ejemplo(clave).contrato)
            valores = [p["valor"]
                       for p in detectar_placeholders(contrato)]
            self.assertIn(valor, valores, clave)
            self.assertTrue(placeholders_sin_confirmar(contrato))

    def test_contrato_real_no_tiene_placeholders(self):
        contrato = validar_contrato(contrato_prueba())
        self.assertEqual(detectar_placeholders(contrato), [])

    def test_confirmacion_expresa_levanta_el_guardarrail(self):
        datos = copy.deepcopy(plantilla_ejemplo("red-ad").contrato)
        datos["placeholders_confirmados"] = True
        contrato = validar_contrato(datos)
        self.assertTrue(detectar_placeholders(contrato))
        self.assertEqual(placeholders_sin_confirmar(contrato), [])

    def test_confirmacion_no_booleana_es_invalida(self):
        datos = contrato_prueba(placeholders_confirmados="sí")
        with self.assertRaises(ContratoInvalido):
            validar_contrato(datos)

    def test_mensaje_dice_que_sustituir(self):
        contrato = validar_contrato(
            plantilla_ejemplo("website").contrato)
        mensaje = mensaje_placeholders(
            placeholders_sin_confirmar(contrato))
        self.assertIn("ejemplo.invalid", mensaje)
        self.assertIn("dominio autorizado real", mensaje)
        self.assertIn("simulación sí está permitida", mensaje)
        self.assertIn("placeholders_confirmados", mensaje)


class TestGuardarraílCorrida(unittest.TestCase):
    def test_crear_queda_marcado(self):
        estado, _orq, encargo_id = _entorno()
        encargo = estado.obtener_encargo(encargo_id)
        marcados = encargo.configuracion[
            "placeholders_sin_sustituir"]
        self.assertIn("ejemplo.invalid",
                      [p["valor"] for p in marcados])
        creado = [e for e in estado.listar_eventos(encargo_id)
                  if e.tipo == "encargo_creado"][0]
        self.assertIn("solo simulación", creado.detalle)

    def test_real_bloqueada_sin_gasto_ni_egress(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: (0, "ok"))

        def aplicador(contrato):
            raise AssertionError("no debe llegar al egress")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(
                    ValueError, "ejemplo.invalid"):
                Corrida(orquestador, ejecutor,
                        aplicador_egress=aplicador).ejecutar(
                    encargo_id, simulacion=False,
                    ruta_informe=Path(tmp) / "informe.md",
                    ruta_json=Path(tmp) / "optimus.json")
        self.assertEqual(
            estado.uso_llm(encargo_id)["gastado_usd"], 0)
        tipos = [e.tipo for e in estado.listar_eventos(encargo_id)]
        self.assertIn("corrida_abortada_placeholders", tipos)
        estados = {t.estado for t in estado.listar_tareas(encargo_id)
                   if t.fase in ("recon", "web")}
        self.assertEqual(estados, {"pendiente"})

    def test_simulacion_permitida_y_marcada(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: (0, "ok"))
        with tempfile.TemporaryDirectory() as tmp:
            Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=True,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
        inicio = [e for e in estado.listar_eventos(encargo_id)
                  if e.tipo == "corrida_inicio"][0]
        self.assertIn("SIMULACIÓN con datos de ejemplo",
                      inicio.detalle)

    def test_web_real_rechaza_al_instante(self):
        from optimus.web import AplicacionWeb
        estado, orquestador, encargo_id = _entorno()
        with tempfile.TemporaryDirectory() as tmp:
            app = AplicacionWeb(estado, orquestador,
                                directorio_salida=tmp)
            with self.assertRaisesRegex(
                    ValueError, "ejemplo.invalid"):
                app.lanzar_corrida(encargo_id, simulacion=False)
            registro = app.lanzar_corrida(
                encargo_id, simulacion=True)
            self.assertTrue(
                registro["placeholders_sin_sustituir"])


if __name__ == "__main__":
    unittest.main()
