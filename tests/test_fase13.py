"""Fase 13: post-explotación de laboratorio autorizada."""

import json
import tempfile
import unittest
from pathlib import Path

from optimus import __version__
from optimus.cli import main
from optimus.contrato import validar_contrato
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.post_explotacion import (
    RESULTADO_AD_LAB, ErrorPostExplotacion, benchmark_sintetico,
    informe_markdown, plan_post_explotacion, registrar_plan)


def contrato(acciones=("reconocimiento", "post_explotacion", "reporte"),
             prohibidas=("exfiltracion", "destruccion_datos", "dos")):
    return validar_contrato({
        "nombre": "Lab Fase 13",
        "autorizacion": {"referencia": "lab-propio",
                         "otorgada_por": "Enmanuel Adames",
                         "fecha": "2026-12-17"},
        "objetivos": [{"tipo": "ip", "valor": "10.77.10.10",
                       "puertos": [389, 445]}],
        "ventana": {"inicio": "2026-12-01T00:00:00-04:00",
                    "fin": "2027-12-31T23:59:59-04:00"},
        "acciones_permitidas": list(acciones),
        "acciones_prohibidas": list(prohibidas),
        "limites": {"max_peticiones_por_segundo": 5}})


HALLAZGOS = {"hallazgos": [
    {"titulo": "Cuenta sin preautenticación Kerberos (AS-REP)",
     "severidad": "alta", "host": "10.77.10.10", "puerto": 389},
    {"titulo": "LDAP anónimo permitido", "severidad": "media",
     "host": "10.77.10.10", "puerto": 389},
    {"titulo": "firma SMB no requerida", "severidad": "alta",
     "host": "10.77.10.10", "puerto": 445},
    {"titulo": "GPO débil enlazada", "severidad": "alta",
     "host": "10.77.10.10", "puerto": 389},
    {"titulo": "XSS almacenado", "severidad": "alta",
     "host": "10.99.0.1", "puerto": 80}],
    "rutas_da": [{"saltos": 2, "texto": "auditor -> grupo -> Domain Admins"}]}


class TestFase13(unittest.TestCase):
    def test_version(self):
        self.assertEqual(__version__, "0.32.0")

    def test_benchmark_ad_lab_registrado_15_de_15(self):
        self.assertEqual(RESULTADO_AD_LAB["detectados"], 15)
        self.assertEqual(RESULTADO_AD_LAB["porcentaje"], 100.0)

    def test_sin_post_explotacion_en_contrato_deniega(self):
        with self.assertRaises(ErrorPostExplotacion):
            plan_post_explotacion(
                contrato(acciones=("reconocimiento", "reporte")),
                HALLAZGOS)

    def test_sin_prohibir_exfiltracion_deniega(self):
        with self.assertRaises(ErrorPostExplotacion):
            plan_post_explotacion(
                contrato(prohibidas=("dos",)), HALLAZGOS)

    def test_cadenas_rutas_y_fuera_de_alcance(self):
        plan = plan_post_explotacion(contrato(), HALLAZGOS)
        ids = {c["id"] for c in plan["cadenas"]}
        self.assertEqual(ids, {"asrep-roast", "ldap-anonimo",
                               "smb-relay", "gpo"})
        self.assertEqual(len(plan["fuera_de_alcance"]), 1)
        tipos = {r["tipo"] for r in plan["rutas"]}
        self.assertIn("escalada_ad", tipos)
        self.assertIn("cadena_compuesta", tipos)
        for cadena in plan["cadenas"]:
            fases = [p["fase"] for p in cadena["pasos"]]
            self.assertEqual(fases, ["entrada", "prueba_segura",
                                     "limpieza"])
            self.assertIn("persistencia", cadena["limites"])
        self.assertEqual(len(plan["evidencia_sha256"]), 64)

    def test_benchmark_sintetico_completo(self):
        resultado = benchmark_sintetico(contrato())
        self.assertEqual(resultado["faltantes"], [])
        self.assertEqual(resultado["porcentaje"], 100.0)
        self.assertEqual(resultado["benchmark_ad_lab"]["detectados"], 15)

    def test_informe_y_registro_en_encargo(self):
        plan = plan_post_explotacion(contrato(), HALLAZGOS)
        informe = informe_markdown(plan)
        self.assertIn("15/15", informe)
        self.assertIn("Limpieza global", informe)
        with tempfile.TemporaryDirectory() as tmp:
            estado = Estado(str(Path(tmp) / "estado.db"))
            with estado:
                encargo = Orquestador(
                    estado, str(Path(tmp) / "ev.jsonl")).crear_encargo(
                        contrato())
                registro = registrar_plan(estado, encargo, plan)
                self.assertEqual(registro["cadenas_registradas"], 4)
                titulos = [h.titulo for h in
                           estado.listar_hallazgos(encargo)]
                self.assertTrue(any("Post-explotación" in t
                                    for t in titulos))

    def test_cli_plan_y_benchmark(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ruta_contrato = base / "contrato.json"
            ruta_contrato.write_text(json.dumps({
                "nombre": "Lab", "autorizacion": {
                    "referencia": "x", "otorgada_por": "y",
                    "fecha": "2026-12-17"},
                "objetivos": [{"tipo": "ip", "valor": "10.77.10.10"}],
                "ventana": {"inicio": "2026-12-01T00:00:00-04:00",
                            "fin": "2027-12-31T23:59:59-04:00"},
                "acciones_permitidas": ["post_explotacion"],
                "acciones_prohibidas": ["exfiltracion",
                                        "destruccion_datos"],
                "limites": {"max_peticiones_por_segundo": 5}}))
            ruta_hallazgos = base / "hallazgos.json"
            ruta_hallazgos.write_text(json.dumps(HALLAZGOS))
            salida = base / "plan.json"
            self.assertEqual(main([
                "post-explotacion", "plan", str(ruta_contrato),
                str(ruta_hallazgos), "--json", str(salida)]), 0)
            self.assertTrue(json.loads(salida.read_text())["cadenas"])
            self.assertEqual(main([
                "post-explotacion", "benchmark",
                str(ruta_contrato)]), 0)


if __name__ == "__main__":
    unittest.main()
