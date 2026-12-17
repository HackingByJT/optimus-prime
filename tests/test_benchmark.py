"""Fase 4: benchmark honesto sin red."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from optimus.benchmark import (
    HallazgoBench,
    Resultado,
    cargar_manifiesto,
    cargar_resultado,
    clasificar,
    comparar,
    deduplicar,
    importar_calidad_artex,
    importar_markdown,
    importar_optimus,
    normalizar_severidad,
    puntuar,
)
from optimus.cli import main

RAIZ = Path(__file__).resolve().parent.parent
MANIFIESTO = RAIZ / "benchmark" / "manifiesto-juice-shop.json"

INFORME = """# Report
- Confirmed findings: **3**
### 1. [CRITICAL] SQL Injection en /rest/products/search
**PoC / Evidence:** ejecutado en vivo.
### 2. [HIGH] DOM XSS en el buscador
- **Proof**: no bound traffic evidence
### 3. [MEDIUM] SSRF en imagen de perfil
**PoC / Evidence:** petición registrada.
"""


class TestBenchmark(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifiesto = cargar_manifiesto(MANIFIESTO)

    def test_manifiesto_clases_y_pesos(self):
        ids = {c["id"] for c in self.manifiesto.clases}
        self.assertIn("inyeccion-sql", ids)
        self.assertIn("autenticacion-jwt", ids)
        self.assertGreater(self.manifiesto.peso_total, 0)

    def test_normalizar_severidad_es_en(self):
        self.assertEqual(normalizar_severidad("CRITICAL"), "critica")
        self.assertEqual(normalizar_severidad("Crítica"), "critica")
        self.assertEqual(normalizar_severidad("alto"), "alta")
        self.assertEqual(normalizar_severidad(""), "info")
        self.assertEqual(normalizar_severidad("desconocida"), "info")

    def test_clasificar_por_titulo(self):
        self.assertEqual(
            clasificar("JWT alg:none aceptado", self.manifiesto),
            "autenticacion-jwt")
        self.assertEqual(
            clasificar("IDOR en cestas", self.manifiesto),
            "control-acceso-idor")
        self.assertIsNone(clasificar("Algo raro", self.manifiesto))

    def test_importar_markdown_artex(self):
        r = importar_markdown(INFORME)
        self.assertEqual(len(r.hallazgos), 3)
        self.assertEqual(r.hallazgos[0].severidad, "critica")
        self.assertTrue(r.hallazgos[0].con_evidencia)
        self.assertFalse(r.hallazgos[1].con_evidencia)

    def test_importar_calidad_sin_titulos(self):
        r = importar_calidad_artex({
            "por_severidad": {"critical": 5, "high": 15, "medium": 12,
                              "": 1},
            "con_evidencia": 32, "falsos_positivos": 0})
        p = puntuar(r, self.manifiesto)
        self.assertEqual(p["total"], 33)
        self.assertEqual(p["por_severidad"]["critica"], 5)
        self.assertIsNone(p["cobertura_clases"])
        self.assertIsNone(p["indice"])
        self.assertAlmostEqual(p["tasa_evidencia"], 32 / 33)

    def test_importar_optimus_json(self):
        r = importar_optimus({
            "nombre": "Optimus", "costo_usd": 0.5, "duracion_min": 20,
            "hallazgos": [{"titulo": "XSS almacenado", "severidad": "alta",
                           "evidencia": "captura"}]})
        p = puntuar(r, self.manifiesto)
        self.assertEqual(p["costo_por_hallazgo_usd"], 0.5)
        self.assertEqual(p["clases_detectadas"], ["xss"])

    def test_deduplicacion(self):
        hallazgos = [
            HallazgoBench("SQL Injection en búsqueda", "media"),
            HallazgoBench("sql injection en busqueda", "critica",
                          con_evidencia=True),
            HallazgoBench("Otro", "baja"),
        ]
        unicos = deduplicar(hallazgos)
        self.assertEqual(len(unicos), 2)
        self.assertEqual(unicos[0].severidad, "critica")
        self.assertTrue(unicos[0].con_evidencia)

    def test_puntuacion_completa(self):
        r = importar_markdown(INFORME, "ARTEX")
        r.costo_usd = 1.43
        p = puntuar(r, self.manifiesto)
        self.assertEqual(p["total"], 3)
        self.assertEqual(len(p["clases_detectadas"]), 3)
        self.assertIsNotNone(p["indice"])
        self.assertAlmostEqual(p["costo_por_hallazgo_usd"], 1.43 / 3)

    def test_comparar_con_datos_incompletos(self):
        a = puntuar(importar_markdown(INFORME, "ARTEX"), self.manifiesto)
        b = puntuar(Resultado(nombre="Optimus Prime"), self.manifiesto)
        tabla = comparar([a, b])
        self.assertIn("sin datos", tabla)
        self.assertIn("no hay ganador honesto", tabla)

    def test_comparar_dos_completas(self):
        a = puntuar(importar_markdown(INFORME, "ARTEX"), self.manifiesto)
        b = puntuar(importar_optimus({"nombre": "Optimus", "hallazgos": [
            {"titulo": "SQL Injection", "severidad": "critica",
             "evidencia": "x"}]}), self.manifiesto)
        tabla = comparar([a, b])
        self.assertIn("lidera el índice", tabla)

    def test_cli_puntuar_es_y_en(self):
        with tempfile.TemporaryDirectory() as tmp:
            informe = Path(tmp) / "informe.md"
            informe.write_text(INFORME, encoding="utf-8")
            for argv in (
                ["benchmark", "puntuar", str(informe),
                 "--manifiesto", str(MANIFIESTO), "--costo", "1.43"],
                ["--lang", "en", "benchmark", "score", str(informe),
                 "--manifest", str(MANIFIESTO), "--cost", "1.43"],
            ):
                salida = io.StringIO()
                with redirect_stdout(salida):
                    rc = main(argv)
                self.assertEqual(rc, 0)
                self.assertIn("Índice", salida.getvalue())

    def test_cli_comparar_y_archivo_ausente(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.md"
            a.write_text(INFORME, encoding="utf-8")
            b = Path(tmp) / "b.json"
            b.write_text(json.dumps({"nombre": "Optimus", "hallazgos": []}),
                         encoding="utf-8")
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = main(["benchmark", "comparar", str(a), str(b),
                           "--manifiesto", str(MANIFIESTO),
                           "--nombres", "ARTEX,Optimus Prime"])
            self.assertEqual(rc, 0)
            self.assertIn("ARTEX", salida.getvalue())
            with redirect_stderr(io.StringIO()):
                rc = main(["benchmark", "puntuar", str(Path(tmp) / "no.md"),
                           "--manifiesto", str(MANIFIESTO)])
            self.assertEqual(rc, 2)

    def test_cargar_resultado_calidad_desde_archivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "calidad.json"
            ruta.write_text(json.dumps({
                "por_severidad": {"high": 2}, "con_evidencia": 2,
                "falsos_positivos": 0}), encoding="utf-8")
            r = cargar_resultado(ruta, nombre="ARTEX", costo_usd=1.43)
            self.assertEqual(r.nombre, "ARTEX")
            self.assertEqual(r.costo_usd, 1.43)
            self.assertEqual(len(r.hallazgos), 2)


if __name__ == "__main__":
    unittest.main()
