"""Fase S1: diagnóstico de estabilidad y regresiones de la auditoría."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from optimus.benchmark import cargar_manifiesto
from optimus.cli import main
from optimus.diagnostico import ejecutar_diagnostico, informe_markdown
from optimus.estado import Estado
from optimus.evidencia import redactar
from optimus.orquestador import Orquestador

from tests.ayudantes import contrato_prueba

RAIZ = Path(__file__).resolve().parent.parent
SECRETO = "sk-" + "S" * 32


class TestDiagnostico(unittest.TestCase):
    def test_diagnostico_rapido_completo_en_verde(self):
        resultado = ejecutar_diagnostico(rapido=True)
        self.assertTrue(resultado["ok"], resultado["comprobaciones"])
        self.assertEqual(len(resultado["comprobaciones"]), 10)
        self.assertTrue(resultado["tiempos_web_ms"])
        self.assertIn("Diagnóstico", informe_markdown(resultado))
        self.assertNotIn(SECRETO, json.dumps(resultado))

    def test_cli_diagnostico_es_y_en(self):
        with tempfile.TemporaryDirectory() as tmp:
            salida_json = Path(tmp) / "diag.json"
            with redirect_stdout(io.StringIO()) as salida:
                rc = main(["diagnostico", "--rapido",
                           "--json", str(salida_json)])
            self.assertEqual(rc, 0)
            self.assertIn("Diagnóstico OK", salida.getvalue())
            self.assertTrue(json.loads(
                salida_json.read_text(encoding="utf-8"))["ok"])
            with redirect_stdout(io.StringIO()) as salida:
                rc = main(["--lang", "en", "diagnostic", "--quick"])
            self.assertEqual(rc, 0)
            self.assertIn("Diagnostic OK", salida.getvalue())


class TestRegresionesAuditoria(unittest.TestCase):
    def test_secreto_no_se_persiste_en_estado(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "estado.db"
            estado = Estado(db)
            orquestador = Orquestador(estado, Path(tmp) / "ev.jsonl")
            encargo = orquestador.crear_encargo(contrato_prueba())
            hallazgo = estado.registrar_hallazgo(
                encargo, "SQL injection", "alta",
                descripcion=f"token={SECRETO}",
                evidencia=f"Bearer {SECRETO} password=hunter2",
                host="10.77.0.1", puerto=3000)
            estado.registrar_evento(
                encargo, "accion", f"clave={SECRETO}",
                {"detalle": SECRETO})
            estado.cerrar()
            self.assertNotIn(SECRETO, hallazgo.descripcion)
            self.assertNotIn("hunter2", hallazgo.evidencia)
            self.assertNotIn(
                SECRETO, db.read_bytes().decode("utf-8", "ignore"))

    def test_redactar_clave_suelta_y_espanol(self):
        texto = redactar(f"{SECRETO} contraseña=abc123 clave=xyz")
        self.assertNotIn(SECRETO, texto)
        self.assertNotIn("abc123", texto)
        self.assertNotIn("xyz", texto)

    def test_presupuesto_no_finito_rechazado(self):
        estado = Estado(":memory:")
        orquestador = Orquestador(estado)
        encargo = orquestador.crear_encargo(contrato_prueba())
        for invalido in (float("nan"), float("inf"), 0, -5,
                         2_000_000):
            with self.assertRaises(ValueError):
                orquestador.fijar_presupuesto(encargo, invalido)
        orquestador.fijar_presupuesto(encargo, 0.50)
        self.assertEqual(
            orquestador.presupuesto_de(encargo).tope_usd, 0.50)
        estado.cerrar()

    def test_manifiesto_empaquetado_igual_al_del_repo(self):
        del_repo = (RAIZ / "benchmark"
                    / "manifiesto-juice-shop.json").read_bytes()
        empaquetado = (RAIZ / "optimus"
                       / "manifiesto-juice-shop.json").read_bytes()
        self.assertEqual(del_repo, empaquetado)
        self.assertTrue(cargar_manifiesto().clases)

    def test_pyproject_version_dinamica_y_datos(self):
        texto = (RAIZ / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('dynamic = ["version"]', texto)
        self.assertIn("optimus.__version__", texto)
        self.assertIn("manifiesto-juice-shop.json", texto)


if __name__ == "__main__":
    unittest.main()
