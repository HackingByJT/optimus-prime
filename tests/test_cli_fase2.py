import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from optimus.cli import main
from tests.ayudantes import contrato_prueba


class TestCliFase2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.contrato = base / "contrato.json"
        self.contrato.write_text(json.dumps(contrato_prueba()),
                                 encoding="utf-8")
        self.db = str(base / "estado.db")
        self.evidencia = str(base / "evidencia.jsonl")
        self.informe = str(base / "informe.md")
        self.opciones = ["--db", self.db, "--evidencia", self.evidencia]

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def crear_encargo(self):
        code, stdout, _ = self.run_cli(
            ["encargo", "crear", str(self.contrato), *self.opciones]
        )
        self.assertEqual(code, 0, stdout)
        return stdout

    def test_flujo_completo_en_espanol(self):
        salida = self.crear_encargo()
        self.assertIn("Encargo 1 creado", salida)
        self.assertIn("3 tareas", salida)

        code, stdout, _ = self.run_cli(
            ["encargo", "plan", "1", *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("recon → web → reporte", stdout)
        self.assertIn("Inventario de activos", stdout)

        code, stdout, _ = self.run_cli(
            ["tarea", "listar", "1", *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("pendiente", stdout)

        code, stdout, _ = self.run_cli(
            ["hallazgo", "listar", "1", *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("sin hallazgos", stdout)

        code, stdout, _ = self.run_cli(
            ["encargo", "estado", "1", *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("Denegaciones de la puerta: 0", stdout)

        code, stdout, _ = self.run_cli(
            ["informe", "generar", "1", "--salida", self.informe,
             *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("Informe generado", stdout)
        contenido = Path(self.informe).read_text(encoding="utf-8")
        self.assertIn("# Informe de encargo", contenido)
        self.assertIn("cadena SHA-256 íntegra", contenido)

    def test_alias_en_ingles(self):
        code, stdout, _ = self.run_cli(
            ["--lang", "en", "engagement", "create", str(self.contrato),
             *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("Engagement 1 created", stdout)

        code, stdout, _ = self.run_cli(
            ["--lang", "en", "task", "list", "1", *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("recon/recon", stdout)

        code, stdout, _ = self.run_cli(
            ["--lang", "en", "finding", "list", "1", *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("no findings", stdout)

        code, stdout, _ = self.run_cli(
            ["--lang", "en", "report", "generate", "1",
             "--output", self.informe, *self.opciones])
        self.assertEqual(code, 0)
        self.assertIn("Report generated", stdout)

    def test_encargo_inexistente_y_contrato_invalido(self):
        self.crear_encargo()
        code, _, stderr = self.run_cli(
            ["encargo", "estado", "99", *self.opciones])
        self.assertEqual(code, 1)
        self.assertIn("encargo no existe", stderr)

        malo = Path(self.tmp.name) / "malo.json"
        malo.write_text('{"nombre": "x"}', encoding="utf-8")
        code, _, stderr = self.run_cli(
            ["encargo", "crear", str(malo), *self.opciones])
        self.assertEqual(code, 1)
        self.assertIn("Contrato NO válido", stderr)


if __name__ == "__main__":
    unittest.main()
