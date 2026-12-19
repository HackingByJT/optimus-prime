import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from optimus.cli import main
from optimus.i18n import normalize_language, resolve_language, translate

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "contrato-laboratorio.json"


class TestI18n(unittest.TestCase):
    def run_cli(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_normaliza_variantes_regionales(self):
        self.assertEqual(normalize_language("en-US"), "en")
        self.assertEqual(normalize_language("es_DO"), "es")
        self.assertEqual(normalize_language("fr"), "fr")
        self.assertEqual(normalize_language("fr-FR"), "fr")
        self.assertEqual(normalize_language("zh"), "zh-CN")
        self.assertEqual(normalize_language("pt_BR"), "pt-BR")
        self.assertEqual(normalize_language("ja"), "es")
        self.assertEqual(normalize_language(None), "es")

    def test_resuelve_variable_de_entorno(self):
        self.assertEqual(resolve_language(environ={"OPTIMUS_LANG": "en"}), "en")
        self.assertEqual(
            resolve_language("es", environ={"OPTIMUS_LANG": "en"}), "es"
        )
        self.assertEqual(resolve_language(environ={}), "es")

    def test_traduccion_y_respaldo(self):
        self.assertEqual(translate("en", "yes"), "yes")
        self.assertEqual(translate("es", "yes"), "sí")
        self.assertEqual(translate("fr", "yes"), "oui")
        self.assertEqual(translate("de", "yes"), "ja")
        self.assertEqual(translate("ja", "yes"), "sí")  # no soportado → español

    def test_cli_espanol_por_defecto(self):
        with patch.dict(os.environ, {}, clear=True):
            code, stdout, _ = self.run_cli(["validar-contrato", str(EXAMPLE)])
        self.assertEqual(code, 0)
        self.assertIn("Contrato válido:", stdout)
        self.assertIn("Vigente ahora:", stdout)

    def test_cli_ingles_con_lang_y_alias(self):
        with patch.dict(os.environ, {}, clear=True):
            code, stdout, _ = self.run_cli(
                ["--lang", "en", "validate-contract", str(EXAMPLE)]
            )
        self.assertEqual(code, 0)
        self.assertIn("Valid contract:", stdout)
        self.assertIn("Currently valid:", stdout)

    def test_cli_ingles_con_entorno_y_evidencia(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = str(Path(tmp) / "evidence.jsonl")
            with patch.dict(os.environ, {"OPTIMUS_LANG": "en"}, clear=True):
                code, stdout, _ = self.run_cli(
                    [
                        "record-evidence",
                        evidence,
                        "--type",
                        "note",
                        "--detail",
                        "lab start",
                    ]
                )
                self.assertEqual(code, 0)
                self.assertIn("Event recorded. Hash:", stdout)

                code, stdout, _ = self.run_cli(["verify-evidence", evidence])
                self.assertEqual(code, 0)
                self.assertIn("Evidence intact:", stdout)


if __name__ == "__main__":
    unittest.main()
