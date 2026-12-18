"""Skill y plugin para Claude Code y Codex: estructura y JSON válidos."""
import json
import re
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
JSONS = [".claude-plugin/plugin.json", ".claude-plugin/marketplace.json",
         ".codex-plugin/plugin.json", ".agents/plugins/marketplace.json",
         ".mcp.json", "examples/mcp-claude-code.json"]


class TestPluginSkill(unittest.TestCase):
    def test_json_validos_y_sin_secretos(self):
        for ruta in JSONS:
            texto = (RAIZ / ruta).read_text(encoding="utf-8")
            json.loads(texto)
            self.assertNotRegex(texto, r"(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*\"[^\"]+\"", ruta)

    def test_manifiestos_apuntan_a_piezas_reales(self):
        claude = json.loads((RAIZ / ".claude-plugin/plugin.json").read_text())
        codex = json.loads((RAIZ / ".codex-plugin/plugin.json").read_text())
        self.assertEqual(claude["name"], "optimus-prime")
        self.assertEqual(codex["name"], "optimus-prime")
        self.assertEqual(claude["version"], codex["version"])
        self.assertTrue((RAIZ / codex["skills"]).is_dir())
        self.assertTrue((RAIZ / codex["mcpServers"]).is_file())
        mcp = json.loads((RAIZ / ".mcp.json").read_text())
        servidor = mcp["mcpServers"]["optimus-prime"]
        self.assertEqual(servidor["args"][:3], ["-m", "optimus", "mcp"])

    def test_skill_frontmatter_y_reglas(self):
        texto = (RAIZ / "skills/optimus-prime/SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(texto.startswith("---\nname: optimus-prime\n"))
        self.assertIn("description:", texto.split("---")[1])
        for regla in ("Contrato primero", "puerta", "autorizados", "simulación"):
            self.assertIn(regla, texto)

    def test_docs_es_en_enlazadas(self):
        self.assertIn("docs/claude-codex.md", (RAIZ / "README.md").read_text(encoding="utf-8"))
        self.assertIn("docs/claude-codex.en.md", (RAIZ / "README.en.md").read_text(encoding="utf-8"))
        for doc in ("docs/claude-codex.md", "docs/claude-codex.en.md"):
            self.assertTrue((RAIZ / doc).is_file(), doc)


if __name__ == "__main__":
    unittest.main()
