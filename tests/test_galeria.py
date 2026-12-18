"""Galería visual: capturas demo referenciadas y sin secretos."""

from __future__ import annotations

import base64
import re
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
CAPTURAS = ("login", "dashboard", "nuevo-encargo", "grafo",
            "hallazgos", "red-ad")


class TestGaleria(unittest.TestCase):
    def test_capturas_existen_y_son_svg_con_imagen(self):
        for nombre in CAPTURAS:
            ruta = RAIZ / "assets" / "galeria" / f"{nombre}.svg"
            self.assertTrue(ruta.is_file(), nombre)
            texto = ruta.read_text(encoding="utf-8")
            self.assertIn('viewBox="0 0 1280 800"', texto)
            coincidencia = re.search(
                r"data:image/webp;base64,([A-Za-z0-9+/=]+)", texto)
            self.assertIsNotNone(coincidencia, nombre)
            datos = base64.b64decode(coincidencia.group(1))
            self.assertTrue(datos.startswith(b"RIFF"), nombre)
            self.assertIn(b"WEBP", datos[:16], nombre)
            # Optimizadas: ninguna captura pasa de 100 KB.
            self.assertLess(ruta.stat().st_size, 100_000, nombre)

    def test_readmes_y_docs_referencian_la_galeria(self):
        for doc in ("README.md", "README.en.md", "docs/galeria.md",
                    "docs/galeria.en.md"):
            texto = (RAIZ / doc).read_text(encoding="utf-8")
            for nombre in CAPTURAS:
                self.assertIn(f"galeria/{nombre}.svg", texto,
                              f"{doc}: {nombre}")
        self.assertIn("## Ejemplos",
                      (RAIZ / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## Examples",
                      (RAIZ / "README.en.md").read_text(
                          encoding="utf-8"))

    def test_galeria_solo_datos_demo_sin_secretos(self):
        for doc in ("README.md", "README.en.md", "docs/galeria.md",
                    "docs/galeria.en.md"):
            texto = (RAIZ / doc).read_text(encoding="utf-8")
            self.assertNotRegex(
                texto, r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|"
                       r"AKIA[0-9A-Z]{16})", doc)
        galeria = (RAIZ / "docs" / "galeria.md").read_text(
            encoding="utf-8")
        self.assertIn("ejemplo.invalid", galeria)
        self.assertIn("Empresa Demo", galeria)
        self.assertIn("No hay tokens", galeria)


if __name__ == "__main__":
    unittest.main()
