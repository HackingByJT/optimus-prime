"""Fase W18: playbooks por escenario (presets sobre plantillas ejemplo)."""
from __future__ import annotations

import unittest

from optimus import plantillas_ejemplo as pe
from optimus.contrato import validar_contrato

IDIOMAS = ("es", "en", "zh-CN", "pt-BR", "fr", "de")


class TestPlaybooks(unittest.TestCase):
    def test_cuatro_playbooks_en_seis_idiomas(self):
        for lang in IDIOMAS:
            ps = pe.playbooks_ejemplo(lang)
            self.assertEqual(len(ps), 4, lang)
            for p in ps:
                self.assertTrue(p.nombre)
                self.assertTrue(p.descripcion)

    def test_contrato_valido_y_placeholder(self):
        for clave in pe.CLAVES_PLAYBOOK:
            p = pe.plantilla_ejemplo(clave, "es")
            validar_contrato(p.contrato)
            # objetivo sigue siendo placeholder seguro
            objetivos = p.contrato["objetivos"]
            texto = str(objetivos)
            self.assertTrue(".invalid" in texto or "10.77" in texto, clave)

    def test_prohibidas_nunca_se_relajan(self):
        for clave in pe.CLAVES_PLAYBOOK:
            p = pe.plantilla_ejemplo(clave, "es")
            prohibidas = p.contrato["acciones_prohibidas"]
            for grave in ("dos", "exfiltracion", "destruccion_datos",
                          "salir_del_alcance"):
                self.assertIn(grave, prohibidas, (clave, grave))

    def test_overrides_de_enfoque(self):
        bb = pe.plantilla_ejemplo("bug-bounty", "es")
        self.assertEqual(bb.configuracion["modo"], "meta")
        self.assertEqual(bb.configuracion["playbook"], "bug-bounty")
        self.assertEqual(bb.iteraciones, 6)
        api = pe.plantilla_ejemplo("api-security", "es")
        self.assertEqual(api.configuracion["playbook"], "api-security")
        # hereda el objetivo de la plantilla API
        self.assertIn("api.ejemplo.invalid", str(api.contrato["objetivos"]))

    def test_clave_desconocida(self):
        with self.assertRaises(KeyError):
            pe.plantilla_ejemplo("no-existe", "es")


if __name__ == "__main__":
    unittest.main()
