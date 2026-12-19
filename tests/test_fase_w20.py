# -*- coding: utf-8 -*-
"""Fase W20: la CLI habla los seis idiomas con paridad total.

El informe del encargo queda en español e inglés por decisión de diseño
(su cuerpo lo genera el motor en español); aquí solo se cubre la CLI.
"""

import re
import unittest

from optimus import i18n


_MARCADOR = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")
_SEIS = ("es", "en", "zh-CN", "pt-BR", "fr", "de")


def _marcadores(texto):
    return sorted(_MARCADOR.findall(texto))


class TestIdiomasCLI(unittest.TestCase):
    def test_los_seis_idiomas_estan_soportados(self):
        self.assertEqual(tuple(i18n.SUPPORTED_LANGUAGES), _SEIS)

    def test_paridad_de_claves_en_los_seis(self):
        claves_es = set(i18n._MESSAGES["es"])
        self.assertGreaterEqual(len(claves_es), 210)
        for lang in _SEIS:
            self.assertIn(lang, i18n._MESSAGES)
            self.assertEqual(
                set(i18n._MESSAGES[lang]),
                claves_es,
                f"{lang} no tiene exactamente las mismas claves que es",
            )

    def test_marcadores_identicos_a_espanol(self):
        es = i18n._MESSAGES["es"]
        for lang in _SEIS:
            for clave, texto in i18n._MESSAGES[lang].items():
                self.assertEqual(
                    _marcadores(es[clave]),
                    _marcadores(texto),
                    f"{lang}/{clave}: marcadores distintos de es",
                )

    def test_cada_texto_formatea_sin_error(self):
        for lang in _SEIS:
            for clave, texto in i18n._MESSAGES[lang].items():
                valores = {p: "X" for p in _marcadores(texto)}
                try:
                    texto.format(**valores)
                except (KeyError, IndexError, ValueError) as exc:
                    self.fail(f"{lang}/{clave}: format() falla: {exc!r}")

    def test_traducciones_nuevas_no_son_copia_del_espanol(self):
        # Al menos la descripción y un mensaje con texto deben diferir del
        # español en cada idioma nuevo (evita dejar claves sin traducir).
        es = i18n._MESSAGES["es"]
        for lang in ("zh-CN", "pt-BR", "fr", "de"):
            d = i18n._MESSAGES[lang]
            self.assertNotEqual(d["cli_description"], es["cli_description"])
            self.assertNotEqual(d["contract_invalid"], es["contract_invalid"])
            self.assertNotEqual(d["evidence_invalid"], es["evidence_invalid"])

    def test_normalize_mapea_variantes_regionales(self):
        casos = {
            "zh": "zh-CN",
            "zh-CN": "zh-CN",
            "zh_CN": "zh-CN",
            "zh-TW": "zh-CN",
            "pt": "pt-BR",
            "pt-BR": "pt-BR",
            "pt-PT": "pt-BR",
            "fr-FR": "fr",
            "de-DE": "de",
            "DE": "de",
            "en-US": "en",
            "es-DO": "es",
            "desconocido": "es",
            "": "es",
            None: "es",
        }
        for entrada, esperado in casos.items():
            self.assertEqual(
                i18n.normalize_language(entrada),
                esperado,
                f"normalize_language({entrada!r})",
            )

    def test_translate_usa_el_idioma_pedido(self):
        self.assertEqual(
            i18n.t("fr", "budget_set", id=1, tope="0.50"),
            "Mission 1 : plafond de dépense fixé à US$0.50",
        )
        self.assertEqual(
            i18n.t("de", "yes"),
            "ja",
        )
        self.assertIn("Demo", i18n.t("zh-CN", "contract_valid", nombre="Demo"))

    def test_fallback_a_espanol_para_clave_ausente(self):
        # Una clave inexistente cae al nombre de la clave, no revienta.
        self.assertEqual(i18n.t("de", "clave_que_no_existe"), "clave_que_no_existe")

    def test_language_help_menciona_los_seis(self):
        for lang in _SEIS:
            ayuda = i18n._MESSAGES[lang]["language_help"]
            for codigo in ("es", "en", "zh-CN", "pt-BR", "fr", "de"):
                self.assertIn(codigo, ayuda, f"{lang}/language_help sin {codigo}")


if __name__ == "__main__":
    unittest.main()
