"""Fase W12: cuatro diseños de grafo nuevos (Matriz, Circuito, Radar,
Telaraña viva) y los tokens usados de vuelta en el Resumen.

Solo biblioteca estándar; no se abren puertos nuevos ni se tocan la
autenticación, el CSRF ni el aislamiento entre empresas.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from optimus.contrato import validar_contrato
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import (AplicacionWeb, _DISENOS_GRAFO, _JS_GRAFO,
                         _JS_TOKENS, _resumen, crear_servidor)
from tests.ayudantes import contrato_prueba

TOKEN = "token-w12"


def _montar():
    tmp = tempfile.TemporaryDirectory()
    est = Estado(":memory:")
    emp = est.empresa_activa_defecto()
    orq = Orquestador(est, Path(tmp.name) / "ev.jsonl")
    eid = orq.crear_encargo(validar_contrato(contrato_prueba()),
                            empresa_id=emp.id)
    app = AplicacionWeb(est, orq, token=TOKEN,
                        ruta_resultado=Path(tmp.name) / "r.json",
                        directorio_salida=tmp.name)
    return tmp, est, emp, orq, eid, app


class TestDisenosGrafoNuevos(unittest.TestCase):
    def test_doce_disenos_incluyen_los_nuevos(self):
        for d in ("matriz", "circuito", "radar", "telarana"):
            self.assertIn(d, _DISENOS_GRAFO)
        self.assertEqual(len(_DISENOS_GRAFO), 12)

    def test_js_tiene_las_ramas_de_los_nuevos_disenos(self):
        for marca in ("disenoMatriz", "OPC_TELARANA", "vivaDinamica",
                      '"radar"', '"circuito"', '"matriz"', '"telarana"'):
            self.assertIn(marca, _JS_GRAFO, marca)

    def test_telarana_reacciona_al_cursor(self):
        # La física viva rastrea el puntero para repeler nodos.
        self.assertIn("raton", _JS_GRAFO)
        self.assertIn("pointermove", _JS_GRAFO)

    def test_js_grafo_sin_innerhtml(self):
        self.assertNotIn("innerHTML", _JS_GRAFO)


class TestCssDisenosNuevos(unittest.TestCase):
    def setUp(self):
        self.tmp, self.est, self.emp, self.orq, self.eid, self.app = \
            _montar()
        self.srv = crear_servidor(self.app, puerto=0)
        self.puerto = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever,
                         daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.est.cerrar()
        self.tmp.cleanup()

    def _get(self, ruta):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", ruta, headers={"X-Optimus-Token": TOKEN})
        r = c.getresponse()
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r.status, cuerpo

    def test_css_y_barrido_y_reduce_motion(self):
        est, html = self._get("/activos")
        self.assertEqual(est, 200)
        for clase in (".diseno-matriz", ".diseno-circuito",
                      ".diseno-radar", ".diseno-telarana"):
            self.assertIn(clase, html, clase)
        self.assertIn("radar-barrido", html)
        self.assertIn("prefers-reduced-motion", html)


class TestTokensResumen(unittest.TestCase):
    def setUp(self):
        self.tmp, self.est, self.emp, self.orq, self.eid, self.app = \
            _montar()

    def tearDown(self):
        self.est.cerrar()
        self.tmp.cleanup()

    def _uso(self, **kw):
        base = dict(encargo_id=self.eid, nivel="eco", modelo="claude-haiku",
                    tokens_entrada=1000, tokens_cache=200,
                    tokens_salida=500, costo_usd=0.01)
        base.update(kw)
        self.est.registrar_uso_llm(**base)

    def test_kpis_exponen_tokens_y_desglose(self):
        self._uso(nivel="eco", modelo="claude-haiku",
                  tokens_entrada=1000, tokens_cache=200, tokens_salida=500,
                  costo_usd=0.01)
        self._uso(nivel="pro", modelo="claude-opus",
                  tokens_entrada=400, tokens_cache=0, tokens_salida=300,
                  costo_usd=0.02)
        k = self.app.kpis()
        self.assertEqual(k["tokens_entrada"], 1400)
        self.assertEqual(k["tokens_cache"], 200)
        self.assertEqual(k["tokens_salida"], 800)
        self.assertEqual(k["tokens_total"], 2400)
        self.assertEqual(k["llamadas_llm"], 2)
        niveles = {m["nivel"] for m in k["por_modelo"]}
        self.assertEqual(niveles, {"eco", "pro"})

    def test_resumen_muestra_tarjeta_de_tokens(self):
        self._uso()
        for lang in ("es", "en", "zh-CN", "pt-BR", "fr", "de"):
            html = _resumen(self.app, lang).decode("utf-8")
            self.assertIn('id="tok-resumen"', html)
            self.assertIn('data-tok="total"', html)
            self.assertIn("claude-haiku", html)

    def test_aviso_al_80_y_95_del_tope(self):
        self.est.fijar_presupuesto(self.eid, 1.0)
        # 0.85 USD = 85% del tope -> aviso (80%).
        self._uso(costo_usd=0.85)
        k = self.app.kpis()
        self.assertEqual(len(k["alertas_tope"]), 1)
        self.assertEqual(k["alertas_tope"][0]["nivel"], "aviso")
        # Subir a 96% -> crítico (95%).
        self._uso(costo_usd=0.11)
        k = self.app.kpis()
        self.assertEqual(k["alertas_tope"][0]["nivel"], "critico")
        html = _resumen(self.app, "es").decode("utf-8")
        self.assertIn("a-critico", html)

    def test_sin_fuga_de_token_ni_datos_de_otra_empresa(self):
        otra = self.est.crear_empresa("Otra SA") \
            if hasattr(self.est, "crear_empresa") else None
        self._uso()
        html = _resumen(self.app, "es").decode("utf-8")
        self.assertNotIn(self.app.token, html)
        if otra is not None:
            # El encargo con uso pertenece a la empresa activa; al cambiar
            # a otra empresa no debe verse ese consumo.
            self.app.fijar_empresa(otra.id)
            k = self.app.kpis()
            self.assertEqual(k["tokens_total"], 0)

    def test_api_estado_y_script_vivo(self):
        self.assertIn("/api/estado", _JS_TOKENS)
        self.assertIn("data-tok", _JS_TOKENS)
        self.assertNotIn("innerHTML", _JS_TOKENS)


if __name__ == "__main__":
    unittest.main()
