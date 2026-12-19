"""Fase W17: vertical API — BOLA/IDOR y BFLA diferenciales.

Idea de pentest-swarm, código propio. El detector confirma por
diferencial (objeto ajeno con datos vs. control inexistente; función
de administración con token de usuario normal) y marca VERIFICADO.
"""
from __future__ import annotations

import unittest

from optimus import cadena
from optimus.detectores import detectar_lote


def _resultado(argv, cuerpo, estado=200):
    salida = (f"HTTP/1.1 {estado} OK\r\n"
              "Content-Type: application/json\r\n\r\n" + cuerpo)
    return {"estado": "ejecutado", "argv": argv, "salida": salida,
            "codigo": 0}


BASE = "http://10.77.0.1:3000"


class TestAccionesAutorizacion(unittest.TestCase):
    def test_genera_sondas_marcadas(self):
        acciones = cadena.acciones_autorizacion(BASE, "tok", 1)
        marcas = [a[a.index("-H") + 1] for a in acciones if "-H" in a
                  and a[a.index("-H") + 1].startswith("X-Optimus-Probe")]
        # bola ajeno + bola control + al menos una función bfla
        self.assertTrue(any("bola-ajeno" in m for m in marcas))
        self.assertTrue(any("bola-control" in m for m in marcas))
        self.assertTrue(any("bfla-funcion" in m for m in marcas))
        # todo lleva el token propio (auth)
        self.assertTrue(all("Authorization: Bearer tok" in a
                            for a in acciones))

    def test_sin_usuario_id_solo_bfla(self):
        acciones = cadena.acciones_autorizacion(BASE, "tok", None)
        juntas = " ".join(" ".join(a) for a in acciones)
        self.assertIn("bfla-funcion", juntas)
        self.assertNotIn("bola-ajeno", juntas)


class TestDetectorAutorizacion(unittest.TestCase):
    def _probes(self, *, ajeno, ajeno_cuerpo, control, control_cuerpo,
                bfla, bfla_cuerpo):
        auth = ["-H", "Authorization: Bearer tok"]
        return [
            _resultado(["curl", "-H", "X-Optimus-Probe: bola-ajeno",
                        *auth, f"{BASE}/rest/basket/2"],
                       ajeno_cuerpo, ajeno),
            _resultado(["curl", "-H", "X-Optimus-Probe: bola-control",
                        *auth, f"{BASE}/rest/basket/9000001"],
                       control_cuerpo, control),
            _resultado(["curl", "-H", "X-Optimus-Probe: bfla-funcion",
                        *auth, f"{BASE}/api/Users"],
                       bfla_cuerpo, bfla),
        ]

    def test_bola_y_bfla_confirmados_y_verificados(self):
        res = self._probes(
            ajeno=200, ajeno_cuerpo='{"products":[{"id":1}],"coupon":null}',
            control=404, control_cuerpo='{"error":"not found"}',
            bfla=200, bfla_cuerpo='[{"email":"a@b.invalid","role":"admin"}]')
        hallazgos = detectar_lote(res, "10.77.0.1", 3000)
        titulos = [h["titulo"] for h in hallazgos]
        bola = [h for h in hallazgos if h["cwe"] == "CWE-639"]
        bfla = [h for h in hallazgos if h["cwe"] == "CWE-285"]
        self.assertTrue(bola, titulos)
        self.assertTrue(bfla, titulos)
        self.assertEqual(bola[0]["verificacion"]["metodo"], "diferencial")
        self.assertEqual(bfla[0]["verificacion"]["metodo"], "diferencial")

    def test_bola_no_dispara_si_control_tambien_responde(self):
        # Si el control inexistente también devuelve datos, no hay
        # diferencial → no es BOLA.
        res = self._probes(
            ajeno=200, ajeno_cuerpo='{"products":[{"id":1}]}',
            control=200, control_cuerpo='{"products":[{"id":9}]}',
            bfla=401, bfla_cuerpo='{"error":"unauthorized"}')
        hallazgos = detectar_lote(res, "10.77.0.1", 3000)
        self.assertFalse([h for h in hallazgos if h["cwe"] == "CWE-639"])
        self.assertFalse([h for h in hallazgos if h["cwe"] == "CWE-285"])

    def test_bfla_no_dispara_si_funcion_niega(self):
        res = self._probes(
            ajeno=404, ajeno_cuerpo='{"error":"not found"}',
            control=404, control_cuerpo='{"error":"not found"}',
            bfla=403, bfla_cuerpo='{"error":"forbidden"}')
        hallazgos = detectar_lote(res, "10.77.0.1", 3000)
        self.assertFalse([h for h in hallazgos if h["cwe"] == "CWE-285"])


if __name__ == "__main__":
    unittest.main()
