# -*- coding: utf-8 -*-
"""Fase W22: comparar dos corridas de un mismo encargo."""

from __future__ import annotations

import http.client
import unittest

from optimus import comparar
from optimus.estado import Estado
from tests import test_fase9 as _f9


def _snap(clave, titulo, sev, estado, host, puerto, cwe, ver=False):
    return {"clave": clave, "titulo": titulo, "severidad": sev,
            "estado": estado, "host": host, "puerto": puerto, "cwe": cwe,
            "verificado": ver}


class TestCompararUnidad(unittest.TestCase):
    def setUp(self):
        self.est = Estado(":memory:")
        self.est.empresa_activa_defecto()
        self.eid = self.est.crear_encargo("Lab", {"objetivos": []}).id

    def tearDown(self):
        self.est.cerrar()

    def _corrida(self, snap):
        ev = self.est.registrar_evento(
            self.eid, "corrida_fin", "x",
            {"simulacion": True, "hallazgos": len(snap), "costo_usd": 0.0,
             "snapshot_hallazgos": snap})
        return ev.id

    def test_clave_por_contenido_no_por_id(self):
        a = _snap("", "SQLi", "critica", "abierto", "H", 443, "cwe-89")
        # clave recalculada ignora el campo 'clave' precalculado
        k1 = comparar.clave_hallazgo(
            {"titulo": "SQLi", "host": "H", "puerto": 443, "cwe": "cwe-89"})
        k2 = comparar.clave_hallazgo(
            {"titulo": " sqli ", "host": "h", "puerto": 443, "cwe": "CWE-89"})
        self.assertEqual(k1, k2)  # normaliza caja y espacios

    def test_diff_nuevos_corregidos_abiertos(self):
        a = [_snap("sqli|h|443|CWE-89", "SQLi", "critica", "confirmado",
                   "h", 443, "CWE-89"),
             _snap("xss|h|80|CWE-79", "XSS", "alta", "abierto",
                   "h", 80, "CWE-79")]
        ida = self._corrida(a)
        b = [_snap("sqli|h|443|CWE-89", "SQLi", "critica", "corregido",
                   "h", 443, "CWE-89"),
             _snap("xss|h|80|CWE-79", "XSS", "alta", "confirmado",
                   "h", 80, "CWE-79"),
             _snap("ssrf|h|80|CWE-918", "SSRF", "critica", "abierto",
                   "h", 80, "CWE-918")]
        idb = self._corrida(b)
        d = comparar.comparar_corridas(self.est, self.eid, ida, idb)
        self.assertEqual([h["titulo"] for h in d["nuevos"]], ["SSRF"])
        self.assertEqual([h["titulo"] for h in d["corregidos"]], ["SQLi"])
        self.assertEqual([h["titulo"] for h in d["aun_abiertos"]], ["XSS"])
        self.assertEqual(d["resumen"]["nuevos"], 1)
        self.assertEqual(d["resumen"]["corregidos"], 1)
        self.assertEqual(d["resumen"]["aun_abiertos"], 1)

    def test_corridas_de_lista_en_orden(self):
        self._corrida([])
        self._corrida([])
        corridas = comparar.corridas_de(self.est, self.eid)
        self.assertEqual([c["indice"] for c in corridas], [1, 2])
        self.assertTrue(all(c["tiene_snapshot"] for c in corridas))

    def test_corrida_inexistente_keyerror(self):
        ida = self._corrida([])
        with self.assertRaises(KeyError):
            comparar.comparar_corridas(self.est, self.eid, ida, 99999)

    def test_fallback_aproximado_sin_snapshot(self):
        # Evento corrida_fin antiguo sin snapshot: se reconstruye.
        self.est.registrar_hallazgo(
            self.eid, "Vieja", "media", host="h", puerto=1, cwe="CWE-1",
            estado="abierto")
        ev1 = self.est.registrar_evento(
            self.eid, "corrida_fin", "sin snap",
            {"simulacion": True, "hallazgos": 1, "costo_usd": 0.0})
        ev2 = self._corrida([_snap("vieja|h|1|CWE-1", "Vieja", "media",
                                   "abierto", "h", 1, "CWE-1"),
                             _snap("nueva|h|2|CWE-2", "Nueva", "alta",
                                   "abierto", "h", 2, "CWE-2")])
        d = comparar.comparar_corridas(self.est, self.eid, ev1.id, ev2)
        self.assertTrue(d["a"]["aproximada"])
        self.assertFalse(d["b"]["aproximada"])
        self.assertEqual([h["titulo"] for h in d["nuevos"]], ["Nueva"])


class TestCompararWeb(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown

    def _get(self, ruta):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", ruta, headers={"X-Optimus-Token": _f9.TOKEN})
        r = c.getresponse()
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r, cuerpo

    def _dos_corridas(self):
        from optimus.comparar import snapshot_hallazgos
        # Corrida A: los tres hallazgos sembrados, abiertos.
        snapA = snapshot_hallazgos(self.estado, self.encargo_id)
        a = self.estado.registrar_evento(
            self.encargo_id, "corrida_fin", "A",
            {"simulacion": True, "hallazgos": len(snapA), "costo_usd": 0.0,
             "snapshot_hallazgos": snapA})
        # Marca uno corregido y añade uno nuevo.
        h = self.estado.listar_hallazgos(self.encargo_id)[0]
        self.estado.actualizar_hallazgo(h.id, estado="corregido")
        self.estado.registrar_hallazgo(
            self.encargo_id, "Nueva vuln", "alta", host="10.77.0.1",
            puerto=3000, cwe="CWE-200", estado="abierto")
        snapB = snapshot_hallazgos(self.estado, self.encargo_id)
        b = self.estado.registrar_evento(
            self.encargo_id, "corrida_fin", "B",
            {"simulacion": True, "hallazgos": len(snapB), "costo_usd": 0.0,
             "snapshot_hallazgos": snapB})
        return a.id, b.id

    def test_tarjeta_comparar_en_detalle(self):
        self._dos_corridas()
        r, cuerpo = self._get(f"/encargo/{self.encargo_id}")
        self.assertEqual(r.status, 200)
        self.assertIn("Comparar corridas", cuerpo)
        self.assertIn('name="cmp_a"', cuerpo)
        self.assertIn('name="cmp_b"', cuerpo)
        self.assertIn("Nueva vuln", cuerpo)  # nuevo en B

    def test_seleccion_por_query(self):
        a, b = self._dos_corridas()
        r, cuerpo = self._get(
            f"/encargo/{self.encargo_id}?cmp_a={a}&cmp_b={b}")
        self.assertEqual(r.status, 200)
        # el selector B debe tener la corrida b seleccionada
        self.assertIn(f'value="{b}" selected', cuerpo)

    def test_sin_dos_corridas_muestra_aviso(self):
        r, cuerpo = self._get(f"/encargo/{self.encargo_id}")
        self.assertEqual(r.status, 200)
        self.assertIn("Comparar corridas", cuerpo)


if __name__ == "__main__":
    unittest.main()
