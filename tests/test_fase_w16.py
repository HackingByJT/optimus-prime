"""Fase W16: exportación SARIF 2.1.0 (idea de pentest-swarm, código propio)."""
from __future__ import annotations

import http.client
import json
import unittest

from optimus import sarif
from optimus.estado import Estado
from tests import test_fase9 as _f9


class TestSarifUnidad(unittest.TestCase):
    def _estado(self):
        est = Estado(":memory:")
        est.empresa_activa_defecto()
        enc = est.crear_encargo("Lab", {"objetivos": []})
        return est, enc.id

    def test_estructura_valida(self):
        est, eid = self._estado()
        est.registrar_hallazgo(eid, "SQLi", "critica", cwe="CWE-89",
                               host="app.lab.invalid", puerto=443)
        doc = sarif.generar_sarif(est, eid)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Optimus Prime")
        self.assertTrue(run["tool"]["driver"]["rules"])
        self.assertEqual(len(run["results"]), 1)
        # JSON serializable.
        self.assertTrue(json.loads(sarif.sarif_json(est, eid)))

    def test_nivel_y_security_severity_y_verificado(self):
        est, eid = self._estado()
        h = est.registrar_hallazgo(eid, "XSS", "alta", cwe="CWE-79",
                                   host="app.lab.invalid", puerto=80)
        est.marcar_verificado(h.id, "fuera_de_banda", "marcador en DOM")
        res = sarif.generar_sarif(est, eid)["runs"][0]["results"][0]
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["properties"]["security-severity"], "7.5")
        self.assertTrue(res["properties"]["verificado"])
        self.assertEqual(res["properties"]["metodo-verificacion"],
                         "fuera_de_banda")
        self.assertEqual(res["locations"][0]["logicalLocations"][0]["name"],
                         "app.lab.invalid:80")

    def test_niveles_por_severidad(self):
        est, eid = self._estado()
        for sev, nivel in (("critica", "error"), ("media", "warning"),
                           ("baja", "note"), ("informativa", "none")):
            est.registrar_hallazgo(eid, f"h-{sev}", sev, host="x.invalid")
        niveles = {r["message"]["text"].split()[0]: r["level"]
                   for r in sarif.generar_sarif(est, eid)["runs"][0]["results"]}
        # al menos un error, warning, note y none presentes
        self.assertEqual(set(niveles.values()),
                         {"error", "warning", "note", "none"})


class TestSarifWeb(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown

    def _get(self, ruta):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", ruta, headers={"X-Optimus-Token": _f9.TOKEN})
        r = c.getresponse()
        cuerpo = r.read()
        c.close()
        return r, cuerpo

    def test_descarga_sarif_por_ruta(self):
        r, cuerpo = self._get(f"/encargo/{self.encargo_id}/sarif")
        self.assertEqual(r.status, 200)
        self.assertIn("application/json", r.getheader("Content-Type"))
        self.assertIn("attachment", r.getheader("Content-Disposition") or "")
        doc = json.loads(cuerpo)
        self.assertEqual(doc["version"], "2.1.0")
        # los tres hallazgos sembrados por el setUp aparecen
        self.assertEqual(len(doc["runs"][0]["results"]), 3)

    def test_sarif_de_otra_empresa_404(self):
        otra = self.estado.crear_empresa("Otra")
        enc = self.estado.crear_encargo("x", {"objetivos": []},
                                        empresa_id=otra.id)
        # la empresa activa sigue siendo la de defecto; aislamiento
        r, _ = self._get(f"/encargo/{enc.id}/sarif")
        self.assertEqual(r.status, 404)


if __name__ == "__main__":
    unittest.main()
