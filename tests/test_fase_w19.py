"""Fase W19: PoC reproducible por hallazgo."""
from __future__ import annotations

import http.client
import subprocess
import unittest

from optimus import poc
from optimus.estado import Estado
from tests import test_fase9 as _f9


class TestPocUnidad(unittest.TestCase):
    def _hallazgo(self, **extra):
        base = {"id": 3, "titulo": "SQLi en búsqueda", "cwe": "CWE-89",
                "host": "app.lab.invalid", "puerto": 443,
                "severidad": "critica", "evidencia": "error SQL"}
        base.update(extra)
        return base

    def test_script_bash_valido_y_seguro(self):
        s = poc.generar_poc(self._hallazgo())
        self.assertTrue(s.startswith("#!/usr/bin/env bash"))
        self.assertIn("set -euo pipefail", s)
        self.assertIn("uso autorizado", s)
        self.assertIn("no realiza DoS", s)
        # sintaxis bash correcta
        r = subprocess.run(["bash", "-n", "/dev/stdin"], input=s,
                           text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_incluye_host_puerto_y_comando(self):
        s = poc.generar_poc(self._hallazgo())
        self.assertIn('HOST="app.lab.invalid"', s)
        self.assertIn('PUERTO="443"', s)
        self.assertIn("curl", s)

    def test_cvss_en_cabecera_si_hay(self):
        s = poc.generar_poc(self._hallazgo(
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        self.assertIn("CVSS", s)

    def test_nombre_archivo(self):
        self.assertEqual(poc.nombre_archivo_poc({"id": 9}),
                         "optimus-poc-hallazgo-9.sh")


class TestPocWeb(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown

    def _get(self, ruta):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", ruta, headers={"X-Optimus-Token": _f9.TOKEN})
        r = c.getresponse()
        cuerpo = r.read()
        c.close()
        return r, cuerpo

    def test_descarga_poc(self):
        r, cuerpo = self._get(f"/encargo/{self.encargo_id}/poc")
        self.assertEqual(r.status, 200)
        self.assertIn("shellscript", r.getheader("Content-Type"))
        self.assertIn("attachment", r.getheader("Content-Disposition") or "")
        self.assertTrue(cuerpo.startswith(b"#!/usr/bin/env bash"))

    def test_poc_de_otra_empresa_404(self):
        otra = self.estado.crear_empresa("Otra")
        enc = self.estado.crear_encargo("x", {"objetivos": []},
                                        empresa_id=otra.id)
        r, _ = self._get(f"/encargo/{enc.id}/poc")
        self.assertEqual(r.status, 404)

    def test_favicon_se_sirve_sin_token(self):
        # el navegador pide /favicon.ico por su cuenta, antes de la
        # cookie: debe responder 200 (sin 404 en consola) y sin token.
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("GET", "/favicon.ico")
        r = c.getresponse()
        cuerpo = r.read()
        c.close()
        self.assertEqual(r.status, 200)
        self.assertIn("image/svg+xml", r.getheader("Content-Type"))
        self.assertTrue(cuerpo.strip().startswith(b"<svg")
                        or b"<svg" in cuerpo[:200])


if __name__ == "__main__":
    unittest.main()
