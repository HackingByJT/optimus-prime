"""Fase W27: inteligencia CVE/KEV (correlación local, sin red)."""

import unittest

from optimus import cve_kev as K
from optimus.estado import Estado
from tests.ayudantes import contrato_prueba


class CorrelacionTexto(unittest.TestCase):
    def test_apache_vulnerable_es_kev(self):
        hits = K.correlacionar_texto("Apache httpd 2.4.49")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["id"], "CVE-2021-41773")
        self.assertTrue(hits[0]["kev"])
        self.assertEqual(hits[0]["severidad"], "critica")

    def test_version_parcheada_sin_coincidencia(self):
        self.assertEqual(K.correlacionar_texto("nginx 1.18.0"), [])
        self.assertEqual(K.correlacionar_texto("OpenSSH 8.9p1"), [])

    def test_servicio_por_protocolo(self):
        self.assertEqual(
            K.correlacionar_texto("microsoft-ds")[0]["id"], "CVE-2017-0144")
        self.assertEqual(
            K.correlacionar_texto("ms-wbt-server")[0]["id"], "CVE-2019-0708")

    def test_texto_vacio(self):
        self.assertEqual(K.correlacionar_texto(""), [])
        self.assertEqual(K.correlacionar_texto("   "), [])

    def test_severidad_de(self):
        self.assertEqual(K.severidad_de(9.8), "critica")
        self.assertEqual(K.severidad_de(7.5), "alta")
        self.assertEqual(K.severidad_de(5.0), "media")
        self.assertEqual(K.severidad_de(2.0), "baja")
        self.assertEqual(K.severidad_de(0.0), "informativa")

    def test_catalogo_consistente(self):
        ids = [e["id"] for e in K.CATALOGO]
        self.assertEqual(len(ids), len(set(ids)), "CVE duplicada en catálogo")
        for e in K.CATALOGO:
            self.assertTrue(e["tokens"], f"{e['id']} sin tokens")
            self.assertEqual([tok for tok in e["tokens"] if tok != tok.lower()],
                             [], f"{e['id']} tokens no en minúsculas")
            self.assertGreaterEqual(e["cvss"], 0.0)
            self.assertLessEqual(e["cvss"], 10.0)


class CorrelacionEncargo(unittest.TestCase):
    def setUp(self):
        self.st = Estado(":memory:")
        emp = self.st.crear_empresa("ACME")
        self.enc = self.st.crear_encargo(
            "Lab", contrato_prueba(), empresa_id=emp.id)

    def tearDown(self):
        self.st._db.close()

    def _objetivo(self, servicios):
        self.st.registrar_objetivo(
            self.enc.id, "ip", "10.0.0.5",
            puertos=[int(p) for p in servicios], servicios=servicios)

    def test_correlacion_ordena_kev_primero(self):
        self._objetivo({
            "80": {"protocolo": "tcp", "servicio": "http",
                   "version": "Apache httpd 2.4.49"},
            "21": {"protocolo": "tcp", "servicio": "ftp",
                   "version": "vsftpd 2.3.4"},
            "22": {"protocolo": "tcp", "servicio": "ssh",
                   "version": "OpenSSH 8.9p1"},
        })
        intel = K.correlacionar_encargo(self.st, self.enc.id)
        self.assertEqual(intel["total"], 2)
        self.assertEqual(intel["kev"], 1)
        # KEV (Apache) va antes que no-KEV (vsftpd), ambas críticas.
        self.assertEqual(intel["coincidencias"][0]["id"], "CVE-2021-41773")
        self.assertTrue(intel["coincidencias"][0]["kev"])
        self.assertEqual(intel["coincidencias"][1]["id"], "CVE-2011-2523")
        self.assertEqual(intel["fecha_corte"], K.FECHA_CORTE)

    def test_sin_servicios_sin_coincidencias(self):
        self._objetivo({"8080": {"protocolo": "tcp", "servicio": "http",
                                 "version": "nginx 1.25.3"}})
        intel = K.correlacionar_encargo(self.st, self.enc.id)
        self.assertEqual(intel["total"], 0)
        self.assertEqual(intel["coincidencias"], [])

    def test_puerto_y_host_en_coincidencia(self):
        self._objetivo({"445": {"protocolo": "tcp",
                                "servicio": "microsoft-ds", "version": ""}})
        c = K.correlacionar_encargo(self.st, self.enc.id)["coincidencias"][0]
        self.assertEqual(c["host"], "10.0.0.5")
        self.assertEqual(c["puerto"], "445")
        self.assertEqual(c["id"], "CVE-2017-0144")


if __name__ == "__main__":
    unittest.main()
