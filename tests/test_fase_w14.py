"""Fase W14: CVSS v3.1 calculado (idea tomada de pentest-swarm, código propio).

Verifica la fórmula oficial contra vectores conocidos, la correspondencia
con las severidades de Optimus, y la integración en el hallazgo (auto y con
vector explícito), el informe y el panel.
"""
from __future__ import annotations

import unittest

from optimus import cvss
from optimus.contrato import validar_contrato
from optimus.estado import Estado
from optimus.especialistas import Reporte
from optimus.modelos import ClienteModelo
from optimus.orquestador import Orquestador


class TestCalculadoraCVSS(unittest.TestCase):
    def test_vectores_oficiales(self):
        casos = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "critical"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": (7.5, "high"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": (10.0, "critical"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "medium"),
            "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": (1.8, "low"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": (0.0, "none"),
        }
        for vector, (base, sev) in casos.items():
            p = cvss.puntuar(vector)
            self.assertEqual(p.base, base, vector)
            self.assertEqual(p.severidad, sev, vector)

    def test_severidad_optimus_y_sugerido(self):
        self.assertEqual(cvss.severidad_optimus(9.9), "critica")
        self.assertEqual(cvss.severidad_optimus(0.0), "informativa")
        for sev in ("critica", "alta", "media", "baja", "informativa"):
            v = cvss.vector_sugerido(sev)
            self.assertEqual(cvss.puntuar(v).severidad_optimus, sev, sev)

    def test_acepta_sin_prefijo_y_normaliza(self):
        p = cvss.puntuar("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertTrue(p.vector.startswith("CVSS:3.1/"))
        self.assertEqual(p.base, 9.8)

    def test_vectores_invalidos(self):
        for malo in ("", "CVSS:3.0/AV:N", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
                     "AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                     "AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
            with self.assertRaises(cvss.CVSSInvalido, msg=malo):
                cvss.puntuar(malo)


class TestCVSSEnHallazgo(unittest.TestCase):
    def _estado(self):
        est = Estado(":memory:")
        est.empresa_activa_defecto()
        enc = est.crear_encargo("x", {"objetivos": []})
        return est, enc.id

    def test_auto_por_severidad(self):
        est, eid = self._estado()
        h = est.registrar_hallazgo(eid, "SQLi", "critica", cwe="CWE-89")
        self.assertEqual(h.cvss_base, 9.8)
        self.assertTrue(h.cvss_vector.startswith("CVSS:3.1/"))
        # Persistido y legible.
        self.assertEqual(est.obtener_hallazgo(h.id).cvss_base, 9.8)

    def test_vector_explicito_ajusta_severidad(self):
        est, eid = self._estado()
        h = est.registrar_hallazgo(
            eid, "XSS leve", "alta",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N")
        self.assertEqual(h.severidad, "baja")
        self.assertLess(h.cvss_base, 4.0)

    def test_informe_cita_cvss(self):
        def transporte(url, payload, headers, timeout):
            return {"choices": [{"message": {"content": '{"acciones": []}'}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
        est = Estado(":memory:")
        est.empresa_activa_defecto()
        orq = Orquestador(est, cliente_modelo=ClienteModelo(
            transporte=transporte, reintentos=0, espera_s=0,
            entorno={"DEEPSEEK_API_KEY": "x"}))
        contrato = {
            "nombre": "lab", "autorizacion": {"referencia": "A",
            "otorgada_por": "C", "fecha": "2025-01-01"},
            "objetivos": [{"tipo": "dominio", "valor": "lab.invalid"}],
            "ventana": {"inicio": "2025-01-01T00:00:00+00:00",
                        "fin": "2030-01-01T00:00:00+00:00"},
            "acciones_permitidas": ["reconocimiento"],
            "acciones_prohibidas": ["dos"],
            "limites": {"max_peticiones_por_segundo": 1}}
        eid = orq.crear_encargo(validar_contrato(contrato))
        est.registrar_hallazgo(eid, "SQLi", "critica", cwe="CWE-89",
                               host="lab.invalid")
        informe = Reporte(orq).generar_informe(eid)
        self.assertIn("CVSS v3.1:", informe)
        self.assertIn("9.8", informe)


if __name__ == "__main__":
    unittest.main()
