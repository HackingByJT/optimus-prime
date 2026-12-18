"""Informe Pulso Deportivo (encargo 21): deduplicar equivalentes,
«cómo se ataca/corrige» específico, sin diagnóstico Juice Shop
cuando no aplica y aviso de intensidad suave vs contrato intenso.
"""
import tempfile
import unittest
from pathlib import Path

from optimus.ataque import clave_canonica_hallazgo, forma_de_ataque
from optimus.defensa import paquete_defensa
from optimus.especialistas import Reporte, Web
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from tests.ayudantes import contrato_prueba

HOST = "pulsodeportivo.pp.ua"


def _contrato():
    return contrato_prueba(
        nombre="Pulso Deportivo · Website intenso",
        objetivos=[{"tipo": "dominio", "valor": HOST,
                    "puertos": [80, 443]}],
        limites={"max_peticiones_por_segundo": 10})


class TestInformePulso(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(":memory:")
        self.orquestador = Orquestador(
            self.estado, Path(self.tmp.name) / "evidencia.jsonl")
        self.encargo_id = self.orquestador.crear_encargo(_contrato())
        self.web = Web(self.orquestador)

    def tearDown(self):
        self.estado.cerrar()
        self.tmp.cleanup()

    def _hallazgo(self, titulo, severidad, cwe, evidencia):
        h = self.web.registrar_hallazgo(
            self.encargo_id, titulo, severidad, HOST, puerto=80,
            descripcion="desc", evidencia=evidencia, cwe=cwe)
        self.assertIsNotNone(h)

    def test_clave_canonica_equivalentes(self):
        self.assertEqual(
            clave_canonica_hallazgo(
                "Contenido servido por HTTP en claro sin "
                "redirección a HTTPS", HOST, 80),
            clave_canonica_hallazgo(
                "HTTP sin redirección a HTTPS "
                "(cabecera/configuración)", HOST, 80))
        self.assertEqual(
            clave_canonica_hallazgo(
                "Política CSP permite scripts inline "
                "('unsafe-inline')", HOST, 80),
            clave_canonica_hallazgo(
                "Falta Content-Security-Policy", HOST, 80))

    def test_forma_especifica_no_redirect_ni_ftp(self):
        casos = {
            "Contenido servido por HTTP en claro sin redirección "
            "a HTTPS": ("http_claro", "301"),
            "Política CSP permite scripts inline ('unsafe-inline')":
                ("csp", "nonce"),
            "Falta X-Content-Type-Options": ("nosniff", "nosniff"),
            "Falta protección anti-clickjacking":
                ("clickjacking", "frame-ancestors"),
            "Correo electrónico personal expuesto en security.txt":
                ("security_txt", "security@"),
        }
        for titulo, (clase, marca) in casos.items():
            forma = forma_de_ataque({
                "titulo": titulo, "host": HOST, "puerto": 80,
                "evidencia": f"http://{HOST}:80/v17/pulso-v17.css"})
            self.assertEqual(forma["clase"], clase, titulo)
            self.assertNotIn("/redirect?to=", forma["comando"])
            self.assertNotIn("/ftp", forma["comando"])
            self.assertIn(marca, " ".join(forma["como_se_corrige"]))
            defensa = paquete_defensa(
                {"titulo": titulo, "severidad": "media",
                 "cwe": "CWE-319"})
            self.assertEqual(defensa["clase"], clase, titulo)
            self.assertNotIn("redirect?to=http",
                             defensa["regla_deteccion"])

    def test_informe_agrupa_y_avisa_sin_diagnostico_juice(self):
        self._hallazgo(
            "Contenido servido por HTTP en claro sin redirección "
            "a HTTPS", "media", "CWE-319",
            f"curl http://{HOST}/ -> 200 sin Location")
        self._hallazgo(
            "HTTP sin redirección a HTTPS "
            "(cabecera/configuración)", "baja", "CWE-319",
            f"HTTP 200 http://{HOST}:80/")
        self._hallazgo(
            "Política CSP permite scripts inline ('unsafe-inline')",
            "media", "CWE-79", "script-src 'self' 'unsafe-inline'")
        self._hallazgo(
            "Falta Content-Security-Policy", "baja", "CWE-693",
            f"http://{HOST}:80/v17/pulso-v17.css")
        self.orquestador.registrar_evento(
            self.encargo_id, "cobertura_web", "cobertura", {
                "modo": "real", "intensidad": "suave",
                "ritmo_contrato": 10, "urls_visitadas": 12,
                "urls_descubiertas": 12, "formularios": 0,
                "parametros": 1, "sondas_superficie": 2,
                "acciones_ejecutadas": 14, "acciones_simuladas": 0,
                "juice_shop_detectado": False,
                "post_explotacion_permitida": True,
                "aviso_intensidad": (
                    "La corrida fue en intensidad suave aunque el "
                    "contrato permite explotación y "
                    "post-explotación a 10/s: elige intensidad "
                    "Intenso para el perfil completo.")})
        self.orquestador.registrar_evento(
            self.encargo_id, "diagnostico_sondas", "diag", {
                "sondas": [{"clase": "ssrf", "sonda": "resumen"}],
                "cadena": {}})
        informe = Reporte(self.orquestador).generar_informe(
            self.encargo_id)
        # 4 registrados -> 2 agrupados (HTTP y CSP), media 2.
        self.assertIn("media 2 (equivalentes agrupados)", informe)
        self.assertEqual(informe.count("### [media]"), 2)
        self.assertIn("Hallazgo equivalente agrupado", informe)
        self.assertNotIn("/redirect?to=", informe)
        self.assertNotIn("Diagnóstico de sondas NoSQL/SSRF", informe)
        self.assertIn("**Aviso:** La corrida fue en intensidad "
                      "suave", informe)
        self.assertIn("elige intensidad Intenso", informe)


if __name__ == "__main__":
    unittest.main()
