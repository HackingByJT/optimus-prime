"""Fase 10.5: validador NoSQL y diagnóstico de denegación.

Corrida 15 (índice 88.7, 38 hallazgos, cobertura 91.7 %): SSRF entró,
pero el operador $regex anclado a la reseña propia fue denegado por
el validador y el resumen decía que no se resolvió el _id.
"""

import json
import unittest

from optimus.cadena import acciones_nosql_operador
from optimus.detectores import diagnostico_sondas
from optimus.ejecutor_sandbox import ArgvRechazado, validar_argv

BASE = "http://10.77.0.1:3000"
TOKEN = "token-laboratorio"


def _curl_cuerpo(cuerpo):
    return ["curl", "-s", "-i", "-X", "PATCH",
            "-H", "Content-Type: application/json",
            "-d", cuerpo, f"{BASE}/rest/products/reviews"]


class TestValidadorNosql(unittest.TestCase):
    def test_operador_resena_propia_pasa(self):
        acciones = acciones_nosql_operador(BASE, TOKEN, "abc123")
        for argv in acciones:
            self.assertEqual(validar_argv(argv).host, "10.77.0.1")
        self.assertIn("$regex", acciones[1][-2])

    def test_ne_login_acotado_pasa(self):
        cuerpo = json.dumps({"email": {"$ne": None},
                             "password": {"$ne": None}})
        self.assertEqual(validar_argv(_curl_cuerpo(cuerpo)).host,
                         "10.77.0.1")

    def test_shell_en_cuerpo_rechazado(self):
        for cuerpo in (
                '{"id":{"$regex":"^abc$"},"x":"$(id)"}',
                '{"id":{"$regex":"^abc$"},"x":"`id`"}',
                '{"id":{"$regex":"^abc$"};id}',
                '{"id":{"$regex":"^abc$"},"x":"a|b"}',
                '{"id":{"$regex":"^abc$"},"x":"a>b"}',
                '{"id":{"$regex":"^abc$"},"x":"a\nb"}'):
            with self.subTest(cuerpo=cuerpo):
                with self.assertRaises(ArgvRechazado):
                    validar_argv(_curl_cuerpo(cuerpo))

    def test_operador_no_acotado_rechazado(self):
        for cuerpo in (
                '{"id":{"$regex":".*"}}',
                '{"id":{"$where":"sleep(1000)"}}',
                '{"id":"$regex"}',
                'id[$regex]=.*'):
            with self.subTest(cuerpo=cuerpo):
                with self.assertRaises(ArgvRechazado):
                    validar_argv(_curl_cuerpo(cuerpo))

    def test_dolar_fuera_del_cuerpo_rechazado(self):
        argv = ["curl", "-s", f"{BASE}/rest/products/search?q=$ne"]
        with self.assertRaises(ArgvRechazado):
            validar_argv(argv)


class TestDiagnosticoDenegacion(unittest.TestCase):
    def test_motivo_refleja_denegacion_real(self):
        operador = acciones_nosql_operador(BASE, TOKEN, "abc123")[1]
        entradas = diagnostico_sondas([{
            "argv": operador, "salida": "", "estado": "denegado",
            "motivo": "metacarácter de shell no permitido en argv"}])
        resumen = [e for e in entradas
                   if e["clase"] == "inyeccion-nosql"
                   and e["sonda"] == "resumen"][0]
        self.assertIn("denegada antes de ejecutar",
                      resumen["motivo_no_disparo"])
        self.assertIn("metacarácter de shell",
                      resumen["motivo_no_disparo"])
        self.assertNotIn("no se resolvió el _id",
                         resumen["motivo_no_disparo"])


if __name__ == "__main__":
    unittest.main()
