"""Fase 10.4: cierre de sesión de laboratorio.

Corrida 14 (índice 83.2): NoSQL sin resolver el _id de la reseña
propia y SSRF sin marcador con Location /profile. Causas: imageUrl
urlencoded no llega a la ruta multipart de multer, las lecturas
repetidas se deduplicaban por argv idéntico y la reseña se buscaba
sin marcador único de corrida.
"""

import unittest

from optimus.cadena import (acciones_autenticadas,
                            extraer_id_resena_lab)
from optimus.detectores import diagnostico_sondas
from optimus.ejecutor_sandbox import ArgvRechazado, validar_argv

BASE = "http://10.77.0.1:3000"
TOKEN = "aaa.bbb.ccc"


class TestMultipart(unittest.TestCase):
    def test_cadena_multipart_y_lecturas_distintas(self):
        acciones = acciones_autenticadas(
            BASE, TOKEN, usuario_id=42,
            marcador_unico="optimus-corrida-15-1")
        ssrf = [a for a in acciones if "/profile/image/url" in a[-1]]
        self.assertTrue(ssrf)
        for argv in ssrf:
            self.assertIn("-F", argv)
            self.assertEqual(validar_argv(argv).host, "10.77.0.1")
        lecturas = [tuple(a) for a in acciones
                    if "/uploads/42.jpg" in a[-1]]
        self.assertEqual(len(lecturas), 3)
        self.assertEqual(len(set(lecturas)), 3)

    def test_validador_multipart_solo_loopback(self):
        malo = ["curl", "-s", "-i", "-X", "POST", "-F",
                "imageUrl=http://169.254.169.254/latest/meta-data/",
                f"{BASE}/profile/image/url"]
        with self.assertRaises(ArgvRechazado):
            validar_argv(malo)

    def test_diagnostico_reconoce_multipart(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        lote = [{"argv": a, "salida": "HTTP/1.1 302 Found\n"
                 "Location: /profile\n\n", "estado": "ejecutado"}
                for a in acciones if "/profile/image/url" in a[-1]]
        sondas = {e["sonda"] for e in diagnostico_sondas(lote)}
        self.assertIn("descarga-interna", sondas)
        self.assertIn("control-inexistente", sondas)


class TestResenaPropia(unittest.TestCase):
    def test_marcador_unico_gana_a_corrida_anterior(self):
        salida = ('HTTP/1.1 200 OK\n\n{"data":['
                  '{"_id":"vieja","author":'
                  '"optimus-lab-fase10@example.invalid",'
                  '"message":"optimus-xss-7f3a"},'
                  '{"_id":"nueva","author":"otro@example.invalid",'
                  '"message":"optimus-corrida-15-1"}]}')
        self.assertEqual(
            extraer_id_resena_lab(salida, "optimus-corrida-15-1"),
            "nueva")

    def test_truncado_id_antes_del_marcador(self):
        salida = ('HTTP/1.1 200 OK\n\n{"data":[{"_id":"abc123",'
                  '"message":"optimus-corrida-15-1 sin cerrar')
        self.assertEqual(
            extraer_id_resena_lab(salida, "optimus-corrida-15-1"),
            "abc123")

    def test_sin_marcador_ni_autor_no_devuelve_ajena(self):
        salida = ('HTTP/1.1 200 OK\n\n{"data":[{"_id":"ajena",'
                  '"author":"vecino@example.invalid",'
                  '"message":"hola"}]}')
        self.assertIsNone(
            extraer_id_resena_lab(salida, "optimus-corrida-15-1"))


if __name__ == "__main__":
    unittest.main()
