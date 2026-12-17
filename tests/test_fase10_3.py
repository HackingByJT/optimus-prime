"""Pruebas Fase 10.3: cierre real NoSQL/SSRF (sin red).

Fixtures de la corrida 13: track-order control/inyección 1 y 1
(placeholder {orderId:id} + saneado en contenedor), SSRF 302 sin
marcador porque imageUrl viajaba en JSON y la ruta lo lee como
formulario. La prueba NoSQL que diferencia: operador $regex anclado
a la reseña propia frente a control escalar.
"""

from __future__ import annotations

import json
import unittest

from optimus.cadena import (EMAIL_LAB, acciones_autenticadas,
                            acciones_nosql_operador,
                            acciones_sin_sesion,
                            extraer_id_resena_lab)
from optimus.detectores import detectar_lote, diagnostico_sondas
from optimus.ejecutor_sandbox import ArgvRechazado, validar_argv

HOST, PUERTO = "10.77.0.1", 3000
BASE = f"http://{HOST}:{PUERTO}"
TOKEN = "token-laboratorio-no-real"


def _r(argv, salida):
    return {"argv": argv, "estado": "ejecutado", "codigo": 0,
            "salida": salida, "truncada": False}


def _titulos(hallazgos):
    return [h["titulo"] for h in hallazgos]


class TestNoSQLOperadorPropio(unittest.TestCase):
    def test_extraer_id_solo_resena_propia(self):
        listado = ('HTTP/1.1 200 OK\n\n{"status":"success","data":['
                   '{"_id":"ajena1","message":"hola",'
                   '"author":"otra@example.invalid"},'
                   '{"_id":"propia2","message":"<optimus-xss-7f3a>",'
                   f'"author":"{EMAIL_LAB}"}}]}}')
        self.assertEqual(extraer_id_resena_lab(listado), "propia2")
        self.assertIsNone(extraer_id_resena_lab(
            '{"data":[{"_id":"ajena1","author":"x@y.z"}]}'))

    def test_operador_anclado_diferencial_dispara(self):
        control, operador = acciones_nosql_operador(
            BASE, TOKEN, "propia2")
        self.assertIn("$regex", " ".join(operador))
        self.assertIn("^propia2$", " ".join(operador))
        lote = [
            _r(control, 'HTTP/1.1 200 OK\n\n{"status":"success",'
                        '"data":{"n":0,"modified":0}}'),
            _r(operador, 'HTTP/1.1 200 OK\n\n{"status":"success",'
                         '"data":{"n":1,"modified":1}}'),
        ]
        hallazgos = detectar_lote(lote, HOST, PUERTO)
        nosql = [h for h in hallazgos if h["clase"] == "inyeccion-nosql"]
        self.assertEqual(len(nosql), 1)
        self.assertIn("operador anclado: 1", nosql[0]["evidencia"])

    def test_operador_sin_diferencial_no_dispara(self):
        control, operador = acciones_nosql_operador(
            BASE, TOKEN, "propia2")
        for salida_op in ('{"data":{"n":0,"modified":0}}',
                          '{"status":"error","message":"bad type"}'):
            lote = [
                _r(control, 'HTTP/1.1 200 OK\n\n{"data":{"n":0}}'),
                _r(operador, f"HTTP/1.1 200 OK\n\n{salida_op}"),
            ]
            self.assertFalse(any(
                "operadores en reseñas" in t
                for t in _titulos(detectar_lote(lote, HOST, PUERTO))))

    def test_track_placeholder_corrida13_no_inventa(self):
        acciones = acciones_sin_sesion(BASE)
        control = [a for a in acciones
                   if "track-order/optimus" in a[-1]][0]
        inyeccion = [a for a in acciones
                     if "track-order/%27" in a[-1]][0]
        lote = [
            _r(control, 'HTTP/1.1 200 OK\n\n{"status":"success",'
                        '"data":[{"orderId":'
                        '"optimus-inexistente-7f3a"}]}'),
            _r(inyeccion, 'HTTP/1.1 200 OK\n\n{"status":"success",'
                          '"data":[{"orderId":"true"}]}'),
        ]
        self.assertFalse(any("track-order" in t for t in _titulos(
            detectar_lote(lote, HOST, PUERTO))))
        diag = diagnostico_sondas(lote)
        conteos = [d.get("conteo_pedidos") for d in diag
                   if d["sonda"] in ("control-inexistente",
                                     "inyeccion-booleana")]
        self.assertEqual(conteos, [0, 0])

    def test_resenas_lectura_diferencial(self):
        acciones = acciones_sin_sesion(BASE)
        control = [a for a in acciones
                   if a[-1].endswith("/999999/reviews")][0]
        inyeccion = [a for a in acciones
                     if "999999%7C%7Ctrue" in a[-1]][0]
        lote = [
            _r(control, 'HTTP/1.1 200 OK\n\n{"data":[]}'),
            _r(inyeccion, 'HTTP/1.1 200 OK\n\n{"data":'
                          '[{"_id":"a"},{"_id":"b"}]}'),
        ]
        self.assertTrue(any("NoSQL en reseñas" in t for t in _titulos(
            detectar_lote(lote, HOST, PUERTO))))


class TestSSRFFormulario(unittest.TestCase):
    def test_cadena_envia_imageurl_como_formulario(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        ssrf = [a for a in acciones if "/profile/image/url" in a[-1]]
        self.assertTrue(ssrf)
        for argv in ssrf:
            self.assertIn("-F", argv)  # multipart Fase 10.4
            self.assertTrue(any(x.startswith("imageUrl=http://"
                                             "localhost:3000/")
                                for x in argv))
            self.assertNotIn("application/json", " ".join(argv))

    def test_validador_formulario_solo_loopback(self):
        bueno = ["curl", "-s", "-i", "-X", "POST",
                 "--data-urlencode",
                 "imageUrl=http://localhost:3000/robots.txt",
                 f"{BASE}/profile/image/url"]
        self.assertEqual(validar_argv(bueno).host, HOST)
        malo = ["curl", "-s", "-i", "-X", "POST",
                "--data-urlencode",
                "imageUrl=http://169.254.169.254/latest/meta-data/",
                f"{BASE}/profile/image/url"]
        with self.assertRaises(ArgvRechazado):
            validar_argv(malo)

    def test_diferencial_formulario_con_marcador(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        subidas = [a for a in acciones if "/uploads/42.jpg" in a[-1]]
        lote = [
            _r(subidas[0], "HTTP/1.1 200 OK\n\n<!doctype html>"),
            _r(subidas[1], 'HTTP/1.1 200 OK\n\n{"version":"17.1.1"}'),
        ]
        self.assertTrue(any(h["clase"] == "ssrf" for h in
                            detectar_lote(lote, HOST, PUERTO)))


class TestDiagnosticoAmpliado(unittest.TestCase):
    def test_location_redactado_y_motivos(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        descarga = [a for a in acciones
                    if "/profile/image/url" in a[-1]][0]
        lote = [_r(descarga,
                   "HTTP/1.1 302 Found\nLocation: /profile?"
                   "token=secreto\n\n")]
        diag = diagnostico_sondas(lote)
        texto = json.dumps(diag)
        self.assertIn('"location": "/profile"', texto)
        self.assertNotIn("secreto", texto)
        motivos = " ".join(d.get("motivo_no_disparo") or ""
                           for d in diag)
        self.assertIn("sin marcador interno", motivos)
        self.assertIn("reseña propia", motivos)

    def test_sin_motivo_si_operador_dispara(self):
        control, operador = acciones_nosql_operador(
            BASE, TOKEN, "propia2")
        lote = [
            _r(control, 'HTTP/1.1 200 OK\n\n{"data":{"n":0}}'),
            _r(operador, 'HTTP/1.1 200 OK\n\n{"data":{"n":1}}'),
        ]
        diag = diagnostico_sondas(lote)
        self.assertFalse(any(
            d["clase"] == "inyeccion-nosql"
            and d["sonda"] == "resumen" for d in diag))
        modificados = [d.get("modificados") for d in diag
                       if d["sonda"].startswith("operador-")]
        self.assertEqual(modificados, [0, 1])


if __name__ == "__main__":
    unittest.main()
