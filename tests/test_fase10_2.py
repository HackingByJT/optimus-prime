"""Pruebas Fase 10.2: diagnóstico NoSQL/SSRF corrida 12 (sin red).

Fixtures realistas: JWT Juice Shop con id anidado en data.id y
registro de cuenta existente sin id; variantes track-order donde la
segunda devuelve cero; control [null]; JSON truncado; SPA fallback.
"""

from __future__ import annotations

import base64
import json
import unittest

from optimus.cadena import (acciones_autenticadas, acciones_sin_sesion,
                            extraer_id_usuario)
from optimus.detectores import detectar_lote, diagnostico_sondas

HOST, PUERTO = "10.77.0.1", 3000
BASE = f"http://{HOST}:{PUERTO}"


def _jwt(payload):
    def b64(datos):
        return base64.urlsafe_b64encode(
            json.dumps(datos).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'RS256'})}.{b64(payload)}.firma"


TOKEN = _jwt({"data": {"id": 42, "email": "lab@example.invalid"},
              "iat": 1})


def _r(argv, salida, estado="ejecutado"):
    return {"argv": argv, "estado": estado, "codigo": 0,
            "salida": salida, "truncada": "truncada" in salida}


def _titulos(hallazgos):
    return [h["titulo"] for h in hallazgos]


class TestIdAnidado(unittest.TestCase):
    def test_jwt_data_id_y_registro_existente(self):
        error = ('HTTP/1.1 400 Bad Request\n\n{"status":"error",'
                 '"message":"Email must be unique"}')
        self.assertEqual(extraer_id_usuario(error, TOKEN), 42)

    def test_cadena_con_id_leee_imagen(self):
        uid = extraer_id_usuario("", TOKEN)
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=uid)
        self.assertTrue(any("/uploads/42.jpg" in a[-1]
                            for a in acciones))
        self.assertTrue(any("imageUrl" in " ".join(a)
                            for a in acciones))


class TestNoSQLVariantes(unittest.TestCase):
    def _acciones(self):
        acciones = acciones_sin_sesion(BASE)
        control = [a for a in acciones if "inexistente" in a[-1]][0]
        inyecciones = [a for a in acciones
                       if "track-order/%27" in a[-1]]
        return control, inyecciones

    def test_segunda_variante_cero_no_borra_primera(self):
        control, inyecciones = self._acciones()
        pedidos = ",".join(json.dumps(
            {"orderId": f"p-{i}", "email": "x@y.z", "totalPrice": 1})
            for i in range(200))
        truncado = ('{"status":"success","data":[' + pedidos)[:8000] \
            + "\n[... salida truncada ...]"
        resultados = [
            _r(control, 'HTTP/1.1 200 OK\n\n{"status":"success",'
                        '"data":[null]}'),
            _r(inyecciones[0], f"HTTP/1.1 200 OK\n\n{truncado}"),
            _r(inyecciones[1], 'HTTP/1.1 200 OK\n\n{"status":'
                               '"success","data":[]}'),
        ]
        hallazgos = detectar_lote(resultados, HOST, PUERTO)
        self.assertTrue(any("NoSQL en track-order" in t
                            for t in _titulos(hallazgos)))
        diag = diagnostico_sondas(resultados)
        conteos = [d.get("conteo_pedidos") for d in diag
                   if d["clase"] == "inyeccion-nosql"]
        self.assertIn(0, conteos)
        self.assertTrue(any(c and c > 10 for c in conteos))
        self.assertNotIn("x@y.z", json.dumps(diag))

    def test_sin_diferencial_no_dispara(self):
        control, inyecciones = self._acciones()
        vacio = 'HTTP/1.1 200 OK\n\n{"status":"success","data":[]}'
        hallazgos = detectar_lote(
            [_r(control, vacio), _r(inyecciones[0], vacio)],
            HOST, PUERTO)
        self.assertFalse(any("track-order" in t
                             for t in _titulos(hallazgos)))


class TestSSRFDiagnostico(unittest.TestCase):
    def test_diferencial_y_diagnostico(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        posts = [a for a in acciones if "/profile/image/url" in a[-1]]
        lecturas = [a for a in acciones if "/uploads/42.jpg" in a[-1]]
        spa = ("HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
               "<!doctype html><title>Juice Shop</title>")
        resultados = [
            _r(posts[0], 'HTTP/1.1 200 OK\n\n{"status":"success"}'),
            _r(lecturas[0], spa),
            _r(posts[1], 'HTTP/1.1 200 OK\n\n{"status":"success"}'),
            _r(lecturas[1],
               'HTTP/1.1 200 OK\n\n{"version":"17.1.1"}'),
        ]
        hallazgos = detectar_lote(resultados, HOST, PUERTO)
        self.assertTrue(any(h["clase"] == "ssrf" for h in hallazgos))
        diag = diagnostico_sondas(resultados)
        self.assertTrue(any(d["sonda"] == "descarga-interna"
                            and d["autenticada"] for d in diag))
        self.assertTrue(any(d.get("marcador_interno") for d in diag))
        self.assertNotIn(TOKEN, json.dumps(diag))

    def test_sin_cadena_diagnostico_dice_corte(self):
        diag = diagnostico_sondas([])
        motivos = " ".join(str(d.get("motivo")) for d in diag)
        self.assertIn("sin sonda SSRF autenticada", motivos)
        self.assertIn("sin lectura de imagen", motivos)

    def test_spa_en_todo_no_dispara(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        lecturas = [a for a in acciones if "/uploads/42.jpg" in a[-1]]
        spa = "HTTP/1.1 200 OK\n\n<!doctype html><title>Juice Shop"
        hallazgos = detectar_lote(
            [_r(lecturas[0], spa), _r(lecturas[1], spa)], HOST, PUERTO)
        self.assertFalse(any(h["clase"] == "ssrf" for h in hallazgos))


if __name__ == "__main__":
    unittest.main()
