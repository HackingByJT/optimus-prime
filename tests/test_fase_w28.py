"""Fase W28: endurecimiento del acceso y empaquetado."""

import http.client
import threading
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode

from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, crear_servidor

TOKEN = "token-w28"
RAIZ = Path(__file__).resolve().parent.parent


class LimiteIntentos(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.est = Estado(":memory:")
        orq = Orquestador(self.est, Path(self.tmp.name) / "ev.jsonl")
        self.app = AplicacionWeb(
            self.est, orq, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "r.json",
            directorio_salida=self.tmp.name)
        self.app.login_max_intentos = 3
        self.app.login_bloqueo_s = 60
        self.srv = crear_servidor(self.app, puerto=0)
        self.puerto = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.est.cerrar()
        self.tmp.cleanup()

    def _post(self, ruta, body, cookie=None):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        h = {"Content-Type": "application/x-www-form-urlencoded"}
        if cookie:
            h["Cookie"] = cookie
        c.request("POST", ruta, urlencode(body), h)
        r = c.getresponse()
        hdr = dict(r.getheaders())
        cuerpo = r.read().decode("utf-8", "replace")
        c.close()
        return r.status, hdr, cuerpo

    def _get(self, ruta, cookie=None, token=False):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        h = {}
        if cookie:
            h["Cookie"] = cookie
        if token:
            h["X-Optimus-Token"] = TOKEN
        c.request("GET", ruta, headers=h)
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def test_bloqueo_tras_maximo_y_retry_after(self):
        for _ in range(3):
            self.assertEqual(self._post("/login", {"token": "malo"})[0], 401)
        estado, hdr, _ = self._post("/login", {"token": "malo"})
        self.assertEqual(estado, 429)
        self.assertIn("Retry-After", hdr)
        self.assertGreater(int(hdr["Retry-After"]), 0)
        # El token correcto también se rechaza mientras dura el bloqueo.
        self.assertEqual(self._post("/login", {"token": TOKEN})[0], 429)

    def test_login_bueno_limpia_y_pone_max_age(self):
        self._post("/login", {"token": "malo"})
        estado, hdr, _ = self._post("/login", {"token": TOKEN})
        self.assertEqual(estado, 303)
        self.assertIn("Max-Age=", hdr["Set-Cookie"])
        self.assertIn("HttpOnly", hdr["Set-Cookie"])
        self.assertIn("SameSite=Strict", hdr["Set-Cookie"])
        self.assertEqual(hdr["Set-Cookie"].split(";", 1)[0],
                         f"optimus_token={TOKEN}")
        # El contador quedó limpio: vuelve a aceptar intentos.
        self.assertEqual(self.app.login_espera("127.0.0.1"), 0.0)

    def test_token_api_no_afectado_por_bloqueo(self):
        # El bloqueo es solo para el formulario; la API por cabecera sigue.
        for _ in range(5):
            self._post("/login", {"token": "malo"})
        self.assertEqual(self._get("/", token=True), 200)

    def test_salir_borra_cookie_y_exige_csrf(self):
        _, hdr, _ = self._post("/login", {"token": TOKEN})
        cookie = hdr["Set-Cookie"].split(";", 1)[0]
        # Sin CSRF válido: 403.
        self.assertEqual(
            self._post("/salir", {"csrf": "x"}, cookie=cookie)[0], 403)
        estado, hdr, _ = self._post(
            "/salir", {"csrf": self.app.csrf()}, cookie=cookie)
        self.assertEqual(estado, 303)
        self.assertIn("Max-Age=0", hdr["Set-Cookie"])
        self.assertTrue(hdr["Set-Cookie"].startswith("optimus_token=;"))


class MetodosLimite(unittest.TestCase):
    def setUp(self):
        self.est = Estado(":memory:")
        orq = Orquestador(self.est, Path(tempfile.mkdtemp()) / "ev.jsonl")
        self.app = AplicacionWeb(self.est, orq, token=TOKEN)
        self.app.login_max_intentos = 2
        self.app.login_bloqueo_s = 1000

    def tearDown(self):
        self.est.cerrar()

    def test_cuenta_y_limpia(self):
        self.assertEqual(self.app.login_espera("1.2.3.4"), 0.0)
        self.app.registrar_login_fallido("1.2.3.4")
        self.assertEqual(self.app.login_espera("1.2.3.4"), 0.0)
        self.app.registrar_login_fallido("1.2.3.4")
        self.assertGreater(self.app.login_espera("1.2.3.4"), 0.0)
        # Otro origen no se ve afectado.
        self.assertEqual(self.app.login_espera("9.9.9.9"), 0.0)
        self.app.limpiar_login("1.2.3.4")
        self.assertEqual(self.app.login_espera("1.2.3.4"), 0.0)

    def test_cookie_sesion_tiene_vida(self):
        self.app.sesion_vida_s = 3600
        galleta = self.app.cookie_sesion()
        self.assertIn("Max-Age=3600", galleta)
        self.assertIn("HttpOnly", galleta)
        self.assertIn("SameSite=Strict", galleta)


class Empaquetado(unittest.TestCase):
    def test_pyproject_tiene_script_de_consola(self):
        texto = (RAIZ / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("[project.scripts]", texto)
        self.assertIn('optimus = "optimus.cli:main"', texto)

    def test_dockerfile_sin_dependencias_externas(self):
        df = (RAIZ / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM python:", df)
        self.assertIn("pip install", df)
        self.assertIn("ENTRYPOINT", df)
        # Usuario no root y escucha solo loopback documentada.
        self.assertIn("USER optimus", df)
        self.assertIn("127.0.0.1", df)

    def test_dockerignore_existe(self):
        self.assertTrue((RAIZ / ".dockerignore").exists())


if __name__ == "__main__":
    unittest.main()
