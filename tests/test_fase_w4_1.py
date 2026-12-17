"""Regresiones W4.1: CSRF renderizado y flujo real con cookie.

La causa del fallo reportado era que los formularios nuevos de empresas
insertaban ``{app.csrf}`` (la representación del método) en vez de
``{app.csrf()}``. Estas pruebas extraen los formularios del HTML servido
y los envían tal cual, solo con la cookie de sesión del navegador.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
import urllib.parse
from html.parser import HTMLParser
from pathlib import Path

from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb, crear_servidor

from tests.ayudantes import contrato_prueba

TOKEN = "token-w4-1-prueba"


class _Formularios(HTMLParser):
    def __init__(self):
        super().__init__()
        self.formularios = []
        self._actual = None

    def handle_starttag(self, tag, attrs):
        datos = dict(attrs)
        if tag == "form":
            self._actual = {
                "method": (datos.get("method") or "get").lower(),
                "action": datos.get("action") or "",
                "campos": {},
            }
            self.formularios.append(self._actual)
        elif self._actual is not None and tag in ("input", "select",
                                                 "textarea"):
            nombre = datos.get("name")
            if nombre:
                self._actual["campos"][nombre] = datos.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "form":
            self._actual = None


def _extraer(html):
    parser = _Formularios()
    parser.feed(html)
    return parser.formularios


class TestFaseW41CSRF(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(Path(self.tmp.name) / "estado.db")
        self.orquestador = Orquestador(
            self.estado, Path(self.tmp.name) / "evidencia.jsonl")
        self.app = AplicacionWeb(
            self.estado, self.orquestador, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "resultado.json",
            directorio_salida=self.tmp.name)
        self.encargo_id = self.app.crear_encargo(
            json.dumps(contrato_prueba()), presupuesto=0.5)
        self.aprobacion = self.orquestador.solicitar_aprobacion(
            self.encargo_id, "10.77.0.1", "post_explotacion",
            puerto=3000)
        self.servidor = crear_servidor(self.app, puerto=0)
        self.puerto = self.servidor.server_address[1]
        self.hilo = threading.Thread(
            target=self.servidor.serve_forever, daemon=True)
        self.hilo.start()
        # Login real: desde aquí solo cookie, sin cabecera de token.
        estado, _, cab = self._pedir(
            "/login", "POST", {"token": TOKEN}, cookie=None)
        self.assertEqual(estado, 303)
        self.cookie = cab["set-cookie"].split(";", 1)[0]
        self.assertEqual(self.cookie, f"optimus_token={TOKEN}")

    def tearDown(self):
        self.servidor.shutdown()
        self.servidor.server_close()
        self.estado.cerrar()
        self.tmp.cleanup()

    def _pedir(self, ruta, metodo="GET", datos=None, cookie="sesion",
               referer=None):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        cabeceras = {}
        if cookie == "sesion":
            cabeceras["Cookie"] = self.cookie
        elif cookie:
            cabeceras["Cookie"] = cookie
        if referer:
            cabeceras["Referer"] = referer
        cuerpo = None
        if datos is not None:
            cuerpo = urllib.parse.urlencode(datos)
            cabeceras["Content-Type"] = \
                "application/x-www-form-urlencoded"
        conexion.request(metodo, ruta, body=cuerpo, headers=cabeceras)
        respuesta = conexion.getresponse()
        texto = respuesta.read().decode("utf-8", "replace")
        cab = {k.lower(): v for k, v in respuesta.getheaders()}
        conexion.close()
        return respuesta.status, texto, cab

    def _formulario(self, ruta, accion):
        estado, html, _ = self._pedir(ruta)
        self.assertEqual(estado, 200, ruta)
        coincidencias = [f for f in _extraer(html)
                         if f["method"] == "post"
                         and f["action"] == accion]
        self.assertEqual(len(coincidencias), 1, (ruta, accion))
        return coincidencias[0]

    def test_crear_empresa_desde_ajustes_con_cookie(self):
        formulario = self._formulario("/ajustes", "/empresas/crear")
        self.assertEqual(formulario["campos"].get("csrf"),
                         self.app.csrf())
        datos = dict(formulario["campos"], nombre="Cliente Nuevo")
        estado, _, cab = self._pedir(
            "/empresas/crear", "POST", datos,
            referer=f"http://127.0.0.1:{self.puerto}/ajustes")
        self.assertEqual(estado, 303)
        empresas = {e.nombre: e for e in self.estado.listar_empresas()}
        self.assertIn("Cliente Nuevo", empresas)
        self.assertEqual(self.app.empresa_activa().nombre,
                         "Cliente Nuevo")
        self.assertIn(
            f"optimus_empresa={empresas['Cliente Nuevo'].id}",
            cab["set-cookie"])

    def test_todos_los_post_renderizados_llevan_csrf_valido(self):
        rutas = ("/", "/encargos", "/aprobaciones", "/modelos",
                 "/ajustes", f"/encargo/{self.encargo_id}")
        acciones = set()
        for ruta in rutas:
            estado, html, _ = self._pedir(ruta)
            self.assertEqual(estado, 200, ruta)
            self.assertNotIn("bound method", html, ruta)
            for formulario in _extraer(html):
                if formulario["method"] != "post":
                    continue
                if formulario["action"] == "/login":
                    continue
                acciones.add(formulario["action"])
                self.assertEqual(
                    formulario["campos"].get("csrf"), self.app.csrf(),
                    (ruta, formulario["action"]))
        esperadas = {
            "/empresas/activar", "/empresas/crear",
            "/empresas/reset-global", "/empresas/1/renombrar",
            "/empresas/1/archivar", "/empresas/1/reset", "/encargos",
            f"/aprobaciones/{self.aprobacion.id}/aprobar",
            f"/aprobaciones/{self.aprobacion.id}/denegar",
            "/modelos/perfil", "/modelos/cadena", "/modelos/probar",
            f"/encargo/{self.encargo_id}/aprobaciones",
            f"/encargo/{self.encargo_id}/informe",
            f"/encargo/{self.encargo_id}/reanudar",
            f"/encargo/{self.encargo_id}/detener",
            f"/encargo/{self.encargo_id}/corrida",
            f"/encargo/{self.encargo_id}/presupuesto",
        }
        self.assertTrue(esperadas.issubset(acciones),
                        esperadas - acciones)

    def test_selector_y_acciones_empresa_con_formularios_reales(self):
        # Crear con el formulario servido y luego usar selector,
        # renombrar y archivar extrayendo cada formulario del HTML.
        crear = self._formulario("/ajustes", "/empresas/crear")
        estado, _, _ = self._pedir(
            "/empresas/crear", "POST",
            dict(crear["campos"], nombre="Cliente Flujo"))
        self.assertEqual(estado, 303)
        cliente = next(e for e in self.estado.listar_empresas()
                       if e.nombre == "Cliente Flujo")

        selector = self._formulario("/", "/empresas/activar")
        estado, _, cab = self._pedir(
            "/empresas/activar", "POST",
            dict(selector["campos"], empresa_id="1"),
            referer=f"http://127.0.0.1:{self.puerto}/")
        self.assertEqual(estado, 303)
        self.assertIn("optimus_empresa=1", cab["set-cookie"])

        renombrar = self._formulario(
            "/ajustes", f"/empresas/{cliente.id}/renombrar")
        estado, _, _ = self._pedir(
            f"/empresas/{cliente.id}/renombrar", "POST",
            dict(renombrar["campos"], nombre="Cliente Renombrado"))
        self.assertEqual(estado, 303)
        self.assertEqual(
            self.estado.obtener_empresa(cliente.id).nombre,
            "Cliente Renombrado")

        archivar = self._formulario(
            "/ajustes", f"/empresas/{cliente.id}/archivar")
        estado, _, _ = self._pedir(
            f"/empresas/{cliente.id}/archivar", "POST",
            archivar["campos"])
        self.assertEqual(estado, 303)
        self.assertTrue(
            self.estado.obtener_empresa(cliente.id).archivada)

    def test_csrf_invalido_403_amable_sin_mutar(self):
        estado, texto, cab = self._pedir(
            "/empresas/crear", "POST",
            {"csrf": "caducado", "nombre": "No debe crearse"},
            referer=f"http://127.0.0.1:{self.puerto}/ajustes")
        self.assertEqual(estado, 403)
        self.assertIn("text/html", cab["content-type"])
        self.assertIn("La sesión del formulario caducó", texto)
        self.assertIn("No se guardó ningún cambio", texto)
        self.assertIn('href="/ajustes"', texto)
        self.assertIn("Volver y recargar", texto)
        self.assertNotEqual(texto.strip(), "CSRF")
        self.assertNotIn(
            "No debe crearse",
            [e.nombre for e in self.estado.listar_empresas()])

    def test_tras_reinicio_cookie_y_formulario_viejos_no_pasan(self):
        # Página abierta antes del reinicio: cookie y CSRF del proceso
        # anterior. El token nuevo invalida la sesión y no se muta nada;
        # al volver a entrar, el formulario recién servido sí funciona.
        formulario_viejo = self._formulario("/ajustes",
                                            "/empresas/crear")
        cookie_vieja = self.cookie
        self.app.token = "token-nuevo-tras-reinicio"
        estado, texto, _ = self._pedir(
            "/empresas/crear", "POST",
            dict(formulario_viejo["campos"], nombre="Fantasma"),
            cookie=cookie_vieja)
        self.assertEqual(estado, 401)
        self.assertIn("Acceso", texto)
        self.assertNotIn(
            "Fantasma",
            [e.nombre for e in self.estado.listar_empresas()])

        estado, _, cab = self._pedir(
            "/login", "POST",
            {"token": "token-nuevo-tras-reinicio"}, cookie=None)
        self.assertEqual(estado, 303)
        self.cookie = cab["set-cookie"].split(";", 1)[0]
        formulario_nuevo = self._formulario("/ajustes",
                                            "/empresas/crear")
        self.assertNotEqual(formulario_nuevo["campos"]["csrf"],
                            formulario_viejo["campos"]["csrf"])
        estado, _, _ = self._pedir(
            "/empresas/crear", "POST",
            dict(formulario_nuevo["campos"], nombre="Tras Reinicio"))
        self.assertEqual(estado, 303)
        self.assertIn(
            "Tras Reinicio",
            [e.nombre for e in self.estado.listar_empresas()])


if __name__ == "__main__":
    unittest.main()
