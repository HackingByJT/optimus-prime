"""Pruebas Fase W4: empresas, aislamiento, reset seguro e icono tema.

Sin red externa: servidor loopback y datos sintéticos.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from optimus.cli import main as cli_main
from optimus.estado import Estado
from optimus.evidencia import registrar, verificar
from optimus.orquestador import Orquestador
from optimus.web import _CSS, _JS_TEMA, _TEMAS, _TEXTOS, AplicacionWeb
from optimus.web import crear_servidor

from tests.ayudantes import contrato_prueba

TOKEN = "token-w4-prueba"


class TestEmpresasEstado(unittest.TestCase):
    def test_migracion_encargos_viejos_a_laboratorio(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "vieja.db"
            db = sqlite3.connect(ruta)
            db.execute(
                "CREATE TABLE encargos (id INTEGER PRIMARY KEY,"
                " nombre TEXT NOT NULL, contrato_json TEXT NOT NULL,"
                " estado TEXT NOT NULL DEFAULT 'creado',"
                " detenido INTEGER NOT NULL DEFAULT 0,"
                " creado TEXT NOT NULL, actualizado TEXT NOT NULL,"
                " presupuesto_usd REAL)")
            db.execute(
                "INSERT INTO encargos VALUES (7, 'Viejo', '{}',"
                " 'completado', 0, '2026-01-01', '2026-01-01', NULL)")
            db.commit()
            db.close()
            estado = Estado(ruta)
            try:
                encargo = estado.obtener_encargo(7)
                self.assertEqual(encargo.empresa_id, 1)
                self.assertEqual(
                    estado.obtener_empresa(1).nombre, "Laboratorio")
                self.assertEqual(
                    [e.id for e in estado.listar_encargos(1)], [7])
            finally:
                estado.cerrar()

    def test_reset_borra_tablas_hijas_nuevas_sin_violar_fk(self):
        # Regresión: reset_empresa/reset_global deben borrar también las
        # tablas añadidas después (intercambios_http W11, programaciones y
        # alertas W25); si no, la clave foránea falla al borrar
        # hallazgos/encargos/empresas.
        from optimus import estado as m

        def sembrar(est, emp):
            enc = est.crear_encargo(
                "Con tráfico", contrato_prueba(), empresa_id=emp)
            hid = est._db.execute(
                "INSERT INTO hallazgos (encargo_id, titulo, severidad,"
                " creado) VALUES (?,?,?,?)",
                (enc.id, "x", "alta", m._ahora())).lastrowid
            est._db.commit()
            est.registrar_intercambio(
                enc.id, herramienta="curl", url="https://x/",
                hallazgo_id=hid)
            est.crear_alerta(emp, "info", "aviso", encargo_id=enc.id)
            est.crear_programacion(emp, enc.id, "diaria", 24, m._ahora())
            return enc.id

        estado = Estado(":memory:")
        try:
            emp = estado.empresa_activa_defecto().id
            sembrar(estado, emp)
            estado.reset_empresa(emp)  # no debe lanzar IntegrityError
            for tabla in ("intercambios_http", "alertas", "programaciones",
                          "hallazgos", "encargos"):
                n = estado._db.execute(
                    f"SELECT COUNT(*) FROM {tabla}").fetchone()[0]
                self.assertEqual(n, 0, tabla)
        finally:
            estado.cerrar()

        # reset_global además borra empresas: ajustes y alertas a nivel de
        # empresa (sin encargo) también referencian empresas(id).
        estado = Estado(":memory:")
        try:
            emp = estado.empresa_activa_defecto().id
            sembrar(estado, emp)
            estado.fijar_ajuste(emp, "algo", {"x": 1})
            estado.crear_alerta(emp, "presupuesto", "80%")  # encargo NULL
            estado.reset_global()
            for tabla in ("ajustes_empresa", "alertas", "programaciones",
                          "intercambios_http", "encargos"):
                n = estado._db.execute(
                    f"SELECT COUNT(*) FROM {tabla}").fetchone()[0]
                self.assertEqual(n, 0, tabla)
            empresas = estado.listar_empresas()
            self.assertEqual([e.nombre for e in empresas], ["Laboratorio"])
        finally:
            estado.cerrar()

    def test_crud_archivar_y_duplicados(self):
        estado = Estado(":memory:")
        try:
            empresa = estado.crear_empresa("Cliente Uno")
            with self.assertRaises(ValueError):
                estado.crear_empresa("cliente uno")
            renombrada = estado.renombrar_empresa(
                empresa.id, "Cliente Renombrado")
            self.assertEqual(renombrada.nombre, "Cliente Renombrado")
            archivada = estado.archivar_empresa(empresa.id)
            self.assertTrue(archivada.archivada)
            with self.assertRaises(ValueError):
                estado.crear_encargo("X", {}, empresa_id=empresa.id)
            estado.archivar_empresa(empresa.id, archivada=False)
            encargo = estado.crear_encargo(
                "X", {}, empresa_id=empresa.id)
            self.assertEqual(encargo.empresa_id, empresa.id)
        finally:
            estado.cerrar()


class TestFaseW4Web(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta_db = Path(self.tmp.name) / "estado.db"
        self.estado = Estado(self.ruta_db)
        self.ruta_evidencia = Path(self.tmp.name) / "evidencia.jsonl"
        self.orquestador = Orquestador(
            self.estado, self.ruta_evidencia)
        self.app = AplicacionWeb(
            self.estado, self.orquestador, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "resultado.json",
            directorio_salida=self.tmp.name)
        # Empresa Laboratorio: encargo + hallazgo + uso + aprobación.
        self.enc_lab = self.app.crear_encargo(
            json.dumps(contrato_prueba(nombre="Lab secreto")),
            presupuesto=0.5)
        self.estado.registrar_hallazgo(
            self.enc_lab, "Hallazgo laboratorio unico", "alta",
            cwe="CWE-79", host="10.77.0.1", puerto=3000)
        # Empresa cliente.
        self.cliente = self.estado.crear_empresa("Cliente Uno")
        self.app.fijar_empresa(self.cliente.id)
        self.enc_cli = self.app.crear_encargo(
            json.dumps(contrato_prueba(nombre="Cliente secreto")),
            presupuesto=0.5)
        self.estado.registrar_hallazgo(
            self.enc_cli, "Hallazgo cliente unico", "critica",
            cwe="CWE-89", host="10.77.0.1", puerto=3000)
        self.servidor = crear_servidor(self.app, puerto=0)
        self.puerto = self.servidor.server_address[1]
        self.hilo = threading.Thread(
            target=self.servidor.serve_forever, daemon=True)
        self.hilo.start()

    def tearDown(self):
        self.servidor.shutdown()
        self.servidor.server_close()
        self.estado.cerrar()
        self.tmp.cleanup()

    def _pedir(self, ruta, metodo="GET", datos=None, cookie=None):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        cabeceras = {"X-Optimus-Token": TOKEN}
        if cookie:
            cabeceras["Cookie"] = cookie
        cuerpo = None
        if datos is not None:
            datos = dict(datos)
            datos.setdefault("csrf", self.app.csrf())
            cuerpo = urllib.parse.urlencode(datos)
            cabeceras["Content-Type"] = \
                "application/x-www-form-urlencoded"
        conexion.request(metodo, ruta, body=cuerpo, headers=cabeceras)
        respuesta = conexion.getresponse()
        texto = respuesta.read().decode("utf-8", "replace")
        cab = {k.lower(): v for k, v in respuesta.getheaders()}
        conexion.close()
        return respuesta.status, texto, cab

    def test_crear_encargo_asigna_empresa_activa(self):
        self.assertEqual(
            self.estado.obtener_encargo(self.enc_cli).empresa_id,
            self.cliente.id)
        self.assertEqual(
            self.estado.obtener_encargo(self.enc_lab).empresa_id, 1)

    def test_aislamiento_panel_api_busqueda_sse(self):
        # Activa = Cliente: nada de Laboratorio en ninguna superficie.
        for ruta in ("/", "/encargos", "/hallazgos", "/activos",
                     "/benchmark", "/modelos", "/evidencia",
                     "/aprobaciones", "/api/estado"):
            estado_http, texto, _ = self._pedir(ruta)
            self.assertEqual(estado_http, 200, ruta)
            self.assertNotIn("Lab secreto", texto, ruta)
            self.assertNotIn("Hallazgo laboratorio unico", texto, ruta)
        _, texto, _ = self._pedir("/api/buscar?q=laboratorio%20unico")
        self.assertNotIn("Hallazgo laboratorio", texto)
        _, texto, _ = self._pedir("/api/actividad?desde=0")
        self.assertNotIn("Lab secreto", texto)
        # Detalle y grafo de otra empresa: 404.
        for ruta in (f"/encargo/{self.enc_lab}",
                     f"/api/grafo?encargo={self.enc_lab}",
                     f"/api/eventos?encargo={self.enc_lab}"):
            estado_http, _, _ = self._pedir(ruta)
            self.assertEqual(estado_http, 404, ruta)
        # Selector visible con la empresa activa.
        _, texto, _ = self._pedir("/")
        self.assertIn('name="empresa_id"', texto)
        self.assertIn("Cliente Uno", texto)

    def test_cookie_empresa_persistente_y_segura(self):
        estado_http, _, cab = self._pedir(
            "/empresas/activar", "POST", {"empresa_id": "1"})
        self.assertEqual(estado_http, 303)
        self.assertIn("optimus_empresa=1", cab["set-cookie"])
        self.assertIn("HttpOnly", cab["set-cookie"])
        self.assertIn("SameSite=Strict", cab["set-cookie"])
        _, texto, _ = self._pedir(
            "/encargos", cookie="optimus_empresa=1")
        self.assertIn("Lab secreto", texto)
        self.assertNotIn("Cliente secreto", texto)

    def test_archivar_deja_cero_sin_destruir(self):
        estado_http, _, _ = self._pedir(
            f"/empresas/{self.cliente.id}/archivar", "POST",
            {"archivada": "1"})
        self.assertEqual(estado_http, 303)
        # Activa pasa a Laboratorio; datos del cliente intactos.
        self.assertEqual(self.app.empresa_activa().id, 1)
        self.assertEqual(
            len(self.estado.listar_encargos(self.cliente.id)), 1)
        nueva = self.estado.crear_empresa("Nueva vacia")
        self.app.fijar_empresa(nueva.id)
        self.assertEqual(self.app.kpis()["encargos_total"], 0)
        self.assertEqual(self.app.kpis()["hallazgos_total"], 0)

    def test_reset_exige_confirmacion_y_respalda_antes(self):
        # Confirmación mala: no borra.
        estado_http, _, cab = self._pedir(
            f"/empresas/{self.cliente.id}/reset", "POST",
            {"confirmacion": "mal"})
        self.assertEqual(estado_http, 303)
        self.assertIn("error=", cab["location"])
        self.assertEqual(
            len(self.estado.listar_encargos(self.cliente.id)), 1)
        # Confirmación exacta: respaldo verificable + panel a cero,
        # Laboratorio intacta y evidencia reencadenada válida.
        estado_http, _, cab = self._pedir(
            f"/empresas/{self.cliente.id}/reset", "POST",
            {"confirmacion": "Cliente Uno"})
        self.assertEqual(estado_http, 303)
        self.assertEqual(self.estado.listar_encargos(self.cliente.id), [])
        self.assertEqual(len(self.estado.listar_encargos(1)), 1)
        respaldos = list((Path(self.tmp.name) / "respaldos").glob("*"))
        nombres = [r.name for r in respaldos]
        self.assertTrue(any(n.endswith(".json") for n in nombres))
        self.assertTrue(any(n.endswith(".sqlite3") for n in nombres))
        self.assertTrue(any(n.endswith(".evidencia.jsonl")
                            for n in nombres))
        manifiesto = json.loads(next(
            r for r in respaldos
            if r.name.endswith(".manifiesto.json")).read_text())
        for nombre, sha in manifiesto["archivos"].items():
            datos = (Path(self.tmp.name) / "respaldos" / nombre)
            self.assertEqual(
                hashlib.sha256(datos.read_bytes()).hexdigest(), sha)
        ok, errores = verificar(self.ruta_evidencia)
        self.assertTrue(ok, errores)
        texto_ev = self.ruta_evidencia.read_text()
        self.assertNotIn("Cliente secreto", texto_ev)

    def test_reset_global_deja_laboratorio_vacia(self):
        resultado = self.app.reset_seguro(
            empresa_id=None, confirmacion="RESET")
        self.assertEqual(resultado["encargos_borrados"], 2)
        empresas = self.estado.listar_empresas()
        self.assertEqual([e.nombre for e in empresas], ["Laboratorio"])
        self.assertEqual(self.estado.listar_encargos(), [])
        self.assertEqual(self.app.empresa_activa().id, 1)
        with self.assertRaises(ValueError):
            self.app.reset_seguro(empresa_id=None, confirmacion="reset")

    def test_icono_tema_visible_en_claro_y_todos_los_temas(self):
        _, texto, _ = self._pedir("/")
        self.assertIn('data-icono-tema="luna"', texto)
        self.assertIn('data-icono-tema="sol"', texto)
        self.assertIn('aria-label="Cambiar tema claro/oscuro"', texto)
        self.assertIn('title="Cambiar tema claro/oscuro"', texto)
        # Sin la regla contradictoria que ocultaba ambos en claro.
        self.assertNotIn(".icono-btn .sol{display:none}", _CSS)
        self.assertIn("[data-icono-tema][hidden]{display:none!important}",
                      _CSS)
        self.assertIn(".icono-btn:focus-visible", _CSS)
        self.assertIn("sol.hidden = !oscuro", _JS_TEMA)
        self.assertIn("luna.hidden = oscuro", _JS_TEMA)
        self.assertEqual(len(_TEMAS), 5)
        self.assertEqual(set(_TEXTOS["es"]), set(_TEXTOS["en"]))


class TestEmpresasCLI(unittest.TestCase):
    def test_cli_listar_crear_reset(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "estado.db")
            ev = str(Path(tmp) / "evidencia.jsonl")
            registrar(ev, "prueba", "registro",
                      datos={"encargo_id": 1})
            estado = Estado(db)
            empresa = estado.crear_empresa("Cliente CLI")
            estado.crear_encargo("Trabajo", {}, empresa_id=empresa.id)
            estado.cerrar()
            self.assertEqual(cli_main(
                ["empresas", "listar", "--db", db, "--evidencia", ev]), 0)
            self.assertEqual(cli_main(
                ["empresas", "crear", "Otra", "--db", db,
                 "--evidencia", ev]), 0)
            # Sin confirmación exacta no borra.
            self.assertEqual(cli_main(
                ["empresas", "reset", str(empresa.id),
                 "--confirmacion", "mal", "--db", db,
                 "--evidencia", ev]), 1)
            self.assertEqual(cli_main(
                ["empresas", "reset", str(empresa.id),
                 "--confirmacion", "Cliente CLI", "--db", db,
                 "--evidencia", ev]), 0)
            estado = Estado(db)
            try:
                self.assertEqual(
                    estado.listar_encargos(empresa.id), [])
            finally:
                estado.cerrar()
            self.assertTrue(
                list((Path(tmp) / "respaldos").glob("*.sqlite3")))


if __name__ == "__main__":
    unittest.main()
