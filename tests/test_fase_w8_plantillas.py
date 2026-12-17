"""Fase W8: plantillas guardadas de encargo por empresa."""

from __future__ import annotations

import http.client
import json
import unittest
import urllib.parse

from optimus.estado import Estado
from tests import test_fase9 as _f9
from tests.ayudantes import contrato_prueba


class TestPlantillasEstado(unittest.TestCase):
    def test_crud_aislamiento_y_upsert(self):
        estado = Estado(":memory:")
        otra = estado.crear_empresa("Otra")
        p = estado.guardar_plantilla(
            1, "Pulso", "desc", contrato_prueba(), 0.5, 2, 3, "eco")
        self.assertEqual(len(estado.listar_plantillas(1)), 1)
        self.assertEqual(estado.listar_plantillas(otra.id), [])
        with self.assertRaises(KeyError):
            estado.obtener_plantilla(p.id, otra.id)
        p2 = estado.guardar_plantilla(
            1, "pulso", "desc2", contrato_prueba(), 1.0, 4, 5, "pro")
        self.assertEqual(p2.id, p.id)
        self.assertEqual(p2.descripcion, "desc2")
        with self.assertRaises(KeyError):
            estado.eliminar_plantilla(p.id, otra.id)
        estado.eliminar_plantilla(p.id, 1)
        self.assertEqual(estado.listar_plantillas(1), [])

    def test_descripcion_en_encargo(self):
        estado = Estado(":memory:")
        encargo = estado.crear_encargo(
            "x", contrato_prueba(), descripcion="alcance web")
        self.assertEqual(encargo.descripcion, "alcance web")
        self.assertEqual(
            estado.listar_encargos(1)[0].descripcion, "alcance web")


class TestPlantillasWeb(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown
    _pedir = _f9.TestWebProfesional._pedir

    def _post(self, ruta, datos):
        cuerpo = urllib.parse.urlencode(datos)
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        conexion.request("POST", ruta, cuerpo, {
            "X-Optimus-Token": _f9.TOKEN,
            "Content-Type": "application/x-www-form-urlencoded"})
        respuesta = conexion.getresponse()
        texto = respuesta.read().decode("utf-8", "replace")
        conexion.close()
        return respuesta.status, texto

    def test_guardar_aplicar_crear_y_eliminar(self):
        estado, texto, _ = self._pedir("/encargos")
        self.assertEqual(estado, 200)
        self.assertIn("Plantillas guardadas", texto)
        self.assertIn('name="descripcion"', texto)
        self.assertIn('formaction="/plantillas"', texto)

        # Sin CSRF (sesión por cookie) no guarda.
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        conexion.request("POST", "/plantillas", urllib.parse.urlencode({
            "plantilla_nombre": "Pulso",
            "contrato": json.dumps(contrato_prueba())}), {
            "Cookie": f"optimus_token={_f9.TOKEN}",
            "Content-Type": "application/x-www-form-urlencoded"})
        respuesta = conexion.getresponse(); respuesta.read()
        conexion.close()
        self.assertEqual(respuesta.status, 403)
        self.assertEqual(self.app.plantillas(), [])

        codigo, _ = self._post("/plantillas", {
            "csrf": self.app.csrf(), "plantilla_nombre": "Pulso",
            "descripcion": "Prueba web autorizada",
            "contrato": json.dumps(contrato_prueba()),
            "presupuesto": "0.50", "concurrencia": "2",
            "iteraciones": "3", "modelo": "eco"})
        self.assertEqual(codigo, 303)
        plantilla = self.app.plantillas()[0]

        _, texto, _ = self._pedir(f"/encargos?plantilla={plantilla.id}")
        self.assertIn("Prueba web autorizada", texto)
        self.assertIn("Laboratorio de prueba", texto)
        self.assertIn('value="0.50"', texto)

        codigo, _ = self._post("/encargos", {
            "csrf": self.app.csrf(),
            "descripcion": "Prueba web autorizada",
            "contrato": json.dumps(contrato_prueba()),
            "presupuesto": "0.50"})
        self.assertEqual(codigo, 303)
        encargos = self.estado.listar_encargos(1)
        self.assertEqual(encargos[-1].descripcion,
                         "Prueba web autorizada")
        _, texto, _ = self._pedir(f"/encargo/{encargos[-1].id}")
        self.assertIn("Prueba web autorizada", texto)

        # Eliminar exige confirmación.
        codigo, _ = self._post(
            f"/plantillas/{plantilla.id}/eliminar",
            {"csrf": self.app.csrf()})
        self.assertEqual(codigo, 400)
        codigo, _ = self._post(
            f"/plantillas/{plantilla.id}/eliminar",
            {"csrf": self.app.csrf(), "confirmar": "1"})
        self.assertEqual(codigo, 303)
        self.assertEqual(self.app.plantillas(), [])


if __name__ == "__main__":
    unittest.main()


class TestFormularioProfesional(unittest.TestCase):
    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown
    _pedir = _f9.TestWebProfesional._pedir
    _post = TestPlantillasWeb._post

    def test_configuracion_meta_y_cuenta_solo_memoria(self):
        _, texto, _ = self._pedir("/encargos")
        for esperado in ('id="sel-plantilla"', "Gestionar",
                         'name="nombre_encargo"', 'name="categoria"',
                         'name="objetivo"', "<details>",
                         'name="tiempo_limite_min"', 'name="modo"',
                         'name="cobertura_activos"',
                         'name="cuenta_clave" type="password"'):
            self.assertIn(esperado, texto)
        codigo, _ = self._post("/encargos", {
            "csrf": self.app.csrf(), "nombre_encargo": "Pulso web",
            "categoria": "web", "descripcion": "desc",
            "objetivo": "validar autenticación",
            "contrato": json.dumps(contrato_prueba()),
            "presupuesto": "0.50", "modelo": "eco",
            "concurrencia": "2", "iteraciones": "3",
            "tiempo_limite_min": "30", "modo": "meta",
            "cobertura_activos": "90",
            "cuenta_usuario": "auditor", "cuenta_rol": "usuario",
            "cuenta_clave": "secreto-de-prueba"})
        self.assertEqual(codigo, 303)
        encargo = self.estado.listar_encargos(1)[-1]
        self.assertEqual(encargo.nombre, "Pulso web")
        self.assertEqual(encargo.configuracion["objetivo"],
                         "validar autenticación")
        self.assertEqual(encargo.configuracion["modo"], "meta")
        self.assertNotIn("secreto-de-prueba",
                         json.dumps(encargo.configuracion))
        self.assertEqual(
            self.app._cuentas_sesion[encargo.id][0]["clave"],
            "secreto-de-prueba")
        tareas = self.estado.listar_tareas(encargo.id)
        self.assertIn("validar autenticación", tareas[0].descripcion)
