"""Pruebas Fase W2: aprobaciones, perfiles LLM, temas y tablas.

Sin red externa: transporte de modelo falso y servidor loopback.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from optimus.estado import Estado
from optimus.evidencia import verificar as verificar_evidencia
from optimus.modelos import ClienteModelo, ErrorModelo
from optimus.orquestador import Orquestador
from optimus.web import _TEMAS, _TEXTOS, AplicacionWeb, crear_servidor

from tests.ayudantes import contrato_prueba

TOKEN = "token-w2-prueba"
CLAVE = "sk-clave-w2-no-debe-salir-123456"


def transporte_falso(registro):
    def transporte(url, cabeceras, cuerpo, timeout):
        registro.append({"url": url, "cabeceras": dict(cabeceras),
                         "modelo": cuerpo["model"]})
        if cuerpo["model"] == "deepseek-flash":
            raise ErrorModelo("HTTP 500 del proveedor de modelos")
        return {"choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": 10,
                          "prompt_cache_hit_tokens": 4,
                          "completion_tokens": 2}}
    return transporte


class TestFaseW2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(":memory:")
        self.registro = []
        cliente = ClienteModelo(
            transporte=transporte_falso(self.registro),
            reintentos=0, espera_s=0, entorno={})
        self.ruta_evidencia = Path(self.tmp.name) / "evidencia.jsonl"
        self.orquestador = Orquestador(
            self.estado, self.ruta_evidencia, cliente_modelo=cliente)
        self.app = AplicacionWeb(
            self.estado, self.orquestador, token=TOKEN,
            ruta_resultado=Path(self.tmp.name) / "optimus-resultado.json",
            directorio_salida=self.tmp.name)
        self.encargo_id = self.app.crear_encargo(
            json.dumps(contrato_prueba()), presupuesto=0.50)
        for i in range(7):
            self.estado.registrar_hallazgo(
                self.encargo_id, f"Hallazgo {chr(103 - i)}", "media",
                cwe="CWE-79", host="10.77.0.1", puerto=3000)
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

    def _pedir(self, ruta, metodo="GET", datos=None, csrf=True):
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        cabeceras = {"X-Optimus-Token": TOKEN}
        cuerpo = None
        if datos is not None:
            datos = dict(datos)
            if csrf:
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

    # -- aprobaciones ------------------------------------------------------

    def test_aprobacion_un_solo_uso_con_auditoria(self):
        aprobacion = self.orquestador.solicitar_aprobacion(
            self.encargo_id, "10.77.0.1", "post_explotacion",
            puerto=3000, descripcion="Verificación controlada")
        self.assertEqual(aprobacion.estado, "pendiente")
        resuelta = self.orquestador.resolver_aprobacion(
            aprobacion.id, aprobar=True)
        self.assertEqual(resuelta.estado, "aprobada")
        decision = self.orquestador.consumir_aprobacion(aprobacion.id)
        self.assertTrue(decision.permitido)
        segunda = self.orquestador.consumir_aprobacion(aprobacion.id)
        self.assertFalse(segunda.permitido)
        tipos = [e.tipo for e in
                 self.estado.listar_eventos(self.encargo_id)]
        for esperado in ("aprobacion_solicitada", "aprobacion_aprobada",
                         "aprobacion_consumida"):
            self.assertIn(esperado, tipos)
        eventos = self.estado.listar_eventos(self.encargo_id)
        self.assertTrue(all(e.hash_evidencia for e in eventos[-3:]))
        ok, errores = verificar_evidencia(self.ruta_evidencia)
        self.assertTrue(ok, errores)

    def test_fuera_de_contrato_y_prohibida_nacen_denegadas(self):
        fuera = self.orquestador.solicitar_aprobacion(
            self.encargo_id, "8.8.8.8", "explotacion", puerto=53)
        self.assertEqual(fuera.estado, "denegada")
        with self.assertRaises(ValueError):
            self.orquestador.resolver_aprobacion(fuera.id, aprobar=True)
        prohibida = self.orquestador.solicitar_aprobacion(
            self.encargo_id, "10.77.0.1", "dos", puerto=3000)
        self.assertEqual(prohibida.estado, "denegada")
        self.assertFalse(
            self.orquestador.consumir_aprobacion(prohibida.id).permitido)

    def test_aprobar_no_amplia_tras_parada_global(self):
        aprobacion = self.orquestador.solicitar_aprobacion(
            self.encargo_id, "10.77.0.1", "explotacion", puerto=3000)
        self.orquestador.parada_global(self.encargo_id)
        resuelta = self.orquestador.resolver_aprobacion(
            aprobacion.id, aprobar=True)
        self.assertEqual(resuelta.estado, "denegada")
        self.assertIn("parada global", resuelta.motivo)

    def test_expiracion(self):
        ahora = datetime.now(timezone.utc)
        aprobacion = self.orquestador.solicitar_aprobacion(
            self.encargo_id, "10.77.0.1", "explotacion", puerto=3000,
            ttl_minutos=5, ahora=ahora)
        listadas = self.orquestador.listar_aprobaciones(
            self.encargo_id, ahora=ahora + timedelta(minutes=6))
        self.assertEqual(listadas[0].estado, "expirada")
        with self.assertRaises(ValueError):
            self.orquestador.resolver_aprobacion(
                aprobacion.id, aprobar=True,
                ahora=ahora + timedelta(minutes=6))

    def test_bandeja_web_y_csrf(self):
        aprobacion = self.orquestador.solicitar_aprobacion(
            self.encargo_id, "10.77.0.1", "post_explotacion",
            puerto=3000)
        estado, texto, cab = self._pedir("/aprobaciones")
        self.assertEqual(estado, 200)
        self.assertIn("Aprobaciones", texto)
        self.assertIn("post_explotacion", texto)
        self.assertIn("frame-ancestors 'none'",
                      cab["content-security-policy"])
        # Sin CSRF (cookie simulada: quitamos cabecera de token no vale
        # porque _exigir_csrf acepta token; probamos con csrf inválido
        # y sin token usando cookie).
        conexion = http.client.HTTPConnection(
            "127.0.0.1", self.puerto, timeout=10)
        conexion.request(
            "POST", f"/aprobaciones/{aprobacion.id}/aprobar",
            body=urllib.parse.urlencode({"csrf": "malo"}),
            headers={"Cookie": f"optimus_token={TOKEN}",
                     "Content-Type":
                     "application/x-www-form-urlencoded"})
        respuesta = conexion.getresponse()
        respuesta.read()
        conexion.close()
        self.assertEqual(respuesta.status, 403)
        estado, _, cab = self._pedir(
            f"/aprobaciones/{aprobacion.id}/aprobar", metodo="POST",
            datos={})
        self.assertEqual(estado, 303)
        self.assertEqual(
            self.estado.obtener_aprobacion(aprobacion.id).estado,
            "aprobada")
        # Solicitar desde el detalle del encargo.
        estado, _, _ = self._pedir(
            f"/encargo/{self.encargo_id}/aprobaciones", metodo="POST",
            datos={"host": "10.77.0.1", "accion": "explotacion",
                   "puerto": "3000", "ttl_minutos": "15",
                   "descripcion": "Desde el panel"})
        self.assertEqual(estado, 303)
        self.assertEqual(self.app.aprobaciones_pendientes(), 1)

    # -- perfiles LLM --------------------------------------------------------

    def test_perfil_personalizado_clave_solo_memoria(self):
        estado, _, _ = self._pedir("/modelos/perfil", metodo="POST",
                                   datos={
                                       "nivel": "respaldo",
                                       "modelo": "modelo-x",
                                       "base_url": "https://api.example.com/v1",
                                       "precio_entrada": "0.10",
                                       "precio_cache": "0.01",
                                       "precio_salida": "0.40",
                                       "variable_clave": "OTRA_API_KEY",
                                       "requiere_clave": "1",
                                       "clave": CLAVE})
        self.assertEqual(estado, 303)
        estado, texto, _ = self._pedir("/modelos")
        self.assertEqual(estado, 200)
        self.assertIn("respaldo", texto)
        self.assertNotIn(CLAVE, texto)
        estado, texto, _ = self._pedir("/api/estado")
        self.assertNotIn(CLAVE, texto)
        eventos = json.dumps(
            [e.detalle for e in
             self.estado.listar_eventos(self.encargo_id)])
        self.assertNotIn(CLAVE, eventos)
        # Probar conexión usa la clave de memoria sin mostrarla.
        estado, _, cab = self._pedir("/modelos/probar", metodo="POST",
                                     datos={"nivel": "respaldo"})
        self.assertEqual(estado, 303)
        self.assertNotIn(CLAVE, cab.get("location", ""))
        self.assertEqual(self.registro[-1]["cabeceras"]["Authorization"],
                         f"Bearer {CLAVE}")
        # http fuera de loopback se rechaza.
        with self.assertRaises(ValueError):
            self.app.guardar_perfil({
                "nivel": "malo", "modelo": "x",
                "base_url": "http://api.example.com",
                "requiere_clave": "1"})

    def test_cadena_de_respaldo(self):
        self.app.guardar_perfil({
            "nivel": "eco", "modelo": "deepseek-flash",
            "base_url": "https://api.deepseek.com",
            "precio_entrada": "0.30", "precio_cache": "0.006",
            "precio_salida": "1.20", "variable_clave": "DEEPSEEK_API_KEY",
            "requiere_clave": "1", "clave": CLAVE})
        self.app.guardar_cadena({"nivel": "eco", "cadena": "local"})
        resultado = self.app.probar_perfil("eco")
        self.assertEqual(resultado["nivel"], "local")
        self.assertEqual(resultado["texto"], "ok")
        modelos = {m["nivel"]: m for m in self.app.modelos()}
        self.assertEqual(modelos["eco"]["cadena"], ["local"])
        self.assertTrue(modelos["eco"]["clave_presente"])

    # -- temas, i18n y tablas ------------------------------------------------

    def test_temas_e_i18n(self):
        self.assertEqual(set(_TEXTOS["es"]), set(_TEXTOS["en"]))
        estado, texto, _ = self._pedir("/ajustes")
        self.assertEqual(estado, 200)
        for tema in _TEMAS:
            self.assertIn(f'data-tema-opcion="{tema}"', texto)
        self.assertIn("data-tema-selector", texto)
        self.assertIn('html[data-tema="medianoche"]', texto)
        self.assertIn('html[data-tema="contraste"]', texto)
        estado, texto, _ = self._pedir("/aprobaciones?lang=en")
        self.assertEqual(estado, 200)
        self.assertIn("Approvals", texto)
        self.assertIn("Midnight", texto)

    def test_tablas_orden_filtro_paginacion(self):
        estado, texto, _ = self._pedir(
            "/hallazgos?orden=titulo&direccion=asc&por_pagina=5")
        self.assertEqual(estado, 200)
        self.assertIn("Hallazgo a", texto)
        self.assertIn("Página 1 de 2", texto)
        self.assertNotIn("Hallazgo g", texto.split("Página")[0]
                         .split("<table>")[-1])
        estado, texto, _ = self._pedir(
            "/hallazgos?orden=titulo&direccion=desc&por_pagina=5"
            "&pagina=2")
        self.assertEqual(estado, 200)
        self.assertIn("Página 2 de 2", texto)
        estado, texto, _ = self._pedir(
            "/encargos?orden=nombre&por_pagina=10")
        self.assertEqual(estado, 200)
        self.assertIn("Laboratorio de prueba", texto)
        self.assertIn("orden=nombre", texto)
        estado, texto, _ = self._pedir("/activos?orden=tipo&por_pagina=5")
        self.assertEqual(estado, 200)
        for diseno in ("Flujo", "Radial", "Red viva", "Árbol",
                       "Constelación"):
            self.assertIn(diseno, texto)


if __name__ == "__main__":
    unittest.main()
