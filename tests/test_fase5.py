"""Pruebas Fase 5: MCP, ejecutor sandbox y corrida (sin red ni Docker)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from optimus.corrida import Corrida
from optimus.ejecutor_sandbox import (ArgvRechazado, EjecutorSandbox,
                                      validar_argv)
from optimus.estado import Estado
from optimus.mcp_server import ServidorMCP
from optimus.modelos import ClienteModelo
from optimus.orquestador import Orquestador

from tests.ayudantes import contrato_prueba


def _entorno(cliente=None):
    estado = Estado(":memory:")
    orquestador = Orquestador(estado, cliente_modelo=cliente)
    encargo_id = orquestador.crear_encargo(contrato_prueba())
    return estado, orquestador, encargo_id


class TestValidarArgv(unittest.TestCase):
    def test_curl_extrae_objetivo(self):
        objetivo = validar_argv(
            ["curl", "-s", "-i", "--max-time", "10",
             "http://10.77.0.1:3000/rest/products/search?q=x"])
        self.assertEqual((objetivo.host, objetivo.puerto),
                         ("10.77.0.1", 3000))
        self.assertEqual(objetivo.accion, "explotacion")

    def test_nmap_y_nc(self):
        self.assertEqual(
            validar_argv(["nmap", "-sT", "-Pn", "-p", "3000",
                          "10.77.0.1"]).puerto, 3000)
        self.assertEqual(
            validar_argv(["nc", "-z", "-w", "3", "10.77.0.1",
                          "3000"]).host, "10.77.0.1")

    def test_shell_y_metacaracteres_rechazados(self):
        for argv in (["bash", "-c", "id"],
                     ["sh", "-c", "curl http://10.77.0.1:3000/"],
                     ["curl", "http://10.77.0.1:3000/;id"],
                     ["curl", "http://10.77.0.1:3000/$(id)"],
                     ["curl", "http://10.77.0.1:3000/", "&&", "id"],
                     ["/usr/bin/curl", "http://10.77.0.1:3000/"]):
            with self.assertRaises(ArgvRechazado, msg=str(argv)):
                validar_argv(argv)

    def test_binario_y_flags_no_permitidos(self):
        for argv in (["wget", "http://10.77.0.1:3000/"],
                     ["nmap", "--script", "vuln", "10.77.0.1"],
                     ["nmap", "-oN", "/tmp/x", "10.77.0.1"],
                     ["curl", "-o", "/tmp/x", "http://10.77.0.1:3000/"],
                     ["curl", "--upload-file", "/etc/passwd",
                      "http://10.77.0.1:3000/"],
                     ["nc", "10.77.0.1", "3000"],
                     ["dig", "@8.8.8.8", "example.com", "+trace"]):
            with self.assertRaises(ArgvRechazado, msg=str(argv)):
                validar_argv(argv)


class TestEjecutorSandbox(unittest.TestCase):
    def test_fuera_de_alcance_no_ejecuta(self):
        estado, orquestador, encargo_id = _entorno()
        llamadas = []
        ejecutor = EjecutorSandbox(
            orquestador,
            proceso=lambda argv, timeout: llamadas.append(argv) or (0, "ok"))
        resultado = ejecutor.ejecutar(
            encargo_id, ["curl", "-s", "http://8.8.8.8:3000/"])
        self.assertEqual(resultado["estado"], "denegado")
        self.assertEqual(llamadas, [])
        self.assertTrue(estado.listar_eventos(encargo_id, "denegacion"))

    def test_en_alcance_ejecuta_en_contenedor_y_registra(self):
        estado, orquestador, encargo_id = _entorno()
        vistos = []

        def proceso(argv, timeout):
            vistos.append((argv, timeout))
            return 0, "HTTP/1.1 200 OK"

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        resultado = ejecutor.ejecutar(
            encargo_id, ["curl", "-s", "-i", "http://10.77.0.1:3000/"])
        self.assertEqual(resultado["estado"], "ejecutado")
        self.assertEqual(vistos[0][0][:5],
                         ["docker", "exec", "--user", "operador",
                          "optimus-sandbox"])
        eventos = estado.listar_eventos(encargo_id, "accion_sandbox")
        self.assertEqual(len(eventos), 1)
        self.assertIn("200 OK", eventos[0].datos["salida"])

    def test_simulacion_no_toca_proceso(self):
        _, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador,
            proceso=lambda a, t: self.fail("no debe ejecutar"))
        resultado = ejecutor.ejecutar(
            encargo_id, ["nc", "-z", "10.77.0.1", "3000"],
            simulacion=True)
        self.assertEqual(resultado["estado"], "simulado")

    def test_salida_truncada(self):
        _, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: (0, "x" * 500),
            max_salida=50)
        resultado = ejecutor.ejecutar(
            encargo_id, ["curl", "-s", "http://10.77.0.1:3000/"])
        self.assertTrue(resultado["truncada"])
        self.assertLess(len(resultado["salida"]), 100)


class TestMCP(unittest.TestCase):
    def _servidor(self):
        estado = Estado(":memory:")
        orquestador = Orquestador(estado)
        return estado, ServidorMCP(estado, orquestador)

    def _call(self, servidor, nombre, argumentos):
        respuesta = servidor.manejar({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": nombre, "arguments": argumentos}})
        return respuesta["result"]

    def test_handshake_y_tools(self):
        _, servidor = self._servidor()
        init = servidor.manejar({"jsonrpc": "2.0", "id": 0,
                                 "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"],
                         "optimus-prime")
        self.assertIsNone(servidor.manejar(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = servidor.manejar({"jsonrpc": "2.0", "id": 2,
                                  "method": "tools/list"})["result"]["tools"]
        nombres = {t["name"] for t in tools}
        self.assertTrue({"encargo_crear", "encargo_estado",
                         "presupuesto_ver", "presupuesto_fijar",
                         "tarea_listar", "hallazgo_listar",
                         "informe_generar", "benchmark_puntuar"} <= nombres)

    def test_stdio_json_rpc(self):
        _, servidor = self._servidor()
        entrada = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1,
                        "method": "initialize", "params": {}}) + "\n")
        salida = io.StringIO()
        servidor.servir(entrada, salida)
        self.assertIn("optimus-prime", salida.getvalue())

    def test_encargo_crear_exige_contrato_valido(self):
        estado, servidor = self._servidor()
        resultado = self._call(servidor, "encargo_crear",
                               {"contrato": {"nombre": "sin alcance"}})
        self.assertTrue(resultado["isError"])
        self.assertEqual(estado.listar_encargos(), [])
        ok = self._call(servidor, "encargo_crear",
                        {"contrato": contrato_prueba(),
                         "presupuesto_usd": 0.50})
        self.assertFalse(ok["isError"])
        self.assertEqual(ok["structuredContent"]["tareas"], 3)

    def test_accion_fuera_de_alcance_denegada(self):
        _, servidor = self._servidor()
        encargo_id = self._call(
            servidor, "encargo_crear",
            {"contrato": contrato_prueba()})["structuredContent"]["encargo_id"]
        fuera = self._call(servidor, "accion_proponer",
                           {"encargo_id": encargo_id, "host": "8.8.8.8",
                            "accion": "explotacion", "puerto": 3000})
        self.assertFalse(fuera["structuredContent"]["permitido"])
        dentro = self._call(servidor, "accion_proponer",
                            {"encargo_id": encargo_id,
                             "host": "10.77.0.1",
                             "accion": "explotacion", "puerto": 3000})
        self.assertTrue(dentro["structuredContent"]["permitido"])

    def test_presupuesto_tareas_e_informe(self):
        _, servidor = self._servidor()
        encargo_id = self._call(
            servidor, "encargo_crear",
            {"contrato": contrato_prueba()})["structuredContent"]["encargo_id"]
        self._call(servidor, "presupuesto_fijar",
                   {"encargo_id": encargo_id, "tope_usd": 0.50})
        presupuesto = self._call(
            servidor, "presupuesto_ver",
            {"encargo_id": encargo_id})["structuredContent"]
        self.assertEqual(presupuesto["tope_usd"], 0.50)
        tareas = self._call(
            servidor, "tarea_listar",
            {"encargo_id": encargo_id})["structuredContent"]["tareas"]
        self.assertEqual(len(tareas), 3)
        with tempfile.TemporaryDirectory() as tmp:
            import os
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                informe = self._call(
                    servidor, "informe_generar",
                    {"encargo_id": encargo_id})["structuredContent"]
            finally:
                os.chdir(cwd)
        self.assertIn("Informe de encargo", informe["contenido"])


def _cliente_falso(respuestas):
    cola = list(respuestas)

    def transporte(url, cabeceras, cuerpo, timeout):
        texto = cola.pop(0)
        return {"choices": [{"message": {"content": texto}}],
                "usage": {"prompt_tokens": 100,
                          "prompt_cache_hit_tokens": 0,
                          "completion_tokens": 50}}

    return ClienteModelo(transporte=transporte, reintentos=0,
                         espera_s=0, entorno={"DEEPSEEK_API_KEY": "x"})


class TestCorrida(unittest.TestCase):
    def test_simulada_de_punta_a_punta(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador,
            proceso=lambda a, t: self.fail("simulación no ejecuta"))
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=True,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
            datos = json.loads(
                (Path(tmp) / "optimus.json").read_text(encoding="utf-8"))
            self.assertTrue((Path(tmp) / "informe.md").exists())
        self.assertEqual(resumen["hallazgos"], 0)
        self.assertTrue(datos["simulacion"])
        self.assertEqual(datos["costo_usd"], 0)
        estados = {t.estado for t in estado.listar_tareas(encargo_id)}
        self.assertEqual(estados, {"completada"})

    def test_real_con_modelo_y_sandbox_falsos(self):
        # Fase 6: el modelo se consulta por unidad (recon + clases
        # OWASP); el falso responde según el prompt del sistema.
        estado_respuestas = {"hallazgo_dado": False}

        def transporte(url, cabeceras, cuerpo, timeout):
            sistema = cuerpo["messages"][0]["content"]
            if sistema.startswith("Analiza las salidas"):
                if estado_respuestas["hallazgo_dado"]:
                    texto = json.dumps({"hallazgos": []})
                else:
                    estado_respuestas["hallazgo_dado"] = True
                    texto = json.dumps({"hallazgos": [{
                        "titulo": "Falta cabecera CSP en Juice Shop",
                        "severidad": "media", "cwe": "CWE-693",
                        "descripcion": "Sin Content-Security-Policy",
                        "evidencia": "HTTP/1.1 200 OK sin CSP"}]})
            else:
                texto = json.dumps({"acciones": [
                    {"argv": ["curl", "-s", "http://8.8.8.8:3000/"]},
                    {"argv": ["bash", "-c", "id"]},
                ]})
            return {"choices": [{"message": {"content": texto}}],
                    "usage": {"prompt_tokens": 100,
                              "prompt_cache_hit_tokens": 0,
                              "completion_tokens": 50}}

        cliente = ClienteModelo(
            transporte=transporte, reintentos=0, espera_s=0,
            entorno={"DEEPSEEK_API_KEY": "x"})
        estado, orquestador, encargo_id = _entorno(cliente)
        orquestador.fijar_presupuesto(encargo_id, 0.50)
        ejecutados = []

        def proceso(argv, timeout):
            ejecutados.append(argv)
            return 0, "HTTP/1.1 200 OK\r\nContent-Type: text/html"

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=False, iteraciones=1,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
            datos = json.loads(
                (Path(tmp) / "optimus.json").read_text(encoding="utf-8"))
        # Solo lo autorizado se ejecutó en el sandbox: todo argv lleva
        # el blanco del contrato; 8.8.8.8 y bash quedaron denegados.
        self.assertTrue(ejecutados)
        for argv in ejecutados:
            self.assertIn("10.77.0.1", " ".join(argv))
            self.assertNotIn("bash", argv)
        # Fase 6.2: los detectores deterministas registran desde las
        # salidas además del hallazgo del modelo (sin duplicarlo).
        self.assertGreaterEqual(resumen["hallazgos"], 1)
        titulos = [h["titulo"] for h in datos["hallazgos"]]
        self.assertIn("Falta cabecera CSP en Juice Shop", titulos)
        self.assertGreater(datos["costo_usd"], 0)
        self.assertLess(datos["costo_usd"], 0.50)
        self.assertTrue(estado.listar_eventos(encargo_id, "denegacion"))


if __name__ == "__main__":
    unittest.main()
