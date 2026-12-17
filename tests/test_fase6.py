"""Pruebas Fase 6: arsenal ampliado, especialistas OWASP e iteraciones."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from optimus.corrida import Corrida
from optimus.ejecutor_sandbox import (ArgvRechazado, EjecutorSandbox,
                                      validar_argv)
from optimus.especialistas import ESPECIALISTAS_OWASP, acciones_recon_base
from optimus.estado import Estado
from optimus.modelos import ClienteModelo
from optimus.orquestador import Orquestador

from tests.ayudantes import contrato_prueba

BASE = "http://10.77.0.1:3000"


def _entorno(cliente=None):
    estado = Estado(":memory:")
    orquestador = Orquestador(estado, cliente_modelo=cliente)
    encargo_id = orquestador.crear_encargo(contrato_prueba())
    return estado, orquestador, encargo_id


class TestArsenalAmpliado(unittest.TestCase):
    def test_whatweb_y_nikto(self):
        self.assertEqual(
            validar_argv(["whatweb", "-a", "3", f"{BASE}/"]).host,
            "10.77.0.1")
        objetivo = validar_argv(
            ["nikto", "-h", BASE, "-maxtime", "90s", "-nointeractive"])
        self.assertEqual((objetivo.host, objetivo.puerto),
                         ("10.77.0.1", 3000))

    def test_sqlmap_acotado(self):
        objetivo = validar_argv(
            ["sqlmap", "-u", f"{BASE}/rest/products/search?q=test",
             "--batch", "--level", "2", "--risk", "1",
             "--technique", "BEU", "--threads", "2", "--banner"])
        self.assertEqual(objetivo.accion, "explotacion")

    def test_sqlmap_exfiltracion_rechazada(self):
        for flag in ("--dump", "--dump-all", "--os-shell",
                     "--file-read", "--sql-shell", "--passwords",
                     "--proxy"):
            with self.assertRaises(ArgvRechazado, msg=flag):
                validar_argv(["sqlmap", "-u", f"{BASE}/?q=1", flag])

    def test_sqlmap_limites(self):
        for argv in (["sqlmap", "-u", f"{BASE}/?q=1", "--level", "5"],
                     ["sqlmap", "-u", f"{BASE}/?q=1", "--risk", "3"],
                     ["sqlmap", "-u", f"{BASE}/?q=1", "--threads", "50"],
                     ["sqlmap", "-u", f"{BASE}/?q=1",
                      "--technique", "T"],
                     ["sqlmap", "--batch"]):
            with self.assertRaises(ArgvRechazado, msg=str(argv)):
                validar_argv(argv)

    def test_gobuster_wordlist_cerrada(self):
        objetivo = validar_argv(
            ["gobuster", "dir", "-u", f"{BASE}/",
             "-w", "/usr/share/optimus/wordlist.txt", "-t", "5"])
        self.assertEqual(objetivo.accion, "reconocimiento")
        for argv in (["gobuster", "dir", "-u", f"{BASE}/",
                      "-w", "/etc/passwd"],
                     ["gobuster", "dns", "-d", "ejemplo.com"],
                     ["gobuster", "dir", "-u", f"{BASE}/",
                      "-w", "/usr/share/optimus/wordlist.txt",
                      "-t", "100"],
                     ["gobuster", "dir", "-u", f"{BASE}/",
                      "-w", "/usr/share/optimus/wordlist.txt", "-r"]):
            with self.assertRaises(ArgvRechazado, msg=str(argv)):
                validar_argv(argv)

    def test_nmap_scripts_lista_cerrada(self):
        objetivo = validar_argv(
            ["nmap", "--script", "http-title,http-headers",
             "-p", "3000", "10.77.0.1"])
        self.assertEqual(objetivo.puerto, 3000)
        for scripts in ("vuln", "exploit", "http-title,brute",
                        "smb-vuln-ms17-010"):
            with self.assertRaises(ArgvRechazado, msg=scripts):
                validar_argv(["nmap", "--script", scripts, "10.77.0.1"])

    def test_curl_metodos_cabeceras_cuerpo(self):
        objetivo = validar_argv(
            ["curl", "-s", "-i", "-X", "POST",
             "-H", "Content-Type: application/json",
             "-b", "token=abc", "-d", '{"email":"a@b.c"}',
             f"{BASE}/rest/user/login"])
        self.assertEqual(objetivo.host, "10.77.0.1")
        for argv in (["curl", "-X", "TRACE", f"{BASE}/"],
                     ["curl", "-d", "x" * 5000, f"{BASE}/"],
                     ["curl", "-H", "X: " + "y" * 2000, f"{BASE}/"],
                     ["curl", "-L", f"{BASE}/"],
                     ["curl", "--upload-file", "/etc/passwd",
                      f"{BASE}/"]):
            with self.assertRaises(ArgvRechazado, msg=str(argv)[:60]):
                validar_argv(argv)

    def test_nikto_whatweb_rechazos(self):
        for argv in (["nikto", "-h", BASE, "-o", "/tmp/x"],
                     ["nikto", "-h", BASE, "-followredirects"],
                     ["nikto", "-maxtime", "90s"],
                     ["whatweb", "-a", "4", f"{BASE}/"],
                     ["whatweb", "--log-json", "/tmp/x", f"{BASE}/"]):
            with self.assertRaises(ArgvRechazado, msg=str(argv)):
                validar_argv(argv)

    def test_fuera_de_alcance_no_ejecuta(self):
        estado, orquestador, encargo_id = _entorno()
        llamados = []
        ejecutor = EjecutorSandbox(
            orquestador,
            proceso=lambda a, t: llamados.append(a) or (0, ""))
        resultado = ejecutor.ejecutar(
            encargo_id,
            ["sqlmap", "-u", "http://8.8.8.8:3000/?q=1", "--batch"])
        self.assertEqual(resultado["estado"], "denegado")
        self.assertEqual(llamados, [])


class TestEspecialistasOWASP(unittest.TestCase):
    def test_seis_clases_con_prompt_y_acciones_validas(self):
        self.assertEqual(
            set(ESPECIALISTAS_OWASP),
            {"inyeccion", "xss", "autenticacion-jwt",
             "control-acceso-idor", "exposicion-datos", "ssrf-subida"})
        for especialista in ESPECIALISTAS_OWASP.values():
            self.assertTrue(especialista.prompt)
            acciones = especialista.acciones_base("10.77.0.1", 3000)
            self.assertTrue(acciones)
            for argv in acciones:
                objetivo = validar_argv(argv)
                self.assertEqual(objetivo.host, "10.77.0.1")
                self.assertEqual(objetivo.puerto, 3000)

    def test_recon_base_valida(self):
        for argv in acciones_recon_base("10.77.0.1", 3000):
            self.assertEqual(validar_argv(argv).host, "10.77.0.1")


def _cliente_iterativo():
    """Modelo falso: propone una acción nueva por iteración."""
    contador = {"n": 0}

    def transporte(url, cabeceras, cuerpo, timeout):
        sistema = cuerpo["messages"][0]["content"]
        if sistema.startswith("Analiza las salidas"):
            texto = json.dumps({"hallazgos": []})
        else:
            contador["n"] += 1
            texto = json.dumps({"acciones": [{"argv": [
                "curl", "-s",
                f"{BASE}/ruta-iteracion-{contador['n']}"]}]})
        return {"choices": [{"message": {"content": texto}}],
                "usage": {"prompt_tokens": 100,
                          "prompt_cache_hit_tokens": 0,
                          "completion_tokens": 50}}

    return ClienteModelo(transporte=transporte, reintentos=0,
                         espera_s=0, entorno={"DEEPSEEK_API_KEY": "x"})


class TestIteraciones(unittest.TestCase):
    def _corrida(self, iteraciones, max_acciones=120, tope=0.50):
        estado, orquestador, encargo_id = _entorno(_cliente_iterativo())
        orquestador.fijar_presupuesto(encargo_id, tope)
        ejecutados = []

        def proceso(argv, timeout):
            ejecutados.append(argv)
            return 0, "HTTP/1.1 200 OK"

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=False,
                iteraciones=iteraciones,
                max_acciones_total=max_acciones,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
            datos = json.loads(
                (Path(tmp) / "optimus.json").read_text(encoding="utf-8"))
        return estado, encargo_id, ejecutados, resumen, datos

    def test_tres_iteraciones_mas_acciones_que_una(self):
        _, _, ejecutados_1, _, _ = self._corrida(iteraciones=1)
        _, _, ejecutados_3, resumen, datos = self._corrida(iteraciones=3)
        self.assertGreater(len(ejecutados_3), len(ejecutados_1))
        self.assertEqual(datos["iteraciones"], 3)
        # -1: la sonda nc -z de verificación previa del objetivo.
        self.assertEqual(resumen["acciones_totales"],
                         len(ejecutados_3) - 1)

    def test_sin_duplicados_entre_iteraciones(self):
        _, _, ejecutados, _, _ = self._corrida(iteraciones=3)
        textos = [" ".join(argv) for argv in ejecutados]
        self.assertEqual(len(textos), len(set(textos)))

    def test_tope_acciones_totales(self):
        _, _, ejecutados, resumen, _ = self._corrida(
            iteraciones=3, max_acciones=10)
        # +1: la sonda nc -z de verificación previa del objetivo.
        self.assertLessEqual(len(ejecutados), 11)
        self.assertLessEqual(resumen["acciones_totales"], 10)

    def test_tope_gasto_corta_corrida_parcial(self):
        # Tope diminuto: la primera llamada ya lo supera y la corrida
        # queda parcial sin seguir gastando.
        _, _, _, resumen, _ = self._corrida(iteraciones=3, tope=0.0001)
        self.assertTrue(resumen["parcial"])

    def test_iteraciones_invalidas(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(orquestador)
        with self.assertRaises(ValueError):
            Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, iteraciones=0)
        with self.assertRaises(ValueError):
            Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, iteraciones=11)

    def test_simulacion_especialistas_sin_modelo(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador,
            proceso=lambda a, t: self.fail("simulación no ejecuta"))
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=True, iteraciones=3,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
        # Acciones base de recon + 6 clases, sin duplicados.
        self.assertGreaterEqual(resumen["acciones_totales"], 25)
        self.assertEqual(resumen["hallazgos"], 0)
        self.assertEqual(resumen["costo_usd"], 0)


if __name__ == "__main__":
    unittest.main()
