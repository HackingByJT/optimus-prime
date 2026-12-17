"""Pruebas Fase 6.1: distribuidor, plantillas, API, WiFi y ataque.

Sin red, sin Docker y sin hardware WiFi: parsers y falsos inyectados.
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

from optimus.ataque import forma_de_ataque
from optimus.benchmark import importar_optimus
from optimus.cli import main
from optimus.contrato import ContratoInvalido, validar_contrato
from optimus.corrida import Corrida
from optimus.distribuidor import (Distribuidor, Trabajo,
                                  acciones_seguimiento)
from optimus.ejecutor_sandbox import (ArgvRechazado, EjecutorSandbox,
                                      validar_argv)
from optimus.especialistas import (ESPECIALISTAS_API, acciones_desde_openapi,
                                   parsear_openapi)
from optimus.estado import Estado
from optimus.evidencia import verificar as verificar_evidencia
from optimus.modelos import ClienteModelo
from optimus.navegador import NavegadorNoDisponible, visitar_con_navegador
from optimus.orquestador import Orquestador
from optimus.plantillas import (PLANTILLAS, acciones_plantillas,
                                jwt_hs256_con_clave_publica,
                                listar_plantillas)
from optimus.wifi import (EspecialistaWiFi, analizar_wifi,
                          parsear_aircrack, parsear_airodump_csv,
                          parsear_wash)
from tests.ayudantes import contrato_prueba

BASE = "http://10.77.0.1:3000"
BSSID = "AA:BB:CC:DD:EE:FF"


def _entorno(cliente=None, contrato=None):
    estado = Estado(":memory:")
    orquestador = Orquestador(estado, cliente_modelo=cliente)
    encargo_id = orquestador.crear_encargo(contrato or contrato_prueba())
    return estado, orquestador, encargo_id


CSV_AIRODUMP = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, 2026-12-16 22:00:00, 2026-12-16 22:01:00, 6, 130, WPA2, CCMP, PSK, -40, 100, 0, 0.0.0.0, 9, CasaLab, 
11:22:33:44:55:66, 2026-12-16 22:00:00, 2026-12-16 22:01:00, 6, 54, WEP, WEP, OPN, -70, 50, 0, 0.0.0.0, 9, CasaLab, 
99:88:77:66:55:44, 2026-12-16 22:00:00, 2026-12-16 22:01:00, 11, 130, WPA2, TKIP, PSK, -80, 10, 0, 0.0.0.0, 7, Vecino, 

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
DE:AD:BE:EF:00:01, 2026-12-16 22:00:00, 2026-12-16 22:01:00, -50, 20, AA:BB:CC:DD:EE:FF, CasaLab
DE:AD:BE:EF:00:02, 2026-12-16 22:00:00, 2026-12-16 22:01:00, -60, 5, 99:88:77:66:55:44, Vecino
"""


class TestPlantillas(unittest.TestCase):
    def test_catalogo_completo_y_argv_validos(self):
        claves = {p.clave for p in listar_plantillas()}
        self.assertTrue({
            "cabeceras-seguridad", "cors-origen-reflejado",
            "jwt-alg-none", "jwt-confusion-clave-publica",
            "idor-lectura", "mass-assignment-registro", "open-redirect",
            "ssrf-destino-contrato", "subida-archivos-superficie",
            "rutas-sensibles", "graphql-introspeccion", "api-metodos",
        } <= claves)
        for plantilla, argv in acciones_plantillas("10.77.0.1", 3000):
            objetivo = validar_argv(argv)
            self.assertEqual(objetivo.host, "10.77.0.1")
            self.assertEqual(objetivo.puerto, 3000)
            self.assertTrue(plantilla.indicador)
            self.assertTrue(plantilla.correccion)

    def test_parametros_acotados(self):
        argv = PLANTILLAS["idor-lectura"].acciones(
            "10.77.0.1", 3000, recurso="/api/Basket", id=5)
        self.assertIn("/api/Basket/5", argv[0][-1])
        with self.assertRaises(ValueError):
            PLANTILLAS["idor-lectura"].acciones(
                "10.77.0.1", 3000, recurso="/../etc")

    def test_jwt_hs256_con_clave_publica(self):
        token = jwt_hs256_con_clave_publica(
            b"clave-publica-de-laboratorio", {"data": {"role": "admin"}})
        self.assertEqual(len(token.split(".")), 3)

    def test_navegador_gancho_sin_chromium(self):
        with self.assertRaises(NavegadorNoDisponible):
            visitar_con_navegador(f"{BASE}/")


class TestArsenal61(unittest.TestCase):
    def test_hydra_acotado(self):
        objetivo = validar_argv([
            "hydra", "-L", "/usr/share/optimus/usuarios.txt",
            "-P", "/usr/share/optimus/claves.txt", "-t", "2",
            "-s", "3000", "10.77.0.1", "http-get"])
        self.assertEqual((objetivo.host, objetivo.puerto),
                         ("10.77.0.1", 3000))
        for argv in (
                ["hydra", "-L", "/usr/share/wordlists/rockyou.txt",
                 "-P", "/usr/share/optimus/claves.txt",
                 "10.77.0.1", "ssh"],
                ["hydra", "-l", "admin", "-P",
                 "/usr/share/optimus/claves.txt", "-t", "64",
                 "10.77.0.1", "ssh"],
                ["hydra", "-l", "admin", "-P",
                 "/usr/share/optimus/claves.txt", "10.77.0.1", "smb"]):
            with self.assertRaises(ArgvRechazado):
                validar_argv(argv)

    def test_ffuf_y_testssl(self):
        self.assertEqual(validar_argv([
            "ffuf", "-u", f"{BASE}/FUZZ",
            "-w", "/usr/share/optimus/wordlist.txt",
            "-rate", "5"]).host, "10.77.0.1")
        with self.assertRaises(ArgvRechazado):  # sin -rate
            validar_argv(["ffuf", "-u", f"{BASE}/FUZZ",
                          "-w", "/usr/share/optimus/wordlist.txt"])
        with self.assertRaises(ArgvRechazado):  # proxy fuera
            validar_argv(["ffuf", "-u", f"{BASE}/FUZZ",
                          "-w", "/usr/share/optimus/wordlist.txt",
                          "-rate", "5", "-x", "http://127.0.0.1:8080"])
        self.assertEqual(validar_argv([
            "testssl.sh", "--quiet", "--protocols", "--headers",
            "10.77.0.1:3000"]).puerto, 3000)
        with self.assertRaises(ArgvRechazado):
            validar_argv(["testssl.sh", "--jsonfile", "/tmp/x.json",
                          "10.77.0.1:3000"])

    def test_ritmo_contrato_corta_hydra_y_ffuf(self):
        estado, orquestador, encargo_id = _entorno()
        llamados = []
        ejecutor = EjecutorSandbox(
            orquestador,
            proceso=lambda a, t: llamados.append(a) or (0, ""))
        # Contrato de prueba: ritmo 5/s.
        resultado = ejecutor.ejecutar(encargo_id, [
            "ffuf", "-u", f"{BASE}/FUZZ",
            "-w", "/usr/share/optimus/wordlist.txt", "-rate", "9"])
        self.assertEqual(resultado["estado"], "denegado")
        self.assertIn("ritmo del contrato", resultado["motivo"])
        self.assertEqual(llamados, [])

    def test_gobuster_vhost(self):
        self.assertEqual(validar_argv([
            "gobuster", "vhost", "-u", f"{BASE}/",
            "-w", "/usr/share/optimus/wordlist.txt",
            "--append-domain"]).host, "10.77.0.1")


class TestApi(unittest.TestCase):
    def test_especialistas_api_argv_validos(self):
        self.assertEqual(set(ESPECIALISTAS_API),
                         {"api-rest", "api-graphql"})
        for especialista in ESPECIALISTAS_API.values():
            acciones = (especialista.acciones_base("10.77.0.1", 3000, 5)
                        if especialista.clave == "api-rest"
                        else especialista.acciones_base("10.77.0.1", 3000))
            for argv in acciones:
                self.assertEqual(validar_argv(argv).host, "10.77.0.1")

    def test_openapi_descubrimiento_acotado(self):
        endpoints = parsear_openapi({"paths": {
            "/api/Users/{id}": {"get": {}, "delete": {}},
            "/api/Products": {"get": {}, "post": {}},
            "../etc/passwd": {"get": {}},
            "https://evil.example/x": {"get": {}},
        }})
        self.assertEqual([e["ruta"] for e in endpoints],
                         ["/api/Products", "/api/Users/{id}"])
        acciones = acciones_desde_openapi("10.77.0.1", 3000, endpoints)
        self.assertTrue(any("/api/Users/1" in a[-1] for a in acciones))
        for argv in acciones:
            self.assertEqual(validar_argv(argv).host, "10.77.0.1")


class TestDistribuidor(unittest.TestCase):
    def test_reparto_dedup_y_concurrencia(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutados = []

        def proceso(argv, timeout):
            ejecutados.append(argv)
            return 0, "HTTP/1.1 200 OK"

        distribuidor = Distribuidor(
            orquestador, EjecutorSandbox(orquestador, proceso=proceso),
            concurrencia=4)
        trabajos = distribuidor.trabajos_para_objetivo(
            "10.77.0.1", 3000, fase="web", ritmo=5)
        funciones = {t.funcion for t in trabajos}
        self.assertTrue({"inyeccion", "api-rest", "api-graphql"}
                        <= funciones)
        self.assertTrue(any(t.tecnica.startswith("plantilla:")
                            for t in trabajos))
        encolados = distribuidor.encolar_muchos(trabajos)
        self.assertEqual(distribuidor.encolar_muchos(trabajos), 0)
        resultados = distribuidor.ejecutar(
            encargo_id, simulacion=False, max_acciones=10)
        self.assertEqual(len(resultados), 10)
        self.assertLess(encolados, len(trabajos) + 1)
        self.assertTrue(distribuidor.contexto.resumen())

    def test_concurrencia_4_estado_en_disco_sin_error_sqlite(self):
        # Regresión VPS 2026-12-16: --distribuidor --concurrencia 4
        # explotó con sqlite3.ProgrammingError «SQLite objects created
        # in a thread can only be used in that same thread» al llamar
        # obtener_encargo desde los hilos del pool. Estado real en
        # disco + barrera que fuerza 4 trabajos simultáneos.
        with tempfile.TemporaryDirectory() as tmp:
            ruta_estado = Path(tmp) / "estado.db"
            ruta_evidencia = Path(tmp) / "evidencia.jsonl"
            estado = Estado(ruta_estado)
            orquestador = Orquestador(
                estado, ruta_evidencia=ruta_evidencia)
            encargo_id = orquestador.crear_encargo(contrato_prueba())
            barrera = threading.Barrier(4)
            hilos = set()
            lock = threading.Lock()

            def proceso(argv, timeout):
                with lock:
                    hilos.add(threading.get_ident())
                # Sin concurrencia real esto agota el timeout y falla.
                barrera.wait(timeout=10)
                return 0, "HTTP/1.1 200 OK"

            distribuidor = Distribuidor(
                orquestador,
                EjecutorSandbox(orquestador, proceso=proceso),
                concurrencia=4)
            for i in range(16):
                distribuidor.encolar(Trabajo(
                    "inyeccion", "curl",
                    ["curl", "-s", f"{BASE}/ruta-{i}"]))
            resultados = distribuidor.ejecutar(
                encargo_id, simulacion=False)
            self.assertEqual(len(resultados), 16)
            self.assertTrue(all(r["estado"] == "ejecutado"
                                for r in resultados))
            self.assertGreaterEqual(len(hilos), 2)
            acciones = estado.listar_eventos(encargo_id, "accion_sandbox")
            self.assertEqual(len(acciones), 16)
            ok, errores = verificar_evidencia(ruta_evidencia)
            self.assertTrue(ok, errores)
            estado.cerrar()

    def test_fuera_de_alcance_denegado_sin_ejecutar(self):
        estado, orquestador, encargo_id = _entorno()
        llamados = []
        distribuidor = Distribuidor(
            orquestador,
            EjecutorSandbox(
                orquestador,
                proceso=lambda a, t: llamados.append(a) or (0, "")),
            concurrencia=2)
        distribuidor.encolar(Trabajo(
            "inyeccion", "curl", ["curl", "-s", "http://8.8.8.8:3000/"]))
        resultados = distribuidor.ejecutar(encargo_id, simulacion=False)
        self.assertEqual(resultados[0]["estado"], "denegado")
        self.assertEqual(llamados, [])

    def test_parada_global(self):
        estado, orquestador, encargo_id = _entorno()
        distribuidor = Distribuidor(
            orquestador, EjecutorSandbox(orquestador), concurrencia=1)
        distribuidor.encolar(Trabajo(
            "recon", "curl", ["curl", "-s", f"{BASE}/"]))
        distribuidor.parada_global(encargo_id)
        resultados = distribuidor.ejecutar(encargo_id, simulacion=True)
        self.assertEqual(resultados[0]["estado"], "detenido")

    def test_encadenado_por_clase(self):
        jwt = acciones_seguimiento(
            {"titulo": "JWT alg=none aceptado"}, "10.77.0.1", 3000)
        self.assertTrue(any("api/Users" in " ".join(t.argv)
                            for t in jwt))
        expuesto = acciones_seguimiento(
            {"titulo": "Endpoint API expuesto"}, "10.77.0.1", 3000)
        self.assertTrue(any("/api/Users/1" in t.argv[-1]
                            for t in expuesto))
        for trabajo in jwt + expuesto:
            self.assertEqual(validar_argv(trabajo.argv).host, "10.77.0.1")


class TestWifi(unittest.TestCase):
    def _contrato_wifi(self):
        return contrato_prueba(objetivos=[
            {"tipo": "wifi", "valor": "CasaLab", "bssid": BSSID},
            {"tipo": "ip", "valor": "10.77.0.1", "puertos": [3000]},
        ])

    def test_contrato_wifi_valido_e_invalido(self):
        contrato = validar_contrato(self._contrato_wifi())
        self.assertTrue(contrato.permite_objetivo("CasaLab"))
        self.assertTrue(contrato.permite_objetivo(BSSID.lower()))
        self.assertFalse(contrato.permite_objetivo("Vecino"))
        with self.assertRaises(ContratoInvalido):
            validar_contrato(contrato_prueba(objetivos=[
                {"tipo": "wifi", "valor": "CasaLab", "bssid": "no-mac"}]))

    def test_parser_y_analisis_solo_red_propia(self):
        inventario = parsear_airodump_csv(CSV_AIRODUMP)
        self.assertEqual(len(inventario["aps"]), 3)
        self.assertEqual(len(inventario["clientes"]), 2)
        resultado = analizar_wifi(
            inventario, [{"valor": "CasaLab", "bssid": BSSID}],
            wps=parsear_wash(
                f"{BSSID} 6 -40 1.0 No CasaLab\n"
                "99:88:77:66:55:44 11 -80 1.0 No Vecino"))
        self.assertEqual(len(resultado["aps_propios"]), 1)
        self.assertEqual(resultado["aps_ajenos_no_auditados"], 1)
        self.assertEqual(len(resultado["clientes_asociados"]), 1)
        titulos = " ".join(h["titulo"] for h in resultado["hallazgos"])
        self.assertIn("gemelo/rogue", titulos)
        self.assertIn("WPS activo", titulos)
        self.assertNotIn("Vecino", titulos)

    def test_argv_wifi_y_deauth_prohibido(self):
        especialista = EspecialistaWiFi()
        for argv in especialista.acciones_base("CasaLab", BSSID):
            validar_argv(argv)
        for argv in (
                ["aireplay-ng", "--deauth", "10", "-a", BSSID, "wlan0mon"],
                ["reaver", "-i", "wlan0mon", "-b", BSSID],
                ["airodump-ng", "--bssid", BSSID, "--deauth", "wlan0mon"],
                ["aircrack-ng", "-w", "/usr/share/wordlists/rockyou.txt",
                 "-b", BSSID, "/tmp/x.cap"]):
            with self.assertRaises(ArgvRechazado):
                validar_argv(argv)
        self.assertEqual(
            parsear_aircrack("KEY FOUND! [ clave-lab ]"),
            {"encontrada": True, "clave": "clave-lab"})

    def test_escaneo_wifi_exige_red_en_contrato(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: (0, ""))
        resultado = ejecutor.ejecutar(
            encargo_id, ["wash", "-i", "wlan0mon", "-s", "10"],
            simulacion=True)
        self.assertEqual(resultado["estado"], "denegado")
        estado2, orquestador2, encargo2 = _entorno(
            contrato=self._contrato_wifi())
        ejecutor2 = EjecutorSandbox(
            orquestador2, proceso=lambda a, t: (0, ""))
        resultado2 = ejecutor2.ejecutar(
            encargo2, ["wash", "-i", "wlan0mon", "-s", "10"],
            simulacion=True)
        self.assertEqual(resultado2["estado"], "simulado")
        # Plan incluye tarea wifi.
        fases = {t.fase for t in estado2.listar_tareas(encargo2)}
        self.assertIn("wifi", fases)


class TestFormaAtaque(unittest.TestCase):
    def test_forma_por_clase_con_objetivo_contrato(self):
        forma = forma_de_ataque({
            "titulo": "JWT alg=none aceptado", "cwe": "CWE-347",
            "host": "10.77.0.1", "puerto": 3000})
        self.assertTrue(forma["como_se_ataca"])
        self.assertIn("10.77.0.1:3000", forma["comando"])
        self.assertTrue(forma["confirmacion"])
        self.assertTrue(forma["como_se_corrige"])
        wifi = forma_de_ataque({"titulo": "WPS activo en CasaLab",
                                "host": BSSID, "puerto": None})
        self.assertIn("Sin deauth", " ".join(wifi["como_se_ataca"]))

    def test_informe_y_json_con_forma_y_benchmark(self):
        def transporte(url, cabeceras, cuerpo, timeout):
            sistema = cuerpo["messages"][0]["content"]
            if sistema.startswith("Analiza las salidas"):
                texto = json.dumps({"hallazgos": [{
                    "titulo": "JWT alg=none aceptado",
                    "severidad": "critica", "cwe": "CWE-347",
                    "descripcion": "token sin firma aceptado",
                    "evidencia": "HTTP 200 whoami"}]})
            else:
                texto = json.dumps({"acciones": []})
            return {"choices": [{"message": {"content": texto}}],
                    "usage": {"prompt_tokens": 100,
                              "prompt_cache_hit_tokens": 0,
                              "completion_tokens": 50}}

        cliente = ClienteModelo(
            transporte=transporte, reintentos=0, espera_s=0,
            entorno={"DEEPSEEK_API_KEY": "x"})
        estado, orquestador, encargo_id = _entorno(cliente)
        orquestador.fijar_presupuesto(encargo_id, 0.50)
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: (0, "HTTP/1.1 200 OK"))
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=False, iteraciones=1,
                distribuidor=True, concurrencia=3,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
            informe = (Path(tmp) / "informe.md").read_text(
                encoding="utf-8")
            datos = json.loads((Path(tmp) / "optimus.json").read_text(
                encoding="utf-8"))
        self.assertTrue(resumen["distribuidor"])
        self.assertGreaterEqual(resumen["hallazgos"], 1)
        self.assertIn("**Cómo se ataca**", informe)
        self.assertIn("**Cómo se corrige:**", informe)
        self.assertIn("forma_ataque", datos["hallazgos"][0])
        resultado = importar_optimus(datos)
        self.assertIsNotNone(resultado.hallazgos[0].forma_ataque)

    def test_cli_plantillas_y_wifi(self):
        self.assertEqual(main(["plantillas", "listar"]), 0)
        self.assertEqual(main(["--lang", "en", "templates", "list"]), 0)
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "wifi.csv"
            ruta.write_text(CSV_AIRODUMP, encoding="utf-8")
            self.assertEqual(main([
                "wifi", "analizar-csv", str(ruta),
                "--ssid", "CasaLab", "--bssid", BSSID]), 0)


if __name__ == "__main__":
    unittest.main()
