"""Pruebas Fase 6.2: detectores deterministas + patrones Decepticon.

Cada detector dispara con salida realista y NO dispara con salida
limpia (control positivo/negativo). Integración: corrida falsa con
modelo que devuelve cero hallazgos registra los deterministas.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from optimus.corrida import Corrida, _parsear_json, _resumen_salida
from optimus.detectores import detectar, detectar_lote
from optimus.ejecutor_sandbox import EjecutorSandbox, validar_argv
from optimus.estado import Estado
from optimus.modelos import ClienteModelo, ErrorModelo
from optimus.orquestador import Orquestador

from tests.ayudantes import contrato_prueba

BASE = "http://10.77.0.1:3000"
HOST, PUERTO = "10.77.0.1", 3000


def _res(argv, salida, estado="ejecutado"):
    return {"argv": argv, "estado": estado, "codigo": 0,
            "salida": salida}


def _titulos(argv, salida):
    return [h["titulo"] for h in detectar(_res(argv, salida),
                                          HOST, PUERTO)]


LIMPIA = ("HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src "
          "'self'\r\nX-Content-Type-Options: nosniff\r\n"
          "X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n"
          "Permissions-Policy: camera=()\r\n"
          "Cross-Origin-Opener-Policy: same-origin\r\n"
          "Content-Type: text/html\r\n\r\n"
          "<html>ok</html>")


class TestDetectoresHTTP(unittest.TestCase):
    def test_cabeceras_ausentes_y_limpia(self):
        titulos = _titulos(["curl", "-s", "-i", f"{BASE}/"],
                           "HTTP/1.1 200 OK\r\nContent-Type: "
                           "text/html\r\n\r\n<html>")
        self.assertTrue(any("Cabeceras de seguridad" in t
                            for t in titulos))
        self.assertTrue(any("sin redirección a HTTPS" in t
                            for t in titulos))
        limpios = _titulos(["curl", "-s", "-i",
                            "https://10.77.0.1:443/"],
                           LIMPIA.replace(
                               "X-Frame-Options: DENY",
                               "X-Frame-Options: DENY\r\n"
                               "Strict-Transport-Security: max-age=1"))
        self.assertEqual(limpios, [])

    def test_cors_reflejado(self):
        argv = ["curl", "-s", "-i", "-H",
                "Origin: https://optimus.invalid", f"{BASE}/api/Users"]
        salida = ("HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: "
                  "https://optimus.invalid\r\n"
                  "Access-Control-Allow-Credentials: true\r\n\r\n[]")
        hallazgos = detectar(_res(argv, salida), HOST, PUERTO)
        cors = [h for h in hallazgos if "CORS" in h["titulo"]]
        self.assertEqual(cors[0]["severidad"], "alta")
        self.assertEqual(cors[0]["clase"], "control-acceso-idor")
        self.assertTrue(cors[0]["forma_ataque"]["como_se_ataca"])
        sin = _titulos(argv, "HTTP/1.1 200 OK\r\n"
                             "Access-Control-Allow-Origin: "
                             "https://propio.example\r\n\r\n[]")
        self.assertFalse(any("CORS" in t for t in sin))

    def test_rutas_sensibles_y_listado(self):
        for ruta, cuerpo in (
                ("/ftp", "acquisitions.md  coupons.txt"),
                ("/metrics", "# HELP http_requests_total"),
                ("/api-docs", "Swagger UI openapi"),
                ("/.git/HEAD", "ref: refs/heads/main"),
                ("/.env", "DB_PASSWORD=secreto"),
                ("/backup.zip", "PK\x03\x04")):
            titulos = _titulos(["curl", "-s", "-i", f"{BASE}{ruta}"],
                               f"HTTP/1.1 200 OK\r\n\r\n{cuerpo}")
            self.assertTrue(any("ruta sensible" in t for t in titulos),
                            ruta)
        no = _titulos(["curl", "-s", "-i", f"{BASE}/ftp"],
                      "HTTP/1.1 404 Not Found\r\n\r\nno")
        self.assertFalse(any("ruta sensible" in t for t in no))
        # SPA genérica en /api-docs no inventa hallazgo.
        spa = _titulos(["curl", "-s", "-i", f"{BASE}/api-docs"],
                       "HTTP/1.1 200 OK\r\n\r\n<html>app</html>")
        self.assertFalse(any("ruta sensible" in t for t in spa))
        listado = _titulos(["curl", "-s", "-i", f"{BASE}/ftp/"],
                           "HTTP/1.1 200 OK\r\n\r\n<title>Index of "
                           "/ftp</title>")
        self.assertTrue(any("listado de directorio" in t
                            for t in listado))

    def test_jwt_alg_none(self):
        from optimus.especialistas import _JWT_ALG_NONE
        argv = ["curl", "-s", "-i", "-H",
                f"Authorization: Bearer {_JWT_ALG_NONE}",
                f"{BASE}/rest/user/whoami"]
        titulos = _titulos(argv, 'HTTP/1.1 200 OK\r\n\r\n'
                                 '{"user":{"id":1,"role":"admin"}}')
        self.assertTrue(any("alg=none" in t for t in titulos))
        no = _titulos(argv, "HTTP/1.1 401 Unauthorized\r\n\r\n{}")
        self.assertFalse(any("JWT" in t for t in no))

    def test_sqli_error_login_y_nosql(self):
        error = _titulos(
            ["curl", "-s", "-i", f"{BASE}/rest/products/search?q=%27"],
            "HTTP/1.1 500\r\n\r\nSequelizeDatabaseError: SQLITE_ERROR: "
            "unrecognized token")
        self.assertTrue(any("Inyección SQL" in t for t in error))
        login = _titulos(
            ["curl", "-s", "-i", "-X", "POST", "-d",
             '{"email":"\' OR 1=1--","password":"x"}',
             f"{BASE}/rest/user/login"],
            'HTTP/1.1 200 OK\r\n\r\n{"authentication":{"token":"abc"}}')
        self.assertTrue(any("bypass" in t for t in login))
        nosql = _titulos(
            ["curl", "-s", "-i", "-X", "POST", "-d",
             '{"email":{"$ne":null},"password":{"$ne":null}}',
             f"{BASE}/rest/user/login"],
            'HTTP/1.1 200 OK\r\n\r\n{"authentication":{"token":"abc"}}')
        self.assertTrue(any("NoSQL" in t for t in nosql))
        limpio = _titulos(
            ["curl", "-s", "-i", "-X", "POST", "-d",
             '{"email":"a@b.c","password":"x"}',
             f"{BASE}/rest/user/login"],
            "HTTP/1.1 401 Unauthorized\r\n\r\n{}")
        self.assertEqual(limpio, [])

    def test_xss_redirect_metodos(self):
        xss = _titulos(
            ["curl", "-s", "-i",
             f"{BASE}/search?q=%3Coptimus-xss-7f3a%3E"],
            "HTTP/1.1 200 OK\r\n\r\nResultados para "
            "<optimus-xss-7f3a>")
        self.assertTrue(any("XSS" in t for t in xss))
        codificado = _titulos(
            ["curl", "-s", "-i",
             f"{BASE}/search?q=%3Coptimus-xss-7f3a%3E"],
            "HTTP/1.1 200 OK\r\n\r\n&lt;optimus-xss-7f3a&gt;")
        self.assertFalse(any("XSS" in t for t in codificado))
        redir = _titulos(
            ["curl", "-s", "-i",
             f"{BASE}/redirect?to=https://optimus.invalid/optimus-lab"
             "?pwned=https://github.com/juice-shop/juice-shop"],
            "HTTP/1.1 302 Found\r\nLocation: https://optimus.invalid/"
            "optimus-lab?pwned=https://github.com/juice-shop/"
            "juice-shop\r\n\r\n")
        self.assertTrue(any("Open redirect" in t for t in redir))
        metodos = _titulos(
            ["curl", "-s", "-i", "-X", "OPTIONS", f"{BASE}/api/Users"],
            "HTTP/1.1 200 OK\r\nAllow: GET, POST, PUT, DELETE, "
            "TRACE\r\n\r\n")
        self.assertTrue(any("Métodos HTTP peligrosos" in t
                            for t in metodos))

    def test_idor_mass_assignment_graphql_ssrf_subida(self):
        idor = _titulos(["curl", "-s", "-i", f"{BASE}/api/Users/1"],
                        'HTTP/1.1 200 OK\r\n\r\n{"data":{"id":1,'
                        '"email":"admin@juice-sh.op","role":"admin"}}')
        self.assertTrue(any("IDOR" in t for t in idor))
        mass = _titulos(
            ["curl", "-s", "-i", "-X", "POST", "-d",
             '{"email":"o@example.invalid","password":"x",'
             '"role":"admin"}', f"{BASE}/api/Users"],
            'HTTP/1.1 201 Created\r\n\r\n{"data":{"role":"admin"}}')
        self.assertTrue(any("Mass assignment" in t for t in mass))
        gql = _titulos(["curl", "-s", "-i", "-X", "POST", "-d",
                        '{"query":"{__schema{types{name}}}"}',
                        f"{BASE}/graphql"],
                       'HTTP/1.1 200 OK\r\n\r\n{"data":{"__schema":'
                       '{"types":[{"name":"User"}]}}}')
        self.assertTrue(any("GraphQL" in t for t in gql))
        ssrf = _titulos(
            ["curl", "-s", "-i", "-X", "POST", "-d",
             '{"imageUrl":"http://localhost:3000/robots.txt"}',
             f"{BASE}/profile/image/url"],
            "HTTP/1.1 200 OK\r\n\r\nUser-agent: *\nDisallow: /ftp")
        self.assertTrue(any("SSRF" in t for t in ssrf))
        subida = _titulos(["curl", "-s", "-i", f"{BASE}/file-upload"],
                          "HTTP/1.1 200 OK\r\n\r\nupload form")
        self.assertTrue(any("Subida de archivos" in t for t in subida))

    def test_hashes_stack_cookie(self):
        titulos = _titulos(
            ["curl", "-s", "-i", f"{BASE}/api/Users"],
            'HTTP/1.1 200 OK\r\nSet-Cookie: token=abc; Path=/\r\n\r\n'
            '{"password":"$2b$10$abcdefghijklmnopqrstuv",'
            '"totpSecret":"XYZ"}')
        self.assertTrue(any("hashes/secretos" in t for t in titulos))
        self.assertTrue(any("Cookie" in t for t in titulos))
        stack = _titulos(["curl", "-s", "-i", f"{BASE}/x"],
                         "HTTP/1.1 500\r\n\r\nat Object.<anonymous> "
                         "(/app/server.js:10:5)")
        self.assertTrue(any("traza de error" in t for t in stack))


class TestDetectoresHerramientas(unittest.TestCase):
    def test_sqlmap(self):
        salida = ("[INFO] the back-end DBMS is SQLite\n"
                  "Parameter: q (GET) is vulnerable")
        titulos = _titulos(["sqlmap", "-u", f"{BASE}/?q=1", "--batch"],
                           salida)
        self.assertTrue(any("sqlmap" in t for t in titulos))
        self.assertEqual(_titulos(["sqlmap", "-u", f"{BASE}/?q=1"],
                                  "all tested parameters do not "
                                  "appear to be injectable"), [])

    def test_hydra_redacta_clave(self):
        salida = ("[3000][http-post-form] host: 10.77.0.1   "
                  "login: admin   password: admin123\n"
                  "1 of 1 target successfully completed, "
                  "1 valid password found")
        hallazgos = detectar(_res(["hydra", "-l", "admin"], salida),
                             HOST, PUERTO)
        self.assertEqual(len(hallazgos), 1)
        self.assertNotIn("admin123", hallazgos[0]["evidencia"])
        self.assertEqual(_titulos(["hydra"], "0 valid passwords "
                                             "found"), [])

    def test_nikto_gobuster_ffuf(self):
        nikto = _titulos(
            ["nikto", "-h", BASE],
            "+ The anti-clickjacking X-Frame-Options header is not "
            "present.\n+ /ftp/: Directory indexing found.\n"
            "+ CVE-2021-44228: log4shell")
        self.assertGreaterEqual(len(nikto), 3)
        gob = _titulos(["gobuster", "dir"],
                       "/ftp (Status: 200) [Size: 123]\n"
                       "/login (Status: 200) [Size: 9]\n"
                       "/admin (Status: 403) [Size: 9]")
        self.assertEqual(len(gob), 1)
        ffuf = _titulos(["ffuf"], json.dumps({"results": [
            {"status": 200, "url": f"{BASE}/.env"},
            {"status": 404, "url": f"{BASE}/no"}]}))
        self.assertEqual(len(ffuf), 1)

    def test_nmap_whatweb_testssl(self):
        nmap = _titulos(["nmap", "10.77.0.1"],
                        "21/tcp open ftp vsftpd 2.3.4\n"
                        "3000/tcp open http\n"
                        "| ssl-cert: Subject: x\n"
                        "TLS 1.0 offered")
        self.assertTrue(any("FTP" in t for t in nmap))
        what = _titulos(["whatweb", BASE],
                        f"{BASE} [200 OK] Apache[2.4.49], PHP[7.4.3]")
        self.assertTrue(any("whatweb" in t for t in what))
        tls = _titulos(["testssl.sh", "10.77.0.1:443"],
                       "TLS 1.0 offered (deprecated)\n"
                       "RC4 offered (weak)")
        self.assertTrue(any("TLS débil" in t for t in tls))
        limpio = _titulos(["testssl.sh", "10.77.0.1:443"],
                          "TLS 1.2 offered\nTLS 1.3 offered")
        self.assertEqual(limpio, [])

    def test_no_ejecutado_no_dispara(self):
        resultado = _res(["curl", "-s", "-i", f"{BASE}/ftp"],
                         "HTTP/1.1 200 OK\r\n\r\narchivos",
                         estado="simulado")
        self.assertEqual(detectar(resultado, HOST, PUERTO), [])

    def test_lote_deduplica(self):
        lote = [_res(["curl", "-s", "-i", f"{BASE}/ftp"],
                     "HTTP/1.1 200 OK\r\n\r\narchivos")] * 3
        self.assertEqual(len(detectar_lote(lote, HOST, PUERTO)), 1)


class TestPatronesDecepticon(unittest.TestCase):
    def test_resumen_cabeza_cola(self):
        salida = "inicio " + "x" * 3000 + " is vulnerable"
        resumen = _resumen_salida(salida, 1000)
        self.assertIn("inicio", resumen)
        self.assertIn("is vulnerable", resumen)
        self.assertLessEqual(len(resumen), 1050)

    def test_parseo_json_robusto(self):
        self.assertEqual(_parsear_json(
            '```json\n{"hallazgos": []}\n```'), {"hallazgos": []})
        self.assertEqual(_parsear_json(
            'Claro: {"acciones": "[{\\"argv\\": [\\"curl\\"]}]"} '
            'fin')["acciones"], [{"argv": ["curl"]}])
        self.assertEqual(_parsear_json('{"hallazgos": "null"}'),
                         {"hallazgos": []})
        self.assertEqual(_parsear_json("sin json"), {})

    def test_modelo_fatal_no_reintenta(self):
        llamadas = {"n": 0}

        def transporte(url, cabeceras, cuerpo, timeout):
            llamadas["n"] += 1
            raise ErrorModelo("HTTP 400 del proveedor de modelos")

        cliente = ClienteModelo(
            transporte=transporte, reintentos=2, espera_s=0,
            entorno={"DEEPSEEK_API_KEY": "x"})
        with self.assertRaises(ErrorModelo):
            cliente.completar("eco", [{"role": "user",
                                       "content": "hola"}])
        self.assertEqual(llamadas["n"], 1)

    def test_modelo_transitorio_reintenta(self):
        llamadas = {"n": 0}

        def transporte(url, cabeceras, cuerpo, timeout):
            llamadas["n"] += 1
            if llamadas["n"] < 3:
                raise ErrorModelo("HTTP 503 del proveedor de modelos")
            return {"choices": [{"message": {"content": "ok"}}],
                    "usage": {"prompt_tokens": 1,
                              "completion_tokens": 1}}

        cliente = ClienteModelo(
            transporte=transporte, reintentos=2, espera_s=0,
            entorno={"DEEPSEEK_API_KEY": "x"})
        respuesta = cliente.completar(
            "eco", [{"role": "user", "content": "hola"}])
        self.assertEqual(respuesta.texto, "ok")
        self.assertEqual(llamadas["n"], 3)


class TestIntegracionCorrida(unittest.TestCase):
    def test_modelo_cero_detectores_registran(self):
        def transporte(url, cabeceras, cuerpo, timeout):
            sistema = cuerpo["messages"][0]["content"]
            texto = json.dumps(
                {"hallazgos": []} if sistema.startswith("Analiza")
                else {"acciones": []})
            return {"choices": [{"message": {"content": texto}}],
                    "usage": {"prompt_tokens": 10,
                              "completion_tokens": 5}}

        cliente = ClienteModelo(
            transporte=transporte, reintentos=0, espera_s=0,
            entorno={"DEEPSEEK_API_KEY": "x"})
        estado = Estado(":memory:")
        orquestador = Orquestador(estado, cliente_modelo=cliente)
        encargo_id = orquestador.crear_encargo(contrato_prueba())
        orquestador.fijar_presupuesto(encargo_id, 0.50)

        def proceso(argv, timeout):
            if argv[0] == "nc":
                return 0, ""
            if any("/ftp" in a for a in argv):
                return 0, ("HTTP/1.1 200 OK\r\n\r\n"
                           "acquisitions.md coupons.txt")
            if any(a.endswith(":3000/") or a.endswith(":3000")
                   for a in argv):
                return 0, ("HTTP/1.1 200 OK\r\nContent-Type: "
                           "text/html\r\n\r\n<html>juice</html>")
            return 0, "HTTP/1.1 404 Not Found\r\n\r\n{}"

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=False, iteraciones=1,
                distribuidor=True, concurrencia=2,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
            informe = (Path(tmp) / "informe.md").read_text(
                encoding="utf-8")
        hallazgos = estado.listar_hallazgos(encargo_id)
        self.assertGreaterEqual(resumen["hallazgos"], 2)
        titulos = [h.titulo for h in hallazgos]
        self.assertTrue(any("/ftp" in t for t in titulos))
        self.assertTrue(any("Cabeceras" in t for t in titulos))
        # Sin duplicados título+objetivo y con forma de ataque.
        claves = [(h.titulo.lower(), h.host, h.puerto)
                  for h in hallazgos]
        self.assertEqual(len(claves), len(set(claves)))
        self.assertIn("Cómo se ataca", informe)
        self.assertTrue(estado.listar_eventos(encargo_id,
                                              "detectores"))

    def test_acciones_base_nuevas_validas(self):
        from optimus.especialistas import (ESPECIALISTAS_OWASP,
                                           acciones_recon_base)
        for especialista in ESPECIALISTAS_OWASP.values():
            for argv in especialista.acciones_base(HOST, PUERTO):
                self.assertEqual(validar_argv(argv).host, HOST)
        recon443 = acciones_recon_base(HOST, 443)
        self.assertTrue(any(a[0] == "testssl.sh" for a in recon443))
        for argv in recon443:
            validar_argv(argv)


if __name__ == "__main__":
    unittest.main()
