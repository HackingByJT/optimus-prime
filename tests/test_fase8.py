"""Pruebas Fase 8: cobertura, grafo y defensa (sin red ni Docker)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from optimus.benchmark import cargar_manifiesto, clasificar
from optimus.cli import main as cli_main
from optimus.defensa import paquete_defensa, prioridad_correccion
from optimus.detectores import detectar, detectar_lote
from optimus.ejecutor_sandbox import validar_argv
from optimus.especialistas import (ESPECIALISTAS_API,
                                   ESPECIALISTAS_OWASP, Reporte)
from optimus.estado import Estado
from optimus.grafo import exportar_grafo, sincronizar_grafo, vista_grafo
from optimus.orquestador import Orquestador
from optimus.web import AplicacionWeb

from tests.ayudantes import contrato_prueba

HOST, PUERTO = "10.77.0.1", 3000
BASE = f"http://{HOST}:{PUERTO}"


def _resultado(argv, salida, estado="ejecutado"):
    return {"argv": argv, "estado": estado, "codigo": 0,
            "salida": salida}


def _curl(url, *extra):
    return ["curl", "-s", "-i", "--max-time", "10", *extra, url]


def _titulos(hallazgos):
    return [h["titulo"] for h in hallazgos]


class TestDetectoresFase8(unittest.TestCase):
    def test_xss_almacenado_dispara_y_limpio_no(self):
        argv = _curl(f"{BASE}/api/Feedbacks")
        salida = ('HTTP/1.1 200 OK\nContent-Type: application/json\n\n'
                  '{"data":[{"comment":"<optimus-xss-7f3a>",'
                  '"rating":1}]}')
        hallazgos = detectar(_resultado(argv, salida), HOST, PUERTO)
        self.assertTrue(any("XSS almacenado" in t
                            for t in _titulos(hallazgos)))
        limpio = ('HTTP/1.1 200 OK\n\n{"data":[{"comment":"hola"}]}')
        self.assertFalse(any("XSS" in t for t in _titulos(
            detectar(_resultado(argv, limpio), HOST, PUERTO))))

    def test_nosql_busqueda_dispara_y_literal_no(self):
        argv = _curl(f"{BASE}/rest/products/search"
                     "?q%5B%24ne%5D=optimus-inexistente")
        salida = ('HTTP/1.1 200 OK\n\n{"status":"success","data":'
                  '[{"name":"Apple Juice","price":1.99}]}')
        hallazgos = detectar(_resultado(argv, salida), HOST, PUERTO)
        self.assertTrue(any("NoSQL" in t and "búsqueda" in t
                            for t in _titulos(hallazgos)))
        vacio = 'HTTP/1.1 200 OK\n\n{"status":"success","data":[]}'
        self.assertFalse(any("NoSQL" in t for t in _titulos(
            detectar(_resultado(argv, vacio), HOST, PUERTO))))

    def test_ssrf_diferencial_dispara_y_success_solo_no(self):
        argv = _curl(f"{BASE}/profile/image/url", "-X", "POST",
                     "-H", "Content-Type: application/json",
                     "-d", f'{{"imageUrl":"{BASE}/robots.txt"}}')
        salida = ("HTTP/1.1 200 OK\n\nUser-agent: *\nDisallow: /ftp")
        hallazgos = detectar(_resultado(argv, salida), HOST, PUERTO)
        self.assertTrue(any("SSRF confirmado" in t
                            for t in _titulos(hallazgos)))
        generico = 'HTTP/1.1 200 OK\n\n{"success":true}'
        titulos = _titulos(detectar(
            _resultado(argv, generico), HOST, PUERTO))
        self.assertFalse(any("SSRF confirmado" in t for t in titulos))

    def test_open_redirect_meta_dispara(self):
        argv = _curl(f"{BASE}/login?returnUrl="
                     "https://optimus.invalid/optimus-lab")
        salida = ('HTTP/1.1 200 OK\n\n<meta http-equiv="refresh" '
                  'content="0;url=https://optimus.invalid/'
                  'optimus-lab">')
        hallazgos = detectar(_resultado(argv, salida), HOST, PUERTO)
        self.assertTrue(any("Open redirect" in t
                            for t in _titulos(hallazgos)))

    def _rafaga(self, estado_http=401, xff=True):
        resultados = []
        for i in range(5):
            argv = _curl(
                f"{BASE}/rest/user/login", "-X", "POST",
                "-H", "Content-Type: application/json",
                *(["-H", f"X-Forwarded-For: 10.77.0.{10 + i}"]
                  if xff else []),
                "-d", '{"email":"optimus-lab@example.invalid",'
                      f'"password":"incorrecta-{i + 1}"}}')
            resultados.append(_resultado(
                argv, f"HTTP/1.1 {estado_http} Unauthorized\n\n"
                      '{"error":"Invalid email or password"}'))
        return resultados

    def test_ritmo_sin_bloqueo_dispara_con_xff(self):
        hallazgos = detectar_lote(self._rafaga(), HOST, PUERTO)
        ritmo = [h for h in hallazgos if "Límite de intentos" in
                 h["titulo"]]
        self.assertEqual(len(ritmo), 1)
        self.assertIn("x-forwarded-for", ritmo[0]["titulo"])
        self.assertEqual(ritmo[0]["clase"], "limites-ritmo")

    def test_ritmo_con_429_no_dispara(self):
        hallazgos = detectar_lote(self._rafaga(429), HOST, PUERTO)
        self.assertFalse(any("Límite de intentos" in t
                             for t in _titulos(hallazgos)))

    def test_md5_sin_salt_dispara_redactado(self):
        argv = _curl(f"{BASE}/api/Users")
        md5 = hashlib.md5(b"admin123").hexdigest()
        salida = ('HTTP/1.1 200 OK\n\n{"data":[{"email":"a@b.c",'
                  f'"password":"{md5}"}}]}}')
        hallazgos = detectar(_resultado(argv, salida), HOST, PUERTO)
        cripto = [h for h in hallazgos if "MD5" in h["titulo"]]
        self.assertEqual(len(cripto), 1)
        self.assertNotIn(md5, cripto[0]["evidencia"])

    def test_jwt_hs256_debil_y_sin_exp(self):
        def b64(datos: bytes) -> str:
            return base64.urlsafe_b64encode(datos).decode().rstrip("=")
        cab = b64(b'{"alg":"HS256","typ":"JWT"}')
        carga = b64(b'{"id":1,"role":"admin","iat":1700000000}')
        firma = b64(hmac.new(b"secret", f"{cab}.{carga}".encode(),
                             hashlib.sha256).digest())
        token = f"{cab}.{carga}.{firma}"
        argv = _curl(f"{BASE}/rest/user/login", "-X", "POST",
                     "-H", "Content-Type: application/json",
                     "-d", '{"email":"admin@juice-sh.op",'
                           '"password":"admin123"}')
        salida = (f'HTTP/1.1 200 OK\n\n{{"authentication":'
                  f'{{"token":"{token}"}}}}')
        hallazgos = detectar(_resultado(argv, salida), HOST, PUERTO)
        titulos = _titulos(hallazgos)
        self.assertTrue(any("HS256" in t for t in titulos))
        self.assertTrue(any("sin expiración" in t for t in titulos))
        for h in hallazgos:
            self.assertNotIn(token, h["evidencia"])

    def test_jwt_fuerte_con_exp_no_dispara_cripto(self):
        def b64(datos: bytes) -> str:
            return base64.urlsafe_b64encode(datos).decode().rstrip("=")
        cab = b64(b'{"alg":"HS256","typ":"JWT"}')
        carga = b64(b'{"id":1,"iat":1700000000,"exp":1999999999}')
        firma = b64(hmac.new(b"secreto-largo-aleatorio-no-en-lista",
                             f"{cab}.{carga}".encode(),
                             hashlib.sha256).digest())
        argv = _curl(f"{BASE}/rest/user/whoami")
        salida = (f'HTTP/1.1 200 OK\n\n{{"token":"{cab}.{carga}.'
                  f'{firma}"}}')
        titulos = _titulos(detectar(
            _resultado(argv, salida), HOST, PUERTO))
        self.assertFalse(any("HS256" in t or "sin expiración" in t
                             for t in titulos))

    def test_cabeceras_restantes_y_cache(self):
        argv = _curl(f"{BASE}/", "-I")
        salida = ("HTTP/1.1 200 OK\nContent-Security-Policy: "
                  "default-src 'self'\nX-Content-Type-Options: "
                  "nosniff\nX-Frame-Options: DENY\n\n")
        hallazgos = detectar(_resultado(argv, salida), HOST, PUERTO)
        cab = [h for h in hallazgos if "Cabeceras" in h["titulo"]]
        self.assertTrue(cab)
        self.assertIn("Referrer-Policy", cab[0]["descripcion"])
        argv2 = _curl(f"{BASE}/rest/user/whoami")
        salida2 = ('HTTP/1.1 200 OK\n\n{"user":{"email":"a@b.c",'
                   '"role":"admin"}}')
        titulos2 = _titulos(detectar(
            _resultado(argv2, salida2), HOST, PUERTO))
        self.assertTrue(any("Cache-Control" in t for t in titulos2))

    def test_titulos_clasifican_en_su_clase_benchmark(self):
        manifiesto = cargar_manifiesto(
            "benchmark/manifiesto-juice-shop.json")
        casos = {
            "XSS almacenado de laboratorio: marcador persistido": "xss",
            "Inyección NoSQL de operadores en búsqueda/API":
                "inyeccion-nosql",
            "SSRF confirmado: descarga interna del destino": "ssrf",
            "Open redirect por meta/JS sin validar destino":
                "open-redirect",
            "Límite de intentos ausente en login/recuperación "
            "(evasión con x-forwarded-for)": "limites-ritmo",
            "Cifrado débil: hashes MD5 sin salt en la respuesta":
                "criptografia-debil",
            "Cifrado débil: JWT HS256 con clave de diccionario":
                "criptografia-debil",
        }
        for titulo, clase in casos.items():
            self.assertEqual(clasificar(titulo, manifiesto), clase,
                             titulo)

    def test_acciones_base_fase8_validas_y_acotadas(self):
        total = 0
        for especialista in list(ESPECIALISTAS_OWASP.values()) + \
                list(ESPECIALISTAS_API.values()):
            acciones = (especialista.acciones_base(HOST, PUERTO, 5)
                        if especialista.clave in
                        ("api-rest", "autenticacion-jwt")
                        else especialista.acciones_base(HOST, PUERTO))
            total += len(acciones)
            for argv in acciones:
                validar_argv(argv)  # no debe lanzar
                texto = " ".join(argv)
                self.assertNotIn("169.254", texto)
                self.assertNotIn("--dump", texto)
        # La ráfaga de ritmo nunca pasa de 5 intentos.
        auth = ESPECIALISTAS_OWASP["autenticacion-jwt"]
        rafaga = [a for a in auth.acciones_base(HOST, PUERTO, 99)
                  if any("incorrecta-" in x for x in a)]
        self.assertEqual(len(rafaga), 5)


class TestGrafoYDefensa(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.estado = Estado(":memory:")
        self.orquestador = Orquestador(
            self.estado, Path(self.tmp.name) / "evidencia.jsonl")
        self.encargo = self.orquestador.crear_encargo(
            contrato_prueba())
        self.estado.registrar_hallazgo(
            self.encargo, "Exposición de datos: ruta sensible /ftp "
            "accesible sin autenticación", "alta",
            descripcion="listado", evidencia="HTTP 200 /ftp",
            cwe="CWE-200", host=HOST, puerto=PUERTO,
            estado="confirmado")
        self.estado.registrar_hallazgo(
            self.encargo, "Credenciales por defecto de administrador "
            "aceptadas (autenticación)", "critica",
            evidencia="token emitido", cwe="CWE-798", host=HOST,
            puerto=PUERTO, estado="confirmado")
        self.estado.registrar_evento(
            self.encargo, "accion_sandbox", "curl /ftp",
            {"argv": ["curl", "-s", "-i", f"{BASE}/ftp"]})

    def tearDown(self):
        self.estado.cerrar()
        self.tmp.cleanup()

    def test_grafo_nodos_aristas_idempotente(self):
        grafo = sincronizar_grafo(self.estado, self.encargo)
        tipos = grafo["resumen"]
        self.assertGreaterEqual(tipos.get("objetivo", 0), 1)
        self.assertGreaterEqual(tipos.get("servicio", 0), 1)
        self.assertGreaterEqual(tipos.get("endpoint", 0), 1)
        self.assertEqual(tipos.get("hallazgo"), 2)
        self.assertEqual(tipos.get("credencial_laboratorio"), 1)
        relaciones = {a["relacion"] for a in grafo["aristas"]}
        self.assertTrue({"expone", "sirve", "tiene_hallazgo",
                         "afectado_por", "usa_credencial"}
                        <= relaciones)
        otra = sincronizar_grafo(self.estado, self.encargo)
        self.assertEqual(grafo["total_nodos"], otra["total_nodos"])
        self.assertEqual(grafo["total_aristas"],
                         otra["total_aristas"])
        # Sin secretos en el grafo exportado.
        self.assertNotIn("admin123", json.dumps(grafo))
        self.assertIn("Grafo del encargo", vista_grafo(grafo))
        self.assertEqual(exportar_grafo(
            self.estado, self.encargo)["encargo_id"], self.encargo)

    def test_defensa_prioridad_y_regla(self):
        paquete = paquete_defensa({
            "titulo": "Inyección SQL en login: bypass",
            "severidad": "critica", "cwe": "CWE-89"})
        self.assertEqual(paquete["prioridad"]["nivel"], "P1")
        self.assertIn("condition: seleccion",
                      paquete["regla_deteccion"])
        self.assertIn("cwe-89", paquete["regla_deteccion"])
        self.assertEqual(
            prioridad_correccion("baja", "cabeceras")["nivel"], "P4")
        ritmo = paquete_defensa({
            "titulo": "Límite de intentos ausente en login",
            "severidad": "media", "cwe": "CWE-307"})
        self.assertEqual(ritmo["clase"], "ritmo")
        self.assertIn("429", ritmo["regla_deteccion"])

    def test_informe_con_defensa_y_grafo(self):
        informe = Reporte(self.orquestador).generar_informe(
            self.encargo)
        self.assertIn("Prioridad de corrección", informe)
        self.assertIn("Regla de detección sugerida", informe)
        self.assertIn("## Grafo de activos", informe)
        self.assertIn("credencial_laboratorio", informe)

    def test_cli_grafo_ver_y_exportar(self):
        db = str(Path(self.tmp.name) / "estado.db")
        evidencia = str(Path(self.tmp.name) / "evidencia.jsonl")
        estado = Estado(db)
        orq = Orquestador(estado, evidencia)
        encargo = orq.crear_encargo(contrato_prueba())
        estado.registrar_hallazgo(
            encargo, "XSS reflejado sin codificar", "alta",
            evidencia="marcador", cwe="CWE-79", host=HOST,
            puerto=PUERTO, estado="confirmado")
        estado.cerrar()
        salida = Path(self.tmp.name) / "grafo.json"
        self.assertEqual(cli_main(
            ["grafo", "ver", str(encargo), "--db", db,
             "--evidencia", evidencia]), 0)
        self.assertEqual(cli_main(
            ["--lang", "en", "graph", "export", str(encargo),
             "--output", str(salida), "--db", db,
             "--evidencia", evidencia]), 0)
        datos = json.loads(salida.read_text(encoding="utf-8"))
        self.assertGreater(datos["total_nodos"], 0)
        self.assertEqual(cli_main(
            ["grafo", "ver", "999", "--db", db,
             "--evidencia", evidencia]), 1)

    def test_web_detalle_con_grafo_y_defensa(self):
        app = AplicacionWeb(self.estado, self.orquestador,
                            token="token-prueba",
                            directorio_salida=self.tmp.name)
        from optimus.web import _detalle
        html = _detalle(app, "es", self.encargo).decode("utf-8")
        self.assertIn("Grafo de activos", html)
        self.assertIn("Paquete de defensa", html)
        self.assertIn("Prioridad de corrección", html)


if __name__ == "__main__":
    unittest.main()
