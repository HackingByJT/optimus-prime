"""Fase 16: navegador headless en sandbox (DOM XSS confirmado).

Sin red ni Docker: Chromium falso que simula el DOM renderizado,
incluida la ejecución del marcador inocuo solo cuando la sonda lo
lleva en query/fragmento.
"""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlparse

from optimus.corrida import Corrida
from optimus.ejecutor_sandbox import (ArgvRechazado, EjecutorSandbox,
                                      validar_argv)
from optimus.estado import Estado
from optimus.modelos import ClienteModelo
from optimus.navegador import (argv_navegador, hallazgos_navegador,
                               parsear_resultado, resumen_cobertura)
from optimus.orquestador import Orquestador
from tests.ayudantes import contrato_prueba

BASE = "http://10.77.0.1:3000"
RAIZ = Path(__file__).resolve().parents[1]


def _cargar_envoltorio():
    ruta = RAIZ / "sandbox" / "optimus_navegador.py"
    spec = importlib.util.spec_from_file_location(
        "optimus_navegador", ruta)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


ENVOLTORIO = _cargar_envoltorio()

CHROMIUM_FALSO = '''#!/usr/bin/env python3
import re, sys
from urllib.parse import parse_qsl, unquote, urlparse
url = sys.argv[-1]
u = urlparse(url)
carga = ""
for _, valor in parse_qsl(u.query):
    if "data-optimus-dom" in valor:
        carga = valor
if "data-optimus-dom" in unquote(u.fragment):
    carga = unquote(u.fragment)
atributo = ""
m = re.search(r"data-optimus-dom','([^']+)'", carga)
if m and u.path in ("/", "/buscar"):
    # La página vulnerable inserta la entrada con innerHTML: el
    # onload corre y marca <html>. En otras rutas se escapa.
    atributo = f' data-optimus-dom="{m.group(1)}"'
print(f"""<html{atributo}><head><title>Lab</title></head><body>
<a href="/buscar?q=hola">Buscar</a><a href="#/panel">Panel SPA</a>
<a href="https://tercero.invalid/x">Externo</a>
<a href="/logout">Salir</a><script src="/app.js"></script>
<form action="/buscar" method="get"><input name="q" type="search"></form>
<form action="/login" method="post"><input name="clave" type="password"></form>
</body></html>""")
'''


class TestEnvoltorio(unittest.TestCase):
    def _chromium_falso(self, tmp):
        ruta = Path(tmp) / "chromium"
        ruta.write_text(CHROMIUM_FALSO, encoding="utf-8")
        ruta.chmod(ruta.stat().st_mode | stat.S_IEXEC)
        return str(ruta)

    def test_dom_xss_confirmado_solo_si_ejecuta(self):
        with tempfile.TemporaryDirectory() as tmp:
            resultado, codigo = ENVOLTORIO.ejecutar(
                BASE + "/", ritmo=20, max_paginas=4, max_sondas=20,
                espera_ms=100, chromium=self._chromium_falso(tmp))
        self.assertEqual(codigo, 0)
        self.assertTrue(resultado["disponible"])
        self.assertGreaterEqual(resultado["confirmadas"], 1)
        urls = [p["url"] for p in resultado["paginas"]]
        self.assertTrue(any("/buscar" in u for u in urls))
        self.assertFalse(any("tercero.invalid" in u for u in urls))
        self.assertFalse(any("logout" in u for u in urls))
        hallazgos = hallazgos_navegador(resultado, "10.77.0.1", 3000)
        self.assertTrue(hallazgos)
        self.assertEqual(hallazgos[0]["cwe"], "CWE-79")
        self.assertIn("data-optimus-dom", hallazgos[0]["evidencia"])

    def test_perfil_chromium_se_limpia_sin_reventar(self):
        # Regresión: con --headless=new Chromium deja archivos de caché en
        # el perfil; el borrado del perfil (antes TemporaryDirectory) podía
        # lanzar OSError [Errno 39] Directory not empty y mataba el
        # envoltorio tras el crawl (sin imprimir JSON → "no disponible").
        # visitar debe limpiar el perfil y no propagar la excepción.
        chromium_con_residuo = (
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "perfil = ''\n"
            "for a in sys.argv:\n"
            "    if a.startswith('--user-data-dir='):\n"
            "        perfil = a.split('=', 1)[1]\n"
            "cache = os.path.join(perfil, 'Default', 'Cache', 'Cache_Data')\n"
            "os.makedirs(cache, exist_ok=True)\n"
            "open(os.path.join(cache, 'data_0'), 'w').write('x')\n"
            "print('<html><body><a href=\"/x\">x</a></body></html>')\n")
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "chromium"
            ruta.write_text(chromium_con_residuo, encoding="utf-8")
            ruta.chmod(ruta.stat().st_mode | stat.S_IEXEC)
            antes = set(Path(tempfile.gettempdir()).glob("optimus-chrome-*"))
            html, error = ENVOLTORIO.visitar(str(ruta), BASE + "/", 100)
            self.assertIn("<html", html)
            self.assertEqual(error, "")
            despues = set(Path(tempfile.gettempdir()).glob("optimus-chrome-*"))
            # El perfil temporal queda borrado (no se acumula en tmpfs).
            self.assertEqual(despues - antes, set())

    def test_sandbox_reapea_zombies_y_tiene_holgura_de_pids(self):
        # Regresión: Chromium --headless=new deja procesos; con PID 1 =
        # "sleep infinity" (no recolecta zombies) se agotaban los PIDs del
        # sandbox y "docker exec" fallaba con "procReady not received". El
        # compose debe usar init (tini reapea) y un tope de PIDs holgado.
        compose = (RAIZ / "docker-compose.sandbox.yml").read_text(
            encoding="utf-8")
        self.assertIn("init: true", compose)
        import re as _re
        m = _re.search(r"pids_limit:\s*(\d+)", compose)
        self.assertIsNotNone(m)
        self.assertGreaterEqual(int(m.group(1)), 1024)

    def test_visitar_mata_el_grupo_de_chromium(self):
        # El envoltorio debe matar el árbol de procesos de Chromium tras
        # cada página (start_new_session + killpg) para no agotar PIDs.
        matados = []
        original = ENVOLTORIO._matar_arbol
        ENVOLTORIO._matar_arbol = lambda proc: matados.append(proc)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                html, error = ENVOLTORIO.visitar(
                    self._chromium_falso(tmp), BASE + "/", 100)
        finally:
            ENVOLTORIO._matar_arbol = original
        self.assertIn("<html", html)
        self.assertTrue(matados)  # se intentó matar el grupo

    def test_limpiar_perfil_no_propaga_aunque_falle_el_borrado(self):
        # Aunque el borrado falle siempre (la carrera de caché de Chromium
        # recrea archivos durante el rmtree), _limpiar_perfil nunca debe
        # lanzar: el crawl ya terminó y el JSON tiene que imprimirse.
        import shutil as _shutil

        class _ShutilFalso:
            @staticmethod
            def rmtree(*args, **kwargs):
                raise OSError(39, "Directory not empty")

        original = ENVOLTORIO.shutil
        perfil = tempfile.mkdtemp(prefix="optimus-chrome-")
        ENVOLTORIO.shutil = _ShutilFalso  # solo el global del wrapper
        try:
            ENVOLTORIO._limpiar_perfil(perfil)  # no debe lanzar
        finally:
            ENVOLTORIO.shutil = original
            _shutil.rmtree(perfil, ignore_errors=True)

    def test_reflexion_escapada_no_confirma(self):
        marcador = "optimus-dom-abcd1234"
        html = ("<html><body>&lt;svg onload=\"document.documentElement"
                f".setAttribute('data-optimus-dom','{marcador}')\""
                "&gt;</body></html>")
        self.assertFalse(ENVOLTORIO.confirmado(html, marcador))
        self.assertTrue(ENVOLTORIO.confirmado(
            f'<html data-optimus-dom="{marcador}"><body></body></html>',
            marcador))

    def test_sin_chromium_degrada(self):
        anterior = os.environ.get("OPTIMUS_CHROMIUM")
        os.environ["OPTIMUS_CHROMIUM"] = "/no/existe/chromium"
        try:
            resultado, codigo = ENVOLTORIO.ejecutar(
                BASE + "/", ritmo=2, max_paginas=2, max_sondas=2,
                espera_ms=100, chromium=None)
        finally:
            if anterior is None:
                os.environ.pop("OPTIMUS_CHROMIUM", None)
            else:
                os.environ["OPTIMUS_CHROMIUM"] = anterior
        # chromium=None busca en PATH: si el entorno de pruebas sí
        # tuviera Chromium, el resultado sería disponible; se acepta
        # solo la degradación cuando de verdad no hay binario.
        if not ENVOLTORIO.encontrar_chromium():
            self.assertEqual(codigo, 3)
            self.assertFalse(resultado["disponible"])
            self.assertEqual(resultado["estado"], "sin_chromium")


class TestArgvNavegador(unittest.TestCase):
    def test_argv_valido_y_objetivo(self):
        objetivo = validar_argv(argv_navegador(BASE + "/", 5))
        self.assertEqual((objetivo.host, objetivo.puerto,
                          objetivo.accion),
                         ("10.77.0.1", 3000, "explotacion"))

    def test_flags_libres_rechazadas(self):
        for argv in (
                ["optimus-navegador", "--url", BASE + "/",
                 "--dump-dom"],
                ["optimus-navegador", "--url", BASE + "/",
                 "--ritmo", "99"],
                ["optimus-navegador", "--ritmo", "2"],
                ["chromium", "--headless", BASE + "/"]):
            with self.assertRaises(ArgvRechazado):
                validar_argv(argv)

    def test_ritmo_supera_contrato_denegado(self):
        estado = Estado(":memory:")
        orquestador = Orquestador(estado)
        encargo_id = orquestador.crear_encargo(contrato_prueba())
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: self.fail("no ejecutar"))
        r = ejecutor.ejecutar(encargo_id,
                              argv_navegador(BASE + "/", 6))
        self.assertEqual(r["estado"], "denegado")
        self.assertIn("ritmo", r["motivo"])


class TestCorridaNavegador(unittest.TestCase):
    def _corrida(self, salida_navegador, codigo=0):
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
        llamadas = []

        def proceso(argv, timeout):
            llamadas.append(argv)
            if "optimus-navegador" in argv:
                return codigo, salida_navegador
            return 0, ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                       "\r\n<html><a href=\"/buscar?q=x\">b</a></html>")

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=False, iteraciones=1,
                ruta_informe=str(Path(tmp) / "informe.md"),
                ruta_json=str(Path(tmp) / "salida.json"))
            informe = Path(tmp, "informe.md").read_text(
                encoding="utf-8")
        return estado, encargo_id, resumen, informe, llamadas

    def test_corrida_registra_dom_xss_y_cobertura(self):
        datos = {
            "disponible": True, "estado": "ejecutado",
            "chromium": "chromium", "marcador": "optimus-dom-1234abcd",
            "paginas": [{"url": BASE + "/", "titulo": "Lab",
                         "enlaces": [BASE + "/buscar?q=x"],
                         "scripts": [], "formularios": []}],
            "formularios": [],
            "sondas": [{"url": BASE + "/buscar?q=carga",
                        "fuente": "query", "parametro": "q",
                        "confirmado": True, "error": ""}],
            "confirmadas": 1, "errores": []}
        estado, encargo_id, resumen, informe, llamadas = self._corrida(
            json.dumps(datos))
        self.assertTrue(any("optimus-navegador" in a
                            for a in llamadas))
        titulos = [h.titulo for h in
                   estado.listar_hallazgos(encargo_id)]
        self.assertIn("XSS DOM confirmado con navegador headless",
                      titulos)
        nav = resumen["cobertura_web"]["navegador"]
        self.assertTrue(nav["disponible"])
        self.assertEqual(nav["confirmadas"], 1)
        self.assertIn("Navegador headless", informe)
        self.assertIn("1 confirmadas", informe)

    def test_corrida_degrada_sin_chromium(self):
        datos = {"disponible": False, "estado": "sin_chromium",
                 "motivo": "Chromium no está en la imagen sandbox",
                 "paginas": [], "sondas": []}
        _, _, resumen, informe, _ = self._corrida(
            json.dumps(datos), codigo=3)
        nav = resumen["cobertura_web"]["navegador"]
        self.assertFalse(nav["disponible"])
        self.assertIn("no disponible", informe)
        self.assertIn("siguió con sondas curl", informe)

    def test_parseo_y_resumen_defensivos(self):
        self.assertEqual(parsear_resultado("no json"), {})
        resumen = resumen_cobertura({}, estado="denegado")
        self.assertFalse(resumen["disponible"])
        self.assertEqual(resumen["estado"], "denegado")

    def test_navegador_recibe_timeout_largo(self):
        # Regresión: el crawl headless intenso tarda más que el timeout
        # por defecto del sandbox (60 s); si no se le da uno propio, se
        # corta y la salida deja de ser JSON ("navegador no disponible").
        # La corrida debe pasarle TIMEOUT_NAVEGADOR, mayor que el resto.
        from optimus.ejecutor_sandbox import (TIMEOUT_DEFECTO,
                                              TIMEOUT_NAVEGADOR)
        self.assertGreater(TIMEOUT_NAVEGADOR, TIMEOUT_DEFECTO)
        datos = {"disponible": True, "estado": "ejecutado",
                 "chromium": "chromium", "paginas": [], "formularios": [],
                 "sondas": [], "confirmadas": 0, "errores": []}

        def transporte(url, cabeceras, cuerpo, timeout):
            sistema = cuerpo["messages"][0]["content"]
            texto = json.dumps(
                {"hallazgos": []} if sistema.startswith("Analiza")
                else {"acciones": []})
            return {"choices": [{"message": {"content": texto}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
        cliente = ClienteModelo(transporte=transporte, reintentos=0,
                                espera_s=0, entorno={"DEEPSEEK_API_KEY": "x"})
        estado = Estado(":memory:")
        orquestador = Orquestador(estado, cliente_modelo=cliente)
        encargo_id = orquestador.crear_encargo(contrato_prueba())
        orquestador.fijar_presupuesto(encargo_id, 0.50)
        timeouts = {}

        def proceso(argv, timeout):
            if "optimus-navegador" in argv:
                timeouts["navegador"] = timeout
                return 0, json.dumps(datos)
            timeouts.setdefault("otros", timeout)
            return 0, ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                       "\r\n<html></html>")

        ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=False, iteraciones=1,
                ruta_informe=str(Path(tmp) / "i.md"),
                ruta_json=str(Path(tmp) / "s.json"))
        self.assertEqual(timeouts.get("navegador"), TIMEOUT_NAVEGADOR)
        self.assertEqual(timeouts.get("otros"), TIMEOUT_DEFECTO)


if __name__ == "__main__":
    unittest.main()
