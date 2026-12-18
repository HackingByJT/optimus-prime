"""Fase W13: análisis dinámico móvil autorizado (Android por adb).

Sin emulador ni Docker: envoltorio ``optimus-adb`` falso inyectado como
proceso del sandbox. Cubre el contrato ``movil``, la lógica pura, la
puerta del ejecutor, la degradación honesta del envoltorio real, el plan
de tareas y una corrida de punta a punta con tráfico (W11) y hallazgos.
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from optimus import movil_dinamico as md
from optimus.contrato import ContratoInvalido, validar_contrato
from optimus.corrida import Corrida
from optimus.ejecutor_sandbox import ArgvRechazado, EjecutorSandbox, validar_argv
from optimus.estado import Estado
from optimus.modelos import ClienteModelo
from optimus.orquestador import Orquestador
from optimus.placeholders import detectar_placeholders
from optimus.plantillas_ejemplo import plantilla_ejemplo
from tests import test_fase9 as _f9

RAIZ = Path(__file__).resolve().parents[1]
HASH = "3f1a9c0e7b2d4856af01c93e6d5b8724e0fa1c3d9b6072845ef13ac29d4b6e18"


def _contrato_movil(**extra) -> dict:
    base = {
        "nombre": "App Android dinámica",
        "autorizacion": {"referencia": "AUT-1", "otorgada_por": "Cliente",
                         "fecha": "2025-01-01"},
        "objetivos": [{
            "tipo": "movil", "valor": "com.empresa.app",
            "plataforma": "android", "binario_sha256": HASH,
            "backend": {"host": "10.20.0.5", "puerto": 8443}}],
        "ventana": {"inicio": "2025-01-01T00:00:00+00:00",
                    "fin": "2030-01-01T00:00:00+00:00"},
        "acciones_permitidas": ["reconocimiento", "explotacion"],
        "acciones_prohibidas": ["dos", "exfiltracion", "destruccion"],
        "limites": {"max_peticiones_por_segundo": 5}}
    base.update(extra)
    return base


ADB_OK = {
    "plataforma": "android", "paquete": "com.empresa.app",
    "disponible": True, "estado": "ejecutado", "dispositivo": "emulator-5554",
    "instalada": True, "arrancada": True, "hash_verificado": True,
    "pruebas": {"cleartext_real": True, "logs_con_secretos": True,
                "pinning_ausente": True,
                "componentes_exportados_invocables": True,
                "deep_links_inseguros": True, "webview_insegura": True,
                "almacenamiento_inseguro": True},
    "detalles": {"logs_con_secretos": "3 líneas con material (redactado)",
                 "cleartext_real": "claro hacia 10.20.0.5:8443"},
    "intercambios": [{"metodo": "POST",
                      "url": "http://10.20.0.5:8443/api/login",
                      "host": "10.20.0.5", "puerto": 8443,
                      "estado_codigo": 200, "resp_cuerpo": '{"ok":true}'}]}


class TestContratoMovil(unittest.TestCase):
    def test_objetivo_movil_valido_cubre_backend(self):
        c = validar_contrato(_contrato_movil())
        o = c.objetivos[0]
        self.assertEqual((o.tipo, o.plataforma, o.backend_host,
                          o.backend_puerto), ("movil", "android",
                                              "10.20.0.5", 8443))
        self.assertTrue(o.cubre("10.20.0.5", 8443))
        self.assertFalse(o.cubre("10.20.0.5", 80))
        self.assertFalse(o.cubre("10.20.0.9", 8443))
        self.assertTrue(c.permite_objetivo("10.20.0.5", 8443))

    def test_backend_dominio_cubre_subdominio(self):
        c = validar_contrato(_contrato_movil(objetivos=[{
            "tipo": "movil", "valor": "com.x.y", "plataforma": "ios",
            "binario_sha256": HASH,
            "backend": {"host": "api.lab.example", "puerto": 443}}]))
        self.assertTrue(c.objetivos[0].cubre("api.lab.example", 443))

    def test_rechazos(self):
        casos = [
            [{"tipo": "movil", "valor": "noesvalido", "plataforma": "android",
              "binario_sha256": HASH, "backend": {"host": "10.0.0.1",
                                                  "puerto": 443}}],
            [{"tipo": "movil", "valor": "com.x.y", "plataforma": "win",
              "binario_sha256": HASH, "backend": {"host": "10.0.0.1",
                                                  "puerto": 443}}],
            [{"tipo": "movil", "valor": "com.x.y", "plataforma": "android",
              "binario_sha256": "zz", "backend": {"host": "10.0.0.1",
                                                  "puerto": 443}}],
            [{"tipo": "movil", "valor": "com.x.y", "plataforma": "android",
              "binario_sha256": HASH}],
            [{"tipo": "ip", "valor": "10.0.0.1", "plataforma": "android"}],
        ]
        for objs in casos:
            with self.assertRaises(ContratoInvalido):
                validar_contrato(_contrato_movil(objetivos=objs))


class TestLogicaMovil(unittest.TestCase):
    def test_argv_cerrado_y_fase(self):
        a = md.argv_adb("dinamico", "com.x.y", "10.0.0.1", 443,
                        "android", HASH, 5)
        self.assertEqual(a[0], "optimus-adb")
        self.assertIn("--backend-host", a)
        with self.assertRaises(ValueError):
            md.argv_adb("borrar", "com.x.y", "10.0.0.1", 443)

    def test_cobertura_y_hallazgos_degradado(self):
        deg = {"disponible": False, "motivo": "sin adb"}
        self.assertFalse(md.resumen_cobertura(deg)["disponible"])
        self.assertEqual(md.hallazgos_movil(deg, "com.x", "h", 1), [])
        self.assertEqual(md.intercambios(deg), [])

    def test_hallazgos_disponible_y_redaccion(self):
        res = dict(ADB_OK)
        res = {**ADB_OK, "detalles": {
            "logs_con_secretos": "token=Bearer abcdef12.ghijkl34.mnopqr"}}
        hs = md.hallazgos_movil(res, "com.empresa.app", "10.20.0.5", 8443)
        self.assertEqual(len(hs), len(md.PRUEBAS_DINAMICAS))
        for h in hs:
            self.assertNotIn("Bearer abcdef12", h["descripcion"])
            self.assertNotIn("Bearer abcdef12", h["evidencia"])
        xs = md.intercambios(ADB_OK)
        self.assertEqual(xs[0]["metodo"], "POST")


class TestPuertaEjecutorAdb(unittest.TestCase):
    def test_argv_valido_devuelve_backend(self):
        o = validar_argv(md.argv_adb("dinamico", "com.x.y", "10.0.0.1",
                                     8443, "android", HASH, 5))
        self.assertEqual((o.binario, o.host, o.puerto, o.accion),
                         ("optimus-adb", "10.0.0.1", 8443, "explotacion"))

    def test_flags_libres_y_valores_malos_rechazados(self):
        malos = [
            ["optimus-adb", "--fase", "dinamico", "--paquete", "com.x.y",
             "--plataforma", "android", "--backend-host", "10.0.0.1",
             "--backend-puerto", "443", "--exec", "sh"],
            ["optimus-adb", "--fase", "borrar", "--paquete", "com.x.y",
             "--plataforma", "android", "--backend-host", "10.0.0.1",
             "--backend-puerto", "443"],
            ["optimus-adb", "--fase", "dinamico", "--paquete", "no-ok",
             "--plataforma", "android", "--backend-host", "10.0.0.1",
             "--backend-puerto", "443"],
            ["optimus-adb", "--fase", "dinamico", "--paquete", "com.x.y",
             "--plataforma", "android", "--backend-host", "10.0.0.1",
             "--backend-puerto", "99999"],
        ]
        for argv in malos:
            with self.assertRaises(ArgvRechazado):
                validar_argv(argv)


class TestEnvoltorioAdb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ruta = RAIZ / "sandbox" / "optimus_adb.py"
        spec = importlib.util.spec_from_file_location("optimus_adb", ruta)
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def _correr(self, args):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with self.assertRaises(SystemExit) as cm, redirect_stdout(buf):
            self.mod.main(args)
        return json.loads(buf.getvalue()), cm.exception.code

    def test_ios_degrada(self):
        datos, cod = self._correr([
            "--fase", "disponible", "--paquete", "com.x.y",
            "--plataforma", "ios", "--backend-host", "10.0.0.1",
            "--backend-puerto", "443"])
        self.assertFalse(datos["disponible"])
        self.assertEqual(cod, 3)

    def test_sin_adb_degrada(self):
        datos, cod = self._correr([
            "--fase", "dinamico", "--paquete", "com.x.y",
            "--plataforma", "android", "--backend-host", "10.0.0.1",
            "--backend-puerto", "443", "--binario-sha256", HASH])
        # En CI no hay adb: disponible=false (jamás finge corrida).
        self.assertFalse(datos["disponible"])
        self.assertEqual(cod, 3)

    def test_redactor_del_envoltorio(self):
        salida = self.mod.redactar("clave sk-ABCDEFGHIJKLMNOP1234 fin")
        self.assertNotIn("sk-ABCDEFGHIJKLMNOP", salida)
        self.assertIn("[REDACTADO]", salida)
        self.assertNotIn("Bearer tok3nSecretoLargo",
                         self.mod.redactar("Bearer tok3nSecretoLargo"))


class TestPlanYCorrida(unittest.TestCase):
    def _montar(self):
        def transporte(url, payload, headers, timeout):
            return {"choices": [{"message": {"content": '{"acciones": []}'}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2}}
        cliente = ClienteModelo(transporte=transporte, reintentos=0,
                                espera_s=0, entorno={"DEEPSEEK_API_KEY": "x"})
        est = Estado(":memory:")
        emp = est.empresa_activa_defecto()
        orq = Orquestador(est, cliente_modelo=cliente)
        eid = orq.crear_encargo(validar_contrato(_contrato_movil()))
        orq.fijar_presupuesto(eid, 0.5)
        return est, emp, orq, eid

    def test_plan_crea_tarea_movil_al_backend(self):
        est, emp, orq, eid = self._montar()
        tareas = orq.planificar(eid) if hasattr(orq, "planificar") \
            else est.listar_tareas(eid)
        moviles = [t for t in est.listar_tareas(eid) if t.fase == "movil"]
        self.assertEqual(len(moviles), 1)
        self.assertEqual((moviles[0].host, moviles[0].puerto),
                         ("10.20.0.5", 8443))
        self.assertFalse([t for t in est.listar_tareas(eid)
                          if t.fase in ("recon", "web")])

    def _corrida(self, adb_salida):
        est, emp, orq, eid = self._montar()

        def proceso(argv, timeout):
            if "optimus-adb" in argv:
                return 0, adb_salida
            return 0, ""
        ej = EjecutorSandbox(orq, proceso=proceso)
        with tempfile.TemporaryDirectory() as tmp:
            Corrida(orq, ej).ejecutar(
                eid, simulacion=False, iteraciones=1,
                ruta_informe=str(Path(tmp) / "i.md"),
                ruta_json=str(Path(tmp) / "s.json"))
            informe = Path(tmp, "i.md").read_text("utf-8")
        return est, emp, eid, informe

    def test_corrida_disponible_registra_hallazgos_y_trafico(self):
        est, emp, eid, informe = self._corrida(json.dumps(ADB_OK))
        titulos = [h.titulo for h in est.listar_hallazgos(eid)]
        self.assertIn("Móvil dinámico: tráfico en claro hacia el backend",
                      titulos)
        self.assertIn("Móvil dinámico: sin certificate pinning", titulos)
        xs = est.listar_intercambios(eid, empresa_id=emp.id)
        adb = [x for x in xs if x.herramienta == "optimus-adb"]
        self.assertEqual(len(adb), 1)
        self.assertEqual(adb[0].metodo, "POST")

    def test_corrida_degradada_no_inventa(self):
        deg = json.dumps({"plataforma": "android", "disponible": False,
                          "estado": "sin_dispositivo",
                          "motivo": "sin emulador"})
        est, emp, eid, informe = self._corrida(deg)
        moviles = [h for h in est.listar_hallazgos(eid)
                   if h.titulo.startswith("Móvil dinámico")]
        self.assertEqual(moviles, [])
        tipos = [e.tipo for e in est.listar_eventos(eid)]
        self.assertIn("movil_degradado", tipos)


class TestPlantillaMovilEjemplo(unittest.TestCase):
    def test_seis_idiomas_validos_con_placeholders(self):
        for lang in ("es", "en", "zh-CN", "pt-BR", "fr", "de"):
            pl = plantilla_ejemplo("movil", lang)
            c = validar_contrato(pl.contrato)
            self.assertEqual(c.objetivos[0].tipo, "movil")
            vals = {p["valor"] for p in detectar_placeholders(c)}
            self.assertIn("com.ejemplo.app", vals)
            self.assertIn("backend.ejemplo.invalid", vals)
        pl = plantilla_ejemplo("movil")
        self.assertIn("dos", pl.contrato["acciones_prohibidas"])
        self.assertIn("exfiltracion", pl.contrato["acciones_prohibidas"])


class TestAsistenteAceptaMovil(unittest.TestCase):
    """Regresión del bug: el validador del panel rechazaba tipo movil."""

    setUp = _f9.TestWebProfesional.setUp
    tearDown = _f9.TestWebProfesional.tearDown
    _pedir = _f9.TestWebProfesional._pedir

    def _textos(self, texto):
        import re
        m = re.search(
            r'<script type="application/json" id="asis-textos">(.*?)</script>',
            texto, re.S)
        self.assertIsNotNone(m, "falta el bloque asis-textos")
        return json.loads(m.group(1).replace("<\\/", "</"))

    def test_textos_traen_tipos_del_servidor_y_errores_movil(self):
        estado, texto, _ = self._pedir("/encargos?ejemplo=movil")
        self.assertEqual(estado, 200)
        T = self._textos(texto)
        self.assertIn("movil", T["tipos_objetivo"])
        self.assertEqual(sorted(T["plataformas_movil"]),
                         ["android", "ios"])
        for clave in ("err_paquete", "err_plataforma", "err_hash",
                      "err_backend", "err_backend_host",
                      "err_backend_puerto"):
            self.assertTrue(T.get(clave), clave)
        # El mensaje de tipo ya no excluye movil.
        self.assertIn("movil", T["err_tipo"])

    def test_js_no_codifica_lista_de_tipos(self):
        from optimus import web
        self.assertNotIn("['ip', 'cidr', 'dominio', 'wifi']",
                         web._JS_ASISTENTE)
        self.assertIn("T.tipos_objetivo", web._JS_ASISTENTE)


class TestSimularTodasLasPlantillas(unittest.TestCase):
    """Cada plantilla ejemplo se crea y simula sin error (incl. movil)."""

    def test_crear_y_simular_cada_ejemplo(self):
        from optimus.plantillas_ejemplo import CLAVES_EJEMPLO, plantilla_ejemplo

        def transporte(url, payload, headers, timeout):
            return {"choices": [{"message": {"content": '{"acciones": []}'}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2}}

        for clave in CLAVES_EJEMPLO:
            with self.subTest(ejemplo=clave):
                cliente = ClienteModelo(
                    transporte=transporte, reintentos=0, espera_s=0,
                    entorno={"DEEPSEEK_API_KEY": "x"})
                est = Estado(":memory:")
                est.empresa_activa_defecto()
                orq = Orquestador(est, cliente_modelo=cliente)
                pl = plantilla_ejemplo(clave)
                eid = orq.crear_encargo(validar_contrato(pl.contrato))
                orq.fijar_presupuesto(eid, pl.presupuesto_usd)
                ej = EjecutorSandbox(orq, proceso=lambda c, t: (0, ""))
                with tempfile.TemporaryDirectory() as tmp:
                    res = Corrida(orq, ej).ejecutar(
                        eid, simulacion=True, iteraciones=1,
                        ruta_informe=str(Path(tmp) / "i.md"),
                        ruta_json=str(Path(tmp) / "s.json"))
                # Lo esencial: crear + simular no lanza error. wifi corre
                # por el agente local y no genera tareas de sandbox, así
                # que puede quedar "creado"; el resto llega a "completado".
                self.assertFalse(res.get("parcial"), clave)
                self.assertIn("tareas", res)
                self.assertNotEqual(
                    est.obtener_encargo(eid).estado, "error", clave)


if __name__ == "__main__":
    unittest.main()
