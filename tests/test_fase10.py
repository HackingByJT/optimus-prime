"""Pruebas Fase 10: las 4 clases que faltaban (sin red ni Docker).

Respuestas simuladas realistas de Juice Shop: positivas y de
control/negativas. La cobertura real la dirá la próxima corrida en
el laboratorio; aquí se prueba que las sondas llegan a la evidencia
y que los detectores no inventan hallazgos con el fixture limpio.
"""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from optimus.benchmark import cargar_manifiesto, clasificar
from optimus.cadena import (EMAIL_LAB, accion_captcha, accion_login,
                           accion_registro, acciones_autenticadas,
                           acciones_sin_sesion, extraer_captcha,
                           extraer_id_usuario, extraer_token)
from optimus.corrida import Corrida
from optimus.defensa import paquete_defensa
from optimus.detectores import detectar, detectar_lote
from optimus.ejecutor_sandbox import (ArgvRechazado, EjecutorSandbox,
                                     validar_argv)
from optimus.especialistas import ESPECIALISTAS_OWASP
from optimus.estado import Estado
from optimus.evidencia import redactar, redactar_argv
from optimus.orquestador import Orquestador
from optimus.plantillas import acciones_plantillas

from tests.ayudantes import contrato_prueba

HOST, PUERTO = "10.77.0.1", 3000
BASE = f"http://{HOST}:{PUERTO}"


def _b64(datos: bytes) -> str:
    return base64.urlsafe_b64encode(datos).decode().rstrip("=")


TOKEN = (f"{_b64(b'{\"alg\":\"HS256\",\"typ\":\"JWT\"}')}"
         f".{_b64(b'{\"id\":42,\"email\":\"lab@example.invalid\"}')}"
         ".firma-de-laboratorio")


def _resultado(argv, salida):
    return {"argv": argv, "estado": "ejecutado", "codigo": 0,
            "salida": salida}


def _titulos(hallazgos):
    return [h["titulo"] for h in hallazgos]


class TestXSS(unittest.TestCase):
    def test_resena_persistida_y_limpia_no(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        get_resenas = acciones[1]
        salida = ('HTTP/1.1 200 OK\nContent-Type: application/json\n\n'
                  '{"status":"success","data":[{"message":'
                  '"<optimus-xss-7f3a> optimus-lab","author":'
                  f'"{EMAIL_LAB}"}}]}}')
        hallazgos = detectar(_resultado(get_resenas, salida),
                             HOST, PUERTO)
        xss = [h for h in hallazgos if "XSS almacenado" in h["titulo"]]
        self.assertEqual(len(xss), 1)
        self.assertEqual(xss[0]["cwe"], "CWE-79")
        self.assertEqual(xss[0]["clase"], "xss")
        # Codificado o ausente: no hay hallazgo.
        for limpio in ('{"data":[{"message":"hola"}]}',
                       '{"data":[{"message":'
                       '"&lt;optimus-xss-7f3a&gt;"}]}'):
            self.assertFalse(any("XSS" in t for t in _titulos(
                detectar(_resultado(
                    get_resenas, f"HTTP/1.1 200 OK\n\n{limpio}"),
                    HOST, PUERTO))))

    def test_feedback_con_captcha_de_la_api(self):
        captcha = extraer_captcha(
            'HTTP/1.1 200 OK\n\n{"captchaId":7,"captcha":"2+3",'
            '"answer":"5"}')
        self.assertEqual(captcha, (7, "5"))
        self.assertIsNone(extraer_captcha('{"captchaId":7}'))
        acciones = acciones_autenticadas(
            BASE, TOKEN, usuario_id=42, captcha=captcha)
        post = [a for a in acciones if "/api/Feedbacks" in a[-1]
                and "POST" in a][0]
        cuerpo = json.loads(post[post.index("-d") + 1])
        self.assertEqual(cuerpo["captchaId"], 7)
        self.assertEqual(cuerpo["captcha"], "5")
        self.assertIn("<optimus-xss-7f3a>", cuerpo["comment"])
        get = [a for a in acciones if a[-1].endswith("/api/Feedbacks")
               and "POST" not in a][0]
        salida = ('HTTP/1.1 200 OK\n\n{"status":"success","data":'
                  '[{"comment":"<optimus-xss-7f3a> optimus-lab",'
                  '"rating":1,"UserId":42}]}')
        self.assertTrue(any("XSS almacenado" in t for t in _titulos(
            detectar(_resultado(get, salida), HOST, PUERTO))))

    def test_dom_xss_solo_en_js_servido(self):
        argv = [a for a in acciones_sin_sesion(BASE)
                if a[-1].endswith("/main.js")][0]
        salida = ("HTTP/1.1 200 OK\nContent-Type: application/"
                  "javascript\n\nthis.sanitizer."
                  "bypassSecurityTrustHtml(this.searchQuery)")
        self.assertTrue(any("XSS DOM" in t for t in _titulos(
            detectar(_resultado(argv, salida), HOST, PUERTO))))
        limpio = "HTTP/1.1 200 OK\n\nconsole.log('hola')"
        self.assertFalse(any("XSS" in t for t in _titulos(
            detectar(_resultado(argv, limpio), HOST, PUERTO))))


class TestNoSQL(unittest.TestCase):
    def _par(self, control, inyeccion):
        acciones = acciones_sin_sesion(BASE)
        argv_control = [a for a in acciones
                        if "track-order/optimus" in a[-1]][0]
        argv_inyeccion = [a for a in acciones
                          if "%7C%7C" in a[-1]][0]
        return [_resultado(argv_control, control),
                _resultado(argv_inyeccion, inyeccion)]

    def test_track_order_diferencial_redactado(self):
        lote = self._par(
            'HTTP/1.1 200 OK\n\n{"status":"success","data":[]}',
            'HTTP/1.1 200 OK\n\n{"status":"success","data":'
            '[{"orderId":"secreto-1","email":"a@b.c"},'
            '{"orderId":"secreto-2"}]}')
        hallazgos = detectar_lote(lote, HOST, PUERTO)
        nosql = [h for h in hallazgos if "NoSQL" in h["titulo"]]
        self.assertEqual(len(nosql), 1)
        self.assertEqual(nosql[0]["cwe"], "CWE-943")
        self.assertIn("2 pedidos", nosql[0]["evidencia"])
        self.assertNotIn("secreto-1", nosql[0]["evidencia"])
        self.assertNotIn("a@b.c", nosql[0]["evidencia"])

    def test_track_order_sin_diferencial_no_dispara(self):
        # Ambos cero (parcheado) o ambos con datos (sin control
        # válido): no se inventa el hallazgo.
        for control, inyeccion in (
                ('{"status":"success","data":[]}',
                 '{"status":"success","data":[]}'),
                ('{"status":"success","data":[{"orderId":"x"}]}',
                 '{"status":"success","data":[{"orderId":"x"}]}')):
            lote = self._par(f"HTTP/1.1 200 OK\n\n{control}",
                             f"HTTP/1.1 200 OK\n\n{inyeccion}")
            self.assertFalse(any(
                "track-order" in t for t in _titulos(
                    detectar_lote(lote, HOST, PUERTO))))


class TestSSRF(unittest.TestCase):
    def test_imagen_guardada_con_robots_interno(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        get_imagen = [a for a in acciones
                      if "/uploads/42.jpg" in a[-1]][0]
        salida = ("HTTP/1.1 200 OK\nContent-Type: image/jpeg\n\n"
                  "User-agent: *\nDisallow: /ftp")
        hallazgos = detectar(_resultado(get_imagen, salida),
                             HOST, PUERTO)
        ssrf = [h for h in hallazgos if "SSRF" in h["titulo"]]
        self.assertEqual(len(ssrf), 1)
        self.assertEqual(ssrf[0]["cwe"], "CWE-918")
        limpia = "HTTP/1.1 200 OK\n\n\xff\xd8\xff imagen binaria"
        self.assertFalse(any("SSRF" in t for t in _titulos(
            detectar(_resultado(get_imagen, limpia), HOST, PUERTO))))

    def test_diferencial_y_success_generico_no(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        robots = [a for a in acciones
                  if "/profile/image/url" in a[-1]
                  and "robots.txt" in " ".join(a)][0]
        control = [a for a in acciones
                   if "/profile/image/url" in a[-1]
                   and "optimus-inexistente" in " ".join(a)][0]
        # Un success genérico en solitario no confirma nada.
        generico = detectar(_resultado(
            robots, 'HTTP/1.1 200 OK\n\n{"success":true}'),
            HOST, PUERTO)
        self.assertFalse(any("SSRF" in t for t in _titulos(generico)))
        lote = [_resultado(robots, "HTTP/1.1 302 Found\n"
                                   "Location: /profile\n\n"),
                _resultado(control, 'HTTP/1.1 400 Bad Request\n\n'
                                    '{"error":"invalid image url"}')]
        self.assertTrue(any("SSRF" in t and "diferencial" in t
                            for t in _titulos(detectar_lote(
                                lote, HOST, PUERTO))))
        # Si el control también «funciona», no hay diferencial.
        lote_ok = [_resultado(robots, "HTTP/1.1 302 Found\n"
                                      "Location: /profile\n\n"),
                   _resultado(control, "HTTP/1.1 302 Found\n"
                                       "Location: /profile\n\n")]
        self.assertFalse(any("diferencial" in t for t in _titulos(
            detectar_lote(lote_ok, HOST, PUERTO))))

    def test_ejecutor_imageurl_solo_loopback_propio(self):
        base_argv = ["curl", "-s", "-i", "-X", "POST", "-H",
                     "Content-Type: application/json"]
        for bueno in ("http://localhost:3000/robots.txt",
                      "http://127.0.0.1:3000/robots.txt",
                      f"{BASE}/robots.txt"):
            objetivo = validar_argv(base_argv + [
                "-d", json.dumps({"imageUrl": bueno}),
                f"{BASE}/profile/image/url"])
            self.assertEqual(objetivo.host, HOST)
        for malo in ("http://169.254.169.254/latest/meta-data/",
                     "https://example.com/x.jpg",
                     "http://localhost:22/",
                     "file:///etc/passwd"):
            with self.assertRaises(ArgvRechazado, msg=malo):
                validar_argv(base_argv + [
                    "-d", json.dumps({"imageUrl": malo}),
                    f"{BASE}/profile/image/url"])


class TestOpenRedirect(unittest.TestCase):
    def test_bypass_a_marcador_invalid(self):
        variantes = [a for a in acciones_sin_sesion(BASE)
                     if "/redirect?to=" in a[-1]]
        self.assertEqual(len(variantes), 3)
        for argv in variantes:
            self.assertIn("optimus.invalid", argv[-1])
            salida = ("HTTP/1.1 302 Found\nLocation: "
                      "https://optimus.invalid/optimus-lab"
                      "?pwned=https://github.com/juice-shop/"
                      "juice-shop\n\n")
            hallazgos = detectar(_resultado(argv, salida),
                                 HOST, PUERTO)
            redir = [h for h in hallazgos
                     if "Open redirect" in h["titulo"]]
            self.assertEqual(len(redir), 1, argv)
            self.assertEqual(redir[0]["cwe"], "CWE-601")

    def test_redirect_interno_o_rechazado_no_dispara(self):
        argv = [a for a in acciones_sin_sesion(BASE)
                if "/redirect?to=" in a[-1]][0]
        for salida in (
                f"HTTP/1.1 302 Found\nLocation: {BASE}/login\n\n",
                "HTTP/1.1 406 Not Acceptable\n\n"
                '{"error":"Unrecognized target URL for redirect"}'):
            self.assertFalse(any("Open redirect" in t for t in
                                 _titulos(detectar(
                                     _resultado(argv, salida),
                                     HOST, PUERTO))))


class TestCadenaYAccionesBase(unittest.TestCase):
    def test_toda_accion_valida_y_solo_objetivo(self):
        acciones = ([accion_registro(BASE), accion_login(BASE),
                     accion_captcha(BASE)]
                    + acciones_sin_sesion(BASE)
                    + acciones_autenticadas(
                        BASE, TOKEN, usuario_id=42, captcha=(7, "5")))
        for especialista in ESPECIALISTAS_OWASP.values():
            acciones += especialista.acciones_base(HOST, PUERTO)
        acciones += [argv for _p, argv in
                     acciones_plantillas(HOST, PUERTO)]
        for argv in acciones:
            objetivo = validar_argv(argv)  # no debe lanzar
            self.assertEqual(objetivo.host, HOST, argv)
            texto = " ".join(argv)
            self.assertNotIn("169.254", texto)
            self.assertNotIn(" -L", texto)
        # Las sondas de las 4 clases están en las acciones base.
        texto_total = "\n".join(" ".join(a) for a in acciones)
        for sonda in ("track-order", "optimus.invalid",
                      "localhost:3000/robots.txt", "/rest/captcha",
                      "/rest/products/1/reviews"):
            self.assertIn(sonda, texto_total)

    def test_registro_login_sin_rol_ni_admin(self):
        registro = " ".join(accion_registro(BASE))
        self.assertIn(EMAIL_LAB, registro)
        self.assertNotIn('"role"', registro)
        self.assertNotIn("admin", " ".join(accion_login(BASE)))

    def test_extraccion_token_id_y_redaccion(self):
        salida = json.dumps({"authentication": {"token": TOKEN}})
        self.assertEqual(extraer_token(salida), TOKEN)
        self.assertEqual(extraer_id_usuario("", TOKEN), 42)
        self.assertEqual(extraer_id_usuario(
            '{"status":"success","data":{"id":42}}'), 42)
        argv = acciones_autenticadas(BASE, TOKEN, usuario_id=42)[0]
        self.assertNotIn(TOKEN, " ".join(redactar_argv(argv)))
        self.assertNotIn(TOKEN, redactar(salida))

    def test_titulos_clasifican_y_defensa(self):
        manifiesto = cargar_manifiesto(
            "benchmark/manifiesto-juice-shop.json")
        casos = {
            "XSS almacenado de laboratorio: marcador persistido "
            "sin codificar": "xss",
            "Inyección NoSQL en track-order (booleana $where)":
                "inyeccion-nosql",
            "SSRF autenticado: descarga interna guardada como "
            "imagen": "ssrf",
            "Open redirect sin validar destino (bypass de lista "
            "blanca)": "open-redirect",
        }
        for titulo, clase in casos.items():
            self.assertEqual(clasificar(titulo, manifiesto), clase,
                             titulo)
            paquete = paquete_defensa(
                {"titulo": titulo, "severidad": "alta",
                 "cwe": "CWE-79"})
            self.assertIn("regla_deteccion", paquete)


class TestCorridaFase10(unittest.TestCase):
    def test_corrida_completa_4_clases_sin_persistir_token(self):
        estado = Estado(":memory:")
        with tempfile.TemporaryDirectory() as tmp:
            orquestador = Orquestador(
                estado, Path(tmp) / "evidencia.jsonl")
            encargo_id = orquestador.crear_encargo(contrato_prueba())
            orquestador.fijar_presupuesto(encargo_id, 0.50)

            def transporte(url, cabeceras, cuerpo, timeout):
                sistema = cuerpo["messages"][0]["content"]
                texto = json.dumps(
                    {"hallazgos": []}
                    if sistema.startswith("Analiza")
                    else {"acciones": []})
                return {"choices": [{"message": {"content": texto}}],
                        "usage": {"prompt_tokens": 10,
                                  "prompt_cache_hit_tokens": 0,
                                  "completion_tokens": 5}}

            from optimus.modelos import ClienteModelo
            orquestador.cliente_modelo = ClienteModelo(
                transporte=transporte, reintentos=0, espera_s=0,
                entorno={"DEEPSEEK_API_KEY": "x"})

            def proceso(argv, timeout):
                texto = " ".join(argv)
                if argv[0] == "nc":
                    return 0, "Connection succeeded"
                if "/api/Users" in texto and EMAIL_LAB in texto:
                    return 0, ('HTTP/1.1 201 Created\n\n'
                               '{"status":"success","data":'
                               f'{{"id":42,"email":"{EMAIL_LAB}"}}}}')
                if "/rest/user/login" in texto and EMAIL_LAB in texto:
                    return 0, ('HTTP/1.1 200 OK\n\n'
                               '{"authentication":{"token":'
                               f'"{TOKEN}","bid":1}}}}')
                if "/rest/captcha" in texto:
                    return 0, ('HTTP/1.1 200 OK\n\n{"captchaId":7,'
                               '"captcha":"2+3","answer":"5"}')
                if "/rest/track-order/optimus" in texto:
                    return 0, ('HTTP/1.1 200 OK\n\n{"status":'
                               '"success","data":[]}')
                if "/rest/track-order/%27" in texto:
                    return 0, ('HTTP/1.1 200 OK\n\n{"status":'
                               '"success","data":[{"orderId":"s1"},'
                               '{"orderId":"s2"}]}')
                if "/redirect" in texto:
                    return 0, ("HTTP/1.1 302 Found\nLocation: "
                               "https://optimus.invalid/optimus-lab"
                               "?pwned=https://github.com/juice-shop/"
                               "juice-shop\n\n")
                if "/rest/products/1/reviews" in texto:
                    return 0, ('HTTP/1.1 200 OK\n\n{"status":'
                               '"success","data":[{"message":'
                               '"<optimus-xss-7f3a> optimus-lab",'
                               f'"author":"{EMAIL_LAB}"}}]}}')
                if "/api/Feedbacks" in texto:
                    return 0, ('HTTP/1.1 200 OK\n\n{"status":'
                               '"success","data":[{"comment":'
                               '"<optimus-xss-7f3a> optimus-lab",'
                               '"rating":1,"UserId":42}]}')
                if "/profile/image/url" in texto and \
                        "robots.txt" in texto:
                    return 0, ("HTTP/1.1 302 Found\n"
                               "Location: /profile\n\n")
                if "/profile/image/url" in texto:
                    return 0, ('HTTP/1.1 400 Bad Request\n\n'
                               '{"error":"invalid image url"}')
                if "/uploads/42.jpg" in texto:
                    return 0, ("HTTP/1.1 200 OK\n\nUser-agent: *\n"
                               "Disallow: /ftp")
                return 0, "HTTP/1.1 200 OK\n\n{}"

            ejecutor = EjecutorSandbox(orquestador, proceso=proceso)
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                encargo_id, simulacion=False, iteraciones=1,
                distribuidor=True, concurrencia=2,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
            evidencia = (Path(tmp) / "evidencia.jsonl").read_text(
                encoding="utf-8")
        titulos = [h.titulo for h in
                   estado.listar_hallazgos(encargo_id)]
        for clase in ("XSS almacenado", "NoSQL", "SSRF",
                      "Open redirect"):
            self.assertTrue(any(clase in t for t in titulos),
                            f"falta {clase}: {titulos}")
        # Token legítimo de laboratorio: ni hallazgo de JWT forjado
        # ni persistencia del token en evidencia/estado/tareas.
        self.assertFalse(any("JWT forjado" in t for t in titulos))
        self.assertGreaterEqual(resumen["hallazgos"], 4)
        self.assertNotIn(TOKEN, evidencia)
        for evento in estado.listar_eventos(encargo_id):
            self.assertNotIn(TOKEN, json.dumps(
                evento.datos, ensure_ascii=False))
            self.assertNotIn(TOKEN, evento.detalle)
        for tarea in estado.listar_tareas(encargo_id):
            self.assertNotIn(TOKEN, json.dumps(
                tarea.resultado or {}, ensure_ascii=False))
        estado.cerrar()


if __name__ == "__main__":
    unittest.main()
