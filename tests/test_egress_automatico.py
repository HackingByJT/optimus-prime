"""Egress automático al lanzar corrida real (web y CLI).

Al lanzar en real, Optimus aplica y verifica la allowlist del
contrato dentro del sandbox (argv fijos de Docker, sin shell libre)
antes de gastar modelo. Si falla, aborta con gasto cero, tareas
pendientes y estado visible en eventos/resumen.
"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from optimus.contrato import validar_contrato
from optimus.corrida import Corrida
from optimus.egress import (EgressError, aplicar_egress_sandbox,
                             asegurar_sandbox)
from optimus.ejecutor_sandbox import EjecutorSandbox
from optimus.estado import Estado
from optimus.modelos import ClienteModelo
from optimus.orquestador import Orquestador

from tests.ayudantes import contrato_prueba


def _contrato():
    return validar_contrato(contrato_prueba())


def _proceso_docker_falso(llamadas, *, corriendo=True, drop=True):
    def proceso(argv, timeout, stdin=None):
        llamadas.append((argv, stdin))
        if argv[1] == "inspect":
            return (0, "true\n") if corriendo else (1, "No such object")
        if argv[-2:] == ["--", "--aplicar"]:
            return 0, "Egress: solo destinos del contrato"
        if ("iptables" in argv or "ip6tables" in argv) and "-C" in argv:
            return 0, ""
        if ("iptables" in argv or "ip6tables" in argv) and "-S" in argv:
            destino = _contrato().objetivos[0].valor
            linea = (f"-A OPTIMUS-EGRESS -d {destino} -j ACCEPT\n"
                     if "iptables" in argv else "")
            return 0, (linea
                       + ("-A OPTIMUS-EGRESS -j DROP\n" if drop else ""))
        return 0, "ok"
    return proceso


class TestAplicarEgressSandbox(unittest.TestCase):
    def test_aplica_y_verifica_sin_shell_libre(self):
        llamadas = []
        resultado = aplicar_egress_sandbox(
            _contrato(), proceso=_proceso_docker_falso(llamadas))
        self.assertTrue(resultado["verificado"])
        self.assertEqual(resultado["estado"], "aplicado")
        argvs = [a for a, _ in llamadas]
        # Solo argv fijos de Docker; el script viaja por stdin.
        self.assertTrue(all(a[0] == "docker" for a in argvs))
        aplicar = next(s for a, s in llamadas if "--aplicar" in a)
        self.assertIn(_contrato().objetivos[0].valor, aplicar)
        self.assertIn("-j DROP", aplicar)

    def test_contenedor_caido_se_levanta_solo(self):
        llamadas = []
        estado = {"corriendo": False}

        def proceso(argv, timeout, stdin=None):
            llamadas.append(argv)
            if argv[1] == "inspect":
                return 0, ("true sin-healthcheck\n" if estado["corriendo"]
                           else "false sin-healthcheck\n")
            if argv[1] == "compose":
                estado["corriendo"] = True
                return 0, "Started"
            if argv[-1] == "true":
                return 0, ""
            return _proceso_docker_falso([])(argv, timeout, stdin)

        resultado = aplicar_egress_sandbox(_contrato(), proceso=proceso)
        self.assertTrue(resultado["sandbox"]
                        ["arrancado_automaticamente"])
        compose = next(a for a in llamadas if a[1] == "compose")
        self.assertEqual(compose[-3:], ["up", "-d", "sandbox"])
        # Compose va antes de aplicar el egress.
        self.assertLess(llamadas.index(compose),
                        next(i for i, a in enumerate(llamadas)
                             if "--aplicar" in a))

    def test_sandbox_que_no_arranca_aborta(self):
        def proceso(argv, timeout, stdin=None):
            if argv[1] == "inspect":
                return 0, "false sin-healthcheck\n"
            if argv[1] == "compose":
                return 1, "docker caído de prueba"
            return 0, "ok"

        with self.assertRaisesRegex(EgressError, "no pude levantar"):
            asegurar_sandbox(proceso=proceso, dormir=lambda s: None)

    def test_sandbox_sin_salud_aborta(self):
        def proceso(argv, timeout, stdin=None):
            if argv[1] == "inspect":
                return 0, "true unhealthy\n"
            return 0, "ok"

        with self.assertRaisesRegex(EgressError, "no quedó sano"):
            asegurar_sandbox(proceso=proceso, intentos=2,
                             dormir=lambda s: None)

    def test_sin_drop_la_verificacion_falla(self):
        with self.assertRaisesRegex(EgressError, "DROP"):
            aplicar_egress_sandbox(
                _contrato(),
                proceso=_proceso_docker_falso([], drop=False))

    def test_dominio_a_y_aaaa_verifica_ambas_familias(self):
        contrato = contrato_prueba()
        contrato["objetivos"] = [{
            "tipo": "dominio", "valor": "pulso.example",
            "puertos": [80, 443]}]
        llamadas = []

        def proceso(argv, timeout, stdin=None):
            llamadas.append((argv, stdin))
            if argv[1] == "inspect":
                return 0, "true\n"
            if argv[-2:] == ["--", "--aplicar"]:
                return 0, "ok"
            if "-C" in argv:
                return 0, ""
            if "-S" in argv and "ip6tables" in argv:
                return 0, ("-A OPTIMUS-EGRESS -d "
                           "2606:4700:3033::6815:9d9/128 -p tcp "
                           "-j ACCEPT\n-A OPTIMUS-EGRESS -j DROP\n")
            if "-S" in argv:
                return 0, ("-A OPTIMUS-EGRESS -d 203.0.113.10/32 "
                           "-p tcp -j ACCEPT\n"
                           "-A OPTIMUS-EGRESS -j DROP\n")
            return 0, "ok"

        resultado = aplicar_egress_sandbox(
            validar_contrato(contrato), proceso=proceso,
            resolver=lambda d: ["203.0.113.10",
                                "2606:4700:3033::6815:9d9"])
        self.assertEqual(resultado["familias"],
                         {"ipv4": "aplicado", "ipv6": "aplicado"})
        script = next(s for a, s in llamadas if "--aplicar" in a)
        self.assertIn("ip6tables -A OPTIMUS-EGRESS -d 2606:", script)

    def test_dominio_sin_resolver_lanza(self):
        contrato = contrato_prueba()
        contrato["objetivos"] = [{
            "tipo": "dominio", "valor": "blanco.invalid",
            "puertos": [443]}]
        with self.assertRaisesRegex(EgressError, "sin resolver"):
            aplicar_egress_sandbox(
                validar_contrato(contrato),
                proceso=_proceso_docker_falso([]),
                resolver=lambda d: [])


def _entorno():
    def transporte(url, cabeceras, cuerpo, timeout):
        import json as _json
        sistema = cuerpo["messages"][0]["content"]
        texto = _json.dumps({"hallazgos": []} if "hallazgos" in sistema
                            else {"acciones": [], "notas": ""})
        return {"choices": [{"message": {"content": texto}}],
                "usage": {"prompt_tokens": 10,
                          "prompt_cache_hit_tokens": 0,
                          "completion_tokens": 5}}

    cliente = ClienteModelo(transporte=transporte, reintentos=0,
                            espera_s=0,
                            entorno={"DEEPSEEK_API_KEY": "x"})
    estado = Estado(":memory:")
    orquestador = Orquestador(estado, cliente_modelo=cliente)
    encargo_id = orquestador.crear_encargo(contrato_prueba())
    orquestador.fijar_presupuesto(encargo_id, 0.50)
    return estado, orquestador, encargo_id


class TestCorridaEgressAutomatico(unittest.TestCase):
    def test_fallo_de_egress_aborta_sin_gastar(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: (0, "ok"))

        def aplicador(contrato):
            raise EgressError("contenedor caído de prueba")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "egress"):
                Corrida(orquestador, ejecutor,
                        aplicador_egress=aplicador).ejecutar(
                    encargo_id, simulacion=False,
                    ruta_informe=Path(tmp) / "informe.md",
                    ruta_json=Path(tmp) / "optimus.json")
        self.assertEqual(estado.uso_llm(encargo_id)["gastado_usd"], 0)
        tipos = [e.tipo for e in estado.listar_eventos(encargo_id)]
        self.assertIn("corrida_abortada_egress", tipos)
        estados = {t.estado for t in estado.listar_tareas(encargo_id)
                   if t.fase in ("recon", "web")}
        self.assertEqual(estados, {"pendiente"})

    def test_egress_aplicado_queda_visible(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: (0, "HTTP/1.1 200 OK"))
        aplicado = {"estado": "aplicado",
                    "contenedor": "optimus-sandbox", "reglas": 1,
                    "destinos": ["10.77.0.1"], "verificado": True}
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(
                orquestador, ejecutor,
                aplicador_egress=lambda c: aplicado).ejecutar(
                encargo_id, simulacion=False, iteraciones=1,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
        self.assertEqual(resumen["egress"], aplicado)
        tipos = [e.tipo for e in estado.listar_eventos(encargo_id)]
        self.assertIn("egress_aplicado", tipos)

    def test_simulacion_no_toca_egress(self):
        estado, orquestador, encargo_id = _entorno()
        ejecutor = EjecutorSandbox(
            orquestador, proceso=lambda a, t: (0, "ok"))

        def aplicador(contrato):
            raise AssertionError("simulación no debe aplicar egress")

        with tempfile.TemporaryDirectory() as tmp:
            resumen = Corrida(
                orquestador, ejecutor,
                aplicador_egress=aplicador).ejecutar(
                encargo_id, simulacion=True,
                ruta_informe=Path(tmp) / "informe.md",
                ruta_json=Path(tmp) / "optimus.json")
        self.assertIsNone(resumen["egress"])


class TestWebEgressVisible(unittest.TestCase):
    def test_resumen_web_incluye_egress(self):
        from optimus.web import AplicacionWeb
        estado, orquestador, encargo_id = _entorno()
        egress = {"estado": "aplicado", "contenedor": "optimus-sandbox",
                  "reglas": 1, "verificado": True}

        class CorridaFalsa:
            def ejecutar(self, encargo_id, **kwargs):
                return {"hallazgos": 0, "costo_usd": 0.0,
                        "duracion_min": 0.0, "parcial": False,
                        "informe": "i.md", "json": "o.json",
                        "egress": egress}

        with tempfile.TemporaryDirectory() as tmp:
            app = AplicacionWeb(
                estado, orquestador, directorio_salida=tmp,
                fabrica_corrida=lambda orq: CorridaFalsa())
            registro = app.lanzar_corrida(encargo_id, simulacion=False)
            for _ in range(100):
                if registro["estado"] != "en_curso":
                    break
                time.sleep(0.02)
        self.assertEqual(registro["estado"], "completada")
        self.assertEqual(registro["resumen"]["egress"], egress)


if __name__ == "__main__":
    unittest.main()
