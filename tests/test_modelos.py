"""Pruebas Fase 3: modelos, presupuesto, degradación y CLI (sin red)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from optimus.cli import main
from optimus.estado import Estado
from optimus.modelos import (PERFILES, ClienteModelo, ErrorModelo,
                             Presupuesto, PresupuestoAgotado,
                             acotar_contexto, degradar)
from optimus.orquestador import Orquestador

from tests.ayudantes import contrato_prueba


def transporte_falso(texto="ok", entrada=1000, cache=800, salida=100,
                     registro=None):
    def transporte(url, cabeceras, cuerpo, timeout):
        if registro is not None:
            registro.append({"url": url, "cuerpo": cuerpo,
                             "auth": "Authorization" in cabeceras})
        return {"choices": [{"message": {"content": texto}}],
                "usage": {"prompt_tokens": entrada,
                          "prompt_cache_hit_tokens": cache,
                          "completion_tokens": salida}}
    return transporte


class TestPerfilesYCosto(unittest.TestCase):
    def test_perfiles_por_nivel(self):
        self.assertEqual(PERFILES["eco"].modelo, "deepseek-flash")
        self.assertEqual(PERFILES["pro"].modelo, "deepseek-v4-pro")
        self.assertEqual(PERFILES["local"].modelo, "qwen3:4b")
        self.assertFalse(PERFILES["local"].requiere_clave)

    def test_costo_con_cache(self):
        # 200 sin caché a 0.30 + 800 caché a 0.006 + 100 salida a 1.20
        costo = PERFILES["eco"].costo(1000, 800, 100)
        self.assertAlmostEqual(costo, (60 + 4.8 + 120) / 1_000_000)

    def test_sin_clave_error_claro_sin_red(self):
        cliente = ClienteModelo(transporte=transporte_falso(), entorno={})
        with self.assertRaises(ErrorModelo) as ctx:
            cliente.completar("eco", [{"role": "user", "content": "hola"}])
        self.assertIn("DEEPSEEK_API_KEY", str(ctx.exception))

    def test_llamada_con_transporte_falso(self):
        registro = []
        cliente = ClienteModelo(transporte=transporte_falso(registro=registro),
                                entorno={"DEEPSEEK_API_KEY": "clave-prueba"})
        r = cliente.completar("eco", [{"role": "user", "content": "hola"}])
        self.assertEqual(r.texto, "ok")
        self.assertTrue(registro[0]["auth"])
        self.assertTrue(registro[0]["url"].endswith("/chat/completions"))
        self.assertGreater(r.costo_usd, 0)

    def test_reintentos_acotados(self):
        intentos = {"n": 0}

        def inestable(url, cabeceras, cuerpo, timeout):
            intentos["n"] += 1
            if intentos["n"] < 3:
                raise ErrorModelo("HTTP 500 del proveedor de modelos")
            return transporte_falso()(url, cabeceras, cuerpo, timeout)

        cliente = ClienteModelo(transporte=inestable, reintentos=2,
                                espera_s=0,
                                entorno={"DEEPSEEK_API_KEY": "x"})
        self.assertEqual(cliente.completar(
            "eco", [{"role": "user", "content": "hola"}]).texto, "ok")
        self.assertEqual(intentos["n"], 3)


class TestContextoYDegradacion(unittest.TestCase):
    def test_contexto_acotado(self):
        texto = "A" * 5000 + "B" * 5000
        recortado = acotar_contexto(texto, 1000)
        self.assertLessEqual(len(recortado), 1000)
        self.assertIn("recortado", recortado)
        self.assertTrue(recortado.startswith("A"))
        self.assertTrue(recortado.endswith("B"))

    def test_degradacion(self):
        self.assertEqual(degradar("pro", 0.5), "pro")
        self.assertEqual(degradar("pro", 0.85), "eco")
        self.assertEqual(degradar("eco", 0.85), "eco")
        self.assertEqual(degradar("eco", 0.97), "local")
        self.assertEqual(degradar("pro", 0.97), "local")


class TestPresupuestoOrquestador(unittest.TestCase):
    def setUp(self):
        self.estado = Estado(":memory:")
        self.registro = []
        cliente = ClienteModelo(
            transporte=transporte_falso(registro=self.registro),
            entorno={"DEEPSEEK_API_KEY": "clave-prueba"})
        self.orq = Orquestador(self.estado, cliente_modelo=cliente)
        self.encargo = self.orq.crear_encargo(contrato_prueba())

    def tearDown(self):
        self.estado.cerrar()

    def test_tope_corta_y_registra(self):
        # Cada llamada eco cuesta ~US$0.000185; tope mínimo lo corta.
        self.orq.fijar_presupuesto(self.encargo, 0.0001)
        self.orq.llamar_modelo(self.encargo, "web",
                               [{"role": "user", "content": "hola"}])
        with self.assertRaises(PresupuestoAgotado):
            self.orq.llamar_modelo(self.encargo, "web",
                                   [{"role": "user", "content": "otra"}])
        tipos = [e.tipo for e in self.estado.listar_eventos(self.encargo)]
        self.assertIn("presupuesto_agotado", tipos)
        self.assertIn("llamada_modelo", tipos)
        self.assertEqual(len(self.registro), 1)  # segunda no salió

    def test_enrutado_por_fase_y_degradacion(self):
        self.orq.fijar_presupuesto(self.encargo, 1.0)
        r = self.orq.llamar_modelo(self.encargo, "reporte",
                                   [{"role": "user", "content": "informe"}])
        self.assertEqual(r.nivel, "pro")
        # Simula 85% gastado: reporte degrada pro -> eco.
        self.estado.registrar_uso_llm(self.encargo, "pro",
                                      "deepseek-v4-pro", 0, 0, 0, 0.85)
        r = self.orq.llamar_modelo(self.encargo, "reporte",
                                   [{"role": "user", "content": "informe"}])
        self.assertEqual(r.nivel, "eco")

    def test_ejecutor_llm_puerta_deniega_fuera_de_alcance(self):
        propuesta = json.dumps({"acciones": [
            {"host": "10.77.0.1", "puerto": 3000,
             "accion": "reconocimiento", "descripcion": "en alcance"},
            {"host": "8.8.8.8", "puerto": 53,
             "accion": "reconocimiento", "descripcion": "fuera"},
        ], "notas": "plan"})
        cliente = ClienteModelo(transporte=transporte_falso(texto=propuesta),
                                entorno={"DEEPSEEK_API_KEY": "x"})
        orq = Orquestador(self.estado, cliente_modelo=cliente)
        tarea = self.estado.listar_tareas(self.encargo)[0]
        resultado = orq.ejecutar_tarea(tarea.id, orq.ejecutor_llm("recon"))
        self.assertEqual(resultado.estado, "completada")
        self.assertEqual(len(resultado.resultado["acciones_permitidas"]), 1)
        self.assertEqual(len(resultado.resultado["acciones_denegadas"]), 1)


class TestCliFase3(unittest.TestCase):
    def _run(self, argv):
        salida, errores = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(salida), \
                contextlib.redirect_stderr(errores):
            codigo = main(argv)
        return codigo, salida.getvalue(), errores.getvalue()

    def test_modelo_listar_es_en(self):
        codigo, salida, _ = self._run(["modelo", "listar"])
        self.assertEqual(codigo, 0)
        self.assertIn("deepseek-flash", salida)
        codigo, salida, _ = self._run(["--lang", "en", "model", "list"])
        self.assertEqual(codigo, 0)
        self.assertIn("input", salida)

    def test_modelo_probar_sin_clave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            codigo, _, errores = self._run(["modelo", "probar", "eco"])
        self.assertEqual(codigo, 1)
        self.assertIn("DEEPSEEK_API_KEY", errores)

    def test_presupuesto_fijar_y_ver(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "estado.db")
            ev = str(Path(tmp) / "evidencia.jsonl")
            contrato = Path(tmp) / "contrato.json"
            contrato.write_text(json.dumps(contrato_prueba()),
                                encoding="utf-8")
            codigo, salida, _ = self._run(
                ["encargo", "crear", str(contrato), "--db", db,
                 "--evidencia", ev])
            self.assertEqual(codigo, 0)
            codigo, salida, _ = self._run(
                ["presupuesto", "fijar", "1", "0.50", "--db", db,
                 "--evidencia", ev])
            self.assertEqual(codigo, 0)
            self.assertIn("0.50", salida)
            codigo, salida, _ = self._run(
                ["--lang", "en", "budget", "show", "1", "--db", db,
                 "--evidencia", ev])
            self.assertEqual(codigo, 0)
            self.assertIn("cap US$0.50", salida)


if __name__ == "__main__":
    unittest.main()
