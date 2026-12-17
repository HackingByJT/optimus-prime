import tempfile
import unittest
from pathlib import Path

from optimus.contrato import ContratoInvalido
from optimus.estado import Estado
from optimus.evidencia import verificar
from optimus.orquestador import Orquestador
from tests.ayudantes import contrato_prueba


class TestOrquestador(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta_evidencia = Path(self.tmp.name) / "evidencia.jsonl"
        self.estado = Estado(":memory:")
        self.orquestador = Orquestador(self.estado, self.ruta_evidencia)
        self.encargo_id = self.orquestador.crear_encargo(contrato_prueba())

    def tearDown(self):
        self.estado.cerrar()
        self.tmp.cleanup()

    def test_plan_por_fases_idempotente(self):
        tareas = self.estado.listar_tareas(self.encargo_id)
        self.assertEqual([t.fase for t in tareas],
                         ["recon", "web", "reporte"])
        self.assertEqual([t.especialista for t in tareas],
                         ["recon", "web", "reporte"])
        otra_vez = self.orquestador.generar_plan(self.encargo_id)
        self.assertEqual(len(otra_vez), 3)
        objetivos = self.estado.listar_objetivos(self.encargo_id)
        self.assertEqual([o.valor for o in objetivos], ["10.77.0.1"])

    def test_contrato_invalido_no_crea_encargo(self):
        with self.assertRaises(ContratoInvalido):
            self.orquestador.crear_encargo({"nombre": "sin nada"})
        self.assertEqual(len(self.estado.listar_encargos()), 1)

    def test_contexto_acotado(self):
        tarea = self.estado.listar_tareas(self.encargo_id)[0]
        contexto = self.orquestador.contexto_tarea(tarea.id)
        self.assertEqual(contexto["tarea"]["host"], "10.77.0.1")
        self.assertEqual(contexto["alcance"]["objetivos"][0]["valor"],
                         "10.77.0.1")
        self.assertIn("explotacion",
                      contexto["alcance"]["acciones_permitidas"])
        self.assertEqual(contexto["hallazgos_previos"], [])

    def test_ejecutar_todo_completa_y_evidencia_integra(self):
        ejecutores = {
            "recon": lambda ctx: {"activos": 1},
            "web": lambda ctx: "sin hallazgos",
            "reporte": lambda ctx: {"informe": "informe.md"},
        }
        hechas = self.orquestador.ejecutar_todo(self.encargo_id, ejecutores)
        self.assertEqual([t.estado for t in hechas], ["completada"] * 3)
        self.assertEqual(
            self.estado.obtener_encargo(self.encargo_id).estado, "completado"
        )
        ok, errores = verificar(self.ruta_evidencia)
        self.assertTrue(ok, errores)
        eventos = self.estado.listar_eventos(self.encargo_id)
        self.assertTrue(all(e.hash_evidencia for e in eventos))

    def test_fuera_de_alcance_denegado_y_registrado(self):
        decision = self.orquestador.proponer_accion(
            self.encargo_id, "8.8.8.8", "reconocimiento"
        )
        self.assertFalse(decision.permitido)
        denegaciones = self.estado.listar_eventos(self.encargo_id,
                                                   "denegacion")
        self.assertEqual(len(denegaciones), 1)
        self.assertIn("8.8.8.8", denegaciones[0].detalle)
        ok, errores = verificar(self.ruta_evidencia)
        self.assertTrue(ok, errores)

    def test_tarea_fuera_de_alcance_no_ejecuta(self):
        tarea = self.estado.crear_tarea(
            self.encargo_id, "web", "web", "Tarea trampa", "explotacion",
            host="8.8.8.8", puerto=443,
        )
        llamadas = []
        resultado = self.orquestador.ejecutar_tarea(
            tarea.id, lambda ctx: llamadas.append(ctx) or {}
        )
        self.assertEqual(resultado.estado, "denegada")
        self.assertEqual(llamadas, [])
        self.assertIn("fuera del alcance", resultado.resultado["motivo"])

    def test_accion_prohibida_denegada(self):
        decision = self.orquestador.proponer_accion(
            self.encargo_id, "10.77.0.1", "dos", puerto=3000
        )
        self.assertFalse(decision.permitido)

    def test_parada_global_y_reanudacion(self):
        self.orquestador.parada_global(self.encargo_id)
        self.assertTrue(
            self.estado.obtener_encargo(self.encargo_id).detenido
        )
        decision = self.orquestador.proponer_accion(
            self.encargo_id, "10.77.0.1", "reconocimiento", puerto=3000
        )
        self.assertFalse(decision.permitido)
        hechas = self.orquestador.ejecutar_todo(
            self.encargo_id, {"recon": lambda ctx: {}}
        )
        self.assertEqual(hechas, [])

        pendientes = self.orquestador.reanudar(self.encargo_id)
        self.assertEqual(pendientes, 3)
        decision = self.orquestador.proponer_accion(
            self.encargo_id, "10.77.0.1", "reconocimiento", puerto=3000
        )
        self.assertTrue(decision.permitido)

    def test_reanudar_recupera_tarea_en_curso(self):
        tarea = self.estado.listar_tareas(self.encargo_id)[0]
        self.estado.actualizar_tarea(tarea.id, estado="en_curso")
        pendientes = self.orquestador.reanudar(self.encargo_id)
        self.assertEqual(pendientes, 3)
        self.assertEqual(
            self.estado.obtener_tarea(tarea.id).estado, "pendiente"
        )

    def test_fallo_del_ejecutor_queda_registrado(self):
        tarea = self.estado.listar_tareas(self.encargo_id)[0]

        def explota(ctx):
            raise RuntimeError("sandbox caído")

        resultado = self.orquestador.ejecutar_tarea(tarea.id, explota)
        self.assertEqual(resultado.estado, "fallida")
        self.assertIn("sandbox caído", resultado.resultado["error"])
        tipos = [e.tipo for e in self.estado.listar_eventos(self.encargo_id)]
        self.assertIn("tarea_fallida", tipos)


if __name__ == "__main__":
    unittest.main()
