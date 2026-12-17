import tempfile
import unittest
from pathlib import Path

from optimus.estado import Estado
from tests.ayudantes import contrato_prueba


class TestEstado(unittest.TestCase):
    def setUp(self):
        self.estado = Estado(":memory:")
        self.encargo = self.estado.crear_encargo(
            "Laboratorio de prueba", contrato_prueba()
        )

    def tearDown(self):
        self.estado.cerrar()

    def test_encargo_crud_y_estados(self):
        self.assertEqual(self.encargo.estado, "creado")
        self.assertFalse(self.encargo.detenido)
        actualizado = self.estado.actualizar_encargo(
            self.encargo.id, estado="en_curso"
        )
        self.assertEqual(actualizado.estado, "en_curso")
        self.assertEqual(len(self.estado.listar_encargos()), 1)
        with self.assertRaises(ValueError):
            self.estado.actualizar_encargo(self.encargo.id, estado="volando")
        with self.assertRaises(KeyError):
            self.estado.obtener_encargo(9999)

    def test_objetivo_unico_se_actualiza(self):
        self.estado.registrar_objetivo(
            self.encargo.id, "ip", "10.77.0.1", puertos=[3000]
        )
        objetivo = self.estado.registrar_objetivo(
            self.encargo.id, "ip", "10.77.0.1", puertos=[3000, 8080],
            servicios={"3000": {"servicio": "http"}}, origen="recon",
        )
        self.assertEqual(len(self.estado.listar_objetivos(self.encargo.id)), 1)
        self.assertEqual(objetivo.puertos, [3000, 8080])
        self.assertEqual(objetivo.servicios["3000"]["servicio"], "http")

    def test_tareas_crud_y_filtro(self):
        tarea = self.estado.crear_tarea(
            self.encargo.id, "recon", "recon", "Inventario",
            "reconocimiento", host="10.77.0.1", puerto=3000,
        )
        self.assertEqual(tarea.estado, "pendiente")
        hecha = self.estado.actualizar_tarea(
            tarea.id, estado="completada", resultado={"activos": 1}
        )
        self.assertEqual(hecha.resultado, {"activos": 1})
        self.assertEqual(
            len(self.estado.listar_tareas(self.encargo.id, "pendiente")), 0
        )
        with self.assertRaises(ValueError):
            self.estado.actualizar_tarea(tarea.id, estado="inventado")

    def test_hallazgos_ordenados_por_severidad(self):
        self.estado.registrar_hallazgo(
            self.encargo.id, "Cabecera ausente", "baja", host="10.77.0.1"
        )
        self.estado.registrar_hallazgo(
            self.encargo.id, "Inyección SQL", "critica", cwe="CWE-89",
            host="10.77.0.1", puerto=3000,
        )
        hallazgos = self.estado.listar_hallazgos(self.encargo.id)
        self.assertEqual([h.severidad for h in hallazgos],
                         ["critica", "baja"])
        with self.assertRaises(ValueError):
            self.estado.registrar_hallazgo(
                self.encargo.id, "X", "gravísima"
            )

    def test_eventos_y_resumen(self):
        self.estado.registrar_evento(self.encargo.id, "nota", "inicio")
        self.estado.registrar_evento(
            self.encargo.id, "denegacion", "fuera de alcance",
            hash_evidencia="a" * 64,
        )
        resumen = self.estado.resumen(self.encargo.id)
        self.assertEqual(resumen["eventos"], 2)
        self.assertEqual(resumen["denegaciones"], 1)
        self.assertEqual(
            len(self.estado.listar_eventos(self.encargo.id, "denegacion")), 1
        )

    def test_persistencia_en_archivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "estado.db"
            with Estado(ruta) as estado:
                encargo = estado.crear_encargo("Persistente",
                                               contrato_prueba())
            with Estado(ruta) as estado:
                recuperado = estado.obtener_encargo(encargo.id)
                self.assertEqual(recuperado.nombre, "Persistente")


if __name__ == "__main__":
    unittest.main()
