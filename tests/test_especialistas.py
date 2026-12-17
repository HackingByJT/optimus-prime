import tempfile
import unittest
from pathlib import Path

from optimus.especialistas import Recon, Reporte, Web, normalizar_cwe, \
    parsear_nmap_xml
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from tests.ayudantes import NMAP_XML, contrato_prueba


class TestEspecialistas(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta_evidencia = Path(self.tmp.name) / "evidencia.jsonl"
        self.estado = Estado(":memory:")
        self.orquestador = Orquestador(self.estado, self.ruta_evidencia)
        self.encargo_id = self.orquestador.crear_encargo(contrato_prueba())
        self.recon = Recon(self.orquestador)
        self.web = Web(self.orquestador)
        self.reporte = Reporte(self.orquestador)

    def tearDown(self):
        self.estado.cerrar()
        self.tmp.cleanup()

    def test_parsear_nmap_xml(self):
        activos = parsear_nmap_xml(NMAP_XML)
        self.assertEqual([a["host"] for a in activos],
                         ["10.77.0.1", "8.8.8.8"])
        puertos = activos[0]["puertos"]
        self.assertEqual(len(puertos), 1)  # el 22 cerrado no entra
        self.assertEqual(puertos[0]["puerto"], 3000)
        self.assertEqual(puertos[0]["servicio"], "http")
        self.assertIn("Juice Shop", puertos[0]["version"])
        with self.assertRaises(ValueError):
            parsear_nmap_xml("esto no es xml")

    def test_recon_solo_registra_en_alcance(self):
        resultado = self.recon.importar_nmap(self.encargo_id, NMAP_XML)
        self.assertEqual(resultado["registrados"], ["10.77.0.1"])
        self.assertEqual(resultado["denegados"], ["8.8.8.8"])
        objetivos = self.estado.listar_objetivos(self.encargo_id)
        self.assertEqual([o.valor for o in objetivos], ["10.77.0.1"])
        self.assertEqual(objetivos[0].puertos, [3000])
        self.assertEqual(
            objetivos[0].servicios["3000"]["servicio"], "http"
        )
        self.assertEqual(
            len(self.estado.listar_eventos(self.encargo_id, "denegacion")), 1
        )

    def test_recon_ejecutar_con_ejecutor_inyectado(self):
        tarea = self.estado.listar_tareas(self.encargo_id)[0]
        contexto = self.orquestador.contexto_tarea(tarea.id)
        comandos = []

        def ejecutor(comando):
            comandos.append(comando)
            return NMAP_XML

        resultado = self.recon.ejecutar(contexto, ejecutor)
        self.assertEqual(comandos, [["nmap", "-sV", "-oX", "-",
                                     "10.77.0.1"]])
        self.assertEqual(resultado["registrados"], ["10.77.0.1"])

    def test_web_registra_comprobacion_y_hallazgo(self):
        decision = self.web.registrar_comprobacion(
            self.encargo_id, "10.77.0.1", "cabeceras", "sin CSP",
            puerto=3000,
        )
        self.assertTrue(decision.permitido)
        hallazgo = self.web.registrar_hallazgo(
            self.encargo_id, "Falta CSP", "baja", "10.77.0.1", puerto=3000,
            descripcion="La portada no envía Content-Security-Policy.",
            evidencia="HTTP/1.1 200 OK sin cabecera CSP", cwe="693",
        )
        self.assertEqual(hallazgo.cwe, "CWE-693")
        self.assertEqual(hallazgo.estado, "confirmado")
        self.assertEqual(
            len(self.estado.listar_hallazgos(self.encargo_id)), 1
        )

    def test_web_fuera_de_alcance_no_registra(self):
        decision = self.web.registrar_comprobacion(
            self.encargo_id, "8.8.8.8", "cabeceras", "x", puerto=443
        )
        self.assertFalse(decision.permitido)
        hallazgo = self.web.registrar_hallazgo(
            self.encargo_id, "Trampa", "alta", "8.8.8.8", puerto=443
        )
        self.assertIsNone(hallazgo)
        self.assertEqual(self.estado.listar_hallazgos(self.encargo_id), [])
        self.assertEqual(
            len(self.estado.listar_eventos(self.encargo_id, "denegacion")), 2
        )

    def test_normalizar_cwe(self):
        self.assertEqual(normalizar_cwe("79"), "CWE-79")
        self.assertEqual(normalizar_cwe("cwe-089"), "CWE-89")
        self.assertIsNone(normalizar_cwe(None))
        with self.assertRaises(ValueError):
            normalizar_cwe("XSS")

    def test_web_ejecutar_lote(self):
        tarea = self.estado.listar_tareas(self.encargo_id)[1]
        contexto = self.orquestador.contexto_tarea(tarea.id)
        resultado = self.web.ejecutar(contexto, [
            {"nombre": "cabeceras", "resultado": "sin CSP",
             "hallazgo": {"titulo": "Falta CSP", "severidad": "baja",
                          "cwe": "CWE-693"}},
            {"nombre": "cookies", "resultado": "correctas"},
        ])
        self.assertEqual(resultado, {"comprobaciones": 2, "hallazgos": 1})

    def test_informe_en_espanol_con_evidencia(self):
        self.recon.importar_nmap(self.encargo_id, NMAP_XML)
        self.web.registrar_hallazgo(
            self.encargo_id, "Falta CSP", "baja", "10.77.0.1", puerto=3000,
            cwe="CWE-693", evidencia="sin cabecera CSP",
        )
        informe = self.reporte.generar_informe(self.encargo_id)
        self.assertIn("# Informe de encargo — Laboratorio de prueba",
                      informe)
        self.assertIn("## Autorización y alcance", informe)
        self.assertIn("10.77.0.1", informe)
        self.assertIn("[baja] Falta CSP", informe)
        self.assertIn("CWE-693", informe)
        self.assertIn("Denegaciones de la puerta", informe)
        self.assertIn("8.8.8.8", informe)  # la denegación queda visible
        self.assertIn("cadena SHA-256 íntegra", informe)

    def test_guardar_informe(self):
        ruta = Path(self.tmp.name) / "informe.md"
        destino = self.reporte.guardar_informe(self.encargo_id, ruta)
        self.assertTrue(destino.exists())
        self.assertIn("Informe de encargo",
                      destino.read_text(encoding="utf-8"))
        tipos = [e.tipo for e in self.estado.listar_eventos(self.encargo_id)]
        self.assertIn("informe_generado", tipos)


if __name__ == "__main__":
    unittest.main()
