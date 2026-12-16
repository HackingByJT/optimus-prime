import json
import tempfile
import unittest
from pathlib import Path

from optimus.evidencia import redactar, registrar, verificar


class TestEvidencia(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta = Path(self.tmp.name) / "evidencia.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_cadena_valida(self):
        registrar(self.ruta, "nota", "inicio de laboratorio")
        registrar(self.ruta, "hallazgo", "puerto 3000 abierto en el blanco")
        registrar(self.ruta, "nota", "fin de la corrida")
        ok, errores = verificar(self.ruta)
        self.assertTrue(ok, errores)
        self.assertEqual(errores, [])

    def test_alteracion_detectada(self):
        registrar(self.ruta, "nota", "evento uno")
        registrar(self.ruta, "nota", "evento dos")
        lineas = self.ruta.read_text(encoding="utf-8").splitlines()
        registro = json.loads(lineas[0])
        registro["detalle"] = "evento alterado"
        lineas[0] = json.dumps(registro, ensure_ascii=False)
        self.ruta.write_text("\n".join(lineas) + "\n", encoding="utf-8")
        ok, errores = verificar(self.ruta)
        self.assertFalse(ok)
        self.assertTrue(errores)

    def test_borrado_detectado(self):
        registrar(self.ruta, "nota", "evento uno")
        registrar(self.ruta, "nota", "evento dos")
        registrar(self.ruta, "nota", "evento tres")
        lineas = self.ruta.read_text(encoding="utf-8").splitlines()
        self.ruta.write_text("\n".join([lineas[0], lineas[2]]) + "\n", encoding="utf-8")
        ok, _ = verificar(self.ruta)
        self.assertFalse(ok)

    def test_archivo_inexistente(self):
        ok, errores = verificar(self.ruta)
        self.assertFalse(ok)
        self.assertTrue(errores)

    def test_redaccion_de_secretos(self):
        self.assertNotIn("abc123", redactar("api_key=abc123 en el log"))
        self.assertNotIn("xyz", redactar("Authorization: Bearer xyz"))
        registro = registrar(self.ruta, "nota", "token=secreto123 visto")
        self.assertNotIn("secreto123", registro["detalle"])


if __name__ == "__main__":
    unittest.main()
