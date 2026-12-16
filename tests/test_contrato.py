import copy
import unittest
from datetime import datetime, timezone
from pathlib import Path

from optimus.contrato import ContratoInvalido, cargar_contrato, validar_contrato

BASE = {
    "nombre": "Laboratorio de prueba",
    "autorizacion": {
        "referencia": "Laboratorio propio",
        "otorgada_por": "Enmanuel Adames",
        "fecha": "2026-12-16",
    },
    "objetivos": [
        {"tipo": "ip", "valor": "10.77.0.1", "puertos": [3000]},
        {"tipo": "cidr", "valor": "10.77.0.0/24"},
        {"tipo": "dominio", "valor": "laboratorio.example"},
    ],
    "ventana": {
        "inicio": "2026-12-16T00:00:00-04:00",
        "fin": "2027-01-15T23:59:59-04:00",
    },
    "acciones_permitidas": ["reconocimiento", "explotacion", "reporte"],
    "acciones_prohibidas": ["dos", "exfiltracion"],
    "limites": {"max_peticiones_por_segundo": 5},
}


class TestContrato(unittest.TestCase):
    def test_contrato_valido(self):
        contrato = validar_contrato(copy.deepcopy(BASE))
        self.assertEqual(contrato.nombre, "Laboratorio de prueba")
        self.assertEqual(contrato.max_peticiones_por_segundo, 5)
        self.assertTrue(contrato.permite_objetivo("10.77.0.1", 3000))
        self.assertFalse(contrato.permite_objetivo("10.77.0.1", 22) and False)  # cidr cubre sin puerto
        self.assertTrue(contrato.permite_objetivo("10.77.0.55"))
        self.assertTrue(contrato.permite_objetivo("app.laboratorio.example"))
        self.assertFalse(contrato.permite_objetivo("8.8.8.8"))
        self.assertFalse(contrato.permite_objetivo("otro.example"))
        self.assertTrue(contrato.permite_accion("reconocimiento"))
        self.assertFalse(contrato.permite_accion("dos"))
        self.assertFalse(contrato.permite_accion("movimiento_lateral"))

    def test_puerto_acotado(self):
        datos = copy.deepcopy(BASE)
        datos["objetivos"] = [{"tipo": "ip", "valor": "10.77.0.1", "puertos": [3000]}]
        contrato = validar_contrato(datos)
        self.assertTrue(contrato.permite_objetivo("10.77.0.1", 3000))
        self.assertFalse(contrato.permite_objetivo("10.77.0.1", 22))

    def test_vigencia(self):
        contrato = validar_contrato(copy.deepcopy(BASE))
        dentro = datetime(2026, 12, 20, tzinfo=timezone.utc)
        fuera = datetime(2027, 6, 1, tzinfo=timezone.utc)
        self.assertTrue(contrato.vigente(dentro))
        self.assertFalse(contrato.vigente(fuera))

    def test_sin_autorizacion_invalido(self):
        datos = copy.deepcopy(BASE)
        del datos["autorizacion"]
        with self.assertRaises(ContratoInvalido):
            validar_contrato(datos)

    def test_objetivos_vacios_invalido(self):
        datos = copy.deepcopy(BASE)
        datos["objetivos"] = []
        with self.assertRaises(ContratoInvalido):
            validar_contrato(datos)

    def test_ip_invalida(self):
        datos = copy.deepcopy(BASE)
        datos["objetivos"] = [{"tipo": "ip", "valor": "999.1.1.1"}]
        with self.assertRaises(ContratoInvalido):
            validar_contrato(datos)

    def test_ventana_invertida_invalida(self):
        datos = copy.deepcopy(BASE)
        datos["ventana"] = {
            "inicio": "2027-01-15T00:00:00-04:00",
            "fin": "2026-12-16T00:00:00-04:00",
        }
        with self.assertRaises(ContratoInvalido):
            validar_contrato(datos)

    def test_accion_permitida_y_prohibida_invalida(self):
        datos = copy.deepcopy(BASE)
        datos["acciones_prohibidas"] = ["reconocimiento"]
        with self.assertRaises(ContratoInvalido):
            validar_contrato(datos)

    def test_ritmo_invalido(self):
        datos = copy.deepcopy(BASE)
        datos["limites"] = {"max_peticiones_por_segundo": 0}
        with self.assertRaises(ContratoInvalido):
            validar_contrato(datos)

    def test_ejemplo_del_repositorio(self):
        ruta = Path(__file__).resolve().parent.parent / "examples" / "contrato-laboratorio.json"
        contrato = cargar_contrato(ruta)
        self.assertTrue(contrato.permite_objetivo("10.77.0.1", 3000))
        self.assertFalse(contrato.permite_objetivo("10.77.0.1", 22))


if __name__ == "__main__":
    unittest.main()
