import copy
import unittest
from datetime import datetime, timezone

from optimus.contrato import validar_contrato
from optimus.puerta import PuertaSeguridad
from tests.test_contrato import BASE

DENTRO = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
FUERA = datetime(2027, 6, 1, 12, 0, tzinfo=timezone.utc)


class TestPuerta(unittest.TestCase):
    def setUp(self):
        self.puerta = PuertaSeguridad(validar_contrato(copy.deepcopy(BASE)))

    def test_permite_dentro_del_alcance(self):
        decision = self.puerta.autorizar("10.77.0.1", "reconocimiento", 3000, ahora=DENTRO)
        self.assertTrue(decision.permitido)

    def test_deniega_fuera_de_alcance(self):
        decision = self.puerta.autorizar("8.8.8.8", "reconocimiento", 53, ahora=DENTRO)
        self.assertFalse(decision.permitido)
        self.assertIn("fuera del alcance", decision.motivo)

    def test_deniega_accion_prohibida(self):
        decision = self.puerta.autorizar("10.77.0.1", "dos", 3000, ahora=DENTRO)
        self.assertFalse(decision.permitido)
        self.assertIn("prohibida", decision.motivo)

    def test_deniega_accion_no_permitida(self):
        decision = self.puerta.autorizar("10.77.0.1", "movimiento_lateral", 3000, ahora=DENTRO)
        self.assertFalse(decision.permitido)

    def test_deniega_fuera_de_ventana(self):
        decision = self.puerta.autorizar("10.77.0.1", "reconocimiento", 3000, ahora=FUERA)
        self.assertFalse(decision.permitido)
        self.assertIn("ventana", decision.motivo)

    def test_parada_global_deniega_todo(self):
        self.puerta.detener()
        decision = self.puerta.autorizar("10.77.0.1", "reconocimiento", 3000, ahora=DENTRO)
        self.assertFalse(decision.permitido)
        self.assertIn("detenida", decision.motivo)


if __name__ == "__main__":
    unittest.main()
