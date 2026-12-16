import unittest

from optimus.contrato import validar_contrato
from optimus.egress import generar_plan, render_iptables, render_nftables

BASE = {
    "nombre": "Laboratorio",
    "autorizacion": {"referencia": "Lab propio", "otorgada_por": "Enmanuel",
                     "fecha": "2026-12-16"},
    "ventana": {"inicio": "2026-12-16T00:00:00-04:00",
                "fin": "2027-01-15T23:59:59-04:00"},
    "acciones_permitidas": ["reconocimiento"],
    "limites": {"max_peticiones_por_segundo": 5},
}


def contrato(objetivos):
    return validar_contrato({**BASE, "objetivos": objetivos})


class TestEgress(unittest.TestCase):
    def test_ip_con_puerto(self):
        plan = generar_plan(contrato([{"tipo": "ip", "valor": "10.77.0.1",
                                       "puertos": [3000]}]))
        self.assertEqual(len(plan.reglas), 1)
        script = render_iptables(plan)
        self.assertIn("-d 10.77.0.1", script)
        self.assertIn("--dports 3000", script)
        self.assertIn("-j DROP", script)
        self.assertIn("simulación", script)

    def test_cidr_normalizado(self):
        plan = generar_plan(contrato([{"tipo": "cidr", "valor": "10.0.0.5/24"}]))
        self.assertEqual(plan.reglas[0].destino, "10.0.0.0/24")
        self.assertIn("ip daddr 10.0.0.0/24 accept", render_nftables(plan))

    def test_dominio_resuelto(self):
        plan = generar_plan(
            contrato([{"tipo": "dominio", "valor": "lab.example.com",
                       "puertos": [443]}]),
            resolver=lambda d: ["203.0.113.10"],
        )
        self.assertEqual(plan.reglas[0].destino, "203.0.113.10")
        self.assertFalse(plan.necesita_dns)

    def test_dominio_sin_resolver_avisa_y_pide_dns(self):
        plan = generar_plan(contrato([{"tipo": "dominio",
                                       "valor": "lab.example.com"}]))
        self.assertEqual(plan.dominios_sin_resolver, ("lab.example.com",))
        self.assertTrue(plan.necesita_dns)
        self.assertIn("AVISO", render_iptables(plan))

    def test_sin_puertos_todo_el_destino(self):
        plan = generar_plan(contrato([{"tipo": "ip", "valor": "192.0.2.5"}]))
        self.assertIn("-d 192.0.2.5 -j ACCEPT", render_iptables(plan))


if __name__ == "__main__":
    unittest.main()
