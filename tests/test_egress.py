import subprocess
import unittest
from pathlib import Path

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


    def test_dominio_a_y_aaaa_separados_por_familia(self):
        plan = generar_plan(
            contrato([{"tipo": "dominio", "valor": "pulso.example",
                       "puertos": [80, 443]}]),
            resolver=lambda d: ["203.0.113.10",
                                "2606:4700:3033::6815:9d9"])
        script = render_iptables(plan)
        # La AAAA nunca va a iptables v4 (el fallo de Pulso).
        for linea in script.splitlines():
            if "2606:" in linea:
                self.assertIn("ip6tables", linea)
            if "203.0.113.10" in linea:
                self.assertIn("iptables", linea)
                self.assertNotIn("ip6tables", linea)
        self.assertIn("ip6tables -A OPTIMUS-EGRESS -j DROP", script)
        self.assertIn("iptables -A OPTIMUS-EGRESS -j DROP", script)
        subprocess.run(["bash", "-n"], input=script, text=True,
                       check=True)

    def test_sin_ipv6_en_contrato_bloquea_v6(self):
        plan = generar_plan(contrato([{"tipo": "ip",
                                       "valor": "10.77.0.1",
                                       "puertos": [3000]}]))
        script = render_iptables(plan)
        self.assertIn("ip6tables -A OPTIMUS-EGRESS -j DROP", script)
        self.assertIn("/proc/net/if_inet6", script)


RAIZ = Path(__file__).resolve().parent.parent


class TestEgressSoloSandbox(unittest.TestCase):
    """El egress se aplica dentro del sandbox, nunca en el host."""

    def test_render_advierte_no_aplicar_en_host(self):
        plan = generar_plan(contrato([{"tipo": "ip", "valor": "10.77.0.1",
                                       "puertos": [3000]}]))
        script = render_iptables(plan)
        self.assertIn("SOLO dentro del contenedor sandbox", script)
        self.assertIn("TODO el servidor", script)
        # La cadena va a OUTPUT del namespace donde se aplique: por eso
        # el ámbito correcto es el contenedor, no el host.
        self.assertIn("-A OUTPUT -j OPTIMUS-EGRESS", script)

    def test_compose_net_admin_con_cap_drop_all(self):
        compose = (RAIZ / "docker-compose.sandbox.yml").read_text()
        self.assertIn("cap_drop:", compose)
        self.assertIn("- ALL", compose)
        self.assertIn("cap_add:", compose)
        self.assertIn("- NET_ADMIN", compose)
        self.assertIn("no-new-privileges:true", compose)

    def test_script_sandbox_simulacion_por_defecto_y_docker_exec(self):
        script = RAIZ / "sandbox" / "aplicar-egress-sandbox.sh"
        texto = script.read_text()
        self.assertIn("python3 -m optimus egress", texto)
        self.assertIn('docker cp "$REGLAS" "$CONTENEDOR:', texto)
        self.assertIn('docker exec -u root "$CONTENEDOR"', texto)
        self.assertIn("Simulación (nada se aplica", texto)
        self.assertIn("--aplicar", texto)
        subprocess.run(["bash", "-n", str(script)], check=True)

    def test_script_host_advierte_y_exige_confirmacion(self):
        script = RAIZ / "sandbox" / "aplicar-egress.sh"
        texto = script.read_text()
        self.assertIn("limita la salida de TODO", texto)
        self.assertIn("aplicar-egress-sandbox.sh", texto)
        self.assertIn("OPTIMUS_EGRESS_CONFIRMO_AMBITO", texto)
        subprocess.run(["bash", "-n", str(script)], check=True)


if __name__ == "__main__":
    unittest.main()
