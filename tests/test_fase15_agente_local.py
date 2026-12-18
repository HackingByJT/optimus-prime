"""Fase 15: agente local WiFi/LAN."""

import unittest
from datetime import datetime, timedelta, timezone

from optimus.agente_local import (ErrorAgenteLocal, importar, parsear_netsh,
                                  parsear_nmcli, recolectar, registrar)
from optimus.contrato import validar_contrato
from optimus.estado import Estado


def contrato(**extra):
    ahora = datetime.now(timezone.utc)
    datos = {
        "nombre": "Red propia",
        "autorizacion": {"referencia": "propia", "otorgada_por": "Enmanuel",
                         "fecha": "2026-12-17"},
        "objetivos": [
            {"tipo": "cidr", "valor": "192.168.1.0/30",
             "puertos": [80, 3389]},
            {"tipo": "wifi", "valor": "MiRed",
             "bssid": "AA:BB:CC:DD:EE:FF"}],
        "ventana": {"inicio": (ahora - timedelta(hours=1)).isoformat(),
                    "fin": (ahora + timedelta(days=1)).isoformat()},
        "acciones_permitidas": ["reconocimiento", "reporte"],
        "acciones_prohibidas": ["dos", "desautenticacion"],
        "limites": {"max_peticiones_por_segundo": 10},
    }
    datos.update(extra)
    return validar_contrato(datos)


NETSH = """
SSID 1 : MiRed
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 90%
         Channel            : 6
SSID 2 : Ajena
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 40%
         Channel            : 1
"""


class TestAgenteLocal(unittest.TestCase):
    def test_recolecta_lan_y_wifi_solo_contrato(self):
        datos = recolectar(
            contrato(),
            conector=lambda h, p, t: h == "192.168.1.1" and p == 3389,
            ejecutar=lambda argv: NETSH, sistema="Windows")
        self.assertEqual(datos["resumen"]["hosts"], 1)
        self.assertEqual(datos["resumen"]["aps_propios"], 1)
        self.assertEqual(datos["aps_ajenos_no_auditados"], 1)
        titulos = [h["titulo"] for h in datos["hallazgos"]]
        self.assertTrue(any("RDP" in t for t in titulos))

    def test_parsea_nmcli(self):
        aps = parsear_nmcli("MiRed:AA\\:BB\\:CC\\:DD\\:EE\\:FF:6:90:WPA2\n")
        self.assertEqual(aps[0]["essid"], "MiRed")
        self.assertEqual(aps[0]["privacidad"], "WPA2")
        self.assertEqual(parsear_netsh(NETSH)[0]["canal"], "6")

    def test_cidr_grande_y_dos_rechazados(self):
        grande = contrato(objetivos=[{"tipo": "cidr",
                                      "valor": "10.0.0.0/16"}])
        with self.assertRaises(ErrorAgenteLocal):
            recolectar(grande, wifi=False)
        with self.assertRaises(ErrorAgenteLocal):
            recolectar(contrato(acciones_permitidas=["reconocimiento",
                                                     "dos"],
                                acciones_prohibidas=[]))

    def test_importar_filtra_y_registra_sin_duplicar(self):
        datos = recolectar(
            contrato(),
            conector=lambda h, p, t: p == 3389,
            ejecutar=lambda argv: NETSH, sistema="Windows")
        datos["hallazgos"].append({
            "titulo": "Ajeno", "severidad": "alta", "host": "8.8.8.8",
            "puerto": 3389, "descripcion": "", "evidencia": ""})
        limpio = importar(datos, contrato())
        self.assertNotIn("Ajeno", [h["titulo"] for h in limpio["hallazgos"]])
        with Estado(":memory:") as estado:
            encargo = estado.crear_encargo("Red", contrato().datos_crudos)
            self.assertGreater(
                registrar(estado, encargo.id, limpio)["hallazgos_registrados"],
                0)
            self.assertEqual(
                registrar(estado, encargo.id, limpio)["hallazgos_registrados"],
                0)
        with self.assertRaises(ErrorAgenteLocal):
            importar({"esquema": "otro"})


if __name__ == "__main__":
    unittest.main()
