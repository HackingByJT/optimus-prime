"""Pruebas Fase 10.1: cierre NoSQL/SSRF y módulo host (sin red).

Fixtures realistas de la corrida Fase 10 (índice 83.5, sin NoSQL ni
SSRF): JSON track-order truncado a 8 000 caracteres y control SSRF
que cae en el fallback SPA. Más auditoría de máquina autorizada.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from optimus.cadena import acciones_autenticadas, acciones_sin_sesion
from optimus.cli import main
from optimus.detectores import detectar_lote
from optimus.ejecutor_sandbox import validar_argv
from optimus.host import (ESQUEMA_AGENTE, EspecialistaHost,
                          acciones_host, analizar_nmap,
                          importar_agente, recolectar_local)

HOST, PUERTO = "10.77.0.1", 3000
BASE = f"http://{HOST}:{PUERTO}"
TOKEN = "aaa.bbb.ccc"


def _resultado(argv, salida):
    return {"argv": argv, "estado": "ejecutado", "codigo": 0,
            "salida": salida}


def _titulos(hallazgos):
    return [h["titulo"] for h in hallazgos]


class TestNoSQLTruncado(unittest.TestCase):
    def test_json_truncado_diferencial_dispara(self):
        acciones = acciones_sin_sesion(BASE)
        control = [a for a in acciones
                   if "track-order/optimus" in a[-1]][0]
        inyeccion = [a for a in acciones
                     if "track-order/%27" in a[-1]][0]
        pedidos = ",".join(
            json.dumps({"orderId": f"pedido-{i}", "totalPrice": 1})
            for i in range(200))
        cuerpo = '{"status":"success","data":[' + pedidos + "]}"
        truncado = cuerpo[:8000] + "\n[... salida truncada ...]"
        resultados = [
            _resultado(control,
                       'HTTP/1.1 200 OK\n\n{"status":"success",'
                       '"data":[]}'),
            _resultado(inyeccion,
                       f"HTTP/1.1 200 OK\n\n{truncado}"),
        ]
        hallazgos = detectar_lote(resultados, HOST, PUERTO)
        self.assertTrue(any("NoSQL en track-order" in t
                            for t in _titulos(hallazgos)))

    def test_control_con_datos_no_dispara(self):
        acciones = acciones_sin_sesion(BASE)
        control = [a for a in acciones
                   if "track-order/optimus" in a[-1]][0]
        inyeccion = [a for a in acciones
                     if "track-order/%27" in a[-1]][0]
        mismo = ('HTTP/1.1 200 OK\n\n{"status":"success","data":'
                 '[{"orderId":"x"}]}')
        hallazgos = detectar_lote(
            [_resultado(control, mismo),
             _resultado(inyeccion, mismo)], HOST, PUERTO)
        self.assertFalse(any("track-order" in t
                             for t in _titulos(hallazgos)))


class TestSSRFDiferencialSubida(unittest.TestCase):
    def _lote(self, subida_control, subida_interna):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        subidas = [a for a in acciones if "/uploads/42.jpg" in a[-1]]
        self.assertGreaterEqual(len(subidas), 2)
        return detectar_lote([
            _resultado(subidas[0], subida_control),
            _resultado(subidas[1], subida_interna),
        ], HOST, PUERTO)

    def test_version_interna_tras_control_spa_dispara(self):
        # Control: la SPA guarda index.html (200, sin error).
        control = ("HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
                   "<!doctype html><html><title>Juice Shop</title>")
        interna = ('HTTP/1.1 200 OK\n\n{"version":"17.1.1"}')
        hallazgos = self._lote(control, interna)
        ssrf = [h for h in hallazgos if h["clase"] == "ssrf"]
        self.assertEqual(len(ssrf), 1)
        self.assertIn("diferencial", ssrf[0]["titulo"])

    def test_sin_marcador_no_dispara(self):
        spa = ("HTTP/1.1 200 OK\n\n<!doctype html><html>"
               "<title>Juice Shop</title>")
        hallazgos = self._lote(spa, spa)
        self.assertFalse(any(h["clase"] == "ssrf"
                             for h in hallazgos))

    def test_cadena_orden_control_antes_que_interna(self):
        acciones = acciones_autenticadas(BASE, TOKEN, usuario_id=42)
        urls = [a[-1] for a in acciones]
        cuerpos = [" ".join(a) for a in acciones]
        i_control = next(i for i, c in enumerate(cuerpos)
                         if "optimus-inexistente" in c)
        # Fase 10.4: la verificación previa del destino va antes;
        # el orden diferencial es entre descargas imageUrl.
        i_version = next(i for i, c in enumerate(cuerpos)
                         if "imageUrl=" in c
                         and "application-version" in c)
        self.assertLess(i_control, i_version)
        self.assertTrue(any("/uploads/42.jpg" in u for u in urls))


NMAP_TEXTO = """\
Nmap scan report for 10.77.0.1
Host is up (0.001s latency).
PORT     STATE SERVICE       VERSION
22/tcp   open  ssh           OpenSSH 7.2p2 Ubuntu
445/tcp  open  microsoft-ds  Samba smbd 4.3.11
3389/tcp open  ms-wbt-server Microsoft Terminal Services
23/tcp   open  telnet        Linux telnetd
| smb-protocols:
|   dialects:
|     NT LM 0.12 (SMBv1)
|_    2.02
| smb-security-mode:
|_  message_signing: enabled but not required
OS details: Linux 4.15
"""


class TestHostNmap(unittest.TestCase):
    def test_detectores_host(self):
        r = analizar_nmap(NMAP_TEXTO, HOST)
        titulos = _titulos(r["hallazgos"])
        self.assertEqual(r["so"], "Linux 4.15")
        self.assertEqual(len(r["servicios"]), 4)
        for esperado in ("SMBv1", "firma SMB", "RDP", "Telnet",
                         "versión antigua"):
            self.assertTrue(any(esperado in t for t in titulos),
                            esperado)
        for h in r["hallazgos"]:
            self.assertEqual(h["clase"], "host")
            self.assertTrue(h["como_se_ataca"])
            self.assertTrue(h["como_se_corrige"])

    def test_xml_y_limpio(self):
        xml = """<nmaprun><host><ports>
        <port protocol="tcp" portid="443"><state state="open"/>
        <service name="https" product="nginx" version="1.24.0"/>
        </port></ports></host></nmaprun>"""
        r = analizar_nmap(xml, HOST)
        self.assertEqual(len(r["servicios"]), 1)
        self.assertEqual(r["hallazgos"], [])

    def test_acciones_host_lista_blanca(self):
        for argv in acciones_host(HOST):
            self.assertEqual(validar_argv(argv).host, HOST)
        self.assertEqual(EspecialistaHost().clave, "host")


class TestHostAgenteLocal(unittest.TestCase):
    def test_importar_hallazgos_y_limpio(self):
        datos = {"esquema": ESQUEMA_AGENTE, "hostname": "pc-lab",
                 "so": "Windows 11", "firewall_activo": False,
                 "disco_cifrado": False,
                 "antivirus": {"activo": False},
                 "parches_pendientes": 12,
                 "administradores": ["a", "b", "c"],
                 "puertos_escucha": [3389, 80]}
        r = importar_agente(datos)
        titulos = _titulos(r["hallazgos"])
        for esperado in ("firewall", "disco sin cifrar", "antivirus",
                         "parches", "administradoras", "RDP"):
            self.assertTrue(any(esperado in t for t in titulos),
                            esperado)
        limpio = dict(datos, firewall_activo=True,
                      disco_cifrado=True,
                      antivirus={"activo": True},
                      parches_pendientes=0, administradores=["a"],
                      puertos_escucha=[443])
        self.assertEqual(importar_agente(limpio)["hallazgos"], [])
        with self.assertRaises(ValueError):
            importar_agente({"esquema": "otro"})

    def test_recolectar_con_runner_inyectado(self):
        def runner(argv):
            if argv[:2] == ["ufw", "status"]:
                return "Status: inactive"
            if argv[0] == "lsblk":
                return "disk\npart\n"
            if argv[0] == "ss":
                return "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n"
            return ""
        datos = recolectar_local(runner=runner)
        self.assertEqual(datos["esquema"], ESQUEMA_AGENTE)
        self.assertIn("hostname", datos)

    def test_cli_host_bilingue(self):
        with tempfile.TemporaryDirectory() as tmp:
            nmap = Path(tmp) / "nmap.txt"
            nmap.write_text(NMAP_TEXTO, encoding="utf-8")
            self.assertEqual(main(
                ["host", "analizar", str(nmap),
                 "--objetivo", HOST]), 0)
            agente = Path(tmp) / "agente.json"
            agente.write_text(json.dumps(
                {"esquema": ESQUEMA_AGENTE, "hostname": "pc-lab",
                 "firewall_activo": False}), encoding="utf-8")
            self.assertEqual(main(
                ["--lang", "en", "host", "import",
                 str(agente)]), 0)


if __name__ == "__main__":
    unittest.main()
