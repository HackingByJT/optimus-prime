"""Ayudantes compartidos de las pruebas de la Fase 2 (sin red ni Docker)."""

from __future__ import annotations

import copy


def contrato_prueba(**cambios) -> dict:
    """Contrato válido y vigente para pruebas, con cambios opcionales."""
    contrato = {
        "nombre": "Laboratorio de prueba",
        "autorizacion": {
            "referencia": "Laboratorio propio aislado",
            "otorgada_por": "Operador de prueba",
            "fecha": "2026-12-16",
        },
        "objetivos": [{"tipo": "ip", "valor": "10.77.0.1", "puertos": [3000]}],
        "ventana": {
            "inicio": "2020-01-01T00:00:00+00:00",
            "fin": "2099-01-01T00:00:00+00:00",
        },
        "acciones_permitidas": [
            "reconocimiento", "explotacion", "post_explotacion", "reporte",
        ],
        "acciones_prohibidas": ["dos", "exfiltracion"],
        "limites": {"max_peticiones_por_segundo": 5},
    }
    contrato.update(copy.deepcopy(cambios))
    return contrato


NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.77.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="3000">
        <state state="open"/>
        <service name="http" product="OWASP Juice Shop" version="17"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="8.8.8.8" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="53">
        <state state="open"/>
        <service name="domain"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""
