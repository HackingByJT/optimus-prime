"""Navegador headless en el sandbox (Fase 16).

Chromium corre dentro de ``optimus-sandbox`` mediante el envoltorio
cerrado ``optimus-navegador`` (``sandbox/optimus_navegador.py``): la
puerta valida host/puerto/acción antes de lanzar nada y el egress del
contrato sigue siendo la frontera de red. El envoltorio hace crawl
del DOM renderizado por JavaScript y sondas DOM XSS con marcador
inocuo; si la imagen no trae Chromium, degrada con
``disponible: false`` y la corrida sigue con las sondas curl.
"""

from __future__ import annotations

import json
from typing import Protocol


class NavegadorNoDisponible(RuntimeError):
    """No hay navegador headless conectado en este despliegue."""


class NavegadorHeadless(Protocol):
    """Interfaz de un navegador externo inyectado (compatibilidad)."""

    def visitar(self, url: str) -> dict:
        """Abre la URL del contrato y devuelve DOM/consola acotados."""
        ...


def visitar_con_navegador(url: str,
                          navegador: NavegadorHeadless | None = None,
                          ) -> dict:
    if navegador is None:
        raise NavegadorNoDisponible(
            "sin navegador externo inyectado; la corrida real usa "
            "optimus-navegador dentro del sandbox")
    return navegador.visitar(url)


def argv_navegador(url: str, ritmo: int, intenso: bool = False,
                   ) -> list[str]:
    """Argv cerrado del envoltorio; el ritmo nunca supera el contrato."""
    return ["optimus-navegador", "--url", url,
            "--ritmo", str(max(1, int(ritmo))),
            "--max-paginas", "20" if intenso else "8",
            "--max-sondas", "40" if intenso else "16",
            "--espera-ms", "5000" if intenso else "3000"]


def parsear_resultado(salida: str) -> dict:
    """Resultado JSON del envoltorio; vacío si no parsea (sin inventar)."""
    try:
        datos = json.loads(salida or "")
    except (json.JSONDecodeError, TypeError):
        return {}
    return datos if isinstance(datos, dict) else {}


def resumen_cobertura(resultado: dict, estado: str = "") -> dict:
    """Resumen honesto para cobertura/informe, también degradado."""
    if not resultado:
        return {"estado": estado or "sin_resultado",
                "disponible": False, "paginas": 0, "sondas": 0,
                "confirmadas": 0,
                "motivo": "el navegador no devolvió resultado"}
    return {
        "estado": resultado.get("estado", estado or "ejecutado"),
        "disponible": bool(resultado.get("disponible")),
        "chromium": resultado.get("chromium"),
        "paginas": len(resultado.get("paginas") or []),
        "enlaces_renderizados": sum(
            len(p.get("enlaces") or [])
            for p in resultado.get("paginas") or []),
        "formularios_renderizados": len(
            resultado.get("formularios") or []),
        "sondas": len(resultado.get("sondas") or []),
        "confirmadas": int(resultado.get("confirmadas") or 0),
        "motivo": resultado.get("motivo"),
        "errores": (resultado.get("errores") or [])[:3],
    }


def hallazgos_navegador(resultado: dict, host: str,
                        puerto: int) -> list[dict]:
    """Un hallazgo por sonda DOM XSS confirmada por ejecución real."""
    hallazgos = []
    for sonda in resultado.get("sondas") or []:
        if not sonda.get("confirmado"):
            continue
        hallazgos.append({
            "titulo": "XSS DOM confirmado con navegador headless",
            "severidad": "alta", "cwe": "CWE-79",
            "host": host, "puerto": puerto,
            "descripcion": (
                "El marcador inocuo se ejecutó en Chromium headless "
                f"desde {sonda.get('fuente')} "
                f"({sonda.get('parametro')}): el JS de la página "
                "inserta entrada del usuario en el DOM sin codificar."),
            "evidencia": (
                f"{sonda.get('url')} -> data-optimus-dom="
                f"{resultado.get('marcador')} en <html> renderizado"),
            # W15: prueba objetiva: el marcador único se ejecutó en el DOM.
            "verificacion": {
                "metodo": "fuera_de_banda",
                "detalle": ("el marcador único se ejecutó en el DOM "
                            "renderizado por Chromium headless")},
        })
    return hallazgos
