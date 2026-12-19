"""Calculadora CVSS v3.1 (puntuación base), solo biblioteca estándar.

Implementa la fórmula oficial de la base score de CVSS v3.1 a partir de un
vector (p. ej. ``CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H``), su
severidad cualitativa y la correspondencia con las severidades en español
que usa Optimus. No hay dependencias ni recursos externos.

Referencia pública: FIRST CVSS v3.1 Specification (fórmula de dominio
público). No se copia código de terceros.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

__all__ = [
    "CVSSInvalido", "PuntuacionCVSS", "puntuar", "severidad_cualitativa",
    "severidad_optimus", "vector_sugerido", "METRICAS",
]

PREFIJO = "CVSS:3.1/"

# Pesos oficiales de las métricas base.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}   # Scope sin cambio
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}   # Scope cambiado
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}

# Métricas base obligatorias y sus valores admitidos.
METRICAS: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("H", "L", "N"),
    "I": ("H", "L", "N"),
    "A": ("H", "L", "N"),
}
_ORDEN = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

# Correspondencia severidad cualitativa (inglés CVSS) → severidad Optimus.
_A_OPTIMUS = {
    "none": "informativa", "low": "baja", "medium": "media",
    "high": "alta", "critical": "critica",
}
# Vector representativo por severidad Optimus, para hallazgos sin vector.
_VECTOR_POR_SEVERIDAD = {
    "critica": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "alta": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "media": "AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
    "baja": "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
    "informativa": "AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
}


class CVSSInvalido(ValueError):
    """El vector CVSS no es válido."""


@dataclass(frozen=True)
class PuntuacionCVSS:
    vector: str
    base: float
    severidad: str          # cualitativa CVSS: none/low/medium/high/critical
    severidad_optimus: str  # informativa/baja/media/alta/critica
    metricas: dict

    def como_dict(self) -> dict:
        return {"vector": self.vector, "base": self.base,
                "severidad": self.severidad,
                "severidad_optimus": self.severidad_optimus,
                "metricas": dict(self.metricas)}


def _redondear_arriba(entrada: float) -> float:
    """Roundup oficial de CVSS v3.1 a un decimal, sin error de coma flotante."""
    entero = int(round(entrada * 100000))
    if entero % 10000 == 0:
        return entero / 100000.0
    return (math.floor(entero / 10000) + 1) / 10.0


def _parsear(vector: str) -> dict:
    v = (vector or "").strip()
    if v.upper().startswith(PREFIJO):
        v = v[len(PREFIJO):]
    elif v.upper().startswith("CVSS:"):
        raise CVSSInvalido("solo se admite CVSS v3.1")
    partes = [p for p in v.split("/") if p]
    metricas: dict[str, str] = {}
    for parte in partes:
        if ":" not in parte:
            raise CVSSInvalido(f"métrica mal formada: {parte!r}")
        clave, _, valor = parte.partition(":")
        clave, valor = clave.strip().upper(), valor.strip().upper()
        if clave in metricas:
            raise CVSSInvalido(f"métrica repetida: {clave}")
        metricas[clave] = valor
    for clave in METRICAS:
        if clave not in metricas:
            raise CVSSInvalido(f"falta la métrica base {clave}")
        if metricas[clave] not in METRICAS[clave]:
            raise CVSSInvalido(
                f"valor no válido para {clave}: {metricas[clave]!r}")
    # Solo métricas base; se ignoran temporales/ambientales desconocidas.
    return {k: metricas[k] for k in METRICAS}


def puntuar(vector: str) -> PuntuacionCVSS:
    """Calcula la puntuación base CVSS v3.1 de un vector."""
    m = _parsear(vector)
    scope_cambiado = m["S"] == "C"
    pr = (_PR_C if scope_cambiado else _PR_U)[m["PR"]]
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if scope_cambiado:
        impacto = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impacto = 6.42 * iss
    explotabilidad = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impacto <= 0:
        base = 0.0
    elif scope_cambiado:
        base = _redondear_arriba(min(1.08 * (impacto + explotabilidad), 10))
    else:
        base = _redondear_arriba(min(impacto + explotabilidad, 10))
    base = round(base, 1)
    cual = severidad_cualitativa(base)
    vector_norm = PREFIJO + "/".join(f"{k}:{m[k]}" for k in _ORDEN)
    return PuntuacionCVSS(vector_norm, base, cual, _A_OPTIMUS[cual], m)


def severidad_cualitativa(base: float) -> str:
    if base <= 0.0:
        return "none"
    if base < 4.0:
        return "low"
    if base < 7.0:
        return "medium"
    if base < 9.0:
        return "high"
    return "critical"


def severidad_optimus(base: float) -> str:
    return _A_OPTIMUS[severidad_cualitativa(base)]


def vector_sugerido(severidad: str) -> str:
    """Vector CVSS representativo para una severidad Optimus dada.

    Sirve para dar una puntuación orientativa a hallazgos que no traen un
    vector propio; no reemplaza un análisis manual del evaluador.
    """
    clave = (severidad or "").strip().lower()
    return PREFIJO + _VECTOR_POR_SEVERIDAD.get(
        clave, _VECTOR_POR_SEVERIDAD["media"])
