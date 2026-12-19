"""Exportación de hallazgos a SARIF 2.1.0 (idea de pentest-swarm, código propio).

SARIF es el formato estándar que GitHub Code Scanning y muchos pipelines CI
entienden. Aquí se serializan los hallazgos de un encargo —con su CWE, CVSS,
estado VERIFICADO y objetivo— a SARIF válido, con `security-severity` tomado
del CVSS para que la severidad viaje a Code Scanning. Solo biblioteca
estándar; no se copia código de terceros.
"""
from __future__ import annotations

import json

from . import __version__

__all__ = ["generar_sarif", "sarif_json", "URI_HERRAMIENTA"]

URI_HERRAMIENTA = "https://github.com/HackingByJT/optimus-prime"

# Severidad Optimus → nivel SARIF.
_NIVEL = {
    "critica": "error", "alta": "error", "media": "warning",
    "baja": "note", "informativa": "none",
}


def _regla(cwe: str | None, clase: str) -> dict:
    rid = cwe or clase or "hallazgo"
    regla = {
        "id": rid,
        "name": (clase or rid).replace("-", " ").title().replace(" ", ""),
        "shortDescription": {"text": clase or rid},
        "helpUri": URI_HERRAMIENTA,
    }
    if cwe and cwe.upper().startswith("CWE-"):
        numero = cwe.split("-", 1)[1]
        regla["properties"] = {"cwe": cwe, "tags": [f"external/cwe/cwe-{numero}"]}
    return regla


def _clase_de(estado, hallazgo) -> str:
    """Clase del hallazgo según los detectores, con respaldo seguro."""
    try:
        from .ataque import forma_de_ataque
        forma = forma_de_ataque({"titulo": hallazgo.titulo, "cwe": hallazgo.cwe,
                                 "host": hallazgo.host, "puerto": hallazgo.puerto})
        return str(forma.get("clase") or "hallazgo")
    except Exception:
        return "hallazgo"


def generar_sarif(estado, encargo_id: int) -> dict:
    """Construye el documento SARIF 2.1.0 de un encargo."""
    encargo = estado.obtener_encargo(encargo_id)
    hallazgos = estado.listar_hallazgos(encargo_id)

    reglas: dict[str, dict] = {}
    resultados = []
    for h in hallazgos:
        clase = _clase_de(estado, h)
        rid = h.cwe or clase or "hallazgo"
        if rid not in reglas:
            reglas[rid] = _regla(h.cwe, clase)
        destino = h.host or "objetivo"
        if h.puerto:
            destino = f"{destino}:{h.puerto}"
        props = {
            "optimus-severidad": h.severidad,
            "optimus-estado": h.estado,
            "verificado": bool(h.verificado),
        }
        if h.cvss_base is not None:
            # GitHub Code Scanning ordena por security-severity (0-10).
            props["security-severity"] = f"{h.cvss_base:.1f}"
            props["cvss-vector"] = h.cvss_vector
        if h.verificado:
            props["metodo-verificacion"] = h.metodo_verificacion
        texto = h.titulo
        if h.descripcion:
            texto += f" — {h.descripcion}"
        resultados.append({
            "ruleId": rid,
            "level": _NIVEL.get(h.severidad, "warning"),
            "message": {"text": texto},
            "locations": [{
                "logicalLocations": [{
                    "name": destino, "kind": "resource",
                    "fullyQualifiedName": destino}],
            }],
            "partialFingerprints": {
                "optimusHallazgo": f"{encargo_id}/{h.id}/{rid}/{destino}"},
            "properties": props,
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
                   "master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Optimus Prime",
                "version": __version__,
                "informationUri": URI_HERRAMIENTA,
                "rules": list(reglas.values()),
            }},
            "properties": {
                "encargo": encargo_id,
                "nombre": encargo.nombre,
            },
            "results": resultados,
        }],
    }


def sarif_json(estado, encargo_id: int, *, indent: int | None = 2) -> str:
    return json.dumps(generar_sarif(estado, encargo_id),
                      ensure_ascii=False, indent=indent)
