"""Fase W19: PoC reproducible por hallazgo (idea de pentest-swarm, código propio).

Genera un script bash autocontenido que reproduce UN hallazgo contra el
objetivo autorizado del contrato. El script es solo de lectura/prueba:
reusa el comando de `forma_de_ataque` (una petición curl acotada), nunca
acciones destructivas, y lleva una cabecera de seguridad que recuerda que
solo debe correrse contra el objetivo autorizado. Los secretos ya vienen
redactados en la evidencia; el script no incluye tokens.
"""
from __future__ import annotations

from .ataque import forma_de_ataque

_AVISO = (
    "Optimus Prime — PoC reproducible (uso autorizado).\n"
    "Ejecuta esto SOLO contra el objetivo de tu contrato autorizado, "
    "dentro de la ventana vigente.\n"
    "Prueba de concepto no destructiva: no realiza DoS, exfiltración, "
    "destrucción ni persistencia.\n"
    "Sustituye credenciales/sesión de laboratorio por las tuyas donde el "
    "comando lo indique; nunca incluimos tokens reales."
)


def _bash_seguro(texto: str) -> str:
    """Comentario bash de una o varias líneas, sin romper el script."""
    return "\n".join("# " + linea for linea in texto.splitlines())


def generar_poc(hallazgo) -> str:
    """Script bash autocontenido que reproduce el hallazgo.

    ``hallazgo``: objeto Hallazgo o dict con titulo, cwe, host, puerto,
    severidad y evidencia. Devuelve el texto del script (shebang incluido).
    """
    def _campo(nombre, defecto=None):
        if isinstance(hallazgo, dict):
            return hallazgo.get(nombre, defecto)
        return getattr(hallazgo, nombre, defecto)

    titulo = str(_campo("titulo", "hallazgo"))
    cwe = _campo("cwe")
    host = str(_campo("host") or "10.77.0.1")
    puerto = _campo("puerto") or 3000
    severidad = str(_campo("severidad", "informativa"))
    evidencia = str(_campo("evidencia", "") or "")
    cvss_vector = _campo("cvss_vector")

    forma = forma_de_ataque({
        "titulo": titulo, "cwe": cwe, "host": host, "puerto": puerto,
        "evidencia": evidencia})
    pasos = forma.get("como_se_ataca") or []
    comando = forma.get("comando") or f"curl -s -i http://{host}:{puerto}/"
    confirma = forma.get("confirmacion") or ""
    corrige = forma.get("como_se_corrige") or []

    lineas = ["#!/usr/bin/env bash", "set -euo pipefail", ""]
    lineas.append(_bash_seguro(_AVISO))
    lineas.append("")
    lineas.append(f"# Hallazgo: {titulo}")
    lineas.append(f"# Severidad: {severidad}"
                  + (f" | {cwe}" if cwe else "")
                  + (f" | CVSS {cvss_vector}" if cvss_vector else ""))
    lineas.append(f'HOST="{host}"')
    lineas.append(f'PUERTO="{puerto}"')
    lineas.append("")
    if pasos:
        lineas.append("# Pasos:")
        for i, paso in enumerate(pasos, 1):
            lineas.append(_bash_seguro(f"{i}. {paso}"))
        lineas.append("")
    lineas.append("# Comando de reproducción:")
    lineas.append(comando)
    lineas.append("")
    if confirma:
        lineas.append("# Qué confirma el resultado:")
        lineas.append(_bash_seguro(confirma))
        lineas.append("")
    if corrige:
        lineas.append("# Cómo se corrige:")
        for c in corrige:
            lineas.append(_bash_seguro(c))
    return "\n".join(lineas).rstrip() + "\n"


def nombre_archivo_poc(hallazgo) -> str:
    """Nombre de archivo seguro para el PoC de un hallazgo."""
    hid = hallazgo.get("id") if isinstance(hallazgo, dict) \
        else getattr(hallazgo, "id", 0)
    return f"optimus-poc-hallazgo-{int(hid or 0)}.sh"
