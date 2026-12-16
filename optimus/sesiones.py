"""Sesiones tmux persistentes para herramientas interactivas.

Las herramientas reales de red team son interactivas (consolas, shells).
Cada sesión tmux vive entre comandos: se crea una vez, se le envían
órdenes y se lee su salida, con detección simple de prompt para saber
cuándo terminó. El ejecutor es inyectable para probar sin tmux real.
"""

from __future__ import annotations

import re
import subprocess
import time
from collections.abc import Callable

Ejecutor = Callable[[list[str]], str]

_RE_PROMPT = re.compile(r"(?m)^[^\n]*[\$#>]\s*$")


def _ejecutor_real(cmd: list[str]) -> str:
    resultado = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if resultado.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd)} falló ({resultado.returncode}): {resultado.stderr.strip()}"
        )
    return resultado.stdout


def detectar_prompt(salida: str) -> bool:
    """True si la última línea no vacía parece un prompt esperando."""
    lineas = [l for l in salida.splitlines() if l.strip()]
    return bool(lineas) and bool(_RE_PROMPT.match(lineas[-1]))


class SesionesTmux:
    def __init__(self, ejecutor: Ejecutor | None = None,
                 dormir: Callable[[float], None] = time.sleep) -> None:
        self._run = ejecutor or _ejecutor_real
        self._dormir = dormir

    def crear(self, nombre: str) -> None:
        self._run(["tmux", "new-session", "-d", "-s", nombre])

    def existe(self, nombre: str) -> bool:
        try:
            self._run(["tmux", "has-session", "-t", nombre])
            return True
        except RuntimeError:
            return False

    def enviar(self, nombre: str, comando: str) -> None:
        self._run(["tmux", "send-keys", "-t", nombre, comando, "Enter"])

    def leer(self, nombre: str, lineas: int = 200) -> str:
        return self._run(
            ["tmux", "capture-pane", "-p", "-t", nombre, "-S", f"-{lineas}"]
        )

    def esperar_prompt(self, nombre: str, intentos: int = 30,
                       pausa: float = 1.0) -> str:
        """Espera a que la sesión vuelva al prompt; devuelve la salida."""
        salida = ""
        for _ in range(intentos):
            salida = self.leer(nombre)
            if detectar_prompt(salida):
                return salida
            self._dormir(pausa)
        return salida

    def cerrar(self, nombre: str) -> None:
        self._run(["tmux", "kill-session", "-t", nombre])
