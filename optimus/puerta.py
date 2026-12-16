"""Puerta de seguridad: impone el contrato de alcance en cada acción.

Toda acción propuesta por un agente pasa por aquí antes de ejecutarse.
Lo que no está explícitamente permitido se deniega, con motivo.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .contrato import ContratoAlcance


@dataclass(frozen=True)
class Decision:
    permitido: bool
    motivo: str


class PuertaSeguridad:
    """Valida objetivo, ventana y acción contra el contrato vigente."""

    def __init__(self, contrato: ContratoAlcance) -> None:
        self.contrato = contrato
        self._detenida = False

    def detener(self) -> None:
        """Parada global: desde ahora la puerta deniega todo."""
        self._detenida = True

    @property
    def detenida(self) -> bool:
        return self._detenida

    def autorizar(
        self,
        host: str,
        accion: str,
        puerto: int | None = None,
        ahora: datetime | None = None,
    ) -> Decision:
        if self._detenida:
            return Decision(False, "operación detenida por el operador (parada global)")
        if not self.contrato.vigente(ahora):
            return Decision(False, "fuera de la ventana temporal del contrato")
        accion_norm = accion.strip().lower()
        if accion_norm in self.contrato.acciones_prohibidas:
            return Decision(False, f"acción prohibida por el contrato: {accion_norm}")
        if accion_norm not in self.contrato.acciones_permitidas:
            return Decision(False, f"acción no permitida por el contrato: {accion_norm}")
        if not self.contrato.permite_objetivo(host, puerto):
            destino = host if puerto is None else f"{host}:{puerto}"
            return Decision(False, f"objetivo fuera del alcance: {destino}")
        return Decision(True, "dentro del alcance autorizado")
