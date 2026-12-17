"""Gancho de navegador headless para XSS DOM (Fase 6.1).

No se incluye Chromium en la imagen sandbox: añade cientos de MB y
una superficie grande para un blanco de 8 GB. El XSS se comprueba hoy
por reflexión con curl y marcadores; este gancho define la interfaz
para conectar un navegador headless externo (agente local) sin tocar
la puerta: toda URL pasa por el contrato antes de abrirse.
"""

from __future__ import annotations

from typing import Protocol


class NavegadorNoDisponible(RuntimeError):
    """No hay navegador headless conectado en este despliegue."""


class NavegadorHeadless(Protocol):
    """Interfaz del agente local con navegador (futura)."""

    def visitar(self, url: str) -> dict:
        """Abre la URL del contrato y devuelve DOM/consola acotados."""
        ...


def visitar_con_navegador(url: str,
                          navegador: NavegadorHeadless | None = None,
                          ) -> dict:
    if navegador is None:
        raise NavegadorNoDisponible(
            "sin navegador headless en la imagen sandbox (tamaño); "
            "usa la plantilla XSS por reflexión o conecta el agente "
            "local con navegador")
    return navegador.visitar(url)
