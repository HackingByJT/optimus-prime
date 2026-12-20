"""Pentest continuo de Optimus Prime (W25).

Programaciones recurrentes de encargos ya existentes. El operador decide
cuándo correr: un cron del sistema (o el comando ``optimus programar
correr``) invoca ``correr_vencidas``, que lanza las programaciones cuya
hora llegó y calcula la siguiente. No hay demonio permanente ni corridas
ocultas: cada lanzamiento pasa por la misma puerta de contrato y el mismo
tope de presupuesto que una corrida normal.

Cada corrida lanzada deja sus alertas vía ``alertas.generar_alertas_corrida``.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Callable

__all__ = [
    "proxima_ejecucion",
    "vencidas",
    "correr_vencidas",
]


def _parse(iso: str) -> _dt.datetime:
    return _dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))


def _ahora_dt() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def proxima_ejecucion(cadencia: str, intervalo_horas: int,
                      desde: _dt.datetime | None = None) -> str:
    """Calcula la próxima ejecución en ISO-8601 UTC.

    ``diaria`` suma 24 h, ``semanal`` 7 días y ``horas`` el intervalo dado.
    """
    base = desde or _ahora_dt()
    if base.tzinfo is None:
        base = base.replace(tzinfo=_dt.timezone.utc)
    if cadencia == "diaria":
        delta = _dt.timedelta(days=1)
    elif cadencia == "semanal":
        delta = _dt.timedelta(days=7)
    elif cadencia == "horas":
        horas = max(1, int(intervalo_horas or 24))
        delta = _dt.timedelta(hours=horas)
    else:
        raise ValueError(f"cadencia no válida: {cadencia}")
    return (base + delta).isoformat()


def vencidas(estado: Any, empresa_id: int | None = None,
             ahora: _dt.datetime | None = None) -> list:
    """Programaciones activas cuya ``proxima`` ya pasó."""
    ahora = ahora or _ahora_dt()
    salida = []
    for p in estado.listar_programaciones(empresa_id):
        if not p.activa:
            continue
        if not p.proxima:
            salida.append(p)
            continue
        try:
            if _parse(p.proxima) <= ahora:
                salida.append(p)
        except ValueError:
            salida.append(p)
    return salida


def correr_vencidas(estado: Any, lanzar: Callable[[Any], Any],
                    empresa_id: int | None = None,
                    ahora: _dt.datetime | None = None,
                    alertar: bool = True) -> list:
    """Lanza las programaciones vencidas y reprograma la siguiente.

    ``lanzar(programacion)`` es un callback inyectado que ejecuta el encargo
    (real o simulado); así este módulo no depende de la corrida. Un fallo del
    callback se registra como alerta y no detiene las demás; la programación
    se reagenda igual para no quedar en bucle apretado.
    """
    from . import alertas as _alertas
    ahora = ahora or _ahora_dt()
    resultados = []
    for p in vencidas(estado, empresa_id, ahora):
        ok = True
        detalle = ""
        try:
            lanzar(p)
        except Exception as e:  # noqa: BLE001 — una falla no frena el resto
            ok = False
            detalle = type(e).__name__
            try:
                estado.crear_alerta(
                    p.empresa_id, "programacion_error",
                    f"Falló la corrida programada del encargo #{p.encargo_id}",
                    f"Error al lanzar: {detalle}",
                    severidad="media", encargo_id=p.encargo_id,
                    clave=f"prog_error:{p.id}:{ahora.date().isoformat()}")
            except Exception:  # noqa: BLE001
                pass
        creadas = []
        if ok and alertar:
            try:
                creadas = _alertas.generar_alertas_corrida(
                    estado, p.encargo_id)
            except Exception:  # noqa: BLE001
                creadas = []
        proxima = proxima_ejecucion(p.cadencia, p.intervalo_horas, ahora)
        estado.actualizar_programacion(
            p.id, ultima=ahora.isoformat(), proxima=proxima)
        resultados.append({
            "programacion_id": p.id,
            "encargo_id": p.encargo_id,
            "ok": ok,
            "detalle": detalle,
            "alertas": len(creadas),
            "proxima": proxima,
        })
    return resultados
