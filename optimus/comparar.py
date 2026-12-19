# -*- coding: utf-8 -*-
"""Fase W22: comparar dos corridas de un mismo encargo.

Cada corrida termina con un evento ``corrida_fin``. Desde W22 ese evento
lleva en sus datos una instantánea (``snapshot_hallazgos``) de los
hallazgos tal como estaban al cerrar la corrida: su identidad, severidad,
estado y si estaban verificados. Comparar dos corridas es entonces un
diff entre dos instantáneas por **identidad** del hallazgo
(título + host + puerto + CWE), que clasifica:

- **nuevos**: aparecen en la corrida B y no estaban en la A.
- **corregidos**: estaban en A y en B figuran como ``corregido``
  (lo marca el re-test de la Fase W23 o el operador).
- **aún abiertos**: están en ambas y en B siguen abiertos/confirmados.

Para corridas antiguas sin instantánea embebida se reconstruye una
aproximada a partir de los hallazgos creados hasta la fecha del evento,
usando su estado actual; el resultado marca ``aproximada=True``.

Solo lectura: no toca la lógica de corrida ni modifica estado.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "clave_hallazgo",
    "snapshot_hallazgos",
    "corridas_de",
    "comparar_corridas",
]

# Estados que cuentan como "sigue abierto" (pendiente de corregir).
_ABIERTOS = ("abierto", "confirmado")


def clave_hallazgo(h: Any) -> str:
    """Identidad estable de un hallazgo, por contenido y no por id.

    Acepta tanto un objeto ``Hallazgo`` como un dict de instantánea.
    """

    def leer(nombre: str) -> Any:
        if isinstance(h, dict):
            return h.get(nombre)
        return getattr(h, nombre, None)

    titulo = (leer("titulo") or "").strip().lower()
    host = (leer("host") or "").strip().lower()
    puerto = leer("puerto")
    cwe = (leer("cwe") or "").strip().upper()
    return f"{titulo}|{host}|{puerto if puerto is not None else ''}|{cwe}"


def snapshot_hallazgos(estado: Any, encargo_id: int) -> list[dict]:
    """Instantánea compacta de los hallazgos actuales del encargo.

    La usa la corrida al cerrar (``corrida_fin``) para dejar constancia
    de los hallazgos y su estado en ese momento.
    """

    instantanea: list[dict] = []
    for h in estado.listar_hallazgos(encargo_id):
        instantanea.append({
            "clave": clave_hallazgo(h),
            "titulo": h.titulo,
            "severidad": h.severidad,
            "estado": h.estado,
            "host": h.host,
            "puerto": h.puerto,
            "cwe": h.cwe,
            "verificado": bool(h.verificado),
        })
    return instantanea


def _snapshot_de_evento(estado: Any, encargo_id: int,
                        evento: Any) -> tuple[list[dict], bool]:
    """Devuelve (instantánea, aproximada) para un evento ``corrida_fin``."""

    datos = evento.datos or {}
    snap = datos.get("snapshot_hallazgos")
    if isinstance(snap, list) and snap and all(
            isinstance(x, dict) for x in snap):
        return snap, False
    # Fallback para corridas previas a W22: hallazgos creados hasta la
    # fecha del evento, con su estado actual (aproximado).
    aproximada: list[dict] = []
    for h in estado.listar_hallazgos(encargo_id):
        if h.creado <= evento.creado:
            aproximada.append({
                "clave": clave_hallazgo(h),
                "titulo": h.titulo,
                "severidad": h.severidad,
                "estado": h.estado,
                "host": h.host,
                "puerto": h.puerto,
                "cwe": h.cwe,
                "verificado": bool(h.verificado),
            })
    return aproximada, True


def corridas_de(estado: Any, encargo_id: int) -> list[dict]:
    """Lista las corridas comparables del encargo, de la más antigua a la

    más reciente. Cada entrada identifica la corrida por el id de su
    evento ``corrida_fin`` y resume lo esencial para elegirla.
    """

    eventos = estado.listar_eventos(encargo_id, "corrida_fin")
    corridas: list[dict] = []
    for i, ev in enumerate(eventos, 1):
        datos = ev.datos or {}
        corridas.append({
            "id": ev.id,
            "indice": i,
            "creado": ev.creado,
            "simulacion": bool(datos.get("simulacion")),
            "parcial": bool(datos.get("parcial")),
            "hallazgos": datos.get("hallazgos"),
            "costo_usd": datos.get("costo_usd"),
            "tiene_snapshot": isinstance(
                datos.get("snapshot_hallazgos"), list),
        })
    return corridas


def _buscar_evento(estado: Any, encargo_id: int, corrida_id: int) -> Any:
    for ev in estado.listar_eventos(encargo_id, "corrida_fin"):
        if ev.id == corrida_id:
            return ev
    raise KeyError(f"corrida {corrida_id} no existe en el encargo")


def comparar_corridas(estado: Any, encargo_id: int,
                      corrida_a: int, corrida_b: int) -> dict:
    """Compara dos corridas (por id de evento ``corrida_fin``).

    Devuelve los grupos ``nuevos``, ``corregidos`` y ``aun_abiertos``,
    además de un resumen con conteos por severidad.
    """

    ev_a = _buscar_evento(estado, encargo_id, corrida_a)
    ev_b = _buscar_evento(estado, encargo_id, corrida_b)
    snap_a, aprox_a = _snapshot_de_evento(estado, encargo_id, ev_a)
    snap_b, aprox_b = _snapshot_de_evento(estado, encargo_id, ev_b)

    por_clave_a = {x["clave"]: x for x in snap_a}
    por_clave_b = {x["clave"]: x for x in snap_b}

    nuevos: list[dict] = []
    corregidos: list[dict] = []
    aun_abiertos: list[dict] = []

    for clave, hb in por_clave_b.items():
        if clave not in por_clave_a:
            nuevos.append(hb)
        elif hb["estado"] == "corregido" and \
                por_clave_a[clave]["estado"] in _ABIERTOS:
            corregidos.append(hb)
        elif hb["estado"] in _ABIERTOS:
            aun_abiertos.append(hb)

    # También: hallazgos de A marcados corregido en B aunque B no los
    # revisara (quedan en A, en B figuran corregidos).
    for clave, ha in por_clave_a.items():
        if clave in por_clave_b:
            continue
        hb = por_clave_b.get(clave)
        # presente solo en A: si A lo tenía abierto, se informa como
        # "desaparecido" dentro de aun_abiertos no; lo dejamos fuera para
        # no inventar estado. (Un hallazgo nunca se borra, así que esto
        # solo ocurre con instantáneas aproximadas.)

    def _conteo(grupo: list[dict]) -> dict:
        c: dict[str, int] = {}
        for h in grupo:
            c[h["severidad"]] = c.get(h["severidad"], 0) + 1
        return c

    return {
        "encargo_id": encargo_id,
        "a": {"id": ev_a.id, "creado": ev_a.creado, "aproximada": aprox_a,
              "total": len(snap_a)},
        "b": {"id": ev_b.id, "creado": ev_b.creado, "aproximada": aprox_b,
              "total": len(snap_b)},
        "nuevos": nuevos,
        "corregidos": corregidos,
        "aun_abiertos": aun_abiertos,
        "resumen": {
            "nuevos": len(nuevos),
            "corregidos": len(corregidos),
            "aun_abiertos": len(aun_abiertos),
            "por_severidad": {
                "nuevos": _conteo(nuevos),
                "corregidos": _conteo(corregidos),
                "aun_abiertos": _conteo(aun_abiertos),
            },
        },
    }
