"""Alertas de Optimus Prime (W25).

Genera avisos para el operador cuando una corrida deja hallazgos nuevos
o cuando el gasto de un encargo cruza un umbral de su tope. Los avisos se
guardan en una bandeja por empresa (tabla ``alertas``) y, si la empresa
tiene un webhook configurado, se entregan por HTTP POST dentro del egress.

No toca la puerta de seguridad ni la lógica de corrida: solo lee el
estado ya registrado. Los secretos ya vienen redactados por ``estado``.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable

from .estado import UMBRALES_GASTO

__all__ = [
    "ORDEN_SEVERIDAD",
    "severidad_maxima",
    "generar_alertas_corrida",
    "entregar_alerta",
]

# De mayor a menor; "informativa" es el piso.
ORDEN_SEVERIDAD = ("critica", "alta", "media", "baja", "informativa")
_PESO = {s: i for i, s in enumerate(reversed(ORDEN_SEVERIDAD))}


def severidad_maxima(severidades) -> str:
    """Devuelve la severidad más alta de una lista (o 'informativa')."""
    mejor = "informativa"
    for s in severidades:
        if _PESO.get(s, 0) > _PESO.get(mejor, 0):
            mejor = s
    return mejor


def _nuevos_vs_anterior(estado: Any, encargo_id: int) -> dict:
    """Diff de la última corrida contra la anterior (reusa W22)."""
    from .comparar import corridas_de, comparar_corridas
    corridas = corridas_de(estado, encargo_id)
    if len(corridas) < 2:
        return {"primera": True, "nuevos": [], "corregidos": [],
                "aun_abiertos": [], "corrida": corridas[-1]["id"]
                if corridas else None}
    a = corridas[-2]["id"]
    b = corridas[-1]["id"]
    cmp = comparar_corridas(estado, encargo_id, a, b)
    cmp["primera"] = False
    cmp["corrida"] = b
    return cmp


def generar_alertas_corrida(
        estado: Any, encargo_id: int,
        entregar: bool = True) -> list:
    """Evalúa la última corrida de un encargo y crea las alertas que toquen.

    Crea, como mucho: un aviso de resultado de corrida (hallazgos nuevos o
    sin cambios) y hasta dos de gasto (80 % y 95 % del tope). Devuelve la
    lista de alertas creadas (las ya existentes por ``clave`` se omiten).
    """
    encargo = estado.obtener_encargo(encargo_id)
    empresa_id = encargo.empresa_id or 1
    creadas: list = []

    # 1) Resultado de la corrida: nuevos / corregidos / sin cambios.
    try:
        diff = _nuevos_vs_anterior(estado, encargo_id)
    except Exception:  # noqa: BLE001 — nunca romper por el diff
        diff = None
    if diff and diff.get("corrida") is not None:
        cid = diff["corrida"]
        nuevos = diff.get("nuevos", [])
        corregidos = diff.get("corregidos", [])
        if diff.get("primera"):
            abiertos = [h for h in diff.get("aun_abiertos", [])]
            # En la primera corrida los hallazgos abiertos son la línea base.
            base = _hallazgos_abiertos(estado, encargo_id)
            sev = severidad_maxima(h.get("severidad") for h in base)
            a = estado.crear_alerta(
                empresa_id, "corrida_fin",
                f"Corrida #{cid}: {len(base)} hallazgos (línea base)",
                f"Primera corrida del encargo «{encargo.nombre}».",
                severidad=sev if base else "informativa",
                encargo_id=encargo_id,
                datos={"corrida": cid, "total": len(base)},
                clave=f"corrida:{encargo_id}:{cid}")
            if a:
                creadas.append(a)
        else:
            sev_nuevos = severidad_maxima(
                h.get("severidad") for h in nuevos)
            if nuevos:
                crit = sum(1 for h in nuevos
                           if h.get("severidad") in ("critica", "alta"))
                a = estado.crear_alerta(
                    empresa_id, "hallazgo_nuevo",
                    f"{len(nuevos)} hallazgo(s) nuevo(s)"
                    + (f", {crit} de severidad alta/crítica" if crit else ""),
                    f"Corrida #{cid} de «{encargo.nombre}»: "
                    f"{len(nuevos)} nuevos, {len(corregidos)} corregidos.",
                    severidad=sev_nuevos,
                    encargo_id=encargo_id,
                    datos={"corrida": cid, "nuevos": len(nuevos),
                           "corregidos": len(corregidos),
                           "titulos": [h.get("titulo") for h in nuevos[:20]]},
                    clave=f"nuevos:{encargo_id}:{cid}")
                if a:
                    creadas.append(a)
            else:
                a = estado.crear_alerta(
                    empresa_id, "corrida_fin",
                    f"Corrida #{cid}: sin hallazgos nuevos"
                    + (f", {len(corregidos)} corregidos"
                       if corregidos else ""),
                    f"Corrida #{cid} de «{encargo.nombre}» sin cambios"
                    " respecto a la anterior.",
                    severidad="informativa",
                    encargo_id=encargo_id,
                    datos={"corrida": cid,
                           "corregidos": len(corregidos)},
                    clave=f"corrida:{encargo_id}:{cid}")
                if a:
                    creadas.append(a)

    # 2) Umbrales de gasto contra el tope del encargo.
    tope = encargo.presupuesto_usd
    if tope and tope > 0:
        gastado = estado.uso_llm(encargo_id)["gastado_usd"]
        pct = gastado / tope
        for umbral in UMBRALES_GASTO:
            if pct >= umbral:
                pc = int(round(umbral * 100))
                sev = "alta" if umbral >= 0.95 else "media"
                a = estado.crear_alerta(
                    empresa_id, f"gasto_{pc}",
                    f"Gasto al {int(pct*100)} % del tope del encargo "
                    f"«{encargo.nombre}»",
                    f"US${gastado:.4f} de US${tope:.2f} "
                    f"(umbral {pc} %).",
                    severidad=sev,
                    encargo_id=encargo_id,
                    datos={"gastado_usd": round(gastado, 6),
                           "tope_usd": tope, "umbral": umbral},
                    clave=f"gasto:{encargo_id}:{pc}")
                if a:
                    creadas.append(a)

    # 3) Entrega opcional por webhook configurado en la empresa.
    if entregar and creadas:
        webhook = estado.obtener_ajuste(empresa_id, "webhook_url", "")
        if webhook:
            for a in creadas:
                ok, detalle = entregar_alerta(a, webhook)
                estado.marcar_alerta_entregada(
                    a.id, ("ok" if ok else "error") + ": " + detalle[:200])
    return creadas


def _hallazgos_abiertos(estado: Any, encargo_id: int) -> list[dict]:
    salida = []
    for h in estado.listar_hallazgos(encargo_id):
        if getattr(h, "estado", "abierto") in ("abierto", "confirmado"):
            salida.append({"titulo": h.titulo, "severidad": h.severidad})
    return salida


def entregar_alerta(alerta: Any, webhook_url: str,
                    timeout: float = 8.0,
                    abridor: Callable | None = None) -> tuple[bool, str]:
    """Entrega un aviso por HTTP POST (JSON) a un webhook.

    Solo se usa si la empresa configuró ``webhook_url``. El host debe estar
    dentro del egress permitido; si falla, el error se registra y no rompe
    nada. No envía tokens ni claves: el aviso ya viene redactado.
    """
    if not webhook_url:
        return False, "sin webhook"
    cuerpo = json.dumps({
        "fuente": "optimus-prime",
        "tipo": alerta.tipo,
        "severidad": alerta.severidad,
        "titulo": alerta.titulo,
        "detalle": alerta.detalle,
        "encargo_id": alerta.encargo_id,
        "creado": alerta.creado,
        "datos": alerta.datos,
    }, ensure_ascii=False).encode("utf-8")
    pedido = urllib.request.Request(
        webhook_url, data=cuerpo, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": "optimus-prime"})
    abrir = abridor or urllib.request.urlopen
    try:
        resp = abrir(pedido, timeout=timeout)
        codigo = getattr(resp, "status", None) or resp.getcode()
        try:
            resp.close()
        except Exception:  # noqa: BLE001
            pass
        return (200 <= int(codigo) < 300), f"HTTP {codigo}"
    except urllib.error.HTTPError as e:  # noqa: PERF203
        return False, f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001 — red/URL inválida no debe romper
        return False, type(e).__name__
