"""Análisis dinámico móvil autorizado (Fase W13).

Sobre el análisis estático de la Fase 11 (``aplicaciones.py``), esta fase
instala y ejecuta la app **solo** si el contrato declara un objetivo
``movil`` con paquete/bundle exacto, hash del binario y backend
autorizado. La ejecución real ocurre dentro del sandbox a través del
envoltorio cerrado ``optimus-adb`` (``sandbox/optimus_adb.py``): la
puerta valida el backend (host/puerto/acción) antes de nada y el egress
del contrato sigue siendo la frontera de red.

Este módulo es lógica pura y sin estado: construye el argv cerrado,
interpreta el JSON del envoltorio, resume la cobertura de forma honesta
y traduce las observaciones dinámicas a hallazgos y a intercambios HTTP
(tabla W11). Si no hay emulador/dispositivo, el envoltorio responde
``disponible: false`` y aquí se degrada sin inventar una corrida.
"""

from __future__ import annotations

import json

from .evidencia import redactar

# Pruebas dinámicas que el envoltorio puede confirmar sobre la app en
# ejecución. Cada clave del JSON mapea a (título, severidad, CWE).
PRUEBAS_DINAMICAS: dict[str, tuple[str, str, str]] = {
    "almacenamiento_inseguro": (
        "Móvil dinámico: almacenamiento local inseguro", "alta",
        "CWE-312"),
    "logs_con_secretos": (
        "Móvil dinámico: secreto en logs del dispositivo", "alta",
        "CWE-532"),
    "cleartext_real": (
        "Móvil dinámico: tráfico en claro hacia el backend", "alta",
        "CWE-319"),
    "pinning_ausente": (
        "Móvil dinámico: sin certificate pinning", "media", "CWE-295"),
    "componentes_exportados_invocables": (
        "Móvil dinámico: componente exportado invocable", "alta",
        "CWE-926"),
    "deep_links_inseguros": (
        "Móvil dinámico: deep link inseguro", "media", "CWE-939"),
    "webview_insegura": (
        "Móvil dinámico: WebView insegura", "alta", "CWE-749"),
}

_FASES_ADB = ("disponible", "dinamico")


class MovilNoDisponible(RuntimeError):
    """No hay emulador/dispositivo conectado en este despliegue."""


def argv_adb(fase: str, paquete: str, backend_host: str,
             backend_puerto: int, plataforma: str = "android",
             binario_sha256: str = "", ritmo: int = 1) -> list[str]:
    """Argv cerrado del envoltorio ``optimus-adb``.

    Sin flags libres: solo el paquete autorizado, el backend del
    contrato, la plataforma, el hash exacto del binario y el ritmo. El
    envoltorio verifica el hash del paquete instalado antes de ejecutar
    y nunca toca un host fuera del backend.
    """
    if fase not in _FASES_ADB:
        raise ValueError(f"fase de adb no permitida: {fase}")
    argv = ["optimus-adb", "--fase", fase,
            "--paquete", paquete,
            "--plataforma", plataforma,
            "--backend-host", backend_host,
            "--backend-puerto", str(int(backend_puerto)),
            "--ritmo", str(max(1, int(ritmo)))]
    if binario_sha256:
        argv += ["--binario-sha256", binario_sha256]
    return argv


def parsear_resultado(salida: str) -> dict:
    """JSON del envoltorio; dict vacío si no parsea (sin inventar)."""
    try:
        datos = json.loads(salida or "")
    except (json.JSONDecodeError, TypeError):
        return {}
    return datos if isinstance(datos, dict) else {}


def resumen_cobertura(resultado: dict, estado: str = "") -> dict:
    """Resumen honesto para cobertura/informe, también degradado."""
    if not resultado:
        return {"estado": estado or "sin_resultado", "disponible": False,
                "plataforma": None, "instalada": False, "arrancada": False,
                "intercambios": 0, "pruebas": 0, "confirmadas": 0,
                "motivo": "el envoltorio no devolvió resultado"}
    pruebas = resultado.get("pruebas") or {}
    confirmadas = sum(1 for k, v in pruebas.items()
                      if k in PRUEBAS_DINAMICAS and v)
    return {
        "estado": resultado.get("estado", estado or "ejecutado"),
        "disponible": bool(resultado.get("disponible")),
        "plataforma": resultado.get("plataforma"),
        "dispositivo": resultado.get("dispositivo"),
        "instalada": bool(resultado.get("instalada")),
        "arrancada": bool(resultado.get("arrancada")),
        "hash_verificado": resultado.get("hash_verificado"),
        "intercambios": len(resultado.get("intercambios") or []),
        "pruebas": sum(1 for k in pruebas if k in PRUEBAS_DINAMICAS),
        "confirmadas": confirmadas,
        "motivo": resultado.get("motivo"),
        "errores": (resultado.get("errores") or [])[:3],
    }


def hallazgos_movil(resultado: dict, paquete: str, host: str,
                    puerto: int) -> list[dict]:
    """Un hallazgo por prueba dinámica confirmada por ejecución real.

    El backend (host/puerto) es el objetivo autorizado; el paquete
    identifica la app. Las evidencias se redactan: ningún secreto
    detectado en logs o almacenamiento viaja en claro al estado.
    """
    if not resultado.get("disponible"):
        return []
    pruebas = resultado.get("pruebas") or {}
    detalles = resultado.get("detalles") or {}
    hallazgos: list[dict] = []
    for clave, (titulo, severidad, cwe) in PRUEBAS_DINAMICAS.items():
        dato = pruebas.get(clave)
        if not dato:
            continue
        detalle = detalles.get(clave)
        descripcion = (
            f"Confirmado en ejecución real sobre {paquete}"
            + (f" ({plat})" if (plat := resultado.get("plataforma")) else "")
            + ". "
            + (redactar(str(detalle)) if detalle else
               "El envoltorio observó la condición durante la corrida."))
        evidencia = redactar(str(detalle)) if detalle else (
            f"optimus-adb --fase dinamico --paquete {paquete}: {clave}")
        hallazgos.append({
            "titulo": titulo, "severidad": severidad, "cwe": cwe,
            "host": host, "puerto": puerto,
            "descripcion": descripcion[:600],
            "evidencia": evidencia[:600],
        })
    return hallazgos


def intercambios(resultado: dict) -> list[dict]:
    """Intercambios HTTP app→backend para la tabla W11 (ya redactados
    por ``registrar_intercambio``). Solo se devuelven si el envoltorio
    ejecutó de verdad; en simulación/degradado la lista es vacía."""
    if not resultado.get("disponible"):
        return []
    salida: list[dict] = []
    for x in resultado.get("intercambios") or []:
        if not isinstance(x, dict) or not x.get("url"):
            continue
        salida.append({
            "metodo": str(x.get("metodo") or "GET")[:10],
            "url": str(x.get("url"))[:500],
            "host": x.get("host"),
            "puerto": x.get("puerto"),
            "esquema": x.get("esquema") or (
                "https" if x.get("puerto") == 443 else "http"),
            "req_cabeceras": str(x.get("req_cabeceras") or ""),
            "req_cuerpo": str(x.get("req_cuerpo") or ""),
            "estado_codigo": x.get("estado_codigo"),
            "resp_cabeceras": str(x.get("resp_cabeceras") or ""),
            "resp_cuerpo": str(x.get("resp_cuerpo") or ""),
        })
    return salida


def motivo_degradacion(resultado: dict, plataforma: str) -> str:
    """Mensaje claro cuando no hay corrida dinámica real."""
    if resultado.get("motivo"):
        return str(resultado["motivo"])
    if plataforma == "ios":
        return ("Análisis dinámico iOS requiere un host/dispositivo "
                "compatible conectado; no se promete sin él. Queda el "
                "análisis estático de la Fase 11.")
    return ("Sin emulador ni dispositivo Android por adb en el sandbox; "
            "se mantiene el análisis estático de la Fase 11 sin fingir "
            "una corrida dinámica.")
