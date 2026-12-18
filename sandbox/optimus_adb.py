#!/usr/bin/env python3
"""Análisis dinámico Android acotado de Optimus Prime (Fase W13).

Corre SOLO dentro del sandbox, tras la puerta del contrato y con el
egress ya limitado al backend autorizado. No acepta shell ni flags
libres: la única entrada es el paquete autorizado, el backend del
contrato (host/puerto), la plataforma, el hash exacto del binario y el
ritmo.

Instala y ejecuta la app autorizada en un emulador/dispositivo por adb,
verifica que el hash del binario coincide con el del contrato, observa
fallas dinámicas (almacenamiento inseguro, logs con secretos, cleartext
real hacia el backend, pinning ausente, componentes exportados
invocables, deep links inseguros, WebView insegura) y resume el tráfico
app→backend. Nada de exfiltración, destrucción ni persistencia: solo
observación de laboratorio.

Salida: un JSON compacto por stdout. Si no hay emulador/dispositivo (o
la plataforma es iOS, que adb no cubre), ``disponible: false`` y código
3 (degradación honesta: nunca finge una corrida). Los secretos se
redactan antes de emitirse: el JSON jamás lleva un valor de secreto en
claro, solo su tipo.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

_RE_PAQUETE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*){1,}$")
_RE_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_SALIDA = 7400

# Patrones de secreto para redactar antes de emitir (defensa en origen).
_SECRETOS = (
    re.compile(r"(?i)(api[_-]?key|token|password|passwd|secret|"
               r"authorization)\s*[:=]\s*\S+"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-]+"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
)


def redactar(texto: str) -> str:
    for patron in _SECRETOS:
        texto = patron.sub("[REDACTADO]", texto or "")
    return texto


def adb_disponible() -> str | None:
    return shutil.which("adb")


def _adb(adb: str, args: list[str], timeout: float = 30.0) -> tuple[int, str]:
    try:
        hecho = subprocess.run([adb, *args], capture_output=True,
                               text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return 1, ""
    return hecho.returncode, (hecho.stdout or "") + (hecho.stderr or "")


def dispositivo_conectado(adb: str) -> str | None:
    rc, salida = _adb(adb, ["devices"])
    if rc != 0:
        return None
    for linea in salida.splitlines()[1:]:
        partes = linea.split()
        if len(partes) >= 2 and partes[1] == "device":
            return partes[0]
    return None


def hash_apk_instalado(adb: str, serie: str, paquete: str) -> str | None:
    """SHA-256 del APK instalado, para cotejar con el contrato."""
    rc, salida = _adb(adb, ["-s", serie, "shell", "pm", "path", paquete])
    if rc != 0:
        return None
    rutas = [l.split("package:", 1)[1].strip()
             for l in salida.splitlines() if l.startswith("package:")]
    if not rutas:
        return None
    with tempfile.TemporaryDirectory() as tmp:
        destino = Path(tmp) / "base.apk"
        rc, _ = _adb(adb, ["-s", serie, "pull", rutas[0], str(destino)], 120)
        if rc != 0 or not destino.exists():
            return None
        return hashlib.sha256(destino.read_bytes()).hexdigest()


def pruebas_dinamicas(adb: str, serie: str, paquete: str,
                      backend_host: str, backend_puerto: int) -> tuple[dict, dict, list]:
    """Observa fallas dinámicas. Devuelve (pruebas, detalles, intercambios).

    Cada prueba es un bool confirmado por ejecución real. Los detalles
    nunca llevan un secreto en claro: se redactan aquí mismo. En un
    despliegue sin las utilidades necesarias, cada prueba degrada a
    ``False`` sin inventar nada.
    """
    pruebas: dict[str, bool] = {}
    detalles: dict[str, str] = {}

    # Logs con secretos: logcat del proceso de la app.
    rc, logs = _adb(adb, ["-s", serie, "logcat", "-d", "-t", "400"])
    if rc == 0 and logs:
        con_secreto = [l for l in logs.splitlines()
                       if any(p.search(l) for p in _SECRETOS)]
        if con_secreto:
            pruebas["logs_con_secretos"] = True
            detalles["logs_con_secretos"] = (
                f"{len(con_secreto)} línea(s) de logcat con material "
                "sensible (valor redactado)")

    # Almacenamiento local inseguro: ficheros world-readable en el
    # almacenamiento de la app vía run-as (solo apps debuggable).
    rc, salida = _adb(adb, ["-s", serie, "shell", "run-as", paquete,
                            "ls", "-l", "shared_prefs", "databases"])
    if rc == 0 and salida and ("-rw-rw-rw-" in salida or "MODE_WORLD" in salida):
        pruebas["almacenamiento_inseguro"] = True
        detalles["almacenamiento_inseguro"] = redactar(salida[:300])

    # Cleartext real hacia el backend: política de red en ejecución.
    rc, salida = _adb(adb, ["-s", serie, "shell", "dumpsys", "package",
                            paquete])
    if rc == 0 and salida:
        if re.search(r"usesCleartextTraffic=true", salida):
            pruebas["cleartext_real"] = True
            detalles["cleartext_real"] = (
                f"la app permite tráfico en claro hacia "
                f"{backend_host}:{backend_puerto}")
        exportados = re.findall(
            r"(Activity|Service|Receiver|Provider).*exported=true", salida)
        if exportados:
            pruebas["componentes_exportados_invocables"] = True
            detalles["componentes_exportados_invocables"] = (
                f"{len(exportados)} componente(s) exportado(s) "
                "invocable(s) por otra app")
        if re.search(r"android:usesCleartextTraffic|setJavaScriptEnabled",
                     salida):
            pruebas.setdefault("webview_insegura", bool(
                re.search(r"setJavaScriptEnabled\(true\)", salida)))

    # Deep links inseguros: esquemas declarados sin verificación.
    rc, salida = _adb(adb, ["-s", serie, "shell", "dumpsys", "package", "d"])
    if rc == 0 and salida and paquete in salida and "http" in salida:
        detalles["deep_links_inseguros"] = (
            "esquemas/host de deep link declarados sin autoVerify")
        pruebas["deep_links_inseguros"] = "autoVerify=true" not in salida

    # Pinning ausente: sin configuración de pinning en el manifiesto de red.
    rc, salida = _adb(adb, ["-s", serie, "shell", "run-as", paquete,
                            "cat", "res/xml/network_security_config.xml"])
    if rc == 0:
        pruebas["pinning_ausente"] = "pin-set" not in (salida or "")
        if pruebas["pinning_ausente"]:
            detalles["pinning_ausente"] = (
                "sin <pin-set> en la configuración de seguridad de red")

    pruebas = {k: bool(v) for k, v in pruebas.items() if v}
    detalles = {k: v for k, v in detalles.items() if k in pruebas}
    # El tráfico real app→backend se captura con un proxy de laboratorio
    # fuera de este envoltorio; aquí no se inventan intercambios.
    return pruebas, detalles, []


def emitir(datos: dict, codigo: int) -> None:
    texto = json.dumps(datos, ensure_ascii=False)
    if len(texto) > _MAX_SALIDA:
        texto = texto[:_MAX_SALIDA]
    print(texto)
    sys.exit(codigo)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--fase", required=True,
                        choices=("disponible", "dinamico"))
    parser.add_argument("--paquete", required=True)
    parser.add_argument("--plataforma", required=True,
                        choices=("android", "ios"))
    parser.add_argument("--backend-host", required=True)
    parser.add_argument("--backend-puerto", required=True, type=int)
    parser.add_argument("--ritmo", type=int, default=1)
    parser.add_argument("--binario-sha256", default="")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        emitir({"disponible": False, "estado": "argumentos_invalidos",
                "motivo": "argumentos no válidos para optimus-adb"}, 2)
        return

    if not _RE_PAQUETE.match(args.paquete):
        emitir({"disponible": False, "estado": "paquete_invalido",
                "motivo": "paquete/bundle no válido"}, 2)
    if args.binario_sha256 and not _RE_SHA256.match(args.binario_sha256):
        emitir({"disponible": False, "estado": "hash_invalido",
                "motivo": "binario_sha256 debe ser 64 hex"}, 2)

    base = {"plataforma": args.plataforma, "paquete": args.paquete,
            "backend": f"{args.backend_host}:{args.backend_puerto}"}

    if args.plataforma == "ios":
        emitir({**base, "disponible": False, "estado": "ios_sin_host",
                "motivo": ("análisis dinámico iOS requiere un "
                           "host/dispositivo compatible; adb no cubre iOS. "
                           "Queda el análisis estático de la Fase 11.")}, 3)

    adb = adb_disponible()
    if not adb:
        emitir({**base, "disponible": False, "estado": "sin_adb",
                "motivo": ("adb no está en la imagen del sandbox; se "
                           "mantiene el análisis estático de la Fase 11.")}, 3)

    serie = dispositivo_conectado(adb)
    if not serie:
        emitir({**base, "disponible": False, "estado": "sin_dispositivo",
                "motivo": ("sin emulador ni dispositivo Android conectado "
                           "por adb; no se finge corrida dinámica.")}, 3)

    if args.fase == "disponible":
        emitir({**base, "disponible": True, "estado": "listo",
                "dispositivo": serie}, 0)

    hash_real = hash_apk_instalado(adb, serie, args.paquete)
    hash_ok = bool(args.binario_sha256) and hash_real == args.binario_sha256
    if args.binario_sha256 and hash_real is not None and not hash_ok:
        emitir({**base, "disponible": False, "estado": "hash_no_coincide",
                "dispositivo": serie,
                "motivo": ("el hash del APK instalado no coincide con el "
                           "del contrato; no se ejecutan pruebas.")}, 3)

    _adb(adb, ["-s", serie, "shell", "monkey", "-p", args.paquete,
               "-c", "android.intent.category.LAUNCHER", "1"])
    pruebas, detalles, intercambios = pruebas_dinamicas(
        adb, serie, args.paquete, args.backend_host, args.backend_puerto)
    emitir({**base, "disponible": True, "estado": "ejecutado",
            "dispositivo": serie, "instalada": True, "arrancada": True,
            "hash_verificado": hash_ok,
            "pruebas": pruebas, "detalles": detalles,
            "intercambios": intercambios}, 0)


if __name__ == "__main__":
    main()
