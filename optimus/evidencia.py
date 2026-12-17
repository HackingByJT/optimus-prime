"""Registro de evidencia append-only con cadena de hashes SHA-256.

Cada evento incluye el hash del anterior; alterar, borrar o reordenar
un registro rompe la verificación offline.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

_HASH_GENESIS = "0" * 64
# Un lock por ruta: leer el último hash y añadir el registro debe ser
# atómico aunque varios hilos (o varias instancias) registren a la vez.
_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARDIA = threading.Lock()


def _lock_para(ruta: Path) -> threading.RLock:
    clave = str(ruta.resolve())
    with _LOCKS_GUARDIA:
        return _LOCKS.setdefault(clave, threading.RLock())
_PATRONES_SECRETO = (
    re.compile(r"(?i)(api[_-]?key|token|password|passwd|contrasena|"
               r"contraseña|clave|secret)\s*[:=]\s*\S+"),
    # Claves API sueltas estilo sk-... aunque no lleven etiqueta.
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-]+"),
    re.compile(r"(?i)(Authorization|Cookie)\s*:\s*[^\s\"']+"
               r"(?:\s+[^\s\"']+)?"),
    # JWT suelto en cualquier salida (login de laboratorio incluido).
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
               r"\.[A-Za-z0-9_-]{8,}"),
)


def redactar(texto: str) -> str:
    """Oculta secretos evidentes antes de persistir evidencia."""
    texto = str(texto)
    for patron in _PATRONES_SECRETO:
        texto = patron.sub("[REDACTADO]", texto)
    return texto


def redactar_argv(argv) -> list:
    """Copia del argv sin tokens: lo que se persiste/muestra."""
    if not isinstance(argv, (list, tuple)):
        return [redactar(str(argv))]
    return [redactar(str(a)) for a in argv]


def _hash_evento(previo: str, evento: dict) -> str:
    canonico = json.dumps(evento, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((previo + canonico).encode("utf-8")).hexdigest()


def _ultimo_hash(ruta: Path) -> str:
    if not ruta.exists():
        return _HASH_GENESIS
    ultimo = _HASH_GENESIS
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if linea:
            ultimo = json.loads(linea).get("hash", ultimo)
    return ultimo


def registrar(ruta: str | Path, tipo: str, detalle: str, datos: dict | None = None) -> dict:
    """Añade un evento encadenado al registro y devuelve el registro completo."""
    ruta = Path(ruta)
    with _lock_para(ruta):
        evento = {
            "fecha": datetime.now(timezone.utc).isoformat(),
            "tipo": tipo,
            "detalle": redactar(detalle),
            "datos": json.loads(redactar(json.dumps(
                datos or {}, ensure_ascii=False))),
        }
        previo = _ultimo_hash(ruta)
        registro = {**evento, "previo": previo,
                    "hash": _hash_evento(previo, evento)}
        ruta.parent.mkdir(parents=True, exist_ok=True)
        with ruta.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(registro, ensure_ascii=False) + "\n")
        return registro


def verificar(ruta: str | Path) -> tuple[bool, list[str]]:
    """Verifica la cadena completa. Devuelve (ok, errores)."""
    ruta = Path(ruta)
    with _lock_para(ruta):
        return _verificar(ruta)


def _verificar(ruta: Path) -> tuple[bool, list[str]]:
    if not ruta.exists():
        return False, [f"no existe el registro: {ruta}"]
    errores: list[str] = []
    previo = _HASH_GENESIS
    for numero, linea in enumerate(ruta.read_text(encoding="utf-8").splitlines(), start=1):
        linea = linea.strip()
        if not linea:
            continue
        try:
            registro = json.loads(linea)
        except json.JSONDecodeError:
            errores.append(f"línea {numero}: JSON no válido")
            continue
        if registro.get("previo") != previo:
            errores.append(f"línea {numero}: el hash previo no encadena con el anterior")
        evento = {k: registro.get(k) for k in ("fecha", "tipo", "detalle", "datos")}
        if registro.get("hash") != _hash_evento(registro.get("previo", ""), evento):
            errores.append(f"línea {numero}: hash no coincide (registro alterado)")
        previo = registro.get("hash", previo)
    return (not errores), errores


def contar_por_encargos(ruta: str | Path,
                        encargo_ids: set[int] | None = None) -> int:
    """Registros de evidencia de esos encargos (None = todos)."""
    ruta = Path(ruta)
    if not ruta.exists():
        return 0
    total = 0
    with _lock_para(ruta):
        for linea in ruta.read_text(encoding="utf-8").splitlines():
            if not linea.strip():
                continue
            try:
                registro = json.loads(linea)
            except json.JSONDecodeError:
                continue
            if encargo_ids is None or \
                    (registro.get("datos") or {}).get("encargo_id") \
                    in encargo_ids:
                total += 1
    return total


def filtrar_encargos(ruta: str | Path,
                     encargo_ids_excluir: set[int]) -> dict:
    """Quita registros de esos encargos y reencadena el resto.

    Debe llamarse solo tras un respaldo verificable del archivo
    original. Devuelve mapa hash_viejo -> hash_nuevo de los registros
    conservados para actualizar eventos.hash_evidencia en SQLite.
    Escritura atómica vía archivo temporal en el mismo directorio.
    """
    ruta = Path(ruta)
    if not ruta.exists():
        return {"conservados": 0, "eliminados": 0, "mapa_hashes": {}}
    with _lock_para(ruta):
        conservados = []
        eliminados = 0
        for linea in ruta.read_text(encoding="utf-8").splitlines():
            if not linea.strip():
                continue
            registro = json.loads(linea)
            if (registro.get("datos") or {}).get("encargo_id") \
                    in encargo_ids_excluir:
                eliminados += 1
            else:
                conservados.append(registro)
        previo = _HASH_GENESIS
        mapa: dict[str, str] = {}
        lineas = []
        for registro in conservados:
            evento = {k: registro.get(k)
                      for k in ("fecha", "tipo", "detalle", "datos")}
            nuevo = _hash_evento(previo, evento)
            if registro.get("hash"):
                mapa[registro["hash"]] = nuevo
            lineas.append(json.dumps(
                {**evento, "previo": previo, "hash": nuevo},
                ensure_ascii=False))
            previo = nuevo
        temporal = ruta.with_suffix(ruta.suffix + ".tmp")
        temporal.write_text(
            "".join(linea + "\n" for linea in lineas), encoding="utf-8")
        temporal.replace(ruta)
        ok, errores = _verificar(ruta)
        if not ok:
            raise OSError("evidencia reencadenada no verifica: "
                          + "; ".join(errores))
        return {"conservados": len(conservados),
                "eliminados": eliminados, "mapa_hashes": mapa}
