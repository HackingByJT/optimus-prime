"""Estado persistente del encargo en SQLite (Fase 2).

Un solo archivo SQLite guarda encargos, objetivos, tareas, hallazgos y
eventos. Es la memoria del orquestador: si el proceso se detiene, el
encargo se reanuda desde aquí sin perder plan ni resultados.

Sin dependencias externas: solo la biblioteca estándar.
"""

from __future__ import annotations

import functools
import json
import math
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .evidencia import redactar

ESTADOS_ENCARGO = ("creado", "en_curso", "detenido", "completado")
ESTADOS_TAREA = ("pendiente", "en_curso", "completada", "denegada", "fallida")
ESTADOS_HALLAZGO = ("abierto", "confirmado", "descartado", "corregido")
ESTADOS_APROBACION = ("pendiente", "aprobada", "denegada", "expirada",
                      "consumida")
SEVERIDADES = ("critica", "alta", "media", "baja", "informativa")
# Orden de severidad para ordenar informes: menor número, más grave.
ORDEN_SEVERIDAD = {nombre: i for i, nombre in enumerate(SEVERIDADES)}

_ESQUEMA = """
CREATE TABLE IF NOT EXISTS encargos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL,
    contrato_json TEXT NOT NULL,
    estado TEXT NOT NULL DEFAULT 'creado',
    detenido INTEGER NOT NULL DEFAULT 0,
    creado TEXT NOT NULL,
    actualizado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS objetivos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    tipo TEXT NOT NULL,
    valor TEXT NOT NULL,
    puertos_json TEXT NOT NULL DEFAULT '[]',
    servicios_json TEXT NOT NULL DEFAULT '{}',
    origen TEXT NOT NULL DEFAULT 'contrato',
    estado TEXT NOT NULL DEFAULT 'en_alcance',
    UNIQUE(encargo_id, valor)
);
CREATE TABLE IF NOT EXISTS tareas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    fase TEXT NOT NULL,
    especialista TEXT NOT NULL,
    titulo TEXT NOT NULL,
    descripcion TEXT NOT NULL DEFAULT '',
    host TEXT,
    puerto INTEGER,
    accion TEXT NOT NULL,
    estado TEXT NOT NULL DEFAULT 'pendiente',
    resultado_json TEXT,
    creado TEXT NOT NULL,
    actualizado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hallazgos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    tarea_id INTEGER REFERENCES tareas(id),
    titulo TEXT NOT NULL,
    severidad TEXT NOT NULL,
    cwe TEXT,
    host TEXT,
    puerto INTEGER,
    descripcion TEXT NOT NULL DEFAULT '',
    evidencia TEXT NOT NULL DEFAULT '',
    estado TEXT NOT NULL DEFAULT 'abierto',
    creado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS uso_llm (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    nivel TEXT NOT NULL,
    modelo TEXT NOT NULL,
    tokens_entrada INTEGER NOT NULL DEFAULT 0,
    tokens_cache INTEGER NOT NULL DEFAULT 0,
    tokens_salida INTEGER NOT NULL DEFAULT 0,
    costo_usd REAL NOT NULL DEFAULT 0,
    creado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS eventos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    tipo TEXT NOT NULL,
    detalle TEXT NOT NULL,
    datos_json TEXT NOT NULL DEFAULT '{}',
    hash_evidencia TEXT,
    creado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS aprobaciones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    host TEXT NOT NULL,
    accion TEXT NOT NULL,
    puerto INTEGER,
    descripcion TEXT NOT NULL DEFAULT '',
    estado TEXT NOT NULL DEFAULT 'pendiente',
    motivo TEXT NOT NULL DEFAULT '',
    creado TEXT NOT NULL,
    expira TEXT NOT NULL,
    resuelto TEXT
);
CREATE TABLE IF NOT EXISTS grafo_nodos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    tipo TEXT NOT NULL,
    clave TEXT NOT NULL,
    etiqueta TEXT NOT NULL,
    datos_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(encargo_id, tipo, clave)
);
CREATE TABLE IF NOT EXISTS grafo_aristas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    origen_id INTEGER NOT NULL REFERENCES grafo_nodos(id),
    destino_id INTEGER NOT NULL REFERENCES grafo_nodos(id),
    relacion TEXT NOT NULL,
    datos_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(encargo_id, origen_id, destino_id, relacion)
);
CREATE INDEX IF NOT EXISTS idx_hallazgos_encargo_sev
    ON hallazgos(encargo_id, severidad, id);
CREATE INDEX IF NOT EXISTS idx_eventos_encargo_id
    ON eventos(encargo_id, id);
CREATE INDEX IF NOT EXISTS idx_eventos_tipo_id
    ON eventos(tipo, id);
CREATE INDEX IF NOT EXISTS idx_uso_encargo ON uso_llm(encargo_id);
CREATE INDEX IF NOT EXISTS idx_grafo_nodos_encargo
    ON grafo_nodos(encargo_id, tipo, id);
CREATE INDEX IF NOT EXISTS idx_grafo_aristas_encargo
    ON grafo_aristas(encargo_id, id);
CREATE INDEX IF NOT EXISTS idx_aprobaciones_estado
    ON aprobaciones(estado, id);
CREATE INDEX IF NOT EXISTS idx_objetivos_encargo
    ON objetivos(encargo_id, id);
CREATE INDEX IF NOT EXISTS idx_tareas_encargo
    ON tareas(encargo_id, estado, id);
"""


def _ahora() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Encargo:
    id: int
    nombre: str
    contrato: dict
    estado: str
    detenido: bool
    creado: str
    actualizado: str
    presupuesto_usd: float | None = None


@dataclass
class ObjetivoRegistrado:
    id: int
    encargo_id: int
    tipo: str
    valor: str
    puertos: list[int]
    servicios: dict
    origen: str
    estado: str


@dataclass
class Tarea:
    id: int
    encargo_id: int
    fase: str
    especialista: str
    titulo: str
    descripcion: str
    host: str | None
    puerto: int | None
    accion: str
    estado: str
    resultado: dict | None


@dataclass
class Hallazgo:
    id: int
    encargo_id: int
    tarea_id: int | None
    titulo: str
    severidad: str
    cwe: str | None
    host: str | None
    puerto: int | None
    descripcion: str
    evidencia: str
    estado: str
    creado: str


@dataclass
class Aprobacion:
    """Acción dentro del contrato que espera decisión del operador (W2).

    Aprobar nunca amplía el alcance: la puerta se revalida al solicitar,
    al resolver y al consumir. Una aprobación es de un solo uso y expira.
    """

    id: int
    encargo_id: int
    host: str
    accion: str
    puerto: int | None
    descripcion: str
    estado: str
    motivo: str
    creado: str
    expira: str
    resuelto: str | None


@dataclass
class NodoGrafo:
    id: int
    encargo_id: int
    tipo: str
    clave: str
    etiqueta: str
    datos: dict


@dataclass
class AristaGrafo:
    id: int
    encargo_id: int
    origen_id: int
    destino_id: int
    relacion: str
    datos: dict


@dataclass
class Evento:
    id: int
    encargo_id: int
    tipo: str
    detalle: str
    datos: dict
    hash_evidencia: str | None
    creado: str


class Estado:
    """Acceso CRUD al estado SQLite del encargo.

    ``ruta`` puede ser un archivo o ``:memory:`` para pruebas.
    """

    def __init__(self, ruta: str | Path = "estado.db") -> None:
        self.ruta = str(ruta)
        if self.ruta != ":memory:":
            Path(self.ruta).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # El distribuidor usa esta misma conexión desde varios hilos:
        # check_same_thread=False lo permite y el RLock de abajo
        # serializa cada método público (ver __getattribute__).
        self._db = sqlite3.connect(
            self.ruta, check_same_thread=False, timeout=30.0)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.execute("PRAGMA busy_timeout = 30000")
        self._db.executescript(_ESQUEMA)
        # Migración Fase 3: tope de gasto por encargo en bases previas.
        columnas = {f["name"] for f in
                    self._db.execute("PRAGMA table_info(encargos)")}
        if "presupuesto_usd" not in columnas:
            self._db.execute(
                "ALTER TABLE encargos ADD COLUMN presupuesto_usd REAL")
        self._db.commit()

    def __getattribute__(self, nombre):
        # Fase 6.1: el distribuidor ejecuta en paralelo; el acceso a
        # SQLite se serializa con un lock reentrante por método público.
        atributo = super().__getattribute__(nombre)
        if nombre.startswith("_") or not callable(atributo):
            return atributo
        lock = super().__getattribute__("_lock")

        @functools.wraps(atributo)
        def envuelto(*args, **kwargs):
            with lock:
                return atributo(*args, **kwargs)

        return envuelto

    def cerrar(self) -> None:
        self._db.close()

    def __enter__(self) -> "Estado":
        return self

    def __exit__(self, *exc: object) -> None:
        self.cerrar()

    # -- encargos ---------------------------------------------------------

    def crear_encargo(self, nombre: str, contrato: dict) -> Encargo:
        ahora = _ahora()
        cur = self._db.execute(
            "INSERT INTO encargos (nombre, contrato_json, creado, actualizado)"
            " VALUES (?, ?, ?, ?)",
            (nombre, json.dumps(contrato, ensure_ascii=False), ahora, ahora),
        )
        self._db.commit()
        return self.obtener_encargo(cur.lastrowid)

    def obtener_encargo(self, encargo_id: int) -> Encargo:
        fila = self._db.execute(
            "SELECT * FROM encargos WHERE id = ?", (encargo_id,)
        ).fetchone()
        if fila is None:
            raise KeyError(f"encargo no existe: {encargo_id}")
        return Encargo(
            id=fila["id"], nombre=fila["nombre"],
            contrato=json.loads(fila["contrato_json"]), estado=fila["estado"],
            detenido=bool(fila["detenido"]), creado=fila["creado"],
            actualizado=fila["actualizado"],
            presupuesto_usd=fila["presupuesto_usd"],
        )

    def listar_encargos(self) -> list[Encargo]:
        filas = self._db.execute(
            "SELECT * FROM encargos ORDER BY id").fetchall()
        return [Encargo(
            id=f["id"], nombre=f["nombre"],
            contrato=json.loads(f["contrato_json"]), estado=f["estado"],
            detenido=bool(f["detenido"]), creado=f["creado"],
            actualizado=f["actualizado"],
            presupuesto_usd=f["presupuesto_usd"]) for f in filas]

    def actualizar_encargo(self, encargo_id: int, *, estado: str | None = None,
                           detenido: bool | None = None) -> Encargo:
        if estado is not None and estado not in ESTADOS_ENCARGO:
            raise ValueError(f"estado de encargo no válido: {estado}")
        actual = self.obtener_encargo(encargo_id)
        self._db.execute(
            "UPDATE encargos SET estado = ?, detenido = ?, actualizado = ?"
            " WHERE id = ?",
            (estado if estado is not None else actual.estado,
             int(detenido) if detenido is not None else int(actual.detenido),
             _ahora(), encargo_id),
        )
        self._db.commit()
        return self.obtener_encargo(encargo_id)

    # -- objetivos --------------------------------------------------------

    def registrar_objetivo(self, encargo_id: int, tipo: str, valor: str,
                           puertos: list[int] | None = None,
                           servicios: dict | None = None,
                           origen: str = "contrato",
                           estado: str = "en_alcance") -> ObjetivoRegistrado:
        """Inserta o actualiza un objetivo (único por encargo y valor)."""
        self._db.execute(
            "INSERT INTO objetivos"
            " (encargo_id, tipo, valor, puertos_json, servicios_json, origen, estado)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(encargo_id, valor) DO UPDATE SET"
            " puertos_json = excluded.puertos_json,"
            " servicios_json = excluded.servicios_json,"
            " estado = excluded.estado",
            (encargo_id, tipo, valor,
             json.dumps(sorted(set(puertos or []))),
             json.dumps(servicios or {}, ensure_ascii=False), origen, estado),
        )
        self._db.commit()
        fila = self._db.execute(
            "SELECT * FROM objetivos WHERE encargo_id = ? AND valor = ?",
            (encargo_id, valor),
        ).fetchone()
        return self._objetivo(fila)

    def listar_objetivos(self, encargo_id: int) -> list[ObjetivoRegistrado]:
        filas = self._db.execute(
            "SELECT * FROM objetivos WHERE encargo_id = ? ORDER BY id",
            (encargo_id,),
        ).fetchall()
        return [self._objetivo(f) for f in filas]

    @staticmethod
    def _objetivo(fila: sqlite3.Row) -> ObjetivoRegistrado:
        return ObjetivoRegistrado(
            id=fila["id"], encargo_id=fila["encargo_id"], tipo=fila["tipo"],
            valor=fila["valor"], puertos=json.loads(fila["puertos_json"]),
            servicios=json.loads(fila["servicios_json"]),
            origen=fila["origen"], estado=fila["estado"],
        )

    # -- tareas -----------------------------------------------------------

    def crear_tarea(self, encargo_id: int, fase: str, especialista: str,
                    titulo: str, accion: str, descripcion: str = "",
                    host: str | None = None,
                    puerto: int | None = None) -> Tarea:
        ahora = _ahora()
        cur = self._db.execute(
            "INSERT INTO tareas (encargo_id, fase, especialista, titulo,"
            " descripcion, host, puerto, accion, creado, actualizado)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (encargo_id, fase, especialista, redactar(titulo),
             redactar(descripcion), host,
             puerto, accion, ahora, ahora),
        )
        self._db.commit()
        return self.obtener_tarea(cur.lastrowid)

    def obtener_tarea(self, tarea_id: int) -> Tarea:
        fila = self._db.execute(
            "SELECT * FROM tareas WHERE id = ?", (tarea_id,)
        ).fetchone()
        if fila is None:
            raise KeyError(f"tarea no existe: {tarea_id}")
        return self._tarea(fila)

    def listar_tareas(self, encargo_id: int,
                      estado: str | None = None) -> list[Tarea]:
        if estado is None:
            filas = self._db.execute(
                "SELECT * FROM tareas WHERE encargo_id = ? ORDER BY id",
                (encargo_id,),
            ).fetchall()
        else:
            filas = self._db.execute(
                "SELECT * FROM tareas WHERE encargo_id = ? AND estado = ?"
                " ORDER BY id",
                (encargo_id, estado),
            ).fetchall()
        return [self._tarea(f) for f in filas]

    def actualizar_tarea(self, tarea_id: int, *, estado: str | None = None,
                         resultado: dict | None = None) -> Tarea:
        if estado is not None and estado not in ESTADOS_TAREA:
            raise ValueError(f"estado de tarea no válido: {estado}")
        actual = self.obtener_tarea(tarea_id)
        self._db.execute(
            "UPDATE tareas SET estado = ?, resultado_json = ?, actualizado = ?"
            " WHERE id = ?",
            (estado if estado is not None else actual.estado,
             redactar(json.dumps(resultado, ensure_ascii=False))
             if resultado is not None
             else (json.dumps(actual.resultado, ensure_ascii=False)
                   if actual.resultado is not None else None),
             _ahora(), tarea_id),
        )
        self._db.commit()
        return self.obtener_tarea(tarea_id)

    @staticmethod
    def _tarea(fila: sqlite3.Row) -> Tarea:
        return Tarea(
            id=fila["id"], encargo_id=fila["encargo_id"], fase=fila["fase"],
            especialista=fila["especialista"], titulo=fila["titulo"],
            descripcion=fila["descripcion"], host=fila["host"],
            puerto=fila["puerto"], accion=fila["accion"],
            estado=fila["estado"],
            resultado=(json.loads(fila["resultado_json"])
                       if fila["resultado_json"] else None),
        )

    # -- hallazgos --------------------------------------------------------

    def registrar_hallazgo(self, encargo_id: int, titulo: str, severidad: str,
                           descripcion: str = "", evidencia: str = "",
                           cwe: str | None = None, host: str | None = None,
                           puerto: int | None = None,
                           tarea_id: int | None = None,
                           estado: str = "abierto") -> Hallazgo:
        severidad = severidad.strip().lower()
        if severidad not in SEVERIDADES:
            raise ValueError(
                f"severidad no válida: {severidad} (válidas: {', '.join(SEVERIDADES)})"
            )
        if estado not in ESTADOS_HALLAZGO:
            raise ValueError(f"estado de hallazgo no válido: {estado}")
        cur = self._db.execute(
            "INSERT INTO hallazgos (encargo_id, tarea_id, titulo, severidad,"
            " cwe, host, puerto, descripcion, evidencia, estado, creado)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (encargo_id, tarea_id, redactar(titulo), severidad, cwe, host,
             puerto, redactar(descripcion), redactar(evidencia), estado,
             _ahora()),
        )
        self._db.commit()
        return self.obtener_hallazgo(cur.lastrowid)

    def obtener_hallazgo(self, hallazgo_id: int) -> Hallazgo:
        fila = self._db.execute(
            "SELECT * FROM hallazgos WHERE id = ?", (hallazgo_id,)
        ).fetchone()
        if fila is None:
            raise KeyError(f"hallazgo no existe: {hallazgo_id}")
        return self._hallazgo(fila)

    def listar_hallazgos(self, encargo_id: int) -> list[Hallazgo]:
        """Hallazgos ordenados de mayor a menor severidad."""
        filas = self._db.execute(
            "SELECT * FROM hallazgos WHERE encargo_id = ? ORDER BY id",
            (encargo_id,),
        ).fetchall()
        hallazgos = [self._hallazgo(f) for f in filas]
        return sorted(hallazgos,
                      key=lambda h: (ORDEN_SEVERIDAD[h.severidad], h.id))

    def actualizar_hallazgo(self, hallazgo_id: int, *,
                            estado: str) -> Hallazgo:
        if estado not in ESTADOS_HALLAZGO:
            raise ValueError(f"estado de hallazgo no válido: {estado}")
        self.obtener_hallazgo(hallazgo_id)
        self._db.execute(
            "UPDATE hallazgos SET estado = ? WHERE id = ?",
            (estado, hallazgo_id),
        )
        self._db.commit()
        return self.obtener_hallazgo(hallazgo_id)

    @staticmethod
    def _hallazgo(fila: sqlite3.Row) -> Hallazgo:
        return Hallazgo(
            id=fila["id"], encargo_id=fila["encargo_id"],
            tarea_id=fila["tarea_id"], titulo=fila["titulo"],
            severidad=fila["severidad"], cwe=fila["cwe"], host=fila["host"],
            puerto=fila["puerto"], descripcion=fila["descripcion"],
            evidencia=fila["evidencia"], estado=fila["estado"],
            creado=fila["creado"],
        )

    # -- aprobaciones del operador (Fase W2) ------------------------------

    def crear_aprobacion(self, encargo_id: int, host: str, accion: str,
                         puerto: int | None, descripcion: str,
                         expira: str, estado: str = "pendiente",
                         motivo: str = "") -> Aprobacion:
        if estado not in ESTADOS_APROBACION:
            raise ValueError(f"estado de aprobación no válido: {estado}")
        self.obtener_encargo(encargo_id)
        ahora = _ahora()
        cur = self._db.execute(
            "INSERT INTO aprobaciones (encargo_id, host, accion, puerto,"
            " descripcion, estado, motivo, creado, expira, resuelto)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (encargo_id, host, accion, puerto, redactar(descripcion),
             estado, redactar(motivo), ahora, expira,
             ahora if estado != "pendiente" else None))
        self._db.commit()
        return self.obtener_aprobacion(cur.lastrowid)

    def obtener_aprobacion(self, aprobacion_id: int) -> Aprobacion:
        fila = self._db.execute(
            "SELECT * FROM aprobaciones WHERE id = ?",
            (aprobacion_id,)).fetchone()
        if fila is None:
            raise KeyError(f"aprobación no existe: {aprobacion_id}")
        return self._aprobacion(fila)

    def listar_aprobaciones(
            self, encargo_id: int | None = None,
            estado: str | None = None) -> list[Aprobacion]:
        consulta = "SELECT * FROM aprobaciones"
        condiciones, valores = [], []
        if encargo_id is not None:
            condiciones.append("encargo_id = ?")
            valores.append(encargo_id)
        if estado is not None:
            condiciones.append("estado = ?")
            valores.append(estado)
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        consulta += " ORDER BY id DESC"
        filas = self._db.execute(consulta, valores).fetchall()
        return [self._aprobacion(f) for f in filas]

    def actualizar_aprobacion(self, aprobacion_id: int, *,
                              estado: str,
                              motivo: str = "") -> Aprobacion:
        if estado not in ESTADOS_APROBACION:
            raise ValueError(f"estado de aprobación no válido: {estado}")
        self.obtener_aprobacion(aprobacion_id)
        self._db.execute(
            "UPDATE aprobaciones SET estado = ?, motivo = ?,"
            " resuelto = ? WHERE id = ?",
            (estado, redactar(motivo), _ahora(), aprobacion_id))
        self._db.commit()
        return self.obtener_aprobacion(aprobacion_id)

    @staticmethod
    def _aprobacion(fila: sqlite3.Row) -> Aprobacion:
        return Aprobacion(
            id=fila["id"], encargo_id=fila["encargo_id"],
            host=fila["host"], accion=fila["accion"],
            puerto=fila["puerto"], descripcion=fila["descripcion"],
            estado=fila["estado"], motivo=fila["motivo"],
            creado=fila["creado"], expira=fila["expira"],
            resuelto=fila["resuelto"])

    # -- eventos ----------------------------------------------------------

    def registrar_evento(self, encargo_id: int, tipo: str, detalle: str,
                         datos: dict | None = None,
                         hash_evidencia: str | None = None) -> Evento:
        cur = self._db.execute(
            "INSERT INTO eventos (encargo_id, tipo, detalle, datos_json,"
            " hash_evidencia, creado) VALUES (?, ?, ?, ?, ?, ?)",
            (encargo_id, tipo, redactar(detalle),
             redactar(json.dumps(datos or {}, ensure_ascii=False)),
             hash_evidencia,
             _ahora()),
        )
        self._db.commit()
        fila = self._db.execute(
            "SELECT * FROM eventos WHERE id = ?", (cur.lastrowid,)
        ).fetchone()
        return Evento(
            id=fila["id"], encargo_id=fila["encargo_id"], tipo=fila["tipo"],
            detalle=fila["detalle"], datos=json.loads(fila["datos_json"]),
            hash_evidencia=fila["hash_evidencia"], creado=fila["creado"],
        )

    def listar_eventos(self, encargo_id: int,
                       tipo: str | None = None) -> list[Evento]:
        if tipo is None:
            filas = self._db.execute(
                "SELECT * FROM eventos WHERE encargo_id = ? ORDER BY id",
                (encargo_id,),
            ).fetchall()
        else:
            filas = self._db.execute(
                "SELECT * FROM eventos WHERE encargo_id = ? AND tipo = ?"
                " ORDER BY id",
                (encargo_id, tipo),
            ).fetchall()
        return [
            Evento(id=f["id"], encargo_id=f["encargo_id"], tipo=f["tipo"],
                   detalle=f["detalle"], datos=json.loads(f["datos_json"]),
                   hash_evidencia=f["hash_evidencia"], creado=f["creado"])
            for f in filas
        ]

    # -- presupuesto y uso LLM (Fase 3) -----------------------------------

    def fijar_presupuesto(self, encargo_id: int,
                          tope_usd: float | None) -> Encargo:
        if tope_usd is not None and (not math.isfinite(tope_usd)
                                     or tope_usd <= 0
                                     or tope_usd > 1_000_000):
            raise ValueError(
                "el tope de gasto debe ser finito, mayor que cero "
                "y no mayor que US$1,000,000")
        self.obtener_encargo(encargo_id)
        self._db.execute(
            "UPDATE encargos SET presupuesto_usd = ?, actualizado = ?"
            " WHERE id = ?", (tope_usd, _ahora(), encargo_id))
        self._db.commit()
        return self.obtener_encargo(encargo_id)

    def registrar_uso_llm(self, encargo_id: int, nivel: str, modelo: str,
                          tokens_entrada: int, tokens_cache: int,
                          tokens_salida: int, costo_usd: float) -> None:
        self._db.execute(
            "INSERT INTO uso_llm (encargo_id, nivel, modelo,"
            " tokens_entrada, tokens_cache, tokens_salida, costo_usd, creado)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (encargo_id, nivel, modelo, tokens_entrada, tokens_cache,
             tokens_salida, costo_usd, _ahora()))
        self._db.commit()

    def uso_llm(self, encargo_id: int) -> dict:
        fila = self._db.execute(
            "SELECT COUNT(*) AS llamadas,"
            " COALESCE(SUM(tokens_entrada),0) AS entrada,"
            " COALESCE(SUM(tokens_cache),0) AS cache,"
            " COALESCE(SUM(tokens_salida),0) AS salida,"
            " COALESCE(SUM(costo_usd),0) AS costo"
            " FROM uso_llm WHERE encargo_id = ?", (encargo_id,)).fetchone()
        return {"llamadas": fila["llamadas"],
                "tokens_entrada": fila["entrada"],
                "tokens_cache": fila["cache"],
                "tokens_salida": fila["salida"],
                "gastado_usd": round(fila["costo"], 6)}

    def uso_llm_por_nivel(self) -> list[dict]:
        """Uso acumulado de modelos en todos los encargos (Fase 9)."""
        filas = self._db.execute(
            "SELECT nivel, modelo, COUNT(*) AS llamadas,"
            " COALESCE(SUM(tokens_entrada),0) AS entrada,"
            " COALESCE(SUM(tokens_cache),0) AS cache,"
            " COALESCE(SUM(tokens_salida),0) AS salida,"
            " COALESCE(SUM(costo_usd),0) AS costo"
            " FROM uso_llm GROUP BY nivel, modelo"
            " ORDER BY nivel, modelo").fetchall()
        return [{"nivel": f["nivel"], "modelo": f["modelo"],
                 "llamadas": f["llamadas"],
                 "tokens_entrada": f["entrada"],
                 "tokens_cache": f["cache"],
                 "tokens_salida": f["salida"],
                 "gastado_usd": round(f["costo"], 6)} for f in filas]

    # -- grafo de activos (Fase 8, SQLite sin Neo4j) -----------------------

    def registrar_nodo_grafo(self, encargo_id: int, tipo: str,
                             clave: str, etiqueta: str,
                             datos: dict | None = None) -> NodoGrafo:
        """Inserta o actualiza un nodo (único por encargo/tipo/clave)."""
        self._db.execute(
            "INSERT INTO grafo_nodos"
            " (encargo_id, tipo, clave, etiqueta, datos_json)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(encargo_id, tipo, clave) DO UPDATE SET"
            " etiqueta = excluded.etiqueta,"
            " datos_json = excluded.datos_json",
            (encargo_id, tipo, clave, etiqueta,
             json.dumps(datos or {}, ensure_ascii=False)))
        self._db.commit()
        fila = self._db.execute(
            "SELECT * FROM grafo_nodos WHERE encargo_id = ?"
            " AND tipo = ? AND clave = ?",
            (encargo_id, tipo, clave)).fetchone()
        return NodoGrafo(
            id=fila["id"], encargo_id=fila["encargo_id"],
            tipo=fila["tipo"], clave=fila["clave"],
            etiqueta=fila["etiqueta"],
            datos=json.loads(fila["datos_json"]))

    def registrar_arista_grafo(self, encargo_id: int, origen_id: int,
                               destino_id: int, relacion: str,
                               datos: dict | None = None) -> AristaGrafo:
        self._db.execute(
            "INSERT INTO grafo_aristas"
            " (encargo_id, origen_id, destino_id, relacion, datos_json)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(encargo_id, origen_id, destino_id, relacion)"
            " DO UPDATE SET datos_json = excluded.datos_json",
            (encargo_id, origen_id, destino_id, relacion,
             json.dumps(datos or {}, ensure_ascii=False)))
        self._db.commit()
        fila = self._db.execute(
            "SELECT * FROM grafo_aristas WHERE encargo_id = ?"
            " AND origen_id = ? AND destino_id = ? AND relacion = ?",
            (encargo_id, origen_id, destino_id, relacion)).fetchone()
        return AristaGrafo(
            id=fila["id"], encargo_id=fila["encargo_id"],
            origen_id=fila["origen_id"], destino_id=fila["destino_id"],
            relacion=fila["relacion"],
            datos=json.loads(fila["datos_json"]))

    def listar_nodos_grafo(self, encargo_id: int) -> list[NodoGrafo]:
        filas = self._db.execute(
            "SELECT * FROM grafo_nodos WHERE encargo_id = ? ORDER BY id",
            (encargo_id,)).fetchall()
        return [NodoGrafo(
            id=f["id"], encargo_id=f["encargo_id"], tipo=f["tipo"],
            clave=f["clave"], etiqueta=f["etiqueta"],
            datos=json.loads(f["datos_json"])) for f in filas]

    def listar_aristas_grafo(self, encargo_id: int) -> list[AristaGrafo]:
        filas = self._db.execute(
            "SELECT * FROM grafo_aristas WHERE encargo_id = ?"
            " ORDER BY id", (encargo_id,)).fetchall()
        return [AristaGrafo(
            id=f["id"], encargo_id=f["encargo_id"],
            origen_id=f["origen_id"], destino_id=f["destino_id"],
            relacion=f["relacion"],
            datos=json.loads(f["datos_json"])) for f in filas]

    # -- agregados web (W2.1: sin N+1 ni cargar tablas enteras) ----------

    def huella_web(self) -> tuple:
        """Huella barata para invalidar cachés del panel.

        Solo conteos/máximos/actualizaciones indexados; cualquier alta,
        cambio de estado o sincronización de grafo la mueve. No incluye
        texto de hallazgos/eventos.
        """
        fila = self._db.execute(
            "SELECT"
            " (SELECT COUNT(*) FROM encargos),"
            " (SELECT COALESCE(MAX(id),0) FROM encargos),"
            " (SELECT COALESCE(MAX(actualizado),'') FROM encargos),"
            " (SELECT COUNT(*) FROM hallazgos),"
            " (SELECT COALESCE(MAX(id),0) FROM hallazgos),"
            " (SELECT COUNT(*) FROM eventos),"
            " (SELECT COALESCE(MAX(id),0) FROM eventos),"
            " (SELECT COUNT(*) FROM uso_llm),"
            " (SELECT COALESCE(MAX(id),0) FROM uso_llm),"
            " (SELECT COUNT(*) FROM grafo_nodos),"
            " (SELECT COALESCE(MAX(id),0) FROM grafo_nodos),"
            " (SELECT COUNT(*) FROM grafo_aristas),"
            " (SELECT COALESCE(MAX(id),0) FROM grafo_aristas),"
            " (SELECT COUNT(*) FROM aprobaciones),"
            " (SELECT COALESCE(MAX(id),0) FROM aprobaciones),"
            " (SELECT COUNT(*) FROM aprobaciones"
            "  WHERE estado='pendiente'),"
            " (SELECT COUNT(*) FROM tareas),"
            " (SELECT COALESCE(MAX(actualizado),'') FROM tareas),"
            " (SELECT COUNT(*) FROM objetivos)").fetchone()
        return tuple(fila)

    def conteos_hallazgos(self, encargo_id: int | None = None) -> dict:
        """Total y conteo por severidad en una consulta."""
        if encargo_id is None:
            filas = self._db.execute(
                "SELECT severidad, COUNT(*) AS n FROM hallazgos"
                " GROUP BY severidad").fetchall()
        else:
            filas = self._db.execute(
                "SELECT severidad, COUNT(*) AS n FROM hallazgos"
                " WHERE encargo_id = ? GROUP BY severidad",
                (encargo_id,)).fetchall()
        por = {s: 0 for s in SEVERIDADES}
        for f in filas:
            if f["severidad"] in por:
                por[f["severidad"]] = f["n"]
        return {"total": sum(por.values()), "por_severidad": por}

    def hallazgos_con_encargo(self, *, limite: int | None = None,
                              encargo_id: int | None = None,
                              severidad: str | None = None,
                              texto: str = "",
                              clase: str | None = None,
                              host_contiene: str = "",
                              orden: str = "severidad",
                              desplazamiento: int = 0) -> list[dict]:
        """Hallazgos + nombre de encargo en un JOIN acotado.

        ``clase`` se resuelve en la capa web (depende del título), por
        eso aquí solo se filtra por columnas reales. El orden por
        severidad se hace en SQL, no cargando todo en Python.
        """
        condiciones, valores = [], []
        if encargo_id is not None:
            condiciones.append("h.encargo_id = ?")
            valores.append(encargo_id)
        if severidad:
            condiciones.append("h.severidad = ?")
            valores.append(severidad)
        if texto:
            condiciones.append(
                "(LOWER(h.titulo) LIKE ? OR LOWER(COALESCE(h.cwe,''))"
                " LIKE ? OR LOWER(COALESCE(h.host,'')) LIKE ?)")
            patron = f"%{texto.lower()}%"
            valores.extend([patron, patron, patron])
        if host_contiene:
            condiciones.append("LOWER(COALESCE(h.host,'')) LIKE ?")
            valores.append(f"%{host_contiene.lower()}%")
        orden_sql = {
            "severidad": (
                "CASE h.severidad WHEN 'critica' THEN 0 WHEN 'alta' THEN 1"
                " WHEN 'media' THEN 2 WHEN 'baja' THEN 3 ELSE 4 END, h.id"),
            "recientes": "h.id DESC",
            "titulo": "LOWER(h.titulo), h.id",
            "encargo": "h.encargo_id DESC, h.id",
        }.get(orden, "h.id")
        consulta = (
            "SELECT h.*, e.nombre AS encargo_nombre FROM hallazgos h"
            " JOIN encargos e ON e.id = h.encargo_id")
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        consulta += f" ORDER BY {orden_sql}"
        if limite is not None:
            consulta += " LIMIT ? OFFSET ?"
            valores.extend([max(1, int(limite)),
                            max(0, int(desplazamiento))])
        filas = self._db.execute(consulta, valores).fetchall()
        return [{"hallazgo": self._hallazgo(f),
                 "encargo_id": f["encargo_id"],
                 "encargo_nombre": f["encargo_nombre"]} for f in filas]

    def conteos_hallazgos_filtrados(
            self, *, encargo_id: int | None = None,
            severidad: str | None = None, texto: str = "") -> dict:
        condiciones, valores = [], []
        if encargo_id is not None:
            condiciones.append("encargo_id = ?")
            valores.append(encargo_id)
        if severidad:
            condiciones.append("severidad = ?")
            valores.append(severidad)
        if texto:
            condiciones.append(
                "(LOWER(titulo) LIKE ? OR LOWER(COALESCE(cwe,'')) LIKE ?"
                " OR LOWER(COALESCE(host,'')) LIKE ?)")
            patron = f"%{texto.lower()}%"
            valores.extend([patron, patron, patron])
        consulta = ("SELECT severidad, COUNT(*) AS n FROM hallazgos")
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        consulta += " GROUP BY severidad"
        por = {sev: 0 for sev in SEVERIDADES}
        for f in self._db.execute(consulta, valores):
            if f["severidad"] in por:
                por[f["severidad"]] = f["n"]
        return {"total": sum(por.values()), "por_severidad": por}

    def eventos_recientes(self, limite: int = 60,
                          encargo_id: int | None = None,
                          tipo: str | None = None,
                          tipos: tuple[str, ...] | None = None) -> list[dict]:
        """Eventos recientes con LIMIT en SQL (antes: todos + recorte)."""
        condiciones, valores = [], []
        if encargo_id is not None:
            condiciones.append("ev.encargo_id = ?")
            valores.append(encargo_id)
        if tipo:
            condiciones.append("ev.tipo = ?")
            valores.append(tipo)
        if tipos:
            condiciones.append(
                "ev.tipo IN (%s)" % ",".join("?" * len(tipos)))
            valores.extend(tipos)
        consulta = (
            "SELECT ev.*, e.nombre AS encargo_nombre FROM eventos ev"
            " JOIN encargos e ON e.id = ev.encargo_id")
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        consulta += " ORDER BY ev.id DESC LIMIT ?"
        valores.append(max(1, int(limite)))
        filas = self._db.execute(consulta, valores).fetchall()
        return [{"evento": Evento(
                    id=f["id"], encargo_id=f["encargo_id"],
                    tipo=f["tipo"], detalle=f["detalle"],
                    datos=json.loads(f["datos_json"]),
                    hash_evidencia=f["hash_evidencia"],
                    creado=f["creado"]),
                 "encargo_id": f["encargo_id"],
                 "encargo_nombre": f["encargo_nombre"]} for f in filas]

    def eventos_desde_id(self, desde: int,
                         encargo_id: int | None = None,
                         limite: int = 200) -> list[Evento]:
        """Cursor SSE: solo eventos nuevos, nunca la tabla entera."""
        if encargo_id is None:
            filas = self._db.execute(
                "SELECT * FROM eventos WHERE id > ? ORDER BY id LIMIT ?",
                (desde, max(1, int(limite)))).fetchall()
        else:
            filas = self._db.execute(
                "SELECT * FROM eventos WHERE encargo_id = ? AND id > ?"
                " ORDER BY id LIMIT ?",
                (encargo_id, desde, max(1, int(limite)))).fetchall()
        return [Evento(id=f["id"], encargo_id=f["encargo_id"],
                       tipo=f["tipo"], detalle=f["detalle"],
                       datos=json.loads(f["datos_json"]),
                       hash_evidencia=f["hash_evidencia"],
                       creado=f["creado"]) for f in filas]

    def actividad_por_dia(self, dias: int = 14) -> list[tuple[str, int]]:
        """Eventos por día UTC agregados en SQL, ventana acotada."""
        filas = self._db.execute(
            "SELECT substr(creado,1,10) AS dia, COUNT(*) AS n"
            " FROM eventos GROUP BY dia ORDER BY dia DESC LIMIT ?",
            (max(1, int(dias)),)).fetchall()
        return [(f["dia"], f["n"]) for f in reversed(filas)]

    def uso_llm_por_encargo(self) -> dict[int, dict]:
        filas = self._db.execute(
            "SELECT encargo_id, COUNT(*) AS llamadas,"
            " COALESCE(SUM(tokens_entrada),0) AS entrada,"
            " COALESCE(SUM(tokens_cache),0) AS cache,"
            " COALESCE(SUM(tokens_salida),0) AS salida,"
            " COALESCE(SUM(costo_usd),0) AS costo"
            " FROM uso_llm GROUP BY encargo_id").fetchall()
        return {f["encargo_id"]: {
            "llamadas": f["llamadas"], "tokens_entrada": f["entrada"],
            "tokens_cache": f["cache"], "tokens_salida": f["salida"],
            "gastado_usd": round(f["costo"], 6)} for f in filas}

    def conteos_por_encargo(self) -> dict[int, dict]:
        """Hallazgos/eventos/denegaciones/nodos por encargo, 4 consultas."""
        salida: dict[int, dict] = {}
        consultas = (
            ("hallazgos", "SELECT encargo_id, COUNT(*) n FROM hallazgos"
                          " GROUP BY encargo_id"),
            ("eventos", "SELECT encargo_id, COUNT(*) n FROM eventos"
                        " GROUP BY encargo_id"),
            ("denegaciones",
             "SELECT encargo_id, COUNT(*) n FROM eventos"
             " WHERE tipo='denegacion' GROUP BY encargo_id"),
            ("nodos", "SELECT encargo_id, COUNT(*) n FROM grafo_nodos"
                      " GROUP BY encargo_id"),
            ("aristas", "SELECT encargo_id, COUNT(*) n FROM grafo_aristas"
                        " GROUP BY encargo_id"),
            ("objetivos", "SELECT encargo_id, COUNT(*) n FROM objetivos"
                          " GROUP BY encargo_id"),
        )
        for clave, consulta in consultas:
            for f in self._db.execute(consulta):
                salida.setdefault(f["encargo_id"], {})[clave] = f["n"]
        return salida

    def severidades_por_encargo(self) -> dict[int, dict]:
        salida: dict[int, dict] = {}
        for f in self._db.execute(
                "SELECT encargo_id, severidad, COUNT(*) AS n"
                " FROM hallazgos GROUP BY encargo_id, severidad"):
            por = salida.setdefault(
                f["encargo_id"], {s: 0 for s in SEVERIDADES})
            if f["severidad"] in por:
                por[f["severidad"]] = f["n"]
        return salida

    def nodos_por_tipo(self, encargo_id: int | None = None) -> dict:
        if encargo_id is None:
            filas = self._db.execute(
                "SELECT tipo, COUNT(*) AS n FROM grafo_nodos"
                " GROUP BY tipo").fetchall()
        else:
            filas = self._db.execute(
                "SELECT tipo, COUNT(*) AS n FROM grafo_nodos"
                " WHERE encargo_id = ? GROUP BY tipo",
                (encargo_id,)).fetchall()
        return {f["tipo"]: f["n"] for f in filas}

    def totales_grafo(self) -> dict:
        fila = self._db.execute(
            "SELECT (SELECT COUNT(*) FROM grafo_nodos),"
            " (SELECT COUNT(*) FROM grafo_aristas)").fetchone()
        return {"nodos": fila[0], "aristas": fila[1]}

    def objetivos_wifi(self) -> list[dict]:
        filas = self._db.execute(
            "SELECT o.*, e.nombre AS encargo_nombre FROM objetivos o"
            " JOIN encargos e ON e.id = o.encargo_id"
            " WHERE o.tipo = 'wifi' ORDER BY o.encargo_id, o.id").fetchall()
        return [{"encargo_id": f["encargo_id"],
                 "encargo_nombre": f["encargo_nombre"],
                 "valor": f["valor"], "estado": f["estado"],
                 "servicios": json.loads(f["servicios_json"] or "{}")}
                for f in filas]

    def buscar_hallazgos(self, texto: str, limite: int = 12) -> list[dict]:
        return self.hallazgos_con_encargo(
            texto=texto, limite=limite, orden="recientes")

    def buscar_endpoints(self, texto: str,
                         limite: int = 12) -> list[dict]:
        filas = self._db.execute(
            "SELECT encargo_id, etiqueta FROM grafo_nodos"
            " WHERE tipo='endpoint' AND LOWER(etiqueta) LIKE ?"
            " ORDER BY encargo_id DESC, id LIMIT ?",
            (f"%{texto.lower()}%", max(1, int(limite)))).fetchall()
        return [{"encargo_id": f["encargo_id"],
                 "etiqueta": f["etiqueta"]} for f in filas]

    # -- resumen ----------------------------------------------------------

    def resumen(self, encargo_id: int) -> dict:
        """Conteos por estado para CLI e informe."""
        encargo = self.obtener_encargo(encargo_id)
        tareas = self.listar_tareas(encargo_id)
        hallazgos = self.listar_hallazgos(encargo_id)
        return {
            "encargo": encargo.nombre,
            "estado": encargo.estado,
            "detenido": encargo.detenido,
            "objetivos": len(self.listar_objetivos(encargo_id)),
            "tareas": {e: sum(1 for t in tareas if t.estado == e)
                       for e in ESTADOS_TAREA},
            "hallazgos": {s: sum(1 for h in hallazgos if h.severidad == s)
                          for s in SEVERIDADES},
            "eventos": len(self.listar_eventos(encargo_id)),
            "denegaciones": len(self.listar_eventos(encargo_id, "denegacion")),
        }
