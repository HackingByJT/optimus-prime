"""Estado persistente del encargo en SQLite (Fase 2).

Un solo archivo SQLite guarda encargos, objetivos, tareas, hallazgos y
eventos. Es la memoria del orquestador: si el proceso se detiene, el
encargo se reanuda desde aquí sin perder plan ni resultados.

Sin dependencias externas: solo la biblioteca estándar.
"""

from __future__ import annotations

import functools
import hashlib
import json
import math
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import cvss as _cvss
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
CREATE TABLE IF NOT EXISTS empresas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL UNIQUE COLLATE NOCASE,
    archivada INTEGER NOT NULL DEFAULT 0,
    creado TEXT NOT NULL,
    actualizado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS encargos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    empresa_id INTEGER REFERENCES empresas(id),
    nombre TEXT NOT NULL,
    contrato_json TEXT NOT NULL,
    estado TEXT NOT NULL DEFAULT 'creado',
    detenido INTEGER NOT NULL DEFAULT 0,
    creado TEXT NOT NULL,
    actualizado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS plantillas_encargo (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    empresa_id INTEGER NOT NULL REFERENCES empresas(id),
    nombre TEXT NOT NULL,
    descripcion TEXT NOT NULL DEFAULT '',
    contrato_json TEXT NOT NULL,
    presupuesto_usd REAL,
    concurrencia INTEGER NOT NULL DEFAULT 2,
    iteraciones INTEGER NOT NULL DEFAULT 3,
    modelo TEXT NOT NULL DEFAULT 'eco',
    configuracion_json TEXT NOT NULL DEFAULT '{}',
    creado TEXT NOT NULL,
    actualizado TEXT NOT NULL,
    UNIQUE(empresa_id, nombre COLLATE NOCASE)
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
    cvss_vector TEXT,
    cvss_base REAL,
    verificado INTEGER NOT NULL DEFAULT 0,
    metodo_verificacion TEXT,
    detalle_verificacion TEXT,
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
CREATE TABLE IF NOT EXISTS intercambios_http (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    tarea_id INTEGER,
    hallazgo_id INTEGER REFERENCES hallazgos(id),
    herramienta TEXT NOT NULL,
    metodo TEXT NOT NULL DEFAULT 'GET',
    url TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    puerto INTEGER,
    esquema TEXT NOT NULL DEFAULT 'http',
    req_cabeceras TEXT NOT NULL DEFAULT '',
    req_cuerpo TEXT NOT NULL DEFAULT '',
    estado_codigo INTEGER,
    resp_cabeceras TEXT NOT NULL DEFAULT '',
    resp_cuerpo TEXT NOT NULL DEFAULT '',
    duracion_ms INTEGER,
    tam_bytes INTEGER,
    simulado INTEGER NOT NULL DEFAULT 0,
    hash_evidencia TEXT,
    creado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ajustes_empresa (
    empresa_id INTEGER NOT NULL REFERENCES empresas(id),
    clave TEXT NOT NULL,
    valor_json TEXT NOT NULL DEFAULT 'null',
    actualizado TEXT NOT NULL,
    UNIQUE(empresa_id, clave)
);
CREATE TABLE IF NOT EXISTS programaciones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    empresa_id INTEGER NOT NULL REFERENCES empresas(id),
    encargo_id INTEGER NOT NULL REFERENCES encargos(id),
    cadencia TEXT NOT NULL,
    intervalo_horas INTEGER NOT NULL DEFAULT 24,
    activa INTEGER NOT NULL DEFAULT 1,
    simulacion INTEGER NOT NULL DEFAULT 0,
    proxima TEXT NOT NULL,
    ultima TEXT,
    creado TEXT NOT NULL,
    actualizado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alertas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    empresa_id INTEGER NOT NULL REFERENCES empresas(id),
    encargo_id INTEGER REFERENCES encargos(id),
    tipo TEXT NOT NULL,
    severidad TEXT NOT NULL DEFAULT 'informativa',
    titulo TEXT NOT NULL,
    detalle TEXT NOT NULL DEFAULT '',
    datos_json TEXT NOT NULL DEFAULT '{}',
    clave TEXT,
    leida INTEGER NOT NULL DEFAULT 0,
    entregada TEXT,
    creado TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_programaciones_empresa
    ON programaciones(empresa_id, id);
CREATE INDEX IF NOT EXISTS idx_alertas_empresa
    ON alertas(empresa_id, leida, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alertas_clave
    ON alertas(empresa_id, clave) WHERE clave IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_hallazgos_encargo_sev
    ON hallazgos(encargo_id, severidad, id);
CREATE INDEX IF NOT EXISTS idx_intercambios_encargo
    ON intercambios_http(encargo_id, id);
CREATE INDEX IF NOT EXISTS idx_intercambios_hallazgo
    ON intercambios_http(hallazgo_id);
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
class Empresa:
    id: int
    nombre: str
    archivada: bool
    creado: str
    actualizado: str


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
    empresa_id: int = 1
    descripcion: str = ''
    configuracion: dict = None


@dataclass
class PlantillaEncargo:
    id: int
    empresa_id: int
    nombre: str
    descripcion: str
    contrato: dict
    presupuesto_usd: float | None
    concurrencia: int
    iteraciones: int
    modelo: str
    creado: str
    actualizado: str
    configuracion: dict = None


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
    cvss_vector: str | None = None
    cvss_base: float | None = None
    verificado: bool = False
    metodo_verificacion: str | None = None
    detalle_verificacion: str | None = None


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


@dataclass
class IntercambioHTTP:
    """Intercambio petición/respuesta HTTP como evidencia (W11).

    Cabeceras y cuerpos quedan redactados y acotados antes de
    persistir; nunca guarda Authorization, Cookie, tokens ni claves en
    claro. ``simulado`` marca lo que no generó tráfico real.
    """

    id: int
    encargo_id: int
    tarea_id: int | None
    hallazgo_id: int | None
    herramienta: str
    metodo: str
    url: str
    host: str
    puerto: int | None
    esquema: str
    req_cabeceras: str
    req_cuerpo: str
    estado_codigo: int | None
    resp_cabeceras: str
    resp_cuerpo: str
    duracion_ms: int | None
    tam_bytes: int | None
    simulado: bool
    hash_evidencia: str | None
    creado: str


@dataclass
class Programacion:
    """Programación de corrida recurrente de un encargo (W25).

    La corrida programada respeta el mismo contrato y tope de gasto del
    encargo; la frontera sigue siendo la puerta. ``cadencia`` es
    ``diaria``/``semanal``/``horas`` y ``intervalo_horas`` fija el paso.
    """

    id: int
    empresa_id: int
    encargo_id: int
    cadencia: str
    intervalo_horas: int
    activa: bool
    simulacion: bool
    proxima: str
    ultima: str | None
    creado: str
    actualizado: str


@dataclass
class Alerta:
    """Aviso para el operador (W25): hallazgo nuevo o umbral de gasto.

    Se guarda en una bandeja por empresa y, opcionalmente, se entrega a
    un webhook configurado. ``clave`` evita duplicados del mismo aviso.
    """

    id: int
    empresa_id: int
    encargo_id: int | None
    tipo: str
    severidad: str
    titulo: str
    detalle: str
    datos: dict
    clave: str | None
    leida: bool
    entregada: str | None
    creado: str


# W11: retención acotada para no inflar la base. Topes por encargo y por
# cuerpo (bytes). Se pueden ajustar sin tocar el esquema.
MAX_INTERCAMBIOS_POR_ENCARGO = 500
MAX_BYTES_CUERPO_INTERCAMBIO = 8192

# W25: cadencias admitidas y topes de gasto que disparan aviso.
CADENCIAS = ("diaria", "semanal", "horas")
UMBRALES_GASTO = (0.80, 0.95)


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
        if "descripcion" not in columnas:
            self._db.execute(
                "ALTER TABLE encargos ADD COLUMN descripcion"
                " TEXT NOT NULL DEFAULT ''")
        if "configuracion_json" not in columnas:
            self._db.execute(
                "ALTER TABLE encargos ADD COLUMN configuracion_json"
                " TEXT NOT NULL DEFAULT '{}'")
        # Idea W14: CVSS v3.1 por hallazgo en bases previas.
        columnas_h = {f["name"] for f in self._db.execute(
            "PRAGMA table_info(hallazgos)")}
        if "cvss_vector" not in columnas_h:
            self._db.execute(
                "ALTER TABLE hallazgos ADD COLUMN cvss_vector TEXT")
        if "cvss_base" not in columnas_h:
            self._db.execute(
                "ALTER TABLE hallazgos ADD COLUMN cvss_base REAL")
        # Idea W15: verificación con oráculos no-LLM (insignia VERIFICADO).
        if "verificado" not in columnas_h:
            self._db.execute(
                "ALTER TABLE hallazgos ADD COLUMN verificado INTEGER"
                " NOT NULL DEFAULT 0")
        if "metodo_verificacion" not in columnas_h:
            self._db.execute(
                "ALTER TABLE hallazgos ADD COLUMN metodo_verificacion TEXT")
        if "detalle_verificacion" not in columnas_h:
            self._db.execute(
                "ALTER TABLE hallazgos ADD COLUMN detalle_verificacion TEXT")
        columnas_p = {f["name"] for f in self._db.execute(
            "PRAGMA table_info(plantillas_encargo)")}
        if "configuracion_json" not in columnas_p:
            self._db.execute(
                "ALTER TABLE plantillas_encargo ADD COLUMN"
                " configuracion_json TEXT NOT NULL DEFAULT '{}'")
        if "empresa_id" not in columnas:
            self._db.execute(
                "ALTER TABLE encargos ADD COLUMN empresa_id INTEGER"
                " REFERENCES empresas(id)")
        ahora = _ahora()
        self._db.execute(
            "INSERT OR IGNORE INTO empresas"
            " (id, nombre, archivada, creado, actualizado)"
            " VALUES (1, 'Laboratorio', 0, ?, ?)", (ahora, ahora))
        # W4: todo lo previo a empresas pertenece a Laboratorio.
        self._db.execute(
            "UPDATE encargos SET empresa_id = 1 WHERE empresa_id IS NULL"
            " OR empresa_id NOT IN (SELECT id FROM empresas)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_encargos_empresa"
            " ON encargos(empresa_id, id)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_plantillas_empresa"
            " ON plantillas_encargo(empresa_id, id)")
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

    def crear_encargo(self, nombre: str, contrato: dict,
                      empresa_id: int | None = None,
                      descripcion: str = "",
                      configuracion: dict | None = None) -> Encargo:
        empresa = self.obtener_empresa(
            empresa_id if empresa_id is not None
            else self.empresa_activa_defecto().id)
        if empresa.archivada:
            raise ValueError("la empresa está archivada")
        ahora = _ahora()
        cur = self._db.execute(
            "INSERT INTO encargos"
            " (empresa_id, nombre, descripcion, contrato_json,"
            " configuracion_json, creado, actualizado)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (empresa.id, nombre, str(descripcion or "")[:4000],
             json.dumps(contrato, ensure_ascii=False),
             json.dumps(configuracion or {}, ensure_ascii=False),
             ahora, ahora),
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
            empresa_id=fila["empresa_id"] or 1,
            descripcion=fila["descripcion"] or "",
            configuracion=json.loads(fila["configuracion_json"] or "{}"),
        )

    def listar_encargos(
            self, empresa_id: int | None = None) -> list[Encargo]:
        if empresa_id is None:
            filas = self._db.execute(
                "SELECT * FROM encargos ORDER BY id").fetchall()
        else:
            filas = self._db.execute(
                "SELECT * FROM encargos WHERE empresa_id = ? ORDER BY id",
                (empresa_id,)).fetchall()
        return [Encargo(
            id=f["id"], nombre=f["nombre"],
            contrato=json.loads(f["contrato_json"]), estado=f["estado"],
            detenido=bool(f["detenido"]), creado=f["creado"],
            actualizado=f["actualizado"],
            presupuesto_usd=f["presupuesto_usd"],
            empresa_id=f["empresa_id"] or 1,
            descripcion=f["descripcion"] or "",
            configuracion=json.loads(f["configuracion_json"] or "{}"))
            for f in filas]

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

    # -- plantillas de encargo (por empresa) -------------------------------

    @staticmethod
    def _plantilla(fila: sqlite3.Row) -> PlantillaEncargo:
        return PlantillaEncargo(
            id=fila["id"], empresa_id=fila["empresa_id"],
            nombre=fila["nombre"], descripcion=fila["descripcion"] or "",
            contrato=json.loads(fila["contrato_json"]),
            presupuesto_usd=fila["presupuesto_usd"],
            concurrencia=fila["concurrencia"],
            iteraciones=fila["iteraciones"], modelo=fila["modelo"],
            creado=fila["creado"], actualizado=fila["actualizado"],
            configuracion=json.loads(
                fila["configuracion_json"] or "{}"))

    def guardar_plantilla(self, empresa_id: int, nombre: str,
                          descripcion: str, contrato: dict,
                          presupuesto_usd: float | None = None,
                          concurrencia: int = 2, iteraciones: int = 3,
                          modelo: str = "eco",
                          configuracion: dict | None = None
                          ) -> PlantillaEncargo:
        empresa = self.obtener_empresa(empresa_id)
        if empresa.archivada:
            raise ValueError("la empresa está archivada")
        limpio = " ".join(str(nombre or "").split())
        if not limpio or len(limpio) > 120:
            raise ValueError("nombre de plantilla no válido")
        if presupuesto_usd is not None and (
                not math.isfinite(presupuesto_usd)
                or presupuesto_usd <= 0):
            raise ValueError("tope de plantilla no válido")
        if modelo not in ("eco", "pro", "local"):
            raise ValueError("modelo de plantilla no válido")
        ahora = _ahora()
        self._db.execute(
            "INSERT INTO plantillas_encargo (empresa_id, nombre,"
            " descripcion, contrato_json, presupuesto_usd, concurrencia,"
            " iteraciones, modelo, configuracion_json, creado,"
            " actualizado)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(empresa_id, nombre COLLATE NOCASE) DO UPDATE SET"
            " descripcion=excluded.descripcion,"
            " contrato_json=excluded.contrato_json,"
            " presupuesto_usd=excluded.presupuesto_usd,"
            " concurrencia=excluded.concurrencia,"
            " iteraciones=excluded.iteraciones, modelo=excluded.modelo,"
            " configuracion_json=excluded.configuracion_json,"
            " actualizado=excluded.actualizado",
            (empresa.id, limpio, str(descripcion or "")[:4000],
             json.dumps(contrato, ensure_ascii=False), presupuesto_usd,
             max(1, min(8, int(concurrencia))),
             max(1, min(10, int(iteraciones))), modelo,
             json.dumps(configuracion or {}, ensure_ascii=False),
             ahora, ahora))
        self._db.commit()
        fila = self._db.execute(
            "SELECT * FROM plantillas_encargo WHERE empresa_id = ?"
            " AND nombre = ? COLLATE NOCASE",
            (empresa.id, limpio)).fetchone()
        return self._plantilla(fila)

    def listar_plantillas(self, empresa_id: int) -> list[PlantillaEncargo]:
        filas = self._db.execute(
            "SELECT * FROM plantillas_encargo WHERE empresa_id = ?"
            " ORDER BY nombre COLLATE NOCASE", (empresa_id,)).fetchall()
        return [self._plantilla(f) for f in filas]

    def obtener_plantilla(self, plantilla_id: int,
                          empresa_id: int) -> PlantillaEncargo:
        fila = self._db.execute(
            "SELECT * FROM plantillas_encargo WHERE id = ?"
            " AND empresa_id = ?", (plantilla_id, empresa_id)).fetchone()
        if fila is None:
            raise KeyError(f"plantilla no existe: {plantilla_id}")
        return self._plantilla(fila)

    def eliminar_plantilla(self, plantilla_id: int,
                           empresa_id: int) -> None:
        cur = self._db.execute(
            "DELETE FROM plantillas_encargo WHERE id = ?"
            " AND empresa_id = ?", (plantilla_id, empresa_id))
        self._db.commit()
        if cur.rowcount == 0:
            raise KeyError(f"plantilla no existe: {plantilla_id}")

    # -- empresas (Fase W4) ------------------------------------------------

    @staticmethod
    def _empresa(fila: sqlite3.Row) -> Empresa:
        return Empresa(id=fila["id"], nombre=fila["nombre"],
                       archivada=bool(fila["archivada"]),
                       creado=fila["creado"],
                       actualizado=fila["actualizado"])

    @staticmethod
    def _validar_nombre_empresa(nombre: str) -> str:
        limpio = " ".join(str(nombre or "").split())
        if not limpio or len(limpio) > 120:
            raise ValueError("nombre de empresa obligatorio (máx. 120)")
        return limpio

    def listar_empresas(self, incluir_archivadas: bool = True) -> list[Empresa]:
        consulta = "SELECT * FROM empresas"
        if not incluir_archivadas:
            consulta += " WHERE archivada = 0"
        consulta += " ORDER BY archivada, id"
        return [self._empresa(f) for f in self._db.execute(consulta)]

    def obtener_empresa(self, empresa_id: int) -> Empresa:
        fila = self._db.execute(
            "SELECT * FROM empresas WHERE id = ?", (empresa_id,)).fetchone()
        if fila is None:
            raise KeyError(f"empresa no existe: {empresa_id}")
        return self._empresa(fila)

    def empresa_por_nombre(self, nombre: str) -> Empresa:
        fila = self._db.execute(
            "SELECT * FROM empresas WHERE nombre = ? COLLATE NOCASE",
            (str(nombre).strip(),)).fetchone()
        if fila is None:
            raise KeyError(f"empresa no existe: {nombre}")
        return self._empresa(fila)

    def empresa_activa_defecto(self) -> Empresa:
        fila = self._db.execute(
            "SELECT * FROM empresas WHERE archivada = 0 ORDER BY id"
            " LIMIT 1").fetchone()
        if fila is None:
            ahora = _ahora()
            cur = self._db.execute(
                "INSERT INTO empresas (nombre, archivada, creado,"
                " actualizado) VALUES ('Laboratorio', 0, ?, ?)",
                (ahora, ahora))
            self._db.commit()
            return self.obtener_empresa(cur.lastrowid)
        return self._empresa(fila)

    def crear_empresa(self, nombre: str) -> Empresa:
        limpio = self._validar_nombre_empresa(nombre)
        ahora = _ahora()
        try:
            cur = self._db.execute(
                "INSERT INTO empresas (nombre, archivada, creado,"
                " actualizado) VALUES (?, 0, ?, ?)",
                (limpio, ahora, ahora))
        except sqlite3.IntegrityError:
            raise ValueError(f"ya existe una empresa llamada {limpio}") from None
        self._db.commit()
        return self.obtener_empresa(cur.lastrowid)

    def renombrar_empresa(self, empresa_id: int, nombre: str) -> Empresa:
        self.obtener_empresa(empresa_id)
        limpio = self._validar_nombre_empresa(nombre)
        try:
            self._db.execute(
                "UPDATE empresas SET nombre = ?, actualizado = ?"
                " WHERE id = ?", (limpio, _ahora(), empresa_id))
        except sqlite3.IntegrityError:
            raise ValueError(f"ya existe una empresa llamada {limpio}") from None
        self._db.commit()
        return self.obtener_empresa(empresa_id)

    def archivar_empresa(self, empresa_id: int,
                         archivada: bool = True) -> Empresa:
        self.obtener_empresa(empresa_id)
        self._db.execute(
            "UPDATE empresas SET archivada = ?, actualizado = ?"
            " WHERE id = ?", (int(archivada), _ahora(), empresa_id))
        self._db.commit()
        if archivada:
            # Nunca dejar el panel sin una empresa activa utilizable.
            self.empresa_activa_defecto()
        return self.obtener_empresa(empresa_id)

    def _ids_encargos_empresa(self, empresa_id: int | None) -> list[int]:
        if empresa_id is None:
            filas = self._db.execute("SELECT id FROM encargos ORDER BY id")
        else:
            self.obtener_empresa(empresa_id)
            filas = self._db.execute(
                "SELECT id FROM encargos WHERE empresa_id = ? ORDER BY id",
                (empresa_id,))
        return [f["id"] for f in filas]

    def exportar_respaldo(self, empresa_id: int | None = None) -> dict:
        """Exportación JSON de una empresa (o global), sin secretos nuevos."""
        ids = self._ids_encargos_empresa(empresa_id)
        empresas = ([self.obtener_empresa(empresa_id)]
                    if empresa_id is not None else self.listar_empresas())
        tablas: dict[str, list[dict]] = {
            "empresas": [vars(e) for e in empresas]}
        for tabla in ("encargos", "objetivos", "tareas", "hallazgos",
                      "uso_llm", "eventos", "aprobaciones",
                      "grafo_nodos", "grafo_aristas"):
            if not ids:
                tablas[tabla] = []
                continue
            marcas = ",".join("?" * len(ids))
            columna = "id" if tabla == "encargos" else "encargo_id"
            filas = self._db.execute(
                f"SELECT * FROM {tabla} WHERE {columna} IN ({marcas})"
                " ORDER BY id", ids).fetchall()
            tablas[tabla] = [dict(f) for f in filas]
        return {
            "formato": "optimus-respaldo/1",
            "creado": _ahora(),
            "alcance": ("global" if empresa_id is None
                        else f"empresa:{empresa_id}"),
            "encargo_ids": ids,
            "tablas": tablas,
        }

    def crear_respaldo(self, directorio: str | Path,
                       empresa_id: int | None = None) -> dict:
        """Respaldo verificable JSON + SQLite completo antes de reset.

        El JSON va filtrado a la empresa; el SQLite es copia íntegra de
        la base (restauración total del operador). Ambos con SHA-256 en
        un manifiesto y verificación de lectura/integridad. Si algo
        falla, lanza y el reset no debe continuar.
        """
        destino = Path(directorio)
        destino.mkdir(parents=True, exist_ok=True)
        sello = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        alcance = "global" if empresa_id is None else f"empresa-{empresa_id}"
        base = destino / f"optimus-respaldo-{alcance}-{sello}"
        ruta_json = base.with_suffix(".json")
        ruta_sqlite = base.with_suffix(".sqlite3")
        datos = self.exportar_respaldo(empresa_id)
        ruta_json.write_text(
            json.dumps(datos, ensure_ascii=False, indent=2),
            encoding="utf-8")
        # Verificación JSON: se relee y se comprueba el formato/conteo.
        releido = json.loads(ruta_json.read_text(encoding="utf-8"))
        if releido.get("formato") != "optimus-respaldo/1" or \
                releido.get("encargo_ids") != datos["encargo_ids"]:
            raise OSError("respaldo JSON no verificable")
        copia = sqlite3.connect(str(ruta_sqlite))
        try:
            self._db.backup(copia)
            integridad = copia.execute(
                "PRAGMA integrity_check").fetchone()[0]
        finally:
            copia.close()
        if integridad != "ok":
            raise OSError(f"respaldo SQLite no íntegro: {integridad}")
        manifiesto = {
            "formato": "optimus-respaldo-manifiesto/1",
            "creado": _ahora(), "alcance": datos["alcance"],
            "encargo_ids": datos["encargo_ids"],
            "archivos": {},
        }
        for ruta in (ruta_json, ruta_sqlite):
            manifiesto["archivos"][ruta.name] = hashlib.sha256(
                ruta.read_bytes()).hexdigest()
        ruta_manifiesto = base.with_suffix(".manifiesto.json")
        ruta_manifiesto.write_text(
            json.dumps(manifiesto, ensure_ascii=False, indent=2),
            encoding="utf-8")
        return {"directorio": str(destino), "json": str(ruta_json),
                "sqlite": str(ruta_sqlite),
                "manifiesto": str(ruta_manifiesto),
                "sha256": manifiesto["archivos"],
                "encargo_ids": datos["encargo_ids"],
                "alcance": datos["alcance"]}

    def reset_empresa(self, empresa_id: int) -> dict:
        """Borra encargos de la empresa; la empresa queda vacía (a cero)."""
        empresa = self.obtener_empresa(empresa_id)
        ids = self._ids_encargos_empresa(empresa_id)
        self._borrar_encargos(ids)
        self._db.execute(
            "DELETE FROM plantillas_encargo WHERE empresa_id = ?",
            (empresa_id,))
        self._db.commit()
        return {"empresa_id": empresa.id, "empresa": empresa.nombre,
                "encargos_borrados": len(ids), "encargo_ids": ids}

    def reset_global(self) -> dict:
        """Borra todo y deja solo Laboratorio vacía."""
        ids = self._ids_encargos_empresa(None)
        self._borrar_encargos(ids)
        self._db.execute("DELETE FROM plantillas_encargo")
        # Tablas por empresa (ajustes y avisos a nivel de empresa, sin
        # encargo) referencian empresas(id): hay que vaciarlas antes de
        # borrar empresas o la FK falla.
        self._db.execute("DELETE FROM alertas")
        self._db.execute("DELETE FROM programaciones")
        self._db.execute("DELETE FROM ajustes_empresa")
        self._db.execute("DELETE FROM empresas")
        ahora = _ahora()
        self._db.execute(
            "INSERT INTO empresas (id, nombre, archivada, creado,"
            " actualizado) VALUES (1, 'Laboratorio', 0, ?, ?)",
            (ahora, ahora))
        self._db.commit()
        return {"empresa_id": 1, "empresa": "Laboratorio",
                "encargos_borrados": len(ids), "encargo_ids": ids}

    def _borrar_encargos(self, ids: list[int]) -> None:
        if not ids:
            return
        marcas = ",".join("?" * len(ids))
        try:
            self._db.execute("BEGIN")
            # Orden por claves foráneas (hijas primero): grafo_aristas→
            # grafo_nodos, intercambios_http→hallazgos, hallazgos→tareas;
            # todas →encargos. intercambios_http (W11), programaciones y
            # alertas (W25) referencian encargos y deben borrarse aquí.
            for tabla in ("grafo_aristas", "grafo_nodos", "intercambios_http",
                          "aprobaciones", "eventos", "uso_llm",
                          "programaciones", "alertas", "hallazgos", "tareas",
                          "objetivos"):
                self._db.execute(
                    f"DELETE FROM {tabla} WHERE encargo_id IN ({marcas})",
                    ids)
            self._db.execute(
                f"DELETE FROM encargos WHERE id IN ({marcas})", ids)
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

    def actualizar_hashes_evidencia(self, mapa: dict[str, str]) -> int:
        cambios = 0
        for viejo, nuevo in mapa.items():
            if viejo != nuevo:
                cur = self._db.execute(
                    "UPDATE eventos SET hash_evidencia = ?"
                    " WHERE hash_evidencia = ?", (nuevo, viejo))
                cambios += cur.rowcount
        self._db.commit()
        return cambios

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
                           estado: str = "abierto",
                           cvss_vector: str | None = None) -> Hallazgo:
        severidad = severidad.strip().lower()
        if severidad not in SEVERIDADES:
            raise ValueError(
                f"severidad no válida: {severidad} (válidas: {', '.join(SEVERIDADES)})"
            )
        if estado not in ESTADOS_HALLAZGO:
            raise ValueError(f"estado de hallazgo no válido: {estado}")
        # Idea W14: CVSS v3.1. Si no se da un vector, se usa uno
        # orientativo según la severidad; un vector explícito manda y
        # ajusta la severidad a su puntuación.
        if cvss_vector is None:
            cvss_vector = _cvss.vector_sugerido(severidad)
            cvss_base = _cvss.puntuar(cvss_vector).base
        else:
            punt = _cvss.puntuar(cvss_vector)
            cvss_vector, cvss_base = punt.vector, punt.base
            severidad = punt.severidad_optimus
        cur = self._db.execute(
            "INSERT INTO hallazgos (encargo_id, tarea_id, titulo, severidad,"
            " cwe, host, puerto, descripcion, evidencia, estado,"
            " cvss_vector, cvss_base, creado)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (encargo_id, tarea_id, redactar(titulo), severidad, cwe, host,
             puerto, redactar(descripcion), redactar(evidencia), estado,
             cvss_vector, cvss_base, _ahora()),
        )
        # W11: enlaza el tráfico probatorio de la misma tarea que aún no
        # tiene hallazgo, para citarlo desde el hallazgo y el informe.
        if tarea_id is not None:
            self._db.execute(
                "UPDATE intercambios_http SET hallazgo_id = ? WHERE"
                " encargo_id = ? AND tarea_id = ? AND hallazgo_id IS NULL",
                (cur.lastrowid, encargo_id, tarea_id))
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

    def marcar_verificado(self, hallazgo_id: int, metodo: str,
                          detalle: str = "") -> Hallazgo:
        """Marca un hallazgo como VERIFICADO por un oráculo no-LLM.

        Al verificarlo también pasa su estado a 'confirmado' (prueba
        objetiva reproducible). El método debe ser uno de los oráculos.
        """
        from .verificacion import METODOS
        if metodo not in METODOS:
            raise ValueError(f"método de verificación no válido: {metodo}")
        self.obtener_hallazgo(hallazgo_id)
        self._db.execute(
            "UPDATE hallazgos SET verificado = 1, metodo_verificacion = ?,"
            " detalle_verificacion = ?, estado = 'confirmado' WHERE id = ?",
            (metodo, redactar(detalle)[:500], hallazgo_id),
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
            cvss_vector=(fila["cvss_vector"]
                         if "cvss_vector" in fila.keys() else None),
            cvss_base=(fila["cvss_base"]
                       if "cvss_base" in fila.keys() else None),
            verificado=(bool(fila["verificado"])
                        if "verificado" in fila.keys() else False),
            metodo_verificacion=(fila["metodo_verificacion"]
                                 if "metodo_verificacion" in fila.keys()
                                 else None),
            detalle_verificacion=(fila["detalle_verificacion"]
                                  if "detalle_verificacion" in fila.keys()
                                  else None),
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
            estado: str | None = None,
            empresa_id: int | None = None) -> list[Aprobacion]:
        consulta = ("SELECT a.* FROM aprobaciones a"
                    " JOIN encargos e ON e.id = a.encargo_id")
        condiciones, valores = [], []
        if empresa_id is not None:
            condiciones.append("e.empresa_id = ?")
            valores.append(empresa_id)
        if encargo_id is not None:
            condiciones.append("a.encargo_id = ?")
            valores.append(encargo_id)
        if estado is not None:
            condiciones.append("a.estado = ?")
            valores.append(estado)
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        consulta += " ORDER BY a.id DESC"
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

    def uso_llm_por_nivel(
            self, empresa_id: int | None = None) -> list[dict]:
        """Uso acumulado de modelos, filtrado por empresa si se pide."""
        consulta = (
            "SELECT u.nivel, u.modelo, COUNT(*) AS llamadas,"
            " COALESCE(SUM(u.tokens_entrada),0) AS entrada,"
            " COALESCE(SUM(u.tokens_cache),0) AS cache,"
            " COALESCE(SUM(u.tokens_salida),0) AS salida,"
            " COALESCE(SUM(u.costo_usd),0) AS costo"
            " FROM uso_llm u JOIN encargos e ON e.id = u.encargo_id")
        valores = []
        if empresa_id is not None:
            consulta += " WHERE e.empresa_id = ?"
            valores.append(empresa_id)
        consulta += " GROUP BY u.nivel, u.modelo ORDER BY u.nivel, u.modelo"
        filas = self._db.execute(consulta, valores).fetchall()
        return [{"nivel": f["nivel"], "modelo": f["modelo"],
                 "llamadas": f["llamadas"],
                 "tokens_entrada": f["entrada"],
                 "tokens_cache": f["cache"],
                 "tokens_salida": f["salida"],
                 "gastado_usd": round(f["costo"], 6)} for f in filas]

    # -- ajustes por empresa (W25) ----------------------------------------

    def fijar_ajuste(self, empresa_id: int, clave: str, valor) -> None:
        self._db.execute(
            "INSERT INTO ajustes_empresa (empresa_id, clave, valor_json,"
            " actualizado) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(empresa_id, clave) DO UPDATE SET"
            " valor_json = excluded.valor_json,"
            " actualizado = excluded.actualizado",
            (empresa_id, clave, json.dumps(valor, ensure_ascii=False),
             _ahora()))
        self._db.commit()

    def obtener_ajuste(self, empresa_id: int, clave: str, defecto=None):
        fila = self._db.execute(
            "SELECT valor_json FROM ajustes_empresa"
            " WHERE empresa_id = ? AND clave = ?",
            (empresa_id, clave)).fetchone()
        if fila is None:
            return defecto
        try:
            return json.loads(fila["valor_json"])
        except (ValueError, TypeError):
            return defecto

    # -- programaciones de corrida (W25) ----------------------------------

    def _fila_programacion(self, fila) -> "Programacion":
        return Programacion(
            id=fila["id"], empresa_id=fila["empresa_id"],
            encargo_id=fila["encargo_id"], cadencia=fila["cadencia"],
            intervalo_horas=fila["intervalo_horas"],
            activa=bool(fila["activa"]), simulacion=bool(fila["simulacion"]),
            proxima=fila["proxima"], ultima=fila["ultima"],
            creado=fila["creado"], actualizado=fila["actualizado"])

    def crear_programacion(self, empresa_id: int, encargo_id: int,
                           cadencia: str, intervalo_horas: int,
                           proxima: str,
                           simulacion: bool = False) -> "Programacion":
        if cadencia not in CADENCIAS:
            raise ValueError(f"cadencia no válida: {cadencia}")
        if intervalo_horas <= 0 or intervalo_horas > 24 * 365:
            raise ValueError("intervalo_horas fuera de rango")
        enc = self.obtener_encargo(encargo_id)
        if (enc.empresa_id or 1) != empresa_id:
            raise ValueError("el encargo no pertenece a la empresa")
        cur = self._db.execute(
            "INSERT INTO programaciones (empresa_id, encargo_id, cadencia,"
            " intervalo_horas, activa, simulacion, proxima, creado,"
            " actualizado) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)",
            (empresa_id, encargo_id, cadencia, intervalo_horas,
             1 if simulacion else 0, proxima, _ahora(), _ahora()))
        self._db.commit()
        fila = self._db.execute(
            "SELECT * FROM programaciones WHERE id = ?",
            (cur.lastrowid,)).fetchone()
        return self._fila_programacion(fila)

    def listar_programaciones(
            self, empresa_id: int | None = None,
            solo_activas: bool = False) -> list["Programacion"]:
        consulta = "SELECT * FROM programaciones"
        cond, val = [], []
        if empresa_id is not None:
            cond.append("empresa_id = ?")
            val.append(empresa_id)
        if solo_activas:
            cond.append("activa = 1")
        if cond:
            consulta += " WHERE " + " AND ".join(cond)
        consulta += " ORDER BY id"
        return [self._fila_programacion(f)
                for f in self._db.execute(consulta, val).fetchall()]

    def obtener_programacion(self, prog_id: int) -> "Programacion":
        fila = self._db.execute(
            "SELECT * FROM programaciones WHERE id = ?", (prog_id,)).fetchone()
        if fila is None:
            raise KeyError(f"programación no existe: {prog_id}")
        return self._fila_programacion(fila)

    def actualizar_programacion(self, prog_id: int, *,
                                activa: bool | None = None,
                                proxima: str | None = None,
                                ultima: str | None = None) -> "Programacion":
        campos, val = [], []
        if activa is not None:
            campos.append("activa = ?")
            val.append(1 if activa else 0)
        if proxima is not None:
            campos.append("proxima = ?")
            val.append(proxima)
        if ultima is not None:
            campos.append("ultima = ?")
            val.append(ultima)
        if campos:
            campos.append("actualizado = ?")
            val.append(_ahora())
            val.append(prog_id)
            self._db.execute(
                f"UPDATE programaciones SET {', '.join(campos)} WHERE id = ?",
                val)
            self._db.commit()
        return self.obtener_programacion(prog_id)

    def eliminar_programacion(self, prog_id: int) -> None:
        self._db.execute(
            "DELETE FROM programaciones WHERE id = ?", (prog_id,))
        self._db.commit()

    # -- alertas (W25) -----------------------------------------------------

    def _fila_alerta(self, fila) -> "Alerta":
        return Alerta(
            id=fila["id"], empresa_id=fila["empresa_id"],
            encargo_id=fila["encargo_id"], tipo=fila["tipo"],
            severidad=fila["severidad"], titulo=fila["titulo"],
            detalle=fila["detalle"], datos=json.loads(fila["datos_json"]),
            clave=fila["clave"], leida=bool(fila["leida"]),
            entregada=fila["entregada"], creado=fila["creado"])

    def crear_alerta(self, empresa_id: int, tipo: str, titulo: str,
                     detalle: str = "", severidad: str = "informativa",
                     encargo_id: int | None = None,
                     datos: dict | None = None,
                     clave: str | None = None) -> "Alerta | None":
        """Crea un aviso. Con ``clave`` evita duplicados (devuelve None)."""
        try:
            cur = self._db.execute(
                "INSERT INTO alertas (empresa_id, encargo_id, tipo,"
                " severidad, titulo, detalle, datos_json, clave, creado)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (empresa_id, encargo_id, tipo, severidad,
                 redactar(titulo), redactar(detalle),
                 redactar(json.dumps(datos or {}, ensure_ascii=False)),
                 clave, _ahora()))
            self._db.commit()
        except sqlite3.IntegrityError:
            return None
        fila = self._db.execute(
            "SELECT * FROM alertas WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self._fila_alerta(fila)

    def listar_alertas(self, empresa_id: int | None = None,
                       solo_no_leidas: bool = False,
                       limite: int = 500) -> list["Alerta"]:
        consulta = "SELECT * FROM alertas"
        cond, val = [], []
        if empresa_id is not None:
            cond.append("empresa_id = ?")
            val.append(empresa_id)
        if solo_no_leidas:
            cond.append("leida = 0")
        if cond:
            consulta += " WHERE " + " AND ".join(cond)
        consulta += " ORDER BY id DESC LIMIT ?"
        val.append(int(limite))
        return [self._fila_alerta(f)
                for f in self._db.execute(consulta, val).fetchall()]

    def contar_alertas_no_leidas(self, empresa_id: int) -> int:
        fila = self._db.execute(
            "SELECT COUNT(*) AS n FROM alertas"
            " WHERE empresa_id = ? AND leida = 0", (empresa_id,)).fetchone()
        return fila["n"]

    def marcar_alerta_leida(self, alerta_id: int,
                            leida: bool = True) -> None:
        self._db.execute(
            "UPDATE alertas SET leida = ? WHERE id = ?",
            (1 if leida else 0, alerta_id))
        self._db.commit()

    def marcar_alertas_leidas(self, empresa_id: int) -> None:
        self._db.execute(
            "UPDATE alertas SET leida = 1 WHERE empresa_id = ?",
            (empresa_id,))
        self._db.commit()

    def marcar_alerta_entregada(self, alerta_id: int, detalle: str) -> None:
        self._db.execute(
            "UPDATE alertas SET entregada = ? WHERE id = ?",
            (detalle, alerta_id))
        self._db.commit()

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

    def conteos_hallazgos(self, encargo_id: int | None = None,
                          empresa_id: int | None = None) -> dict:
        """Total y conteo por severidad en una consulta."""
        consulta = ("SELECT h.severidad, COUNT(*) AS n FROM hallazgos h"
                    " JOIN encargos e ON e.id = h.encargo_id")
        condiciones, valores = [], []
        if empresa_id is not None:
            condiciones.append("e.empresa_id = ?"); valores.append(empresa_id)
        if encargo_id is not None:
            condiciones.append("h.encargo_id = ?"); valores.append(encargo_id)
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        consulta += " GROUP BY h.severidad"
        filas = self._db.execute(consulta, valores).fetchall()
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
                              empresa_id: int | None = None,
                              orden: str = "severidad",
                              desplazamiento: int = 0) -> list[dict]:
        """Hallazgos + nombre de encargo en un JOIN acotado.

        ``clase`` se resuelve en la capa web (depende del título), por
        eso aquí solo se filtra por columnas reales. El orden por
        severidad se hace en SQL, no cargando todo en Python.
        """
        condiciones, valores = [], []
        if empresa_id is not None:
            condiciones.append("e.empresa_id = ?")
            valores.append(empresa_id)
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
            severidad: str | None = None, texto: str = "",
            empresa_id: int | None = None) -> dict:
        condiciones, valores = [], []
        if empresa_id is not None:
            condiciones.append("e.empresa_id = ?"); valores.append(empresa_id)
        if encargo_id is not None:
            condiciones.append("h.encargo_id = ?"); valores.append(encargo_id)
        if severidad:
            condiciones.append("h.severidad = ?"); valores.append(severidad)
        if texto:
            condiciones.append(
                "(LOWER(h.titulo) LIKE ? OR LOWER(COALESCE(h.cwe,'')) LIKE ?"
                " OR LOWER(COALESCE(h.host,'')) LIKE ?)")
            patron = f"%{texto.lower()}%"
            valores.extend([patron, patron, patron])
        consulta = ("SELECT h.severidad, COUNT(*) AS n FROM hallazgos h"
                    " JOIN encargos e ON e.id = h.encargo_id")
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        consulta += " GROUP BY h.severidad"
        por = {sev: 0 for sev in SEVERIDADES}
        for f in self._db.execute(consulta, valores):
            if f["severidad"] in por:
                por[f["severidad"]] = f["n"]
        return {"total": sum(por.values()), "por_severidad": por}

    # -- intercambios HTTP (W11) -----------------------------------------

    @staticmethod
    def _acotar_cuerpo(texto: str) -> str:
        """Redacta secretos y acota el cuerpo al tope de bytes."""
        texto = redactar(str(texto or ""))
        crudo = texto.encode("utf-8")
        if len(crudo) <= MAX_BYTES_CUERPO_INTERCAMBIO:
            return texto
        recortado = crudo[:MAX_BYTES_CUERPO_INTERCAMBIO].decode(
            "utf-8", "ignore")
        return recortado + "\n…[recortado]"

    @staticmethod
    def _intercambio(fila: sqlite3.Row) -> "IntercambioHTTP":
        return IntercambioHTTP(
            id=fila["id"], encargo_id=fila["encargo_id"],
            tarea_id=fila["tarea_id"], hallazgo_id=fila["hallazgo_id"],
            herramienta=fila["herramienta"], metodo=fila["metodo"],
            url=fila["url"], host=fila["host"], puerto=fila["puerto"],
            esquema=fila["esquema"], req_cabeceras=fila["req_cabeceras"],
            req_cuerpo=fila["req_cuerpo"],
            estado_codigo=fila["estado_codigo"],
            resp_cabeceras=fila["resp_cabeceras"],
            resp_cuerpo=fila["resp_cuerpo"],
            duracion_ms=fila["duracion_ms"], tam_bytes=fila["tam_bytes"],
            simulado=bool(fila["simulado"]),
            hash_evidencia=fila["hash_evidencia"], creado=fila["creado"])

    def registrar_intercambio(
            self, encargo_id: int, *, herramienta: str, url: str,
            metodo: str = "GET", host: str = "", puerto: int | None = None,
            esquema: str = "http", req_cabeceras: str = "",
            req_cuerpo: str = "", estado_codigo: int | None = None,
            resp_cabeceras: str = "", resp_cuerpo: str = "",
            duracion_ms: int | None = None, tam_bytes: int | None = None,
            simulado: bool = False, tarea_id: int | None = None,
            hallazgo_id: int | None = None,
            hash_evidencia: str | None = None) -> IntercambioHTTP:
        """Guarda un intercambio HTTP ya redactado y acotado.

        Mantiene la retención por encargo (borra los más antiguos que
        excedan el tope). Nunca persiste secretos en claro: cabeceras y
        cuerpos pasan por ``redactar`` y el tope de bytes.
        """
        cur = self._db.execute(
            "INSERT INTO intercambios_http (encargo_id, tarea_id,"
            " hallazgo_id, herramienta, metodo, url, host, puerto,"
            " esquema, req_cabeceras, req_cuerpo, estado_codigo,"
            " resp_cabeceras, resp_cuerpo, duracion_ms, tam_bytes,"
            " simulado, hash_evidencia, creado) VALUES"
            " (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (encargo_id, tarea_id, hallazgo_id, herramienta[:40],
             (metodo or "GET")[:12].upper(), redactar(url)[:2048],
             redactar(host)[:255], puerto, (esquema or "http")[:8],
             self._acotar_cuerpo(req_cabeceras),
             self._acotar_cuerpo(req_cuerpo), estado_codigo,
             self._acotar_cuerpo(resp_cabeceras),
             self._acotar_cuerpo(resp_cuerpo), duracion_ms, tam_bytes,
             1 if simulado else 0, hash_evidencia, _ahora()))
        self._db.execute(
            "DELETE FROM intercambios_http WHERE encargo_id = ? AND id NOT"
            " IN (SELECT id FROM intercambios_http WHERE encargo_id = ?"
            " ORDER BY id DESC LIMIT ?)",
            (encargo_id, encargo_id, MAX_INTERCAMBIOS_POR_ENCARGO))
        self._db.commit()
        return self._intercambio(self._db.execute(
            "SELECT * FROM intercambios_http WHERE id = ?",
            (cur.lastrowid,)).fetchone())

    def vincular_intercambio_hallazgo(self, intercambio_id: int,
                                      hallazgo_id: int) -> None:
        self._db.execute(
            "UPDATE intercambios_http SET hallazgo_id = ? WHERE id = ?",
            (hallazgo_id, intercambio_id))
        self._db.commit()

    def obtener_intercambio(self, intercambio_id: int) -> IntercambioHTTP:
        fila = self._db.execute(
            "SELECT * FROM intercambios_http WHERE id = ?",
            (intercambio_id,)).fetchone()
        if fila is None:
            raise KeyError(f"intercambio no existe: {intercambio_id}")
        return self._intercambio(fila)

    def listar_intercambios(
            self, encargo_id: int | None = None, *, limite: int = 100,
            metodo: str | None = None, estado: int | None = None,
            host: str | None = None, texto: str | None = None,
            hallazgo_id: int | None = None,
            empresa_id: int | None = None) -> list[IntercambioHTTP]:
        """Intercambios recientes con filtros y aislamiento por empresa."""
        condiciones, valores = [], []
        if empresa_id is not None:
            condiciones.append("e.empresa_id = ?")
            valores.append(empresa_id)
        if encargo_id is not None:
            condiciones.append("ix.encargo_id = ?")
            valores.append(encargo_id)
        if metodo:
            condiciones.append("ix.metodo = ?")
            valores.append(metodo.upper())
        if estado is not None:
            condiciones.append("ix.estado_codigo = ?")
            valores.append(int(estado))
        if host:
            condiciones.append("ix.host LIKE ?")
            valores.append(f"%{host}%")
        if hallazgo_id is not None:
            condiciones.append("ix.hallazgo_id = ?")
            valores.append(hallazgo_id)
        if texto:
            condiciones.append(
                "(ix.url LIKE ? OR ix.req_cuerpo LIKE ?"
                " OR ix.resp_cuerpo LIKE ?)")
            valores.extend([f"%{texto}%"] * 3)
        consulta = ("SELECT ix.* FROM intercambios_http ix"
                    " JOIN encargos e ON e.id = ix.encargo_id")
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        consulta += " ORDER BY ix.id DESC LIMIT ?"
        valores.append(max(1, int(limite)))
        return [self._intercambio(f)
                for f in self._db.execute(consulta, valores).fetchall()]

    def contar_intercambios(self, encargo_id: int | None = None,
                            empresa_id: int | None = None) -> int:
        condiciones, valores = [], []
        if empresa_id is not None:
            condiciones.append("e.empresa_id = ?")
            valores.append(empresa_id)
        if encargo_id is not None:
            condiciones.append("ix.encargo_id = ?")
            valores.append(encargo_id)
        consulta = ("SELECT COUNT(*) AS n FROM intercambios_http ix"
                    " JOIN encargos e ON e.id = ix.encargo_id")
        if condiciones:
            consulta += " WHERE " + " AND ".join(condiciones)
        return int(self._db.execute(consulta, valores).fetchone()["n"])

    def eventos_recientes(self, limite: int = 60,
                          encargo_id: int | None = None,
                          tipo: str | None = None,
                          tipos: tuple[str, ...] | None = None,
                          empresa_id: int | None = None) -> list[dict]:
        """Eventos recientes con LIMIT en SQL (antes: todos + recorte)."""
        condiciones, valores = [], []
        if empresa_id is not None:
            condiciones.append("e.empresa_id = ?")
            valores.append(empresa_id)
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
                         limite: int = 200,
                         empresa_id: int | None = None) -> list[Evento]:
        """Cursor SSE: solo eventos nuevos, nunca la tabla entera."""
        consulta = ("SELECT ev.* FROM eventos ev"
                    " JOIN encargos e ON e.id = ev.encargo_id"
                    " WHERE ev.id > ?")
        valores: list = [desde]
        if empresa_id is not None:
            consulta += " AND e.empresa_id = ?"; valores.append(empresa_id)
        if encargo_id is not None:
            consulta += " AND ev.encargo_id = ?"; valores.append(encargo_id)
        consulta += " ORDER BY ev.id LIMIT ?"
        valores.append(max(1, int(limite)))
        filas = self._db.execute(consulta, valores).fetchall()
        return [Evento(id=f["id"], encargo_id=f["encargo_id"],
                       tipo=f["tipo"], detalle=f["detalle"],
                       datos=json.loads(f["datos_json"]),
                       hash_evidencia=f["hash_evidencia"],
                       creado=f["creado"]) for f in filas]

    def actividad_por_dia(self, dias: int = 14,
                          empresa_id: int | None = None) -> list[tuple[str, int]]:
        """Eventos por día UTC agregados en SQL, ventana acotada."""
        consulta = ("SELECT substr(ev.creado,1,10) AS dia, COUNT(*) AS n"
                    " FROM eventos ev JOIN encargos e"
                    " ON e.id = ev.encargo_id")
        valores = []
        if empresa_id is not None:
            consulta += " WHERE e.empresa_id = ?"; valores.append(empresa_id)
        consulta += " GROUP BY dia ORDER BY dia DESC LIMIT ?"
        valores.append(max(1, int(dias)))
        filas = self._db.execute(consulta, valores).fetchall()
        return [(f["dia"], f["n"]) for f in reversed(filas)]

    def uso_llm_por_encargo(
            self, empresa_id: int | None = None) -> dict[int, dict]:
        filas = self._db.execute(
            "SELECT encargo_id, COUNT(*) AS llamadas,"
            " COALESCE(SUM(tokens_entrada),0) AS entrada,"
            " COALESCE(SUM(tokens_cache),0) AS cache,"
            " COALESCE(SUM(tokens_salida),0) AS salida,"
            " COALESCE(SUM(costo_usd),0) AS costo"
            " FROM uso_llm WHERE (? IS NULL OR encargo_id IN"
            " (SELECT id FROM encargos WHERE empresa_id = ?))"
            " GROUP BY encargo_id", (empresa_id, empresa_id)).fetchall()
        return {f["encargo_id"]: {
            "llamadas": f["llamadas"], "tokens_entrada": f["entrada"],
            "tokens_cache": f["cache"], "tokens_salida": f["salida"],
            "gastado_usd": round(f["costo"], 6)} for f in filas}

    def conteos_por_encargo(
            self, empresa_id: int | None = None) -> dict[int, dict]:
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
            if empresa_id is not None:
                consulta = consulta.replace(
                    " GROUP BY encargo_id",
                    " WHERE encargo_id IN (SELECT id FROM encargos"
                    " WHERE empresa_id = ?) GROUP BY encargo_id")
                if "WHERE tipo='denegacion' WHERE" in consulta:
                    consulta = consulta.replace(
                        "WHERE tipo='denegacion' WHERE",
                        "WHERE tipo='denegacion' AND")
                filas = self._db.execute(consulta, (empresa_id,))
            else:
                filas = self._db.execute(consulta)
            for f in filas:
                salida.setdefault(f["encargo_id"], {})[clave] = f["n"]
        return salida

    def severidades_por_encargo(
            self, empresa_id: int | None = None) -> dict[int, dict]:
        salida: dict[int, dict] = {}
        for f in self._db.execute(
                "SELECT encargo_id, severidad, COUNT(*) AS n"
                " FROM hallazgos WHERE (? IS NULL OR encargo_id IN"
                " (SELECT id FROM encargos WHERE empresa_id = ?))"
                " GROUP BY encargo_id, severidad",
                (empresa_id, empresa_id)):
            por = salida.setdefault(
                f["encargo_id"], {s: 0 for s in SEVERIDADES})
            if f["severidad"] in por:
                por[f["severidad"]] = f["n"]
        return salida

    def nodos_por_tipo(self, encargo_id: int | None = None,
                       empresa_id: int | None = None) -> dict:
        if encargo_id is None:
            filas = self._db.execute(
                "SELECT tipo, COUNT(*) AS n FROM grafo_nodos"
                " WHERE (? IS NULL OR encargo_id IN"
                " (SELECT id FROM encargos WHERE empresa_id = ?))"
                " GROUP BY tipo", (empresa_id, empresa_id)).fetchall()
        else:
            filas = self._db.execute(
                "SELECT tipo, COUNT(*) AS n FROM grafo_nodos"
                " WHERE encargo_id = ? GROUP BY tipo",
                (encargo_id,)).fetchall()
        return {f["tipo"]: f["n"] for f in filas}

    def totales_grafo(self, empresa_id: int | None = None) -> dict:
        fila = self._db.execute(
            "SELECT (SELECT COUNT(*) FROM grafo_nodos WHERE"
            " (? IS NULL OR encargo_id IN"
            " (SELECT id FROM encargos WHERE empresa_id = ?))),"
            " (SELECT COUNT(*) FROM grafo_aristas WHERE"
            " (? IS NULL OR encargo_id IN"
            " (SELECT id FROM encargos WHERE empresa_id = ?)))",
            (empresa_id, empresa_id, empresa_id, empresa_id)).fetchone()
        return {"nodos": fila[0], "aristas": fila[1]}

    def objetivos_wifi(
            self, empresa_id: int | None = None) -> list[dict]:
        filas = self._db.execute(
            "SELECT o.*, e.nombre AS encargo_nombre FROM objetivos o"
            " JOIN encargos e ON e.id = o.encargo_id"
            " WHERE o.tipo = 'wifi'"
            " AND (? IS NULL OR e.empresa_id = ?)"
            " ORDER BY o.encargo_id, o.id",
            (empresa_id, empresa_id)).fetchall()
        return [{"encargo_id": f["encargo_id"],
                 "encargo_nombre": f["encargo_nombre"],
                 "valor": f["valor"], "estado": f["estado"],
                 "servicios": json.loads(f["servicios_json"] or "{}")}
                for f in filas]

    def buscar_hallazgos(self, texto: str, limite: int = 12,
                         empresa_id: int | None = None) -> list[dict]:
        return self.hallazgos_con_encargo(
            texto=texto, limite=limite, orden="recientes",
            empresa_id=empresa_id)

    def buscar_endpoints(self, texto: str,
                         limite: int = 12,
                         empresa_id: int | None = None) -> list[dict]:
        filas = self._db.execute(
            "SELECT encargo_id, etiqueta FROM grafo_nodos"
            " WHERE tipo='endpoint' AND LOWER(etiqueta) LIKE ?"
            " AND (? IS NULL OR encargo_id IN"
            " (SELECT id FROM encargos WHERE empresa_id = ?))"
            " ORDER BY encargo_id DESC, id LIMIT ?",
            (f"%{texto.lower()}%", empresa_id, empresa_id,
             max(1, int(limite)))).fetchall()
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
