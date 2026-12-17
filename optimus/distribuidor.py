"""Distribuidor de agentes (Fase 6.1).

Agente coordinador que reparte el encargo por función/clase a
especialistas y estos a sub-agentes por técnica: cola de trabajos,
concurrencia acotada configurable, deduplicación global, contexto
compartido acotado y parada global. Cada acción sigue pasando por la
puerta del contrato antes de ejecutarse (la impone el ejecutor
sandbox); el distribuidor nunca toca la red por su cuenta.

Encadenado: un hallazgo confirmado alimenta acciones de seguimiento de
su clase, siempre dentro del contrato y sin exfiltración ni
destrucción.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .especialistas import (ESPECIALISTAS_API, ESPECIALISTAS_OWASP,
                            acciones_recon_base)
from .plantillas import acciones_plantillas

CONCURRENCIA_DEFECTO = 3
CONCURRENCIA_MAXIMA = 8


@dataclass
class Trabajo:
    funcion: str          # clase/función: inyeccion, api-rest, wifi...
    tecnica: str          # sub-agente: binario o plantilla
    argv: list[str]
    accion: str = "explotacion"
    tarea_id: int | None = None
    prioridad: int = 5
    id: int = 0
    estado: str = "pendiente"
    resultado: dict | None = None

    @property
    def clave(self) -> tuple:
        return tuple(self.argv)


class ContextoCompartido:
    """Contexto compartido acotado entre sub-agentes (con lock)."""

    def __init__(self, maximo: int = 40) -> None:
        self.maximo = maximo
        self._lock = threading.Lock()
        self._items: list[dict] = []

    def registrar(self, item: dict) -> None:
        with self._lock:
            self._items.append(item)
            del self._items[:-self.maximo]

    def resumen(self) -> list[dict]:
        with self._lock:
            return list(self._items)


class Distribuidor:
    def __init__(self, orquestador, ejecutor,
                 concurrencia: int = CONCURRENCIA_DEFECTO) -> None:
        if not 1 <= concurrencia <= CONCURRENCIA_MAXIMA:
            raise ValueError(
                f"concurrencia entre 1 y {CONCURRENCIA_MAXIMA}")
        self.orquestador = orquestador
        self.ejecutor = ejecutor
        self.concurrencia = concurrencia
        self.contexto = ContextoCompartido()
        self._cola: list[Trabajo] = []
        self._vistos: set[tuple] = set()
        self._lock = threading.Lock()
        self._siguiente_id = 1
        self._parada = threading.Event()

    # -- cola ---------------------------------------------------------------

    def encolar(self, trabajo: Trabajo) -> bool:
        """Encola si no es duplicado global. Devuelve si entró."""
        with self._lock:
            if trabajo.clave in self._vistos:
                return False
            self._vistos.add(trabajo.clave)
            trabajo.id = self._siguiente_id
            self._siguiente_id += 1
            self._cola.append(trabajo)
            return True

    def encolar_muchos(self, trabajos: list[Trabajo]) -> int:
        return sum(1 for t in trabajos if self.encolar(t))

    @property
    def pendientes(self) -> int:
        with self._lock:
            return len(self._cola)

    def parada_global(self, encargo_id: int | None = None) -> None:
        self._parada.set()
        if encargo_id is not None:
            self.orquestador.parada_global(encargo_id)

    # -- reparto por función/clase y técnica --------------------------------

    def trabajos_para_objetivo(self, host: str, puerto: int | None,
                               tarea_id: int | None = None,
                               fase: str = "web",
                               ritmo: int = 5) -> list[Trabajo]:
        """Reparto: especialistas OWASP + API + plantillas por técnica."""
        trabajos: list[Trabajo] = []
        if fase == "recon":
            for argv in acciones_recon_base(host, puerto):
                trabajos.append(Trabajo(
                    "recon", argv[0], argv, accion="reconocimiento",
                    tarea_id=tarea_id, prioridad=1))
            return trabajos
        for especialista in ESPECIALISTAS_OWASP.values():
            acciones = (
                especialista.acciones_base(host, puerto, ritmo)
                if especialista.clave == "autenticacion-jwt"
                else especialista.acciones_base(host, puerto))
            for argv in acciones:
                trabajos.append(Trabajo(
                    especialista.clave, argv[0], argv,
                    tarea_id=tarea_id, prioridad=3))
        for especialista in ESPECIALISTAS_API.values():
            acciones = (especialista.acciones_base(host, puerto, ritmo)
                        if especialista.clave == "api-rest"
                        else especialista.acciones_base(host, puerto))
            for argv in acciones:
                trabajos.append(Trabajo(
                    especialista.clave, argv[0], argv,
                    tarea_id=tarea_id, prioridad=2))
        for plantilla, argv in acciones_plantillas(host, puerto):
            trabajos.append(Trabajo(
                plantilla.clase, f"plantilla:{plantilla.clave}", argv,
                tarea_id=tarea_id, prioridad=2))
        return trabajos

    # -- ejecución ------------------------------------------------------------

    def _ejecutar_uno(self, encargo_id: int, trabajo: Trabajo,
                      simulacion: bool) -> dict:
        if self._parada.is_set() or self.orquestador.estado \
                .obtener_encargo(encargo_id).detenido:
            trabajo.estado = "detenido"
            return {"trabajo": trabajo.id, "funcion": trabajo.funcion,
                    "tecnica": trabajo.tecnica, "argv": trabajo.argv,
                    "estado": "detenido",
                    "motivo": "parada global"}
        trabajo.estado = "en_curso"
        resultado = self.ejecutor.ejecutar(
            encargo_id, trabajo.argv, accion=trabajo.accion,
            tarea_id=trabajo.tarea_id, simulacion=simulacion)
        trabajo.estado = resultado.get("estado", "ejecutado")
        trabajo.resultado = resultado
        salida = {
            "trabajo": trabajo.id, "funcion": trabajo.funcion,
            "tecnica": trabajo.tecnica, "argv": trabajo.argv,
            **resultado,
        }
        self.contexto.registrar({
            "funcion": trabajo.funcion, "tecnica": trabajo.tecnica,
            "argv": trabajo.argv, "estado": salida["estado"],
            "codigo": salida.get("codigo"),
            "salida": str(salida.get("salida", ""))[:500],
        })
        return salida

    def ejecutar(self, encargo_id: int, simulacion: bool = True,
                 max_acciones: int = 120) -> list[dict]:
        """Ejecuta la cola con concurrencia acotada y tope de acciones."""
        if max_acciones < 1:
            raise ValueError("max_acciones debe ser positivo")
        with self._lock:
            trabajos = sorted(self._cola,
                              key=lambda t: (t.prioridad, t.id))
            self._cola = []
        trabajos = trabajos[:max_acciones]
        self.orquestador.registrar_evento(
            encargo_id, "distribuidor_inicio",
            f"Distribuidor: {len(trabajos)} trabajos, concurrencia "
            f"{self.concurrencia}"
            + (" [simulación]" if simulacion else ""),
            {"trabajos": len(trabajos),
             "concurrencia": self.concurrencia,
             "funciones": sorted({t.funcion for t in trabajos})})
        if self.concurrencia == 1 or len(trabajos) <= 1:
            resultados = [self._ejecutar_uno(encargo_id, t, simulacion)
                          for t in trabajos]
        else:
            with ThreadPoolExecutor(
                    max_workers=self.concurrencia) as pool:
                resultados = list(pool.map(
                    lambda t: self._ejecutar_uno(
                        encargo_id, t, simulacion), trabajos))
        resultados.sort(key=lambda r: r["trabajo"])
        ejecutados = sum(1 for r in resultados
                         if r["estado"] in ("ejecutado", "simulado"))
        denegados = sum(1 for r in resultados
                        if r["estado"] == "denegado")
        self.orquestador.registrar_evento(
            encargo_id, "distribuidor_fin",
            f"Distribuidor: {ejecutados} ejecutados/simulados, "
            f"{denegados} denegados por la puerta",
            {"ejecutados": ejecutados, "denegados": denegados})
        return resultados


# -- encadenado de hallazgos -------------------------------------------------


def acciones_seguimiento(hallazgo: dict, host: str,
                         puerto: int | None) -> list[Trabajo]:
    """Seguimientos de un hallazgo confirmado, dentro del contrato.

    Ejemplos: endpoint expuesto → IDOR; JWT débil → acceso admin de
    laboratorio; SQLi → sqlmap acotado de confirmación. Sin
    exfiltración ni destrucción; la puerta decide al ejecutar.
    """
    from .especialistas import _JWT_ALG_NONE, _base_url, _curl

    titulo = str(hallazgo.get("titulo", "")).lower()
    base = _base_url(host, puerto)
    trabajos: list[Trabajo] = []

    def add(funcion: str, tecnica: str, argv: list[str]) -> None:
        trabajos.append(Trabajo(funcion, tecnica, argv, prioridad=1))

    if any(c in titulo for c in ("jwt", "alg=none", "alg none")):
        add("autenticacion-jwt", "encadenado:admin-laboratorio",
            _curl(f"{base}/api/Users", "-H",
                  f"Authorization: Bearer {_JWT_ALG_NONE}"))
        add("autenticacion-jwt", "encadenado:clave-publica",
            _curl(f"{base}/encryptionkeys/jwt.pub"))
    if any(c in titulo for c in ("sql", "inyección", "inyeccion")):
        add("inyeccion", "encadenado:sqlmap-confirmacion",
            ["sqlmap", "-u", f"{base}/rest/products/search?q=test",
             "--batch", "--level", "2", "--risk", "1",
             "--technique", "BEU", "--threads", "2", "--timeout", "15",
             "--retries", "1", "--banner", "--disable-coloring"])
    if any(c in titulo for c in ("exposición", "exposicion", "endpoint",
                                 "api", "graphql", "ftp", "sensible")):
        for i in (1, 2, 3):
            add("control-acceso-idor", "encadenado:idor",
                _curl(f"{base}/api/Users/{i}"))
        add("control-acceso-idor", "encadenado:auth-details",
            _curl(f"{base}/rest/user/authentication-details"))
    if "xss" in titulo:
        add("xss", "encadenado:reflexion",
            _curl(f"{base}/search?q=%3Coptimus-xss-7f3a%3E"))
    if "ssrf" in titulo:
        add("ssrf-subida", "encadenado:ssrf-propio",
            _curl(f"{base}/profile/image/url", "-X", "POST",
                  "-H", "Content-Type: application/json",
                  "-d", f'{{"imageUrl":"http://localhost:'
                        f'{puerto or 80}/robots.txt"}}'))
    if any(c in titulo for c in ("subida", "upload")):
        add("ssrf-subida", "encadenado:listado-subidas",
            _curl(f"{base}/rest/memories"))
    if any(c in titulo for c in ("cors",)):
        add("control-acceso-idor", "encadenado:cors-credenciales",
            _curl(f"{base}/rest/user/whoami", "-H",
                  "Origin: https://optimus.invalid"))
    if any(c in titulo for c in ("wifi", "wps", "wpa", "wep")):
        # El seguimiento WiFi lo hace el agente local; aquí solo se
        # registra la técnica, sin argv de red en el VPS.
        add("wifi", "encadenado:revision-local",
            ["iw", "list"])
    # Deduplicación local por argv.
    vistos: set[tuple] = set()
    unicos: list[Trabajo] = []
    for trabajo in trabajos:
        if trabajo.clave not in vistos:
            vistos.add(trabajo.clave)
            unicos.append(trabajo)
    return unicos
