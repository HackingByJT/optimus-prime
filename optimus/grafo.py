"""Grafo de activos propio y ligero (Fase 8).

Nodos objetivo/servicio/endpoint/hallazgo/credencial-de-laboratorio y
sus aristas, guardados en el mismo SQLite del estado (sin Neo4j: el
VPS de 8 GB comparte con el blanco). Se sincroniza desde lo ya
registrado —objetivos, tareas, eventos de acción y hallazgos— sin
tocar la red y sin guardar secretos: una credencial de laboratorio
confirmada es un nodo con el valor redactado, nunca la contraseña.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .estado import Estado

TIPOS_NODO = ("objetivo", "servicio", "endpoint", "hallazgo",
              "credencial_laboratorio", "ad_usuario", "ad_grupo",
              "ad_equipo", "ad_gpo", "ad_ou", "ad_dominio",
              "ad_contenedor", "ad_objeto",
              "ad_plantilla_certificado", "ad_ca")
_RE_URL = re.compile(r"https?://[^\s\"'<>)\]]+")
_RE_RUTA = re.compile(r"(?<![\w.-])(/[A-Za-z0-9._~%/-]{1,80})")


def _endpoint_de_url(url: str) -> tuple[str, str] | None:
    """(host:puerto, ruta) de una URL, o None si no parsea."""
    try:
        partes = urlparse(url.rstrip(".,;"))
    except ValueError:
        return None
    if not partes.hostname:
        return None
    puerto = partes.port or (443 if partes.scheme == "https" else 80)
    return f"{partes.hostname}:{puerto}", partes.path or "/"


def sincronizar_grafo(estado: Estado, encargo_id: int) -> dict:
    """Reconstruye/actualiza el grafo del encargo desde el estado.

    Idempotente: nodos y aristas son únicos por clave, así que
    sincronizar dos veces no duplica. Devuelve el grafo exportado.
    """
    estado.obtener_encargo(encargo_id)  # KeyError si no existe
    objetivos = estado.listar_objetivos(encargo_id)
    hallazgos = estado.listar_hallazgos(encargo_id)
    eventos = estado.listar_eventos(encargo_id)

    nodos_objetivo: dict[str, int] = {}
    nodos_servicio: dict[str, int] = {}

    def nodo_objetivo(valor: str) -> int:
        if valor not in nodos_objetivo:
            nodo = estado.registrar_nodo_grafo(
                encargo_id, "objetivo", valor, valor)
            nodos_objetivo[valor] = nodo.id
        return nodos_objetivo[valor]

    def nodo_servicio(host: str, puerto: int,
                      servicio: str = "") -> int:
        clave = f"{host}:{puerto}"
        if clave not in nodos_servicio:
            etiqueta = clave + (f" ({servicio})" if servicio else "")
            nodo = estado.registrar_nodo_grafo(
                encargo_id, "servicio", clave, etiqueta,
                {"host": host, "puerto": puerto,
                 "servicio": servicio or None})
            nodos_servicio[clave] = nodo.id
            estado.registrar_arista_grafo(
                encargo_id, nodo_objetivo(host), nodo.id, "expone")
        return nodos_servicio[clave]

    for objetivo in objetivos:
        nodo_objetivo(objetivo.valor)
        for puerto in objetivo.puertos:
            servicio = (objetivo.servicios.get(str(puerto), {})
                        .get("servicio", ""))
            nodo_servicio(objetivo.valor, puerto, servicio)

    # Endpoints vistos en argv de acciones ejecutadas/simuladas.
    nodos_endpoint: dict[str, int] = {}

    def nodo_endpoint(host_puerto: str, ruta: str) -> int:
        clave = f"{host_puerto}{ruta}"
        if clave not in nodos_endpoint:
            nodo = estado.registrar_nodo_grafo(
                encargo_id, "endpoint", clave, ruta,
                {"host_puerto": host_puerto, "ruta": ruta})
            nodos_endpoint[clave] = nodo.id
            host, _, puerto = host_puerto.rpartition(":")
            if host and puerto.isdigit():
                estado.registrar_arista_grafo(
                    encargo_id, nodo_servicio(host, int(puerto)),
                    nodo.id, "sirve")
        return nodos_endpoint[clave]

    # Solo endpoints de objetivos registrados: una cabecera Origin
    # ajena en el argv no es un activo del encargo.
    hosts_alcance = {o.valor for o in objetivos} | {
        h.host for h in hallazgos if h.host}
    for evento in eventos:
        argv = evento.datos.get("argv") if isinstance(
            evento.datos, dict) else None
        textos = []
        if isinstance(argv, list):
            textos = [str(a) for a in argv]
        for texto in textos:
            for url in _RE_URL.findall(texto):
                parsed = _endpoint_de_url(url)
                if parsed and parsed[0].rpartition(":")[0] \
                        in hosts_alcance:
                    nodo_endpoint(*parsed)

    for hallazgo in hallazgos:
        nodo_h = estado.registrar_nodo_grafo(
            encargo_id, "hallazgo", f"hallazgo:{hallazgo.id}",
            hallazgo.titulo,
            {"severidad": hallazgo.severidad, "cwe": hallazgo.cwe,
             "estado": hallazgo.estado, "host": hallazgo.host,
             "puerto": hallazgo.puerto})
        if hallazgo.host:
            origen = (nodo_servicio(hallazgo.host, hallazgo.puerto)
                      if hallazgo.puerto
                      else nodo_objetivo(hallazgo.host))
            estado.registrar_arista_grafo(
                encargo_id, origen, nodo_h.id, "tiene_hallazgo")
            # Endpoint citado en título/evidencia/descripción.
            texto = " ".join((hallazgo.titulo, hallazgo.descripcion,
                              hallazgo.evidencia))
            for url in _RE_URL.findall(texto):
                parsed = _endpoint_de_url(url)
                if parsed and parsed[0].startswith(hallazgo.host):
                    estado.registrar_arista_grafo(
                        encargo_id, nodo_endpoint(*parsed), nodo_h.id,
                        "afectado_por")
            for ruta in _RE_RUTA.findall(hallazgo.titulo):
                if hallazgo.puerto:
                    clave = f"{hallazgo.host}:{hallazgo.puerto}"
                    estado.registrar_arista_grafo(
                        encargo_id, nodo_endpoint(clave, ruta),
                        nodo_h.id, "afectado_por")
        titulo = hallazgo.titulo.lower()
        if any(c in titulo for c in (
                "credenciales por defecto", "credencial",
                "jwt alg=none", "jwt forjado", "hs256")):
            nodo_c = estado.registrar_nodo_grafo(
                encargo_id, "credencial_laboratorio",
                f"credencial:hallazgo:{hallazgo.id}",
                "credencial/token de laboratorio confirmado "
                "(valor redactado)",
                {"hallazgo": hallazgo.id, "valor": "[redactada]"})
            estado.registrar_arista_grafo(
                encargo_id, nodo_h.id, nodo_c.id, "usa_credencial")
    return exportar_grafo(estado, encargo_id)


def exportar_grafo(estado: Estado, encargo_id: int) -> dict:
    """Grafo como dict JSON: nodos, aristas y resumen por tipo."""
    estado.obtener_encargo(encargo_id)
    nodos = estado.listar_nodos_grafo(encargo_id)
    aristas = estado.listar_aristas_grafo(encargo_id)
    por_id = {n.id: n for n in nodos}
    resumen: dict[str, int] = {}
    for nodo in nodos:
        resumen[nodo.tipo] = resumen.get(nodo.tipo, 0) + 1
    return {
        "encargo_id": encargo_id,
        "nodos": [{"id": n.id, "tipo": n.tipo, "clave": n.clave,
                   "etiqueta": n.etiqueta, "datos": n.datos}
                  for n in nodos],
        "aristas": [{
            "id": a.id, "origen_id": a.origen_id,
            "destino_id": a.destino_id, "relacion": a.relacion,
            "origen": (por_id[a.origen_id].etiqueta
                       if a.origen_id in por_id else str(a.origen_id)),
            "destino": (por_id[a.destino_id].etiqueta
                        if a.destino_id in por_id
                        else str(a.destino_id)),
            "datos": a.datos} for a in aristas],
        "resumen": resumen,
        "total_nodos": len(nodos),
        "total_aristas": len(aristas),
    }


def vista_grafo(grafo: dict) -> str:
    """Vista de texto del grafo para CLI e informe."""
    lineas = [
        f"Grafo del encargo {grafo['encargo_id']}: "
        f"{grafo['total_nodos']} nodos, {grafo['total_aristas']} "
        "aristas",
    ]
    if grafo["resumen"]:
        lineas.append("  Por tipo: " + ", ".join(
            f"{tipo} {cantidad}"
            for tipo, cantidad in sorted(grafo["resumen"].items())))
    for nodo in grafo["nodos"]:
        lineas.append(f"  [{nodo['tipo']}] {nodo['etiqueta']}")
    for arista in grafo["aristas"]:
        lineas.append(
            f"  {arista['origen']} --{arista['relacion']}--> "
            f"{arista['destino']}")
    return "\n".join(lineas)
