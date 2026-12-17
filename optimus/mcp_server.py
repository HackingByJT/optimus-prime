"""Servidor MCP propio de Optimus Prime (Fase 5).

MCP sobre stdio con JSON-RPC 2.0, sin dependencias: ``initialize``,
``tools/list`` y ``tools/call``. Así Claude Code o Codex CLI operan
Optimus con la suscripción del operador, mientras el cerebro interno
sigue siendo DeepSeek con tope duro.

La disciplina no cambia por venir de MCP: crear un encargo exige un
contrato de alcance válido y cada acción propuesta pasa por la puerta.
Fuera del contrato: denegado y registrado, nunca ejecutado.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .benchmark import (MANIFIESTO_DEFECTO, cargar_manifiesto,
                        cargar_resultado, puntuar, tabla_puntuacion)
from .contrato import ContratoInvalido
from .especialistas import Reporte
from .estado import Estado
from .orquestador import Orquestador

PROTOCOLO = "2024-11-05"

_HERRAMIENTAS = [
    {
        "name": "encargo_crear",
        "description": (
            "Crea un encargo desde un contrato de alcance válido y "
            "genera el plan recon → web → reporte. Contrato inválido: "
            "error y no se crea nada. Solo objetivos autorizados."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "contrato": {"type": "object",
                             "description": "Contrato de alcance JSON"},
                "presupuesto_usd": {
                    "type": "number",
                    "description": "Tope duro de gasto en USD (opcional)"},
            },
            "required": ["contrato"],
        },
    },
    {
        "name": "encargo_estado",
        "description": "Resumen del encargo: tareas, hallazgos, "
                       "denegaciones y presupuesto.",
        "inputSchema": {
            "type": "object",
            "properties": {"encargo_id": {"type": "integer"}},
            "required": ["encargo_id"],
        },
    },
    {
        "name": "encargo_detener",
        "description": "Parada global: la puerta deniega todo desde "
                       "este momento.",
        "inputSchema": {
            "type": "object",
            "properties": {"encargo_id": {"type": "integer"}},
            "required": ["encargo_id"],
        },
    },
    {
        "name": "accion_proponer",
        "description": (
            "Pasa una acción por la puerta del contrato sin ejecutarla. "
            "Fuera de alcance, ventana o acción prohibida: denegada y "
            "registrada en la evidencia."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "encargo_id": {"type": "integer"},
                "host": {"type": "string"},
                "accion": {"type": "string"},
                "puerto": {"type": "integer"},
            },
            "required": ["encargo_id", "host", "accion"],
        },
    },
    {
        "name": "presupuesto_ver",
        "description": "Tope, gasto estimado, llamadas y tokens del encargo.",
        "inputSchema": {
            "type": "object",
            "properties": {"encargo_id": {"type": "integer"}},
            "required": ["encargo_id"],
        },
    },
    {
        "name": "presupuesto_fijar",
        "description": "Fija el tope duro de gasto del encargo en USD.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "encargo_id": {"type": "integer"},
                "tope_usd": {"type": "number"},
            },
            "required": ["encargo_id", "tope_usd"],
        },
    },
    {
        "name": "tarea_listar",
        "description": "Lista las tareas del plan por fases.",
        "inputSchema": {
            "type": "object",
            "properties": {"encargo_id": {"type": "integer"}},
            "required": ["encargo_id"],
        },
    },
    {
        "name": "hallazgo_listar",
        "description": "Lista los hallazgos por severidad.",
        "inputSchema": {
            "type": "object",
            "properties": {"encargo_id": {"type": "integer"}},
            "required": ["encargo_id"],
        },
    },
    {
        "name": "informe_generar",
        "description": "Genera el informe del encargo en español "
                       "(Markdown) desde estado y evidencia.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "encargo_id": {"type": "integer"},
                "salida": {"type": "string",
                           "description": "Ruta relativa opcional; "
                                          "defecto informe.md"},
            },
            "required": ["encargo_id"],
        },
    },
    {
        "name": "benchmark_puntuar",
        "description": "Puntúa una corrida (informe ARTEX, calidad JSON "
                       "u Optimus JSON) contra el manifiesto Juice Shop.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ruta": {"type": "string"},
                "nombre": {"type": "string"},
                "costo_usd": {"type": "number"},
                "manifiesto": {"type": "string"},
            },
            "required": ["ruta"],
        },
    },
]


class ServidorMCP:
    """Despacha mensajes JSON-RPC de MCP sobre el orquestador."""

    def __init__(self, estado: Estado, orquestador: Orquestador) -> None:
        self.estado = estado
        self.orquestador = orquestador

    # -- transporte ---------------------------------------------------------

    def servir(self, entrada: TextIO | None = None,
               salida: TextIO | None = None) -> None:
        entrada = entrada or sys.stdin
        salida = salida or sys.stdout
        for linea in entrada:
            linea = linea.strip()
            if not linea:
                continue
            try:
                mensaje = json.loads(linea)
            except json.JSONDecodeError:
                respuesta = self._error(None, -32700, "JSON no válido")
            else:
                respuesta = self.manejar(mensaje)
            if respuesta is not None:
                salida.write(json.dumps(respuesta, ensure_ascii=False)
                             + "\n")
                salida.flush()

    @staticmethod
    def _error(id_mensaje, codigo: int, mensaje: str) -> dict:
        return {"jsonrpc": "2.0", "id": id_mensaje,
                "error": {"code": codigo, "message": mensaje}}

    @staticmethod
    def _resultado(id_mensaje, resultado: dict) -> dict:
        return {"jsonrpc": "2.0", "id": id_mensaje, "result": resultado}

    def manejar(self, mensaje: dict) -> dict | None:
        metodo = mensaje.get("method", "")
        id_mensaje = mensaje.get("id")
        params = mensaje.get("params") or {}
        if metodo == "initialize":
            return self._resultado(id_mensaje, {
                "protocolVersion": params.get("protocolVersion", PROTOCOLO),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "optimus-prime",
                               "version": __version__},
            })
        if metodo.startswith("notifications/"):
            return None
        if metodo == "ping":
            return self._resultado(id_mensaje, {})
        if metodo == "tools/list":
            return self._resultado(id_mensaje,
                                   {"tools": _HERRAMIENTAS})
        if metodo == "tools/call":
            return self._llamar(id_mensaje, params)
        return self._error(id_mensaje, -32601,
                           f"método no soportado: {metodo}")

    # -- herramientas ---------------------------------------------------------

    def _llamar(self, id_mensaje, params: dict) -> dict:
        nombre = params.get("name", "")
        argumentos = params.get("arguments") or {}
        manejador = getattr(self, f"_tool_{nombre}", None)
        if manejador is None:
            return self._error(id_mensaje, -32602,
                               f"herramienta desconocida: {nombre}")
        try:
            datos = manejador(argumentos)
        except (KeyError, ValueError, TypeError, FileNotFoundError) as exc:
            return self._resultado(id_mensaje, {
                "content": [{"type": "text", "text": f"Error: {exc}"}],
                "isError": True,
            })
        return self._resultado(id_mensaje, {
            "content": [{"type": "text",
                         "text": json.dumps(datos, ensure_ascii=False,
                                            indent=2)}],
            "structuredContent": datos,
            "isError": False,
        })

    @staticmethod
    def _encargo_id(argumentos: dict) -> int:
        valor = argumentos.get("encargo_id")
        if not isinstance(valor, int) or isinstance(valor, bool):
            raise ValueError("encargo_id entero obligatorio")
        return valor

    def _tool_encargo_crear(self, argumentos: dict) -> dict:
        contrato = argumentos.get("contrato")
        if not isinstance(contrato, dict):
            raise ValueError(
                "contrato de alcance obligatorio: sin contrato válido "
                "Optimus no opera")
        try:
            encargo_id = self.orquestador.crear_encargo(contrato)
        except ContratoInvalido as exc:
            raise ValueError(
                "contrato NO válido: " + "; ".join(exc.errores)) from None
        tope = argumentos.get("presupuesto_usd")
        if tope is not None:
            self.orquestador.fijar_presupuesto(encargo_id, float(tope))
        return {"encargo_id": encargo_id,
                "tareas": len(self.estado.listar_tareas(encargo_id)),
                "presupuesto_usd": tope}

    def _tool_encargo_estado(self, argumentos: dict) -> dict:
        encargo_id = self._encargo_id(argumentos)
        resumen = self.estado.resumen(encargo_id)
        presupuesto = self.orquestador.presupuesto_de(encargo_id)
        resumen["presupuesto"] = (presupuesto.resumen()
                                  if presupuesto else None)
        return resumen

    def _tool_encargo_detener(self, argumentos: dict) -> dict:
        encargo_id = self._encargo_id(argumentos)
        self.orquestador.parada_global(encargo_id)
        return {"encargo_id": encargo_id, "detenido": True}

    def _tool_accion_proponer(self, argumentos: dict) -> dict:
        encargo_id = self._encargo_id(argumentos)
        decision = self.orquestador.proponer_accion(
            encargo_id, str(argumentos.get("host", "")),
            str(argumentos.get("accion", "")),
            puerto=argumentos.get("puerto"))
        return {"permitido": decision.permitido,
                "motivo": decision.motivo}

    def _tool_presupuesto_ver(self, argumentos: dict) -> dict:
        encargo_id = self._encargo_id(argumentos)
        presupuesto = self.orquestador.presupuesto_de(encargo_id)
        if presupuesto is None:
            return {"encargo_id": encargo_id, "tope_usd": None,
                    **self.estado.uso_llm(encargo_id)}
        return {"encargo_id": encargo_id, **presupuesto.resumen()}

    def _tool_presupuesto_fijar(self, argumentos: dict) -> dict:
        encargo_id = self._encargo_id(argumentos)
        tope = argumentos.get("tope_usd")
        if not isinstance(tope, (int, float)) or isinstance(tope, bool):
            raise ValueError("tope_usd numérico obligatorio")
        self.orquestador.fijar_presupuesto(encargo_id, float(tope))
        return {"encargo_id": encargo_id, "tope_usd": float(tope)}

    def _tool_tarea_listar(self, argumentos: dict) -> dict:
        encargo_id = self._encargo_id(argumentos)
        self.estado.obtener_encargo(encargo_id)
        return {"tareas": [
            {"id": t.id, "fase": t.fase, "especialista": t.especialista,
             "titulo": t.titulo, "host": t.host, "puerto": t.puerto,
             "estado": t.estado}
            for t in self.estado.listar_tareas(encargo_id)]}

    def _tool_hallazgo_listar(self, argumentos: dict) -> dict:
        encargo_id = self._encargo_id(argumentos)
        self.estado.obtener_encargo(encargo_id)
        return {"hallazgos": [
            {"id": h.id, "titulo": h.titulo, "severidad": h.severidad,
             "cwe": h.cwe, "host": h.host, "puerto": h.puerto,
             "estado": h.estado}
            for h in self.estado.listar_hallazgos(encargo_id)]}

    def _tool_informe_generar(self, argumentos: dict) -> dict:
        encargo_id = self._encargo_id(argumentos)
        salida = str(argumentos.get("salida") or "informe.md")
        if Path(salida).is_absolute() or ".." in Path(salida).parts:
            raise ValueError("salida debe ser una ruta relativa segura")
        destino = Reporte(self.orquestador).guardar_informe(
            encargo_id, salida)
        return {"informe": str(destino),
                "contenido": Path(destino).read_text(encoding="utf-8")}

    def _tool_benchmark_puntuar(self, argumentos: dict) -> dict:
        ruta = argumentos.get("ruta")
        if not isinstance(ruta, str) or not ruta:
            raise ValueError("ruta del resultado obligatoria")
        manifiesto = cargar_manifiesto(
            argumentos.get("manifiesto") or MANIFIESTO_DEFECTO)
        resultado = cargar_resultado(
            ruta, nombre=argumentos.get("nombre"),
            costo_usd=argumentos.get("costo_usd"))
        puntuacion = puntuar(resultado, manifiesto)
        return {"puntuacion": puntuacion,
                "tabla": tabla_puntuacion(puntuacion)}
