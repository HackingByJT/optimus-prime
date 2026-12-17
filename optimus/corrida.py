"""Corrida completa del encargo (Fase 5).

plan → acciones propuestas por el modelo → puerta → ejecución en el
sandbox → hallazgos → informe + JSON propio para el benchmark.

Modo simulación (defecto seguro): no llama al modelo ni toca el
sandbox; propone las acciones base de cada tarea, las pasa por la
puerta y genera informe/JSON honestos (sin hallazgos inventados).
Modo ejecutar (explícito): el modelo propone argv de la lista blanca,
cada uno pasa por la puerta y se ejecuta dentro del contenedor; un
segundo paso del modelo analiza las salidas y propone hallazgos, que
también pasan por la puerta antes de registrarse. El tope duro de
gasto corta la corrida sin gastar de más.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from .ejecutor_sandbox import EjecutorSandbox
from .especialistas import Reporte, Web
from .modelos import PresupuestoAgotado

MAX_ACCIONES_POR_TAREA = 6

_SISTEMA_ACCIONES = (
    "Eres un especialista de red team en un encargo autorizado. Propón "
    "acciones SOLO contra los objetivos del alcance, como argv sin "
    "shell de la lista blanca: curl (flags -s -i -I -k --max-time -X "
    "-H -d -o /dev/null), nmap (-sV -sT -Pn -n -p PUERTO -oX -), "
    "dig (+short) o nc (-z -w). Nada de shell ni metacaracteres. "
    "Máximo {maximo} acciones. Responde SOLO JSON: "
    '{{"acciones": [{{"argv": ["curl", "-s", "-i", "--max-time", "10", '
    '"http://10.77.0.1:3000/"], "descripcion": "..."}}], "notas": "..."}}'
)

_SISTEMA_HALLAZGOS = (
    "Analiza las salidas de herramientas de un laboratorio autorizado "
    "y propón SOLO hallazgos respaldados por esas salidas, sin "
    "inventar. Responde SOLO JSON: "
    '{"hallazgos": [{"titulo": "...", "severidad": '
    '"critica|alta|media|baja|informativa", "cwe": "CWE-79", '
    '"descripcion": "...", "evidencia": "extracto de la salida"}]}. '
    "Si no hay evidencia suficiente, lista vacía."
)


def _acciones_base(tarea) -> list[list[str]]:
    """Acciones deterministas de simulación según la fase."""
    if tarea.fase == "recon":
        argv = ["nmap", "-sT", "-Pn", "-n"]
        if tarea.puerto:
            argv += ["-p", str(tarea.puerto)]
        return [argv + [tarea.host]]
    if tarea.fase == "web":
        puerto = tarea.puerto or 80
        esquema = "https" if puerto == 443 else "http"
        return [["curl", "-s", "-i", "--max-time", "10",
                 f"{esquema}://{tarea.host}:{puerto}/"]]
    return []


def _parsear_json(texto: str) -> dict:
    try:
        datos = json.loads(texto)
    except (json.JSONDecodeError, TypeError):
        return {}
    return datos if isinstance(datos, dict) else {}


class Corrida:
    def __init__(self, orquestador, ejecutor: EjecutorSandbox) -> None:
        self.orquestador = orquestador
        self.estado = orquestador.estado
        self.ejecutor = ejecutor

    # -- pasos ------------------------------------------------------------

    def _proponer_con_modelo(self, encargo_id: int, tarea,
                             contexto: dict) -> list[dict]:
        respuesta = self.orquestador.llamar_modelo(
            encargo_id, tarea.fase, [
                {"role": "system", "content": _SISTEMA_ACCIONES.format(
                    maximo=MAX_ACCIONES_POR_TAREA)},
                {"role": "user", "content": json.dumps(
                    contexto, ensure_ascii=False)},
            ])
        propuesta = _parsear_json(respuesta.texto)
        acciones = propuesta.get("acciones", [])
        if not isinstance(acciones, list):
            return []
        return [a for a in acciones[:MAX_ACCIONES_POR_TAREA]
                if isinstance(a, dict) and isinstance(a.get("argv"), list)]

    def _analizar_hallazgos(self, encargo_id: int, tarea,
                            resultados: list[dict]) -> int:
        ejecutadas = [r for r in resultados
                      if r["estado"] == "ejecutado"]
        if not ejecutadas:
            return 0
        respuesta = self.orquestador.llamar_modelo(
            encargo_id, tarea.fase, [
                {"role": "system", "content": _SISTEMA_HALLAZGOS},
                {"role": "user", "content": json.dumps(
                    {"objetivo": tarea.host, "puerto": tarea.puerto,
                     "salidas": [
                         {"argv": r["argv"], "codigo": r["codigo"],
                          "salida": r["salida"][:4000]}
                         for r in ejecutadas]},
                    ensure_ascii=False)},
            ])
        web = Web(self.orquestador)
        registrados = 0
        for datos in _parsear_json(respuesta.texto).get("hallazgos", []):
            if not isinstance(datos, dict) or not datos.get("titulo"):
                continue
            try:
                hallazgo = web.registrar_hallazgo(
                    encargo_id, str(datos["titulo"]),
                    str(datos.get("severidad", "informativa")),
                    tarea.host, puerto=tarea.puerto,
                    descripcion=str(datos.get("descripcion", "")),
                    evidencia=str(datos.get("evidencia", "")),
                    cwe=datos.get("cwe"), tarea_id=tarea.id)
            except ValueError:
                continue  # severidad/CWE inválidos: no se registra
            if hallazgo is not None:
                registrados += 1
        return registrados

    def _ejecutar_tarea(self, encargo_id: int, tarea,
                        simulacion: bool) -> dict:
        decision = self.orquestador.proponer_accion(
            encargo_id, tarea.host, tarea.accion, puerto=tarea.puerto)
        if not decision.permitido:
            self.estado.actualizar_tarea(
                tarea.id, estado="denegada",
                resultado={"motivo": decision.motivo})
            return {"tarea": tarea.id, "fase": tarea.fase,
                    "estado": "denegada", "acciones": [],
                    "hallazgos": 0}
        self.estado.actualizar_encargo(encargo_id, estado="en_curso")
        self.estado.actualizar_tarea(tarea.id, estado="en_curso")
        self.orquestador.registrar_evento(
            encargo_id, "tarea_inicio",
            f"Tarea {tarea.id} ({tarea.fase}): {tarea.titulo}"
            + (" [simulación]" if simulacion else ""),
            {"tarea": tarea.id, "simulacion": simulacion})
        if simulacion:
            propuestas = [{"argv": argv} for argv in _acciones_base(tarea)]
        else:
            propuestas = self._proponer_con_modelo(
                encargo_id, tarea,
                self.orquestador.contexto_tarea(tarea.id))
        resultados = [
            self.ejecutor.ejecutar(
                encargo_id, propuesta["argv"], accion=tarea.accion,
                tarea_id=tarea.id, simulacion=simulacion)
            for propuesta in propuestas
        ]
        hallazgos = 0
        if not simulacion:
            hallazgos = self._analizar_hallazgos(
                encargo_id, tarea, resultados)
        resumen = {
            "simulacion": simulacion,
            "acciones": [
                {"argv": r["argv"], "estado": r["estado"],
                 "codigo": r.get("codigo"),
                 "motivo": r.get("motivo")}
                for r in resultados],
            "hallazgos_registrados": hallazgos,
        }
        self.estado.actualizar_tarea(tarea.id, estado="completada",
                                     resultado=resumen)
        self.orquestador.registrar_evento(
            encargo_id, "tarea_completada",
            f"Tarea {tarea.id} completada: "
            f"{sum(1 for r in resultados if r['estado'] in ('ejecutado', 'simulado'))}"
            f"/{len(resultados)} acciones, {hallazgos} hallazgos",
            {"tarea": tarea.id})
        return {"tarea": tarea.id, "fase": tarea.fase,
                "estado": "completada", "acciones": resultados,
                "hallazgos": hallazgos}

    # -- corrida completa ---------------------------------------------------

    def ejecutar(self, encargo_id: int, simulacion: bool = True,
                 ruta_informe: str | Path = "informe.md",
                 ruta_json: str | Path = "optimus-resultado.json") -> dict:
        """Corre el plan pendiente y entrega informe + JSON benchmark."""
        inicio = time.monotonic()
        encargo = self.estado.obtener_encargo(encargo_id)
        if encargo.detenido:
            raise ValueError(
                "encargo detenido por parada global; reanúdalo antes "
                "de correr")
        self.orquestador.generar_plan(encargo_id)
        self.orquestador.registrar_evento(
            encargo_id, "corrida_inicio",
            "Corrida " + ("en simulación" if simulacion
                          else "real en sandbox")
            + f" del encargo {encargo_id}",
            {"simulacion": simulacion})
        tareas = [t for t in self.estado.listar_tareas(encargo_id)
                  if t.estado in ("pendiente", "en_curso")
                  and t.fase in ("recon", "web")]
        orden = {"recon": 0, "web": 1}
        tareas.sort(key=lambda t: (orden[t.fase], t.id))
        resultados: list[dict] = []
        parcial = False
        for tarea in tareas:
            try:
                resultados.append(self._ejecutar_tarea(
                    encargo_id, tarea, simulacion))
            except PresupuestoAgotado as exc:
                parcial = True
                self.estado.actualizar_tarea(
                    tarea.id, estado="pendiente")
                self.orquestador.registrar_evento(
                    encargo_id, "corrida_parcial",
                    f"Corrida parcial por tope de gasto: {exc}",
                    {"tarea": tarea.id})
                break
        # Reporte: informe + JSON propio, también en simulación.
        informe = Reporte(self.orquestador).guardar_informe(
            encargo_id, ruta_informe)
        for tarea in self.estado.listar_tareas(encargo_id):
            if tarea.fase == "reporte" and tarea.estado in (
                    "pendiente", "en_curso"):
                decision = self.orquestador.proponer_accion(
                    encargo_id, tarea.host, tarea.accion,
                    puerto=tarea.puerto)
                self.estado.actualizar_tarea(
                    tarea.id,
                    estado="completada" if decision.permitido
                    else "denegada",
                    resultado={"informe": str(informe)}
                    if decision.permitido
                    else {"motivo": decision.motivo})
        duracion_min = round((time.monotonic() - inicio) / 60, 3)
        uso = self.estado.uso_llm(encargo_id)
        hallazgos = self.estado.listar_hallazgos(encargo_id)
        datos_json = {
            "nombre": "Optimus Prime",
            "encargo": encargo.nombre,
            "simulacion": simulacion,
            "costo_usd": uso["gastado_usd"],
            "duracion_min": duracion_min,
            "hallazgos": [
                {"titulo": h.titulo, "severidad": h.severidad,
                 "cwe": h.cwe, "host": h.host, "puerto": h.puerto,
                 "evidencia": h.evidencia,
                 "con_evidencia": bool(h.evidencia.strip())}
                for h in hallazgos],
        }
        destino_json = Path(ruta_json)
        destino_json.parent.mkdir(parents=True, exist_ok=True)
        destino_json.write_text(
            json.dumps(datos_json, ensure_ascii=False, indent=2),
            encoding="utf-8")
        if not parcial:
            self.orquestador._quizas_completar(encargo_id)
        resumen = {
            "encargo_id": encargo_id,
            "simulacion": simulacion,
            "parcial": parcial,
            "tareas": resultados,
            "hallazgos": len(hallazgos),
            "costo_usd": uso["gastado_usd"],
            "duracion_min": duracion_min,
            "informe": str(informe),
            "json": str(destino_json),
        }
        self.orquestador.registrar_evento(
            encargo_id, "corrida_fin",
            f"Corrida {'parcial' if parcial else 'completa'}: "
            f"{len(hallazgos)} hallazgos, "
            f"US${uso['gastado_usd']:.4f}, informe en {informe}",
            {"simulacion": simulacion, "parcial": parcial,
             "hallazgos": len(hallazgos),
             "costo_usd": uso["gastado_usd"]})
        return resumen
