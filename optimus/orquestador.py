"""Orquestador de encargos (Fase 2): plan, reparto y puerta en cada acción.

El orquestador convierte un contrato de alcance válido en un encargo con
plan por fases (recon → web → reporte), reparte tareas a especialistas
con contexto acotado y hace pasar **cada** acción por la puerta de
seguridad. Lo que está fuera del alcance se deniega y queda registrado
en el estado y en la cadena de evidencia SHA-256.

Los ejecutores de tareas son inyectables: en producción serán los
especialistas contra el sandbox; en pruebas, funciones locales. El
orquestador en sí no toca la red.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from .contrato import ContratoAlcance, validar_contrato
from .estado import Estado, Tarea
from .evidencia import registrar as registrar_evidencia
from .puerta import Decision, PuertaSeguridad

FASES = ("recon", "web", "reporte")
# Acción del contrato que gobierna cada fase del plan.
_ACCION_FASE = {"recon": "reconocimiento", "web": "explotacion",
                "reporte": "reporte"}
_ESPECIALISTA_FASE = {"recon": "recon", "web": "web", "reporte": "reporte"}

# Un ejecutor recibe el contexto acotado de la tarea y devuelve un dict
# de resultado (o texto, que se envuelve en {"salida": ...}).
EjecutorTarea = Callable[[dict], dict | str]


class Orquestador:
    def __init__(self, estado: Estado,
                 ruta_evidencia: str | Path | None = None) -> None:
        self.estado = estado
        self.ruta_evidencia = Path(ruta_evidencia) if ruta_evidencia else None
        self._puertas: dict[int, PuertaSeguridad] = {}

    # -- creación y plan --------------------------------------------------

    def crear_encargo(self, contrato: ContratoAlcance | dict) -> int:
        """Crea el encargo desde un contrato válido y genera su plan.

        Un dict se valida con ``validar_contrato``; si no es válido lanza
        ``ContratoInvalido`` y no se crea nada.
        """
        if isinstance(contrato, dict):
            contrato = validar_contrato(contrato)
        datos = contrato.datos_crudos or self._contrato_a_dict(contrato)
        encargo = self.estado.crear_encargo(contrato.nombre, datos)
        for objetivo in contrato.objetivos:
            self.estado.registrar_objetivo(
                encargo.id, objetivo.tipo, objetivo.valor,
                puertos=list(objetivo.puertos), origen="contrato",
            )
        self._puertas[encargo.id] = PuertaSeguridad(contrato)
        self.registrar_evento(
            encargo.id, "encargo_creado",
            f"Encargo creado: {contrato.nombre}",
            {"autorizacion": contrato.autorizacion_referencia,
             "objetivos": [o.valor for o in contrato.objetivos]},
        )
        self.generar_plan(encargo.id)
        return encargo.id

    @staticmethod
    def _contrato_a_dict(contrato: ContratoAlcance) -> dict:
        return {
            "nombre": contrato.nombre,
            "autorizacion": {
                "referencia": contrato.autorizacion_referencia,
                "otorgada_por": contrato.autorizacion_otorgada_por,
                "fecha": contrato.autorizacion_fecha,
            },
            "objetivos": [
                {"tipo": o.tipo, "valor": o.valor, "puertos": list(o.puertos)}
                for o in contrato.objetivos
            ],
            "ventana": {"inicio": contrato.ventana_inicio.isoformat(),
                        "fin": contrato.ventana_fin.isoformat()},
            "acciones_permitidas": sorted(contrato.acciones_permitidas),
            "acciones_prohibidas": sorted(contrato.acciones_prohibidas),
            "limites": {
                "max_peticiones_por_segundo":
                    contrato.max_peticiones_por_segundo
            },
        }

    def contrato_de(self, encargo_id: int) -> ContratoAlcance:
        """Reconstruye y revalida el contrato guardado en el estado."""
        return validar_contrato(self.estado.obtener_encargo(encargo_id).contrato)

    def generar_plan(self, encargo_id: int) -> list[Tarea]:
        """Plan por fases: recon y web por objetivo, reporte al final.

        Idempotente: si el encargo ya tiene tareas, devuelve las
        existentes sin duplicar.
        """
        existentes = self.estado.listar_tareas(encargo_id)
        if existentes:
            return existentes
        contrato = self.contrato_de(encargo_id)
        tareas: list[Tarea] = []
        for objetivo in contrato.objetivos:
            puerto = objetivo.puertos[0] if objetivo.puertos else None
            tareas.append(self.estado.crear_tarea(
                encargo_id, "recon", "recon",
                f"Inventario de activos y puertos: {objetivo.valor}",
                _ACCION_FASE["recon"],
                descripcion="Descubrir servicios en el objetivo autorizado "
                            "y registrar el inventario en el estado.",
                host=objetivo.valor, puerto=puerto,
            ))
        for objetivo in contrato.objetivos:
            puerto = objetivo.puertos[0] if objetivo.puertos else None
            tareas.append(self.estado.crear_tarea(
                encargo_id, "web", "web",
                f"Comprobaciones web autorizadas: {objetivo.valor}",
                _ACCION_FASE["web"],
                descripcion="Comprobaciones web dentro del alcance; cada "
                            "hallazgo con severidad, CWE y evidencia.",
                host=objetivo.valor, puerto=puerto,
            ))
        primero = contrato.objetivos[0]
        tareas.append(self.estado.crear_tarea(
            encargo_id, "reporte", "reporte",
            "Informe del encargo en español",
            _ACCION_FASE["reporte"],
            descripcion="Generar informe.md desde el estado y la evidencia.",
            host=primero.valor,
            puerto=primero.puertos[0] if primero.puertos else None,
        ))
        self.registrar_evento(
            encargo_id, "plan_generado",
            f"Plan generado: {len(tareas)} tareas "
            f"({' → '.join(FASES)})",
            {"tareas": [t.id for t in tareas]},
        )
        return tareas

    # -- puerta -----------------------------------------------------------

    def _puerta(self, encargo_id: int) -> PuertaSeguridad:
        if encargo_id not in self._puertas:
            puerta = PuertaSeguridad(self.contrato_de(encargo_id))
            if self.estado.obtener_encargo(encargo_id).detenido:
                puerta.detener()
            self._puertas[encargo_id] = puerta
        return self._puertas[encargo_id]

    def proponer_accion(self, encargo_id: int, host: str, accion: str,
                        puerto: int | None = None,
                        ahora: datetime | None = None) -> Decision:
        """Pasa una acción por la puerta; la denegación queda registrada."""
        decision = self._puerta(encargo_id).autorizar(
            host, accion, puerto=puerto, ahora=ahora
        )
        if not decision.permitido:
            destino = host if puerto is None else f"{host}:{puerto}"
            self.registrar_evento(
                encargo_id, "denegacion",
                f"Acción denegada: {accion} contra {destino} — "
                f"{decision.motivo}",
                {"host": host, "puerto": puerto, "accion": accion,
                 "motivo": decision.motivo},
            )
        return decision

    def parada_global(self, encargo_id: int) -> None:
        """Detiene el encargo: la puerta deniega todo desde este momento."""
        self._puerta(encargo_id).detener()
        self.estado.actualizar_encargo(encargo_id, estado="detenido",
                                       detenido=True)
        self.registrar_evento(encargo_id, "parada_global",
                              "Parada global activada por el operador")

    def reanudar(self, encargo_id: int) -> int:
        """Reanuda desde el estado persistido. Devuelve tareas pendientes.

        Las tareas que quedaron ``en_curso`` (proceso interrumpido)
        vuelven a ``pendiente`` para ejecutarse de nuevo.
        """
        for tarea in self.estado.listar_tareas(encargo_id, estado="en_curso"):
            self.estado.actualizar_tarea(tarea.id, estado="pendiente")
        self.estado.actualizar_encargo(encargo_id, estado="en_curso",
                                       detenido=False)
        self._puertas.pop(encargo_id, None)  # puerta fresca, sin parada
        pendientes = len(self.estado.listar_tareas(encargo_id,
                                                   estado="pendiente"))
        self.registrar_evento(
            encargo_id, "encargo_reanudado",
            f"Encargo reanudado desde el estado: {pendientes} tareas "
            "pendientes",
            {"pendientes": pendientes},
        )
        return pendientes

    # -- ejecución --------------------------------------------------------

    def contexto_tarea(self, tarea_id: int) -> dict:
        """Contexto acotado para el especialista: solo lo de su tarea.

        Incluye el resumen del contrato (alcance y acciones), los
        objetivos conocidos y los hallazgos previos, sin arrastrar el
        historial completo del encargo.
        """
        tarea = self.estado.obtener_tarea(tarea_id)
        contrato = self.contrato_de(tarea.encargo_id)
        return {
            "encargo_id": tarea.encargo_id,
            "encargo": contrato.nombre,
            "tarea": {
                "id": tarea.id, "fase": tarea.fase,
                "especialista": tarea.especialista, "titulo": tarea.titulo,
                "descripcion": tarea.descripcion, "host": tarea.host,
                "puerto": tarea.puerto, "accion": tarea.accion,
            },
            "alcance": {
                "objetivos": [
                    {"tipo": o.tipo, "valor": o.valor,
                     "puertos": list(o.puertos)}
                    for o in contrato.objetivos
                ],
                "acciones_permitidas": sorted(contrato.acciones_permitidas),
                "acciones_prohibidas": sorted(contrato.acciones_prohibidas),
                "max_peticiones_por_segundo":
                    contrato.max_peticiones_por_segundo,
            },
            "objetivos_conocidos": [
                {"valor": o.valor, "puertos": o.puertos,
                 "servicios": o.servicios, "origen": o.origen}
                for o in self.estado.listar_objetivos(tarea.encargo_id)
            ],
            "hallazgos_previos": [
                {"titulo": h.titulo, "severidad": h.severidad,
                 "host": h.host, "puerto": h.puerto}
                for h in self.estado.listar_hallazgos(tarea.encargo_id)
            ],
        }

    def ejecutar_tarea(self, tarea_id: int,
                       ejecutor: EjecutorTarea) -> Tarea:
        """Ejecuta una tarea pasando primero por la puerta.

        Fuera de alcance, fuera de ventana o con parada global: la tarea
        queda ``denegada``, el ejecutor no se llama y la denegación
        queda en estado y evidencia.
        """
        tarea = self.estado.obtener_tarea(tarea_id)
        if tarea.host is None:
            decision = Decision(False, "tarea sin objetivo definido")
            self.registrar_evento(
                tarea.encargo_id, "denegacion",
                f"Tarea {tarea.id} denegada: {decision.motivo}",
                {"tarea": tarea.id},
            )
        else:
            decision = self.proponer_accion(
                tarea.encargo_id, tarea.host, tarea.accion,
                puerto=tarea.puerto,
            )
        if not decision.permitido:
            return self.estado.actualizar_tarea(
                tarea.id, estado="denegada",
                resultado={"motivo": decision.motivo},
            )
        self.estado.actualizar_encargo(tarea.encargo_id, estado="en_curso")
        self.estado.actualizar_tarea(tarea.id, estado="en_curso")
        self.registrar_evento(
            tarea.encargo_id, "tarea_inicio",
            f"Tarea {tarea.id} ({tarea.fase}/{tarea.especialista}): "
            f"{tarea.titulo}",
            {"tarea": tarea.id},
        )
        try:
            resultado = ejecutor(self.contexto_tarea(tarea.id))
        except Exception as exc:  # el fallo queda registrado, no se traga
            self.registrar_evento(
                tarea.encargo_id, "tarea_fallida",
                f"Tarea {tarea.id} falló: {exc}",
                {"tarea": tarea.id, "error": str(exc)},
            )
            return self.estado.actualizar_tarea(
                tarea.id, estado="fallida", resultado={"error": str(exc)}
            )
        if isinstance(resultado, str):
            resultado = {"salida": resultado}
        self.registrar_evento(
            tarea.encargo_id, "tarea_completada",
            f"Tarea {tarea.id} completada: {tarea.titulo}",
            {"tarea": tarea.id},
        )
        return self.estado.actualizar_tarea(
            tarea.id, estado="completada", resultado=resultado
        )

    def ejecutar_siguiente(
        self, encargo_id: int,
        ejecutores: dict[str, EjecutorTarea],
    ) -> Tarea | None:
        """Ejecuta la siguiente tarea pendiente en orden de fases.

        Devuelve None si no quedan pendientes. Respeta la parada global:
        con el encargo detenido, la puerta deniega la tarea.
        """
        pendientes = self.estado.listar_tareas(encargo_id,
                                               estado="pendiente")
        if not pendientes:
            self._quizas_completar(encargo_id)
            return None
        pendientes.sort(key=lambda t: (FASES.index(t.fase), t.id))
        tarea = pendientes[0]
        ejecutor = ejecutores.get(tarea.especialista)
        if ejecutor is None:
            raise KeyError(
                f"sin ejecutor para el especialista: {tarea.especialista}"
            )
        resultado = self.ejecutar_tarea(tarea.id, ejecutor)
        self._quizas_completar(encargo_id)
        return resultado

    def ejecutar_todo(self, encargo_id: int,
                      ejecutores: dict[str, EjecutorTarea]) -> list[Tarea]:
        """Ejecuta tareas pendientes hasta agotar el plan o la parada."""
        hechas: list[Tarea] = []
        while True:
            if self.estado.obtener_encargo(encargo_id).detenido:
                break
            tarea = self.ejecutar_siguiente(encargo_id, ejecutores)
            if tarea is None:
                break
            hechas.append(tarea)
        return hechas

    def _quizas_completar(self, encargo_id: int) -> None:
        encargo = self.estado.obtener_encargo(encargo_id)
        if encargo.detenido:
            return
        if not self.estado.listar_tareas(encargo_id, estado="pendiente") \
                and not self.estado.listar_tareas(encargo_id,
                                                  estado="en_curso"):
            if encargo.estado != "completado":
                self.estado.actualizar_encargo(encargo_id,
                                               estado="completado")
                self.registrar_evento(encargo_id, "encargo_completado",
                                      "Plan del encargo completado")

    # -- eventos y evidencia ----------------------------------------------

    def registrar_evento(self, encargo_id: int, tipo: str, detalle: str,
                         datos: dict | None = None) -> None:
        """Evento al estado y, si hay ruta, a la cadena SHA-256."""
        hash_evidencia = None
        if self.ruta_evidencia is not None:
            registro = registrar_evidencia(
                self.ruta_evidencia, tipo=tipo, detalle=detalle,
                datos={"encargo_id": encargo_id, **(datos or {})},
            )
            hash_evidencia = registro["hash"]
        self.estado.registrar_evento(encargo_id, tipo, detalle, datos,
                                     hash_evidencia=hash_evidencia)
