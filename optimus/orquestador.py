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
from datetime import datetime, timedelta, timezone
from pathlib import Path

import json
import threading

from .contrato import ContratoAlcance, validar_contrato
from .modelos import (NIVEL_POR_FASE, ClienteModelo, Presupuesto,
                      PresupuestoAgotado, RespuestaModelo, degradar)
from .estado import Aprobacion, Estado, Tarea
from .evidencia import registrar as registrar_evidencia
from .placeholders import placeholders_sin_confirmar
from .puerta import Decision, PuertaSeguridad

FASES = ("recon", "wifi", "web", "movil", "reporte")
# Acción del contrato que gobierna cada fase del plan.
_ACCION_FASE = {"recon": "reconocimiento", "wifi": "reconocimiento",
                "web": "explotacion", "movil": "explotacion",
                "reporte": "reporte"}
_ESPECIALISTA_FASE = {"recon": "recon", "wifi": "wifi", "web": "web",
                      "movil": "movil",
                      "reporte": "reporte"}

# Un ejecutor recibe el contexto acotado de la tarea y devuelve un dict
# de resultado (o texto, que se envuelve en {"salida": ...}).
EjecutorTarea = Callable[[dict], dict | str]


class Orquestador:
    def __init__(self, estado: Estado,
                 ruta_evidencia: str | Path | None = None,
                 cliente_modelo: ClienteModelo | None = None) -> None:
        self.estado = estado
        self.ruta_evidencia = Path(ruta_evidencia) if ruta_evidencia else None
        self.cliente_modelo = cliente_modelo or ClienteModelo()
        self._puertas: dict[int, PuertaSeguridad] = {}
        # Registro serializado: el distribuidor ejecuta en paralelo,
        # pero estado + evidencia se escriben de uno en uno.
        self._lock_eventos = threading.RLock()
        # La caché de puertas se crea/consulta desde los hilos del
        # distribuidor: sin lock, dos hilos crearían puertas distintas
        # y una parada global podría no verse en la otra.
        self._lock_puertas = threading.RLock()

    # -- creación y plan --------------------------------------------------

    def crear_encargo(self, contrato: ContratoAlcance | dict,
                      empresa_id: int | None = None,
                      descripcion: str = "",
                      configuracion: dict | None = None,
                      nombre: str | None = None) -> int:
        """Crea el encargo desde un contrato válido y genera su plan.

        Un dict se valida con ``validar_contrato``; si no es válido lanza
        ``ContratoInvalido`` y no se crea nada.
        """
        if isinstance(contrato, dict):
            contrato = validar_contrato(contrato)
        datos = contrato.datos_crudos or self._contrato_a_dict(contrato)
        placeholders = placeholders_sin_confirmar(contrato)
        if placeholders:
            # Crear y simular está permitido, pero queda marcado:
            # la corrida real se bloquea hasta sustituir/confirmar.
            configuracion = dict(configuracion or {})
            configuracion["placeholders_sin_sustituir"] = placeholders
        encargo = self.estado.crear_encargo(
            (nombre or contrato.nombre)[:160], datos,
            empresa_id=empresa_id, descripcion=descripcion,
            configuracion=configuracion)
        for objetivo in contrato.objetivos:
            self.estado.registrar_objetivo(
                encargo.id, objetivo.tipo, objetivo.valor,
                puertos=list(objetivo.puertos), origen="contrato",
            )
        with self._lock_puertas:
            self._puertas[encargo.id] = PuertaSeguridad(contrato)
        self.registrar_evento(
            encargo.id, "encargo_creado",
            f"Encargo creado: {contrato.nombre}" + (
                " [datos de ejemplo sin sustituir: "
                + ", ".join(x["valor"] for x in placeholders)
                + "; solo simulación hasta sustituirlos o "
                  "confirmarlos]" if placeholders else ""),
            {"autorizacion": contrato.autorizacion_referencia,
             "objetivos": [o.valor for o in contrato.objetivos],
             "descripcion": descripcion,
             "configuracion": configuracion or {},
             "placeholders_sin_sustituir": placeholders},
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
        encargo = self.estado.obtener_encargo(encargo_id)
        config = encargo.configuracion or {}
        tareas: list[Tarea] = []
        if encargo.descripcion or config.get("objetivo"):
            tareas.append(self.estado.crear_tarea(
                encargo_id, "planificacion", "planificador",
                "Meta y criterio de cobertura del encargo",
                _ACCION_FASE.get("planificacion", "reporte"),
                descripcion=(
                    f"Descripción: {encargo.descripcion} "
                    f"Objetivo/meta: {config.get('objetivo', '')} "
                    f"Categoría: {config.get('categoria', '')}. "
                    f"Modo: {config.get('modo', 'equilibrado')}; "
                    f"cobertura de activos: "
                    f"{config.get('cobertura_activos', 100)}%; "
                    f"tiempo límite: "
                    f"{config.get('tiempo_limite_min', 0)} min; "
                    f"modelo: {config.get('modelo', 'eco')}. "
                    "Priorizar el plan según esta meta, sin salir "
                    "del contrato de alcance.")))
        for objetivo in contrato.objetivos:
            if objetivo.tipo in ("wifi", "movil"):
                continue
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
            if objetivo.tipo == "wifi":
                tareas.append(self.estado.crear_tarea(
                    encargo_id, "wifi", "wifi",
                    f"Auditoría WiFi autorizada: {objetivo.valor}"
                    + (f" ({objetivo.bssid})" if objetivo.bssid else ""),
                    _ACCION_FASE["wifi"],
                    descripcion="Inventario, cifrado, WPS y APs gemelos "
                                "solo de la red propia/contratada, en "
                                "agente local con adaptador monitor; "
                                "sin desautenticación.",
                    host=objetivo.bssid or objetivo.valor, puerto=None,
                ))
                continue
            if objetivo.tipo == "movil":
                tareas.append(self.estado.crear_tarea(
                    encargo_id, "movil", "movil",
                    f"Análisis dinámico móvil autorizado: "
                    f"{objetivo.valor}",
                    _ACCION_FASE["movil"],
                    descripcion=(
                        "Instalar y ejecutar la app autorizada "
                        f"({objetivo.plataforma}) en el sandbox, capturar "
                        "su tráfico hacia el backend autorizado "
                        f"{objetivo.backend_host}:{objetivo.backend_puerto} "
                        "y confirmar fallas dinámicas. Sin emulador/"
                        "dispositivo se degrada al análisis estático."),
                    host=objetivo.backend_host,
                    puerto=objetivo.backend_puerto,
                ))
                continue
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
        if primero.tipo == "movil":
            # El paquete no es un host; el informe apunta al backend
            # autorizado para que la puerta lo cubra.
            rep_host = primero.backend_host
            rep_puerto = primero.backend_puerto
        else:
            rep_host = primero.valor
            rep_puerto = primero.puertos[0] if primero.puertos else None
        tareas.append(self.estado.crear_tarea(
            encargo_id, "reporte", "reporte",
            "Informe del encargo en español",
            _ACCION_FASE["reporte"],
            descripcion="Generar informe.md desde el estado y la evidencia.",
            host=rep_host, puerto=rep_puerto,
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
        with self._lock_puertas:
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

    def proponer_escaneo_wifi(self, encargo_id: int,
                              accion: str) -> Decision:
        """Autoriza un escaneo WiFi de inventario (wash/iw/airodump).

        Solo si el contrato declara al menos una red wifi propia; los
        resultados se filtran después a esos SSID/BSSID. Sin red wifi
        en el contrato: denegado y registrado.
        """
        contrato = self.contrato_de(encargo_id)
        wifi = [o for o in contrato.objetivos if o.tipo == "wifi"]
        if not wifi:
            decision = Decision(
                False, "escaneo WiFi sin red wifi declarada en el contrato")
            self.registrar_evento(
                encargo_id, "denegacion",
                f"Acción denegada: {accion} wifi — {decision.motivo}",
                {"host": "wifi:escaneo", "accion": accion,
                 "motivo": decision.motivo})
            return decision
        return self.proponer_accion(
            encargo_id, wifi[0].bssid or wifi[0].valor, accion)

    # -- aprobaciones del operador (Fase W2) ------------------------------
    # Una aprobación es un permiso humano de un solo uso para una acción
    # que YA está dentro del contrato. Nunca amplía el alcance: la
    # puerta se revalida al solicitar, al resolver y al consumir, y lo
    # prohibido o fuera de contrato nace denegado, jamás pendiente.

    def solicitar_aprobacion(
            self, encargo_id: int, host: str, accion: str,
            puerto: int | None = None, descripcion: str = "",
            ttl_minutos: int = 30,
            ahora: datetime | None = None) -> Aprobacion:
        ahora = ahora or datetime.now(timezone.utc)
        if not 1 <= ttl_minutos <= 1440:
            raise ValueError("ttl_minutos debe estar entre 1 y 1440")
        accion_norm = accion.strip().lower()
        destino = host if puerto is None else f"{host}:{puerto}"
        decision = self._puerta(encargo_id).autorizar(
            host, accion_norm, puerto=puerto, ahora=ahora)
        expira = (ahora + timedelta(minutes=ttl_minutos)).isoformat()
        if not decision.permitido:
            aprobacion = self.estado.crear_aprobacion(
                encargo_id, host, accion_norm, puerto,
                descripcion[:500], expira, estado="denegada",
                motivo=decision.motivo)
            self.registrar_evento(
                encargo_id, "denegacion",
                f"Aprobación denegada por la puerta: {accion_norm} "
                f"contra {destino} — {decision.motivo}",
                {"aprobacion_id": aprobacion.id, "host": host,
                 "puerto": puerto, "accion": accion_norm,
                 "motivo": decision.motivo})
            return aprobacion
        aprobacion = self.estado.crear_aprobacion(
            encargo_id, host, accion_norm, puerto, descripcion[:500],
            expira)
        self.registrar_evento(
            encargo_id, "aprobacion_solicitada",
            f"Aprobación #{aprobacion.id} solicitada: {accion_norm} "
            f"contra {destino} (expira {expira[:16]})",
            {"aprobacion_id": aprobacion.id, "host": host,
             "puerto": puerto, "accion": accion_norm, "expira": expira})
        return aprobacion

    def _expirar_si_toca(self, aprobacion: Aprobacion,
                         ahora: datetime) -> Aprobacion:
        if aprobacion.estado not in ("pendiente", "aprobada"):
            return aprobacion
        try:
            expira = datetime.fromisoformat(aprobacion.expira)
        except ValueError:
            return aprobacion
        if expira.tzinfo is None:
            expira = expira.replace(tzinfo=timezone.utc)
        if ahora <= expira:
            return aprobacion
        expirada = self.estado.actualizar_aprobacion(
            aprobacion.id, estado="expirada",
            motivo="expiró sin decisión del operador")
        self.registrar_evento(
            aprobacion.encargo_id, "aprobacion_expirada",
            f"Aprobación #{aprobacion.id} expirada: {aprobacion.accion} "
            f"contra {aprobacion.host}",
            {"aprobacion_id": aprobacion.id,
             "accion": aprobacion.accion, "host": aprobacion.host})
        return expirada

    def listar_aprobaciones(
            self, encargo_id: int | None = None,
            ahora: datetime | None = None) -> list[Aprobacion]:
        ahora = ahora or datetime.now(timezone.utc)
        return [self._expirar_si_toca(a, ahora)
                for a in self.estado.listar_aprobaciones(encargo_id)]

    def resolver_aprobacion(
            self, aprobacion_id: int, aprobar: bool,
            motivo: str = "",
            ahora: datetime | None = None) -> Aprobacion:
        ahora = ahora or datetime.now(timezone.utc)
        aprobacion = self._expirar_si_toca(
            self.estado.obtener_aprobacion(aprobacion_id), ahora)
        if aprobacion.estado != "pendiente":
            raise ValueError(
                f"la aprobación {aprobacion_id} ya está "
                f"{aprobacion.estado}; no se puede resolver")
        destino = (aprobacion.host if aprobacion.puerto is None
                   else f"{aprobacion.host}:{aprobacion.puerto}")
        if not aprobar:
            resuelta = self.estado.actualizar_aprobacion(
                aprobacion_id, estado="denegada",
                motivo=motivo[:300] or "denegada por el operador")
            self.registrar_evento(
                aprobacion.encargo_id, "aprobacion_denegada",
                f"Aprobación #{aprobacion_id} denegada por el operador: "
                f"{aprobacion.accion} contra {destino}",
                {"aprobacion_id": aprobacion_id,
                 "accion": aprobacion.accion, "host": aprobacion.host,
                 "motivo": resuelta.motivo})
            return resuelta
        # Revalidar la puerta en el momento de aprobar: ventana, parada
        # global y alcance mandan sobre la decisión humana.
        decision = self._puerta(aprobacion.encargo_id).autorizar(
            aprobacion.host, aprobacion.accion,
            puerto=aprobacion.puerto, ahora=ahora)
        if not decision.permitido:
            resuelta = self.estado.actualizar_aprobacion(
                aprobacion_id, estado="denegada", motivo=decision.motivo)
            self.registrar_evento(
                aprobacion.encargo_id, "denegacion",
                f"Aprobación #{aprobacion_id} no aprobada: la puerta "
                f"deniega {aprobacion.accion} contra {destino} — "
                f"{decision.motivo}",
                {"aprobacion_id": aprobacion_id,
                 "accion": aprobacion.accion, "host": aprobacion.host,
                 "motivo": decision.motivo})
            return resuelta
        resuelta = self.estado.actualizar_aprobacion(
            aprobacion_id, estado="aprobada",
            motivo=motivo[:300] or "aprobada por el operador")
        self.registrar_evento(
            aprobacion.encargo_id, "aprobacion_aprobada",
            f"Aprobación #{aprobacion_id} aprobada por el operador: "
            f"{aprobacion.accion} contra {destino} "
            f"(un solo uso, expira {aprobacion.expira[:16]})",
            {"aprobacion_id": aprobacion_id,
             "accion": aprobacion.accion, "host": aprobacion.host,
             "motivo": resuelta.motivo})
        return resuelta

    def consumir_aprobacion(
            self, aprobacion_id: int,
            ahora: datetime | None = None) -> Decision:
        """Consume el permiso de un solo uso justo antes de ejecutar."""
        ahora = ahora or datetime.now(timezone.utc)
        aprobacion = self._expirar_si_toca(
            self.estado.obtener_aprobacion(aprobacion_id), ahora)
        if aprobacion.estado != "aprobada":
            return Decision(
                False, f"aprobación {aprobacion_id} en estado "
                       f"{aprobacion.estado}, no aprobada")
        decision = self._puerta(aprobacion.encargo_id).autorizar(
            aprobacion.host, aprobacion.accion,
            puerto=aprobacion.puerto, ahora=ahora)
        if not decision.permitido:
            self.estado.actualizar_aprobacion(
                aprobacion_id, estado="denegada", motivo=decision.motivo)
            self.registrar_evento(
                aprobacion.encargo_id, "denegacion",
                f"Aprobación #{aprobacion_id} invalidada al consumir: "
                f"{decision.motivo}",
                {"aprobacion_id": aprobacion_id,
                 "accion": aprobacion.accion, "host": aprobacion.host,
                 "motivo": decision.motivo})
            return decision
        self.estado.actualizar_aprobacion(
            aprobacion_id, estado="consumida",
            motivo="consumida al ejecutar la acción aprobada")
        self.registrar_evento(
            aprobacion.encargo_id, "aprobacion_consumida",
            f"Aprobación #{aprobacion_id} consumida: "
            f"{aprobacion.accion} contra {aprobacion.host}",
            {"aprobacion_id": aprobacion_id,
             "accion": aprobacion.accion, "host": aprobacion.host})
        return Decision(True, "aprobación del operador consumida; "
                              "dentro del alcance autorizado")

    def parada_global(self, encargo_id: int, *,
                      motivo: str = "operador") -> None:
        """Detiene el encargo: la puerta deniega todo desde este momento.

        ``motivo="tiempo"`` registra una parada automática por tiempo
        límite (queda en la cadena de evidencia SHA-256); el valor por
        defecto es la parada manual del operador.
        """
        self._puerta(encargo_id).detener()
        self.estado.actualizar_encargo(encargo_id, estado="detenido",
                                       detenido=True)
        if motivo == "tiempo":
            self.registrar_evento(
                encargo_id, "parada_tiempo",
                "Parada automática: tiempo límite alcanzado",
                {"motivo": "tiempo_limite"})
        else:
            self.registrar_evento(encargo_id, "parada_global",
                                  "Parada global activada por el operador",
                                  {"motivo": "operador"})

    def reanudar(self, encargo_id: int) -> int:
        """Reanuda desde el estado persistido. Devuelve tareas pendientes.

        Las tareas que quedaron ``en_curso`` (proceso interrumpido)
        vuelven a ``pendiente`` para ejecutarse de nuevo.
        """
        for tarea in self.estado.listar_tareas(encargo_id, estado="en_curso"):
            self.estado.actualizar_tarea(tarea.id, estado="pendiente")
        self.estado.actualizar_encargo(encargo_id, estado="en_curso",
                                       detenido=False)
        with self._lock_puertas:
            self._puertas.pop(encargo_id, None)  # puerta fresca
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

    # -- modelos y presupuesto (Fase 3) -----------------------------------

    def fijar_presupuesto(self, encargo_id: int,
                          tope_usd: float | None) -> None:
        self.estado.fijar_presupuesto(encargo_id, tope_usd)
        self.registrar_evento(
            encargo_id, "presupuesto_fijado",
            f"Tope de gasto fijado: "
            f"{'sin tope' if tope_usd is None else f'US${tope_usd:.2f}'}",
            {"tope_usd": tope_usd})

    def presupuesto_de(self, encargo_id: int) -> Presupuesto | None:
        encargo = self.estado.obtener_encargo(encargo_id)
        if encargo.presupuesto_usd is None:
            return None
        uso = self.estado.uso_llm(encargo_id)
        return Presupuesto(
            tope_usd=encargo.presupuesto_usd,
            gastado_usd=uso["gastado_usd"], llamadas=uso["llamadas"],
            tokens_entrada=uso["tokens_entrada"],
            tokens_cache=uso["tokens_cache"],
            tokens_salida=uso["tokens_salida"])

    def llamar_modelo(self, encargo_id: int, fase: str,
                      mensajes: list[dict],
                      nivel: str | None = None) -> RespuestaModelo:
        """Llama al modelo con enrutado, degradación y tope duro.

        Al alcanzar el tope no se llama: se registra en estado y
        evidencia y se lanza ``PresupuestoAgotado``.
        """
        presupuesto = self.presupuesto_de(encargo_id)
        nivel_base = nivel or NIVEL_POR_FASE.get(fase, "eco")
        nivel_final = nivel_base
        if presupuesto is not None:
            try:
                presupuesto.autorizar_llamada()
            except PresupuestoAgotado as exc:
                self.registrar_evento(
                    encargo_id, "presupuesto_agotado", str(exc),
                    presupuesto.resumen())
                raise
            nivel_final = degradar(nivel_base, presupuesto.fraccion)
            if nivel_final != nivel_base:
                self.registrar_evento(
                    encargo_id, "modelo_degradado",
                    f"Nivel {nivel_base} degradado a {nivel_final} "
                    f"({presupuesto.fraccion:.0%} del tope gastado)",
                    {"de": nivel_base, "a": nivel_final,
                     **presupuesto.resumen()})
        respuesta = self.cliente_modelo.completar(nivel_final, mensajes)
        self.estado.registrar_uso_llm(
            encargo_id, respuesta.nivel, respuesta.modelo,
            respuesta.tokens_entrada, respuesta.tokens_cache,
            respuesta.tokens_salida, respuesta.costo_usd)
        self.registrar_evento(
            encargo_id, "llamada_modelo",
            f"Llamada {respuesta.nivel}/{respuesta.modelo}: "
            f"{respuesta.tokens_entrada} entrada, "
            f"{respuesta.tokens_salida} salida, "
            f"US${respuesta.costo_usd:.4f}",
            {"nivel": respuesta.nivel, "modelo": respuesta.modelo,
             "tokens_entrada": respuesta.tokens_entrada,
             "tokens_cache": respuesta.tokens_cache,
             "tokens_salida": respuesta.tokens_salida,
             "costo_usd": respuesta.costo_usd})
        return respuesta

    def ejecutor_llm(self, fase: str) -> EjecutorTarea:
        """Ejecutor que pide acciones al modelo y las pasa por la puerta.

        El modelo propone acciones en JSON; cada una se valida con
        ``proponer_accion``. Fuera del contrato: denegada y registrada,
        nunca ejecutada. Este ejecutor no toca la red del blanco: las
        acciones permitidas quedan como plan para el especialista.
        """
        def ejecutar(contexto: dict) -> dict:
            encargo_id = contexto["encargo_id"]
            sistema = (
                "Eres un especialista de red team en un encargo "
                "autorizado. Propón acciones SOLO contra los objetivos "
                "del alcance. Responde SOLO JSON: "
                '{"acciones": [{"host": "...", "puerto": 3000, '
                '"accion": "reconocimiento", "descripcion": "..."}], '
                '"notas": "..."}')
            respuesta = self.llamar_modelo(encargo_id, fase, [
                {"role": "system", "content": sistema},
                {"role": "user", "content": json.dumps(
                    contexto, ensure_ascii=False)},
            ])
            try:
                propuesta = json.loads(respuesta.texto)
                acciones = propuesta.get("acciones", [])
            except (json.JSONDecodeError, AttributeError):
                acciones, propuesta = [], {}
            permitidas, denegadas = [], []
            for accion in acciones if isinstance(acciones, list) else []:
                if not isinstance(accion, dict) or "host" not in accion:
                    continue
                decision = self.proponer_accion(
                    encargo_id, str(accion["host"]),
                    str(accion.get("accion", "reconocimiento")),
                    puerto=accion.get("puerto"))
                destino = permitidas if decision.permitido else denegadas
                destino.append({**accion, "motivo": decision.motivo})
            return {"nivel": respuesta.nivel, "modelo": respuesta.modelo,
                    "costo_usd": respuesta.costo_usd,
                    "acciones_permitidas": permitidas,
                    "acciones_denegadas": denegadas,
                    "notas": propuesta.get("notas", "")}
        return ejecutar

    # -- eventos y evidencia ----------------------------------------------

    def registrar_evento(self, encargo_id: int, tipo: str, detalle: str,
                         datos: dict | None = None) -> None:
        """Evento al estado y, si hay ruta, a la cadena SHA-256."""
        with self._lock_eventos:
            return self._registrar_evento(encargo_id, tipo, detalle, datos)

    def _registrar_evento(self, encargo_id: int, tipo: str, detalle: str,
                          datos: dict | None = None) -> None:
        hash_evidencia = None
        if self.ruta_evidencia is not None:
            registro = registrar_evidencia(
                self.ruta_evidencia, tipo=tipo, detalle=detalle,
                datos={"encargo_id": encargo_id, **(datos or {})},
            )
            hash_evidencia = registro["hash"]
        self.estado.registrar_evento(encargo_id, tipo, detalle, datos,
                                     hash_evidencia=hash_evidencia)
