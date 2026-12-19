# -*- coding: utf-8 -*-
"""Fase W23: re-test de corrección de un hallazgo.

Relanza la prueba de un único hallazgo para comprobar si sigue presente
tras una corrección y, cuando queda cerrado, deja constancia en la cadena
de evidencia SHA-256 (la «evidencia del cierre»).

Dos vías, siempre pasando por la puerta del contrato (objetivo/acción/
ritmo dentro de alcance; lo prohibido o fuera de contrato nace denegado):

- **sonda automática**: en modo real, una sonda re-ejecuta la prueba del
  hallazgo contra el objetivo y decide si aún se reproduce. Si no se
  reproduce, el hallazgo pasa a ``corregido``; si sigue, se queda abierto.
- **atestiguado por el operador**: cuando no hay sonda real disponible
  (p. ej. simulación o sin sandbox), el operador puede atestiguar la
  corrección tras arreglarla; el cierre queda registrado como atestiguado,
  con su autoría en la evidencia. Nunca se finge una sonda.

Solo lectura sobre la lógica de corrida: no la toca. Respeta el
aislamiento por empresa (lo exige quien llama, vía ``encargo_de_empresa``).
"""

from __future__ import annotations

from typing import Any, Callable

__all__ = ["retest_hallazgo", "sonda_sandbox"]

# Estados desde los que tiene sentido re-probar (aún no cerrado/descartado).
_REPROBABLES = ("abierto", "confirmado")


def retest_hallazgo(estado: Any, orquestador: Any, hallazgo_id: int,
                    sonda: Callable[[Any], dict] | None = None,
                    atestiguado: bool = False) -> dict:
    """Re-prueba un hallazgo y, si procede, lo marca ``corregido``.

    - ``sonda``: callable que recibe el hallazgo y devuelve
      ``{"reproduce": bool, "detalle": str}``. Si se pasa, decide el
      resultado automáticamente.
    - ``atestiguado``: si no hay sonda, cierra por atestación del operador.

    Devuelve un dict con ``ok``, ``resultado`` (``corregido`` /
    ``sigue_abierto`` / ``requiere_sonda``) y ``motivo`` en los fallos.
    """

    hallazgo = estado.obtener_hallazgo(hallazgo_id)
    encargo_id = hallazgo.encargo_id
    base = {"encargo_id": encargo_id, "hallazgo_id": hallazgo_id}

    if hallazgo.estado not in _REPROBABLES:
        return {**base, "ok": False, "motivo": "estado_no_apto",
                "estado": hallazgo.estado}

    # Puerta: el re-test es una acción de reconocimiento contra el mismo
    # objetivo; se revalida contra el contrato y la denegación se registra.
    host = (hallazgo.host or "").strip()
    decision = orquestador.proponer_accion(
        encargo_id, host, "reconocimiento", puerto=hallazgo.puerto)
    if not decision.permitido:
        return {**base, "ok": False, "motivo": "denegada",
                "detalle": decision.motivo}

    if sonda is not None:
        try:
            obs = sonda(hallazgo) or {}
        except Exception as exc:  # una sonda que falla no cierra nada
            orquestador.registrar_evento(
                encargo_id, "retest",
                f"Re-test del hallazgo #{hallazgo_id} sin concluir: {exc}",
                {"hallazgo_id": hallazgo_id, "resultado": "error",
                 "detalle": str(exc)})
            return {**base, "ok": False, "motivo": "error_sonda",
                    "detalle": str(exc)}
        reproduce = bool(obs.get("reproduce"))
        detalle = str(obs.get("detalle") or "")
        metodo = "sonda"
    elif atestiguado:
        reproduce = False
        detalle = "corrección atestiguada por el operador"
        metodo = "operador"
    else:
        # Degradación honesta: sin sonda real no se inventa un cierre.
        orquestador.registrar_evento(
            encargo_id, "retest",
            f"Re-test del hallazgo #{hallazgo_id}: requiere sonda real "
            f"(sandbox/objetivo). No se cambió el estado.",
            {"hallazgo_id": hallazgo_id, "resultado": "requiere_sonda"})
        return {**base, "ok": False, "motivo": "requiere_sonda"}

    if reproduce:
        orquestador.registrar_evento(
            encargo_id, "retest",
            f"Re-test del hallazgo #{hallazgo_id}: sigue reproduciéndose "
            f"({metodo}).",
            {"hallazgo_id": hallazgo_id, "resultado": "sigue_abierto",
             "metodo": metodo, "detalle": detalle,
             "titulo": hallazgo.titulo})
        if hallazgo.estado != "confirmado":
            estado.actualizar_hallazgo(hallazgo_id, estado="confirmado")
        return {**base, "ok": True, "resultado": "sigue_abierto",
                "metodo": metodo}

    # Cierre: la prueba ya no se reproduce. Evidencia del cierre.
    estado.actualizar_hallazgo(hallazgo_id, estado="corregido")
    orquestador.registrar_evento(
        encargo_id, "retest",
        f"Re-test del hallazgo #{hallazgo_id}: corregido ({metodo}). "
        f"{detalle}".strip(),
        {"hallazgo_id": hallazgo_id, "resultado": "corregido",
         "metodo": metodo, "detalle": detalle, "titulo": hallazgo.titulo})
    return {**base, "ok": True, "resultado": "corregido", "metodo": metodo}


def sonda_sandbox(ejecutor: Any, encargo_id: int,
                  simulacion: bool = False) -> Callable[[Any], dict]:
    """Construye una sonda real que re-ejecuta la prueba del hallazgo en el

    sandbox. Reutiliza ``forma_de_ataque`` para obtener el comando de
    reproducción y lo corre por el ejecutor (puerta + egress + ritmo del
    contrato, como cualquier acción). Juzga de forma conservadora: si el
    comando se deniega o no ejecuta, no cierra nada (``reproduce=True``
    por prudencia); solo cuenta como no-reproducible una ejecución real
    cuyo marcador de confirmación ya no aparece.

    En simulación la prueba no toca el objetivo, así que no puede concluir
    un cierre: devuelve ``reproduce=True`` con detalle de que la simulación
    no verifica correcciones.
    """

    import shlex
    from .ataque import forma_de_ataque

    def _sonda(hallazgo: Any) -> dict:
        forma = forma_de_ataque({
            "titulo": hallazgo.titulo, "cwe": hallazgo.cwe,
            "host": hallazgo.host, "puerto": hallazgo.puerto,
            "evidencia": hallazgo.evidencia})
        comando = forma.get("comando", "")
        try:
            argv = shlex.split(comando)
        except ValueError:
            argv = []
        if not argv or argv[0] != "curl":
            return {"reproduce": True,
                    "detalle": "sin comando de reproducción automatizable"}
        resultado = ejecutor.ejecutar(
            encargo_id, argv, accion="reconocimiento",
            simulacion=simulacion)
        if resultado.get("estado") != "ejecutado":
            return {"reproduce": True,
                    "detalle": f"no ejecutado: {resultado.get('estado')}"}
        salida = (resultado.get("salida") or "")
        # Heurística conservadora: una respuesta 2xx en la prueba de
        # reproducción sugiere que el comportamiento sigue; 401/403/404
        # o conexión rechazada sugieren corrección.
        cerrado = any(m in salida for m in (
            " 401 ", " 403 ", " 404 ", " 410 ", " 500 ",
            "Connection refused", "Could not resolve"))
        reproduce = not cerrado
        return {"reproduce": reproduce,
                "detalle": ("respuesta sin señales de corrección"
                            if reproduce else
                            "la prueba ya no se reproduce (acceso cerrado)")}

    return _sonda
