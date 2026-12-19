"""Oráculos de verificación no-LLM para hallazgos (idea de pentest-swarm).

Confirma un hallazgo por medios objetivos y reproducibles, sin preguntarle a
un modelo, y le da una insignia VERIFICADO. Tres oráculos:

- **diferencial**: una petición de control y una con carga producen respuestas
  distintas de forma coherente (código, tamaño o marcador presente solo en la
  carga). Sirve p. ej. para inyección booleana o bypass de autorización.
- **tiempo**: la carga introduce un retardo medible (inyección basada en
  tiempo). Se exige que la mediana con carga supere a la de control cerca del
  retardo esperado y con poca dispersión, para no marcar por ruido de red.
- **fuera_de_banda**: un marcador único nuestro aparece en las interacciones
  observadas (callback DNS/HTTP, igual que ya confirmamos DOM XSS con un
  marcador inocuo). Nunca contra terceros: el marcador y el destino son
  nuestros y están dentro del contrato/egress.

Solo biblioteca estándar. No ejecuta nada por sí mismo: recibe las
observaciones ya tomadas por el ejecutor del sandbox y decide.
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass

__all__ = [
    "METODOS", "ResultadoVerificacion", "verificar_diferencial",
    "verificar_tiempo", "verificar_fuera_de_banda", "evaluar",
]

METODOS = ("diferencial", "tiempo", "fuera_de_banda")


@dataclass(frozen=True)
class ResultadoVerificacion:
    verificado: bool
    metodo: str | None
    detalle: str
    confianza: str  # "alta" | "media" | "ninguna"

    def como_dict(self) -> dict:
        return {"verificado": self.verificado, "metodo": self.metodo,
                "detalle": self.detalle, "confianza": self.confianza}


_NO = ResultadoVerificacion(False, None, "sin prueba objetiva", "ninguna")


def verificar_diferencial(control: dict, carga: dict, *,
                          marcador: str | None = None,
                          umbral_bytes: int = 64) -> ResultadoVerificacion:
    """Confirma por diferencia coherente entre control y carga.

    ``control`` y ``carga`` son dicts con ``estado_codigo``, ``tam_bytes`` y
    opcionalmente ``cuerpo``. Si se da ``marcador``, basta con que aparezca
    en el cuerpo de la carga y no en el de control.
    """
    cuerpo_c = str(control.get("cuerpo") or "")
    cuerpo_p = str(carga.get("cuerpo") or "")
    if marcador:
        if marcador in cuerpo_p and marcador not in cuerpo_c:
            return ResultadoVerificacion(
                True, "diferencial",
                "el marcador aparece solo con la carga", "alta")
        return _NO
    cod_c, cod_p = control.get("estado_codigo"), carga.get("estado_codigo")
    if cod_c is not None and cod_p is not None and cod_c != cod_p:
        return ResultadoVerificacion(
            True, "diferencial",
            f"código de estado distinto: {cod_c} vs {cod_p}", "media")
    tam_c = control.get("tam_bytes")
    tam_p = carga.get("tam_bytes")
    if tam_c is None and cuerpo_c:
        tam_c = len(cuerpo_c)
    if tam_p is None and cuerpo_p:
        tam_p = len(cuerpo_p)
    if tam_c is not None and tam_p is not None \
            and abs(tam_p - tam_c) >= umbral_bytes:
        return ResultadoVerificacion(
            True, "diferencial",
            f"tamaño de respuesta distinto: {tam_c} vs {tam_p} bytes",
            "media")
    return _NO


def verificar_tiempo(control_s: list[float], carga_s: list[float], *,
                     retardo_s: float,
                     tolerancia: float = 0.5) -> ResultadoVerificacion:
    """Confirma inyección basada en tiempo.

    Exige muestras suficientes, que la mediana con carga supere a la de
    control en al menos ``retardo_s * (1 - tolerancia)``, y que el control
    no sea ya lento (poca dispersión relativa), para no marcar por ruido.
    """
    if len(control_s) < 2 or len(carga_s) < 2 or retardo_s <= 0:
        return _NO
    med_c = statistics.median(control_s)
    med_p = statistics.median(carga_s)
    delta = med_p - med_c
    minimo = retardo_s * (1 - tolerancia)
    # El salto debe ser claramente atribuible al retardo, no al jitter: se
    # exige separación total, la muestra con carga más rápida sigue por
    # encima de la de control más lenta en al menos el retardo mínimo.
    if delta >= minimo and (min(carga_s) - max(control_s)) >= minimo:
        return ResultadoVerificacion(
            True, "tiempo",
            f"retardo medible: +{delta:.2f}s con carga (esperado ~"
            f"{retardo_s:.2f}s)", "alta")
    return _NO


def verificar_fuera_de_banda(marcador: str,
                             interacciones) -> ResultadoVerificacion:
    """Confirma por callback: el marcador único aparece en las interacciones."""
    if not marcador:
        return _NO
    for inter in interacciones or ():
        if marcador in str(inter):
            return ResultadoVerificacion(
                True, "fuera_de_banda",
                "callback recibido con el marcador único", "alta")
    return _NO


def evaluar(prueba: dict) -> ResultadoVerificacion:
    """Elige el oráculo según los datos disponibles y devuelve el resultado.

    ``prueba`` admite: ``control``/``carga`` (diferencial), ``marcador`` +
    ``control``/``carga`` (diferencial por marcador) o ``interacciones``
    (fuera de banda), y ``control_s``/``carga_s`` + ``retardo_s`` (tiempo).
    Se prueban de mayor a menor confianza y gana el primero que confirme.
    """
    marcador = prueba.get("marcador")
    if marcador and prueba.get("interacciones") is not None:
        r = verificar_fuera_de_banda(marcador, prueba["interacciones"])
        if r.verificado:
            return r
    if "control_s" in prueba and "carga_s" in prueba \
            and prueba.get("retardo_s"):
        r = verificar_tiempo(prueba["control_s"], prueba["carga_s"],
                             retardo_s=float(prueba["retardo_s"]))
        if r.verificado:
            return r
    if "control" in prueba and "carga" in prueba:
        r = verificar_diferencial(prueba["control"], prueba["carga"],
                                  marcador=marcador)
        if r.verificado:
            return r
    return _NO
