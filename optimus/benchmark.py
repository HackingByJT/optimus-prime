"""Benchmark honesto A/B/C sobre laboratorio autorizado (Fase 4).

Importa resultados de ARTEX (informe Markdown y JSON de calidad) y de
Optimus (JSON propio), los normaliza y puntúa contra un manifiesto de
clases generales OWASP. Sin datos no se inventa: lo que falta se reporta
como «sin datos» y el índice compuesto no se calcula si no hay títulos
para medir cobertura.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

SEVERIDADES = ("critica", "alta", "media", "baja", "info")
_PESO_SEVERIDAD = {"critica": 10, "alta": 7, "media": 4, "baja": 2, "info": 1}
_ALIAS_SEVERIDAD = {
    "critical": "critica", "critica": "critica", "crítica": "critica",
    "high": "alta", "alta": "alta", "alto": "alta",
    "medium": "media", "media": "media", "medio": "media",
    "low": "baja", "baja": "baja", "bajo": "baja",
    "info": "info", "informational": "info", "informativa": "info",
    "": "info",
}

MANIFIESTO_DEFECTO = "benchmark/manifiesto-juice-shop.json"


def normalizar_severidad(valor: object) -> str:
    texto = str(valor or "").strip().lower()
    return _ALIAS_SEVERIDAD.get(texto, "info")


def _sin_acentos(texto: str) -> str:
    return "".join(
        c for c in unicodedata.normalize("NFKD", texto.lower())
        if not unicodedata.combining(c)
    )


@dataclass
class HallazgoBench:
    titulo: str
    severidad: str = "info"
    clase: str | None = None
    con_evidencia: bool | None = None
    falso_positivo: bool = False
    # Fase 6.1: «Cómo se ataca / cómo se corrige» si el JSON lo trae.
    forma_ataque: dict | None = None

    def __post_init__(self) -> None:
        self.severidad = normalizar_severidad(self.severidad)


@dataclass
class Resultado:
    nombre: str
    hallazgos: list[HallazgoBench] = field(default_factory=list)
    costo_usd: float | None = None
    duracion_min: float | None = None
    falsos_positivos: int | None = None
    con_evidencia_total: int | None = None
    fuente: str = ""


@dataclass
class Manifiesto:
    nombre: str
    clases: list[dict]

    @property
    def peso_total(self) -> float:
        return sum(float(c.get("peso", 1)) for c in self.clases)


def cargar_manifiesto(ruta: str | Path = MANIFIESTO_DEFECTO) -> Manifiesto:
    camino = Path(ruta)
    if not camino.exists() and str(ruta) == MANIFIESTO_DEFECTO:
        # Instalado o lanzado fuera del repo: el manifiesto viaja
        # también dentro del paquete (optimus/manifiesto-*.json).
        empaquetado = Path(__file__).with_name(
            "manifiesto-juice-shop.json")
        del_repo = (Path(__file__).resolve().parent.parent
                    / MANIFIESTO_DEFECTO)
        camino = empaquetado if empaquetado.exists() else del_repo
    datos = json.loads(camino.read_text(encoding="utf-8"))
    return Manifiesto(nombre=datos.get("nombre", str(ruta)),
                      clases=datos.get("clases", []))


def clasificar(titulo: str, manifiesto: Manifiesto) -> str | None:
    """Clase cuya palabra clave coincidente sea más larga (más específica)."""
    texto = _sin_acentos(titulo)
    mejor: tuple[int, str] | None = None
    for clase in manifiesto.clases:
        for clave in clase.get("palabras_clave", []):
            clave_norm = _sin_acentos(str(clave))
            posicion = texto.find(clave_norm)
            if posicion >= 0:
                # Más específica = clave larga y cerca del inicio del título.
                puntaje = len(clave_norm) + (20 if posicion < 30 else 0)
                if mejor is None or puntaje > mejor[0]:
                    mejor = (puntaje, clase["id"])
    return mejor[1] if mejor else None


# ---------------------------------------------------------------- importadores

_ENCABEZADO = re.compile(
    r"^###\s+\d+\.\s*\[([^\]]+)\]\s*(.+?)\s*$", re.MULTILINE)


def importar_markdown(texto: str, nombre: str = "ARTEX") -> Resultado:
    """Informe tipo ARTEX: encabezados «### N. [SEVERITY] título»."""
    coincidencias = list(_ENCABEZADO.finditer(texto))
    hallazgos: list[HallazgoBench] = []
    for i, m in enumerate(coincidencias):
        fin = (coincidencias[i + 1].start()
               if i + 1 < len(coincidencias) else len(texto))
        seccion = texto[m.end():fin].lower()
        # ARTEX puede decir «no bound traffic evidence» (sin tráfico
        # enlazado) y aun así traer PoC ejecutado en vivo: eso sí es
        # evidencia del hallazgo, aunque no esté enlazada al tráfico.
        if "poc / evidence" in seccion or "executed-live" in seccion \
                or "ejecutado en vivo" in seccion:
            evidencia: bool | None = True
        elif "no bound traffic evidence" in seccion \
                or "sin evidencia" in seccion:
            evidencia = False
        elif "evidencia" in seccion or "proof" in seccion:
            evidencia = True
        else:
            evidencia = None
        hallazgos.append(HallazgoBench(
            titulo=m.group(2).strip(), severidad=m.group(1),
            con_evidencia=evidencia))
    return Resultado(nombre=nombre, hallazgos=hallazgos,
                     fuente="informe Markdown")


def importar_calidad_artex(datos: dict, nombre: str = "ARTEX") -> Resultado:
    """JSON de calidad ARTEX: agregados sin títulos (cobertura sin datos)."""
    hallazgos: list[HallazgoBench] = []
    for severidad, cantidad in (datos.get("por_severidad") or {}).items():
        for _ in range(int(cantidad)):
            hallazgos.append(HallazgoBench(titulo="", severidad=severidad))
    return Resultado(
        nombre=nombre, hallazgos=hallazgos,
        falsos_positivos=(int(datos["falsos_positivos"])
                          if datos.get("falsos_positivos") is not None
                          else None),
        con_evidencia_total=(int(datos["con_evidencia"])
                             if datos.get("con_evidencia") is not None
                             else None),
        fuente="JSON de calidad ARTEX")


def importar_optimus(datos: object, nombre: str = "Optimus Prime") -> Resultado:
    """JSON propio: {nombre, costo_usd, duracion_min, hallazgos:[...]} o lista."""
    if isinstance(datos, list):
        datos = {"hallazgos": datos}
    hallazgos = []
    for h in datos.get("hallazgos", []):
        evidencia = h.get("con_evidencia")
        if evidencia is None and h.get("evidencia"):
            evidencia = bool(str(h["evidencia"]).strip())
        hallazgos.append(HallazgoBench(
            titulo=str(h.get("titulo", "")).strip(),
            severidad=h.get("severidad", "info"),
            clase=h.get("clase"),
            con_evidencia=evidencia,
            falso_positivo=bool(h.get("falso_positivo", False)),
            forma_ataque=h.get("forma_ataque")
            if isinstance(h.get("forma_ataque"), dict) else None))
    return Resultado(
        nombre=datos.get("nombre", nombre), hallazgos=hallazgos,
        costo_usd=datos.get("costo_usd"),
        duracion_min=datos.get("duracion_min"),
        falsos_positivos=datos.get("falsos_positivos"),
        fuente="JSON Optimus")


def cargar_resultado(ruta: str | Path, nombre: str | None = None,
                     costo_usd: float | None = None,
                     duracion_min: float | None = None) -> Resultado:
    ruta = Path(ruta)
    texto = ruta.read_text(encoding="utf-8")
    if ruta.suffix.lower() in {".md", ".markdown", ".txt"}:
        resultado = importar_markdown(texto, nombre or ruta.stem)
    else:
        datos = json.loads(texto)
        if isinstance(datos, dict) and "por_severidad" in datos:
            resultado = importar_calidad_artex(datos, nombre or ruta.stem)
        else:
            resultado = importar_optimus(datos, nombre or ruta.stem)
    if nombre:
        resultado.nombre = nombre
    if costo_usd is not None:
        resultado.costo_usd = costo_usd
    if duracion_min is not None:
        resultado.duracion_min = duracion_min
    return resultado


# ---------------------------------------------------------------- puntuación

def deduplicar(hallazgos: list[HallazgoBench]) -> list[HallazgoBench]:
    """Por título normalizado; conserva mayor severidad y evidencia."""
    vistos: dict[str, HallazgoBench] = {}
    sin_titulo: list[HallazgoBench] = []
    for h in hallazgos:
        clave = _sin_acentos(re.sub(r"\s+", " ", h.titulo.strip()))
        if not clave:
            sin_titulo.append(h)
            continue
        previo = vistos.get(clave)
        if previo is None:
            vistos[clave] = h
            continue
        if _PESO_SEVERIDAD[h.severidad] > _PESO_SEVERIDAD[previo.severidad]:
            previo.severidad = h.severidad
        if h.con_evidencia:
            previo.con_evidencia = True
        if h.clase and not previo.clase:
            previo.clase = h.clase
    return list(vistos.values()) + sin_titulo


def puntuar(resultado: Resultado, manifiesto: Manifiesto) -> dict:
    hallazgos = deduplicar(resultado.hallazgos)
    for h in hallazgos:
        if h.titulo and not h.clase:
            h.clase = clasificar(h.titulo, manifiesto)
    total = len(hallazgos)
    por_severidad = {s: 0 for s in SEVERIDADES}
    for h in hallazgos:
        por_severidad[h.severidad] += 1

    con_titulo = [h for h in hallazgos if h.titulo]
    clases_detectadas = {h.clase for h in con_titulo if h.clase}
    if con_titulo and manifiesto.clases:
        peso_detectado = sum(
            float(c.get("peso", 1)) for c in manifiesto.clases
            if c["id"] in clases_detectadas)
        cobertura = len(clases_detectadas) / len(manifiesto.clases)
        cobertura_ponderada = peso_detectado / manifiesto.peso_total
    else:
        cobertura = cobertura_ponderada = None

    if resultado.con_evidencia_total is not None:
        con_evidencia: int | None = resultado.con_evidencia_total
    elif any(h.con_evidencia is not None for h in hallazgos):
        con_evidencia = sum(1 for h in hallazgos if h.con_evidencia)
    else:
        con_evidencia = None
    tasa_evidencia = (con_evidencia / total
                      if con_evidencia is not None and total else None)

    falsos = resultado.falsos_positivos
    if falsos is None and any(h.falso_positivo for h in hallazgos):
        falsos = sum(1 for h in hallazgos if h.falso_positivo)

    confirmados = total - (falsos or 0)
    costo_por_hallazgo = (resultado.costo_usd / confirmados
                          if resultado.costo_usd is not None and confirmados
                          else None)

    # Índice transparente 0-100: cobertura ponderada 60, evidencia 25,
    # profundidad de severidad (crítica/alta sobre total) 15. Sin títulos
    # no hay cobertura medible y el índice queda sin datos, no inflado.
    if cobertura_ponderada is not None and total:
        profundidad = (por_severidad["critica"] + por_severidad["alta"]) / total
        indice = round(60 * cobertura_ponderada
                       + 25 * (tasa_evidencia or 0)
                       + 15 * profundidad, 1)
    else:
        indice = None

    return {
        "nombre": resultado.nombre,
        "fuente": resultado.fuente,
        "total": total,
        "duplicados_eliminados": len(resultado.hallazgos) - total,
        "por_severidad": por_severidad,
        "clases_detectadas": sorted(clases_detectadas),
        "cobertura_clases": cobertura,
        "cobertura_ponderada": cobertura_ponderada,
        "con_evidencia": con_evidencia,
        "tasa_evidencia": tasa_evidencia,
        "falsos_positivos": falsos,
        "costo_usd": resultado.costo_usd,
        "costo_por_hallazgo_usd": costo_por_hallazgo,
        "duracion_min": resultado.duracion_min,
        "indice": indice,
    }


def _fmt(valor: object, formato: str = "{}") -> str:
    return "sin datos" if valor is None else formato.format(valor)


def tabla_puntuacion(p: dict) -> str:
    sev = p["por_severidad"]
    lineas = [
        f"## {p['nombre']} ({p['fuente'] or 'sin fuente'})",
        "",
        f"- Hallazgos (tras deduplicar): {p['total']} "
        f"(duplicados eliminados: {p['duplicados_eliminados']})",
        f"- Por severidad: críticas {sev['critica']}, altas {sev['alta']}, "
        f"medias {sev['media']}, bajas {sev['baja']}, info {sev['info']}",
        "- Cobertura de clases: " + _fmt(
            None if p["cobertura_clases"] is None
            else round(p["cobertura_clases"] * 100, 1), "{}%")
        + " (ponderada: " + _fmt(
            None if p["cobertura_ponderada"] is None
            else round(p["cobertura_ponderada"] * 100, 1), "{}%") + ")",
        "- Clases detectadas: "
        + (", ".join(p["clases_detectadas"]) or "sin datos"),
        "- Con evidencia: " + _fmt(p["con_evidencia"])
        + " (" + _fmt(None if p["tasa_evidencia"] is None
                      else round(p["tasa_evidencia"] * 100, 1), "{}%") + ")",
        "- Falsos positivos: " + _fmt(p["falsos_positivos"]),
        "- Costo: " + _fmt(p["costo_usd"], "US${:.2f}")
        + " · costo por hallazgo confirmado: "
        + _fmt(p["costo_por_hallazgo_usd"], "US${:.4f}"),
        "- Duración: " + _fmt(p["duracion_min"], "{} min"),
        "- Índice (0-100): " + _fmt(p["indice"]),
    ]
    return "\n".join(lineas)


def comparar(puntuaciones: list[dict]) -> str:
    """Tabla A/B/C en español con veredicto honesto."""
    def fila(etiqueta: str, clave: str, formato: str = "{}") -> str:
        celdas = " | ".join(_fmt(p.get(clave), formato)
                            for p in puntuaciones)
        return f"| {etiqueta} | {celdas} |"

    def pct(clave: str) -> list[dict]:
        return [{**p, clave: (None if p.get(clave) is None
                              else round(p[clave] * 100, 1))}
                for p in puntuaciones]

    nombres = " | ".join(p["nombre"] for p in puntuaciones)
    separador = " | ".join("---" for _ in puntuaciones)
    lineas = [
        f"| Métrica | {nombres} |",
        f"| --- | {separador} |",
        fila("Hallazgos", "total"),
        "| Críticas | " + " | ".join(
            str(p["por_severidad"]["critica"]) for p in puntuaciones) + " |",
        "| Altas | " + " | ".join(
            str(p["por_severidad"]["alta"]) for p in puntuaciones) + " |",
        "| Medias | " + " | ".join(
            str(p["por_severidad"]["media"]) for p in puntuaciones) + " |",
    ]
    for etiqueta, clave in (("Cobertura de clases", "cobertura_clases"),
                            ("Cobertura ponderada", "cobertura_ponderada"),
                            ("Tasa con evidencia", "tasa_evidencia")):
        valores = pct(clave)
        lineas.append(f"| {etiqueta} | " + " | ".join(
            _fmt(v[clave], "{}%") for v in valores) + " |")
    lineas += [
        fila("Falsos positivos", "falsos_positivos"),
        fila("Costo", "costo_usd", "US${:.2f}"),
        fila("Costo por hallazgo", "costo_por_hallazgo_usd", "US${:.4f}"),
        fila("Duración", "duracion_min", "{} min"),
        fila("Índice (0-100)", "indice"),
        "",
    ]
    comparables = [p for p in puntuaciones if p["indice"] is not None]
    if len(comparables) >= 2:
        mejor = max(comparables, key=lambda p: p["indice"])
        lineas.append(
            f"Veredicto: con los datos disponibles, **{mejor['nombre']}** "
            f"lidera el índice ({mejor['indice']}). El índice pondera "
            "cobertura de clases (60), evidencia (25) y profundidad de "
            "severidad (15); no mide calidad de explotación ni tiempo "
            "humano, y solo es válido con el mismo blanco, contrato y "
            "modelo.")
    elif len(comparables) == 1:
        lineas.append(
            f"Veredicto: solo **{comparables[0]['nombre']}** tiene datos "
            "suficientes para índice; el resto queda «sin datos». Sin al "
            "menos dos corridas comparables no hay ganador honesto.")
    else:
        lineas.append(
            "Veredicto: sin datos suficientes para índice en ninguna "
            "corrida; no hay ganador honesto todavía.")
    return "\n".join(lineas)
