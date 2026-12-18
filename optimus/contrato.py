"""Contrato de alcance: qué se puede tocar, cuándo y cómo.

Sin un contrato válido, Optimus Prime no opera. La validación es estricta:
lo que no está explícitamente permitido queda fuera.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

TIPOS_OBJETIVO = ("ip", "cidr", "dominio", "wifi", "movil")
PLATAFORMAS_MOVIL = ("android", "ios")
_RE_PAQUETE = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*){1,}$")
_RE_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_RE_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_RE_DOMINIO = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)


class ContratoInvalido(ValueError):
    """El contrato de alcance no superó la validación."""

    def __init__(self, errores: list[str]) -> None:
        self.errores = errores
        super().__init__("; ".join(errores))


@dataclass(frozen=True)
class Objetivo:
    tipo: str
    valor: str
    puertos: tuple[int, ...] = ()
    # Solo wifi: BSSID de la red propia/contratada (valor = SSID).
    bssid: str | None = None
    # Solo movil (valor = paquete/bundle de la app autorizada): la
    # plataforma, el hash exacto del binario y el backend autorizado al
    # que la app puede hablar (host/puerto). La app no se instala ni se
    # ejecuta sin estos datos.
    plataforma: str | None = None
    binario_sha256: str | None = None
    backend_host: str | None = None
    backend_puerto: int | None = None

    def cubre(self, host: str, puerto: int | None = None) -> bool:
        if self.puertos and puerto is not None and puerto not in self.puertos:
            return False
        if self.tipo == "ip":
            return host == self.valor
        if self.tipo == "cidr":
            try:
                return ipaddress.ip_address(host) in ipaddress.ip_network(self.valor)
            except ValueError:
                return False
        if self.tipo == "wifi":
            # El objetivo es el SSID declarado o su BSSID exacto.
            if host == self.valor:
                return True
            return bool(self.bssid) and host.upper() == self.bssid.upper()
        if self.tipo == "dominio":
            host = host.lower().rstrip(".")
            dominio = self.valor.lower().rstrip(".")
            return host == dominio or host.endswith("." + dominio)
        if self.tipo == "movil":
            # El objetivo móvil autoriza el tráfico hacia su backend.
            if not self.backend_host:
                return False
            if self.backend_puerto is not None and puerto is not None \
                    and puerto != self.backend_puerto:
                return False
            destino = host.lower().rstrip(".")
            backend = self.backend_host.lower().rstrip(".")
            try:
                ipaddress.ip_address(backend)
                return destino == backend
            except ValueError:
                return destino == backend or destino.endswith("." + backend)
        return False


@dataclass(frozen=True)
class ContratoAlcance:
    nombre: str
    autorizacion_referencia: str
    autorizacion_otorgada_por: str
    autorizacion_fecha: str
    objetivos: tuple[Objetivo, ...]
    ventana_inicio: datetime
    ventana_fin: datetime
    acciones_permitidas: frozenset[str]
    acciones_prohibidas: frozenset[str]
    max_peticiones_por_segundo: int
    datos_crudos: dict = field(default_factory=dict, repr=False)

    def vigente(self, ahora: datetime | None = None) -> bool:
        ahora = ahora or datetime.now(timezone.utc)
        return self.ventana_inicio <= ahora <= self.ventana_fin

    def permite_objetivo(self, host: str, puerto: int | None = None) -> bool:
        return any(obj.cubre(host, puerto) for obj in self.objetivos)

    def permite_accion(self, accion: str) -> bool:
        accion = accion.strip().lower()
        return accion in self.acciones_permitidas and accion not in self.acciones_prohibidas


def _parsear_fecha(valor: object, campo: str, errores: list[str]) -> datetime | None:
    if not isinstance(valor, str) or not valor.strip():
        errores.append(f"{campo}: obligatorio, en formato ISO 8601 con zona horaria")
        return None
    try:
        fecha = datetime.fromisoformat(valor.replace("Z", "+00:00"))
    except ValueError:
        errores.append(f"{campo}: fecha ISO 8601 no válida: {valor!r}")
        return None
    if fecha.tzinfo is None:
        errores.append(f"{campo}: debe incluir zona horaria")
        return None
    return fecha


def validar_contrato(datos: object) -> ContratoAlcance:
    """Valida un dict de contrato y devuelve el objeto, o lanza ContratoInvalido."""
    errores: list[str] = []
    if not isinstance(datos, dict):
        raise ContratoInvalido(["el contrato debe ser un objeto JSON"])

    nombre = datos.get("nombre")
    if not isinstance(nombre, str) or not nombre.strip():
        errores.append("nombre: obligatorio")

    autorizacion = datos.get("autorizacion")
    if not isinstance(autorizacion, dict):
        errores.append("autorizacion: obligatorio (referencia, otorgada_por, fecha)")
        autorizacion = {}
    for campo in ("referencia", "otorgada_por", "fecha"):
        valor = autorizacion.get(campo)
        if not isinstance(valor, str) or not valor.strip():
            errores.append(f"autorizacion.{campo}: obligatorio")

    objetivos: list[Objetivo] = []
    crudos = datos.get("objetivos")
    if not isinstance(crudos, list) or not crudos:
        errores.append("objetivos: lista no vacía obligatoria")
        crudos = []
    for i, crudo in enumerate(crudos):
        if not isinstance(crudo, dict):
            errores.append(f"objetivos[{i}]: debe ser un objeto")
            continue
        tipo = crudo.get("tipo")
        valor = crudo.get("valor")
        if tipo not in TIPOS_OBJETIVO:
            errores.append(
                f"objetivos[{i}].tipo: debe ser ip, cidr, dominio, "
                f"wifi o movil")
            continue
        if not isinstance(valor, str) or not valor.strip():
            errores.append(f"objetivos[{i}].valor: obligatorio")
            continue
        valor = valor.strip()
        try:
            if tipo == "ip":
                ipaddress.ip_address(valor)
            elif tipo == "cidr":
                ipaddress.ip_network(valor, strict=False)
            elif tipo == "wifi":
                if len(valor) > 32 or any(ord(c) < 32 for c in valor):
                    errores.append(
                        f"objetivos[{i}].valor: SSID no válido: {valor!r}")
                    continue
            elif tipo == "movil":
                if not _RE_PAQUETE.match(valor):
                    errores.append(
                        f"objetivos[{i}].valor: paquete/bundle no "
                        f"válido: {valor!r}")
                    continue
            elif not _RE_DOMINIO.match(valor):
                errores.append(f"objetivos[{i}].valor: dominio no válido: {valor!r}")
                continue
        except ValueError:
            errores.append(f"objetivos[{i}].valor: {tipo} no válido: {valor!r}")
            continue
        bssid = crudo.get("bssid")
        if bssid is not None:
            if tipo != "wifi" or not isinstance(bssid, str) \
                    or not _RE_MAC.match(bssid.strip()):
                errores.append(
                    f"objetivos[{i}].bssid: MAC válida solo en wifi")
                continue
            bssid = bssid.strip().upper()
        plataforma = crudo.get("plataforma")
        binario_sha256 = crudo.get("binario_sha256")
        backend_host = None
        backend_puerto = None
        if tipo == "movil":
            if plataforma not in PLATAFORMAS_MOVIL:
                errores.append(
                    f"objetivos[{i}].plataforma: android o ios "
                    "obligatoria en un objetivo movil")
                continue
            if not isinstance(binario_sha256, str) \
                    or not _RE_SHA256.match(binario_sha256.strip()):
                errores.append(
                    f"objetivos[{i}].binario_sha256: hash SHA-256 "
                    "(64 hex) del binario obligatorio en movil")
                continue
            binario_sha256 = binario_sha256.strip().lower()
            backend = crudo.get("backend")
            if not isinstance(backend, dict):
                errores.append(
                    f"objetivos[{i}].backend: objeto con host y puerto "
                    "del backend autorizado obligatorio en movil")
                continue
            bh = backend.get("host")
            bp = backend.get("puerto")
            es_ip = False
            if isinstance(bh, str) and bh.strip():
                bh = bh.strip()
                try:
                    ipaddress.ip_address(bh)
                    es_ip = True
                except ValueError:
                    es_ip = False
                if not es_ip and not _RE_DOMINIO.match(bh):
                    errores.append(
                        f"objetivos[{i}].backend.host: ip o dominio "
                        f"válido: {bh!r}")
                    continue
            else:
                errores.append(
                    f"objetivos[{i}].backend.host: obligatorio")
                continue
            if not isinstance(bp, int) or isinstance(bp, bool) \
                    or not 1 <= bp <= 65535:
                errores.append(
                    f"objetivos[{i}].backend.puerto: entero 1-65535")
                continue
            backend_host = bh
            backend_puerto = bp
        elif plataforma is not None or binario_sha256 is not None \
                or crudo.get("backend") is not None:
            errores.append(
                f"objetivos[{i}]: plataforma/binario_sha256/backend "
                "solo en un objetivo movil")
            continue
        puertos_crudos = crudo.get("puertos", [])
        puertos: list[int] = []
        if puertos_crudos is not None:
            if not isinstance(puertos_crudos, list) or any(
                not isinstance(p, int) or isinstance(p, bool) or not 1 <= p <= 65535
                for p in puertos_crudos
            ):
                errores.append(f"objetivos[{i}].puertos: enteros entre 1 y 65535")
                continue
            puertos = puertos_crudos
        objetivos.append(Objetivo(
            tipo=tipo, valor=valor, puertos=tuple(puertos), bssid=bssid,
            plataforma=plataforma if tipo == "movil" else None,
            binario_sha256=binario_sha256 if tipo == "movil" else None,
            backend_host=backend_host, backend_puerto=backend_puerto))

    ventana = datos.get("ventana")
    if not isinstance(ventana, dict):
        errores.append("ventana: obligatoria (inicio, fin)")
        ventana = {}
    inicio = _parsear_fecha(ventana.get("inicio"), "ventana.inicio", errores)
    fin = _parsear_fecha(ventana.get("fin"), "ventana.fin", errores)
    if inicio and fin and inicio >= fin:
        errores.append("ventana: inicio debe ser anterior a fin")

    def _acciones(campo: str, obligatoria: bool) -> frozenset[str]:
        valor = datos.get(campo)
        if valor is None and not obligatoria:
            return frozenset()
        if not isinstance(valor, list) or (obligatoria and not valor):
            errores.append(f"{campo}: lista {'no vacía ' if obligatoria else ''}obligatoria")
            return frozenset()
        if any(not isinstance(a, str) or not a.strip() for a in valor):
            errores.append(f"{campo}: cada acción debe ser texto no vacío")
            return frozenset()
        return frozenset(a.strip().lower() for a in valor)

    permitidas = _acciones("acciones_permitidas", obligatoria=True)
    prohibidas = _acciones("acciones_prohibidas", obligatoria=False)
    conflicto = permitidas & prohibidas
    if conflicto:
        errores.append(
            "acciones a la vez permitidas y prohibidas: " + ", ".join(sorted(conflicto))
        )

    limites = datos.get("limites")
    if not isinstance(limites, dict):
        errores.append("limites: obligatorio (max_peticiones_por_segundo)")
        limites = {}
    ritmo = limites.get("max_peticiones_por_segundo")
    if not isinstance(ritmo, int) or isinstance(ritmo, bool) or ritmo <= 0:
        errores.append("limites.max_peticiones_por_segundo: entero positivo obligatorio")
        ritmo = 0

    confirmados = datos.get("placeholders_confirmados")
    if confirmados is not None and not isinstance(confirmados, bool):
        errores.append("placeholders_confirmados: debe ser true o false")

    if errores:
        raise ContratoInvalido(errores)

    return ContratoAlcance(
        nombre=nombre.strip(),
        autorizacion_referencia=autorizacion["referencia"].strip(),
        autorizacion_otorgada_por=autorizacion["otorgada_por"].strip(),
        autorizacion_fecha=autorizacion["fecha"].strip(),
        objetivos=tuple(objetivos),
        ventana_inicio=inicio,
        ventana_fin=fin,
        acciones_permitidas=permitidas,
        acciones_prohibidas=prohibidas,
        max_peticiones_por_segundo=ritmo,
        datos_crudos=datos,
    )


def cargar_contrato(ruta: str | Path) -> ContratoAlcance:
    """Lee y valida un contrato de alcance desde un archivo JSON."""
    texto = Path(ruta).read_text(encoding="utf-8")
    try:
        datos = json.loads(texto)
    except json.JSONDecodeError as exc:
        raise ContratoInvalido([f"JSON no válido: {exc}"]) from exc
    return validar_contrato(datos)
