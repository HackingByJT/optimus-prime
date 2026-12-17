"""Ejecución real dentro del sandbox Kali (Fase 5).

Sin shell libre: solo binarios de una lista blanca (``curl``, ``nmap``
con flags acotados, ``dig`` y ``nc -z``), argv validado token a token,
objetivo extraído del propio argv y pasado por la puerta del contrato
**antes** de ejecutar. Fuera de alcance: denegado y registrado, el
proceso nunca se lanza.

El proceso es inyectable para pruebas sin Docker: recibe el argv
completo (``docker exec <contenedor> ...``) y un timeout, y devuelve
``(codigo, salida)``, un dict o texto.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlparse

BINARIOS_PERMITIDOS = ("curl", "nmap", "dig", "nc")
CONTENEDOR_DEFECTO = "optimus-sandbox"
MAX_SALIDA_DEFECTO = 8000
TIMEOUT_DEFECTO = 60.0

# Metacaracteres de shell y sustituciones: nunca en un argv válido.
_METACARACTERES = re.compile(r"[;&|`$<>\n\r\x00]|\$\(|&&|\|\|")
_RE_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
_RE_PUERTOS = re.compile(r"^\d{1,5}([,-]\d{1,5})*$")

# Acción del contrato que gobierna cada binario por defecto.
_ACCION_BINARIO = {
    "curl": "explotacion", "nmap": "reconocimiento",
    "dig": "reconocimiento", "nc": "reconocimiento",
}

Proceso = Callable[[list[str], float], object]


class ArgvRechazado(ValueError):
    """El argv no supera la lista blanca; no se ejecuta nada."""


@dataclass(frozen=True)
class ObjetivoArgv:
    binario: str
    host: str
    puerto: int | None
    accion: str


def _validar_host(host: str) -> str:
    host = host.strip().rstrip(".")
    if not host or not _RE_HOST.match(host) or ".." in host:
        raise ArgvRechazado(f"objetivo no válido en argv: {host!r}")
    return host


def _validar_puerto(valor: str) -> int:
    try:
        puerto = int(valor)
    except ValueError:
        raise ArgvRechazado(f"puerto no válido: {valor!r}") from None
    if not 1 <= puerto <= 65535:
        raise ArgvRechazado(f"puerto fuera de rango: {puerto}")
    return puerto


def _objetivo_curl(args: list[str]) -> tuple[str, int | None]:
    flags_sin_valor = {"-s", "-S", "-i", "-I", "-k", "--insecure",
                       "-sS", "-si", "-is"}
    flags_con_valor = {"-m", "--max-time", "--connect-timeout", "-X",
                       "--request", "-H", "--header", "-d", "--data",
                       "--data-raw", "-w", "--write-out", "-A",
                       "--user-agent", "-e", "--referer"}
    metodos = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
    urls: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in flags_sin_valor:
            i += 1
        elif arg in flags_con_valor:
            if i + 1 >= len(args):
                raise ArgvRechazado(f"flag sin valor: {arg}")
            valor = args[i + 1]
            if arg in ("-X", "--request") and valor.upper() not in metodos:
                raise ArgvRechazado(f"método HTTP no permitido: {valor}")
            if arg in ("-m", "--max-time", "--connect-timeout"):
                try:
                    if not 0 < float(valor) <= 120:
                        raise ValueError
                except ValueError:
                    raise ArgvRechazado(
                        f"timeout no válido: {valor}") from None
            i += 2
        elif arg in ("-o", "--output"):
            if i + 1 >= len(args) or args[i + 1] != "/dev/null":
                raise ArgvRechazado("curl -o solo permite /dev/null")
            i += 2
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de curl no permitida: {arg}")
        else:
            urls.append(arg)
            i += 1
    if len(urls) != 1:
        raise ArgvRechazado("curl exige exactamente una URL objetivo")
    parsed = urlparse(urls[0])
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ArgvRechazado(f"URL no válida: {urls[0]!r}")
    if parsed.username or parsed.password:
        raise ArgvRechazado("URL con credenciales no permitida")
    puerto = parsed.port or (443 if parsed.scheme == "https" else 80)
    return _validar_host(parsed.hostname), puerto


def _objetivo_nmap(args: list[str]) -> tuple[str, int | None]:
    flags_sin_valor = {"-sV", "-sT", "-sS", "-Pn", "-n", "-v", "-6"}
    hosts: list[str] = []
    puerto: int | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in flags_sin_valor or re.fullmatch(r"-T[0-5]", arg):
            i += 1
        elif arg == "-oX":
            if i + 1 >= len(args) or args[i + 1] != "-":
                raise ArgvRechazado("nmap -oX solo permite '-' (stdout)")
            i += 2
        elif arg == "-p":
            if i + 1 >= len(args) or not _RE_PUERTOS.match(args[i + 1]):
                raise ArgvRechazado("nmap -p exige puertos como 3000 o 80,443")
            primero = re.split(r"[,-]", args[i + 1])[0]
            puerto = _validar_puerto(primero)
            i += 2
        elif arg == "--max-rate":
            if i + 1 >= len(args) or not args[i + 1].isdigit() \
                    or not 1 <= int(args[i + 1]) <= 1000:
                raise ArgvRechazado("nmap --max-rate entre 1 y 1000")
            i += 2
        elif arg.startswith("-"):
            # Sin --script, sin -oN/-oA a archivos, sin -iL de listas.
            raise ArgvRechazado(f"flag de nmap no permitida: {arg}")
        else:
            hosts.append(arg)
            i += 1
    if len(hosts) != 1:
        raise ArgvRechazado("nmap exige exactamente un objetivo")
    return _validar_host(hosts[0]), puerto


def _objetivo_dig(args: list[str]) -> tuple[str, int | None]:
    tipos = {"A", "AAAA", "TXT", "MX", "NS", "CNAME", "SOA", "PTR"}
    nombres: list[str] = []
    servidor: str | None = None
    puerto: int | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("+"):
            if arg not in ("+short", "+noall", "+answer", "+time=5",
                           "+tries=1"):
                raise ArgvRechazado(f"opción de dig no permitida: {arg}")
            i += 1
        elif arg.startswith("@"):
            servidor = _validar_host(arg[1:])
            i += 1
        elif arg == "-p":
            if i + 1 >= len(args):
                raise ArgvRechazado("dig -p sin puerto")
            puerto = _validar_puerto(args[i + 1])
            i += 2
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de dig no permitida: {arg}")
        elif arg.upper() in tipos:
            i += 1
        else:
            nombres.append(arg)
            i += 1
    if len(nombres) != 1:
        raise ArgvRechazado("dig exige exactamente un nombre objetivo")
    # El destino de red es el servidor DNS si se indica; si no, el
    # nombre consultado. Ambos deben estar en el contrato.
    return servidor or _validar_host(nombres[0]), puerto or 53


def _objetivo_nc(args: list[str]) -> tuple[str, int | None]:
    if "-z" not in args:
        raise ArgvRechazado("nc solo se permite con -z (comprobar puerto)")
    posicionales: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-z", "-v", "-n"):
            i += 1
        elif arg == "-w":
            if i + 1 >= len(args) or not args[i + 1].isdigit() \
                    or not 1 <= int(args[i + 1]) <= 30:
                raise ArgvRechazado("nc -w entre 1 y 30 segundos")
            i += 2
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de nc no permitida: {arg}")
        else:
            posicionales.append(arg)
            i += 1
    if len(posicionales) != 2:
        raise ArgvRechazado("nc -z exige objetivo y puerto")
    return _validar_host(posicionales[0]), _validar_puerto(posicionales[1])


_EXTRACTORES = {
    "curl": _objetivo_curl, "nmap": _objetivo_nmap,
    "dig": _objetivo_dig, "nc": _objetivo_nc,
}


def validar_argv(argv: object, accion: str | None = None) -> ObjetivoArgv:
    """Valida el argv contra la lista blanca y extrae el objetivo.

    Lanza ``ArgvRechazado`` ante shell, metacaracteres, binario no
    permitido o flags fuera de la lista. Nunca devuelve un objetivo
    «aproximado»: si no se puede extraer con certeza, se rechaza.
    """
    if not isinstance(argv, (list, tuple)) or not argv \
            or any(not isinstance(a, str) or not a for a in argv):
        raise ArgvRechazado("argv debe ser una lista de textos no vacía")
    argv = list(argv)
    for arg in argv:
        if _METACARACTERES.search(arg):
            raise ArgvRechazado(
                f"metacarácter de shell no permitido en argv: {arg!r}")
    binario = argv[0].rsplit("/", 1)[-1]
    if binario not in BINARIOS_PERMITIDOS or argv[0] != binario:
        raise ArgvRechazado(
            f"binario no permitido: {argv[0]!r} "
            f"(permitidos: {', '.join(BINARIOS_PERMITIDOS)})")
    host, puerto = _EXTRACTORES[binario](argv[1:])
    return ObjetivoArgv(
        binario=binario, host=host, puerto=puerto,
        accion=(accion or _ACCION_BINARIO[binario]).strip().lower())


def _proceso_docker(argv: list[str], timeout: float) -> tuple[int, str]:
    try:
        hecho = subprocess.run(argv, capture_output=True, text=True,
                               timeout=timeout)
    except FileNotFoundError:
        return 127, "docker no encontrado en el host"
    except subprocess.TimeoutExpired as exc:
        salida = (exc.stdout or b"")
        if isinstance(salida, bytes):
            salida = salida.decode("utf-8", "replace")
        return 124, f"timeout tras {timeout:g}s\n{salida}"
    return hecho.returncode, (hecho.stdout or "") + (hecho.stderr or "")


class EjecutorSandbox:
    """Ejecuta acciones autorizadas dentro del contenedor sandbox."""

    def __init__(self, orquestador, contenedor: str = CONTENEDOR_DEFECTO,
                 proceso: Proceso | None = None,
                 timeout_s: float = TIMEOUT_DEFECTO,
                 max_salida: int = MAX_SALIDA_DEFECTO) -> None:
        self.orquestador = orquestador
        self.contenedor = contenedor
        self.proceso = proceso or _proceso_docker
        self.timeout_s = timeout_s
        self.max_salida = max_salida

    def _truncar(self, salida: str) -> tuple[str, bool]:
        if len(salida) <= self.max_salida:
            return salida, False
        return salida[:self.max_salida] + "\n[... salida truncada ...]", True

    def ejecutar(self, encargo_id: int, argv: list[str],
                 accion: str | None = None,
                 tarea_id: int | None = None,
                 simulacion: bool = False) -> dict:
        """Valida, pasa por la puerta y (si procede) ejecuta en sandbox.

        Devuelve un dict con ``estado``: ``denegado``, ``simulado`` o
        ``ejecutado``. Todo queda en estado + evidencia.
        """
        try:
            objetivo = validar_argv(argv, accion)
        except ArgvRechazado as exc:
            self.orquestador.registrar_evento(
                encargo_id, "argv_rechazado",
                f"Argv rechazado sin ejecutar: {exc}",
                {"argv": argv if isinstance(argv, list) else str(argv),
                 "motivo": str(exc), "tarea": tarea_id})
            return {"estado": "denegado", "motivo": str(exc),
                    "argv": argv}
        decision = self.orquestador.proponer_accion(
            encargo_id, objetivo.host, objetivo.accion,
            puerto=objetivo.puerto)
        if not decision.permitido:
            return {"estado": "denegado", "motivo": decision.motivo,
                    "argv": list(argv), "host": objetivo.host,
                    "puerto": objetivo.puerto}
        comando = ["docker", "exec", self.contenedor, *argv]
        if simulacion:
            self.orquestador.registrar_evento(
                encargo_id, "accion_simulada",
                f"[simulación] {' '.join(comando)}",
                {"argv": list(argv), "host": objetivo.host,
                 "puerto": objetivo.puerto, "tarea": tarea_id})
            return {"estado": "simulado", "argv": list(argv),
                    "comando": comando, "host": objetivo.host,
                    "puerto": objetivo.puerto, "codigo": None,
                    "salida": ""}
        bruto = self.proceso(comando, self.timeout_s)
        if isinstance(bruto, dict):
            codigo = int(bruto.get("codigo", 0))
            salida = str(bruto.get("salida", ""))
        elif isinstance(bruto, tuple):
            codigo, salida = int(bruto[0]), str(bruto[1])
        else:
            codigo, salida = 0, str(bruto)
        salida, truncada = self._truncar(salida)
        self.orquestador.registrar_evento(
            encargo_id, "accion_sandbox",
            f"{' '.join(argv)} → código {codigo} "
            f"({objetivo.host}:{objetivo.puerto})",
            {"argv": list(argv), "host": objetivo.host,
             "puerto": objetivo.puerto, "codigo": codigo,
             "salida": salida, "truncada": truncada, "tarea": tarea_id})
        return {"estado": "ejecutado", "argv": list(argv),
                "comando": comando, "host": objetivo.host,
                "puerto": objetivo.puerto, "codigo": codigo,
                "salida": salida, "truncada": truncada}
