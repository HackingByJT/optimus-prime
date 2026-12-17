"""Ejecución real dentro del sandbox Kali (Fases 5 y 6).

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

BINARIOS_PERMITIDOS = ("curl", "nmap", "dig", "nc", "whatweb",
                       "nikto", "sqlmap", "gobuster")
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
    "whatweb": "reconocimiento", "nikto": "explotacion",
    "sqlmap": "explotacion", "gobuster": "reconocimiento",
}

# Scripts NSE seguros permitidos (lista cerrada, Fase 6). Nada de
# categorías vuln/exploit/brute ni --script-args.
SCRIPTS_NMAP_PERMITIDOS = frozenset({
    "banner", "http-title", "http-headers", "http-methods",
    "http-robots.txt", "http-security-headers", "ssl-cert",
    "http-server-header",
})
# Wordlists permitidas para gobuster: la pequeña propia y la de dirb.
WORDLISTS_PERMITIDAS = frozenset({
    "/usr/share/optimus/wordlist.txt",
    "/usr/share/wordlists/dirb/common.txt",
})
MAX_CUERPO = 4096
MAX_CABECERA = 1024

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
                       "-sS", "-si", "-is", "-G", "--get",
                       "--compressed", "--http1.1", "-v"}
    flags_con_valor = {"-m", "--max-time", "--connect-timeout", "-X",
                       "--request", "-H", "--header", "-d", "--data",
                       "--data-raw", "--data-binary", "--data-urlencode",
                       "--json", "-w", "--write-out", "-A",
                       "--user-agent", "-e", "--referer", "-b",
                       "--cookie", "--oauth2-bearer", "-D",
                       "--dump-header"}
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
            if arg in ("-d", "--data", "--data-raw", "--data-binary",
                       "--data-urlencode", "--json") \
                    and len(valor) > MAX_CUERPO:
                raise ArgvRechazado("cuerpo de curl demasiado largo")
            if arg in ("-H", "--header", "-b", "--cookie",
                       "--oauth2-bearer") and len(valor) > MAX_CABECERA:
                raise ArgvRechazado("cabecera/cookie de curl demasiado larga")
            if arg in ("-D", "--dump-header") and valor != "-":
                raise ArgvRechazado("curl -D solo permite '-' (stdout)")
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
        elif arg == "--script":
            if i + 1 >= len(args):
                raise ArgvRechazado("nmap --script sin valor")
            scripts = {x.strip() for x in args[i + 1].split(",") if x.strip()}
            if not scripts or not scripts <= SCRIPTS_NMAP_PERMITIDOS:
                raise ArgvRechazado(
                    "nmap --script solo permite la lista cerrada segura: "
                    + ", ".join(sorted(SCRIPTS_NMAP_PERMITIDOS)))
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


def _url_objetivo(url: str) -> tuple[str, int | None]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ArgvRechazado(f"URL no válida: {url!r}")
    if parsed.username or parsed.password:
        raise ArgvRechazado("URL con credenciales no permitida")
    puerto = parsed.port or (443 if parsed.scheme == "https" else 80)
    return _validar_host(parsed.hostname), puerto


def _entero_en_rango(valor: str, minimo: int, maximo: int,
                     nombre: str) -> int:
    if not valor.isdigit() or not minimo <= int(valor) <= maximo:
        raise ArgvRechazado(f"{nombre} entre {minimo} y {maximo}")
    return int(valor)


def _objetivo_whatweb(args: list[str]) -> tuple[str, int | None]:
    urls: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("--no-errors", "-q", "--quiet", "-v"):
            i += 1
        elif arg in ("-a", "--aggression"):
            if i + 1 >= len(args):
                raise ArgvRechazado("whatweb -a sin valor")
            _entero_en_rango(args[i + 1], 1, 3, "whatweb -a")
            i += 2
        elif arg.startswith("--aggression="):
            _entero_en_rango(arg.split("=", 1)[1], 1, 3, "whatweb -a")
            i += 1
        elif arg in ("--log-brief", "--log-json", "--log-xml"):
            if i + 1 >= len(args) or args[i + 1] != "-":
                raise ArgvRechazado("whatweb solo permite log a '-' (stdout)")
            i += 2
        elif arg in ("-U", "--user-agent"):
            if i + 1 >= len(args) or len(args[i + 1]) > MAX_CABECERA:
                raise ArgvRechazado("whatweb user-agent no válido")
            i += 2
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de whatweb no permitida: {arg}")
        else:
            urls.append(arg)
            i += 1
    if len(urls) != 1:
        raise ArgvRechazado("whatweb exige exactamente una URL objetivo")
    return _url_objetivo(urls[0])


def _objetivo_nikto(args: list[str]) -> tuple[str, int | None]:
    host: str | None = None
    puerto: int | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-nointeractive", "-ssl", "-nossl", "-followredirects"):
            # -followredirects queda fuera en la práctica: ver abajo.
            if arg == "-followredirects":
                raise ArgvRechazado(
                    "nikto -followredirects no permitido (podría salir "
                    "del alcance)")
            i += 1
        elif arg in ("-h", "-host"):
            if i + 1 >= len(args):
                raise ArgvRechazado("nikto -h sin objetivo")
            valor = args[i + 1]
            if "://" in valor:
                host, puerto_url = _url_objetivo(valor)
                puerto = puerto or puerto_url
            else:
                host = _validar_host(valor)
            i += 2
        elif arg in ("-p", "-port"):
            if i + 1 >= len(args):
                raise ArgvRechazado("nikto -p sin puerto")
            puerto = _validar_puerto(args[i + 1])
            i += 2
        elif arg == "-Tuning":
            if i + 1 >= len(args) or not re.fullmatch(
                    r"[0-9a-cx]{1,12}", args[i + 1]):
                raise ArgvRechazado("nikto -Tuning no válido")
            i += 2
        elif arg in ("-maxtime", "-timeout"):
            if i + 1 >= len(args) or not re.fullmatch(
                    r"\d{1,4}[sm]?", args[i + 1]):
                raise ArgvRechazado(f"nikto {arg} no válido")
            i += 2
        elif arg in ("-useragent", "-vhost"):
            if i + 1 >= len(args) or len(args[i + 1]) > MAX_CABECERA:
                raise ArgvRechazado(f"nikto {arg} no válido")
            i += 2
        elif arg in ("-o", "-output"):
            if i + 1 >= len(args) or args[i + 1] != "-":
                raise ArgvRechazado("nikto -o solo permite '-' (stdout)")
            i += 2
        elif arg == "-Format":
            if i + 1 >= len(args) or args[i + 1] not in ("txt", "json"):
                raise ArgvRechazado("nikto -Format solo txt o json")
            i += 2
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de nikto no permitida: {arg}")
        else:
            raise ArgvRechazado(f"argumento de nikto no permitido: {arg}")
    if host is None:
        raise ArgvRechazado("nikto exige -h con el objetivo")
    return host, puerto


def _objetivo_sqlmap(args: list[str]) -> tuple[str, int | None]:
    url: str | None = None
    sin_valor = {"--batch", "--flush-session", "--disable-coloring",
                 "--banner", "--current-user", "--current-db", "--is-dba",
                 "--dbs", "--tables", "--columns", "--schema",
                 "--random-agent", "--force-ssl"}
    con_valor = {"-u", "--url", "--level", "--risk", "--technique",
                 "--threads", "--timeout", "--retries", "--data",
                 "--cookie", "--headers", "--user-agent", "-p",
                 "--dbms", "--output-dir", "--delay"}
    i = 0
    while i < len(args):
        arg = args[i]
        nombre, igual, valor_inline = arg.partition("=")
        if nombre in sin_valor and not igual:
            i += 1
            continue
        if nombre in con_valor:
            if igual:
                valor, avance = valor_inline, 1
            elif i + 1 < len(args):
                valor, avance = args[i + 1], 2
            else:
                raise ArgvRechazado(f"sqlmap {nombre} sin valor")
            if nombre in ("-u", "--url"):
                if url is not None:
                    raise ArgvRechazado("sqlmap exige una sola URL")
                url = valor
            elif nombre == "--level":
                _entero_en_rango(valor, 1, 3, "sqlmap --level")
            elif nombre == "--risk":
                _entero_en_rango(valor, 1, 2, "sqlmap --risk")
            elif nombre == "--threads":
                _entero_en_rango(valor, 1, 4, "sqlmap --threads")
            elif nombre == "--timeout":
                _entero_en_rango(valor, 1, 60, "sqlmap --timeout")
            elif nombre == "--retries":
                _entero_en_rango(valor, 0, 2, "sqlmap --retries")
            elif nombre == "--technique":
                if not valor or not set(valor.upper()) <= set("BEUS"):
                    raise ArgvRechazado(
                        "sqlmap --technique solo B/E/U/S (sin T/Q)")
            elif nombre in ("--data",):
                if len(valor) > MAX_CUERPO:
                    raise ArgvRechazado("sqlmap --data demasiado largo")
            elif nombre in ("--cookie", "--headers", "--user-agent"):
                if len(valor) > MAX_CABECERA:
                    raise ArgvRechazado(f"sqlmap {nombre} demasiado largo")
            elif nombre == "-p":
                if not re.fullmatch(r"[A-Za-z0-9_,-]{1,64}", valor):
                    raise ArgvRechazado("sqlmap -p no válido")
            elif nombre == "--dbms":
                if not re.fullmatch(r"[A-Za-z0-9 ]{1,32}", valor):
                    raise ArgvRechazado("sqlmap --dbms no válido")
            elif nombre == "--output-dir":
                if not re.fullmatch(r"/tmp/[A-Za-z0-9_/-]{1,64}", valor):
                    raise ArgvRechazado(
                        "sqlmap --output-dir solo bajo /tmp del sandbox")
            elif nombre == "--delay":
                try:
                    if not 0 <= float(valor) <= 5:
                        raise ValueError
                except ValueError:
                    raise ArgvRechazado("sqlmap --delay entre 0 y 5") from None
            i += avance
            continue
        # --dump, --os-shell, --file-read/write, --sql-shell,
        # --passwords, --proxy, -r/-l (archivos) y todo lo demás: fuera.
        raise ArgvRechazado(f"flag de sqlmap no permitida: {arg}")
    if url is None:
        raise ArgvRechazado("sqlmap exige -u con la URL objetivo")
    return _url_objetivo(url)


def _objetivo_gobuster(args: list[str]) -> tuple[str, int | None]:
    if not args or args[0] != "dir":
        raise ArgvRechazado("gobuster solo permite el modo 'dir'")
    url: str | None = None
    wordlist: str | None = None
    i = 1
    while i < len(args):
        arg = args[i]
        if arg in ("-q", "--quiet", "--no-error", "-e", "--expanded",
                   "-r", "--follow-redirect"):
            if arg in ("-r", "--follow-redirect"):
                raise ArgvRechazado(
                    "gobuster -r no permitido (podría salir del alcance)")
            i += 1
        elif arg in ("-u", "--url", "-w", "--wordlist", "-t",
                     "--threads", "--timeout", "-s", "--status-codes",
                     "-x", "--extensions", "-c", "--cookies",
                     "--delay", "-a", "--useragent"):
            if i + 1 >= len(args):
                raise ArgvRechazado(f"gobuster {arg} sin valor")
            valor = args[i + 1]
            if arg in ("-u", "--url"):
                if url is not None:
                    raise ArgvRechazado("gobuster exige una sola URL")
                url = valor
            elif arg in ("-w", "--wordlist"):
                if valor not in WORDLISTS_PERMITIDAS:
                    raise ArgvRechazado(
                        "gobuster -w solo permite las wordlists del "
                        "sandbox: " + ", ".join(sorted(WORDLISTS_PERMITIDAS)))
                wordlist = valor
            elif arg in ("-t", "--threads"):
                _entero_en_rango(valor, 1, 10, "gobuster -t")
            elif arg == "--timeout":
                if not re.fullmatch(r"\d{1,3}s", valor):
                    raise ArgvRechazado("gobuster --timeout como 10s")
            elif arg in ("-s", "--status-codes"):
                if not re.fullmatch(r"[0-9,]{3,32}", valor):
                    raise ArgvRechazado("gobuster -s no válido")
            elif arg in ("-x", "--extensions"):
                if not re.fullmatch(r"[A-Za-z0-9,]{1,32}", valor):
                    raise ArgvRechazado("gobuster -x no válido")
            elif arg in ("-c", "--cookies", "-a", "--useragent"):
                if len(valor) > MAX_CABECERA:
                    raise ArgvRechazado(f"gobuster {arg} demasiado largo")
            elif arg == "--delay":
                if not re.fullmatch(r"\d{1,4}ms|\d{1,2}s", valor):
                    raise ArgvRechazado("gobuster --delay no válido")
            i += 2
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de gobuster no permitida: {arg}")
        else:
            raise ArgvRechazado(
                f"argumento de gobuster no permitido: {arg}")
    if url is None or wordlist is None:
        raise ArgvRechazado("gobuster dir exige -u y -w")
    return _url_objetivo(url)


_EXTRACTORES = {
    "curl": _objetivo_curl, "nmap": _objetivo_nmap,
    "dig": _objetivo_dig, "nc": _objetivo_nc,
    "whatweb": _objetivo_whatweb, "nikto": _objetivo_nikto,
    "sqlmap": _objetivo_sqlmap, "gobuster": _objetivo_gobuster,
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
