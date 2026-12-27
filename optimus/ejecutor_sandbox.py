"""Ejecución real dentro del sandbox Kali (Fases 5, 6 y 6.1).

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

import json
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import unquote_plus, urlparse

from .evidencia import redactar, redactar_argv

BINARIOS_PERMITIDOS = ("curl", "nmap", "dig", "nc", "whatweb",
                       "nikto", "sqlmap", "gobuster", "hydra", "ffuf",
                       "testssl.sh", "airodump-ng", "aircrack-ng",
                       "wash", "iw", "iwconfig", "ldapsearch",
                       "smbclient", "optimus-navegador", "optimus-adb")
CONTENEDOR_DEFECTO = "optimus-sandbox"
MAX_SALIDA_DEFECTO = 8000
TIMEOUT_DEFECTO = 60.0
# El crawl headless (optimus-navegador) renderiza varias páginas con
# espera por JavaScript y lanza sondas DOM: legítimamente tarda más que
# una sonda curl. Sin un timeout propio, el modo intenso (20 páginas,
# 40 sondas, espera de 5 s) supera TIMEOUT_DEFECTO y se corta, y la
# salida deja de ser JSON ("navegador no disponible"). Cada página lanza
# un Chromium nuevo (hasta 20 s c/u); medido ~4,5 min en una SPA real de
# 20 páginas, así que el tope deja holgura sobre el peor caso (~400 s).
TIMEOUT_NAVEGADOR = 600.0

# Metacaracteres de shell y sustituciones: nunca en un argv válido.
_METACARACTERES = re.compile(r"[;&|`$<>\n\r\x00]|\$\(|&&|\|\|")
# En el cuerpo de una petición (curl -d/--json) el $ solo es dato si
# forma un operador NoSQL acotado dentro de JSON válido (Fase 10.5):
# $regex anclado o $ne/$gt/$gte/$lt/$lte con escalar seguro. Sin shell
# libre el argv nunca se interpreta, y aun así se rechaza $(...),
# backticks, ; & | < > y saltos de línea también en el cuerpo.
_METACARACTERES_CUERPO = re.compile(r"[;&|`<>\n\r\x00]|\$\(|&&|\|\|")
_OPERADORES_NOSQL = frozenset({"$regex", "$ne", "$gt", "$gte", "$lt", "$lte"})
_RE_PATRON_ANCLADO = re.compile(r"^\^[A-Za-z0-9_@.\-\\]+\$$")


def _cuerpo_curl_valido(cuerpo: str) -> bool:
    """True si el cuerpo no trae shell y todo $ es operador acotado."""
    if _METACARACTERES_CUERPO.search(cuerpo):
        return False
    if "$" not in cuerpo:
        return True
    try:
        datos = json.loads(cuerpo)
    except (json.JSONDecodeError, TypeError):
        return False

    def revisar(valor: object) -> bool:
        if isinstance(valor, dict):
            for clave, hijo in valor.items():
                if clave.startswith("$"):
                    if clave not in _OPERADORES_NOSQL:
                        return False
                    if clave == "$regex":
                        if not isinstance(hijo, str) or \
                                not _RE_PATRON_ANCLADO.match(hijo):
                            return False
                    elif hijo is not None and not isinstance(
                            hijo, (int, float, bool)):
                        return False
                elif "$" in clave or not revisar(hijo):
                    return False
            return True
        if isinstance(valor, list):
            return all(revisar(hijo) for hijo in valor)
        if isinstance(valor, str):
            return "$" not in valor
        return valor is None or isinstance(valor, (int, float, bool))

    return revisar(datos)
_RE_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
_RE_PUERTOS = re.compile(r"^\d{1,5}([,-]\d{1,5})*$")

# Acción del contrato que gobierna cada binario por defecto.
_ACCION_BINARIO = {
    "curl": "explotacion", "nmap": "reconocimiento",
    "dig": "reconocimiento", "nc": "reconocimiento",
    "whatweb": "reconocimiento", "nikto": "explotacion",
    "sqlmap": "explotacion", "gobuster": "reconocimiento",
    "hydra": "explotacion", "ffuf": "reconocimiento",
    "testssl.sh": "reconocimiento",
    "airodump-ng": "reconocimiento", "aircrack-ng": "explotacion",
    "wash": "reconocimiento", "iw": "reconocimiento",
    "iwconfig": "reconocimiento",
    # Fase 12 red interna/AD: solo lectura/descubrimiento.
    "ldapsearch": "reconocimiento", "smbclient": "reconocimiento",
    # Fase 16: crawl renderizado + sondas DOM XSS = explotación.
    "optimus-navegador": "explotacion",
    # Fase W13: instalar/ejecutar la app autorizada = explotación.
    "optimus-adb": "explotacion",
}

# Scripts NSE seguros permitidos (lista cerrada, Fase 6). Nada de
# categorías vuln/exploit/brute ni --script-args.
SCRIPTS_NMAP_PERMITIDOS = frozenset({
    "banner", "http-title", "http-headers", "http-methods",
    "http-robots.txt", "http-security-headers", "ssl-cert",
    "http-server-header",
    # Fase 10.1 host autorizado: descubrimiento seguro, sin vuln/
    # exploit/brute ni --script-args.
    "smb-protocols", "smb-security-mode", "ssh-hostkey",
    "ssh-auth-methods", "rdp-enum-encryption", "ldap-rootdse",
})
# Wordlists permitidas para gobuster: la pequeña propia y la de dirb.
WORDLISTS_PERMITIDAS = frozenset({
    "/usr/share/optimus/wordlist.txt",
    "/usr/share/wordlists/dirb/common.txt",
})
# Fase 6.1: listas pequeñas propias de laboratorio para hydra. Nada de
# diccionarios grandes: cuentas de laboratorio y ritmo del contrato.
USUARIOS_PERMITIDOS = frozenset({"/usr/share/optimus/usuarios.txt"})
CLAVES_PERMITIDAS = frozenset({"/usr/share/optimus/claves.txt"})
SERVICIOS_HYDRA = frozenset({
    "http-get", "https-get", "http-post-form", "https-post-form",
    "ssh", "ftp",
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
                       "--json", "-F", "--form", "-w", "--write-out", "-A",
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
                       "--data-urlencode", "--json", "-F", "--form") \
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
    # Fase 10: la URL que el servidor descargaría (imageUrl) también
    # es un destino: solo el propio objetivo o su loopback, mismo
    # puerto. Nunca terceros ni metadata cloud, aunque el modelo lo
    # proponga; la puerta solo ve el host exterior del argv.
    for i, arg in enumerate(args[:-1]):
        if arg not in ("-d", "--data", "--data-raw", "--json",
                       "--data-urlencode", "--data-binary",
                       "-F", "--form"):
            continue
        # JSON {"imageUrl": "..."} y formulario imageUrl=... (Fase
        # 10.3: la ruta SSRF lee el campo como formulario).
        destinos = re.findall(
            r'"imageUrl"\s*:\s*"([^"]+)"', args[i + 1])
        destinos += [unquote_plus(d) for d in re.findall(
            r'(?:^|&)imageUrl=([^&]+)', args[i + 1])]
        for destino in destinos:
            interno = urlparse(destino)
            host_interno = (interno.hostname or "").lower()
            puerto_interno = interno.port or (
                443 if interno.scheme == "https" else 80)
            if interno.scheme not in ("http", "https") or \
                    host_interno not in (
                        "localhost", "127.0.0.1",
                        parsed.hostname.lower()) or \
                    puerto_interno != puerto:
                raise ArgvRechazado(
                    "imageUrl solo permite el propio objetivo o su "
                    f"loopback en el puerto {puerto}: {destino!r}")
    return _validar_host(parsed.hostname), puerto


def _objetivo_nmap(args: list[str]) -> tuple[str, int | None]:
    flags_sin_valor = {"-sV", "-sT", "-sS", "-Pn", "-n", "-v", "-6",
                       "--unprivileged"}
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
    tipos = {"A", "AAAA", "TXT", "MX", "NS", "CNAME", "SOA", "PTR", "SRV"}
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
    if not args or args[0] not in ("dir", "vhost"):
        raise ArgvRechazado("gobuster solo permite los modos 'dir' y 'vhost'")
    url: str | None = None
    wordlist: str | None = None
    i = 1
    while i < len(args):
        arg = args[i]
        if arg in ("-q", "--quiet", "--no-error", "-e", "--expanded",
                   "-r", "--follow-redirect", "--append-domain"):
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
        raise ArgvRechazado("gobuster exige -u y -w")
    return _url_objetivo(url)


_EXTRACTORES = {
    "curl": _objetivo_curl, "nmap": _objetivo_nmap,
    "dig": _objetivo_dig, "nc": _objetivo_nc,
    "whatweb": _objetivo_whatweb, "nikto": _objetivo_nikto,
    "sqlmap": _objetivo_sqlmap, "gobuster": _objetivo_gobuster,
}


# -- Fase 6.1: hydra, ffuf, testssl.sh y WiFi autorizado ------------------
#
# hydra/ffuf solo contra el objetivo del contrato, con listas pequeñas
# propias y ritmo acotado (el ejecutor además lo cruza con el límite
# del contrato). WiFi: airodump/aircrack/wash/iw/iwconfig sin
# desautenticación (aireplay-ng y reaver NO están en la lista blanca:
# deauth es DoS y está prohibido por contrato).

_RE_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_RE_IFACE = re.compile(r"^[A-Za-z0-9_.-]{1,16}$")
_RE_CAPTURA = re.compile(r"^/(?:tmp|trabajo)/[A-Za-z0-9_.-]{1,64}\.cap$")


def _objetivo_hydra(args: list[str]) -> tuple[str, int | None]:
    usuario = usuarios = claves = None
    tareas = None
    puerto = None
    posicionales: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-f", "-q", "-vV", "-I"):
            i += 1
        elif arg in ("-l", "-L", "-p", "-P", "-t", "-w", "-s",
                     "-e", "-m", "-o"):
            if i + 1 >= len(args):
                raise ArgvRechazado(f"hydra {arg} sin valor")
            valor = args[i + 1]
            if arg == "-l":
                if not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", valor):
                    raise ArgvRechazado("hydra -l usuario no válido")
                usuario = valor
            elif arg == "-L":
                if valor not in USUARIOS_PERMITIDOS:
                    raise ArgvRechazado(
                        "hydra -L solo permite la lista pequeña de "
                        "laboratorio: " + ", ".join(sorted(USUARIOS_PERMITIDOS)))
                usuarios = valor
            elif arg == "-p":
                if len(valor) > 64:
                    raise ArgvRechazado("hydra -p demasiado largo")
            elif arg == "-P":
                if valor not in CLAVES_PERMITIDAS:
                    raise ArgvRechazado(
                        "hydra -P solo permite la lista pequeña de "
                        "laboratorio: " + ", ".join(sorted(CLAVES_PERMITIDAS)))
                claves = valor
            elif arg == "-t":
                tareas = _entero_en_rango(valor, 1, 4, "hydra -t")
            elif arg == "-w":
                _entero_en_rango(valor, 1, 30, "hydra -w")
            elif arg == "-s":
                puerto = _validar_puerto(valor)
            elif arg == "-e":
                if not set(valor) <= set("nsr"):
                    raise ArgvRechazado("hydra -e solo n/s/r")
            elif arg == "-m":
                if len(valor) > 256 or "://" in valor:
                    raise ArgvRechazado("hydra -m no válido")
            elif arg == "-o":
                raise ArgvRechazado("hydra -o a archivo no permitido")
            i += 2
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de hydra no permitida: {arg}")
        else:
            posicionales.append(arg)
            i += 1
    if len(posicionales) != 2:
        raise ArgvRechazado("hydra exige objetivo y servicio")
    host, servicio = posicionales
    if servicio not in SERVICIOS_HYDRA:
        raise ArgvRechazado(
            "hydra solo servicios de laboratorio: "
            + ", ".join(sorted(SERVICIOS_HYDRA)))
    if not (usuario or usuarios) or not claves:
        raise ArgvRechazado(
            "hydra exige -l/-L de laboratorio y -P de laboratorio")
    if puerto is None:
        puerto = {"https-get": 443, "https-post-form": 443,
                  "ssh": 22, "ftp": 21}.get(servicio, 80)
    return _validar_host(host), puerto


def _objetivo_ffuf(args: list[str]) -> tuple[str, int | None]:
    url = wordlist = None
    ritmo = None
    i = 0
    while i < len(args):
        arg = args[i]
        nombre, igual, inline = arg.partition("=")
        if nombre in ("-s", "-c", "-noninteractive", "-ac"):
            if igual:
                raise ArgvRechazado(f"ffuf {nombre} sin valor")
            i += 1
            continue
        if nombre in ("-u", "-w", "-rate", "-t", "-timeout", "-mc",
                      "-fs", "-fl", "-fw", "-fc", "-H", "-X", "-d",
                      "-e", "-recursion-depth"):
            if igual:
                valor, avance = inline, 1
            elif i + 1 < len(args):
                valor, avance = args[i + 1], 2
            else:
                raise ArgvRechazado(f"ffuf {nombre} sin valor")
            if nombre == "-u":
                if url is not None or "FUZZ" not in valor:
                    raise ArgvRechazado("ffuf -u exige una URL con FUZZ")
                url = valor
            elif nombre == "-w":
                if valor not in WORDLISTS_PERMITIDAS:
                    raise ArgvRechazado(
                        "ffuf -w solo permite las wordlists del sandbox")
                wordlist = valor
            elif nombre == "-rate":
                ritmo = _entero_en_rango(valor, 1, 10, "ffuf -rate")
            elif nombre == "-t":
                _entero_en_rango(valor, 1, 10, "ffuf -t")
            elif nombre == "-timeout":
                _entero_en_rango(valor, 1, 30, "ffuf -timeout")
            elif nombre in ("-mc", "-fc"):
                if not re.fullmatch(r"[0-9,]{3,32}", valor):
                    raise ArgvRechazado(f"ffuf {nombre} no válido")
            elif nombre in ("-fs", "-fl", "-fw"):
                if not re.fullmatch(r"[0-9,]{1,32}", valor):
                    raise ArgvRechazado(f"ffuf {nombre} no válido")
            elif nombre == "-H":
                if len(valor) > MAX_CABECERA:
                    raise ArgvRechazado("ffuf -H demasiado largo")
            elif nombre == "-X":
                if valor.upper() not in ("GET", "POST", "PUT", "PATCH",
                                         "DELETE", "HEAD", "OPTIONS"):
                    raise ArgvRechazado("ffuf -X método no permitido")
            elif nombre == "-d":
                if len(valor) > MAX_CUERPO:
                    raise ArgvRechazado("ffuf -d demasiado largo")
            elif nombre == "-e":
                if not re.fullmatch(r"[A-Za-z0-9.,]{1,32}", valor):
                    raise ArgvRechazado("ffuf -e no válido")
            elif nombre == "-recursion-depth":
                _entero_en_rango(valor, 0, 2, "ffuf -recursion-depth")
            i += avance
            continue
        # -o/-of (archivos), -x/-replay-proxy (proxy), -maxtime largo: fuera.
        raise ArgvRechazado(f"flag de ffuf no permitida: {arg}")
    if url is None or wordlist is None:
        raise ArgvRechazado("ffuf exige -u con FUZZ y -w del sandbox")
    if ritmo is None:
        raise ArgvRechazado("ffuf exige -rate acotado (ritmo del contrato)")
    return _url_objetivo(url.replace("FUZZ", "optimus"))


def _objetivo_testssl(args: list[str]) -> tuple[str, int | None]:
    sin_valor = {"--quiet", "--protocols", "--server-defaults",
                 "--headers", "--vulnerabilities", "--heartbleed",
                 "--ccs-injection", "--robot", "--sweet32",
                 "--server-preference", "--cipher-per-proto"}
    objetivos: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        nombre, igual, inline = arg.partition("=")
        if nombre in sin_valor and not igual:
            i += 1
        elif nombre in ("--color", "--warning", "--openssl-timeout",
                        "--connect-timeout"):
            valor = inline if igual else (
                args[i + 1] if i + 1 < len(args) else "")
            if not valor:
                raise ArgvRechazado(f"testssl.sh {nombre} sin valor")
            if nombre == "--color" and valor not in ("0", "1", "2", "3"):
                raise ArgvRechazado("testssl.sh --color entre 0 y 3")
            if nombre in ("--openssl-timeout", "--connect-timeout"):
                _entero_en_rango(valor, 1, 30, f"testssl.sh {nombre}")
            i += 1 if igual else 2
        elif arg.startswith("-"):
            # --logfile/--jsonfile/--htmlfile y demás salidas: fuera.
            raise ArgvRechazado(f"flag de testssl.sh no permitida: {arg}")
        else:
            objetivos.append(arg)
            i += 1
    if len(objetivos) != 1:
        raise ArgvRechazado("testssl.sh exige exactamente un objetivo")
    objetivo = objetivos[0]
    if "://" in objetivo:
        return _url_objetivo(objetivo)
    host, sep, puerto_txt = objetivo.rpartition(":")
    if sep and puerto_txt.isdigit():
        return _validar_host(host), _validar_puerto(puerto_txt)
    return _validar_host(objetivo), 443


def _iface_valida(valor: str) -> str:
    if not _RE_IFACE.match(valor):
        raise ArgvRechazado(f"interfaz no válida: {valor!r}")
    return valor


def _objetivo_airodump(args: list[str]) -> tuple[str, int | None]:
    bssid = essid = iface = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("--bssid", "--essid", "-c", "--channel", "-w",
                   "--write", "--output-format", "--write-interval",
                   "-a", "--band"):
            if i + 1 >= len(args):
                raise ArgvRechazado(f"airodump-ng {arg} sin valor")
            valor = args[i + 1]
            if arg == "--bssid":
                if not _RE_MAC.match(valor):
                    raise ArgvRechazado("airodump-ng --bssid no es una MAC")
                bssid = valor.upper()
            elif arg == "--essid":
                if not 1 <= len(valor) <= 32:
                    raise ArgvRechazado("airodump-ng --essid no válido")
                essid = valor
            elif arg in ("-c", "--channel"):
                _entero_en_rango(valor, 1, 165, "airodump-ng -c")
            elif arg in ("-w", "--write"):
                if not re.fullmatch(r"/(?:tmp|trabajo)/[A-Za-z0-9_.-]{1,64}",
                                    valor):
                    raise ArgvRechazado(
                        "airodump-ng -w solo bajo /tmp o /trabajo")
            elif arg == "--output-format":
                if valor not in ("csv", "pcap", "csv,pcap", "pcap,csv"):
                    raise ArgvRechazado(
                        "airodump-ng --output-format solo csv/pcap")
            elif arg == "--write-interval":
                _entero_en_rango(valor, 1, 60,
                                 "airodump-ng --write-interval")
            elif arg == "-a":
                raise ArgvRechazado("airodump-ng -a sin valor no esperado")
            elif arg == "--band":
                if valor not in ("a", "b", "g", "abg"):
                    raise ArgvRechazado("airodump-ng --band no válido")
            i += 2
        elif arg in ("--manufacturer", "--uptime", "--wps"):
            i += 1
        elif arg.startswith("-"):
            # Sin --deauth (no existe aquí), sin filtros de cliente ajenos.
            raise ArgvRechazado(f"flag de airodump-ng no permitida: {arg}")
        else:
            if iface is not None:
                raise ArgvRechazado("airodump-ng exige una sola interfaz")
            iface = _iface_valida(arg)
            i += 1
    if iface is None:
        raise ArgvRechazado("airodump-ng exige la interfaz monitor")
    # Escaneo dirigido: debe declarar la red propia/contratada.
    if bssid is None and essid is None:
        return "wifi:escaneo", None
    return bssid or essid, None


def _objetivo_aircrack(args: list[str]) -> tuple[str, int | None]:
    bssid = essid = wordlist = captura = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-w", "-b", "-e", "-q", "-a"):
            if arg == "-q":
                i += 1
                continue
            if i + 1 >= len(args):
                raise ArgvRechazado(f"aircrack-ng {arg} sin valor")
            valor = args[i + 1]
            if arg == "-w":
                if valor not in CLAVES_PERMITIDAS:
                    raise ArgvRechazado(
                        "aircrack-ng -w solo la wordlist pequeña propia")
                wordlist = valor
            elif arg == "-b":
                if not _RE_MAC.match(valor):
                    raise ArgvRechazado("aircrack-ng -b no es una MAC")
                bssid = valor.upper()
            elif arg == "-e":
                if not 1 <= len(valor) <= 32:
                    raise ArgvRechazado("aircrack-ng -e no válido")
                essid = valor
            elif arg == "-a":
                _entero_en_rango(valor, 1, 2, "aircrack-ng -a")
            i += 2
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de aircrack-ng no permitida: {arg}")
        else:
            if captura is not None or not _RE_CAPTURA.match(arg):
                raise ArgvRechazado(
                    "aircrack-ng captura solo .cap bajo /tmp o /trabajo")
            captura = arg
            i += 1
    if wordlist is None or captura is None or (bssid is None and essid is None):
        raise ArgvRechazado(
            "aircrack-ng exige -w pequeña, captura propia y -b/-e de la "
            "red del contrato")
    return bssid or essid, None


def _objetivo_wash(args: list[str]) -> tuple[str, int | None]:
    iface = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-i", "--interface", "-c", "--channel",
                   "-s", "--scan-time"):
            if i + 1 >= len(args):
                raise ArgvRechazado(f"wash {arg} sin valor")
            valor = args[i + 1]
            if arg in ("-i", "--interface"):
                iface = _iface_valida(valor)
            elif arg in ("-c", "--channel"):
                _entero_en_rango(valor, 1, 165, "wash -c")
            else:
                _entero_en_rango(valor, 1, 120, "wash -s")
            i += 2
        elif arg in ("-2", "-5", "-a", "--all", "-n", "--no-probe"):
            i += 1
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de wash no permitida: {arg}")
        else:
            raise ArgvRechazado(f"argumento de wash no permitido: {arg}")
    if iface is None:
        raise ArgvRechazado("wash exige -i interfaz (solo detección WPS)")
    return "wifi:escaneo", None


def _objetivo_iw(args: list[str]) -> tuple[str, int | None]:
    # iw dev <iface> scan|info ; iw list. Solo lectura/inventario.
    if args == ["list"]:
        return "wifi:escaneo", None
    if len(args) == 3 and args[0] == "dev" and args[2] in ("scan", "info"):
        _iface_valida(args[1])
        return "wifi:escaneo", None
    raise ArgvRechazado("iw solo permite: list | dev <iface> scan|info")


def _objetivo_iwconfig(args: list[str]) -> tuple[str, int | None]:
    if len(args) == 1:
        _iface_valida(args[0])
        return "wifi:escaneo", None
    raise ArgvRechazado("iwconfig solo permite consultar una interfaz")


_EXTRACTORES.update({
    "hydra": _objetivo_hydra, "ffuf": _objetivo_ffuf,
    "testssl.sh": _objetivo_testssl,
    "airodump-ng": _objetivo_airodump,
    "aircrack-ng": _objetivo_aircrack, "wash": _objetivo_wash,
    "iw": _objetivo_iw, "iwconfig": _objetivo_iwconfig,
})


# -- Fase 12: LDAP/SMB de solo lectura, sin credenciales en argv ------
# La contraseña de auditoría solo puede venir de un secreto montado
# del sandbox (/run/optimus-secrets/...): -w/--password en argv se rechaza.
SECRETO_LDAP_PERMITIDO = "/run/optimus-secrets/optimus-ldap-password"
SECRETO_SMB_PERMITIDO = "/run/optimus-secrets/optimus-smb-credentials"
_RE_DN = re.compile(r"^[A-Za-z0-9_@. ,=+-]{1,256}$")
_RE_FILTRO_LDAP = re.compile(r"^[A-Za-z0-9_@. ,=()|&!*<>~:+-]{1,512}$")
_RE_ATRIBUTO_LDAP = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")


def _objetivo_ldapsearch(args: list[str]) -> tuple[str, int | None]:
    url = None
    usuario = secreto = False
    posicionales: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-x", "-LLL", "-ZZ"):
            i += 1
        elif arg in ("-H", "-D", "-y", "-b", "-s", "-o", "-z", "-l"):
            if i + 1 >= len(args):
                raise ArgvRechazado(f"ldapsearch {arg} sin valor")
            valor = args[i + 1]
            if arg == "-H":
                url = valor
            elif arg == "-D":
                if not _RE_DN.match(valor):
                    raise ArgvRechazado("ldapsearch -D no válido")
                usuario = True
            elif arg == "-y":
                if valor != SECRETO_LDAP_PERMITIDO:
                    raise ArgvRechazado(
                        "ldapsearch -y solo el secreto montado "
                        + SECRETO_LDAP_PERMITIDO)
                secreto = True
            elif arg == "-b":
                if valor and not _RE_DN.match(valor):
                    raise ArgvRechazado("ldapsearch -b DN no válido")
            elif arg == "-s":
                if valor not in ("base", "one", "sub"):
                    raise ArgvRechazado("ldapsearch -s base|one|sub")
            elif arg == "-o":
                if valor != "nettimeout=5":
                    raise ArgvRechazado(
                        "ldapsearch -o solo nettimeout=5")
            elif arg in ("-z", "-l"):
                _entero_en_rango(valor, 1, 1000, f"ldapsearch {arg}")
            i += 2
        elif arg in ("-w", "--password") or arg.startswith("-w"):
            raise ArgvRechazado(
                "ldapsearch: contraseña en argv prohibida; usa el "
                "secreto montado con -y")
        elif arg.startswith("-"):
            raise ArgvRechazado(f"flag de ldapsearch no permitida: {arg}")
        else:
            posicionales.append(arg)
            i += 1
    if url is None:
        raise ArgvRechazado("ldapsearch exige -H ldap(s)://objetivo")
    parsed = urlparse(url)
    if parsed.scheme not in ("ldap", "ldaps") or not parsed.hostname \
            or parsed.username or parsed.password or parsed.path not in ("", "/"):
        raise ArgvRechazado(f"URL LDAP no válida: {url!r}")
    if usuario != secreto:
        raise ArgvRechazado(
            "ldapsearch autenticado exige -D y -y secreto montado")
    for pos in posicionales:
        if pos.startswith("("):
            if not _RE_FILTRO_LDAP.match(pos):
                raise ArgvRechazado("filtro LDAP no válido")
        elif not _RE_ATRIBUTO_LDAP.match(pos):
            raise ArgvRechazado(f"atributo LDAP no válido: {pos!r}")
    puerto = parsed.port or (636 if parsed.scheme == "ldaps" else 389)
    return _validar_host(parsed.hostname), puerto


def _objetivo_smbclient(args: list[str]) -> tuple[str, int | None]:
    host = None
    anonimo = secreto = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-N":
            anonimo = True
            i += 1
        elif arg == "-g":
            i += 1
        elif arg in ("-A", "-L"):
            if i + 1 >= len(args):
                raise ArgvRechazado(f"smbclient {arg} sin valor")
            valor = args[i + 1]
            if arg == "-A":
                if valor != SECRETO_SMB_PERMITIDO:
                    raise ArgvRechazado(
                        "smbclient -A solo el secreto montado "
                        + SECRETO_SMB_PERMITIDO)
                secreto = True
            else:
                host = valor
            i += 2
        elif arg in ("-U", "--user") or arg.startswith("-U"):
            raise ArgvRechazado(
                "smbclient: credenciales en argv prohibidas; usa "
                "-N anónimo o -A secreto montado")
        elif arg.startswith("-") or arg.startswith("//"):
            raise ArgvRechazado(
                f"smbclient solo listado -L de solo lectura: {arg}")
        else:
            raise ArgvRechazado(
                f"argumento de smbclient no permitido: {arg}")
    if host is None or anonimo == secreto:
        raise ArgvRechazado(
            "smbclient exige -L objetivo y -N o -A secreto montado")
    return _validar_host(host), 445


_EXTRACTORES.update({
    "ldapsearch": _objetivo_ldapsearch,
    "smbclient": _objetivo_smbclient,
})


def _objetivo_navegador(args: list[str]) -> tuple[str, int | None]:
    """Envoltorio Chromium cerrado (Fase 16): sin flags libres.

    Solo --url del contrato y límites numéricos acotados; el payload
    DOM XSS lo genera el envoltorio dentro del sandbox, nunca viaja
    en el argv ni lo propone el modelo.
    """
    url = None
    limites = {"--ritmo": (1, 20), "--max-paginas": (1, 30),
               "--max-sondas": (0, 60), "--espera-ms": (0, 10000)}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--url" or arg in limites:
            if i + 1 >= len(args):
                raise ArgvRechazado(f"optimus-navegador {arg} sin valor")
            valor = args[i + 1]
            if arg == "--url":
                if url is not None:
                    raise ArgvRechazado(
                        "optimus-navegador exige exactamente una --url")
                url = valor
            else:
                minimo, maximo = limites[arg]
                _entero_en_rango(valor, minimo, maximo,
                                 f"optimus-navegador {arg}")
            i += 2
        else:
            raise ArgvRechazado(
                f"flag de optimus-navegador no permitida: {arg}")
    if url is None:
        raise ArgvRechazado("optimus-navegador exige --url del contrato")
    return _url_objetivo(url)


_EXTRACTORES.update({"optimus-navegador": _objetivo_navegador})


_RE_PAQUETE_ADB = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*){1,}$")
_RE_SHA256_ADB = re.compile(r"^[0-9a-fA-F]{64}$")


def _objetivo_adb(args: list[str]) -> tuple[str, int | None]:
    """Envoltorio adb cerrado (Fase W13): sin flags libres.

    Solo el paquete autorizado, el backend del contrato (host/puerto),
    la plataforma, el hash exacto del binario y el ritmo. Devuelve el
    backend como objetivo para que la puerta lo valide; el paquete no
    es un host de red y nunca sale al egress.
    """
    valores: dict[str, str] = {}
    flags = {"--fase", "--paquete", "--plataforma", "--backend-host",
             "--backend-puerto", "--ritmo", "--binario-sha256"}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg not in flags:
            raise ArgvRechazado(f"flag de optimus-adb no permitida: {arg}")
        if i + 1 >= len(args):
            raise ArgvRechazado(f"optimus-adb {arg} sin valor")
        if arg in valores:
            raise ArgvRechazado(f"optimus-adb {arg} repetida")
        valores[arg] = args[i + 1]
        i += 2
    if valores.get("--fase") not in ("disponible", "dinamico"):
        raise ArgvRechazado("optimus-adb --fase debe ser disponible o "
                            "dinamico")
    if valores.get("--plataforma") not in ("android", "ios"):
        raise ArgvRechazado("optimus-adb --plataforma debe ser android o "
                            "ios")
    paquete = valores.get("--paquete", "")
    if not _RE_PAQUETE_ADB.match(paquete):
        raise ArgvRechazado(
            f"optimus-adb --paquete no válido: {paquete!r}")
    if "--binario-sha256" in valores and not _RE_SHA256_ADB.match(
            valores["--binario-sha256"]):
        raise ArgvRechazado("optimus-adb --binario-sha256 debe ser 64 hex")
    _entero_en_rango(valores.get("--ritmo", "1"), 1, 20,
                     "optimus-adb --ritmo")
    host = valores.get("--backend-host")
    puerto = valores.get("--backend-puerto")
    if not host or puerto is None:
        raise ArgvRechazado("optimus-adb exige --backend-host y "
                            "--backend-puerto del contrato")
    return _validar_host(host), _validar_puerto(puerto)


_EXTRACTORES.update({"optimus-adb": _objetivo_adb})


def validar_argv(argv: object, accion: str | None = None) -> ObjetivoArgv:
    """Valida el argv contra la lista blanca y extrae el objetivo.

    Lanza ``ArgvRechazado`` ante shell, metacaracteres, binario no
    permitido o flags fuera de la lista. Nunca devuelve un objetivo
    «aproximado»: si no se puede extraer con certeza, se rechaza.
    """
    if not isinstance(argv, (list, tuple)) or not argv \
            or any(not isinstance(a, str) or (not a and not (
                i > 0 and argv[0] == "ldapsearch"
                and argv[i - 1] == "-b"))
                   for i, a in enumerate(argv)):
        raise ArgvRechazado("argv debe ser una lista de textos no vacía")
    argv = list(argv)
    for i, arg in enumerate(argv):
        es_cuerpo = i > 0 and argv[i - 1] in (
            "-d", "--data", "--data-raw", "--data-binary", "--json")
        if es_cuerpo:
            rechazado = not _cuerpo_curl_valido(arg)
        elif argv[0] == "ldapsearch" and arg.startswith("("):
            # Filtro LDAP: | & ! son operadores del filtro, no shell
            # (sin shell libre el argv nunca se interpreta); el
            # validador LDAP revisa el filtro completo después.
            rechazado = bool(re.search(r"[;&`$<>\n\r\x00]", arg))
        else:
            rechazado = bool(_METACARACTERES.search(arg))
        if rechazado:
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


def _proceso_docker(argv: list[str], timeout: float,
                    stdin: str | None = None) -> tuple[int, str]:
    try:
        hecho = subprocess.run(argv, capture_output=True, text=True,
                               timeout=timeout, input=stdin)
    except FileNotFoundError:
        return 127, "docker no encontrado en el host"
    except subprocess.TimeoutExpired as exc:
        salida = (exc.stdout or b"")
        if isinstance(salida, bytes):
            salida = salida.decode("utf-8", "replace")
        return 124, f"timeout tras {timeout:g}s\n{salida}"
    return hecho.returncode, (hecho.stdout or "") + (hecho.stderr or "")


USUARIO_SANDBOX = "operador"


# W11: herramientas cuyo intercambio HTTP se registra como evidencia.
HERRAMIENTAS_HTTP = frozenset({
    "curl", "whatweb", "nikto", "sqlmap", "gobuster", "ffuf",
    "testssl", "optimus-navegador"})
_FLAGS_CUERPO_CURL = ("-d", "--data", "--data-raw", "--data-binary",
                      "--json")


def _estado_http(salida: str) -> int | None:
    """Primer código de estado HTTP que aparezca en la salida."""
    m = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", salida)
    return int(m.group(1)) if m else None


def _partir_respuesta(salida: str) -> tuple[str, str]:
    """Separa cabeceras y cuerpo de una respuesta ``curl -i``.

    Devuelve (cabeceras, cuerpo). Si no hay bloque de cabeceras claro,
    todo se trata como cuerpo.
    """
    if not re.match(r"HTTP/\d", salida.lstrip()[:16]):
        return "", salida
    # Salta posibles respuestas intermedias (100, 30x con -L).
    partes = re.split(r"\r?\n\r?\n", salida, maxsplit=1)
    if len(partes) == 2:
        return partes[0].strip(), partes[1]
    return salida.strip(), ""


def _intercambio_desde_curl(argv: list[str], salida: str) -> dict:
    """Extrae petición/respuesta de un ``curl`` ya validado."""
    url = next((a for a in argv
                if a.startswith(("http://", "https://"))), "")
    cabeceras_req, cuerpo_req, metodo = [], "", ""
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg in ("-H", "--header") and i + 1 < len(argv):
            cabeceras_req.append(argv[i + 1])
            i += 2
            continue
        if arg in ("-X", "--request") and i + 1 < len(argv):
            metodo = argv[i + 1]
            i += 2
            continue
        if arg in _FLAGS_CUERPO_CURL and i + 1 < len(argv):
            cuerpo_req = argv[i + 1]
            i += 2
            continue
        i += 1
    if not metodo:
        metodo = "POST" if cuerpo_req else "GET"
    cab_resp, cuerpo_resp = _partir_respuesta(salida)
    return {
        "metodo": metodo, "url": url,
        "req_cabeceras": "\n".join(cabeceras_req),
        "req_cuerpo": cuerpo_req,
        "resp_cabeceras": cab_resp, "resp_cuerpo": cuerpo_resp,
        "estado_codigo": _estado_http(salida)}


class EjecutorSandbox:
    """Ejecuta acciones autorizadas dentro del contenedor sandbox."""

    def __init__(self, orquestador, contenedor: str = CONTENEDOR_DEFECTO,
                 proceso: Proceso | None = None,
                 timeout_s: float = TIMEOUT_DEFECTO,
                 max_salida: int = MAX_SALIDA_DEFECTO,
                 usuario: str = USUARIO_SANDBOX) -> None:
        self.orquestador = orquestador
        self.contenedor = contenedor
        self.usuario = usuario
        self.proceso = proceso or _proceso_docker
        self.timeout_s = timeout_s
        self.max_salida = max_salida

    def _truncar(self, salida: str) -> tuple[str, bool]:
        if len(salida) <= self.max_salida:
            return salida, False
        return salida[:self.max_salida] + "\n[... salida truncada ...]", True

    def _registrar_intercambio(self, encargo_id, objetivo, argv, salida,
                               duracion_ms, tarea_id, simulado):
        """Guarda el intercambio HTTP como evidencia (W11), sin romper la
        corrida si algo falla. Para ``curl`` extrae petición y respuesta
        completas; para las demás herramientas HTTP, objetivo + salida."""
        if objetivo.binario not in HERRAMIENTAS_HTTP:
            return
        estado = getattr(self.orquestador, "estado", None)
        if estado is None or not hasattr(estado, "registrar_intercambio"):
            return
        esquema = "https" if objetivo.puerto == 443 else "http"
        try:
            if objetivo.binario == "curl":
                campos = _intercambio_desde_curl(list(argv), salida or "")
                url = campos["url"] or f"{esquema}://{objetivo.host}"
                esquema = (urlparse(url).scheme or esquema)
            else:
                puerto = f":{objetivo.puerto}" if objetivo.puerto else ""
                campos = {
                    "metodo": "GET",
                    "url": f"{esquema}://{objetivo.host}{puerto}",
                    "req_cabeceras": "", "req_cuerpo": "",
                    "resp_cabeceras": "", "resp_cuerpo": salida or "",
                    "estado_codigo": _estado_http(salida or "")}
            estado.registrar_intercambio(
                encargo_id, herramienta=objetivo.binario,
                metodo=campos["metodo"], url=campos["url"],
                host=objetivo.host, puerto=objetivo.puerto,
                esquema=esquema, req_cabeceras=campos["req_cabeceras"],
                req_cuerpo=campos["req_cuerpo"],
                estado_codigo=campos["estado_codigo"],
                resp_cabeceras=campos["resp_cabeceras"],
                resp_cuerpo=campos["resp_cuerpo"],
                duracion_ms=duracion_ms,
                tam_bytes=len((salida or "").encode("utf-8")),
                simulado=simulado, tarea_id=tarea_id)
        except Exception:  # la evidencia nunca tumba la corrida
            pass

    def ejecutar(self, encargo_id: int, argv: list[str],
                 accion: str | None = None,
                 tarea_id: int | None = None,
                 simulacion: bool = False,
                 timeout: float | None = None) -> dict:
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
                {"argv": redactar_argv(argv),
                 "motivo": str(exc), "tarea": tarea_id})
            return {"estado": "denegado", "motivo": str(exc),
                    "argv": argv}
        # Ritmo del contrato: hydra -t y ffuf -rate no pueden superarlo.
        ritmo = self.orquestador.contrato_de(
            encargo_id).max_peticiones_por_segundo
        for flag in ("-t", "-rate", "--ritmo"):
            if objetivo.binario in ("hydra", "ffuf",
                                    "optimus-navegador",
                                    "optimus-adb") and flag in argv:
                try:
                    valor = int(argv[argv.index(flag) + 1])
                except (ValueError, IndexError):
                    valor = 0
                if valor > ritmo:
                    motivo = (f"{objetivo.binario} {flag} {valor} supera "
                              f"el ritmo del contrato ({ritmo}/s)")
                    self.orquestador.registrar_evento(
                        encargo_id, "argv_rechazado", motivo,
                        {"argv": redactar_argv(argv), "motivo": motivo,
                         "tarea": tarea_id})
                    return {"estado": "denegado", "motivo": motivo,
                            "argv": list(argv)}
        if objetivo.host == "wifi:escaneo":
            decision = self.orquestador.proponer_escaneo_wifi(
                encargo_id, objetivo.accion)
        else:
            decision = self.orquestador.proponer_accion(
                encargo_id, objetivo.host, objetivo.accion,
                puerto=objetivo.puerto)
        if not decision.permitido:
            return {"estado": "denegado", "motivo": decision.motivo,
                    "argv": list(argv), "host": objetivo.host,
                    "puerto": objetivo.puerto}
        # AD-Lab.13: el laboratorio AD arranca el sandbox como root
        # (user 0:0) solo para su entrypoint; sin --user, docker exec
        # heredaría root y, sin DAC_OVERRIDE, no leería los secretos
        # 0400 de operador. Toda herramienta corre como operador.
        comando = ["docker", "exec", "--user", self.usuario,
                   self.contenedor, *argv]
        if simulacion:
            self.orquestador.registrar_evento(
                encargo_id, "accion_simulada",
                f"[simulación] {' '.join(redactar_argv(comando))}",
                {"argv": redactar_argv(argv), "host": objetivo.host,
                 "puerto": objetivo.puerto, "tarea": tarea_id})
            self._registrar_intercambio(
                encargo_id, objetivo, argv, "", None, tarea_id,
                simulado=True)
            return {"estado": "simulado", "argv": list(argv),
                    "comando": comando, "host": objetivo.host,
                    "puerto": objetivo.puerto, "codigo": None,
                    "salida": ""}
        _inicio = time.perf_counter()
        bruto = self.proceso(comando, timeout or self.timeout_s)
        _duracion_ms = int((time.perf_counter() - _inicio) * 1000)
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
            f"{' '.join(redactar_argv(argv))} → código {codigo} "
            f"({objetivo.host}:{objetivo.puerto})",
            {"argv": redactar_argv(argv), "host": objetivo.host,
             "puerto": objetivo.puerto, "codigo": codigo,
             "salida": redactar(salida), "truncada": truncada, "tarea": tarea_id})
        self._registrar_intercambio(
            encargo_id, objetivo, argv, salida, _duracion_ms, tarea_id,
            simulado=False)
        return {"estado": "ejecutado", "argv": list(argv),
                "comando": comando, "host": objetivo.host,
                "puerto": objetivo.puerto, "codigo": codigo,
                "salida": salida, "truncada": truncada}
