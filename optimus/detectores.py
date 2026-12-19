"""Detectores deterministas de hallazgos (Fase 6.2).

El cuello de botella medido en laboratorio (corrida 6.1: índice 43.0;
Fase 5: 45.7; ARTEX: 91.2) no era ejecutar acciones, era convertir
salidas en hallazgos: el modelo a veces devuelve cero aunque la
evidencia esté en la salida. Estos detectores analizan cada salida de
acción ejecutada (curl, nikto, whatweb, nmap, gobuster, ffuf, sqlmap,
hydra, testssl.sh y plantillas propias) con patrones estrictos y
registran el hallazgo con evidencia acotada, severidad, CWE, clase de
benchmark y forma de ataque/corrección (vía ``ataque.py``).

Regla de oro: un detector solo dispara con patrón presente en la
salida. Salida limpia = ningún hallazgo. El modelo sigue proponiendo
acciones y hallazgos extra; ya no es la única vía.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from urllib.parse import parse_qs, unquote, urlparse

from .ataque import forma_de_ataque

MAX_EVIDENCIA = 600

# Rutas cuya respuesta 200 sin sesión ya es exposición (con contenido).
_RUTAS_SENSIBLES = {
    "/ftp": ("alta", "listado/archivos del directorio /ftp"),
    "/metrics": ("media", "métricas internas de la aplicación"),
    "/api-docs": ("media", "documentación de API"),
    "/swagger.json": ("media", "esquema Swagger/OpenAPI"),
    "/openapi.json": ("media", "esquema OpenAPI"),
    "/.git/head": ("alta", "repositorio .git accesible"),
    "/.git/config": ("alta", "configuración .git accesible"),
    "/.env": ("critica", "archivo .env con configuración/secretos"),
    "/rest/admin/application-configuration": (
        "alta", "configuración de administración"),
    "/encryptionkeys/jwt.pub": (
        "alta", "clave pública JWT expuesta"),
    "/.well-known/jwks.json": ("media", "JWKS público"),
}
_RE_BACKUP = re.compile(
    r"\.(bak|backup|old|orig|save|swp|zip|tar|gz|sql|db|sqlite3?)$",
    re.IGNORECASE)
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_RE_SQL_ERROR = re.compile(
    r"(you have an error in your sql syntax|sql syntax.*error|"
    r"sqlite3?\.operationalerror|no such column|unrecognized token|"
    r"sequelize.*error|ora-\d{5}|postgresql.*syntax error|"
    r"mysql_fetch|pg_query\(\)|microsoft ole db.*sql|"
    r"syntax error at or near|unterminated quoted string)",
    re.IGNORECASE)
_RE_HASH_SENSIBLE = re.compile(
    r"(\$2[aby]\$\d{2}\$[./a-z0-9]{20,}|\"totpsecret\"\s*:|"
    r"\"deluxetoken\"\s*:|-----begin (rsa |ec )?private key-----)",
    re.IGNORECASE)
_RE_STACK = re.compile(
    r"(\bat\s+[^\n]*\.js:\d+:\d+|"
    r"sequelize(database)?error|traceback \(most recent call last\))",
    re.IGNORECASE)
# Fase 8: marcador XSS inocuo propio (etiqueta sin script ni robo de
# sesión) y diccionario pequeño propio para JWT HS256 débil.
MARCADOR_XSS = "<optimus-xss-7f3a>"
_RE_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
                     r"\.[A-Za-z0-9_-]{8,}")
_RE_MD5_CAMPO = re.compile(
    r"\"(password|passwd|hash|md5)\"\s*:\s*\"([a-f0-9]{32})\"",
    re.IGNORECASE)
_SECRETOS_JWT_DEBILES = (
    "secret", "password", "admin123", "juice-shop", "juiceshop",
    "changeme", "default", "optimus", "laboratorio", "123456",
    "qwerty", "letmein", "supersecret", "jwtsecret", "clave",
)


def _extracto(texto: str, patron: re.Pattern | None = None) -> str:
    """Extracto acotado de evidencia, centrado en el patrón si hay."""
    limpio = " ".join(str(texto).split())
    limpio = _RE_JWT.sub("[jwt-redactado]", limpio)
    if patron is not None:
        m = patron.search(limpio)
        if m:
            inicio = max(0, m.start() - 160)
            return limpio[inicio:inicio + MAX_EVIDENCIA]
    return limpio[:MAX_EVIDENCIA]


def _hallazgo(titulo, severidad, cwe, clase, descripcion, evidencia,
              host, puerto) -> dict:
    forma = forma_de_ataque({"titulo": titulo, "cwe": cwe,
                             "host": host, "puerto": puerto})
    return {
        "titulo": titulo, "severidad": severidad, "cwe": cwe,
        "clase": clase, "descripcion": descripcion,
        "evidencia": _extracto(evidencia),
        "forma_ataque": forma,
        "host": host, "puerto": puerto,
        "origen": "detector",
    }


# -- parseo HTTP (salida curl -i / -I) --------------------------------------

def parsear_http(salida: str) -> dict | None:
    """Estado, cabeceras (minúsculas) y cuerpo de una respuesta HTTP."""
    m = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})[^\n]*\n", salida)
    if not m:
        return None
    resto = salida[m.end():]
    cabeceras: dict[str, str] = {}
    lineas = resto.splitlines()
    indice = 0
    while indice < len(lineas) and lineas[indice].strip():
        linea = lineas[indice]
        if ":" in linea:
            nombre, valor = linea.split(":", 1)
            cabeceras.setdefault(nombre.strip().lower(),
                                 valor.strip())
        indice += 1
    cuerpo = "\n".join(lineas[indice + 1:]) if indice < len(lineas) \
        else ""
    return {"estado": int(m.group(1)), "cabeceras": cabeceras,
            "cuerpo": cuerpo}


def _url_de_argv(argv: list[str]) -> str:
    for arg in reversed(argv):
        if isinstance(arg, str) and arg.startswith(("http://",
                                                     "https://")):
            return arg
    return ""


def _cabecera_peticion(argv: list[str], nombre: str) -> str:
    for i, arg in enumerate(argv[:-1]):
        if arg in ("-H", "--header") and \
                argv[i + 1].lower().startswith(nombre.lower() + ":"):
            return argv[i + 1].split(":", 1)[1].strip()
    return ""


def _cuerpo_peticion(argv: list[str]) -> str:
    for i, arg in enumerate(argv[:-1]):
        if arg in ("-d", "--data", "--data-raw", "--json",
                   "--data-urlencode", "--data-binary", "-F", "--form"):
            return argv[i + 1]
    return ""


def _metodo_peticion(argv: list[str]) -> str:
    for i, arg in enumerate(argv[:-1]):
        if arg in ("-X", "--request"):
            return argv[i + 1].upper()
    if "-I" in argv or "--head" in argv:
        return "HEAD"
    return "POST" if _cuerpo_peticion(argv) else "GET"


# -- detectores HTTP ---------------------------------------------------------

def _detectar_http(argv, salida, host, puerto) -> list[dict]:
    http = parsear_http(salida)
    if http is None:
        return []
    estado, cab, cuerpo = http["estado"], http["cabeceras"], http["cuerpo"]
    url = _url_de_argv(argv)
    ruta = urlparse(url).path or "/" if url else "/"
    ruta_min = ruta.rstrip("/").lower() or "/"
    metodo = _metodo_peticion(argv)
    hallazgos: list[dict] = []
    ok = 200 <= estado < 300

    # Cabeceras de seguridad (solo portada/HEAD: una vez por objetivo).
    if ok and (ruta == "/" or metodo == "HEAD"):
        faltan = []
        if "content-security-policy" not in cab:
            faltan.append("Content-Security-Policy (CSP)")
        if "x-content-type-options" not in cab:
            faltan.append("X-Content-Type-Options")
        if "x-frame-options" not in cab and \
                "frame-ancestors" not in cab.get(
                    "content-security-policy", ""):
            faltan.append("X-Frame-Options/frame-ancestors")
        if url.startswith("https://") and \
                "strict-transport-security" not in cab:
            faltan.append("Strict-Transport-Security")
        # Fase 8: cabeceras restantes de endurecimiento.
        if "referrer-policy" not in cab:
            faltan.append("Referrer-Policy")
        if "permissions-policy" not in cab:
            faltan.append("Permissions-Policy")
        if "cross-origin-opener-policy" not in cab:
            faltan.append("Cross-Origin-Opener-Policy")
        if faltan:
            hallazgos.append(_hallazgo(
                "Cabeceras de seguridad ausentes (CSP y configuración)",
                "media" if any("CSP" in f for f in faltan) else "baja",
                "CWE-693", "cabeceras-configuracion",
                "Faltan cabeceras de seguridad en la respuesta: "
                + ", ".join(faltan) + ".",
                f"HTTP {estado} {ruta}; cabeceras: "
                + ", ".join(sorted(cab))[:400], host, puerto))
        if url.startswith("http://") and estado == 200:
            hallazgos.append(_hallazgo(
                "HTTP sin redirección a HTTPS (cabecera/configuración)",
                "baja", "CWE-319", "cabeceras-configuracion",
                "La portada responde 200 por HTTP sin redirigir a "
                "HTTPS; en laboratorio puede ser esperado, en "
                "producción expone credenciales y sesión.",
                f"HTTP {estado} {url}", host, puerto))
        servidor = cab.get("server", "")
        if re.search(r"/\d+\.\d+", servidor):
            hallazgos.append(_hallazgo(
                "Exposición de versión del servidor en cabecera Server",
                "informativa", "CWE-200", "exposicion-datos",
                f"La cabecera Server revela la versión: {servidor}.",
                f"Server: {servidor}", host, puerto))

    cookie = cab.get("set-cookie", "")
    if cookie:
        faltan_cookie = [f for f in ("httponly", "samesite")
                         if f not in cookie.lower()]
        if url.startswith("https://") and \
                "secure" not in cookie.lower():
            faltan_cookie.append("secure")
        if faltan_cookie:
            hallazgos.append(_hallazgo(
                "Cookie de sesión sin banderas de seguridad "
                "(cabecera)",
                "media" if "httponly" in faltan_cookie else "baja",
                "CWE-1004", "cabeceras-configuracion",
                "Set-Cookie sin: " + ", ".join(faltan_cookie) + ".",
                f"Set-Cookie: {cookie[:200]}", host, puerto))

    # CORS reflejado.
    origen = _cabecera_peticion(argv, "Origin")
    acao = cab.get("access-control-allow-origin", "")
    credenciales = cab.get(
        "access-control-allow-credentials", "").lower() == "true"
    if acao and origen and (acao == origen
                            or (acao == "*" and credenciales)):
        hallazgos.append(_hallazgo(
            "CORS con origen reflejado (control de acceso)",
            "alta" if credenciales else "media",
            "CWE-942", "control-acceso-idor",
            f"Access-Control-Allow-Origin refleja el Origin enviado "
            f"({origen})"
            + (" con credenciales permitidas." if credenciales
               else "."),
            f"Origin: {origen} → ACAO: {acao}; credenciales: "
            f"{credenciales}", host, puerto))

    # Rutas sensibles y listados (hashes/trazas también en errores).
    if cuerpo.strip():
        sensible = _RUTAS_SENSIBLES.get(ruta_min)
        if ok and (sensible or _RE_BACKUP.search(ruta_min)):
            severidad, que = sensible or (
                "alta", "copia de seguridad/archivo descargable")
            # /api-docs de SPA puede devolver el HTML genérico: exige
            # contenido propio de la ruta para no inventar.
            generico = ruta_min in ("/api-docs", "/swagger.json",
                                    "/openapi.json") and not re.search(
                r"(swagger|openapi|\"paths\")", cuerpo, re.IGNORECASE)
            if not generico:
                hallazgos.append(_hallazgo(
                    f"Exposición de datos: ruta sensible {ruta} "
                    "accesible sin autenticación",
                    severidad, "CWE-200", "exposicion-datos",
                    f"La ruta {ruta} responde {estado} sin sesión y "
                    f"expone {que}.",
                    _extracto(cuerpo), host, puerto))
        if ok and re.search(r"(<title>index of|index of /|directory listing)",
                     cuerpo, re.IGNORECASE):
            hallazgos.append(_hallazgo(
                f"Exposición de datos: listado de directorio en {ruta}",
                "media", "CWE-548", "exposicion-datos",
                "El servidor lista el contenido del directorio sin "
                "autenticación.",
                _extracto(cuerpo, re.compile(r"index of", re.I)),
                host, puerto))
        if _RE_HASH_SENSIBLE.search(cuerpo):
            hallazgos.append(_hallazgo(
                "Exposición de datos sensibles: hashes/secretos en "
                "la respuesta",
                "alta", "CWE-200", "exposicion-datos",
                "La respuesta contiene hashes de contraseña, "
                "totpSecret/deluxeToken o clave privada.",
                _extracto(cuerpo, _RE_HASH_SENSIBLE), host, puerto))
        if _RE_STACK.search(cuerpo):
            hallazgos.append(_hallazgo(
                "Exposición de configuración: traza de error del "
                "servidor",
                "media", "CWE-209", "exposicion-datos",
                "La respuesta incluye stack trace/rutas internas del "
                "servidor.",
                _extracto(cuerpo, _RE_STACK), host, puerto))

    # JWT alg=none / clave pública.
    autorizacion = _cabecera_peticion(argv, "Authorization")
    if autorizacion and ok and re.search(
            r"(admin|\"email\"|\"role\"|\"user\"|whoami|\"id\"\s*:)",
            cuerpo, re.IGNORECASE):
        if "eyJhbGciOiJub25l" in autorizacion:
            hallazgos.append(_hallazgo(
                "JWT alg=none aceptado (autenticación)",
                "critica", "CWE-347", "autenticacion-jwt",
                "Un JWT sin firma (alg=none) con rol admin fue "
                "aceptado y devolvió datos de sesión/usuario.",
                f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
                host, puerto))
        # Fase 10: un Bearer cualquiera aceptado NO es hallazgo: la
        # cadena usa un token legítimo de laboratorio y dispararía
        # un falso positivo crítico en cada respuesta autenticada.
        # Solo el alg=none conocido (sin firma) confirma el fallo.

    # Inyección SQL / NoSQL / login.
    peticion = _cuerpo_peticion(argv)
    token_en_respuesta = bool(re.search(
        r"\"(token|authentication)\"\s*:", cuerpo, re.IGNORECASE))
    if _RE_SQL_ERROR.search(cuerpo):
        hallazgos.append(_hallazgo(
            "Inyección SQL: error de base de datos en la respuesta",
            "alta", "CWE-89", "inyeccion-sql",
            "Un parámetro con comilla provocó un error SQL visible: "
            "la entrada llega a la consulta sin parametrizar.",
            _extracto(cuerpo, _RE_SQL_ERROR), host, puerto))
    if ok and token_en_respuesta and re.search(
            r"or\s+1\s*=\s*1|'--", peticion, re.IGNORECASE):
        hallazgos.append(_hallazgo(
            "Inyección SQL en login: bypass de autenticación",
            "critica", "CWE-89", "inyeccion-sql",
            "El login con payload SQL (OR 1=1) devolvió token de "
            "sesión sin credenciales válidas.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))
    if ok and token_en_respuesta and re.search(
            r"\$(ne|gt|gte|regex)\b", peticion):
        hallazgos.append(_hallazgo(
            "Inyección NoSQL de operadores en login",
            "critica", "CWE-943", "inyeccion-nosql",
            "El login con operador NoSQL ($ne/$gt) devolvió token "
            "sin credenciales válidas.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))
    if ok and token_en_respuesta and "admin123" in peticion:
        hallazgos.append(_hallazgo(
            "Credenciales por defecto de administrador aceptadas "
            "(autenticación)",
            "critica", "CWE-798", "autenticacion-jwt",
            "La credencial por defecto documentada de laboratorio "
            "inició sesión y devolvió token.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))

    # XSS reflejado sin codificar.
    if ok and url:
        parametros = parse_qs(urlparse(url).query)
        for valores in parametros.values():
            for valor in valores:
                marcador = unquote(valor)
                if len(marcador) >= 8 and "<" in marcador \
                        and marcador in cuerpo:
                    hallazgos.append(_hallazgo(
                        "XSS reflejado sin codificar en la respuesta",
                        "alta", "CWE-79", "xss",
                        "El marcador enviado vuelve sin codificar en "
                        "el HTML/respuesta: reflexión XSS.",
                        _extracto(cuerpo, re.compile(
                            re.escape(marcador))), host, puerto))
                    break

    # Open redirect (Fase 10): solo si Location sale a un host
    # distinto del objetivo y coincide con el destino pedido.
    # Redirigir al propio blanco no prueba open redirect a terceros;
    # las sondas usan el marcador .invalid (nunca un tercero real).
    if 300 <= estado < 400 and url:
        destino = parse_qs(urlparse(url).query)
        location = cab.get("location", "")
        host_location = (urlparse(location).hostname or "").lower()
        pedidos = [v for clave in ("to", "url", "redirect", "next",
                                   "return", "returnUrl")
                   for v in destino.get(clave, [])]
        if location and host_location \
                and host_location != (host or "").lower() \
                and any((urlparse(unquote(p)).hostname or "").lower()
                        == host_location for p in pedidos):
            hallazgos.append(_hallazgo(
                "Open redirect sin validar destino (bypass de lista "
                "blanca)",
                "media", "CWE-601", "open-redirect",
                f"La ruta redirige fuera del objetivo al destino "
                f"indicado sin validar (Location: {location}); el "
                "destino de la sonda es el marcador .invalid, que "
                "nunca se visita.",
                f"HTTP {estado} {ruta} \u2192 Location: {location}",
                host, puerto))

    # Métodos peligrosos (OPTIONS).
    allow = cab.get("allow", "") or cab.get(
        "access-control-allow-methods", "")
    peligrosos = [m for m in ("PUT", "DELETE", "PATCH", "TRACE",
                              "CONNECT")
                  if re.search(rf"\b{m}\b", allow)]
    if peligrosos and metodo == "OPTIONS":
        hallazgos.append(_hallazgo(
            "Métodos HTTP peligrosos expuestos (configuración)",
            "media" if "TRACE" in peligrosos else "baja",
            "CWE-749", "control-acceso-idor",
            "OPTIONS declara métodos de escritura/peligrosos: "
            + ", ".join(peligrosos) + ".",
            f"Allow: {allow}", host, puerto))

    # Control de acceso / IDOR / mass assignment / GraphQL / SSRF / subida.
    if ok and not autorizacion and re.search(
            r"^/api/users(/\d+)?$", ruta_min) and re.search(
            r"\"email\"\s*:", cuerpo):
        hallazgos.append(_hallazgo(
            "Control de acceso: usuarios legibles sin autenticación "
            "(IDOR)",
            "alta", "CWE-862", "control-acceso-idor",
            "El listado/detalle de usuarios responde sin sesión con "
            "correos y roles.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))
    if ok and not autorizacion and re.search(
            r"^/(rest/basket|api/addresss?|rest/user/"
            r"authentication-details)(/\d+)?$", ruta_min) \
            and len(cuerpo.strip()) > 20 \
            and not re.search(r"(unauthorized|forbidden|no autorizado)",
                              cuerpo, re.IGNORECASE):
        hallazgos.append(_hallazgo(
            f"Control de acceso: {ruta} legible sin autenticación "
            "(IDOR)",
            "alta", "CWE-862", "control-acceso-idor",
            "Recurso de usuario/cesta/dirección accesible sin sesión "
            "cambiando el id.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))
    if ok and metodo == "POST" and '"role"' in peticion \
            and re.search(r"\"role\"\s*:\s*\"admin\"", cuerpo):
        hallazgos.append(_hallazgo(
            "Mass assignment: registro con role=admin aceptado "
            "(control de acceso)",
            "alta", "CWE-915", "control-acceso-idor",
            "El registro de laboratorio inyectando role=admin creó "
            "la cuenta con rol administrador.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))
    if ok and "graphql" in ruta_min and re.search(
            r"(__schema|\"types\"\s*:|querytype)", cuerpo, re.IGNORECASE):
        hallazgos.append(_hallazgo(
            "Exposición de datos: introspección GraphQL activa",
            "media", "CWE-200", "exposicion-datos",
            "La consulta __schema devolvió el esquema de la API.",
            _extracto(cuerpo), host, puerto))
    # Fase 10: un «success» genérico de imageUrl NO confirma SSRF
    # (la SPA devuelve 200 para casi todo). Confirma el contenido
    # descargado, el archivo subido con ese contenido o el
    # diferencial del lote (ver detectar_lote).
    if ok and ruta_min in ("/file-upload", "/rest/memories"):
        hallazgos.append(_hallazgo(
            "Subida de archivos: superficie accesible sin sesión "
            "(upload)",
            "media", "CWE-434", "subida-archivos",
            f"La ruta {ruta} responde {estado} sin autenticación; "
            "revisar validación de tipo/tamaño en servidor.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))

    # -- Fase 8: clases que la corrida 6.2 no detectó -------------------

    # XSS almacenado de laboratorio: el marcador inocuo enviado en un
    # comentario/queja vuelve en el listado (persistido) o en la
    # respuesta de creación sin codificar.
    if ok and MARCADOR_XSS in cuerpo and (
            "feedback" in ruta_min or "complaint" in ruta_min
            or "review" in ruta_min or "memories" in ruta_min):
        almacenado = metodo == "GET"
        hallazgos.append(_hallazgo(
            "XSS almacenado de laboratorio: marcador persistido sin "
            "codificar" if almacenado else
            "XSS almacenado potencial: marcador aceptado sin codificar",
            "alta" if almacenado else "media",
            "CWE-79", "xss",
            "El marcador inocuo <optimus-xss-7f3a> "
            + ("aparece en el listado tras enviarlo: se guardó y se "
               "sirve sin codificar (sin robo de sesión en la prueba)."
               if almacenado else
               "fue aceptado y devuelto sin codificar al crear el "
               "contenido de laboratorio."),
            _extracto(cuerpo, re.compile(re.escape(MARCADOR_XSS))),
            host, puerto))

    # NoSQL más allá del login: operador en búsqueda/API que devuelve
    # datos (diferencial: el literal no devolvería registros).
    consulta = urlparse(url).query if url else ""
    operador = re.search(r"(\$ne|\$gt|\$gte|\$regex|%24ne|%24gt)",
                         consulta + " " + peticion, re.IGNORECASE)
    if ok and operador and "login" not in ruta_min and re.search(
            r"(\[\s*\{|\"data\"\s*:\s*\[\s*\{|\"name\"\s*:|"
            r"\"email\"\s*:|\"price\"\s*:)", cuerpo):
        hallazgos.append(_hallazgo(
            "Inyección NoSQL de operadores en búsqueda/API",
            "alta", "CWE-943", "inyeccion-nosql",
            "Un operador NoSQL ($ne/$gt) fuera del login devolvió "
            "registros: la entrada llega como operador a la consulta "
            "de documentos, no como literal.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))

    # SSRF diferencial: el servidor devuelve el contenido del propio
    # objetivo pedido por URL (robots.txt), no solo un «success».
    if ok and "imageurl" in peticion.lower() and re.search(
            r"(user-agent\s*:|disallow\s*:|allow\s*:)", cuerpo,
            re.IGNORECASE):
        hallazgos.append(_hallazgo(
            "SSRF confirmado: descarga interna del destino del "
            "contrato",
            "alta", "CWE-918", "ssrf",
            "La respuesta contiene el contenido del robots.txt del "
            "propio objetivo indicado en imageUrl: el servidor hizo "
            "la petición (diferencial frente a un destino inexistente).",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))

    # Open redirect por meta/JS o Location con la ruta marcador.
    if url and ok and re.search(
            r"(http-equiv=[\"']?refresh|window\.location|"
            r"location\.href)", cuerpo, re.IGNORECASE):
        pedidos = [v for valores in parse_qs(
            urlparse(url).query).values() for v in valores]
        if any(unquote(p) and unquote(p) in cuerpo
               and (urlparse(unquote(p)).hostname or "").lower()
               not in ("", (host or "").lower()) for p in pedidos):
            hallazgos.append(_hallazgo(
                "Open redirect por meta/JS sin validar destino",
                "media", "CWE-601", "open-redirect",
                "La página redirige por meta refresh/JS al destino "
                "indicado sin validar.",
                _extracto(cuerpo), host, puerto))

    # -- Fase 10: DOM XSS por análisis del JS del blanco -------------
    if ok and ruta_min.endswith(".js") and re.search(
            r"(bypassSecurityTrustHtml|bypassSecurityTrust"
                        r"|innerHTML\s*=|document\.write\()",
                        cuerpo) and re.search(
            r"(search|query|location|hash|\.q\b)", cuerpo,
            re.IGNORECASE):
        hallazgos.append(_hallazgo(
            "XSS DOM potencial: sumidero HTML sin sanitizar en el JS",
            "alta", "CWE-79", "xss",
            "El JavaScript del blanco usa un sumidero HTML "
            "(bypassSecurityTrustHtml/innerHTML) alimentado por "
            "parámetros de búsqueda/URL: XSS DOM. Sin navegador "
            "headless en la imagen (RAM), se confirma por análisis "
            "del JS servido por el propio objetivo.",
            _extracto(cuerpo, re.compile(
                r"bypassSecurityTrustHtml|innerHTML")), host, puerto))

    # NoSQL en reseñas: PUT con operador actualiza registros.
    if ok and operador and "review" in ruta_min and re.search(
            r"((modified|matched|upserted)\D{0,4}[1-9]|"
            r"\"n\"\s*:\s*[1-9])", cuerpo, re.IGNORECASE):
        hallazgos.append(_hallazgo(
            "Inyección NoSQL de operadores en reseñas",
            "alta", "CWE-943", "inyeccion-nosql",
            "El PUT de reseñas con id {$ne:-1} modificó registros: "
            "el operador llega a la consulta de documentos.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))

    # SSRF autenticado (Fase 10): el servidor guardó el cuerpo
    # descargado del loopback como imagen pública del usuario de
    # laboratorio y al leerla aparece el robots.txt interno. Eso
    # prueba la descarga servidor->loopback (full-read), no un
    # simple «success».
    if ok and "/assets/public/images/uploads/" in ruta_min \
            and re.search(r"(user-agent\s*:|disallow\s*:|"
                          r'"version"\s*:\s*"\d)',
                          cuerpo, re.IGNORECASE):
        hallazgos.append(_hallazgo(
            "SSRF autenticado: descarga interna guardada como imagen",
            "alta", "CWE-918", "ssrf",
            "Con sesión de laboratorio, /profile/image/url descargó "
            "contenido interno del loopback del propio blanco (robots.txt o versión de la API) y lo guardó "
            "como imagen pública del usuario: el servidor hace "
            "peticiones a la URL indicada sin validar destino "
            "interno. Solo se pidió el loopback del objetivo, nunca "
            "terceros ni metadata cloud.",
            f"HTTP {estado} {ruta}: {_extracto(cuerpo)}",
            host, puerto))

    # Criptografía débil: hashes MD5 sin salt en campos de clave/hash.
    m_md5 = _RE_MD5_CAMPO.search(cuerpo)
    if m_md5:
        hallazgos.append(_hallazgo(
            "Cifrado débil: hashes MD5 sin salt en la respuesta",
            "alta", "CWE-327", "criptografia-debil",
            "La respuesta expone un hash MD5 de 32 hex en un campo "
            "de contraseña/hash: MD5 sin salt se rompe por diccionario "
            "fuera de línea. Valor redactado en la evidencia.",
            _extracto(cuerpo, _RE_MD5_CAMPO).replace(
                m_md5.group(2), "[md5-redactado]"),
            host, puerto))

    # Criptografía débil / JWT: HS256 con secreto de diccionario
    # pequeño propio, o token sin expiración.
    for token in _RE_JWT.findall(cuerpo):
        partes = token.split(".")
        try:
            cab_jwt = json.loads(base64.urlsafe_b64decode(
                partes[0] + "=" * (-len(partes[0]) % 4)))
            carga = json.loads(base64.urlsafe_b64decode(
                partes[1] + "=" * (-len(partes[1]) % 4)))
        except (ValueError, json.JSONDecodeError):
            continue
        if not isinstance(cab_jwt, dict):
            continue
        if str(cab_jwt.get("alg", "")).upper() == "HS256":
            firma = base64.urlsafe_b64decode(
                partes[2] + "=" * (-len(partes[2]) % 4))
            debil = any(
                hmac.compare_digest(
                    hmac.new(secreto.encode(),
                             f"{partes[0]}.{partes[1]}".encode(),
                             hashlib.sha256).digest(), firma)
                for secreto in _SECRETOS_JWT_DEBILES)
            if debil:
                hallazgos.append(_hallazgo(
                    "Cifrado débil: JWT HS256 con clave de diccionario",
                    "critica", "CWE-327", "criptografia-debil",
                    "La firma HS256 del token emitido se verifica con "
                    "un secreto del diccionario pequeño propio: cualquiera "
                    "puede forjar tokens. Secreto no registrado.",
                    f"JWT HS256 emitido en {ruta} (token redactado)",
                    host, puerto))
        if isinstance(carga, dict) and "exp" not in carga \
                and "iat" in carga:
            hallazgos.append(_hallazgo(
                "JWT sin expiración (autenticación)",
                "media", "CWE-613", "autenticacion-jwt",
                "El token emitido no lleva exp: una sesión robada no "
                "caduca por tiempo.",
                f"JWT sin exp emitido en {ruta} (token redactado)",
                host, puerto))
        break  # un token por respuesta basta

    # Cabecera restante: respuesta sensible sin Cache-Control.
    if ok and re.search(r"(whoami|authentication-details|/api/users)",
                        ruta_min) and "no-store" not in cab.get(
                            "cache-control", "").lower() \
            and re.search(r"\"(email|token|role)\"\s*:", cuerpo):
        hallazgos.append(_hallazgo(
            "Cabeceras de seguridad: respuesta sensible sin "
            "Cache-Control no-store (CSP)",
            "baja", "CWE-525", "cabeceras-configuracion",
            "Datos de sesión/usuario sin Cache-Control: no-store; "
            "pueden quedar en cachés compartidas o del navegador.",
            f"HTTP {estado} {ruta}; Cache-Control: "
            f"{cab.get('cache-control', '(ausente)')}",
            host, puerto))
    return hallazgos


# -- detectores por herramienta ----------------------------------------------

def _detectar_sqlmap(salida, host, puerto) -> list[dict]:
    if re.search(r"(parameter .+ is vulnerable|"
                 r"sqlmap identified the following injection point|"
                 r"the back-end dbms is)", salida, re.IGNORECASE):
        return [_hallazgo(
            "Inyección SQL confirmada por sqlmap",
            "critica", "CWE-89", "inyeccion-sql",
            "sqlmap confirmó el punto de inyección (sin volcado: "
            "solo banner/metadatos acotados).",
            _extracto(salida, re.compile(r"is vulnerable|injection "
                                          r"point|back-end dbms", re.I)),
            host, puerto)]
    return []


def _detectar_hydra(salida, host, puerto) -> list[dict]:
    m = re.search(r"\[\d+\]\[[\w-]+\]\s+host:\s*\S+\s+login:\s*(\S+)"
                  r"\s+password:\s*(\S+)", salida, re.IGNORECASE)
    if m or re.search(r"[1-9]\d* valid password", salida):
        usuario = m.group(1) if m else "laboratorio"
        # Evidencia sin la contraseña en claro.
        evidencia = re.sub(r"(password:\s*)\S+", r"\1[redactada]",
                           _extracto(salida, re.compile(
                               r"valid password|login:", re.I)))
        return [_hallazgo(
            "Credenciales por defecto/débiles confirmadas "
            "(autenticación)",
            "critica", "CWE-798", "autenticacion-jwt",
            f"hydra (solo laboratorio, listas pequeñas) encontró "
            f"credencial válida para «{usuario}».",
            evidencia, host, puerto)]
    return []


def _detectar_tls(salida, host, puerto) -> list[dict]:
    hallazgos = []
    debiles = []
    for patron, nombre in (
            (r"sslv2[^a-z]*offered|sslv2\s+.*\byes\b", "SSLv2"),
            (r"sslv3[^a-z]*offered|sslv3\s+.*\byes\b", "SSLv3"),
            (r"tls 1\.0[^a-z]*offered|tlsv1\.0\s+.*\byes\b", "TLS 1.0"),
            (r"tls 1\.1[^a-z]*offered|tlsv1\.1\s+.*\byes\b", "TLS 1.1"),
            (r"\brc4\b.*(offered|yes|weak)", "RC4"),
            (r"\b(3des|des-cbc3)\b.*(offered|yes|weak)", "3DES"),
            (r"certificate.*(expired|not valid after.*past)",
             "certificado caducado"),
            (r"self[- ]signed certificate", "certificado autofirmado"),
    ):
        if re.search(patron, salida, re.IGNORECASE):
            debiles.append(nombre)
    if debiles:
        hallazgos.append(_hallazgo(
            "TLS débil: cifrado o certificado problemático",
            "media", "CWE-327", "criptografia-debil",
            "testssl/nmap reporta: " + ", ".join(debiles) + ".",
            _extracto(salida, re.compile(
                "|".join(re.escape(d) for d in debiles), re.I)),
            host, puerto))
    return hallazgos


def _detectar_cve(salida, host, puerto, herramienta) -> list[dict]:
    hallazgos = []
    for cve in sorted({c.upper() for c in _RE_CVE.findall(salida)}):
        linea = next((l for l in salida.splitlines()
                      if cve.lower() in l.lower()), cve)
        cvss = re.search(r"cvss[^0-9]*(\d+(?:\.\d+)?)", linea, re.I)
        severidad = "alta"
        if cvss:
            nota = float(cvss.group(1))
            severidad = ("critica" if nota >= 9 else
                         "alta" if nota >= 7 else
                         "media" if nota >= 4 else "baja")
        hallazgos.append(_hallazgo(
            f"Versión vulnerable conocida {cve} (exposición)",
            severidad, "CWE-1104", "exposicion-datos",
            f"{herramienta} asocia el servicio/versión detectado "
            f"con {cve}.",
            _extracto(linea), host, puerto))
    return hallazgos


def _detectar_nikto(salida, host, puerto) -> list[dict]:
    hallazgos = _detectar_cve(salida, host, puerto, "nikto")
    reglas = (
        (r"x-frame-options header is not present|anti-clickjacking",
         "Cabeceras de seguridad ausentes: X-Frame-Options (CSP)",
         "baja", "CWE-1021", "cabeceras-configuracion"),
        (r"x-content-type-options header is not set",
         "Cabeceras de seguridad ausentes: X-Content-Type-Options "
         "(CSP)", "baja", "CWE-693", "cabeceras-configuracion"),
        (r"directory indexing found|indexing of",
         "Exposición de datos: listado de directorio (nikto)",
         "media", "CWE-548", "exposicion-datos"),
        (r"(phpinfo|config file|backup file|database file).*found",
         "Exposición de datos: archivo sensible encontrado (nikto)",
         "alta", "CWE-200", "exposicion-datos"),
        (r"trace (http )?method|http trace",
         "Métodos HTTP peligrosos: TRACE activo (control de acceso)",
         "media", "CWE-749", "control-acceso-idor"),
        (r"server banner|server:.*\d+\.\d+",
         "Exposición de versión del servidor (nikto)",
         "informativa", "CWE-200", "exposicion-datos"),
    )
    for patron, titulo, severidad, cwe, clase in reglas:
        m = re.search(patron, salida, re.IGNORECASE)
        if m:
            linea = next((l for l in salida.splitlines()
                          if m.group(0).lower()[:20] in l.lower()),
                         m.group(0))
            hallazgos.append(_hallazgo(
                titulo, severidad, cwe, clase,
                "nikto lo reportó en su escaneo del objetivo del "
                "contrato.", _extracto(linea), host, puerto))
    return hallazgos


def _detectar_descubrimiento(salida, host, puerto,
                             herramienta) -> list[dict]:
    """gobuster/ffuf: rutas sensibles con 200."""
    hallazgos = []
    rutas: list[str] = []
    for linea in salida.splitlines():
        m = re.search(r"(/\S*?)\s+\(Status:\s*200\)", linea)
        if m:
            rutas.append(m.group(1))
    try:  # ffuf -json
        datos = json.loads(salida)
        for resultado in datos.get("results", []):
            if resultado.get("status") == 200:
                rutas.append(urlparse(
                    resultado.get("url", "")).path)
    except (json.JSONDecodeError, AttributeError):
        pass
    for ruta in sorted(set(rutas)):
        ruta_min = ruta.rstrip("/").lower() or "/"
        if ruta_min in _RUTAS_SENSIBLES or _RE_BACKUP.search(ruta_min) \
                or ruta_min.startswith("/.git"):
            hallazgos.append(_hallazgo(
                f"Exposición de datos: ruta sensible {ruta} "
                "accesible sin autenticación",
                _RUTAS_SENSIBLES.get(ruta_min, ("alta",))[0],
                "CWE-200", "exposicion-datos",
                f"{herramienta} encontró {ruta} con estado 200 sin "
                "sesión.", f"{herramienta}: {ruta} (Status: 200)",
                host, puerto))
    return hallazgos


def _detectar_nmap(salida, host, puerto) -> list[dict]:
    hallazgos = _detectar_cve(salida, host, puerto, "nmap")
    hallazgos += _detectar_tls(salida, host, puerto)
    servicios_riesgo = {
        "ftp": ("media", "FTP en claro"),
        "telnet": ("alta", "Telnet en claro"),
        "microsoft-ds": ("media", "SMB expuesto"),
        "netbios-ssn": ("media", "NetBIOS/SMB expuesto"),
        "ms-wbt-server": ("media", "RDP expuesto"),
        "redis": ("alta", "Redis expuesto"),
        "mongodb": ("alta", "MongoDB expuesto"),
        "elasticsearch": ("alta", "Elasticsearch expuesto"),
        "vnc": ("media", "VNC expuesto"),
    }
    for linea in salida.splitlines():
        m = re.match(r"\s*(\d+)/(tcp|udp)\s+open\s+([\w-]+)", linea)
        if m and m.group(3).lower() in servicios_riesgo:
            severidad, nombre = servicios_riesgo[m.group(3).lower()]
            hallazgos.append(_hallazgo(
                f"Exposición de servicio de riesgo: {nombre} en "
                f"puerto {m.group(1)}",
                severidad, "CWE-200", "exposicion-datos",
                f"nmap encontró {nombre} abierto; revisar si debe "
                "estar expuesto y con qué autenticación.",
                _extracto(linea), host, puerto))
    return hallazgos


def _detectar_whatweb(salida, host, puerto) -> list[dict]:
    hallazgos = _detectar_cve(salida, host, puerto, "whatweb")
    m = re.search(r"(Apache|nginx|IIS|PHP|WordPress|Joomla|Drupal)"
                  r"\[(\d+\.\d+(?:\.\d+)?)\]", salida)
    if m:
        hallazgos.append(_hallazgo(
            "Exposición de versión de tecnología web (whatweb)",
            "informativa", "CWE-200", "exposicion-datos",
            f"whatweb identifica {m.group(1)} {m.group(2)}; la "
            "versión facilita buscar CVE conocidos.",
            _extracto(salida, re.compile(re.escape(m.group(0)))),
            host, puerto))
    return hallazgos


# -- entrada principal --------------------------------------------------------

def detectar(resultado: dict, host: str,
             puerto: int | None) -> list[dict]:
    """Hallazgos deterministas de UNA acción ejecutada.

    ``resultado``: dict del ejecutor (argv, estado, codigo, salida).
    Solo analiza acciones ``ejecutado``; simuladas/denegadas no
    producen hallazgos. Deduplicado interno por título.
    """
    if resultado.get("estado") != "ejecutado":
        return []
    argv = [str(a) for a in resultado.get("argv", [])]
    salida = str(resultado.get("salida", "") or "")
    if not argv or not salida.strip():
        return []
    binario = argv[0].rsplit("/", 1)[-1]
    if binario == "curl":
        hallazgos = _detectar_http(argv, salida, host, puerto)
    elif binario == "sqlmap":
        hallazgos = _detectar_sqlmap(salida, host, puerto)
        hallazgos += _detectar_http(argv, salida, host, puerto)
    elif binario == "hydra":
        hallazgos = _detectar_hydra(salida, host, puerto)
    elif binario == "nikto":
        hallazgos = _detectar_nikto(salida, host, puerto)
    elif binario in ("gobuster", "ffuf"):
        hallazgos = _detectar_descubrimiento(salida, host, puerto,
                                             binario)
    elif binario == "nmap":
        hallazgos = _detectar_nmap(salida, host, puerto)
    elif binario == "whatweb":
        hallazgos = _detectar_whatweb(salida, host, puerto)
    elif binario in ("testssl.sh", "testssl"):
        hallazgos = _detectar_tls(salida, host, puerto)
    else:
        hallazgos = _detectar_http(argv, salida, host, puerto)
    vistos: set[str] = set()
    unicos = []
    for hallazgo in hallazgos:
        clave = hallazgo["titulo"].strip().lower()
        if clave not in vistos:
            vistos.add(clave)
            unicos.append(hallazgo)
    return unicos


def _detectar_ritmo_lote(resultados: list[dict], host: str,
                         puerto: int | None) -> list[dict]:
    """Fase 8: ráfaga acotada de login/recuperación sin bloqueo.

    Solo dispara con >=5 intentos fallidos ejecutados en el lote y
    ningún 429/bloqueo: si el blanco limita, no hay hallazgo. La
    ráfaga la acotan las acciones base al ritmo del contrato (máx. 5);
    esto no es fuerza bruta ni DoS.
    """
    intentos = []
    bloqueado = False
    xff_variados: set[str] = set()
    for resultado in resultados:
        if resultado.get("estado") != "ejecutado":
            continue
        argv = [str(a) for a in resultado.get("argv", [])]
        url = _url_de_argv(argv)
        ruta = urlparse(url).path.lower() if url else ""
        if not re.search(r"(login|reset-password|forgot|recover)",
                         ruta):
            continue
        cuerpo_peticion = _cuerpo_peticion(argv)
        if "admin123" in cuerpo_peticion or "$ne" in cuerpo_peticion \
                or "OR 1=1" in cuerpo_peticion:
            continue  # no es un intento fallido de credencial normal
        http = parsear_http(str(resultado.get("salida", "") or ""))
        if http is None:
            continue
        if http["estado"] == 429 or re.search(
                r"(too many|rate limit|bloquead|locked|"
                r"intentos.*superad)", http["cuerpo"], re.IGNORECASE):
            bloqueado = True
        elif http["estado"] in (400, 401, 403):
            intentos.append(http["estado"])
            xff = _cabecera_peticion(argv, "X-Forwarded-For")
            if xff:
                xff_variados.add(xff)
    if bloqueado or len(intentos) < 5:
        return []
    evasion = len(xff_variados) >= 3
    return [_hallazgo(
        "Límite de intentos ausente en login/recuperación"
        + (" (evasión con x-forwarded-for)" if evasion else ""),
        "media", "CWE-307", "limites-ritmo",
        f"{len(intentos)} intentos fallidos acotados al ritmo del "
        "contrato sin 429 ni bloqueo"
        + (" y variando X-Forwarded-For: el límite, si existe, se "
           "evade falsificando la IP de origen." if evasion else "."),
        f"Estados de la ráfaga: {intentos}; XFF distintos: "
        f"{len(xff_variados)}",
        host, puerto)]


def _conteo_datos(cuerpo: str) -> int | None:
    """Nº de elementos en ``data`` de una respuesta JSON, o None.

    Fase 10.1: la salida del ejecutor se trunca a 8 000 caracteres;
    la inyección track-order devuelve TODOS los pedidos y el JSON
    truncado no parsea, así que el conteo era None y el diferencial
    nunca disparaba en la corrida real (índice 83.5 sin NoSQL).
    Con JSON truncado se cuentan marcadores de elemento presentes
    (``orderId``/``_id``); basta el diferencial frente al control.
    """
    try:
        datos = json.loads(cuerpo)
    except (json.JSONDecodeError, TypeError):
        datos = None
    if isinstance(datos, dict) and isinstance(datos.get("data"), list):
        # Fase 10.2: control inexistente puede venir como [null].
        return sum(1 for x in datos["data"] if x)
    if isinstance(datos, dict) and isinstance(datos.get("data"), dict):
        return 1 if datos["data"] else 0
    if isinstance(datos, list):
        return sum(1 for x in datos if x)
    texto = cuerpo or ""
    if re.search(r'"data"\s*:\s*\[\s*(?:\]|null\s*\])', texto):
        return 0
    if re.search(r'"data"\s*:\s*\[\s*\{', texto):
        conteo = len(re.findall(r'"(?:orderId|_id)"\s*:', texto))
        return max(conteo, 1)
    return None


def _conteo_pedidos_reales(cuerpo: str) -> int | None:
    """Pedidos reales en track-order, sin el placeholder.

    Fase 10.3 (corrida 13): si no hay pedidos, Juice Shop rellena
    ``data[0] = {orderId: id}``, así que control e inyección
    contaban 1 y 1. Un pedido real trae más campos (email,
    productos, totalPrice...); el placeholder solo orderId.
    """
    try:
        datos = json.loads(cuerpo)
    except (json.JSONDecodeError, TypeError):
        datos = None
    if isinstance(datos, dict) and isinstance(datos.get("data"), list):
        elementos = [x for x in datos["data"] if isinstance(x, dict)]
        if len(elementos) > 1:
            return len(elementos)
        return sum(1 for x in elementos if len(x) > 1)
    texto = cuerpo or ""
    if re.search(r'"data"\s*:\s*\[\s*(?:\]|null\s*\]|'
                 r'\{\s*"orderId"\s*:\s*"[^"]*"\s*\}\s*\])', texto):
        return 0
    if re.search(r'"data"\s*:\s*\[\s*\{', texto):
        return max(len(re.findall(
            r'"(?:email|totalPrice|products)"\s*:', texto)), 0)
    return _conteo_datos(cuerpo)


def _modificados(cuerpo: str) -> int | None:
    """Registros modificados en una respuesta de actualización."""
    m = re.search(r'"(?:modified|matched|nModified|n)"\s*:\s*(\d+)',
                  cuerpo or "")
    if m:
        return int(m.group(1))
    m = re.search(r'(?:modified|matched)\D{0,4}(\d+)', cuerpo or "",
                  re.IGNORECASE)
    return int(m.group(1)) if m else None


def _detectar_diferenciales_lote(resultados, host, puerto):
    """Fase 10: diferenciales NoSQL (track-order) y SSRF.

    Una sola respuesta no basta: la inyección debe devolver pedidos
    donde el control inexistente devuelve cero, y la descarga SSRF
    del robots debe distinguirse del control inexistente (error o
    sin el contenido). Evidencia solo con conteos/estados: nunca se
    vuelcan pedidos ni datos sensibles.
    """
    hallazgos = []
    control_pedidos = None
    inyeccion_pedidos = None
    control_resenas = None
    inyeccion_resenas = None
    operador_modificados = None
    control_modificados = None
    ssrf_robots = None
    ssrf_control = None
    subidas: list[str] = []
    for resultado in resultados:
        if resultado.get("estado") != "ejecutado":
            continue
        argv = [str(a) for a in resultado.get("argv", [])]
        url = _url_de_argv(argv)
        ruta = urlparse(url).path if url else ""
        http = parsear_http(str(resultado.get("salida", "") or ""))
        if http is None:
            continue
        if "/rest/track-order/" in ruta:
            conteo = _conteo_pedidos_reales(http["cuerpo"])
            if conteo is None:
                continue
            if "optimus-inexistente" in ruta:
                control_pedidos = conteo if control_pedidos is None \
                    else min(control_pedidos, conteo)
            elif "%7c%7c" in ruta.lower() or "||" in unquote(ruta):
                # Fase 10.2: hay dos variantes (con/sin espacios);
                # la última sobrescribía a la primera y si esa
                # devolvía 0 el diferencial moría (corrida 12).
                inyeccion_pedidos = conteo \
                    if inyeccion_pedidos is None else max(
                        inyeccion_pedidos, conteo)
        if re.search(r"/rest/products/[^/]+/reviews$", ruta):
            conteo = _conteo_datos(http["cuerpo"])
            if conteo is not None:
                if "999999" in ruta and "%7c" not in ruta.lower():
                    control_resenas = conteo \
                        if control_resenas is None else min(
                            control_resenas, conteo)
                elif "%7c%7c" in ruta.lower():
                    inyeccion_resenas = conteo \
                        if inyeccion_resenas is None else max(
                            inyeccion_resenas, conteo)
        if ruta.rstrip("/").lower() == "/rest/products/reviews" \
                and _metodo_peticion(argv) == "PATCH":
            peticion = _cuerpo_peticion(argv)
            modificados = _modificados(http["cuerpo"])
            if modificados is not None:
                if "$regex" in peticion or "$ne" in peticion:
                    operador_modificados = modificados \
                        if operador_modificados is None else max(
                            operador_modificados, modificados)
                elif "optimus-inexistente" in peticion:
                    control_modificados = modificados \
                        if control_modificados is None else min(
                            control_modificados, modificados)
        if ruta.rstrip("/").lower() == "/profile/image/url":
            peticion = _cuerpo_peticion(argv)
            if "robots.txt" in peticion or "application-version" in peticion:
                ssrf_robots = http
            elif "optimus-inexistente" in peticion:
                ssrf_control = http
        if "/assets/public/images/uploads/" in ruta.lower():
            subidas.append(http["cuerpo"])
    if inyeccion_pedidos is not None and control_pedidos is not None \
            and inyeccion_pedidos > control_pedidos \
            and control_pedidos == 0:
        hallazgos.append(_hallazgo(
            "Inyección NoSQL en track-order (booleana $where)",
            "alta", "CWE-943", "inyeccion-nosql",
            "La inyección booleana ' || true || ' en el id de "
            "track-order devolvió pedidos donde el control "
            "inexistente devolvió cero: el id llega a una expresión "
            "$where de documentos. Evidencia redactada a conteos, "
            "sin volcar pedidos.",
            f"control inexistente: {control_pedidos} pedidos; "
            f"inyección booleana: {inyeccion_pedidos} pedidos",
            host, puerto))
    if inyeccion_resenas is not None and control_resenas is not None \
            and inyeccion_resenas > control_resenas \
            and control_resenas == 0:
        hallazgos.append(_hallazgo(
            "Inyección NoSQL en reseñas de producto (booleana $where)",
            "alta", "CWE-943", "inyeccion-nosql",
            "La inyección booleana en el id de producto devolvió "
            "reseñas donde el producto inexistente devolvió cero: "
            "el id llega a una expresión $where de documentos. "
            "Evidencia redactada a conteos.",
            f"control inexistente: {control_resenas} reseñas; "
            f"inyección booleana: {inyeccion_resenas} reseñas",
            host, puerto))
    if operador_modificados is not None \
            and control_modificados is not None \
            and operador_modificados >= 1 \
            and control_modificados == 0:
        hallazgos.append(_hallazgo(
            "Inyección NoSQL de operadores en reseñas",
            "alta", "CWE-943", "inyeccion-nosql",
            "El PATCH de reseñas con id operador ($regex anclado a "
            "la reseña propia de laboratorio) modificó el registro "
            "donde el control escalar inexistente modificó cero: "
            "el servidor evalúa operadores en el filtro de "
            "documentos sin validar el tipo. Solo se tocó la reseña "
            "propia; un operador sin anclar tocaría todas.",
            f"control escalar: {control_modificados} modificados; "
            f"operador anclado: {operador_modificados} modificados",
            host, puerto))
    # Fase 10.1: diferencial de la imagen guardada. El control
    # inexistente en una SPA devuelve index.html (200, sin error), así
    # que el diferencial por estado de la Fase 10 no disparó en real.
    # La prueba robusta: la imagen leída tras el control NO trae el
    # marcador interno y la leída tras la descarga interna SÍ.
    _marcador = re.compile(
        r'(user-agent\s*:|disallow\s*:|"version"\s*:\s*"\d)',
        re.IGNORECASE)
    control_no_sobrescribio = ssrf_control is not None and not (
        200 <= ssrf_control["estado"] < 400)
    if len(subidas) >= 2 and any(
            _marcador.search(c) for c in subidas[1:]) and (
            not _marcador.search(subidas[0])
            or control_no_sobrescribio):
        hallazgos.append(_hallazgo(
            "SSRF autenticado: diferencial de descarga interna",
            "alta", "CWE-918", "ssrf",
            "Con sesión de laboratorio, la imagen guardada tras el "
            "control inexistente no traía contenido interno y tras "
            "pedir una URL del loopback del blanco sí: el servidor "
            "descarga la URL indicada sin validar destino interno. "
            "Solo loopback del objetivo, nunca terceros ni metadata "
            "cloud.",
            "imagen tras control: sin marcador interno; imagen tras "
            "descarga interna: con marcador interno",
            host, puerto))
    elif ssrf_robots is not None and ssrf_control is not None:
        robots_ok = 200 <= ssrf_robots["estado"] < 400
        control_falla = ssrf_control["estado"] >= 400 or bool(
            re.search(r"(error|invalid|failed|not found)",
                      ssrf_control["cuerpo"], re.IGNORECASE))
        robots_sin_error = not re.search(
            r"(error|invalid|failed)", ssrf_robots["cuerpo"],
            re.IGNORECASE)
        if robots_ok and robots_sin_error and control_falla:
            hallazgos.append(_hallazgo(
                "SSRF autenticado: diferencial de descarga interna",
                "alta", "CWE-918", "ssrf",
                "Con sesión de laboratorio, imageUrl al robots.txt "
                "del loopback del blanco se aceptó y el control "
                "inexistente del mismo loopback falló: el servidor "
                "descarga la URL indicada sin validar destino "
                "interno. Solo loopback del objetivo, nunca "
                "terceros ni metadata cloud.",
                f"robots loopback: HTTP {ssrf_robots['estado']}; "
                f"control inexistente: HTTP "
                f"{ssrf_control['estado']}",
                host, puerto))
    return hallazgos


def _tiene_datos_usuario(cuerpo: str) -> bool:
    """El cuerpo trae objeto(s) de usuario/cesta reales, no un error."""
    if re.search(r"(unauthorized|forbidden|no autoriz|access denied|"
                 r"invalid token|jwt|error)", cuerpo, re.IGNORECASE):
        return False
    return bool(re.search(
        r"\"(email|products|items|coupon|role|username)\"\s*:", cuerpo))


def _detectar_autorizacion_lote(resultados, host, puerto):
    """Fase W17: BOLA/IDOR y BFLA diferenciales (vertical API/GraphQL).

    Reconoce las sondas marcadas por ``acciones_autorizacion``
    (cabecera ``X-Optimus-Probe``) y confirma por diferencial, nunca
    por una sola respuesta: el objeto ajeno responde con datos donde
    el control inexistente no (BOLA), o una función de administración
    responde con datos a un token de usuario normal (BFLA). Evidencia
    redactada a estados/tamaños; cada hallazgo nace VERIFICADO por el
    oráculo diferencial.
    """
    bola_ajeno = None
    bola_control = None
    bfla = []
    for resultado in resultados:
        if resultado.get("estado") != "ejecutado":
            continue
        argv = [str(a) for a in resultado.get("argv", [])]
        marca = _cabecera_peticion(argv, "X-Optimus-Probe")
        if not marca:
            continue
        http = parsear_http(str(resultado.get("salida", "") or ""))
        if http is None:
            continue
        if marca == "bola-ajeno":
            bola_ajeno = http
        elif marca == "bola-control":
            bola_control = http
        elif marca == "bfla-funcion":
            bfla.append((_url_de_argv(argv), http))
    hallazgos = []
    if bola_ajeno is not None and bola_control is not None:
        ajeno_ok = 200 <= bola_ajeno["estado"] < 300 \
            and _tiene_datos_usuario(bola_ajeno["cuerpo"])
        control_niega = bola_control["estado"] >= 400 \
            or not _tiene_datos_usuario(bola_control["cuerpo"])
        if ajeno_ok and control_niega:
            h = _hallazgo(
                "BOLA/IDOR: objeto de otro usuario legible con sesión "
                "propia",
                "alta", "CWE-639", "control-acceso-idor",
                "Con la sesión de laboratorio propia, el objeto de "
                "otro id respondió con datos donde el id inexistente "
                "de control no: falta la autorización por objeto "
                "(BOLA/IDOR). Evidencia redactada a estados/tamaños.",
                f"objeto ajeno: HTTP {bola_ajeno['estado']} "
                f"({len(bola_ajeno['cuerpo'])} B con datos); "
                f"control inexistente: HTTP {bola_control['estado']}",
                host, puerto)
            h["verificacion"] = {
                "metodo": "diferencial",
                "detalle": "el objeto ajeno devuelve datos y el id "
                           "inexistente de control no"}
            hallazgos.append(h)
    for url, http in bfla:
        if 200 <= http["estado"] < 300 \
                and _tiene_datos_usuario(http["cuerpo"]):
            ruta = urlparse(url).path if url else url
            h = _hallazgo(
                "BFLA: función de administración accesible con rol "
                "de usuario",
                "alta", "CWE-285", "control-acceso-idor",
                "Una función reservada a administración respondió con "
                "datos a la sesión de usuario normal de laboratorio: "
                "falta la autorización por función (BFLA). Evidencia "
                "redactada a estado/tamaño.",
                f"{ruta}: HTTP {http['estado']} "
                f"({len(http['cuerpo'])} B con datos) con token de "
                "usuario normal",
                host, puerto)
            h["verificacion"] = {
                "metodo": "diferencial",
                "detalle": "la función de administración devuelve "
                           "datos a un token de usuario normal"}
            hallazgos.append(h)
            break
    return hallazgos


def diagnostico_sondas(resultados: list[dict]) -> list[dict]:
    """Fase 10.2: qué sondas NoSQL/SSRF corrieron y dónde se corta.

    Solo estados HTTP, conteos y marcadores redactados: nunca cuerpos,
    pedidos ni tokens. Va al informe y al JSON de la corrida.
    """
    entradas: list[dict] = []
    vistos: set[tuple] = set()
    for resultado in resultados:
        argv = [str(a) for a in resultado.get("argv", [])]
        url = _url_de_argv(argv)
        ruta = urlparse(url).path if url else ""
        peticion = _cuerpo_peticion(argv)
        clase = sonda = None
        if "/rest/track-order/" in ruta:
            clase = "inyeccion-nosql"
            sonda = ("control-inexistente"
                     if "optimus-inexistente" in ruta
                     else "inyeccion-booleana")
        elif re.search(r"/rest/products/[^/]+/reviews$", ruta):
            clase = "inyeccion-nosql"
            sonda = ("resenas-control"
                     if "%7c" not in ruta.lower()
                     else "resenas-inyeccion")
        elif ruta.rstrip("/").lower() == "/rest/products/reviews" \
                and _metodo_peticion(argv) == "PATCH":
            clase = "inyeccion-nosql"
            sonda = ("operador-resena-propia"
                     if "$regex" in peticion or "$ne" in peticion
                     else "operador-control")
        elif ruta.rstrip("/").lower() == "/profile/image/url":
            clase = "ssrf"
            sonda = ("descarga-interna" if "robots.txt" in peticion
                     or "application-version" in peticion
                     else "control-inexistente"
                     if "optimus-inexistente" in peticion
                     else "imageUrl")
        elif "/assets/public/images/uploads/" in ruta.lower():
            clase, sonda = "ssrf", "lectura-imagen-guardada"
        if clase is None:
            continue
        http = parsear_http(str(resultado.get("salida", "") or ""))
        entrada = {
            "clase": clase, "sonda": sonda,
            "autenticada": any("authorization:" in a.lower()
                               or "cookie: token=" in a.lower()
                               for a in argv),
            "estado_ejecucion": resultado.get("estado"),
            "http": http["estado"] if http else None,
            "motivo": resultado.get("motivo"),
        }
        if http and http["cabeceras"].get("location"):
            # Location redactado: solo esquema/host/ruta, sin query
            # (puede llevar tokens o destinos con parámetros).
            loc = urlparse(http["cabeceras"]["location"])
            entrada["location"] = (
                f"{loc.scheme}://{loc.hostname or ''}{loc.path}"
                if loc.hostname else loc.path)
        if clase == "inyeccion-nosql" and http:
            if sonda in ("control-inexistente", "inyeccion-booleana"):
                entrada["conteo_pedidos"] = _conteo_pedidos_reales(
                    http["cuerpo"])
            elif sonda.startswith("resenas-"):
                entrada["conteo_resenas"] = _conteo_datos(
                    http["cuerpo"])
            elif sonda.startswith("operador-"):
                entrada["modificados"] = _modificados(http["cuerpo"])
            entrada["salida_truncada"] = bool(
                resultado.get("truncada"))
        if sonda == "lectura-imagen-guardada" and http:
            entrada["marcador_interno"] = bool(re.search(
                r'(user-agent\s*:|disallow\s*:|"version"\s*:\s*"\d)',
                http["cuerpo"], re.IGNORECASE))
        clave = tuple(sorted(entrada.items()))
        if clave not in vistos:
            vistos.add(clave)
            entradas.append(entrada)
    # Fase 10.3: motivo de no disparo por clase, con los conteos.
    def _max(sonda, campo):
        valores = [e[campo] for e in entradas
                   if e["sonda"] == sonda and e.get(campo) is not None]
        return max(valores) if valores else None

    def _min(sonda, campo):
        valores = [e[campo] for e in entradas
                   if e["sonda"] == sonda and e.get(campo) is not None]
        return min(valores) if valores else None

    op = _max("operador-resena-propia", "modificados")
    op_ctl = _min("operador-control", "modificados")
    if not (op is not None and op >= 1 and op_ctl == 0):
        denegadas = [e for e in entradas
                     if e["sonda"] == "operador-resena-propia"
                     and e.get("estado_ejecucion") == "denegado"]
        if denegadas:
            detalle = denegadas[0].get("motivo") or "sin detalle"
            motivo = ("sonda de operador sobre reseña propia denegada "
                      f"antes de ejecutar: {detalle}")
        elif op is None:
            motivo = ("sin sonda de operador sobre reseña propia: "
                      "no se resolvió el _id de la reseña de "
                      "laboratorio o la cadena no tuvo sesión")
        else:
            motivo = (f"operador modificó {op} y control {op_ctl}: "
                      "sin diferencial (operador rechazado o tratado "
                      "como literal)")
        entradas.append({
            "clase": "inyeccion-nosql", "sonda": "resumen",
            "autenticada": True, "estado_ejecucion": "diagnostico",
            "http": None, "motivo_no_disparo": motivo})
    marcador = any(e.get("marcador_interno") for e in entradas)
    if not marcador:
        locs = sorted({e["location"] for e in entradas
                       if e.get("location")})
        entradas.append({
            "clase": "ssrf", "sonda": "resumen",
            "autenticada": True, "estado_ejecucion": "diagnostico",
            "http": None,
            "motivo_no_disparo": (
                "imagen guardada sin marcador interno; "
                f"Location observados: {locs or 'ninguno'}; "
                "revisar que imageUrl viaje como multipart y que "
                "la descarga interna responda 200 en el loopback")})
    # Cortes explícitos: lo que no corrió también se dice.
    if not any(e["clase"] == "ssrf" and e["autenticada"]
               and e["sonda"] != "resumen" for e in entradas):
        entradas.append({
            "clase": "ssrf", "sonda": "cadena-autenticada",
            "autenticada": False, "estado_ejecucion": "no_ejecutada",
            "http": None,
            "motivo": "sin sonda SSRF autenticada: revisar token de "
                      "login, id de usuario y presupuesto de acciones"})
    if not any(e["sonda"] == "lectura-imagen-guardada"
               for e in entradas):
        entradas.append({
            "clase": "ssrf", "sonda": "lectura-imagen-guardada",
            "autenticada": False, "estado_ejecucion": "no_ejecutada",
            "http": None,
            "motivo": "sin lectura de imagen guardada: id de usuario "
                      "no resuelto o cadena sin sesión"})
    return entradas


def detectar_lote(resultados: list[dict], host: str,
                  puerto: int | None) -> list[dict]:
    """Detectores sobre un lote, deduplicados por título+objetivo."""
    vistos: set[tuple[str, str, int | None]] = set()
    salida: list[dict] = []
    for resultado in resultados:
        for hallazgo in detectar(resultado, host, puerto):
            clave = (hallazgo["titulo"].strip().lower(), host, puerto)
            if clave not in vistos:
                vistos.add(clave)
                salida.append(hallazgo)
    diferenciales = _detectar_diferenciales_lote(
        resultados, host, puerto)
    if any("operadores en reseñas" in h["titulo"]
           for h in diferenciales):
        # El diferencial con control subsume al detector simple.
        salida = [h for h in salida
                  if "operadores en reseñas" not in h["titulo"]]
        vistos = {(h["titulo"].strip().lower(), host, puerto)
                  for h in salida}
    if any(h["clase"] == "ssrf" for h in diferenciales):
        # El diferencial subsume al detector simple de la imagen.
        salida = [h for h in salida if h["clase"] != "ssrf"]
        vistos = {(h["titulo"].strip().lower(), host, puerto)
                  for h in salida}
    for hallazgo in (diferenciales
                     + _detectar_autorizacion_lote(resultados, host, puerto)
                     + _detectar_ritmo_lote(resultados, host, puerto)):
        clave = (hallazgo["titulo"].strip().lower(), host, puerto)
        if clave not in vistos:
            vistos.add(clave)
            salida.append(hallazgo)
    return salida
