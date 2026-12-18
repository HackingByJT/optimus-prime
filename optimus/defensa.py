"""Paquete de defensa por hallazgo (Fase 8).

Cierre del ciclo atacar → defender → verificar: por cada hallazgo se
sugiere una regla de detección en texto propio estilo Sigma/WAF (no es
una regla de ningún producto ni se despliega sola: es un borrador para
que el equipo del cliente la adapte y la pruebe) y una prioridad de
corrección P1–P4 derivada de la severidad y la clase.

La regla nunca incluye credenciales ni datos del blanco: solo patrones
de la técnica y la ruta genérica. Desplegarla en producción exige
pruebas con tráfico legítimo para medir falsos positivos.
"""

from __future__ import annotations

import re
import unicodedata

from .ataque import _clase, _clase_especifica

# Prioridad base por severidad; la clase puede subirla un nivel.
_PRIORIDAD_SEVERIDAD = {
    "critica": 1, "alta": 2, "media": 3, "baja": 4, "informativa": 4,
}
# Clases con explotación directa de datos/sesión: suben un nivel.
_CLASES_URGENTES = {"jwt", "inyeccion", "idor", "autenticacion", "ssrf", "red_ad"}
_NIVEL_SIGMA = {1: "critical", 2: "high", 3: "medium", 4: "low"}
_PLAZO = {
    1: "inmediata (antes de exponer el servicio)",
    2: "corta (días)",
    3: "planificada (semanas)",
    4: "de fondo (endurecimiento continuo)",
}

# Patrones de detección por clase: (fuente de log, campo, patrones).
_PATRONES: dict[str, tuple[str, str, list[str]]] = {
    "jwt": ("proxy/waf", "Authorization",
            ["alg=none", "eyJhbGciOiJub25l", "alg:none"]),
    "inyeccion": ("proxy/waf", "query/body",
                  ["' OR 1=1", "UNION SELECT", "$ne", "$gt",
                   "sql syntax", "no such column", "|| true ||",
                   "track-order/%27"]),
    "xss": ("proxy/waf", "query/body",
            ["<script", "onerror=", "onload=", "javascript:",
             "<svg", "<iframe"]),
    "idor": ("aplicacion", "ruta+usuario",
             ["/api/Users/", "/rest/basket/", "role=admin",
              "\"role\":\"admin\""]),
    "ssrf": ("aplicacion", "body:imageUrl",
             ["imageUrl", "169.254.169.254", "metadata.google",
              "localhost", "127.0.0.1"]),
    "subida": ("proxy/waf", "ruta",
               ["/file-upload", ".php", ".jsp", ".aspx", ".exe"]),
    "redirect": ("proxy/waf", "query:to|url|next|return",
                 ["redirect?to=http", "next=http", "return=http",
                  "pwned=http", "to=http://", "to=https://"]),
    "cors": ("proxy/waf", "Origin+ACAO",
             ["Access-Control-Allow-Origin reflejado",
              "allow-credentials: true con origen ajeno"]),
    "wifi": ("inalambrico", "ssid/bssid",
             ["WEP", "WPS activo", "SSID duplicado con BSSID nuevo"]),
    "exposicion": ("proxy/waf", "ruta",
                   ["/.env", "/.git/", "/ftp", "/metrics",
                    "/api-docs", "backup.zip", "totpSecret"]),
    "autenticacion": ("aplicacion", "login",
                      ["login fallido repetido", "admin123",
                       "credencial por defecto", "sin MFA"]),
    "cabeceras": ("proxy/waf", "respuesta",
                  ["sin Content-Security-Policy",
                   "sin X-Content-Type-Options",
                   "sin Strict-Transport-Security"]),
    "movil": ("movil", "paquete/manifiesto",
              ["debuggable=true", "NSAllowsArbitraryLoads",
               "cleartextTrafficPermitted=true", "secreto incrustado"]),
    "escritorio": ("escritorio", "binario/cabecera",
                   ["sin ASLR/PIE", "sin DEP/NX", "sección W+X",
                    "función peligrosa importada"]),
    "red_ad": ("windows/dc", "EventID",
               ["4625", "4768", "4769", "4771", "4662", "5136",
                "2889", "LDAP unsigned bind", "SMB signing not required",
                "DCSync", "GenericAll", "WriteDacl"]),
    "http_claro": ("proxy/waf", "respuesta",
                   ["HTTP 200 sin Location a HTTPS",
                    "contenido servido por puerto 80"]),
    "csp": ("proxy/waf", "respuesta",
            ["sin Content-Security-Policy",
             "script-src 'unsafe-inline'"]),
    "nosniff": ("proxy/waf", "respuesta",
                ["sin X-Content-Type-Options"]),
    "clickjacking": ("proxy/waf", "respuesta",
                     ["sin X-Frame-Options",
                      "sin frame-ancestors"]),
    "hsts": ("proxy/waf", "respuesta",
             ["sin Strict-Transport-Security"]),
    "cookie": ("proxy/waf", "Set-Cookie",
               ["cookie sin HttpOnly", "cookie sin Secure",
                "cookie sin SameSite"]),
    "security_txt": ("proxy/waf", "ruta",
                     ["/.well-known/security.txt",
                      "Contact con correo personal"]),
    "generico": ("aplicacion", "ruta",
                 ["patrón de la evidencia del hallazgo"]),
}
# Clases finas de la Fase 8 detectadas por título/CWE antes que la
# clase gruesa de ataque.py.
_CLASES_FINAS = (
    ("criptografia", ("criptografía", "criptografia", "cifrado débil",
                      "cifrado debil", "md5 sin salt", "hs256",
                      "tls débil", "tls debil")),
    ("ritmo", ("límite de intentos", "limite de intentos",
               "rate limit", "fuerza bruta", "x-forwarded-for")),
    ("nosql", ("nosql",)),
)


def _slug(texto: str) -> str:
    normal = unicodedata.normalize("NFKD", texto.lower())
    ascii_ = "".join(c for c in normal if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", "-", ascii_).strip("-")[:60] or "hallazgo"


def clase_defensa(titulo: str, cwe: str | None = None) -> str:
    texto = titulo.lower()
    for clase, claves in _CLASES_FINAS:
        if any(clave in texto for clave in claves):
            return clase
    return _clase_especifica(titulo) or _clase(titulo, cwe)


def prioridad_correccion(severidad: str, clase: str) -> dict:
    nivel = _PRIORIDAD_SEVERIDAD.get(severidad.strip().lower(), 4)
    if clase in _CLASES_URGENTES and nivel > 1:
        nivel -= 1
    return {"nivel": f"P{nivel}", "numero": nivel,
            "plazo_sugerido": _PLAZO[nivel]}


def paquete_defensa(hallazgo: dict) -> dict:
    """Regla de detección sugerida + prioridad para un hallazgo.

    ``hallazgo``: dict con titulo, severidad y cwe (host/puerto
    opcionales). Devuelve texto estilo Sigma propio, listo para que
    el equipo defensor lo adapte; no se despliega automáticamente.
    """
    titulo = str(hallazgo.get("titulo", "hallazgo"))
    severidad = str(hallazgo.get("severidad", "informativa"))
    cwe = hallazgo.get("cwe")
    clase = clase_defensa(titulo, cwe)
    prioridad = prioridad_correccion(severidad, clase)
    fuente, campo, patrones = _PATRONES.get(
        clase, _PATRONES["generico"])
    if clase == "criptografia":
        fuente, campo, patrones = (
            "aplicacion", "token/hash",
            ["alg=HS256 con clave débil", "hash MD5 sin salt",
             "TLS 1.0/1.1", "RC4/3DES"])
    elif clase == "ritmo":
        fuente, campo, patrones = (
            "aplicacion", "login por IP/usuario",
            [">=5 login fallidos sin bloqueo", "sin 429",
             "X-Forwarded-For cambiante por intento"])
    elif clase == "nosql":
        fuente, campo, patrones = (
            "proxy/waf", "query/body",
            ["$ne", "$gt", "$regex", "[$ne]", "|| true ||",
             "track-order/%27"])
    patrones_yaml = "\n".join(f"        - '{p}'" for p in patrones)
    regla = (
        f"title: Optimus detecta {clase} ({_slug(titulo)})\n"
        f"id: optimus-{_slug(titulo)}\n"
        "status: experimental\n"
        "description: Borrador propio generado desde un hallazgo "
        "autorizado; adaptar y probar con tráfico legítimo antes de "
        "bloquear.\n"
        f"logsource:\n    product: {fuente}\n"
        "detection:\n"
        "    seleccion:\n"
        f"        {campo}|contains:\n{patrones_yaml}\n"
        "    condition: seleccion\n"
        f"level: {_NIVEL_SIGMA[prioridad['numero']]}\n"
        "falsepositives:\n"
        "    - Pruebas autorizadas del laboratorio\n"
        "    - Tráfico legítimo con el mismo patrón (medir antes)\n"
        "tags:\n"
        f"    - optimus.clase.{clase}\n"
        + (f"    - {str(cwe).lower()}\n" if cwe else ""))
    return {
        "clase": clase,
        "prioridad": prioridad,
        "regla_deteccion": regla,
        "verificacion": (
            "Repetir la comprobación del hallazgo en el laboratorio "
            "tras corregir: la regla debe alertar con la prueba "
            "autorizada y el hallazgo debe dejar de confirmarse."),
    }
