"""Forma de ataque y corrección por hallazgo (Fase 6.1).

Cada hallazgo del informe y del JSON lleva «Cómo se ataca» paso a paso
reproducible dentro del laboratorio autorizado (comando/petición exacta
con el objetivo del contrato y qué respuesta confirma) y «Cómo se
corrige». Se deriva de la clase del hallazgo; nunca inventa objetivos
fuera del contrato.
"""

from __future__ import annotations

import re
import unicodedata

from .especialistas import _JWT_ALG_NONE, _base_url


def _clase(titulo: str, cwe: str | None) -> str:
    texto = titulo.lower()
    reglas = (
        ("red_ad", ("active directory", "ad:", "ldap", "kerberos",
                    "delegación", "delegacion", "rbcd",
                    "domain admins", "bloodhound", "dcsync", "gpo",
                    "cuenta de servicio con spn", "preautenticación",
                    "preautenticacion", "controlador de dominio",
                    "ruta corta a domain")),
        ("ritmo", ("límite de intentos", "limite de intentos",
                   "rate limit", "fuerza bruta", "x-forwarded-for")),
        ("criptografia", ("cifrado débil", "cifrado debil",
                          "criptografía", "criptografia", "md5 sin salt",
                          "hs256 con clave")),
        ("jwt", ("jwt", "alg=none", "alg none", "confusión de algoritmo",
                 "confusion de algoritmo")),
        ("inyeccion", ("sql", "inyección", "inyeccion", "nosql")),
        ("xss", ("xss",)),
        ("idor", ("idor", "bola", "bfla", "control de acceso",
                  "mass assignment", "autorización", "autorizacion",
                  "función de administración",
                  "funcion de administracion")),
        ("ssrf", ("ssrf",)),
        ("subida", ("subida", "upload", "archivo")),
        ("redirect", ("open redirect", "redirección abierta",
                  "redireccion abierta", "redirect")),
        ("cors", ("cors",)),
        ("movil", ("móvil", "movil", "android", "ios ", "apk", "ipa",
                   "permiso", "deep link", "ats", "cleartext",
                   "debuggable", "allowbackup", "componentes exportados")),
        ("escritorio", ("escritorio", "aslr", "dep/nx", "canary",
                        "relro", "mach-o", "sección escribible",
                        "funciones peligrosas")),
        ("wifi", ("wifi", "wps", "wep", "wpa", "ap gemelo", "rogue",
                  "ssid")),
        ("host", ("host:", "smbv1", "firewall",
                  "disco sin cifrar", "antivirus", "parches",
                  "administración expuesto", "administracion expuesto")),
        ("exposicion", ("exposición", "exposicion", "ftp", "sensible",
                        "métricas", "metricas", "graphql",
                        "introspección", "introspeccion")),
        ("autenticacion", ("autenticación", "autenticacion", "login",
                           "credencial", "contraseña", "contrasena",
                           "2fa", "totp")),
        ("cabeceras", ("cabecera", "csp", "https", "tls", "ssl")),
    )
    for clase, claves in reglas:
        if any(clave in texto for clave in claves):
            return clase
    por_cwe = {"CWE-89": "inyeccion", "CWE-79": "xss",
               "CWE-918": "ssrf", "CWE-601": "redirect",
               "CWE-434": "subida", "CWE-200": "exposicion",
               "CWE-862": "idor", "CWE-915": "idor",
               "CWE-639": "idor", "CWE-285": "idor",
               "CWE-347": "jwt", "CWE-287": "autenticacion"}
    return por_cwe.get((cwe or "").upper(), "generico")


def _normalizar(texto: str) -> str:
    normal = unicodedata.normalize("NFKD", texto.lower())
    return "".join(c for c in normal if not unicodedata.combining(c))


def clave_canonica_hallazgo(titulo: str, host=None, puerto=None) -> tuple:
    """Clave semántica para deduplicar hallazgos equivalentes.

    El mismo problema detectado por el modelo y por un detector
    determinista (p. ej. HTTP en claro) o en dos recursos (CSP
    débil en la portada y ausente en un CSS) cuenta una sola vez
    por objetivo.
    """
    t = _normalizar(str(titulo))
    if ("http" in t and ("sin redireccion" in t or "en claro" in t
                         or "texto claro" in t)) or "cwe-319" in t:
        familia = "http-sin-https"
    elif "content-security-policy" in t or (
            "csp" in t and "cabeceras" not in t):
        # No fusionar el paquete «Cabeceras de seguridad ausentes
        # (CSP y configuración)» del detector con el hallazgo CSP.
        familia = "csp"
    elif "x-content-type-options" in t or "nosniff" in t:
        familia = "nosniff"
    elif "clickjacking" in t or "x-frame-options" in t \
            or "frame-ancestors" in t:
        familia = "clickjacking"
    elif "security.txt" in t:
        familia = "security-txt"
    elif "hsts" in t or "strict-transport-security" in t:
        familia = "hsts"
    else:
        familia = re.sub(r"[^a-z0-9]+", "-", t).strip("-")
    return (familia, host, puerto)


def _clase_especifica(titulo: str) -> str | None:
    t = _normalizar(titulo)
    if "security.txt" in t:
        return "security_txt"
    if "http" in t and ("sin redireccion" in t or "en claro" in t):
        return "http_claro"
    if "content-security-policy" in t or "csp" in t:
        return "csp"
    if "x-content-type-options" in t or "nosniff" in t:
        return "nosniff"
    if "clickjacking" in t or "x-frame-options" in t:
        return "clickjacking"
    if "hsts" in t or "strict-transport-security" in t:
        return "hsts"
    if "cookie" in t and ("bandera" in t or "httponly" in t
                          or "samesite" in t):
        return "cookie"
    return None


def _url_evidencia(hallazgo: dict, base: str) -> str:
    m = re.search(r"https?://[^\s'\")]+", str(hallazgo.get("evidencia") or ""))
    return m.group(0).rstrip(".,;") if m else base + "/"


def forma_de_ataque(hallazgo: dict) -> dict:
    """«Cómo se ataca» + «Cómo se corrige» para un hallazgo.

    ``hallazgo``: dict con titulo, cwe, host y puerto (el objetivo del
    contrato). Devuelve pasos, comando exacto, confirmación y corrección.
    """
    titulo = str(hallazgo.get("titulo", ""))
    host = str(hallazgo.get("host") or "10.77.0.1")
    puerto = hallazgo.get("puerto") or 3000
    base = _base_url(host, puerto) if ":" not in host else f"http://{host}"
    clase = _clase_especifica(titulo) or _clase(titulo, hallazgo.get("cwe"))
    url_ev = _url_evidencia(hallazgo, base)
    if "nosql" in titulo.lower():
        clase = "nosql"

    formas = {
        "jwt": {
            "pasos": [
                "Construir un JWT con cabecera alg=none y payload de "
                "administrador, sin firma.",
                "Presentarlo como Bearer a un endpoint de identidad y "
                "a uno de administración del blanco.",
                "Si hay confusión de algoritmo: descargar la clave "
                "pública expuesta y firmar HS256 con ella.",
            ],
            "comando": f"curl -s -i -H \"Authorization: Bearer "
                       f"{_JWT_ALG_NONE}\" {base}/rest/user/whoami",
            "confirmacion": "HTTP 200 con datos de sesión/admin usando "
                            "el token sin firma o forjado.",
            "correccion": [
                "Rechazar alg=none y fijar el algoritmo esperado en el "
                "servidor.",
                "Verificar siempre la firma; no aceptar HS256 con la "
                "clave pública RS256.",
                "Rotar claves y acortar la vida del token.",
            ],
        },
        "inyeccion": {
            "pasos": [
                "Enviar una comilla en el parámetro y observar el error "
                "de base de datos.",
                "Confirmar con booleano (condición verdadera/falsa) y "
                "UNION acotado, sin volcar datos.",
                "Opcional: sqlmap acotado (--level 2 --risk 1, sin "
                "--dump) contra la misma URL.",
            ],
            "comando": f"curl -s -i \"{base}/rest/products/search?q=%27\"",
            "confirmacion": "Error SQL o diferencia de respuesta entre "
                            "condición verdadera y falsa.",
            "correccion": [
                "Consultas parametrizadas en todo acceso a datos.",
                "Validación de tipos y lista blanca de ordenación.",
                "Cuenta de BD con mínimos privilegios y errores genéricos.",
            ],
        },
        "nosql": {
            "pasos": [
                "Con sesión de laboratorio, crear una reseña propia "
                "y leer su _id en el listado.",
                "PATCH /rest/products/reviews con id escalar "
                "inexistente (control: 0 modificados) y con id "
                "operador {$regex: ^<id propio>$} (1 modificado si "
                "el servidor evalúa operadores sin validar tipo). "
                "Nunca un operador sin anclar sobre datos ajenos.",
            ],
            "comando": f"curl -s -i -X PATCH -H \"Content-Type: "
                       f"application/json\" -H \"Cookie: "
                       f"token=<sesion-laboratorio>\" -d "
                       f"'{{\"id\":{{\"$regex\":\"^<id-propio>$\"}},"
                       f"\"message\":\"optimus-lab\"}}' "
                       f"{base}/rest/products/reviews",
            "confirmacion": "El operador anclado modifica la reseña "
                            "propia y el control escalar modifica "
                            "cero (diferencial).",
            "correccion": [
                "Validar el id con formato estricto y consultar por "
                "igualdad parametrizada, nunca $where con entrada.",
                "Rechazar objetos/operadores donde se espera un "
                "escalar (tipos en servidor).",
            ],
        },
        "xss": {
            "pasos": [
                "Con sesión de laboratorio, guardar el marcador "
                "inocuo en una reseña de producto y en feedback con "
                "el captcha de la propia API.",
                "Leer el listado y comprobar si el marcador persiste "
                "sin codificar; revisar CSP/X-Content-Type-Options.",
                "El XSS DOM se confirma con Chromium headless en el "
                "sandbox: el marcador inocuo solo escribe "
                "data-optimus-dom en el propio <html> si se ejecuta.",
            ],
            "comando": f"curl -s -i {base}/rest/products/1/reviews",
            "confirmacion": "El marcador aparece sin codificar en "
                            "el listado tras guardarlo (persistido), "
                            "reflejado en la respuesta, o el atributo "
                            "data-optimus-dom aparece en el <html> "
                            "renderizado por Chromium (DOM XSS).",
            "correccion": [
                "Codificar la salida según contexto; evitar innerHTML "
                "con datos del usuario.",
                "CSP restrictiva y X-Content-Type-Options: nosniff.",
            ],
        },
        "idor": {
            "pasos": [
                "Sin sesión o con sesión de laboratorio, pedir el "
                "recurso con id 1, 2 y 3 cambiando solo el id.",
                "Comparar si devuelve datos de otro usuario/objeto.",
                "En registro, inyectar role=admin y ver el rol creado.",
            ],
            "comando": f"curl -s -i {base}/api/Users/1",
            "confirmacion": "HTTP 200 con datos ajenos o cuenta creada "
                            "con rol administrador.",
            "correccion": [
                "Autorización por objeto en cada petición.",
                "Lista blanca de campos asignables; rol fijado por el "
                "servidor.",
            ],
        },
        "ssrf": {
            "pasos": [
                "Registrar un usuario de laboratorio, iniciar sesión "
                "y pedir al servidor que descargue el robots.txt de "
                "su propio loopback (nunca terceros ni la nube).",
                "Leer la imagen pública guardada: si contiene el "
                "robots interno, la descarga servidor->loopback "
                "queda probada; el control inexistente no lo produce.",
            ],
            "comando": f"curl -s -i -X POST -H \"Cookie: "
                       f"token=<sesion-laboratorio>\" "
                       f"-F "
                       f"\"imageUrl=http://localhost:{puerto}"
                       f"/robots.txt\" {base}/profile/image/url",
            "confirmacion": "La imagen guardada contiene el "
                            "contenido interno descargado, o el "
                            "diferencial robots/control lo distingue.",
            "correccion": [
                "Lista blanca de destinos y bloqueo de rangos internos.",
                "Validar la URL tras resolver DNS y limitar redirecciones.",
            ],
        },
        "subida": {
            "pasos": [
                "Localizar la ruta de subida y el listado de archivos.",
                "Comprobar validación de tipo/tamaño solo en cliente "
                "sin subir código ejecutable.",
            ],
            "comando": f"curl -s -i {base}/file-upload",
            "confirmacion": "Ruta accesible sin sesión o validación "
                            "ausente en servidor.",
            "correccion": [
                "Validar tipo/tamaño en servidor, renombrar y servir "
                "sin ejecución desde otro origen.",
            ],
        },
        "redirect": {
            "pasos": [
                "Pedir /redirect con destino marcador .invalid que "
                "lleve la URL permitida como parámetro (bypass de la "
                "lista blanca por subcadena) y leer Location sin "
                "seguirlo (curl sin -L).",
            ],
            "comando": f"curl -s -i \"{base}/redirect?to=https://"
                       "optimus.invalid/optimus-lab?pwned=https://"
                       "github.com/juice-shop/juice-shop\"",
            "confirmacion": "3xx con Location hacia el marcador "
                            ".invalid, fuera del objetivo.",
            "correccion": [
                "Validar el destino parseado (esquema+host exactos "
                "de la lista blanca), nunca por subcadena.",
                "Preferir destinos relativos propios."],
        },
        "cors": {
            "pasos": [
                "Enviar un Origin ajeno en la cabecera y leer "
                "Access-Control-Allow-Origin.",
            ],
            "comando": f"curl -s -i -H \"Origin: https://optimus.invalid\" "
                       f"{base}/api/Users",
            "confirmacion": "El Origin se refleja, sobre todo con "
                            "credenciales permitidas.",
            "correccion": [
                "Lista blanca explícita de orígenes; nunca reflejar "
                "el Origin ni * con credenciales.",
            ],
        },
        "wifi": {
            "pasos": [
                "En el agente local con adaptador monitor, inventariar "
                "solo la red del contrato (airodump-ng --bssid/--essid).",
                "Revisar cifrado y WPS con wash (solo detección).",
                "Contraseña débil: aircrack-ng contra la captura de la "
                "red propia con la wordlist pequeña. Sin deauth.",
            ],
            "comando": "airodump-ng --bssid <BSSID-del-contrato> "
                       "--essid <SSID-del-contrato> -w /tmp/optimus-wifi "
                       "--output-format csv wlan0mon",
            "confirmacion": "Cifrado débil/WPS activo/AP gemelo en el "
                            "inventario, o KEY FOUND en la captura propia.",
            "correccion": [
                "WPA3 o WPA2-AES con contraseña larga y única.",
                "Apagar WPS y retirar APs no inventariados.",
            ],
        },
        "exposicion": {
            "pasos": [
                "Pedir sin autenticación la ruta sensible indicada.",
                "Registrar qué responde y si contiene datos/configuración.",
            ],
            "comando": f"curl -s -i {url_ev}",
            "confirmacion": "HTTP 200 con contenido sensible sin sesión.",
            "correccion": [
                "Retirar del despliegue o exigir autenticación y "
                "autorización; rotar secretos expuestos.",
            ],
        },
        "autenticacion": {
            "pasos": [
                "Probar solo credenciales por defecto documentadas de "
                "laboratorio, sin fuerza bruta.",
                "Comprobar límites de intentos y segundo factor.",
            ],
            "comando": f"curl -s -i -X POST -H \"Content-Type: "
                       f"application/json\" -d '{{\"email\":"
                       f"\"admin@juice-sh.op\",\"password\":\"admin123\"}}' "
                       f"{base}/rest/user/login",
            "confirmacion": "HTTP 200 con token de sesión/admin.",
            "correccion": [
                "Cambiar credenciales por defecto, contraseñas fuertes, "
                "límite de intentos y MFA.",
            ],
        },
        "cabeceras": {
            "pasos": ["Pedir las cabeceras de la portada y comparar con "
                      "la lista esperada."],
            "comando": f"curl -s -I {base}/",
            "confirmacion": "Faltan CSP, X-Content-Type-Options, "
                            "X-Frame-Options o HSTS.",
            "correccion": [
                "Añadir las cabeceras en servidor/proxy y verificar "
                "con la misma petición.",
            ],
        },
        "ritmo": {
            "pasos": [
                "Enviar una ráfaga acotada al ritmo del contrato "
                "(máx. 5) de login fallido de laboratorio.",
                "Variar X-Forwarded-For y observar si aparece 429 o "
                "bloqueo; sin fuerza bruta ni DoS.",
            ],
            "comando": f"curl -s -i -X POST -H \"Content-Type: "
                       f"application/json\" -H \"X-Forwarded-For: "
                       f"10.77.0.10\" -d '{{\"email\":"
                       f"\"optimus-lab@example.invalid\","
                       f"\"password\":\"incorrecta-1\"}}' "
                       f"{base}/rest/user/login",
            "confirmacion": "5 fallos seguidos sin 429 ni bloqueo, "
                            "también variando X-Forwarded-For.",
            "correccion": [
                "Límite por cuenta e IP real (no confiar en "
                "X-Forwarded-For sin proxy de confianza), bloqueo "
                "progresivo y MFA.",
            ],
        },
        "criptografia": {
            "pasos": [
                "Revisar el algoritmo del JWT emitido y probar solo "
                "el diccionario pequeño propio contra HS256.",
                "Buscar hashes MD5 sin salt en respuestas de usuarios.",
                "Comprobar TLS débil con testssl.sh si hay 443.",
            ],
            "comando": f"curl -s -i {base}/api/Users",
            "confirmacion": "Firma HS256 verificable con secreto "
                            "débil, MD5 sin salt expuesto o TLS "
                            "1.0/1.1/RC4/3DES ofrecido.",
            "correccion": [
                "RS256/ES256 o HS256 con secreto largo aleatorio "
                "fuera del código; Argon2id/bcrypt con salt para "
                "contraseñas; TLS 1.2+ con cifrados modernos.",
            ],
        },
        "host": {
            "pasos": [
                "Inventariar la máquina del contrato con nmap -sV y "
                "scripts seguros (smb-protocols, ssh-hostkey, "
                "rdp-enum-encryption), sin credenciales ajenas.",
                "Confirmar servicio/versión expuesta y contrastar con "
                "el agente local de solo lectura si es máquina propia.",
                "La explotación solo si el contrato la permite, por "
                "la lista blanca del sandbox; sin movimiento lateral "
                "no contratado.",
            ],
            "comando": f"nmap --unprivileged -sT -sV -Pn -n "
                       f"--script banner,smb-protocols,"
                       f"smb-security-mode,ssh-hostkey {host}",
            "confirmacion": "El servicio/versión o la configuración "
                            "débil aparece en el inventario o en el "
                            "JSON del agente local.",
            "correccion": [
                "Parchear, desactivar protocolos obsoletos (SMBv1, "
                "Telnet/FTP en claro) y exigir firma SMB.",
                "Administración solo tras VPN/firewall con MFA; "
                "firewall activo, disco cifrado y antivirus al día.",
            ],
        },
        "movil": {
            "pasos": [
                "Analizar estáticamente el APK/AAB/IPA propio o "
                "contratado, sin instalarlo ni ejecutarlo.",
                "Contrastar manifiesto/Info.plist, permisos, "
                "componentes exportados, ATS/cleartext, endpoints y "
                "secretos redactados con el diseño esperado.",
                "Confirmar en un dispositivo de laboratorio solo si "
                "el contrato lo permite.",
            ],
            "comando": "python3 -m optimus movil analizar "
                       "<archivo-propio.apk|ipa>",
            "confirmacion": "El hallazgo aparece en el paquete "
                            "analizado con evidencia redactada.",
            "correccion": [
                "Retirar secretos del cliente, usar HTTPS/ATS, "
                "mínimos permisos y componentes no exportados.",
                "Desactivar debuggable/get-task-allow y firmar la "
                "versión de producción.",
            ],
        },
        "escritorio": {
            "pasos": [
                "Analizar estáticamente el PE/ELF/Mach-O propio o "
                "contratado, sin ejecutarlo.",
                "Revisar protecciones, secciones W+X, imports "
                "peligrosos, endpoints y secretos redactados.",
                "Confirmar explotación solo en laboratorio y si el "
                "contrato lo permite.",
            ],
            "comando": "python3 -m optimus escritorio analizar "
                       "<binario-propio>",
            "confirmacion": "La cabecera/imports confirman la "
                            "protección ausente o el patrón detectado.",
            "correccion": [
                "Compilar con ASLR/PIE, DEP/NX, canary y RELRO "
                "completo; firmar el binario.",
                "Sustituir funciones peligrosas y retirar secretos "
                "del cliente.",
            ],
        },
        "red_ad": {
            "pasos": [
                "Validar solo dentro del rango/contrato: inventario "
                "nmap con scripts seguros (smb-security-mode, "
                "ldap-rootdse) y, si hay cuenta de auditoría "
                "autorizada, lectura LDAP con la contraseña en "
                "secreto montado, nunca en argv.",
                "Contrastar con el grafo importado (BloodHound/LDIF): "
                "membresías, ACEs, delegaciones, SPN/preauth y la "
                "ruta calculada a Domain Admins. Sin relay, coerción, "
                "DCSync ni solicitar hashes.",
                "Confirmar el eslabón débil (firma SMB, bind anónimo, "
                "derecho peligroso o sesión privilegiada) y cortar "
                "ese eslabón; repetir la importación para verificar.",
            ],
            "comando": f"nmap --unprivileged -sT -sV -Pn -n "
                       f"-p 53,88,389,445,636,3268,3389,5985 "
                       f"--script banner,smb-protocols,smb-security-mode,"
                       f"ldap-rootdse {host}",
            "confirmacion": "El servicio/configuración o la arista del "
                            "grafo AD coincide con la evidencia "
                            "redactada del hallazgo.",
            "correccion": [
                "Firma SMB y LDAP obligatorias, LDAPS/StartTLS, sin "
                "bind anónimo ni SMBv1.",
                "Tiering: cuentas privilegiadas solo en PAW/DC, sin "
                "sesiones en equipos comunes; SPN con contraseñas "
                "largas/gMSA y preautenticación Kerberos activa.",
                "Delegación restringida mínima, sin no restringida "
                "salvo DC; revisar ACEs/GPO/RBCD y retirar derechos "
                "peligrosos (GenericAll, WriteDacl, DCSync).",
            ],
        },
        "http_claro": {
            "pasos": [
                "Pedir la portada por HTTP sin seguir redirecciones "
                "y leer el código y la cabecera Location.",
                "Si responde 200 con el HTML completo, la primera "
                "petición viaja en texto claro antes de que HSTS "
                "pueda protegerla.",
            ],
            "comando": f"curl -s -i http://{host}:{puerto}/",
            "confirmacion": "HTTP 200 sin 301/302 ni Location hacia "
                            "HTTPS.",
            "correccion": [
                "Redirigir todo HTTP a HTTPS (301) en servidor o "
                "proxy/CDN, sin servir contenido por el puerto 80.",
                "Mantener HSTS con includeSubDomains tras verificar "
                "que HTTPS funciona en todo el host.",
            ],
        },
        "csp": {
            "pasos": [
                "Pedir las cabeceras del recurso de la evidencia y "
                "leer Content-Security-Policy.",
                "Comprobar si falta o si script-src permite "
                "'unsafe-inline', que anula la protección principal "
                "frente a XSS.",
            ],
            "comando": f"curl -s -I {url_ev}",
            "confirmacion": "Sin CSP, o CSP con script-src "
                            "'unsafe-inline' (o comodines amplios).",
            "correccion": [
                "CSP restrictiva en todas las respuestas: "
                "script-src 'self' con nonce/hash para lo inline "
                "imprescindible, sin 'unsafe-inline'.",
                "Acotar img-src/connect-src a orígenes concretos y "
                "verificar con la misma petición.",
            ],
        },
        "nosniff": {
            "pasos": [
                "Pedir las cabeceras del recurso de la evidencia y "
                "buscar X-Content-Type-Options.",
            ],
            "comando": f"curl -s -I {url_ev}",
            "confirmacion": "Respuesta 200 sin "
                            "X-Content-Type-Options: nosniff.",
            "correccion": [
                "Añadir X-Content-Type-Options: nosniff en "
                "servidor/proxy para todas las respuestas.",
            ],
        },
        "clickjacking": {
            "pasos": [
                "Pedir las cabeceras y buscar X-Frame-Options o "
                "frame-ancestors en la CSP.",
                "Sin ninguna, la página puede enmarcarse en un sitio "
                "ajeno para clickjacking.",
            ],
            "comando": f"curl -s -I {url_ev}",
            "confirmacion": "Sin X-Frame-Options ni frame-ancestors.",
            "correccion": [
                "frame-ancestors 'self' en la CSP (y "
                "X-Frame-Options: SAMEORIGIN como respaldo).",
            ],
        },
        "hsts": {
            "pasos": [
                "Pedir la portada por HTTPS y buscar "
                "Strict-Transport-Security.",
            ],
            "comando": f"curl -s -I https://{host}/",
            "confirmacion": "Respuesta HTTPS sin HSTS.",
            "correccion": [
                "Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains tras verificar HTTPS completo.",
            ],
        },
        "cookie": {
            "pasos": [
                "Pedir la respuesta que emite la cookie y revisar "
                "HttpOnly, Secure y SameSite en Set-Cookie.",
            ],
            "comando": f"curl -s -i {url_ev}",
            "confirmacion": "Set-Cookie sin alguna bandera segura.",
            "correccion": [
                "Cookies de sesión con HttpOnly, Secure y "
                "SameSite=Lax o Strict según el flujo.",
            ],
        },
        "security_txt": {
            "pasos": [
                "Pedir /.well-known/security.txt sin autenticación "
                "y revisar Contact, Policy y Acknowledgments.",
                "Un correo personal publicado lo expone a "
                "recolectores de spam y phishing dirigido.",
            ],
            "comando": f"curl -s -i {base}/.well-known/security.txt",
            "confirmacion": "Contact con correo personal o campos "
                            "Policy/Acknowledgments ausentes.",
            "correccion": [
                "Usar una dirección de rol (security@dominio) o un "
                "formulario dedicado, no un correo personal.",
                "Añadir Policy y Acknowledgments según RFC 9116 y "
                "mantener Expires vigente.",
            ],
        },
        "generico": {
            "pasos": [
                "Reproducir la comprobación registrada en la evidencia "
                "contra el objetivo del contrato.",
                "Comparar la respuesta con la esperada sin la debilidad.",
            ],
            "comando": f"curl -s -i {base}/",
            "confirmacion": "La respuesta coincide con la evidencia del "
                            "hallazgo.",
            "correccion": [
                "Aplicar la corrección de la clase indicada y repetir "
                "la comprobación hasta que deje de confirmarse.",
            ],
        },
    }
    forma = formas[clase]
    return {
        "clase": clase,
        "como_se_ataca": forma["pasos"],
        "comando": forma["comando"],
        "confirmacion": forma["confirmacion"],
        "como_se_corrige": forma["correccion"],
    }
