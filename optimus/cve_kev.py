"""Inteligencia CVE/KEV (W27): correlación local, sin red.

Cruza los servicios y versiones que el reconocimiento detecta (banners de
nmap guardados en ``objetivos[].servicios``) con un catálogo **local y
curado** de CVEs públicas conocidas y del catálogo KEV de CISA
(vulnerabilidades explotadas conocidas). No hay dependencias ni acceso a la
red: el dataset va embebido y se mantiene a mano.

La correspondencia es por **banner** (nombre de servicio + versión), así que
es una señal de inteligencia para **confirmar la versión exacta**, no un
hallazgo probado. Los identificadores CVE y la marca KEV son públicos; las
descripciones son propias y breves. No se copia texto de terceros.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "FECHA_CORTE", "CATALOGO", "correlacionar_texto",
    "correlacionar_encargo", "severidad_de",
]

# Fecha de corte del catálogo local (se actualiza a mano al añadir CVEs).
FECHA_CORTE = "2025-01"

_ORDEN_SEV = {"critica": 4, "alta": 3, "media": 2, "baja": 1,
              "informativa": 0}


def severidad_de(cvss: float) -> str:
    """Severidad en español a partir de la base CVSS v3.1."""
    if cvss >= 9.0:
        return "critica"
    if cvss >= 7.0:
        return "alta"
    if cvss >= 4.0:
        return "media"
    if cvss > 0.0:
        return "baja"
    return "informativa"


# Catálogo curado. Cada entrada:
#   id, tokens (TODOS deben aparecer en "servicio version", en minúsculas),
#   cvss, kev (en el catálogo CISA KEV), cwe, desc (breve, propia).
# Los tokens incluyen una versión concreta siempre que es posible, para
# reducir falsos positivos; las entradas por protocolo/servicio (sin versión)
# se marcan en la descripción como "confirmar".
_DATOS: tuple[dict, ...] = (
    {"id": "CVE-2021-41773", "tokens": ("apache", "2.4.49"),
     "cvss": 9.8, "kev": True, "cwe": "CWE-22",
     "desc": "Apache HTTP Server 2.4.49: path traversal y, con mod_cgi, "
             "ejecución remota."},
    {"id": "CVE-2021-42013", "tokens": ("apache", "2.4.50"),
     "cvss": 9.8, "kev": True, "cwe": "CWE-22",
     "desc": "Apache HTTP Server 2.4.50: corrección incompleta de "
             "CVE-2021-41773; path traversal/RCE."},
    {"id": "CVE-2017-7679", "tokens": ("apache", "2.2.3"),
     "cvss": 7.5, "kev": False, "cwe": "CWE-125",
     "desc": "Apache httpd 2.2.x: mod_mime lee fuera de límites "
             "(confirmar versión exacta)."},
    {"id": "CVE-2011-2523", "tokens": ("vsftpd", "2.3.4"),
     "cvss": 9.8, "kev": False, "cwe": "CWE-78",
     "desc": "vsftpd 2.3.4: puerta trasera que abre una shell en el "
             "puerto 6200."},
    {"id": "CVE-2015-3306", "tokens": ("proftpd", "1.3.5"),
     "cvss": 10.0, "kev": False, "cwe": "CWE-22",
     "desc": "ProFTPD 1.3.5: mod_copy permite copiar archivos sin "
             "autenticación (RCE)."},
    {"id": "CVE-2010-2075", "tokens": ("unrealircd", "3.2.8.1"),
     "cvss": 10.0, "kev": False, "cwe": "CWE-78",
     "desc": "UnrealIRCd 3.2.8.1: puerta trasera introducida en el "
             "paquete de distribución."},
    {"id": "CVE-2007-2447", "tokens": ("samba", "3.0"),
     "cvss": 9.8, "kev": False, "cwe": "CWE-78",
     "desc": "Samba 3.0.x (hasta 3.0.25rc3): «username map script» "
             "permite ejecución remota (confirmar versión)."},
    {"id": "CVE-2014-0160", "tokens": ("openssl", "1.0.1"),
     "cvss": 7.5, "kev": False, "cwe": "CWE-125",
     "desc": "Heartbleed: OpenSSL 1.0.1 a 1.0.1f filtra memoria del "
             "proceso (confirmar que no es 1.0.1g+)."},
    {"id": "CVE-2014-3566", "tokens": ("sslv3",),
     "cvss": 3.4, "kev": False, "cwe": "CWE-327",
     "desc": "POODLE: SSLv3 habilitado permite descifrar tráfico; "
             "deshabilitar SSLv3."},
    {"id": "CVE-2012-1823", "tokens": ("php", "5.4"),
     "cvss": 9.8, "kev": True, "cwe": "CWE-78",
     "desc": "php-cgi (5.3.x<5.3.12, 5.4.x<5.4.2): inyección por query "
             "string (RCE); confirmar versión."},
    {"id": "CVE-2019-15107", "tokens": ("webmin", "1.9"),
     "cvss": 9.8, "kev": True, "cwe": "CWE-78",
     "desc": "Webmin 1.882–1.920: ejecución remota en password_change.cgi "
             "(confirmar versión)."},
    {"id": "CVE-2014-3120", "tokens": ("elasticsearch", "1.1"),
     "cvss": 9.8, "kev": False, "cwe": "CWE-94",
     "desc": "Elasticsearch 1.1.x: scripts dinámicos permiten ejecución "
             "remota por defecto."},
    {"id": "CVE-2024-3094", "tokens": ("xz", "5.6"),
     "cvss": 10.0, "kev": False, "cwe": "CWE-506",
     "desc": "xz/liblzma 5.6.0 y 5.6.1: puerta trasera en el paquete que "
             "compromete la autenticación por SSH."},
    {"id": "CVE-2023-38408", "tokens": ("openssh", "9.1"),
     "cvss": 9.8, "kev": False, "cwe": "CWE-426",
     "desc": "OpenSSH <9.3p2 con ssh-agent reenviado: ejecución remota "
             "por carga de bibliotecas (confirmar versión)."},
    # Entradas por servicio/protocolo (sin versión en el banner): heurística.
    {"id": "CVE-2017-0144", "tokens": ("microsoft-ds",),
     "cvss": 8.1, "kev": True, "cwe": "CWE-20",
     "desc": "EternalBlue: SMBv1 (puerto 445) vulnerable a ejecución "
             "remota; confirmar parche MS17-010."},
    {"id": "CVE-2019-0708", "tokens": ("ms-wbt-server",),
     "cvss": 9.8, "kev": True, "cwe": "CWE-416",
     "desc": "BlueKeep: RDP (3389) sin autenticar permite ejecución "
             "remota; confirmar parche."},
    {"id": "CVE-2015-1635", "tokens": ("microsoft-iis", "7.5"),
     "cvss": 9.8, "kev": False, "cwe": "CWE-119",
     "desc": "HTTP.sys (IIS): rango HTTP malicioso causa RCE/DoS "
             "(MS15-034); confirmar parche."},
    {"id": "CVE-2021-44228", "tokens": ("log4j",),
     "cvss": 10.0, "kev": True, "cwe": "CWE-502",
     "desc": "Log4Shell: Apache Log4j 2.0-beta9 a 2.14.1 ejecuta JNDI "
             "desde entradas registradas; confirmar versión."},
)

CATALOGO = _DATOS


def correlacionar_texto(texto: str) -> list[dict]:
    """Devuelve las CVEs cuyo conjunto de tokens aparece en el banner.

    ``texto`` es ``"<servicio> <version>"`` del banner. La coincidencia es
    por subcadena de todos los tokens (en minúsculas).
    """
    t = (texto or "").lower()
    if not t.strip():
        return []
    hits = []
    for e in _DATOS:
        if all(tok in t for tok in e["tokens"]):
            hits.append({
                "id": e["id"], "cvss": e["cvss"], "kev": e["kev"],
                "cwe": e["cwe"], "desc": e["desc"],
                "severidad": severidad_de(e["cvss"]),
            })
    return hits


def correlacionar_encargo(estado: Any, encargo_id: int) -> dict:
    """Cruza los servicios detectados del encargo con el catálogo.

    Recorre ``objetivos[].servicios`` (banners de nmap) y devuelve las
    coincidencias por host/puerto, un total y cuántas están en KEV. No crea
    hallazgos: es una capa de inteligencia para confirmar versiones.
    """
    coincidencias: list[dict] = []
    for obj in estado.listar_objetivos(encargo_id):
        for puerto, serv in (obj.servicios or {}).items():
            if not isinstance(serv, dict):
                continue
            nombre = serv.get("servicio", "") or ""
            version = serv.get("version", "") or ""
            texto = f"{nombre} {version}".strip()
            for hit in correlacionar_texto(texto):
                coincidencias.append({
                    "host": obj.valor, "puerto": puerto,
                    "servicio": nombre, "version": version,
                    **hit,
                })
    coincidencias.sort(
        key=lambda c: (not c["kev"],
                       -_ORDEN_SEV.get(c["severidad"], 0), c["id"]))
    return {
        "encargo_id": encargo_id,
        "total": len(coincidencias),
        "kev": sum(1 for c in coincidencias if c["kev"]),
        "coincidencias": coincidencias,
        "fecha_corte": FECHA_CORTE,
    }
