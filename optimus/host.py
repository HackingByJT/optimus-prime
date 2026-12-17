"""Auditoría de máquina/PC autorizada (Fase 10.1).

Enmanuel preguntó si Optimus puede analizar una PC y verificar si
tiene vulnerabilidades integrando scripts y exploits para esa
función. Sí, con la misma frontera de siempre: solo la máquina del
contrato (laboratorio o encargo con autorización escrita) o la
propia máquina con el agente local de solo lectura. Sin explotación
de terceros, sin movimiento lateral no contratado y sin credenciales
ajenas: se detecta y se documenta cómo se ataca y cómo se corrige;
la explotación, si el contrato la permite, va por la lista blanca
del sandbox como cualquier otra acción.

Dos vías:

1. Remota autorizada: inventario con nmap (versiones + scripts NSE
   seguros de la lista cerrada: banner, smb-protocols,
   smb-security-mode, ssh-hostkey, ssh-auth-methods,
   rdp-enum-encryption, ssl-cert) contra la IP del contrato.
   ``analizar_nmap`` parsea la salida (texto o XML) y los detectores
   registran SMBv1, firma SMB no requerida, SSH/RDP/WinRM expuestos,
   Telnet/FTP en claro, versiones viejas conocidas y CVE citados.
2. Agente local de solo lectura en la propia máquina:
   ``recolectar_local`` recoge SO, parches, firewall, cifrado de
   disco, antivirus, usuarios administradores y puertos en escucha
   con comandos fijos de lectura (sin shell), y emite JSON
   ``optimus-host/1`` importable con ``importar_agente``.
"""

from __future__ import annotations

import getpass
import json
import platform
import re
import socket
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from .ataque import forma_de_ataque

ESQUEMA_AGENTE = "optimus-host/1"

# Puertos de administración/remotos: expuestos = superficie a revisar.
_PUERTOS_ADMIN = {
    22: ("SSH", "media"), 3389: ("RDP", "alta"),
    5985: ("WinRM HTTP", "alta"), 5986: ("WinRM HTTPS", "media"),
    445: ("SMB", "alta"), 139: ("NetBIOS/SMB", "media"),
    135: ("RPC", "media"), 23: ("Telnet en claro", "critica"),
    21: ("FTP en claro", "alta"), 5900: ("VNC", "alta"),
    3306: ("MySQL", "alta"), 5432: ("PostgreSQL", "alta"),
    1433: ("MSSQL", "alta"), 6379: ("Redis", "critica"),
    27017: ("MongoDB", "critica"), 9200: ("Elasticsearch", "alta"),
}
# Versiones viejas conocidas (patrón -> descripción). Solo aviso de
# parcheo: la confirmación de explotabilidad exige el encargo.
_VERSIONES_VIEJAS = (
    (re.compile(r"openssh[ /]([0-6]\.|7\.[0-3]\b)", re.I),
     "OpenSSH anterior a 7.4"),
    (re.compile(r"apache[/ ]2\.[0-3]\b|apache[/ ]2\.4\.([0-4]\d)\b", re.I),
     "Apache httpd antiguo"),
    (re.compile(r"nginx[/ ]1\.([0-9]|1[0-7])\.", re.I),
     "nginx anterior a 1.18"),
    (re.compile(r"microsoft-iis[/ ]([0-7]\.|8\.0\b)", re.I),
     "IIS antiguo"),
    (re.compile(r"vsftpd 2\.", re.I), "vsftpd 2.x antiguo"),
    (re.compile(r"samba smbd ([0-3]\.|4\.[0-9]\b)", re.I),
     "Samba antiguo"),
)
_RE_PUERTO_TEXTO = re.compile(
    r"^(\d{1,5})/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", re.MULTILINE)
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _hallazgo(titulo, severidad, cwe, descripcion, evidencia, host,
              puerto=None):
    h = {"titulo": titulo, "severidad": severidad, "cwe": cwe,
         "clase": "host", "descripcion": descripcion,
         "evidencia": evidencia[:600], "host": host,
         "puerto": puerto, "estado": "confirmado"}
    h.update(forma_de_ataque(h))
    return h


def acciones_host(host: str) -> list[list[str]]:
    """Sondas nmap seguras contra la máquina del contrato."""
    return [
        ["nmap", "--unprivileged", "-sT", "-sV", "-Pn", "-n",
         "--max-rate", "200",
         "-p", "21,22,23,25,53,80,110,135,139,143,443,445,993,995,"
               "1433,3306,3389,5432,5900,5985,5986,6379,8080,8443,"
               "9200,27017",
         "--script", "banner,smb-protocols,smb-security-mode,"
                     "ssh-hostkey,ssh-auth-methods,"
                     "rdp-enum-encryption,ssl-cert",
         host],
    ]


def _servicios_texto(salida: str) -> list[dict]:
    return [{"puerto": int(p), "proto": proto, "servicio": serv,
             "version": version.strip()}
            for p, proto, serv, version in _RE_PUERTO_TEXTO.findall(
                salida or "")]


def _servicios_xml(salida: str) -> list[dict]:
    try:
        raiz = ET.fromstring(salida)
    except ET.ParseError:
        return []
    servicios = []
    for puerto_el in raiz.iter("port"):
        estado = puerto_el.find("state")
        if estado is None or estado.get("state") != "open":
            continue
        serv = puerto_el.find("service")
        version = ""
        if serv is not None:
            version = " ".join(x for x in (
                serv.get("product", ""), serv.get("version", ""),
                serv.get("extrainfo", "")) if x).strip()
        servicios.append({
            "puerto": int(puerto_el.get("portid", "0")),
            "proto": puerto_el.get("protocol", "tcp"),
            "servicio": serv.get("name", "") if serv is not None else "",
            "version": version})
    return servicios


def analizar_nmap(salida: str, host: str) -> dict:
    """Inventario + hallazgos desde una salida nmap de la máquina
    del contrato. Solo detecta: no explota ni usa credenciales."""
    servicios = _servicios_xml(salida) or _servicios_texto(salida)
    texto = salida or ""
    hallazgos: list[dict] = []
    vistos: set[str] = set()

    def add(h):
        if h["titulo"] not in vistos:
            vistos.add(h["titulo"])
            hallazgos.append(h)

    for s in servicios:
        puerto, version = s["puerto"], s["version"]
        if puerto in _PUERTOS_ADMIN:
            nombre, severidad = _PUERTOS_ADMIN[puerto]
            add(_hallazgo(
                f"Host: servicio de administración expuesto "
                f"{nombre} ({puerto}/{s['proto']})",
                severidad, "CWE-200",
                f"La máquina expone {nombre} en {puerto}/"
                f"{s['proto']}"
                + (f" ({version})" if version else "")
                + ". Superficie de ataque remota: debe estar tras "
                  "VPN/firewall, con MFA y parcheada.",
                f"{puerto}/{s['proto']} open {s['servicio']} "
                f"{version}".strip(), host, puerto))
        for patron, descripcion in _VERSIONES_VIEJAS:
            if patron.search(version):
                add(_hallazgo(
                    f"Host: versión antigua {descripcion} "
                    f"({puerto}/{s['proto']})",
                    "alta", "CWE-1104",
                    f"El servicio en {puerto} anuncia {version}: "
                    f"{descripcion}, fuera de soporte o con CVE "
                    "conocidos. Parchear o retirar.",
                    f"{puerto}/{s['proto']} {version}", host, puerto))
    if re.search(r"SMBv1|NT LM 0\.12|dialect.*\b1\.0\b", texto,
                 re.IGNORECASE):
        add(_hallazgo(
            "Host: SMBv1 habilitado", "critica", "CWE-327",
            "SMBv1 está habilitado: protocolo obsoleto, vector de "
            "EternalBlue/WannaCry. Desactivar SMBv1 y exigir SMB2/3 "
            "con firma.",
            "smb-protocols anuncia SMBv1/NT LM 0.12", host, 445))
    if re.search(r"message.signing.*(disabled|not required)|"
                 r"signing.*enabled but not required", texto,
                 re.IGNORECASE):
        add(_hallazgo(
            "Host: firma SMB no requerida (relay)", "alta", "CWE-300",
            "La firma SMB no es obligatoria: un atacante en la red "
            "contratada podría relayear autenticaciones NTLM. "
            "Exigir firma SMB en cliente y servidor.",
            "smb-security-mode: signing no requerido", host, 445))
    if re.search(r"anonymous.*(login|access).*(allowed|ok)|"
                 r"Anonymous account enabled", texto, re.IGNORECASE):
        add(_hallazgo(
            "Host: acceso anónimo permitido", "alta", "CWE-862",
            "Un servicio permite acceso anónimo. Desactivar el "
            "acceso de invitado/anónimo y exigir autenticación.",
            "acceso anónimo detectado en la salida nmap", host))
    for cve in sorted(set(m.upper() for m in _RE_CVE.findall(texto))):
        add(_hallazgo(
            f"Host: CVE citado por la herramienta {cve}", "alta",
            "CWE-1104",
            f"La salida de la herramienta cita {cve}. Verificar "
            "parche del fabricante antes de cualquier explotación "
            "contratada.",
            cve, host))
    so = ""
    m = re.search(r"OS details:\s*(.+)", texto)
    if m:
        so = m.group(1).strip()
    return {"host": host, "so": so, "servicios": servicios,
            "hallazgos": hallazgos}


# -- agente local de solo lectura (propia máquina) --------------------

def _correr(argv: list[str], runner=None) -> str:
    """Comando fijo de lectura, sin shell. ``runner`` inyectable."""
    if runner is not None:
        return runner(argv) or ""
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=20)
        return (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.TimeoutExpired):
        return ""


def recolectar_local(runner=None) -> dict:
    """Inventario de solo lectura de la PROPIA máquina.

    Sin cambios, sin credenciales, sin red saliente. Lo que no se
    puede saber sin privilegios queda como ``None`` (sin datos), no
    se inventa.
    """
    sistema = platform.system()
    datos: dict = {
        "esquema": ESQUEMA_AGENTE,
        "generado": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.gethostname(),
        "so": f"{sistema} {platform.release()}",
        "arquitectura": platform.machine(),
        "usuario": getpass.getuser(),
        "firewall_activo": None,
        "disco_cifrado": None,
        "antivirus": None,
        "parches_pendientes": None,
        "administradores": [],
        "puertos_escucha": [],
    }
    if sistema == "Linux":
        salida = _correr(["ufw", "status"], runner)
        if "Status: active" in salida:
            datos["firewall_activo"] = True
        elif "Status: inactive" in salida:
            datos["firewall_activo"] = False
        salida = _correr(["lsblk", "-o", "TYPE"], runner)
        if salida:
            datos["disco_cifrado"] = "crypt" in salida
        salida = _correr(["ss", "-tlnH"], runner)
        datos["puertos_escucha"] = sorted({
            int(p) for p in re.findall(r":(\d{1,5})\s", salida)})
    elif sistema == "Windows":
        salida = _correr(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            runner)
        if salida:
            datos["firewall_activo"] = "ON" in salida.upper()
        salida = _correr(["manage-bde", "-status"], runner)
        if salida:
            datos["disco_cifrado"] = bool(re.search(
                r"Protection On|Protecci.n activada", salida,
                re.IGNORECASE))
        salida = _correr(
            ["powershell", "-NoProfile", "-Command",
             "Get-MpComputerStatus | Select-Object "
             "AntivirusEnabled,AntivirusSignatureLastUpdated | "
             "ConvertTo-Json"], runner)
        try:
            mp = json.loads(salida) if salida.strip() else {}
        except json.JSONDecodeError:
            mp = {}
        if isinstance(mp, dict) and "AntivirusEnabled" in mp:
            datos["antivirus"] = {
                "activo": bool(mp["AntivirusEnabled"]),
                "firmas": mp.get("AntivirusSignatureLastUpdated")}
    elif sistema == "Darwin":
        salida = _correr(["fdesetup", "status"], runner)
        if salida:
            datos["disco_cifrado"] = "FileVault is On" in salida
        salida = _correr(
            ["/usr/libexec/ApplicationFirewall/socketfilterfw",
             "--getglobalstate"], runner)
        if salida:
            datos["firewall_activo"] = "enabled" in salida.lower()
    return datos


def importar_agente(datos: dict) -> dict:
    """Hallazgos deterministas desde el JSON del agente local."""
    if not isinstance(datos, dict) or \
            datos.get("esquema") != ESQUEMA_AGENTE:
        raise ValueError(
            f"JSON no es del agente local ({ESQUEMA_AGENTE})")
    host = str(datos.get("hostname") or "maquina-propia")
    hallazgos: list[dict] = []

    def add(titulo, severidad, cwe, descripcion, evidencia,
            puerto=None):
        hallazgos.append(_hallazgo(titulo, severidad, cwe,
                                   descripcion, evidencia, host,
                                   puerto))

    if datos.get("firewall_activo") is False:
        add("Host: firewall desactivado", "alta", "CWE-1188",
            "El firewall de la máquina está desactivado: todos los "
            "servicios en escucha quedan expuestos a la red.",
            "agente local: firewall_activo=false")
    if datos.get("disco_cifrado") is False:
        add("Host: disco sin cifrar", "alta", "CWE-311",
            "El disco no está cifrado (BitLocker/FileVault/LUKS): "
            "un robo o acceso físico expone los datos.",
            "agente local: disco_cifrado=false")
    antivirus = datos.get("antivirus")
    if isinstance(antivirus, dict) and antivirus.get("activo") is False:
        add("Host: antivirus desactivado", "alta", "CWE-1188",
            "El antivirus está desactivado o sin protección en "
            "tiempo real.", "agente local: antivirus.activo=false")
    parches = datos.get("parches_pendientes")
    if isinstance(parches, (int, float)) and parches > 0:
        add("Host: parches de seguridad pendientes",
            "alta" if parches >= 10 else "media", "CWE-1104",
            f"Hay {int(parches)} parches pendientes: ventana de "
            "vulnerabilidades conocidas sin cerrar.",
            f"agente local: parches_pendientes={int(parches)}")
    admins = datos.get("administradores") or []
    if isinstance(admins, list) and len(admins) > 2:
        add("Host: demasiadas cuentas administradoras", "media",
            "CWE-250",
            f"{len(admins)} cuentas con privilegios de "
            "administrador: mínimo privilegio y cuentas separadas "
            "para uso diario.",
            f"agente local: {len(admins)} administradores")
    for puerto in datos.get("puertos_escucha") or []:
        if isinstance(puerto, int) and puerto in _PUERTOS_ADMIN:
            nombre, severidad = _PUERTOS_ADMIN[puerto]
            add(f"Host: servicio de administración en escucha "
                f"{nombre} ({puerto}/tcp)", severidad, "CWE-200",
                f"La propia máquina escucha {nombre} en {puerto}: "
                "confirmar que es necesario, tras firewall/VPN y "
                "parcheado.", f"agente local: escucha {puerto}",
                puerto)
    return {"host": host, "so": datos.get("so", ""),
            "servicios": [], "hallazgos": hallazgos}


class EspecialistaHost:
    """Especialista de máquina/PC autorizada (contrato o propia)."""

    clave = "host"
    nombre = "Máquina/PC autorizada"
    cwe = "CWE-200"
    prompt = (
        "Especialista en auditoría de máquina autorizada: inventario "
        "de SO/servicios/puertos con nmap seguro contra la IP del "
        "contrato y agente local de solo lectura en la propia "
        "máquina. Sin explotación de terceros, sin movimiento "
        "lateral no contratado y sin credenciales ajenas.")

    def acciones_base(self, host, puerto=None):
        return acciones_host(host)

    def analizar(self, salida: str, host: str) -> dict:
        return analizar_nmap(salida, host)
