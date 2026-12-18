"""Agente local WiFi/LAN (Fase 15).

Corre en la PC del operador DENTRO de la red autorizada (el VPS no ve
la LAN ni tiene WiFi). Solo toca lo que el contrato declara:
objetivos ``cidr``/``ip`` para LAN y ``wifi`` (SSID/BSSID) para radio.
Escaneo WiFi pasivo (netsh en Windows, nmcli en Linux): sin
desautenticación, sin DoS, sin inyección. Exporta JSON
``optimus-agente-local/1`` importable al panel/informe con
``optimus agente importar``.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .contrato import ContratoAlcance
from .wifi import analizar_wifi

ESQUEMA = "optimus-agente-local/1"
MAX_HOSTS = 256
PUERTOS_DEFECTO = (22, 53, 80, 135, 139, 443, 445, 3389, 5900, 8080, 8443)
RIESGO_PUERTO = {
    21: ("media", "FTP en claro"), 23: ("alta", "Telnet en claro"),
    135: ("media", "RPC expuesto"), 139: ("media", "NetBIOS expuesto"),
    445: ("media", "SMB expuesto"), 3389: ("media", "RDP expuesto"),
    5900: ("alta", "VNC expuesto"), 6379: ("alta", "Redis expuesto"),
    27017: ("alta", "MongoDB expuesto"),
}
_RE_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


class ErrorAgenteLocal(ValueError):
    pass


def _validar(contrato: ContratoAlcance) -> None:
    if not contrato.vigente():
        raise ErrorAgenteLocal("contrato fuera de ventana")
    if not contrato.permite_accion("reconocimiento"):
        raise ErrorAgenteLocal("el contrato no permite reconocimiento")
    if contrato.permite_accion("dos") or contrato.permite_accion(
            "desautenticacion"):
        raise ErrorAgenteLocal(
            "el agente local nunca hace DoS/desautenticación")


def hosts_del_contrato(contrato: ContratoAlcance) -> list[str]:
    hosts: list[str] = []
    for obj in contrato.objetivos:
        if obj.tipo == "ip":
            hosts.append(obj.valor)
        elif obj.tipo == "cidr":
            red = ipaddress.ip_network(obj.valor, strict=False)
            if red.num_addresses > MAX_HOSTS:
                raise ErrorAgenteLocal(
                    f"CIDR {obj.valor} supera {MAX_HOSTS} hosts; "
                    "acota el contrato")
            hosts += [str(ip) for ip in red.hosts()]
    return sorted(set(hosts), key=lambda h: ipaddress.ip_address(h))


def puertos_del_contrato(contrato: ContratoAlcance) -> tuple[int, ...]:
    puertos = sorted({p for o in contrato.objetivos
                      if o.tipo in ("ip", "cidr") for p in o.puertos})
    return tuple(puertos) or PUERTOS_DEFECTO


def _puerto_abierto(host: str, puerto: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, puerto), timeout=timeout):
            return True
    except OSError:
        return False


def descubrir_lan(contrato: ContratoAlcance, *, timeout: float = 0.6,
                  conector=_puerto_abierto) -> list[dict]:
    """TCP connect acotado al CIDR/IP del contrato y a su ritmo."""
    hosts, puertos = hosts_del_contrato(contrato), \
        puertos_del_contrato(contrato)
    pausa = 1.0 / max(1, contrato.max_peticiones_por_segundo)
    encontrados: dict[str, list[int]] = {}
    trabajos = [(h, p) for h in hosts for p in puertos]
    with ThreadPoolExecutor(max_workers=16) as pool:
        futuros = []
        for host, puerto in trabajos:
            futuros.append((host, puerto, pool.submit(
                conector, host, puerto, timeout)))
            time.sleep(min(pausa, 0.05))
        for host, puerto, futuro in futuros:
            if futuro.result():
                encontrados.setdefault(host, []).append(puerto)
    salida = []
    for host in sorted(encontrados, key=ipaddress.ip_address):
        try:
            nombre = socket.gethostbyaddr(host)[0]
        except OSError:
            nombre = ""
        salida.append({"ip": host, "nombre": nombre,
                       "puertos_abiertos": sorted(encontrados[host])})
    return salida


def parsear_netsh(texto: str) -> list[dict]:
    """netsh wlan show networks mode=bssid (Windows, pasivo)."""
    aps, ssid, actual = [], "", None
    for linea in texto.splitlines():
        m = re.match(r"\s*SSID\s+\d+\s*:\s*(.*)", linea)
        if m:
            ssid = m.group(1).strip()
            continue
        m = re.match(r"\s*BSSID\s+\d+\s*:\s*(\S+)", linea)
        if m:
            actual = {"essid": ssid, "bssid": m.group(1).upper()
                      .replace("-", ":"), "canal": "", "privacidad": "",
                      "cifrado": "", "autenticacion": "", "potencia": ""}
            aps.append(actual)
            continue
        if actual is None:
            continue
        for clave, campo in (("Channel", "canal"), ("Canal", "canal"),
                             ("Signal", "potencia"), ("Señal", "potencia"),
                             ("Authentication", "autenticacion"),
                             ("Autenticación", "autenticacion"),
                             ("Encryption", "cifrado"),
                             ("Cifrado", "cifrado")):
            if re.match(rf"\s*{clave}\s*:", linea):
                actual[campo] = linea.split(":", 1)[1].strip()
        if actual["autenticacion"]:
            actual["privacidad"] = actual["autenticacion"]
    return aps


def parsear_nmcli(texto: str) -> list[dict]:
    """nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi list."""
    aps = []
    for linea in texto.splitlines():
        partes = re.split(r"(?<!\\):", linea)
        if len(partes) < 5:
            continue
        ssid, bssid, canal, senal, seguridad = (
            p.replace("\\:", ":") for p in partes[:5])
        if not _RE_MAC.fullmatch(bssid.strip()):
            continue
        aps.append({"essid": ssid, "bssid": bssid.upper(), "canal": canal,
                    "privacidad": seguridad or "OPN",
                    "cifrado": seguridad, "autenticacion": seguridad,
                    "potencia": senal})
    return aps


def escanear_wifi(sistema: str | None = None, ejecutar=None) -> list[dict]:
    sistema = sistema or platform.system()
    ejecutar = ejecutar or (lambda argv: subprocess.run(
        argv, capture_output=True, text=True, timeout=60).stdout)
    if sistema == "Windows":
        return parsear_netsh(ejecutar(
            ["netsh", "wlan", "show", "networks", "mode=bssid"]))
    return parsear_nmcli(ejecutar(
        ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY",
         "dev", "wifi", "list", "--rescan", "yes"]))


def recolectar(contrato: ContratoAlcance, *, lan=True, wifi=True,
               conector=_puerto_abierto, ejecutar=None,
               sistema=None) -> dict:
    _validar(contrato)
    hosts = descubrir_lan(contrato, conector=conector) if lan else []
    hallazgos = []
    for host in hosts:
        for puerto in host["puertos_abiertos"]:
            if puerto in RIESGO_PUERTO:
                severidad, nombre = RIESGO_PUERTO[puerto]
                hallazgos.append({
                    "titulo": f"{nombre} en {host['ip']}:{puerto}",
                    "severidad": severidad, "cwe": "CWE-200",
                    "host": host["ip"], "puerto": puerto,
                    "descripcion": "Servicio sensible alcanzable desde "
                                   "la LAN autorizada; restringir por "
                                   "segmento/firewall o apagarlo.",
                    "evidencia": f"TCP {host['ip']}:{puerto} abierto "
                                 "(agente local)"})
    aps_propios, ajenos = [], 0
    if wifi and any(o.tipo == "wifi" for o in contrato.objetivos):
        inventario = {"aps": escanear_wifi(sistema, ejecutar),
                      "clientes": []}
        analisis = analizar_wifi(
            inventario, [o for o in contrato.objetivos if o.tipo == "wifi"])
        aps_propios = analisis["aps_propios"]
        ajenos = analisis["aps_ajenos_no_auditados"]
        hallazgos += analisis["hallazgos"]
    return {
        "esquema": ESQUEMA, "contrato": contrato.nombre,
        "generado": datetime.now(timezone.utc).isoformat(),
        "sistema": sistema or platform.system(),
        "hosts": hosts, "aps_propios": aps_propios,
        "aps_ajenos_no_auditados": ajenos, "hallazgos": hallazgos,
        "resumen": {"hosts": len(hosts), "aps_propios": len(aps_propios),
                    "hallazgos": len(hallazgos)},
    }


def importar(datos: object, contrato: ContratoAlcance | None = None) -> dict:
    if not isinstance(datos, dict) or datos.get("esquema") != ESQUEMA:
        raise ErrorAgenteLocal(f"esquema no válido; se espera {ESQUEMA}")
    hallazgos = datos.get("hallazgos")
    if not isinstance(hallazgos, list):
        raise ErrorAgenteLocal("hallazgos: lista obligatoria")
    if contrato is not None:
        _validar(contrato)
        hallazgos = [h for h in hallazgos if isinstance(h, dict)
                     and contrato.permite_objetivo(
                         str(h.get("host", "")), h.get("puerto"))]
    return {**datos, "hallazgos": hallazgos}


def registrar(estado, encargo_id: int, datos: dict) -> dict:
    """Registra hallazgos del agente en el encargo (sin duplicar)."""
    estado.obtener_encargo(encargo_id)
    existentes = {(h.titulo, h.host, h.puerto)
                  for h in estado.listar_hallazgos(encargo_id)}
    registrados = 0
    for h in datos.get("hallazgos", []):
        clave = (h["titulo"], h.get("host"), h.get("puerto"))
        if clave in existentes:
            continue
        estado.registrar_hallazgo(
            encargo_id, h["titulo"], h["severidad"],
            descripcion=h.get("descripcion", ""),
            evidencia=h.get("evidencia", ""), cwe=h.get("cwe"),
            host=h.get("host"), puerto=h.get("puerto"))
        registrados += 1
    return {"hallazgos_registrados": registrados}
