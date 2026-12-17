"""Módulo WiFi de auditoría autorizada (Fase 6.1).

Audita SOLO redes propias/contratadas declaradas en el contrato
(objetivos ``wifi`` con SSID y BSSID): inventario de APs, cifrado
(WEP/WPA/WPA2/WPA3, TKIP), WPS activo, APs gemelos/rogue con el mismo
SSID, clientes asociados si la captura lo permite y contraseña débil
solo contra captura de la red propia con wordlist pequeña.

Sin desautenticación: deauth es DoS y está prohibido siempre
(``aireplay-ng`` y ``reaver`` no están en la lista blanca; ``wash``
solo detecta WPS).

Límite honesto: el VPS Contabo no tiene adaptador WiFi. Este módulo
corre en modo agente local en la PC/servidor de Enmanuel con adaptador
en modo monitor; en el VPS solo valida argv, filtra por contrato y
registra resultados importados.
"""

from __future__ import annotations

import csv
import io
import re

_RE_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def _mac(valor: str) -> str:
    return valor.strip().upper()


def parsear_airodump_csv(texto: str) -> dict:
    """Parsea el CSV de airodump-ng a APs y clientes asociados."""
    aps: list[dict] = []
    clientes: list[dict] = []
    seccion = None
    for fila in csv.reader(io.StringIO(texto)):
        celdas = [c.strip() for c in fila]
        if not any(celdas):
            continue
        if celdas[0] == "BSSID":
            seccion = "aps"
            continue
        if celdas[0] == "Station MAC":
            seccion = "clientes"
            continue
        if seccion == "aps" and len(celdas) >= 14 \
                and _RE_MAC.match(celdas[0]):
            aps.append({
                "bssid": _mac(celdas[0]),
                "canal": celdas[3],
                "velocidad": celdas[4],
                "privacidad": celdas[5],
                "cifrado": celdas[6],
                "autenticacion": celdas[7],
                "potencia": celdas[8],
                "beacons": celdas[9],
                "essid": celdas[13],
            })
        elif seccion == "clientes" and len(celdas) >= 6 \
                and _RE_MAC.match(celdas[0]):
            clientes.append({
                "mac": _mac(celdas[0]),
                "potencia": celdas[3],
                "paquetes": celdas[4],
                "bssid": _mac(celdas[5]) if _RE_MAC.match(celdas[5])
                else celdas[5],
                "essids_buscados": celdas[6] if len(celdas) > 6 else "",
            })
    return {"aps": aps, "clientes": clientes}


def parsear_wash(texto: str) -> list[dict]:
    """Parsea la salida de wash (detección WPS, sin atacar)."""
    salida: list[dict] = []
    for linea in texto.splitlines():
        partes = linea.split()
        if len(partes) >= 6 and _RE_MAC.match(partes[0]):
            salida.append({
                "bssid": _mac(partes[0]),
                "canal": partes[1],
                "rssi": partes[2],
                "version_wps": partes[3],
                "wps_bloqueado": partes[4].lower() in ("yes", "sí", "si"),
                "essid": " ".join(partes[5:]),
            })
    return salida


def parsear_aircrack(texto: str) -> dict:
    """Extrae si aircrack-ng encontró la clave en la captura propia."""
    coincidencia = re.search(r"KEY FOUND!\s*\[\s*(.*?)\s*\]", texto)
    if coincidencia:
        return {"encontrada": True, "clave": coincidencia.group(1)}
    return {"encontrada": False, "clave": None}


def _severidad_cifrado(ap: dict) -> tuple[str, str] | None:
    privacidad = ap["privacidad"].upper()
    cifrado = ap["cifrado"].upper()
    if "WEP" in privacidad:
        return ("critica",
                "WEP se rompe en minutos con captura pasiva.")
    if privacidad in ("OPN", "OPEN", ""):
        return ("alta", "Red abierta sin cifrado.")
    if "WPA3" in privacidad:
        return None
    if "TKIP" in cifrado:
        return ("alta",
                "TKIP es obsoleto y vulnerable; migrar a AES/CCMP o WPA3.")
    if privacidad == "WPA" or privacidad.startswith("WPA "):
        return ("alta", "WPA original obsoleto; migrar a WPA2/WPA3.")
    if "WPA2" in privacidad:
        return ("baja",
                "WPA2 correcto si la contraseña es fuerte y WPS está "
                "apagado; preferir WPA3 o modo transición.")
    return ("media", f"Cifrado no reconocido: {ap['privacidad']}")


def analizar_wifi(inventario: dict, objetivos_wifi: list,
                   wps: list[dict] | None = None) -> dict:
    """Analiza el inventario filtrando SOLO las redes del contrato.

    ``objetivos_wifi``: objetivos del contrato tipo wifi (con .valor
    SSID y .bssid) o dicts equivalentes. Los APs ajenos no se auditan:
    solo se cuentan, salvo el gemelo/rogue con el mismo SSID que una
    red del contrato, que sí es hallazgo de la red propia.
    """
    ssids = {}
    bssids = set()
    for objetivo in objetivos_wifi:
        if isinstance(objetivo, dict):
            ssid, bssid = objetivo.get("valor"), objetivo.get("bssid")
        else:
            ssid, bssid = objetivo.valor, objetivo.bssid
        if ssid:
            ssids[ssid] = _mac(bssid) if bssid else None
        if bssid:
            bssids.add(_mac(bssid))
    hallazgos: list[dict] = []
    propios: list[dict] = []
    ajenos = 0
    for ap in inventario.get("aps", []):
        es_propio = ap["bssid"] in bssids or (
            ap["essid"] in ssids and ssids[ap["essid"]] in (None, ap["bssid"]))
        if ap["essid"] in ssids and not es_propio:
            hallazgos.append({
                "titulo": f"AP gemelo/rogue con SSID «{ap['essid']}» "
                          f"({ap['bssid']})",
                "severidad": "alta", "cwe": "CWE-290",
                "host": ap["bssid"],
                "descripcion": "Otro AP anuncia el mismo SSID que la "
                               "red del contrato con un BSSID distinto: "
                               "posible evil twin o AP no inventariado.",
                "evidencia": f"BSSID {ap['bssid']} canal {ap['canal']} "
                             f"{ap['privacidad']}/{ap['cifrado']}",
            })
            continue
        if not es_propio:
            ajenos += 1
            continue
        propios.append(ap)
        veredicto = _severidad_cifrado(ap)
        if veredicto:
            severidad, detalle = veredicto
            hallazgos.append({
                "titulo": f"Cifrado WiFi {ap['privacidad']}/{ap['cifrado']} "
                          f"en «{ap['essid']}»",
                "severidad": severidad, "cwe": "CWE-327",
                "host": ap["bssid"],
                "descripcion": detalle,
                "evidencia": f"BSSID {ap['bssid']} canal {ap['canal']} "
                             f"auth {ap['autenticacion']}",
            })
    for registro in wps or []:
        if registro["bssid"] in bssids or registro["essid"] in ssids:
            hallazgos.append({
                "titulo": f"WPS activo en «{registro['essid']}» "
                          f"({registro['bssid']})",
                "severidad": "media" if registro["wps_bloqueado"]
                else "alta",
                "cwe": "CWE-1390", "host": registro["bssid"],
                "descripcion": "WPS por PIN es atacable por fuerza "
                               "bruta en línea si no está bloqueado; "
                               "wash solo lo detectó, no se atacó.",
                "evidencia": f"WPS {registro['version_wps']} bloqueado="
                             f"{registro['wps_bloqueado']}",
            })
    clientes_propios = [
        c for c in inventario.get("clientes", [])
        if c["bssid"] in bssids
        or any(ap["bssid"] == c["bssid"] for ap in propios)]
    return {
        "aps_propios": propios,
        "aps_ajenos_no_auditados": ajenos,
        "clientes_asociados": clientes_propios,
        "hallazgos": hallazgos,
    }


class EspecialistaWiFi:
    """Especialista WiFi: acciones base y análisis, solo red del contrato."""

    clave = "wifi"
    nombre = "WiFi autorizado"
    cwe = "CWE-327"
    prompt = (
        "Especialista WiFi autorizado: solo la red propia/contratada "
        "declarada en el contrato (SSID/BSSID). Inventario, cifrado, "
        "WPS con wash (detección), APs gemelos y contraseña débil solo "
        "contra captura propia con wordlist pequeña. Sin "
        "desautenticación ni DoS, nunca.")

    def acciones_base(self, ssid: str, bssid: str | None = None,
                      interfaz: str = "wlan0mon",
                      canal: int | None = None) -> list[list[str]]:
        acciones: list[list[str]] = [
            ["iw", "dev", interfaz, "info"],
            ["wash", "-i", interfaz, "-s", "30"],
        ]
        airodump = ["airodump-ng"]
        if bssid:
            airodump += ["--bssid", bssid.upper()]
        airodump += ["--essid", ssid]
        if canal:
            airodump += ["-c", str(canal)]
        airodump += ["--write", "/tmp/optimus-wifi",
                     "--output-format", "csv", "--write-interval", "5",
                     interfaz]
        acciones.append(airodump)
        if bssid:
            acciones.append([
                "aircrack-ng", "-w", "/usr/share/optimus/claves.txt",
                "-b", bssid.upper(), "-e", ssid, "-q",
                "/tmp/optimus-wifi-01.cap"])
        return acciones

    def analizar(self, texto_csv: str, objetivos_wifi: list,
                 texto_wash: str = "") -> dict:
        return analizar_wifi(
            parsear_airodump_csv(texto_csv), objetivos_wifi,
            wps=parsear_wash(texto_wash) if texto_wash else None)
