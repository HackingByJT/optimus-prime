"""Red interna y Active Directory autorizados (Fase 12).

Alcance: laboratorio propio o red interna contratada con autorización
escrita. Optimus inventaria solo los rangos/objetivos del contrato,
detecta configuraciones peligrosas y analiza datos importados
(BloodHound/SharpHound JSON, LDIF de ldapsearch y salidas nmap) para
dibujar el grafo AD y las rutas hacia Domain Admins.

Frontera dura de esta fase: detección, validación segura y rutas. No
hay relay NTLM, coerción, DCSync, abuso de delegación ni explotación
destructiva automática; tampoco se solicitan ni guardan hashes
Kerberos completos. Las credenciales de una cuenta de auditoría, si
el contrato las autoriza, viven solo en memoria/entorno o en un
secreto montado del sandbox (``/run/optimus-secrets/...``), nunca en argv,
evidencia, informes ni SQLite.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

from .ataque import forma_de_ataque
from .defensa import paquete_defensa

ESQUEMA_RED_AD = "optimus-red-ad/1"
MAX_HOSTS_DEFECTO = 256
MAX_HOSTS_ABSOLUTO = 1024
MAX_ENTRADAS_IMPORTADAS = 20000
MAX_RUTAS_DA = 25

# Servicios que identifican superficie de red interna / AD.
PUERTOS_AD = {
    53: "DNS", 88: "Kerberos", 135: "RPC", 139: "NetBIOS/SMB",
    389: "LDAP", 445: "SMB", 464: "Kerberos kpasswd",
    636: "LDAPS", 3268: "Global Catalog LDAP",
    3269: "Global Catalog LDAPS", 3389: "RDP",
    5985: "WinRM HTTP", 5986: "WinRM HTTPS",
}
SCRIPTS_NMAP_RED = ("banner", "smb-protocols", "smb-security-mode",
                    "ldap-rootdse", "rdp-enum-encryption", "ssl-cert")
SECRETO_LDAP = "/run/optimus-secrets/optimus-ldap-password"
SECRETO_SMB = "/run/optimus-secrets/optimus-smb-credentials"

_GRUPOS_PRIVILEGIADOS = (
    "domain admins", "enterprise admins", "schema admins",
    "administrators", "account operators", "backup operators",
    "server operators", "print operators", "dnsadmins",
    "group policy creator owners", "key admins",
    "enterprise key admins", "domain controllers",
)
_DERECHOS_PELIGROSOS = {
    "genericall", "genericwrite", "writedacl", "writeowner",
    "addmember", "addself", "forcechangepassword", "allextendedrights",
    "getchanges", "getchangesall", "dcsync", "allowedtoact",
    "allowedtodelegate", "addkeycredentiallink", "writespn",
    "owns", "gp-link", "gplink",
}
_RE_HASH_KERBEROS = re.compile(
    r"\$krb5(?:asrep|tgs)\$[^\s\"']+", re.IGNORECASE)
_RE_HASH_NTLM = re.compile(
    r"(?i)\b(?:ntlm|hash|pwdhash|unicodepwd)\b\s*[:=]\s*[0-9a-f]{32}\b")
_RE_SECRETO_TEXTO = re.compile(
    r"(?i)\b(password|passwd|pwd|clave|contrasena|contraseña|secret|token)"
    r"\s*[:=]\s*\S+")
_RE_PUERTO_TEXTO = re.compile(
    r"^(\d{1,5})/(tcp|udp)[ \t]+open[ \t]+(\S+)[ \t]*(.*)$",
    re.MULTILINE)
_RE_REPORTE_NMAP = re.compile(
    r"^Nmap scan report for\s+(?:(\S+)\s+\(([^)]+)\)|(\S+))\s*$",
    re.MULTILINE)


class ErrorRedAD(ValueError):
    """Datos de red/AD no válidos o fuera de los límites seguros."""


def redactar_evidencia(texto: object, limite: int = 700) -> str:
    """Evidencia acotada sin hashes completos ni secretos."""
    limpio = str(texto or "")
    limpio = _RE_HASH_KERBEROS.sub("$krb5…[redactado]", limpio)
    limpio = _RE_HASH_NTLM.sub("hash=[redactado]", limpio)
    limpio = _RE_SECRETO_TEXTO.sub(r"\1=[redactado]", limpio)
    limpio = " ".join(limpio.split())
    return limpio[:limite]


def _hallazgo(titulo, severidad, cwe, descripcion, evidencia,
              host=None, puerto=None, clase="red_ad"):
    h = {"titulo": titulo, "severidad": severidad, "cwe": cwe,
         "clase": clase, "descripcion": descripcion,
         "evidencia": redactar_evidencia(evidencia),
         "host": host, "puerto": puerto, "estado": "confirmado"}
    h.update(forma_de_ataque(h))
    h["defensa"] = paquete_defensa(h)
    return h


def _ordenar_hallazgos(hallazgos: list[dict]) -> list[dict]:
    orden = {"critica": 0, "alta": 1, "media": 2, "baja": 3,
             "informativa": 4}
    vistos, unicos = set(), []
    for h in hallazgos:
        clave = (h["titulo"], h.get("host"), h.get("puerto"))
        if clave not in vistos:
            vistos.add(clave)
            unicos.append(h)
    return sorted(unicos, key=lambda h: (orden.get(h["severidad"], 9),
                                         h["titulo"]))


# -- inventario acotado al contrato ------------------------------------

def expandir_objetivos(contrato, max_hosts: int = MAX_HOSTS_DEFECTO) -> dict:
    """Expande IP/CIDR/dominio del contrato con tope duro de hosts.

    Un CIDR grande nunca se escanea entero por accidente: se corta en
    ``max_hosts`` (máximo absoluto 1024) y el resultado lo declara.
    Los objetivos WiFi no son red interna y se ignoran aquí.
    """
    if not isinstance(max_hosts, int) or isinstance(max_hosts, bool) \
            or not 1 <= max_hosts <= MAX_HOSTS_ABSOLUTO:
        raise ErrorRedAD(
            f"max_hosts entre 1 y {MAX_HOSTS_ABSOLUTO}")
    hosts: list[dict] = []
    vistos: set[str] = set()
    truncado = False
    for objetivo in contrato.objetivos:
        if objetivo.tipo == "wifi":
            continue
        valores: list[str] = []
        if objetivo.tipo == "cidr":
            red = ipaddress.ip_network(objetivo.valor, strict=False)
            if red.num_addresses > 2:
                iterador = red.hosts()
            else:
                iterador = iter(red)
            for ip in iterador:
                if len(hosts) + len(valores) >= max_hosts:
                    truncado = True
                    break
                valores.append(str(ip))
        else:
            valores = [objetivo.valor]
        for valor in valores:
            if valor in vistos:
                continue
            if len(hosts) >= max_hosts:
                truncado = True
                break
            vistos.add(valor)
            puertos = [p for p in objetivo.puertos if p in PUERTOS_AD] \
                if objetivo.puertos else sorted(PUERTOS_AD)
            hosts.append({"host": valor, "tipo_objetivo": objetivo.tipo,
                          "objetivo_contrato": objetivo.valor,
                          "puertos": puertos})
    return {"hosts": hosts, "truncado": truncado,
            "max_hosts": max_hosts}


def acciones_red_interna(contrato,
                         max_hosts: int = MAX_HOSTS_DEFECTO) -> dict:
    """Argv seguros de inventario para el sandbox (sin shell libre).

    Un nmap por host expandido (la puerta valida host y primer puerto
    contra el contrato) con scripts NSE de solo descubrimiento, y
    consultas DNS SRV de AD si el contrato trae dominio + servidor DNS.
    """
    expansion = expandir_objetivos(contrato, max_hosts)
    ritmo = max(1, min(200, contrato.max_peticiones_por_segundo))
    acciones: list[list[str]] = []
    for item in expansion["hosts"]:
        if not item["puertos"]:
            continue
        acciones.append([
            "nmap", "--unprivileged", "-sT", "-sV", "-Pn", "-n",
            "--max-rate", str(ritmo),
            "-p", ",".join(str(p) for p in item["puertos"]),
            "--script", ",".join(SCRIPTS_NMAP_RED), item["host"]])
    dominios = [o.valor for o in contrato.objetivos
                if o.tipo == "dominio"]
    servidores = [o.valor for o in contrato.objetivos
                  if o.tipo == "ip"]
    for dominio in dominios:
        for servidor in servidores[:2]:
            for servicio in ("_ldap._tcp.dc._msdcs", "_kerberos._tcp",
                             "_kpasswd._tcp"):
                acciones.append([
                    "dig", f"@{servidor}", f"{servicio}.{dominio}",
                    "SRV", "+short", "+time=5", "+tries=1"])
    return {"acciones": acciones, "hosts": expansion["hosts"],
            "truncado": expansion["truncado"],
            "max_hosts": expansion["max_hosts"]}


def acciones_ldap(host: str, base_dn: str | None = None,
                  usuario: str | None = None,
                  ldaps: bool = False) -> list[list[str]]:
    """ldapsearch de solo lectura: anónimo o con secreto montado.

    La contraseña jamás va en argv: con ``usuario`` se lee del secreto
    montado ``/run/optimus-secrets/optimus-ldap-password`` (``-y``).
    """
    esquema = "ldaps" if ldaps else "ldap"
    puerto = 636 if ldaps else 389
    base = ["ldapsearch", "-x", "-H", f"{esquema}://{host}:{puerto}",
            "-LLL", "-o", "nettimeout=5", "-z", "200"]
    if usuario:
        base += ["-D", usuario, "-y", SECRETO_LDAP]
    acciones = [base + ["-s", "base", "-b", "",
                        "namingContexts", "defaultNamingContext",
                        "supportedSASLMechanisms",
                        "dnsHostName", "domainFunctionality"]]
    if base_dn:
        acciones.append(base + [
            "-b", base_dn,
            "(|(objectClass=user)(objectClass=group)"
            "(objectClass=computer)"
            "(objectClass=groupPolicyContainer))",
            "sAMAccountName", "distinguishedName", "memberOf",
            "member", "userAccountControl", "servicePrincipalName",
            "adminCount", "pwdLastSet", "lastLogonTimestamp",
            "msDS-AllowedToDelegateTo",
            "msDS-AllowedToActOnBehalfOfOtherIdentity",
            "gPCFileSysPath", "description"])
    return acciones


def acciones_smb(host: str, autenticado: bool = False) -> list[list[str]]:
    """Listado SMB de solo lectura; credenciales solo en secreto."""
    if autenticado:
        return [["smbclient", "-A", SECRETO_SMB, "-L", host, "-g"]]
    return [["smbclient", "-N", "-L", host, "-g"]]


# -- nmap de red interna ------------------------------------------------

def _hosts_nmap_xml(texto: str) -> list[dict]:
    import xml.etree.ElementTree as ET
    try:
        raiz = ET.fromstring(texto)
    except ET.ParseError:
        return []
    hosts = []
    for host_el in raiz.iter("host"):
        direccion = ""
        for addr in host_el.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                direccion = addr.get("addr", "")
                break
        nombre = ""
        hn = host_el.find("hostnames/hostname")
        if hn is not None:
            nombre = hn.get("name", "")
        servicios, scripts = [], []
        for puerto_el in host_el.iter("port"):
            estado = puerto_el.find("state")
            if estado is None or estado.get("state") != "open":
                continue
            serv = puerto_el.find("service")
            version = " ".join(x for x in (
                serv.get("product", ""), serv.get("version", ""),
                serv.get("extrainfo", "")) if x).strip() \
                if serv is not None else ""
            servicios.append({
                "puerto": int(puerto_el.get("portid", "0")),
                "proto": puerto_el.get("protocol", "tcp"),
                "servicio": serv.get("name", "") if serv is not None else "",
                "version": version})
            for script in puerto_el.findall("script"):
                scripts.append({"id": script.get("id", ""),
                                "salida": script.get("output", "")})
        for script in host_el.findall("hostscript/script"):
            scripts.append({"id": script.get("id", ""),
                            "salida": script.get("output", "")})
        if direccion or nombre:
            hosts.append({"host": direccion or nombre,
                          "hostname": nombre, "servicios": servicios,
                          "scripts": scripts})
    return hosts


def _hosts_nmap_texto(texto: str, host_defecto: str | None) -> list[dict]:
    coincidencias = list(_RE_REPORTE_NMAP.finditer(texto or ""))
    if not coincidencias:
        if not host_defecto:
            return []
        bloques = [(host_defecto, "", texto or "")]
    else:
        bloques = []
        for i, m in enumerate(coincidencias):
            fin = coincidencias[i + 1].start() \
                if i + 1 < len(coincidencias) else len(texto)
            host = m.group(2) or m.group(3)
            bloques.append((host, m.group(1) or "",
                            texto[m.start():fin]))
    hosts = []
    for host, hostname, bloque in bloques:
        servicios = [{"puerto": int(p), "proto": proto,
                      "servicio": serv, "version": version.strip()}
                     for p, proto, serv, version
                     in _RE_PUERTO_TEXTO.findall(bloque)]
        hosts.append({"host": host, "hostname": hostname,
                      "servicios": servicios,
                      "scripts": [{"id": "texto", "salida": bloque}]})
    return hosts


def _roles_host(servicios: list[dict]) -> list[str]:
    puertos = {s["puerto"] for s in servicios}
    roles = []
    if 88 in puertos and puertos & {389, 636, 3268, 3269}:
        roles.append("controlador de dominio probable")
    if 53 in puertos:
        roles.append("DNS")
    if 445 in puertos:
        roles.append("SMB")
    if puertos & {389, 636, 3268, 3269}:
        roles.append("LDAP")
    if 88 in puertos:
        roles.append("Kerberos")
    if 3389 in puertos:
        roles.append("RDP")
    if puertos & {5985, 5986}:
        roles.append("WinRM")
    return roles


def analizar_nmap_red(salida: str,
                      host_defecto: str | None = None) -> dict:
    """Inventario + detectores desde nmap (texto/XML) de la red."""
    hosts = _hosts_nmap_xml(salida) or _hosts_nmap_texto(
        salida, host_defecto)
    hallazgos: list[dict] = []
    inventario = []
    for item in hosts:
        host = item["host"]
        servicios = item["servicios"]
        puertos = {s["puerto"] for s in servicios}
        roles = _roles_host(servicios)
        inventario.append({**item, "roles": roles,
                           "scripts": [s["id"] for s in item["scripts"]]})
        texto_scripts = "\n".join(s["salida"] for s in item["scripts"])
        if "controlador de dominio probable" in roles:
            hallazgos.append(_hallazgo(
                f"AD: controlador de dominio probable en {host}",
                "informativa", "CWE-200",
                "Kerberos + LDAP/GC abiertos: activo crítico del "
                "dominio; debe estar en el inventario y parcheado.",
                f"puertos {sorted(puertos & set(PUERTOS_AD))}",
                host, 88))
        if re.search(r"message.signing.*(disabled|not required)|"
                     r"signing.*enabled but not required|"
                     r"SMB signing.*not required",
                     texto_scripts, re.IGNORECASE):
            hallazgos.append(_hallazgo(
                f"AD: firma SMB no requerida en {host} (relay)",
                "alta", "CWE-300",
                "Sin firma SMB obligatoria, un atacante en la red "
                "contratada podría relayear autenticaciones NTLM. "
                "Optimus lo detecta; no ejecuta relay.",
                "smb-security-mode: firma no requerida", host, 445))
        if re.search(r"SMBv1|NT LM 0\.12", texto_scripts, re.I):
            hallazgos.append(_hallazgo(
                f"AD: SMBv1 habilitado en {host}", "critica",
                "CWE-327",
                "SMBv1 obsoleto (EternalBlue/WannaCry). Desactivar "
                "y exigir SMB2/3 con firma.",
                "smb-protocols anuncia SMBv1", host, 445))
        if 389 in puertos and 636 not in puertos:
            hallazgos.append(_hallazgo(
                f"AD: LDAP en claro sin LDAPS visible en {host}",
                "media", "CWE-319",
                "LDAP 389 abierto y LDAPS 636 no visible: binds "
                "simples sin TLS exponen credenciales en la red. "
                "Exigir LDAPS/StartTLS y firma LDAP.",
                "389/tcp open, 636/tcp no abierto", host, 389))
        if re.search(r"anonymous.*(bind|login|access).*(allowed|ok|"
                     r"successful)|namingContexts:",
                     texto_scripts, re.IGNORECASE) and 389 in puertos:
            hallazgos.append(_hallazgo(
                f"AD: LDAP anónimo responde en {host}", "media",
                "CWE-862",
                "El rootDSE/directorio responde sin autenticación: "
                "revisar cuánto enumera un anónimo y cerrar el bind "
                "anónimo si no es necesario.",
                "ldap-rootdse respondió sin credenciales",
                host, 389))
        for puerto, nombre, severidad in (
                (3389, "RDP", "alta"), (5985, "WinRM HTTP", "alta"),
                (5986, "WinRM HTTPS", "media")):
            if puerto in puertos:
                hallazgos.append(_hallazgo(
                    f"AD: {nombre} expuesto en {host} ({puerto})",
                    severidad, "CWE-200",
                    f"{nombre} accesible desde la red auditada: "
                    "restringir por firewall a administración, MFA/"
                    "NLA y parcheo.",
                    f"{puerto}/tcp open", host, puerto))
        if re.search(r"recursion.*(enabled|available)|"
                     r"dns-recursion", texto_scripts, re.I):
            hallazgos.append(_hallazgo(
                f"AD: DNS recursivo abierto en {host}", "media",
                "CWE-200",
                "El DNS responde recursión a la red auditada: "
                "limitar a clientes internos autorizados.",
                "recursión DNS detectada", host, 53))
    grafo = _grafo_desde_inventario(inventario)
    return {"esquema": ESQUEMA_RED_AD, "fuente": "nmap",
            "hosts": inventario, "hallazgos": _ordenar_hallazgos(hallazgos),
            "grafo": grafo, "rutas_da": []}


def _grafo_desde_inventario(inventario: list[dict]) -> dict:
    nodos, aristas = [], []
    for item in inventario:
        clave = f"ad-host:{item['host']}"
        nodos.append({"id": clave, "tipo": "ad_equipo",
                      "etiqueta": item.get("hostname") or item["host"],
                      "datos": {"host": item["host"],
                                "roles": item.get("roles", [])}})
        for s in item["servicios"]:
            sid = f"servicio:{item['host']}:{s['puerto']}"
            nodos.append({"id": sid, "tipo": "servicio",
                          "etiqueta": f"{item['host']}:{s['puerto']} "
                                      f"({PUERTOS_AD.get(s['puerto'], s['servicio'])})",
                          "datos": {"host": item["host"],
                                    "puerto": s["puerto"]}})
            aristas.append({"origen": clave, "destino": sid,
                            "relacion": "expone"})
    return {"nodos": nodos, "aristas": aristas,
            "resumen": dict(Counter(n["tipo"] for n in nodos))}


# -- LDIF / LDAP ---------------------------------------------------------

def _parsear_ldif(texto: str) -> list[dict]:
    entradas: list[dict] = []
    actual: dict | None = None
    ultima_clave = ""
    for linea in (texto or "").splitlines():
        if linea.startswith(" ") and actual is not None and ultima_clave:
            actual[ultima_clave][-1] += linea[1:]
            continue
        if not linea.strip():
            if actual:
                entradas.append(actual)
                actual = None
            continue
        if linea.startswith("#") or "::" in linea.split(":", 1)[0]:
            continue
        if ":" not in linea:
            continue
        clave, valor = linea.split(":", 1)
        clave, valor = clave.strip().lower(), valor.strip()
        if clave == "dn":
            if actual:
                entradas.append(actual)
            actual = {"dn": [valor]}
            ultima_clave = "dn"
        elif actual is not None:
            actual.setdefault(clave, []).append(valor)
            ultima_clave = clave
    if actual:
        entradas.append(actual)
    return entradas[:MAX_ENTRADAS_IMPORTADAS]


def _primero(entrada: dict, clave: str, defecto: str = "") -> str:
    valores = entrada.get(clave) or []
    return valores[0] if valores else defecto


def _es_privilegiado(nombre: str) -> bool:
    bajo = nombre.lower()
    return any(g in bajo for g in _GRUPOS_PRIVILEGIADOS)


def analizar_ldap(texto: str, host: str | None = None,
                  anonimo: bool = False,
                  bind_simple_sin_tls: bool = False) -> dict:
    """Detectores AD desde LDIF importado (sin pedir hashes)."""
    entradas = _parsear_ldif(texto)
    hallazgos: list[dict] = []
    nodos, aristas = [], []
    if anonimo and entradas:
        hallazgos.append(_hallazgo(
            "AD: bind LDAP anónimo con datos del directorio",
            "alta", "CWE-862",
            "Una consulta anónima devolvió entradas del directorio: "
            "enumeración de usuarios/grupos sin credenciales.",
            f"{len(entradas)} entradas LDIF sin autenticación",
            host, 389))
    if bind_simple_sin_tls:
        hallazgos.append(_hallazgo(
            "AD: bind LDAP simple sin TLS", "alta", "CWE-319",
            "Bind simple sobre ldap:// sin StartTLS: la contraseña "
            "viaja en claro por la red interna.",
            "bind simple ldap:// confirmado por el operador",
            host, 389))
    for entrada in entradas:
        dn = _primero(entrada, "dn")
        nombre = (_primero(entrada, "samaccountname")
                  or _primero(entrada, "cn") or dn)
        clases = {c.lower() for c in entrada.get("objectclass", [])}
        tipo = ("ad_usuario" if "user" in clases and
                "computer" not in clases else
                "ad_equipo" if "computer" in clases else
                "ad_grupo" if "group" in clases else
                "ad_gpo" if "grouppolicycontainer" in clases else
                "ad_objeto")
        nodo_id = f"{tipo}:{dn or nombre}"
        nodos.append({"id": nodo_id, "tipo": tipo, "etiqueta": nombre,
                      "datos": {"dn": dn}})
        for grupo in entrada.get("memberof", []):
            aristas.append({"origen": nodo_id,
                            "destino": f"ad_grupo:{grupo}",
                            "relacion": "MemberOf"})
        for miembro in entrada.get("member", []):
            aristas.append({"origen": f"ad_objeto:{miembro}",
                            "destino": nodo_id, "relacion": "MemberOf"})
        uac_txt = _primero(entrada, "useraccountcontrol")
        uac = int(uac_txt) if uac_txt.isdigit() else 0
        habilitada = not bool(uac & 0x2)
        spns = entrada.get("serviceprincipalname", [])
        admin_count = _primero(entrada, "admincount") == "1"
        privilegiada = admin_count or any(
            _es_privilegiado(g) for g in entrada.get("memberof", []))
        if habilitada and uac & 0x400000:
            hallazgos.append(_hallazgo(
                f"AD: cuenta sin preautenticación Kerberos: {nombre}",
                "alta", "CWE-287",
                "DONT_REQUIRE_PREAUTH permite pedir un AS-REP "
                "cifrado con la contraseña y atacarlo offline "
                "(AS-REP roasting). Optimus no solicita el hash.",
                f"{nombre}: userAccountControl={uac} "
                "(sin preauth) [hash no solicitado]", host, 88))
        if habilitada and spns and tipo == "ad_usuario":
            severidad = "critica" if privilegiada else "alta"
            hallazgos.append(_hallazgo(
                f"AD: cuenta de servicio con SPN (Kerberoast): {nombre}",
                severidad, "CWE-287",
                "Usuario habilitado con SPN: cualquier autenticado "
                "puede pedir un ticket de servicio y atacar la "
                "contraseña offline. Optimus no solicita el ticket "
                "ni guarda hashes.",
                f"{nombre}: SPN {', '.join(spns[:3])} "
                "[hash no solicitado]", host, 88))
        if habilitada and uac & 0x80000:
            hallazgos.append(_hallazgo(
                f"AD: delegación Kerberos no restringida: {nombre}",
                "critica", "CWE-863",
                "TRUSTED_FOR_DELEGATION: si se compromete el "
                "servicio, puede impersonar usuarios ante otros "
                "servicios. Pasar a delegación restringida.",
                f"{nombre}: userAccountControl={uac}", host, 88))
        if habilitada and uac & 0x1000000:
            hallazgos.append(_hallazgo(
                f"AD: delegación con transición de protocolo: {nombre}",
                "alta", "CWE-863",
                "TRUSTED_TO_AUTH_FOR_DELEGATION (S4U2Self + S4U2Proxy) "
                "amplía la impersonación posible.",
                f"{nombre}: userAccountControl={uac}", host, 88))
        delegados = entrada.get("msds-allowedtodelegateto", [])
        if habilitada and delegados:
            hallazgos.append(_hallazgo(
                f"AD: delegación restringida configurada: {nombre}",
                "media", "CWE-863",
                "Revisar que los destinos de delegación sean los "
                "mínimos y no incluyan controladores de dominio.",
                f"{nombre} → {', '.join(delegados[:4])}", host, 88))
        if entrada.get("msds-allowedtoactonbehalfofotheridentity"):
            hallazgos.append(_hallazgo(
                f"AD: RBCD configurado en {nombre}", "alta",
                "CWE-863",
                "msDS-AllowedToActOnBehalfOfOtherIdentity presente: "
                "quien controle el principal autorizado puede "
                "impersonar ante este equipo.",
                f"{nombre}: RBCD presente (descriptor no volcado)",
                host, 389))
        if habilitada and uac & 0x10000:
            hallazgos.append(_hallazgo(
                f"AD: contraseña que nunca expira: {nombre}",
                "media" if not privilegiada else "alta", "CWE-262",
                "DONT_EXPIRE_PASSWORD en cuenta habilitada"
                + (" privilegiada." if privilegiada else "."),
                f"{nombre}: userAccountControl={uac}", host, 389))
        if habilitada and uac & 0x20:
            hallazgos.append(_hallazgo(
                f"AD: cuenta sin contraseña requerida: {nombre}",
                "critica", "CWE-258",
                "PASSWD_NOTREQD permite contraseña vacía/débil.",
                f"{nombre}: userAccountControl={uac}", host, 389))
        if privilegiada and tipo == "ad_usuario":
            hallazgos.append(_hallazgo(
                f"AD: cuenta privilegiada: {nombre}",
                "media", "CWE-250",
                "adminCount=1 o miembro de grupo privilegiado: "
                "inventariar, MFA, tiering y uso solo administrativo.",
                f"{nombre}: adminCount={_primero(entrada, 'admincount', '0')}",
                host, 389))
        descripcion = _primero(entrada, "description")
        if descripcion and re.search(
                r"(?i)pass|pwd|clave|contrase", descripcion):
            hallazgos.append(_hallazgo(
                f"AD: posible secreto en descripción LDAP: {nombre}",
                "alta", "CWE-312",
                "La descripción sugiere una contraseña en texto "
                "claro legible por autenticados (valor redactado).",
                f"{nombre}: description=[redactada]", host, 389))
        if tipo == "ad_gpo":
            ruta = _primero(entrada, "gpcfilesyspath")
            hallazgos.append(_hallazgo(
                f"AD: GPO inventariada: {nombre}", "informativa",
                "CWE-200",
                "GPO presente; revisar ACEs de edición y enlaces: "
                "quien edita una GPO enlazada a equipos/usuarios "
                "privilegiados obtiene ejecución en ellos.",
                f"{nombre}: {ruta or 'sin ruta SYSVOL'}", host, 389))
    # Nodos destino de aristas que no venían como entradas.
    conocidos = {n["id"] for n in nodos}
    for arista in aristas:
        for extremo in (arista["origen"], arista["destino"]):
            if extremo not in conocidos:
                conocidos.add(extremo)
                nodos.append({"id": extremo,
                              "tipo": extremo.split(":", 1)[0],
                              "etiqueta": extremo.split(":", 1)[-1],
                              "datos": {}})
    grafo = {"nodos": nodos, "aristas": aristas,
             "resumen": dict(Counter(n["tipo"] for n in nodos))}
    return {"esquema": ESQUEMA_RED_AD, "fuente": "ldap",
            "entradas": len(entradas),
            "hallazgos": _ordenar_hallazgos(hallazgos),
            "grafo": grafo, "rutas_da": _rutas_da(grafo)}


# -- BloodHound / SharpHound ---------------------------------------------

_TIPOS_BH = {
    "users": "ad_usuario", "user": "ad_usuario",
    "groups": "ad_grupo", "group": "ad_grupo",
    "computers": "ad_equipo", "computer": "ad_equipo",
    "gpos": "ad_gpo", "gpo": "ad_gpo",
    "ous": "ad_ou", "ou": "ad_ou",
    "domains": "ad_dominio", "domain": "ad_dominio",
    "containers": "ad_contenedor", "container": "ad_contenedor",
    "certtemplates": "ad_plantilla_certificado",
    "enterprisecas": "ad_ca", "rootcas": "ad_ca",
    "aiacas": "ad_ca", "ntauthstores": "ad_ca",
}


def _colecciones_bloodhound(datos) -> list[tuple[str, list]]:
    colecciones: list[tuple[str, list]] = []
    if isinstance(datos, list):
        for item in datos:
            colecciones += _colecciones_bloodhound(item)
        return colecciones
    if not isinstance(datos, dict):
        raise ErrorRedAD("BloodHound: se espera JSON objeto o lista")
    meta = datos.get("meta") if isinstance(datos.get("meta"), dict) else {}
    tipo = str(meta.get("type") or datos.get("type") or "").lower()
    data = datos.get("data")
    if isinstance(data, list) and tipo:
        colecciones.append((tipo, data))
    for clave, valor in datos.items():
        if clave.lower() in _TIPOS_BH and isinstance(valor, list):
            colecciones.append((clave.lower(), valor))
        elif clave.lower() in _TIPOS_BH and isinstance(valor, dict):
            colecciones += _colecciones_bloodhound(valor)
    if not colecciones and isinstance(data, list):
        colecciones.append(("users", data))
    total = sum(len(v) for _, v in colecciones)
    if total > MAX_ENTRADAS_IMPORTADAS:
        raise ErrorRedAD(
            f"BloodHound: {total} objetos supera el tope "
            f"{MAX_ENTRADAS_IMPORTADAS}")
    return colecciones


def _prop(obj: dict) -> dict:
    props = obj.get("Properties") or obj.get("properties") or {}
    return props if isinstance(props, dict) else {}


def _oid(obj: dict) -> str:
    return str(obj.get("ObjectIdentifier") or obj.get("objectid")
               or _prop(obj).get("objectid") or "")


def _nombre_bh(obj: dict) -> str:
    props = _prop(obj)
    return str(props.get("name") or props.get("samaccountname")
               or _oid(obj) or "sin nombre")


def _verdad(valor) -> bool:
    return valor is True or str(valor).lower() in ("true", "1", "yes")


def importar_bloodhound(datos) -> dict:
    """Grafo AD + rutas a DA + detectores desde JSON SharpHound."""
    colecciones = _colecciones_bloodhound(datos)
    if not colecciones:
        raise ErrorRedAD(
            "BloodHound: sin colecciones reconocibles "
            "(meta.type/data o users/groups/computers/gpos/ous/domains)")
    nodos_por_oid: dict[str, dict] = {}
    objetos: list[tuple[str, dict]] = []
    for tipo_coleccion, lista in colecciones:
        tipo = _TIPOS_BH.get(tipo_coleccion, "ad_objeto")
        for obj in lista:
            if not isinstance(obj, dict):
                continue
            oid = _oid(obj)
            if not oid:
                continue
            objetos.append((tipo, obj))
            props = _prop(obj)
            nodos_por_oid[oid] = {
                "id": f"{tipo}:{oid}", "tipo": tipo,
                "etiqueta": _nombre_bh(obj),
                "datos": {
                    "objectid": oid,
                    "enabled": props.get("enabled"),
                    "admincount": props.get("admincount"),
                    "highvalue": props.get("highvalue"),
                    "hasspn": props.get("hasspn"),
                    "dontreqpreauth": props.get("dontreqpreauth"),
                    "unconstraineddelegation":
                        props.get("unconstraineddelegation"),
                    "domain": props.get("domain"),
                }}
    aristas: list[dict] = []
    vistas: set[tuple] = set()

    def nodo_ref(oid: str, tipo_ref: str = "ad_objeto") -> str:
        oid = str(oid or "")
        if oid not in nodos_por_oid:
            nodos_por_oid[oid] = {
                "id": f"{tipo_ref}:{oid}", "tipo": tipo_ref,
                "etiqueta": oid, "datos": {"objectid": oid}}
        return nodos_por_oid[oid]["id"]

    def arista(origen_oid, destino_oid, relacion):
        if not origen_oid or not destino_oid \
                or str(origen_oid) == str(destino_oid):
            return
        clave = (str(origen_oid), str(destino_oid), relacion)
        if clave in vistas:
            return
        vistas.add(clave)
        aristas.append({"origen": nodo_ref(origen_oid),
                        "destino": nodo_ref(destino_oid),
                        "relacion": relacion})

    hallazgos: list[dict] = []
    for tipo, obj in objetos:
        oid, nombre, props = _oid(obj), _nombre_bh(obj), _prop(obj)
        habilitada = props.get("enabled") is not False
        privilegiada = _verdad(props.get("admincount")) or \
            _verdad(props.get("highvalue")) or _es_privilegiado(nombre)
        if habilitada and _verdad(props.get("dontreqpreauth")):
            hallazgos.append(_hallazgo(
                f"AD: cuenta sin preautenticación Kerberos: {nombre}",
                "alta", "CWE-287",
                "AS-REP roasting posible; Optimus no solicita hashes.",
                f"{nombre}: dontreqpreauth=true [hash no solicitado]",
                None, 88))
        if habilitada and tipo == "ad_usuario" and (
                _verdad(props.get("hasspn"))
                or props.get("serviceprincipalnames")):
            hallazgos.append(_hallazgo(
                f"AD: cuenta de servicio con SPN (Kerberoast): {nombre}",
                "critica" if privilegiada else "alta", "CWE-287",
                "SPN en usuario habilitado: ticket atacable offline "
                "si la contraseña es débil. Sin solicitar tickets.",
                f"{nombre}: hasspn=true [hash no solicitado]",
                None, 88))
        if habilitada and _verdad(props.get("unconstraineddelegation")):
            hallazgos.append(_hallazgo(
                f"AD: delegación Kerberos no restringida: {nombre}",
                "critica", "CWE-863",
                "Delegación no restringida en BloodHound: riesgo de "
                "impersonación si el servicio cae.",
                f"{nombre}: unconstraineddelegation=true", None, 88))
        for destino in props.get("allowedtodelegate") or []:
            arista(oid, destino, "AllowedToDelegate")
            hallazgos.append(_hallazgo(
                f"AD: delegación restringida configurada: {nombre}",
                "media", "CWE-863",
                "Revisar destinos de delegación y si incluyen DCs.",
                f"{nombre} → {destino}", None, 88))
        if habilitada and _verdad(props.get("pwdneverexpires")):
            hallazgos.append(_hallazgo(
                f"AD: contraseña que nunca expira: {nombre}",
                "alta" if privilegiada else "media", "CWE-262",
                "pwdneverexpires en cuenta habilitada.",
                f"{nombre}: pwdneverexpires=true", None, 389))
        if habilitada and _verdad(props.get("passwordnotreqd")):
            hallazgos.append(_hallazgo(
                f"AD: cuenta sin contraseña requerida: {nombre}",
                "critica", "CWE-258",
                "passwordnotreqd permite contraseña vacía/débil.",
                f"{nombre}: passwordnotreqd=true", None, 389))
        if privilegiada and tipo == "ad_usuario":
            hallazgos.append(_hallazgo(
                f"AD: cuenta privilegiada: {nombre}", "media",
                "CWE-250",
                "admincount/highvalue o grupo privilegiado: tiering, "
                "MFA y mínimo uso diario.",
                f"{nombre}: admincount={props.get('admincount')}",
                None, 389))
        descripcion = str(props.get("description") or "")
        if re.search(r"(?i)pass|pwd|clave|contrase", descripcion):
            hallazgos.append(_hallazgo(
                f"AD: posible secreto en descripción LDAP: {nombre}",
                "alta", "CWE-312",
                "Descripción con posible contraseña (redactada).",
                f"{nombre}: description=[redactada]", None, 389))
        # Miembros de grupo: miembro -> grupo.
        for miembro in obj.get("Members") or obj.get("members") or []:
            if isinstance(miembro, dict):
                arista(miembro.get("ObjectIdentifier")
                       or miembro.get("objectid"), oid, "MemberOf")
        # ACEs: principal -> objeto con derecho.
        derechos_principal: dict[str, set[str]] = defaultdict(set)
        for ace in obj.get("Aces") or obj.get("aces") or []:
            if not isinstance(ace, dict):
                continue
            principal = ace.get("PrincipalSID") or ace.get("principalid")
            derecho = str(ace.get("RightName")
                          or ace.get("rightname") or "")
            if not principal or not derecho:
                continue
            arista(principal, oid, derecho)
            derechos_principal[str(principal)].add(derecho.lower())
            if derecho.lower() in _DERECHOS_PELIGROSOS and (
                    privilegiada or tipo in ("ad_gpo", "ad_dominio",
                                             "ad_ou")):
                principal_nombre = nodos_por_oid.get(
                    str(principal), {}).get("etiqueta", str(principal))
                hallazgos.append(_hallazgo(
                    f"AD: derecho peligroso {derecho} sobre {nombre}",
                    "critica" if privilegiada else "alta", "CWE-863",
                    f"{principal_nombre} tiene {derecho} sobre "
                    f"{nombre}: ruta de escalada si ese principal cae. "
                    "Optimus lo documenta; no lo abusa.",
                    f"{principal_nombre} --{derecho}--> {nombre}",
                    None, 389))
        for principal, derechos in derechos_principal.items():
            if {"getchanges", "getchangesall"} <= derechos or \
                    "dcsync" in derechos:
                principal_nombre = nodos_por_oid.get(
                    principal, {}).get("etiqueta", principal)
                hallazgos.append(_hallazgo(
                    f"AD: derechos DCSync en {principal_nombre}",
                    "critica", "CWE-863",
                    "GetChanges + GetChangesAll (o DCSync) permiten "
                    "replicar hashes del dominio. Optimus no ejecuta "
                    "DCSync ni guarda hashes.",
                    f"{principal_nombre}: {', '.join(sorted(derechos))} "
                    "[hashes no solicitados]", None, 389))
        # Admin local / RDP / DCOM / PSRemote: principal -> equipo.
        for campo, relacion in (
                ("LocalAdmins", "AdminTo"),
                ("RemoteDesktopUsers", "CanRDP"),
                ("DcomUsers", "ExecuteDCOM"),
                ("PSRemoteUsers", "CanPSRemote")):
            bloque = obj.get(campo) or {}
            resultados = bloque.get("Results") if isinstance(
                bloque, dict) else bloque
            for resultado in resultados or []:
                if isinstance(resultado, dict):
                    arista(resultado.get("ObjectIdentifier")
                           or resultado.get("objectid"), oid, relacion)
        # Sesiones: equipo -> usuario (HasSession).
        bloque = obj.get("Sessions") or {}
        resultados = bloque.get("Results") if isinstance(
            bloque, dict) else bloque
        for sesion in resultados or []:
            if isinstance(sesion, dict):
                arista(sesion.get("ComputerSID") or oid,
                       sesion.get("UserSID"), "HasSession")
        # RBCD: principal autorizado -> equipo.
        for principal in obj.get("AllowedToAct") or []:
            if isinstance(principal, dict):
                principal = principal.get("ObjectIdentifier") \
                    or principal.get("objectid")
            arista(principal, oid, "AllowedToAct")
            hallazgos.append(_hallazgo(
                f"AD: RBCD configurado en {nombre}", "alta",
                "CWE-863",
                "AllowedToAct presente en BloodHound: revisar quién "
                "puede impersonar ante este equipo.",
                f"{principal} --AllowedToAct--> {nombre}",
                None, 389))
        # GPO enlazada a OU/dominio y contención.
        for enlace in obj.get("Links") or obj.get("links") or []:
            if isinstance(enlace, dict):
                gpo = enlace.get("GUID") or enlace.get("guid") \
                    or enlace.get("ObjectIdentifier")
                arista(gpo, oid, "GpLink")
        for hijo in obj.get("ChildObjects") or []:
            if isinstance(hijo, dict):
                arista(oid, hijo.get("ObjectIdentifier")
                       or hijo.get("objectid"), "Contains")
        # Confianzas de dominio.
        for confianza in obj.get("Trusts") or obj.get("trusts") or []:
            if not isinstance(confianza, dict):
                continue
            destino = confianza.get("TargetDomainSid") \
                or confianza.get("targetdomainsid")
            arista(oid, destino, "TrustedBy")
            if confianza.get("SidFilteringEnabled") is False or \
                    confianza.get("sidfilteringenabled") is False:
                hallazgos.append(_hallazgo(
                    f"AD: confianza sin filtrado SID: {nombre}",
                    "alta", "CWE-863",
                    "Trust sin SID filtering: riesgo SID-history/"
                    "escalada entre dominios.",
                    f"{nombre} → {destino}: SidFilteringEnabled=false",
                    None, 389))
    grafo = {"nodos": list(nodos_por_oid.values()), "aristas": aristas,
             "resumen": dict(Counter(
                 n["tipo"] for n in nodos_por_oid.values()))}
    rutas = _rutas_da(grafo)
    for ruta in rutas[:5]:
        if ruta["saltos"] <= 3:
            hallazgos.append(_hallazgo(
                "AD: ruta corta a Domain Admins "
                f"({ruta['saltos']} saltos): {ruta['origen']}",
                "critica" if ruta["saltos"] <= 2 else "alta",
                "CWE-863",
                "Ruta de ataque calculada sobre datos importados: "
                + ruta["texto"] + ". Cortar el eslabón más débil "
                "(membresía, ACE o sesión). Sin explotación automática.",
                ruta["texto"], None, 389))
    return {"esquema": ESQUEMA_RED_AD, "fuente": "bloodhound",
            "objetos": len(objetos),
            "hallazgos": _ordenar_hallazgos(hallazgos),
            "grafo": grafo, "rutas_da": rutas}


def _es_da(nodo: dict) -> bool:
    etiqueta = nodo["etiqueta"].lower()
    oid = str(nodo["datos"].get("objectid") or nodo["id"])
    return ("domain admins" in etiqueta or oid.endswith("-512")
            or "enterprise admins" in etiqueta
            or oid.endswith("-519"))


def _rutas_da(grafo: dict) -> list[dict]:
    """Ruta más corta de cada nodo a Domain Admins (BFS inverso)."""
    nodos = {n["id"]: n for n in grafo["nodos"]}
    destinos = [n["id"] for n in grafo["nodos"] if _es_da(n)]
    if not destinos:
        return []
    inverso: dict[str, list[tuple[str, str]]] = defaultdict(list)
    salientes: dict[tuple[str, str], str] = {}
    for arista in grafo["aristas"]:
        if arista["relacion"] == "Contains":
            continue
        inverso[arista["destino"]].append(
            (arista["origen"], arista["relacion"]))
        salientes[(arista["origen"], arista["destino"])] = \
            arista["relacion"]
    distancia: dict[str, int] = {}
    siguiente: dict[str, str] = {}
    cola = deque()
    for destino in destinos:
        distancia[destino] = 0
        cola.append(destino)
    while cola:
        actual = cola.popleft()
        for origen, _rel in inverso.get(actual, []):
            if origen not in distancia:
                distancia[origen] = distancia[actual] + 1
                siguiente[origen] = actual
                cola.append(origen)
    rutas = []
    for nodo_id, saltos in distancia.items():
        if saltos == 0 or nodo_id not in nodos:
            continue
        camino = [nodo_id]
        while camino[-1] in siguiente:
            camino.append(siguiente[camino[-1]])
        pasos = []
        for a, b in zip(camino, camino[1:]):
            pasos.append({
                "origen": nodos[a]["etiqueta"],
                "relacion": salientes.get((a, b), "→"),
                "destino": nodos[b]["etiqueta"]})
        texto = nodos[camino[0]]["etiqueta"] + "".join(
            f" --{p['relacion']}--> {p['destino']}" for p in pasos)
        rutas.append({"origen": nodos[camino[0]]["etiqueta"],
                      "destino": nodos[camino[-1]]["etiqueta"],
                      "saltos": saltos, "pasos": pasos,
                      "texto": texto})
    rutas.sort(key=lambda r: (r["saltos"], r["origen"]))
    return rutas[:MAX_RUTAS_DA]


# -- importación unificada, informe y registro ---------------------------

def analizar_importado(texto: str, formato: str = "auto",
                       host: str | None = None,
                       anonimo: bool = False,
                       bind_simple_sin_tls: bool = False) -> dict:
    """Detecta BloodHound JSON / LDIF / nmap y analiza sin red."""
    formato = (formato or "auto").lower()
    limpio = (texto or "").strip()
    if formato == "auto":
        if limpio.startswith(("{", "[")):
            formato = "bloodhound"
        elif re.search(r"(?m)^dn:\s", texto or ""):
            formato = "ldap"
        else:
            formato = "nmap"
    if formato in ("bloodhound", "sharphound", "json"):
        try:
            datos = json.loads(texto)
        except json.JSONDecodeError as exc:
            raise ErrorRedAD(f"JSON BloodHound no válido: {exc}") \
                from None
        return importar_bloodhound(datos)
    if formato in ("ldap", "ldif"):
        return analizar_ldap(texto, host=host, anonimo=anonimo,
                             bind_simple_sin_tls=bind_simple_sin_tls)
    if formato == "nmap":
        return analizar_nmap_red(texto, host_defecto=host)
    raise ErrorRedAD(f"formato no soportado: {formato}")


def informe_markdown(resultado: dict) -> str:
    lineas = [
        "# Red interna / Active Directory — Optimus Prime",
        "",
        f"- Fuente: {resultado.get('fuente', 'sin datos')}",
        f"- Hallazgos: {len(resultado.get('hallazgos', []))}",
        f"- Nodos del grafo AD: "
        f"{len(resultado.get('grafo', {}).get('nodos', []))}",
        f"- Aristas: {len(resultado.get('grafo', {}).get('aristas', []))}",
        "",
        "> Solo laboratorio o red contratada con autorización escrita. "
        "Detección y rutas: sin relay, coerción, DCSync ni hashes "
        "completos.",
        "",
    ]
    if resultado.get("hosts"):
        lineas += ["## Inventario", ""]
        for host in resultado["hosts"]:
            puertos = ", ".join(
                f"{s['puerto']}/{s['proto']}" for s in host["servicios"])
            lineas.append(
                f"- **{host['host']}**"
                + (f" ({host['hostname']})" if host.get("hostname")
                   else "")
                + f": {', '.join(host.get('roles', [])) or 'sin rol AD'}"
                + (f" · {puertos}" if puertos else ""))
        lineas.append("")
    if resultado.get("rutas_da"):
        lineas += ["## Rutas a Domain Admins", ""]
        for ruta in resultado["rutas_da"]:
            lineas.append(f"- ({ruta['saltos']} saltos) {ruta['texto']}")
        lineas.append("")
    lineas += ["## Hallazgos", ""]
    for h in resultado.get("hallazgos", []):
        lineas += [
            f"### [{h['severidad']}] {h['titulo']}",
            "",
            h["descripcion"],
            "",
            f"- Evidencia: {h['evidencia']}",
            f"- CWE: {h.get('cwe') or '—'}",
            "- Cómo se ataca: " + " ".join(h.get("como_se_ataca", [])),
            f"- Comando de validación segura: `{h.get('comando', '')}`",
            f"- Confirmación: {h.get('confirmacion', '')}",
            "- Cómo se corrige: " + " ".join(h.get("como_se_corrige", [])),
            f"- Defensa: prioridad "
            f"{h.get('defensa', {}).get('prioridad', {}).get('nivel', '—')}",
            "",
        ]
    return "\n".join(lineas)


def registrar_resultado(estado, encargo_id: int,
                        resultado: dict) -> dict:
    """Guarda hallazgos y grafo AD en el encargo (sin secretos)."""
    estado.obtener_encargo(encargo_id)
    existentes = {(h.titulo, h.host, h.puerto)
                  for h in estado.listar_hallazgos(encargo_id)}
    registrados = 0
    for h in resultado.get("hallazgos", []):
        clave = (h["titulo"], h.get("host"), h.get("puerto"))
        if clave in existentes:
            continue
        estado.registrar_hallazgo(
            encargo_id, h["titulo"], h["severidad"],
            descripcion=h["descripcion"],
            evidencia=redactar_evidencia(h["evidencia"]),
            cwe=h.get("cwe"), host=h.get("host"),
            puerto=h.get("puerto"))
        registrados += 1
    ids: dict[str, int] = {}
    for nodo in resultado.get("grafo", {}).get("nodos", []):
        registrado = estado.registrar_nodo_grafo(
            encargo_id, nodo["tipo"], nodo["id"], nodo["etiqueta"],
            nodo.get("datos") or {})
        ids[nodo["id"]] = registrado.id
    aristas = 0
    for arista in resultado.get("grafo", {}).get("aristas", []):
        if arista["origen"] in ids and arista["destino"] in ids:
            estado.registrar_arista_grafo(
                encargo_id, ids[arista["origen"]],
                ids[arista["destino"]], arista["relacion"])
            aristas += 1
    return {"hallazgos_registrados": registrados,
            "nodos_registrados": len(ids),
            "aristas_registradas": aristas,
            "generado": datetime.now(timezone.utc).isoformat()}
