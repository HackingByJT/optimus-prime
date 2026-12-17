"""Análisis estático autorizado de aplicaciones (Fase 11).

Lee APK/AAB/IPA como ZIP en memoria y cabeceras PE/ELF/Mach-O con
``struct``. Nunca ejecuta el binario, nunca extrae entradas a disco y
nunca toca la red. Los secretos detectados se redactan antes de salir
en JSON o Markdown; si un formato binario no permite leer un dato, el
resultado dice «sin datos» en vez de inventarlo.
"""

from __future__ import annotations

import hashlib
import io
import json
import plistlib
import re
import struct
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath

from .ataque import forma_de_ataque
from .defensa import paquete_defensa

# Límites anti zip-bomb / anti DoS local. Son deliberadamente altos para
# aplicaciones reales, pero acotan memoria y tiempo de análisis.
MAX_ARCHIVO_BYTES = 512 * 1024 * 1024
MAX_ENTRADAS_ZIP = 10_000
MAX_TOTAL_DESCOMPRIMIDO = 1024 * 1024 * 1024
MAX_ENTRADA_BYTES = 256 * 1024 * 1024
MAX_RATIO_COMPRESION = 100
MAX_ESCANEO_TOTAL = 64 * 1024 * 1024
MAX_ESCANEO_ENTRADA = 8 * 1024 * 1024
MAX_CADENAS = 2_000
MAX_ENDPOINTS = 200
MAX_IMPORTS = 500

_PERMISOS_PELIGROSOS = {
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS", "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
    "android.permission.READ_CALL_LOG", "android.permission.CALL_PHONE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
}
_FUNCIONES_PELIGROSAS = {
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf",
    "sscanf", "alloca", "system", "popen", "execve", "execl",
    "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
    "ShellExecuteA", "ShellExecuteW", "WinExec", "URLDownloadToFileA",
    "URLDownloadToFileW", "IsDebuggerPresent",
}
_URL_RE = re.compile(r"https?://[^\s\"'<>\\\x00-\x1f]{3,500}", re.I)
_SECRETO_RES = (
    ("clave privada", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("clave AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("clave Google API", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("token JWT", re.compile(
        r"\beyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\."
        r"[0-9A-Za-z_-]{10,}\b")),
    ("secreto asignado", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|"
        r"auth[_-]?token)\b\s*[:=]\s*[\"']?([^\s\"'<>]{8,200})")),
    ("bearer token", re.compile(
        r"(?i)\bbearer\s+([0-9A-Za-z._~+/-]{16,})")),
)


class ErrorAplicacion(ValueError):
    """Archivo no analizable o rechazado por los límites de seguridad."""


def _sha256(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def _redactar_url(url: str) -> str:
    # La query puede llevar tokens; se conserva solo esquema/host/ruta.
    url = url.rstrip(").,;]")
    if "?" in url:
        url = url.split("?", 1)[0] + "?<redactado>"
    if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
        esquema, resto = url.split("://", 1)
        url = esquema + "://<redactado>@" + resto.split("@", 1)[1]
    return url[:300]


def _cadenas(datos: bytes, limite: int = MAX_CADENAS) -> list[str]:
    """Cadenas ASCII y UTF-16LE acotadas, sin ejecutar ni interpretar."""
    salida: list[str] = []
    vistos: set[str] = set()
    for patron, codificacion in (
            (rb"[\x20-\x7e]{4,500}", "ascii"),
            (rb"(?:[\x20-\x7e]\x00){4,250}", "utf-16le")):
        for coincidencia in re.finditer(patron, datos):
            try:
                texto = coincidencia.group().decode(codificacion)
            except UnicodeDecodeError:
                continue
            texto = texto.strip()
            if texto and texto not in vistos:
                vistos.add(texto)
                salida.append(texto)
                if len(salida) >= limite:
                    return salida
    return salida


def _endpoints_y_secretos(textos: list[str], ubicacion: str,
                          endpoints: list[dict],
                          secretos: list[dict]) -> None:
    for texto in textos:
        for url in _URL_RE.findall(texto):
            limpia = _redactar_url(url)
            item = {"url": limpia, "ubicacion": ubicacion,
                    "http_claro": limpia.lower().startswith("http://")}
            if item not in endpoints and len(endpoints) < MAX_ENDPOINTS:
                endpoints.append(item)
        for tipo, patron in _SECRETO_RES:
            for coincidencia in patron.finditer(texto):
                valor = (coincidencia.group(1)
                         if coincidencia.groups() else coincidencia.group())
                if valor.lower() in {"password", "changeme", "example",
                                     "placeholder", "your-api-key"}:
                    continue
                item = {
                    "tipo": tipo, "ubicacion": ubicacion,
                    "valor": "<redactado>",
                    "huella_sha256": _sha256(
                        valor.encode("utf-8", "ignore"))[:16],
                }
                if item not in secretos:
                    secretos.append(item)


def _redactar_texto(texto: str) -> str:
    for _, patron in _SECRETO_RES:
        texto = patron.sub("<redactado>", texto)
    return _URL_RE.sub(lambda m: _redactar_url(m.group()), texto)


def _hallazgo(titulo: str, severidad: str, cwe: str, evidencia: str,
              clase: str) -> dict:
    base = {"titulo": titulo, "severidad": severidad, "cwe": cwe,
            "evidencia": evidencia[:1000], "clase": clase}
    base["forma_ataque"] = forma_de_ataque(base)
    base["defensa"] = paquete_defensa(base)
    return base


def _bool_o_sin_datos(valor):
    return valor if isinstance(valor, bool) else "sin datos"


def _validar_ruta_zip(nombre: str) -> None:
    if not nombre or "\x00" in nombre:
        raise ErrorAplicacion("entrada ZIP con nombre vacío o NUL")
    normalizada = nombre.replace("\\", "/")
    if normalizada.startswith("/") or re.match(r"^[A-Za-z]:", normalizada):
        raise ErrorAplicacion(f"ruta absoluta rechazada en ZIP: {nombre}")
    if ".." in PurePosixPath(normalizada).parts:
        raise ErrorAplicacion(f"ruta traversal rechazada en ZIP: {nombre}")


def _leer_zip_seguro(datos: bytes) -> tuple[list[dict], dict[str, bytes]]:
    """Valida el ZIP completo y lee solo entradas útiles, en memoria."""
    try:
        archivo = zipfile.ZipFile(io.BytesIO(datos))
    except zipfile.BadZipFile as exc:
        raise ErrorAplicacion("el archivo móvil no es un ZIP/APK/AAB/IPA válido") from exc
    infos = archivo.infolist()
    if len(infos) > MAX_ENTRADAS_ZIP:
        raise ErrorAplicacion(
            f"ZIP rechazado: {len(infos)} entradas supera el límite "
            f"{MAX_ENTRADAS_ZIP}")
    total = 0
    inventario: list[dict] = []
    contenidos: dict[str, bytes] = {}
    escaneado = 0
    for info in infos:
        _validar_ruta_zip(info.filename)
        if info.file_size > MAX_ENTRADA_BYTES:
            raise ErrorAplicacion(
                f"entrada ZIP demasiado grande: {info.filename}")
        total += info.file_size
        if total > MAX_TOTAL_DESCOMPRIMIDO:
            raise ErrorAplicacion("ZIP rechazado: total descomprimido excesivo")
        if (info.compress_size > 0 and info.file_size > 10 * 1024 * 1024
                and info.file_size / info.compress_size
                > MAX_RATIO_COMPRESION):
            raise ErrorAplicacion(
                f"ZIP rechazado por ratio de compresión: {info.filename}")
        inventario.append({
            "ruta": info.filename, "bytes": info.file_size,
            "bytes_comprimidos": info.compress_size,
            "directorio": info.is_dir(),
        })
    # Hash e inventario real sin extraer: se lee en flujo por entrada.
    for info, item in zip(infos, inventario):
        if info.is_dir():
            item["sha256"] = None
            continue
        resumen = hashlib.sha256()
        guardado = bytearray()
        guardar = _entrada_util(info.filename)
        try:
            with archivo.open(info) as flujo:
                while True:
                    bloque = flujo.read(1024 * 1024)
                    if not bloque:
                        break
                    resumen.update(bloque)
                    if guardar and len(guardado) < MAX_ESCANEO_ENTRADA:
                        guardado.extend(
                            bloque[:MAX_ESCANEO_ENTRADA - len(guardado)])
        except (RuntimeError, zipfile.BadZipFile) as exc:
            raise ErrorAplicacion(
                f"entrada ZIP ilegible o cifrada: {info.filename}") from exc
        item["sha256"] = resumen.hexdigest()
        if guardar and escaneado < MAX_ESCANEO_TOTAL:
            contenidos[info.filename] = bytes(guardado)
            escaneado += len(guardado)
    return inventario, contenidos


def _entrada_util(nombre: str) -> bool:
    bajo = nombre.lower()
    return (
        bajo.endswith((".xml", ".plist", ".json", ".properties", ".txt",
                       ".dex", ".so", ".dylib", ".entitlements",
                       ".mobileprovision", ".rsa", ".dsa", ".ec",
                       ".cer", ".crt", ".pem"))
        or bajo.endswith(("androidmanifest.xml", "info.plist",
                          "network_security_config.xml"))
        or "/payload/" in "/" + bajo and "." not in PurePosixPath(bajo).name
    )


def _texto_xml(datos: bytes) -> ET.Element | None:
    texto = datos.lstrip()
    if not texto.startswith(b"<"):
        return None
    try:
        return ET.fromstring(datos)
    except ET.ParseError:
        return None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _atributo(elemento: ET.Element, nombre: str) -> str | None:
    for clave, valor in elemento.attrib.items():
        if _local(clave) == nombre:
            return valor
    return None


def _bool_xml(valor: str | None):
    if valor is None:
        return "sin datos"
    if valor.lower() in {"true", "1"}:
        return True
    if valor.lower() in {"false", "0"}:
        return False
    return "sin datos"


def _analizar_android(contenidos: dict[str, bytes],
                      inventario: list[dict]) -> dict:
    permisos: set[str] = set()
    exportados: list[dict] = []
    deep_links: list[str] = []
    debuggable = "sin datos"
    backup = "sin datos"
    cleartext = "sin datos"
    paquete = "sin datos"
    manifiesto_legible = False
    config_red: list[dict] = []

    for ruta, datos in contenidos.items():
        bajo = ruta.lower()
        if bajo.endswith("androidmanifest.xml"):
            raiz = _texto_xml(datos)
            if raiz is not None:
                manifiesto_legible = True
                paquete = raiz.attrib.get("package", "sin datos")
                for elemento in raiz.iter():
                    nombre = _local(elemento.tag)
                    if nombre in {"uses-permission",
                                  "uses-permission-sdk-23"}:
                        permiso = _atributo(elemento, "name")
                        if permiso:
                            permisos.add(permiso)
                    elif nombre == "application":
                        debuggable = _bool_xml(
                            _atributo(elemento, "debuggable"))
                        backup = _bool_xml(
                            _atributo(elemento, "allowBackup"))
                        cleartext = _bool_xml(_atributo(
                            elemento, "usesCleartextTraffic"))
                    elif nombre in {"activity", "activity-alias",
                                    "service", "receiver", "provider"}:
                        exportado = _bool_xml(
                            _atributo(elemento, "exported"))
                        tiene_filtro = any(
                            _local(hijo.tag) == "intent-filter"
                            for hijo in elemento)
                        if exportado is True or (
                                exportado == "sin datos" and tiene_filtro):
                            exportados.append({
                                "tipo": nombre,
                                "nombre": _atributo(elemento, "name")
                                or "sin datos",
                                "exportado": exportado,
                                "intent_filter": tiene_filtro,
                            })
                    elif nombre == "data":
                        esquema = _atributo(elemento, "scheme")
                        host = _atributo(elemento, "host")
                        if esquema:
                            deep_links.append(
                                esquema + "://" + (host or ""))
            else:
                # AXML binario: solo se afirman cadenas presentes.
                for cadena in _cadenas(datos):
                    permisos.update(re.findall(
                        r"android\.permission\.[A-Z_]+", cadena))
                    if re.match(r"^[a-z][a-z0-9_.-]+://", cadena):
                        deep_links.append(_redactar_url(cadena))
        if "network_security_config" in bajo and bajo.endswith(".xml"):
            raiz = _texto_xml(datos)
            if raiz is not None:
                for elemento in raiz.iter():
                    if _local(elemento.tag) in {
                            "base-config", "domain-config"}:
                        config_red.append({
                            "ruta": ruta,
                            "cleartextTrafficPermitted": _bool_xml(
                                _atributo(elemento,
                                          "cleartextTrafficPermitted")),
                        })
                    if _local(elemento.tag) == "certificates":
                        fuente = _atributo(elemento, "src")
                        if fuente:
                            config_red.append({
                                "ruta": ruta,
                                "fuente_certificados": fuente})
    firmas = [i["ruta"] for i in inventario
              if re.search(r"(?i)^META-INF/[^/]+\.(RSA|DSA|EC)$",
                           i["ruta"])]
    return {
        "paquete": paquete,
        "manifiesto_texto_legible": manifiesto_legible,
        "permisos": sorted(permisos),
        "permisos_peligrosos": sorted(permisos & _PERMISOS_PELIGROSOS),
        "componentes_exportados": exportados,
        "deep_links": sorted(set(deep_links))[:100],
        "debuggable": _bool_o_sin_datos(debuggable),
        "allow_backup": _bool_o_sin_datos(backup),
        "uses_cleartext_traffic": _bool_o_sin_datos(cleartext),
        "network_security_config": config_red,
        "firmas_presentes": firmas,
        "dex": [i["ruta"] for i in inventario
                if i["ruta"].lower().endswith(".dex")],
    }


def _plist(datos: bytes):
    try:
        valor = plistlib.loads(datos)
    except Exception:
        return None
    return valor if isinstance(valor, dict) else None


def _analizar_ios(contenidos: dict[str, bytes],
                  inventario: list[dict]) -> dict:
    info: dict = {}
    entitlements: dict = {}
    for ruta, datos in contenidos.items():
        bajo = ruta.lower()
        if bajo.endswith(".app/info.plist"):
            info = _plist(datos) or {}
        elif bajo.endswith(".entitlements"):
            entitlements = _plist(datos) or {}
    ats = info.get("NSAppTransportSecurity")
    ats = ats if isinstance(ats, dict) else {}
    esquemas: list[str] = []
    for tipo in info.get("CFBundleURLTypes") or []:
        if isinstance(tipo, dict):
            esquemas.extend(str(x) for x in
                            tipo.get("CFBundleURLSchemes") or [])
    return {
        "bundle_id": info.get("CFBundleIdentifier", "sin datos"),
        "version": info.get("CFBundleShortVersionString", "sin datos"),
        "info_plist_legible": bool(info),
        "ats": {
            "NSAllowsArbitraryLoads": _bool_o_sin_datos(
                ats.get("NSAllowsArbitraryLoads")),
            "NSAllowsLocalNetworking": _bool_o_sin_datos(
                ats.get("NSAllowsLocalNetworking")),
            "excepciones": sorted(
                (ats.get("NSExceptionDomains") or {}).keys())
            if isinstance(ats.get("NSExceptionDomains"), dict) else [],
        },
        "url_schemes": sorted(set(esquemas)),
        "entitlements": {
            "legibles": bool(entitlements),
            "get_task_allow": _bool_o_sin_datos(
                entitlements.get("get-task-allow")),
            "claves": sorted(entitlements.keys()),
        },
        "perfil_aprovisionamiento": [i["ruta"] for i in inventario
                                     if i["ruta"].lower().endswith(
                                         ".mobileprovision")],
        "firma_codigo": [i["ruta"] for i in inventario
                         if "_CodeSignature/CodeResources" in i["ruta"]],
    }


def analizar_movil(ruta: str | Path) -> dict:
    """Analiza APK/AAB/IPA propio/contratado sin ejecutarlo."""
    camino = Path(ruta)
    datos = camino.read_bytes()
    if len(datos) > MAX_ARCHIVO_BYTES:
        raise ErrorAplicacion("archivo móvil supera el límite de tamaño")
    inventario, contenidos = _leer_zip_seguro(datos)
    sufijo = camino.suffix.lower()
    rutas = [i["ruta"] for i in inventario]
    es_ios = sufijo == ".ipa" or any(
        "/Payload/" in "/" + r and ".app/" in r for r in rutas)
    es_android = sufijo in {".apk", ".aab"} or any(
        r.lower().endswith("androidmanifest.xml") for r in rutas)
    plataforma = "ios" if es_ios else "android" if es_android else "zip"
    endpoints: list[dict] = []
    secretos: list[dict] = []
    for nombre, contenido in contenidos.items():
        textos = _cadenas(contenido)
        # XML/plist de texto también se escanea como texto completo.
        try:
            textos.append(contenido.decode("utf-8"))
        except UnicodeDecodeError:
            pass
        _endpoints_y_secretos(textos, nombre, endpoints, secretos)
    nativas = [r for r in rutas
               if r.lower().endswith((".so", ".dylib"))]
    certificados = [r for r in rutas if r.lower().endswith(
        (".cer", ".crt", ".pem", ".rsa", ".dsa", ".ec"))]
    android = _analizar_android(contenidos, inventario) \
        if plataforma == "android" else None
    ios = _analizar_ios(contenidos, inventario) \
        if plataforma == "ios" else None
    hallazgos: list[dict] = []
    if secretos:
        hallazgos.append(_hallazgo(
            "Móvil: secreto incrustado en el paquete", "alta", "CWE-798",
            f"{len(secretos)} secreto(s) detectado(s) y redactado(s): "
            + ", ".join(sorted({s['tipo'] for s in secretos})),
            "movil"))
    http = [e for e in endpoints if e["http_claro"]]
    if http:
        hallazgos.append(_hallazgo(
            "Móvil: endpoint HTTP en claro", "media", "CWE-319",
            f"{len(http)} endpoint(s) HTTP, p. ej. {http[0]['url']}",
            "movil"))
    if android:
        if android["debuggable"] is True:
            hallazgos.append(_hallazgo(
                "Android debuggable activado", "alta", "CWE-489",
                "android:debuggable=true en el manifiesto legible",
                "movil"))
        if android["allow_backup"] is True:
            hallazgos.append(_hallazgo(
                "Android allowBackup activado", "media", "CWE-200",
                "android:allowBackup=true en el manifiesto legible",
                "movil"))
        cleartext_config = any(
            c.get("cleartextTrafficPermitted") is True
            for c in android["network_security_config"])
        if android["uses_cleartext_traffic"] is True or cleartext_config:
            hallazgos.append(_hallazgo(
                "Android cleartext permitido", "media", "CWE-319",
                "usesCleartextTraffic o network security config permite HTTP",
                "movil"))
        if android["permisos_peligrosos"]:
            hallazgos.append(_hallazgo(
                "Android: permisos peligrosos solicitados", "media",
                "CWE-250",
                ", ".join(android["permisos_peligrosos"]), "movil"))
        if android["componentes_exportados"]:
            hallazgos.append(_hallazgo(
                "Android: componentes exportados", "media", "CWE-926",
                f"{len(android['componentes_exportados'])} componente(s) "
                "exportado(s) o con intent-filter", "movil"))
        if not android["firmas_presentes"]:
            hallazgos.append(_hallazgo(
                "Android: sin firma v1 visible en el paquete", "baja",
                "CWE-347",
                "No hay META-INF/*.RSA|DSA|EC; la firma v2/v3 no se "
                "verifica en esta fase", "movil"))
    if ios:
        if ios["ats"]["NSAllowsArbitraryLoads"] is True:
            hallazgos.append(_hallazgo(
                "iOS ATS desactivado (NSAllowsArbitraryLoads)", "media",
                "CWE-319", "Info.plist permite cargas arbitrarias",
                "movil"))
        if ios["entitlements"]["get_task_allow"] is True:
            hallazgos.append(_hallazgo(
                "iOS get-task-allow activado", "alta", "CWE-489",
                "Entitlements de depuración presentes", "movil"))
        if not ios["firma_codigo"]:
            hallazgos.append(_hallazgo(
                "iOS: sin _CodeSignature visible", "baja", "CWE-347",
                "No se encontró _CodeSignature/CodeResources", "movil"))
    return {
        "tipo": "movil", "formato": sufijo.lstrip(".") or plataforma,
        "plataforma": plataforma, "archivo": camino.name,
        "bytes": len(datos), "sha256": _sha256(datos),
        "inventario": inventario, "entradas": len(inventario),
        "librerias_nativas": nativas, "certificados": certificados,
        "endpoints": endpoints, "secretos_redactados": secretos,
        "android": android, "ios": ios, "hallazgos": hallazgos,
        "limites": {
            "sin_ejecutar": True, "sin_extraer_a_disco": True,
            "manifiesto_binario": "solo cadenas; atributos no legibles "
                                  "quedan sin datos",
        },
    }


def _u16(datos: bytes, off: int, endian: str = "<") -> int:
    return struct.unpack_from(endian + "H", datos, off)[0]


def _u32(datos: bytes, off: int, endian: str = "<") -> int:
    return struct.unpack_from(endian + "I", datos, off)[0]


def _u64(datos: bytes, off: int, endian: str = "<") -> int:
    return struct.unpack_from(endian + "Q", datos, off)[0]


def _cstr(datos: bytes, off: int, limite: int = 500) -> str | None:
    if off < 0 or off >= len(datos):
        return None
    fin = datos.find(b"\x00", off, min(len(datos), off + limite))
    if fin < 0:
        return None
    try:
        return datos[off:fin].decode("ascii")
    except UnicodeDecodeError:
        return None


def _protecciones_base() -> dict:
    return {"aslr_pie": "sin datos", "dep_nx": "sin datos",
            "canary": "sin datos", "relro": "sin datos",
            "firma_presente": "sin datos"}


def _analizar_pe(datos: bytes) -> dict:
    if len(datos) < 0x40 or datos[:2] != b"MZ":
        raise ErrorAplicacion("no es un PE Windows válido (sin MZ)")
    pe_off = _u32(datos, 0x3C)
    if pe_off + 24 > len(datos) or datos[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ErrorAplicacion("cabecera PE no encontrada")
    coff = pe_off + 4
    maquina, n_secciones = struct.unpack_from("<HH", datos, coff)
    timestamp = _u32(datos, coff + 4)
    tam_opcional = _u16(datos, coff + 16)
    caracteristicas = _u16(datos, coff + 18)
    opcional = coff + 20
    if opcional + tam_opcional > len(datos) or tam_opcional < 96:
        raise ErrorAplicacion("cabecera opcional PE truncada")
    magia = _u16(datos, opcional)
    es64 = magia == 0x20B
    if magia not in {0x10B, 0x20B}:
        raise ErrorAplicacion("magia PE no reconocida")
    dll_chars = _u16(datos, opcional + 70)
    n_dirs_off = opcional + (108 if es64 else 92)
    dirs_off = n_dirs_off + 4
    n_dirs = _u32(datos, n_dirs_off) if n_dirs_off + 4 <= opcional + tam_opcional else 0

    def directorio(indice: int) -> tuple[int, int]:
        off = dirs_off + indice * 8
        if indice >= n_dirs or off + 8 > opcional + tam_opcional:
            return 0, 0
        return _u32(datos, off), _u32(datos, off + 4)

    secciones = []
    sec_off = opcional + tam_opcional
    for i in range(min(n_secciones, 96)):
        off = sec_off + i * 40
        if off + 40 > len(datos):
            break
        nombre = datos[off:off + 8].split(b"\x00", 1)[0].decode(
            "ascii", "replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", datos, off + 8)
        chars = _u32(datos, off + 36)
        secciones.append({
            "nombre": nombre, "bytes": raw_size,
            "direccion_virtual": vaddr, "tamano_virtual": vsize,
            "offset": raw_ptr,
            "ejecutable": bool(chars & 0x20000000),
            "escribible": bool(chars & 0x80000000),
            "legible": bool(chars & 0x40000000),
        })

    def rva_a_offset(rva: int) -> int | None:
        for sec in secciones:
            inicio = sec["direccion_virtual"]
            tam = max(sec["tamano_virtual"], sec["bytes"])
            if inicio <= rva < inicio + tam:
                return sec["offset"] + (rva - inicio)
        return rva if rva < len(datos) else None

    imports: list[str] = []
    import_rva, _ = directorio(1)
    desc_off = rva_a_offset(import_rva) if import_rva else None
    if desc_off is not None:
        for i in range(256):
            off = desc_off + i * 20
            if off + 20 > len(datos):
                break
            oft, _, _, nombre_rva, ft = struct.unpack_from(
                "<IIIII", datos, off)
            if not any((oft, nombre_rva, ft)):
                break
            nombre_off = rva_a_offset(nombre_rva)
            dll = _cstr(datos, nombre_off) if nombre_off else None
            thunk_rva = oft or ft
            thunk_off = rva_a_offset(thunk_rva) if thunk_rva else None
            if thunk_off is None:
                continue
            paso = 8 if es64 else 4
            mascara_ordinal = 1 << (63 if es64 else 31)
            for j in range(1024):
                entrada_off = thunk_off + j * paso
                if entrada_off + paso > len(datos):
                    break
                valor = (_u64(datos, entrada_off) if es64
                         else _u32(datos, entrada_off))
                if valor == 0:
                    break
                if valor & mascara_ordinal:
                    continue
                nombre_func_off = rva_a_offset(valor & 0x7FFFFFFF)
                funcion = (_cstr(datos, nombre_func_off + 2)
                           if nombre_func_off else None)
                if funcion:
                    imports.append(f"{dll or '?'}!{funcion}")
                    if len(imports) >= MAX_IMPORTS:
                        break
    cert_off, cert_size = directorio(4)  # en PE es offset de archivo
    protecciones = _protecciones_base()
    protecciones.update({
        "aslr_pie": bool(dll_chars & 0x0040),
        "dep_nx": bool(dll_chars & 0x0100),
        "guard_cf": bool(dll_chars & 0x4000),
        "force_integrity": bool(dll_chars & 0x0080),
        "no_seh": bool(dll_chars & 0x0400),
        "firma_presente": bool(cert_off and cert_size
                               and cert_off < len(datos)),
    })
    arquitecturas = {0x8664: "x86_64", 0x14C: "x86", 0xAA64: "arm64",
                     0x1C0: "arm", 0x200: "ia64"}
    return {
        "formato": "pe", "arquitectura": arquitecturas.get(
            maquina, f"sin datos (0x{maquina:04x})"),
        "bits": 64 if es64 else 32, "timestamp": timestamp,
        "es_dll": bool(caracteristicas & 0x2000),
        "secciones": secciones, "imports": imports,
        "protecciones": protecciones,
    }


def _analizar_elf(datos: bytes) -> dict:
    if len(datos) < 64 or datos[:4] != b"\x7fELF":
        raise ErrorAplicacion("no es un ELF válido")
    clase = datos[4]
    codificacion = datos[5]
    if clase not in {1, 2} or codificacion not in {1, 2}:
        raise ErrorAplicacion("clase/codificación ELF no reconocida")
    es64 = clase == 2
    endian = "<" if codificacion == 1 else ">"
    tipo, maquina = struct.unpack_from(endian + "HH", datos, 16)
    if es64:
        phoff = _u64(datos, 32, endian)
        shoff = _u64(datos, 40, endian)
        phentsize, phnum = struct.unpack_from(endian + "HH", datos, 54)
        shentsize, shnum, shstrndx = struct.unpack_from(
            endian + "HHH", datos, 58)
    else:
        phoff = _u32(datos, 28, endian)
        shoff = _u32(datos, 32, endian)
        phentsize, phnum = struct.unpack_from(endian + "HH", datos, 42)
        shentsize, shnum, shstrndx = struct.unpack_from(
            endian + "HHH", datos, 46)
    segmentos = []
    tiene_interp = False
    relro = False
    bind_now = False
    stack_ejecutable = "sin datos"
    for i in range(min(phnum, 256)):
        off = phoff + i * phentsize
        if off + phentsize > len(datos) or phentsize < 32:
            break
        p_type = _u32(datos, off, endian)
        if es64:
            p_flags = _u32(datos, off + 4, endian)
            p_offset = _u64(datos, off + 8, endian)
            p_filesz = _u64(datos, off + 32, endian)
        else:
            p_offset = _u32(datos, off + 4, endian)
            p_filesz = _u32(datos, off + 16, endian)
            p_flags = _u32(datos, off + 24, endian)
        segmentos.append({"tipo": p_type, "flags": p_flags,
                          "offset": p_offset, "bytes": p_filesz})
        if p_type == 3:
            tiene_interp = True
        elif p_type == 0x6474E552:  # PT_GNU_RELRO
            relro = True
        elif p_type == 0x6474E551:  # PT_GNU_STACK
            stack_ejecutable = bool(p_flags & 1)
        elif p_type == 2:  # PT_DYNAMIC
            paso = 16 if es64 else 8
            for j in range(min(p_filesz // paso, 512)):
                doff = p_offset + j * paso
                if doff + paso > len(datos):
                    break
                if es64:
                    tag = struct.unpack_from(endian + "q", datos, doff)[0]
                    valor = _u64(datos, doff + 8, endian)
                else:
                    tag = struct.unpack_from(endian + "i", datos, doff)[0]
                    valor = _u32(datos, doff + 4, endian)
                if tag == 0:
                    break
                if tag == 24 or (tag == 30 and valor & 0x8):
                    bind_now = True
    secciones_crudas = []
    for i in range(min(shnum, 512)):
        off = shoff + i * shentsize
        if off + shentsize > len(datos) or shentsize < 40:
            break
        if es64:
            nombre_idx, s_type = struct.unpack_from(
                endian + "II", datos, off)
            s_flags = _u64(datos, off + 8, endian)
            s_offset = _u64(datos, off + 24, endian)
            s_size = _u64(datos, off + 32, endian)
            s_link = _u32(datos, off + 40, endian)
            s_entsize = _u64(datos, off + 56, endian)
        else:
            nombre_idx, s_type = struct.unpack_from(
                endian + "II", datos, off)
            s_flags = _u32(datos, off + 8, endian)
            s_offset = _u32(datos, off + 16, endian)
            s_size = _u32(datos, off + 20, endian)
            s_link = _u32(datos, off + 24, endian)
            s_entsize = _u32(datos, off + 36, endian)
        secciones_crudas.append({
            "nombre_idx": nombre_idx, "tipo": s_type, "flags": s_flags,
            "offset": s_offset, "bytes": s_size, "link": s_link,
            "entsize": s_entsize})
    nombres = b""
    if 0 <= shstrndx < len(secciones_crudas):
        sec = secciones_crudas[shstrndx]
        nombres = datos[sec["offset"]:sec["offset"] + sec["bytes"]]
    secciones = []
    for sec in secciones_crudas:
        nombre = _cstr(nombres, sec["nombre_idx"]) or ""
        secciones.append({
            "nombre": nombre, "bytes": sec["bytes"],
            "ejecutable": bool(sec["flags"] & 0x4),
            "escribible": bool(sec["flags"] & 0x1),
            "legible": True,
        })
    imports: list[str] = []
    for sec in secciones_crudas:
        if sec["tipo"] != 11 or not sec["entsize"]:  # SHT_DYNSYM
            continue
        if not (0 <= sec["link"] < len(secciones_crudas)):
            continue
        strsec = secciones_crudas[sec["link"]]
        tabla = datos[strsec["offset"]:strsec["offset"] + strsec["bytes"]]
        for i in range(min(sec["bytes"] // sec["entsize"], 4096)):
            off = sec["offset"] + i * sec["entsize"]
            if off + 4 > len(datos):
                break
            nombre = _cstr(tabla, _u32(datos, off, endian))
            if nombre:
                imports.append(nombre)
                if len(imports) >= MAX_IMPORTS:
                    break
    cadenas = _cadenas(datos[:MAX_ESCANEO_ENTRADA])
    canary = any("__stack_chk_fail" in c for c in cadenas + imports)
    protecciones = _protecciones_base()
    protecciones.update({
        "aslr_pie": tipo == 3,  # ET_DYN
        "dep_nx": (not stack_ejecutable
                   if isinstance(stack_ejecutable, bool) else "sin datos"),
        "canary": canary,
        "relro": ("completo" if relro and bind_now
                  else "parcial" if relro else False),
        "firma_presente": "sin datos",
    })
    arquitecturas = {62: "x86_64", 3: "x86", 183: "arm64", 40: "arm",
                     243: "riscv", 8: "mips"}
    return {
        "formato": "elf", "arquitectura": arquitecturas.get(
            maquina, f"sin datos ({maquina})"),
        "bits": 64 if es64 else 32, "tipo": tipo,
        "interprete_presente": tiene_interp,
        "secciones": secciones, "imports": imports,
        "protecciones": protecciones,
    }


def _analizar_macho_uno(datos: bytes, base: int = 0) -> dict:
    if base + 28 > len(datos):
        raise ErrorAplicacion("Mach-O truncado")
    magia = datos[base:base + 4]
    if magia == b"\xcf\xfa\xed\xfe":
        endian, es64 = "<", True
    elif magia == b"\xce\xfa\xed\xfe":
        endian, es64 = "<", False
    elif magia == b"\xfe\xed\xfa\xcf":
        endian, es64 = ">", True
    elif magia == b"\xfe\xed\xfa\xce":
        endian, es64 = ">", False
    else:
        raise ErrorAplicacion("no es un Mach-O válido")
    cputype = struct.unpack_from(endian + "i", datos, base + 4)[0]
    ncmds = _u32(datos, base + 16, endian)
    flags = _u32(datos, base + 24, endian)
    off = base + (32 if es64 else 28)
    secciones: list[dict] = []
    librerias: list[str] = []
    imports: list[str] = []
    firma = False
    cifrado = "sin datos"
    for _ in range(min(ncmds, 512)):
        if off + 8 > len(datos):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", datos, off)
        if cmdsize < 8 or off + cmdsize > len(datos):
            break
        cmd_base = cmd & ~0x80000000
        if cmd_base in {0x1, 0x19}:  # LC_SEGMENT / LC_SEGMENT_64
            seg64 = cmd_base == 0x19
            nombre = datos[off + 8:off + 24].split(
                b"\x00", 1)[0].decode("ascii", "replace")
            if seg64 and cmdsize >= 72:
                nsects = _u32(datos, off + 64, endian)
                initprot = _u32(datos, off + 60, endian)
                sect_off, sect_size = off + 72, 80
            elif not seg64 and cmdsize >= 56:
                nsects = _u32(datos, off + 48, endian)
                initprot = _u32(datos, off + 44, endian)
                sect_off, sect_size = off + 56, 68
            else:
                nsects, initprot, sect_off, sect_size = 0, 0, off, 0
            for i in range(min(nsects, 256)):
                soff = sect_off + i * sect_size
                if soff + sect_size > off + cmdsize:
                    break
                sname = datos[soff:soff + 16].split(
                    b"\x00", 1)[0].decode("ascii", "replace")
                sflags_off = soff + (64 if seg64 else 52)
                sflags = _u32(datos, sflags_off, endian)
                secciones.append({
                    "nombre": f"{nombre},{sname}",
                    "bytes": (_u64(datos, soff + 40, endian) if seg64
                              else _u32(datos, soff + 36, endian)),
                    "ejecutable": bool(initprot & 4)
                    or bool(sflags & 0x800),
                    "escribible": bool(initprot & 2),
                    "legible": bool(initprot & 1),
                })
        elif cmd_base in {0xC, 0x18, 0x1F, 0x20, 0x21, 0x23}:
            # LC_LOAD_DYLIB y variantes: nombre tras lc_str.
            if cmdsize >= 24:
                nombre_off = _u32(datos, off + 8, endian)
                nombre = _cstr(datos, off + nombre_off)
                if nombre and off + nombre_off < off + cmdsize:
                    librerias.append(nombre)
        elif cmd_base == 0x1D:  # LC_CODE_SIGNATURE
            firma = True
        elif cmd_base in {0x21, 0x2C}:  # LC_ENCRYPTION_INFO(_64)
            cryptid_off = off + 16
            if cryptid_off + 4 <= off + cmdsize:
                cifrado = bool(_u32(datos, cryptid_off, endian))
        elif cmd_base == 0x2:  # LC_SYMTAB
            if cmdsize >= 24:
                symoff, nsyms, stroff, strsize = struct.unpack_from(
                    endian + "IIII", datos, off + 8)
                tabla = datos[base + stroff:base + stroff + strsize]
                paso = 16 if es64 else 12
                for i in range(min(nsyms, 4096)):
                    soff = base + symoff + i * paso
                    if soff + 4 > len(datos):
                        break
                    nombre = _cstr(tabla, _u32(datos, soff, endian))
                    if nombre:
                        imports.append(nombre.lstrip("_"))
                        if len(imports) >= MAX_IMPORTS:
                            break
        off += cmdsize
    cadenas = _cadenas(datos[base:base + MAX_ESCANEO_ENTRADA])
    protecciones = _protecciones_base()
    protecciones.update({
        "aslr_pie": bool(flags & 0x200000),
        "dep_nx": not bool(flags & 0x20000),
        "canary": any("stack_chk_fail" in c
                      for c in cadenas + imports),
        "firma_presente": firma,
        "cifrado": cifrado,
    })
    arquitecturas = {0x01000007: "x86_64", 7: "x86",
                     0x0100000C: "arm64", 12: "arm"}
    return {
        "formato": "mach-o", "arquitectura": arquitecturas.get(
            cputype, f"sin datos ({cputype})"),
        "bits": 64 if es64 else 32, "secciones": secciones,
        "imports": imports, "librerias": librerias,
        "protecciones": protecciones,
    }


def _analizar_macho(datos: bytes) -> dict:
    if datos[:4] in {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                      b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}:
        endian = ">" if datos[:4] in {b"\xca\xfe\xba\xbe",
                                       b"\xca\xfe\xba\xbf"} else "<"
        es64 = datos[3] in {0xBF, 0xCA} and datos[:2] in {
            b"\xca\xfe", b"\xbf\xba"}
        if len(datos) < 8:
            raise ErrorAplicacion("Mach-O universal truncado")
        nfat = _u32(datos, 4, endian)
        rebanadas = []
        off = 8
        for _ in range(min(nfat, 16)):
            if es64:
                if off + 32 > len(datos):
                    break
                desplazamiento = _u64(datos, off + 8, endian)
                off += 32
            else:
                if off + 20 > len(datos):
                    break
                desplazamiento = _u32(datos, off + 8, endian)
                off += 20
            rebanadas.append(_analizar_macho_uno(
                datos, int(desplazamiento)))
        if not rebanadas:
            raise ErrorAplicacion("Mach-O universal sin rebanadas legibles")
        principal = dict(rebanadas[0])
        principal["rebanadas"] = rebanadas
        principal["arquitectura"] = ", ".join(
            r["arquitectura"] for r in rebanadas)
        return principal
    return _analizar_macho_uno(datos)


def analizar_escritorio(ruta: str | Path) -> dict:
    """Analiza PE/ELF/Mach-O propio/contratado sin ejecutarlo."""
    camino = Path(ruta)
    datos = camino.read_bytes()
    if len(datos) > MAX_ARCHIVO_BYTES:
        raise ErrorAplicacion("binario supera el límite de tamaño")
    if datos[:2] == b"MZ":
        detalle = _analizar_pe(datos)
    elif datos[:4] == b"\x7fELF":
        detalle = _analizar_elf(datos)
    elif datos[:4] in {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                        b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
                        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                        b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}:
        detalle = _analizar_macho(datos)
    else:
        raise ErrorAplicacion(
            "formato de escritorio no reconocido: se espera PE, ELF o Mach-O")
    cadenas = _cadenas(datos[:MAX_ESCANEO_ENTRADA])
    endpoints: list[dict] = []
    secretos: list[dict] = []
    _endpoints_y_secretos(cadenas, camino.name, endpoints, secretos)
    peligrosas = sorted({
        imp.rsplit("!", 1)[-1].lstrip("_")
        for imp in detalle.get("imports", [])
        if imp.rsplit("!", 1)[-1].lstrip("_") in _FUNCIONES_PELIGROSAS})
    hallazgos: list[dict] = []
    protecciones = detalle["protecciones"]
    if protecciones.get("aslr_pie") is False:
        hallazgos.append(_hallazgo(
            "Escritorio: binario sin ASLR/PIE", "media", "CWE-119",
            f"{detalle['formato']} sin indicador ASLR/PIE", "escritorio"))
    if protecciones.get("dep_nx") is False:
        hallazgos.append(_hallazgo(
            "Escritorio: binario sin DEP/NX", "media", "CWE-119",
            f"{detalle['formato']} sin indicador DEP/NX", "escritorio"))
    if protecciones.get("canary") is False:
        hallazgos.append(_hallazgo(
            "Escritorio: sin canary de pila detectable", "baja",
            "CWE-121", "No aparece __stack_chk_fail en imports/cadenas",
            "escritorio"))
    if protecciones.get("relro") is False:
        hallazgos.append(_hallazgo(
            "ELF sin RELRO", "media", "CWE-119",
            "No hay segmento PT_GNU_RELRO", "escritorio"))
    elif protecciones.get("relro") == "parcial":
        hallazgos.append(_hallazgo(
            "ELF con RELRO parcial", "baja", "CWE-119",
            "PT_GNU_RELRO sin BIND_NOW", "escritorio"))
    if protecciones.get("firma_presente") is False:
        hallazgos.append(_hallazgo(
            "Escritorio: binario sin firma presente", "baja", "CWE-347",
            f"{detalle['formato']} sin firma detectable en cabecera",
            "escritorio"))
    wx = [s["nombre"] for s in detalle.get("secciones", [])
          if s.get("ejecutable") and s.get("escribible")]
    if wx:
        hallazgos.append(_hallazgo(
            "Escritorio: sección escribible y ejecutable (W+X)", "alta",
            "CWE-119", ", ".join(wx), "escritorio"))
    if peligrosas:
        hallazgos.append(_hallazgo(
            "Escritorio: funciones peligrosas importadas", "media",
            "CWE-676", ", ".join(peligrosas), "escritorio"))
    if secretos:
        hallazgos.append(_hallazgo(
            "Escritorio: secreto incrustado en el binario", "alta",
            "CWE-798",
            f"{len(secretos)} secreto(s) detectado(s) y redactado(s)",
            "escritorio"))
    http = [e for e in endpoints if e["http_claro"]]
    if http:
        hallazgos.append(_hallazgo(
            "Escritorio: endpoint HTTP en claro", "media", "CWE-319",
            f"{len(http)} endpoint(s) HTTP, p. ej. {http[0]['url']}",
            "escritorio"))
    return {
        "tipo": "escritorio", "archivo": camino.name,
        "bytes": len(datos), "sha256": _sha256(datos),
        **detalle, "cadenas_muestra": [_redactar_texto(c) for c in cadenas[:200]],
        "endpoints": endpoints, "secretos_redactados": secretos,
        "funciones_peligrosas": peligrosas, "hallazgos": hallazgos,
        "limites": {"sin_ejecutar": True,
                    "cadenas_escaneadas_bytes": min(
                        len(datos), MAX_ESCANEO_ENTRADA)},
    }


def informe_markdown(resultado: dict) -> str:
    """Informe Markdown en español, sin secretos ni binario ejecutado."""
    lineas = [
        f"# Análisis estático autorizado: {resultado['archivo']}",
        "",
        "> Solo aplicaciones propias o contratadas. El archivo no se "
        "ejecutó; los secretos detectados van redactados.",
        "",
        f"- Tipo: {resultado['tipo']}",
        f"- Formato: {resultado.get('formato', 'sin datos')}",
        f"- Bytes: {resultado['bytes']}",
        f"- SHA-256: `{resultado['sha256']}`",
    ]
    if resultado["tipo"] == "movil":
        lineas += [f"- Plataforma: {resultado['plataforma']}",
                   f"- Entradas: {resultado['entradas']}",
                   f"- Librerías nativas: "
                   f"{len(resultado['librerias_nativas'])}"]
        if resultado.get("android"):
            android = resultado["android"]
            lineas += [
                f"- Paquete: {android['paquete']}",
                f"- Permisos: {len(android['permisos'])} "
                f"({len(android['permisos_peligrosos'])} peligrosos)",
                f"- Debuggable: {android['debuggable']}",
                f"- allowBackup: {android['allow_backup']}",
            ]
        if resultado.get("ios"):
            ios = resultado["ios"]
            lineas += [
                f"- Bundle ID: {ios['bundle_id']}",
                "- ATS NSAllowsArbitraryLoads: "
                f"{ios['ats']['NSAllowsArbitraryLoads']}",
            ]
    else:
        lineas += [
            f"- Arquitectura: {resultado['arquitectura']}",
            f"- Secciones: {len(resultado.get('secciones', []))}",
            f"- Imports: {len(resultado.get('imports', []))}",
            "- Protecciones: " + json.dumps(
                resultado["protecciones"], ensure_ascii=False),
        ]
    lineas += ["", "## Endpoints", ""]
    if resultado["endpoints"]:
        lineas += [f"- `{e['url']}` ({e['ubicacion']})"
                   for e in resultado["endpoints"]]
    else:
        lineas.append("- Sin datos: no se detectaron endpoints.")
    lineas += ["", "## Hallazgos", ""]
    if not resultado["hallazgos"]:
        lineas.append("Sin hallazgos deterministas con las reglas de "
                      "esta fase; no equivale a «seguro».")
    for hallazgo in resultado["hallazgos"]:
        forma = hallazgo["forma_ataque"]
        lineas += [
            f"### [{hallazgo['severidad']}] {hallazgo['titulo']}",
            "",
            f"- CWE: {hallazgo['cwe']}",
            f"- Evidencia: {hallazgo['evidencia']}",
            "- Cómo se ataca: " + " ".join(forma["como_se_ataca"]),
            f"- Comando de comprobación: `{forma['comando']}`",
            f"- Confirmación: {forma['confirmacion']}",
            "- Cómo se corrige: " + " ".join(forma["como_se_corrige"]),
            f"- Defensa: {hallazgo['defensa']['prioridad']['nivel']} — "
            "regla de detección en el JSON.",
            "",
        ]
    return "\n".join(lineas).rstrip() + "\n"
