"""Diagnóstico E2E reproducible de Optimus Prime (Fase S1).

Corre solo contra datos sintéticos en un directorio temporal: no toca
la red, no usa claves reales, no ejecuta el sandbox ni modifica el
estado del operador. Sirve igual en local y en el VPS para comprobar
que instalación, CLI, panel, corrida simulada, evidencia, grafo,
benchmark, concurrencia, persistencia, MCP y módulos de fixtures
siguen estables tras actualizar.
"""

from __future__ import annotations

import http.client
import io
import json
import os
import platform
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from statistics import median

from . import __version__
from .aplicaciones import analizar_escritorio, analizar_movil
from .benchmark import cargar_manifiesto, cargar_resultado, puntuar
from .contrato import validar_contrato
from .corrida import Corrida
from .ejecutor_sandbox import EjecutorSandbox
from .estado import Estado
from .evidencia import registrar as registrar_evidencia
from .evidencia import verificar as verificar_evidencia
from .grafo import sincronizar_grafo, vista_grafo
from .host import analizar_nmap as analizar_host
from .mcp_server import ServidorMCP
from .modelos import ClienteModelo
from .orquestador import Orquestador
from .red_ad import analizar_importado, registrar_resultado
from .web import AplicacionWeb, crear_servidor
from .wifi import analizar_wifi, parsear_airodump_csv

_SECRETO = "sk-" + "D" * 32
_CLAVE_PERFIL = "clave-diagnostico-no-real-123456"


@dataclass
class Comprobacion:
    nombre: str
    ok: bool
    ms: float
    detalle: str = ""


def _contrato() -> dict:
    return {
        "nombre": "Diagnóstico sintético",
        "autorizacion": {
            "referencia": "laboratorio propio sintético",
            "otorgada_por": "diagnostico",
            "fecha": "2026-12-17",
        },
        "objetivos": [{"tipo": "ip", "valor": "10.77.0.1",
                       "puertos": [3000]}],
        "ventana": {"inicio": "2020-01-01T00:00:00+00:00",
                    "fin": "2099-01-01T00:00:00+00:00"},
        "acciones_permitidas": ["reconocimiento", "explotacion",
                                "reporte"],
        "acciones_prohibidas": ["dos", "exfiltracion",
                                "destruccion_datos"],
        "limites": {"max_peticiones_por_segundo": 5},
    }


def _transporte_falso(url, cabeceras, cuerpo, timeout):
    """Modelo local falso: cero red, cero gasto, respuestas vacías."""
    texto = json.dumps(cuerpo)
    if "hallazgos" in texto:
        contenido = '{"hallazgos": []}'
    elif "acciones" in texto:
        contenido = '{"acciones": []}'
    else:
        contenido = "ok"
    return {"choices": [{"message": {"content": contenido}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 2,
                      "prompt_cache_hit_tokens": 0}}


class _Auditoria:
    def __init__(self, rapido: bool = False) -> None:
        self.rapido = rapido
        self.resultados: list[Comprobacion] = []
        self.tiempos_web: dict[str, float] = {}

    def comprobar(self, nombre, funcion) -> None:
        inicio = time.perf_counter()
        try:
            detalle = funcion() or ""
            ok = True
        except Exception as exc:  # el diagnóstico reporta, no explota
            detalle = f"{type(exc).__name__}: {exc}"
            ok = False
        self.resultados.append(Comprobacion(
            nombre, ok, round((time.perf_counter() - inicio) * 1000, 1),
            str(detalle)[:500]))

    @staticmethod
    def exigir(condicion, mensaje: str) -> None:
        if not condicion:
            raise AssertionError(mensaje)


def _cli_limpia(base: Path) -> str:
    """Instalación limpia simulada: proceso nuevo, cwd ajeno al repo."""
    contrato = base / "contrato.json"
    contrato.write_text(json.dumps(_contrato()), encoding="utf-8")
    entorno = dict(os.environ)
    raiz = str(Path(__file__).resolve().parent.parent)
    entorno["PYTHONPATH"] = raiz + os.pathsep + entorno.get(
        "PYTHONPATH", "")
    entorno.pop("DEEPSEEK_API_KEY", None)
    comandos = [
        [sys.executable, "-m", "optimus", "--version"],
        [sys.executable, "-m", "optimus", "validar-contrato",
         str(contrato)],
        [sys.executable, "-m", "optimus", "--lang", "en",
         "validate-contract", str(contrato)],
        [sys.executable, "-m", "optimus", "encargo", "crear",
         str(contrato), "--db", str(base / "cli.db"),
         "--evidencia", str(base / "cli-evidencia.jsonl")],
        [sys.executable, "-m", "optimus", "--lang", "en",
         "engagement", "status", "1", "--db", str(base / "cli.db"),
         "--evidencia", str(base / "cli-evidencia.jsonl")],
    ]
    salidas = []
    for comando in comandos:
        proceso = subprocess.run(
            comando, cwd=base, env=entorno, capture_output=True,
            text=True, timeout=60)
        if proceso.returncode != 0:
            raise AssertionError(
                f"{' '.join(comando[2:5])} rc={proceso.returncode}: "
                f"{proceso.stderr.strip()[:300]}")
        salidas.append(proceso.stdout.strip().splitlines()[0])
    return " | ".join(salidas)


def ejecutar_diagnostico(*, rapido: bool = False,
                         db_existente: str | None = None,
                         evidencia_existente: str | None = None) -> dict:
    """Ejecuta la auditoría completa y devuelve el resultado JSON."""
    auditoria = _Auditoria(rapido)
    exigir = auditoria.exigir
    with tempfile.TemporaryDirectory(prefix="optimus-diagnostico-") as tmp:
        base = Path(tmp)
        db = base / "estado.db"
        evidencia = base / "evidencia.jsonl"
        cliente = ClienteModelo(transporte=_transporte_falso,
                                reintentos=0, espera_s=0, entorno={})
        estado = Estado(db)
        orquestador = Orquestador(estado, evidencia,
                                  cliente_modelo=cliente)
        encargo_id = 0
        contexto: dict = {}

        def entorno() -> str:
            manifiesto = cargar_manifiesto()
            exigir(manifiesto.clases, "manifiesto benchmark vacío")
            return (f"Optimus {__version__}, Python "
                    f"{platform.python_version()}, SQLite "
                    f"{sqlite3.sqlite_version}, manifiesto "
                    f"{len(manifiesto.clases)} clases")

        def flujo() -> str:
            nonlocal encargo_id
            encargo_id = orquestador.crear_encargo(_contrato())
            for invalido in (float("nan"), float("inf"), 0, -1):
                try:
                    orquestador.fijar_presupuesto(encargo_id, invalido)
                except ValueError:
                    pass
                else:
                    raise AssertionError(
                        f"presupuesto {invalido} aceptado")
            orquestador.fijar_presupuesto(encargo_id, 0.50)
            aprobacion = orquestador.solicitar_aprobacion(
                encargo_id, "10.77.0.1", "explotacion", puerto=3000,
                descripcion=f"prueba token={_SECRETO}")
            exigir(aprobacion.estado == "pendiente",
                   "aprobación no quedó pendiente")
            orquestador.resolver_aprobacion(aprobacion.id,
                                            aprobar=True)
            primera = orquestador.consumir_aprobacion(aprobacion.id)
            exigir(primera.permitido, "primer consumo denegado")
            segunda = orquestador.consumir_aprobacion(aprobacion.id)
            exigir(not segunda.permitido,
                   "aprobación consumida dos veces")
            orquestador.parada_global(encargo_id)
            try:
                Corrida(orquestador, EjecutorSandbox(
                    orquestador)).ejecutar(encargo_id, simulacion=True)
            except ValueError:
                pass
            else:
                raise AssertionError("corrida corrió con parada global")
            orquestador.reanudar(encargo_id)
            estado.registrar_hallazgo(
                encargo_id, "Inyección SQL sintética", "alta",
                descripcion=f"token={_SECRETO}",
                evidencia=(f"Authorization: Bearer {_SECRETO} "
                           "password=no-debe-salir"),
                cwe="CWE-89", host="10.77.0.1", puerto=3000)
            resumen = Corrida(
                orquestador, EjecutorSandbox(orquestador)).ejecutar(
                    encargo_id, simulacion=True,
                    ruta_informe=base / "informe.md",
                    ruta_json=base / "resultado.json",
                    iteraciones=1, distribuidor=True, concurrencia=4)
            exigir(resumen["simulacion"], "no fue simulación")
            exigir(resumen["costo_usd"] == 0,
                   "la simulación gastó modelo")
            informe = (base / "informe.md").read_text(
                encoding="utf-8")
            resultado = (base / "resultado.json").read_text(
                encoding="utf-8")
            for texto in (informe, resultado,
                          db.read_bytes().decode("utf-8", "ignore"),
                          evidencia.read_text(encoding="utf-8")):
                exigir(_SECRETO not in texto
                       and "no-debe-salir" not in texto,
                       "secreto persistido sin redactar")
            ok, errores = verificar_evidencia(evidencia)
            exigir(ok, f"evidencia no verifica: {errores}")
            grafo = sincronizar_grafo(estado, encargo_id)
            exigir(grafo["total_nodos"] >= 3, "grafo vacío")
            vista = vista_grafo(grafo)
            exigir("nodos" in vista, "vista de grafo vacía")
            puntuacion = puntuar(
                cargar_resultado(base / "resultado.json"),
                cargar_manifiesto())
            exigir(puntuacion["total"] >= 1,
                   "benchmark sin hallazgos")
            contexto["informe"] = informe
            return (f"encargo {encargo_id}, acciones "
                    f"{resumen['acciones_totales']}, hallazgos "
                    f"{resumen['hallazgos']}, grafo "
                    f"{grafo['total_nodos']} nodos/"
                    f"{grafo['total_aristas']} aristas, índice "
                    f"{puntuacion.get('indice')}")

        def concurrencia() -> str:
            errores: list[str] = []
            por_hilo = 12 if rapido else 40

            def escribir(n: int) -> None:
                try:
                    otra = Estado(db)
                    try:
                        for j in range(por_hilo):
                            otra.registrar_evento(
                                encargo_id, "accion",
                                f"hilo {n} evento {j}")
                            registrar_evidencia(
                                evidencia, "diagnostico",
                                f"hilo {n} registro {j}")
                    finally:
                        otra.cerrar()
                except Exception as exc:
                    errores.append(repr(exc))

            hilos = [threading.Thread(target=escribir, args=(n,))
                     for n in range(8)]
            for hilo in hilos:
                hilo.start()
            for hilo in hilos:
                hilo.join()
            exigir(not errores, f"errores concurrentes: {errores[:2]}")
            ok, fallos = verificar_evidencia(evidencia)
            exigir(ok, f"cadena rota tras concurrencia: {fallos}")
            return f"8 hilos x {por_hilo} eventos+evidencia, cadena íntegra"

        def datos_grandes() -> str:
            encargos = 4 if rapido else 16
            hallazgos = 80 if rapido else 320
            for n in range(encargos):
                otro = orquestador.crear_encargo(_contrato())
                for j in range(hallazgos // encargos):
                    estado.registrar_hallazgo(
                        otro, f"XSS sintético {n}-{j}", "media",
                        evidencia="evidencia sintética",
                        cwe="CWE-79", host="10.77.0.1", puerto=3000)
                for j in range(20 if rapido else 60):
                    estado.registrar_evento(
                        otro, "accion", f"evento sintético {j}")
            totales = estado.conteos_hallazgos()
            return (f"{encargos} encargos extra, "
                    f"{totales["total"]} hallazgos totales")

        def panel() -> str:
            app = AplicacionWeb(
                estado, orquestador, token="token-diagnostico",
                ruta_resultado=base / "resultado.json",
                directorio_salida=base)
            app.sse_sondeo_s = 0.02
            app.sse_latido_s = 0.05
            # Red AD sintética para que /red-ad tenga datos reales.
            ldif = (
                "dn: CN=svc-lab,CN=Users,DC=lab,DC=local\n"
                "objectClass: user\nsAMAccountName: svc-lab\n"
                "servicePrincipalName: HTTP/lab.local\n"
                "userAccountControl: 512\n\n"
                "dn: CN=Domain Admins,CN=Users,DC=lab,DC=local\n"
                "objectClass: group\nsAMAccountName: Domain Admins\n")
            registrar_resultado(
                estado, encargo_id,
                analizar_importado(ldif, formato="ldap",
                                   host="10.0.0.10"))
            nivel = app.guardar_perfil({
                "nivel": "diagnostico", "modelo": "modelo-lab",
                "base_url": "https://api.example.invalid",
                "precio_entrada": "0", "precio_cache": "0",
                "precio_salida": "0", "variable_clave": "LAB_KEY",
                "requiere_clave": "1", "clave": _CLAVE_PERFIL})
            app.guardar_cadena({"nivel": nivel, "cadena": "eco"})
            prueba = app.probar_perfil(nivel)
            exigir(prueba["texto"] == "ok", "perfil falso no respondió")
            servidor = crear_servidor(app, puerto=0)
            puerto = servidor.server_address[1]
            hilo = threading.Thread(target=servidor.serve_forever,
                                    daemon=True)
            hilo.start()

            def pedir(ruta, metodo="GET", cuerpo=None,
                      cabeceras=None):
                conexion = http.client.HTTPConnection(
                    "127.0.0.1", puerto, timeout=10)
                conexion.request(
                    metodo, ruta, body=cuerpo,
                    headers={"X-Optimus-Token": "token-diagnostico",
                             **(cabeceras or {})})
                respuesta = conexion.getresponse()
                datos = respuesta.read()
                conexion.close()
                return respuesta, datos

            try:
                rutas = ["/", "/encargos", "/aprobaciones",
                         "/hallazgos", "/activos", "/benchmark",
                         "/modelos", "/evidencia", "/wifi", "/host",
                         "/red-ad", "/ajustes",
                         f"/encargo/{encargo_id}", "/api/estado",
                         f"/api/grafo?encargo={encargo_id}",
                         "/api/actividad",
                         "/api/buscar?q=sql"]
                for ruta in rutas:
                    tiempos = []
                    for _ in range(3):
                        inicio = time.perf_counter()
                        respuesta, datos = pedir(ruta)
                        tiempos.append(
                            (time.perf_counter() - inicio) * 1000)
                        exigir(respuesta.status == 200,
                               f"{ruta} -> {respuesta.status}")
                        exigir(_SECRETO.encode() not in datos
                               and _CLAVE_PERFIL.encode() not in datos,
                               f"secreto visible en {ruta}")
                    auditoria.tiempos_web[ruta] = round(
                        median(tiempos), 1)
                    exigir(auditoria.tiempos_web[ruta] < 1000,
                           f"{ruta} lenta: "
                           f"{auditoria.tiempos_web[ruta]} ms")
                _, ingles = pedir("/?lang=en")
                exigir(b"Overview" in ingles or b"Summary" in ingles
                       or b"Engagements" in ingles,
                       "panel EN sin textos en inglés")
                _, ajustes = pedir("/ajustes")
                for tema in (b"claro", b"oscuro", b"medianoche",
                             b"esmeralda", b"contraste"):
                    exigir(tema in ajustes, f"tema {tema} ausente")
                _, buscar = pedir("/api/buscar?q=sql")
                exigir(json.loads(buscar)["resultados"],
                       "Ctrl+K sin resultados")
                conexion = http.client.HTTPConnection(
                    "127.0.0.1", puerto, timeout=5)
                conexion.request(
                    "GET", f"/api/eventos?encargo={encargo_id}",
                    headers={"X-Optimus-Token": "token-diagnostico"})
                respuesta = conexion.getresponse()
                exigir(respuesta.status == 200, "SSE no abrió")
                fragmento = respuesta.read1(65536)
                conexion.close()
                exigir(b"retry:" in fragmento
                       and _SECRETO.encode() not in fragmento,
                       "SSE sin retry o con secreto")
                conexion = http.client.HTTPConnection(
                    "127.0.0.1", puerto, timeout=5)
                conexion.request("GET", "/")
                sin_token = conexion.getresponse()
                sin_token.read()
                conexion.close()
                exigir(sin_token.status == 401,
                       "panel sin token no dio 401")
                conexion = http.client.HTTPConnection(
                    "127.0.0.1", puerto, timeout=5)
                conexion.request(
                    "POST", f"/encargo/{encargo_id}/detener", body="",
                    headers={
                        "Cookie": "optimus_token=token-diagnostico",
                        "Content-Type":
                        "application/x-www-form-urlencoded"})
                respuesta = conexion.getresponse()
                respuesta.read()
                conexion.close()
                exigir(respuesta.status == 403,
                       "POST con cookie sin CSRF no dio 403")
            finally:
                servidor.shutdown()
                servidor.server_close()
            exigir(_CLAVE_PERFIL not in db.read_bytes().decode(
                "utf-8", "ignore"), "clave de perfil persistida")
            peores = sorted(auditoria.tiempos_web.items(),
                            key=lambda x: -x[1])[:3]
            return ("17 rutas ES + EN/temas/Ctrl+K/SSE/CSRF; "
                    "más lentas: " + ", ".join(
                        f"{r} {ms} ms" for r, ms in peores))

        def mcp() -> str:
            servidor = ServidorMCP(estado, orquestador)
            init = servidor.manejar({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {}})
            exigir(init["result"]["serverInfo"]["name"]
                   == "optimus-prime", "MCP initialize falló")
            tools = servidor.manejar({
                "jsonrpc": "2.0", "id": 2,
                "method": "tools/list"})["result"]["tools"]
            exigir(len(tools) >= 8, "MCP con pocas herramientas")
            fuera = servidor.manejar({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "accion_proponer", "arguments": {
                    "encargo_id": encargo_id, "host": "8.8.8.8",
                    "accion": "explotacion", "puerto": 3000}}})
            exigir(not fuera["result"]["structuredContent"]
                   ["permitido"], "MCP permitió fuera de alcance")
            return f"{len(tools)} herramientas, fuera de alcance denegado"

        def fixtures() -> str:
            apk = base / "lab.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr(
                    "AndroidManifest.xml",
                    '<manifest xmlns:android="http://schemas.'
                    'android.com/apk/res/android" '
                    'package="com.example.lab"><application '
                    'android:debuggable="true"/></manifest>')
                z.writestr("classes.dex",
                           f"dex api_key={_SECRETO}".encode())
            movil = analizar_movil(apk)
            exigir(movil["plataforma"] == "android", "APK no analizado")
            elf = base / "lab.bin"
            cabecera = bytearray(256)
            cabecera[:4] = b"\x7fELF"
            cabecera[4] = 2  # 64 bits
            cabecera[5] = 1  # little endian
            elf.write_bytes(bytes(cabecera))
            escritorio = analizar_escritorio(elf)
            exigir(escritorio["formato"] == "elf", "ELF no analizado")
            host = analizar_host(
                "22/tcp open ssh OpenSSH 8.9\n"
                "445/tcp open microsoft-ds\n"
                "| smb-security-mode:\n"
                "|   message_signing: enabled but not required\n",
                "10.77.0.1")
            exigir(host["hallazgos"], "host sin hallazgos")
            csv = (
                "BSSID, First time seen, Last time seen, channel, "
                "Speed, Privacy, Cipher, Authentication, Power, "
                "# beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
                "AA:BB:CC:DD:EE:FF, 2026-12-17 10:00:00, "
                "2026-12-17 10:01:00, 6, 130, WPA2, CCMP, PSK, "
                "-40, 100, 0, 0.0.0.0, 7, CasaLab, \n")
            wifi = analizar_wifi(
                parsear_airodump_csv(csv),
                [{"tipo": "wifi", "valor": "CasaLab",
                  "bssid": "AA:BB:CC:DD:EE:FF"}])
            exigir(wifi["hallazgos"], "WiFi sin hallazgos")
            red = analizar_importado(
                "Nmap scan report for dc01 (10.0.0.10)\n"
                "88/tcp open kerberos-sec\n389/tcp open ldap\n"
                "445/tcp open microsoft-ds\n", formato="nmap")
            exigir(red["hallazgos"], "red AD sin hallazgos")
            texto = json.dumps([movil, escritorio, host, wifi, red],
                               default=str)
            exigir(_SECRETO not in texto, "secreto en fixtures")
            return "APK/ELF/host/WiFi/red-AD sintéticos OK"

        def persistencia() -> str:
            antes = (len(estado.listar_encargos()),
                     estado.conteos_hallazgos()["total"],
                     orquestador.presupuesto_de(encargo_id).tope_usd)
            estado.cerrar()
            reabierto = Estado(db)
            try:
                despues = (
                    len(reabierto.listar_encargos()),
                    reabierto.conteos_hallazgos()["total"],
                    Orquestador(reabierto, evidencia)
                    .presupuesto_de(encargo_id).tope_usd)
                exigir(antes == despues,
                       f"persistencia cambió: {antes} -> {despues}")
                integridad = reabierto._db.execute(
                    "PRAGMA integrity_check").fetchone()[0]
                exigir(integridad == "ok",
                       f"integrity_check={integridad}")
            finally:
                reabierto.cerrar()
            return f"reinicio conserva {antes[0]} encargos/{antes[1]} hallazgos"

        def existente() -> str:
            detalles = []
            if db_existente:
                ruta = Path(db_existente)
                exigir(ruta.exists(), f"no existe {ruta}")
                conexion = sqlite3.connect(
                    f"file:{ruta}?mode=ro", uri=True)
                try:
                    integridad = conexion.execute(
                        "PRAGMA integrity_check").fetchone()[0]
                    encargos = conexion.execute(
                        "SELECT COUNT(*) FROM encargos").fetchone()[0]
                finally:
                    conexion.close()
                exigir(integridad == "ok", "DB existente no íntegra")
                detalles.append(f"DB {encargos} encargos, íntegra")
            if evidencia_existente:
                ok, errores = verificar_evidencia(evidencia_existente)
                exigir(ok, f"evidencia existente: {errores[:2]}")
                detalles.append("evidencia existente íntegra")
            return "; ".join(detalles) or "sin estado existente pedido"

        auditoria.comprobar("entorno y manifiesto", entorno)
        auditoria.comprobar(
            "instalación limpia simulada + CLI ES/EN",
            lambda: _cli_limpia(base))
        auditoria.comprobar(
            "encargo→aprobación→parada→corrida simulada→informe/"
            "evidencia/grafo/benchmark", flujo)
        auditoria.comprobar("concurrencia SQLite/evidencia",
                            concurrencia)
        auditoria.comprobar("datos grandes", datos_grandes)
        auditoria.comprobar(
            "panel rutas/temas/idiomas/SSE/Ctrl+K/aprobaciones/"
            "perfiles/red-AD", panel)
        auditoria.comprobar("MCP", mcp)
        auditoria.comprobar("fixtures móvil/escritorio/host/WiFi/AD",
                            fixtures)
        auditoria.comprobar("persistencia tras reinicio",
                            persistencia)
        auditoria.comprobar("estado existente (solo lectura)",
                            existente)

    ok = all(c.ok for c in auditoria.resultados)
    return {
        "ok": ok,
        "version": __version__,
        "rapido": rapido,
        "comprobaciones": [asdict(c) for c in auditoria.resultados],
        "tiempos_web_ms": auditoria.tiempos_web,
        "limites": [
            "No ejecuta corrida real ni sandbox: eso queda en el VPS "
            "con la clave y el laboratorio del operador.",
            "No prueba un AD real ni hardware WiFi: fixtures "
            "sintéticos.",
            "El lanzador se valida por su suite y por instalación "
            "limpia simulada; optimus-abrir real se confirma en el VPS.",
        ],
    }


def informe_markdown(resultado: dict) -> str:
    lineas = [
        "# Diagnóstico de estabilidad de Optimus Prime",
        "",
        f"- Versión: {resultado['version']}",
        f"- Resultado: {'OK' if resultado['ok'] else 'FALLOS'}",
        "",
        "| Comprobación | Estado | ms | Detalle |",
        "|---|---|---:|---|",
    ]
    for c in resultado["comprobaciones"]:
        detalle = c["detalle"].replace("|", "\\|")
        lineas.append(
            f"| {c['nombre']} | {'OK' if c['ok'] else 'FALLO'} | "
            f"{c['ms']:.1f} | {detalle} |")
    lineas += ["", "## Límites", ""]
    lineas += [f"- {limite}" for limite in resultado["limites"]]
    return "\n".join(lineas) + "\n"
