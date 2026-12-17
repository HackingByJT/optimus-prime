"""Post-explotación de laboratorio autorizada (Fase 13).

Convierte hallazgos AD/web ya confirmados en cadenas de impacto
deterministas: qué podría hacer un atacante tras entrar, cómo se
demuestra el impacto sin dañar y cómo se limpia. Frontera dura:
solo con contrato vigente que permita ``post_explotacion`` y solo
sobre hosts del contrato. Nunca exfiltración, destrucción,
persistencia real, relay/coerción/DCSync ni credenciales en claro;
las pruebas de impacto son marcadores inocuos (.invalid), lecturas
de identidad/alcance y canarios reversibles con limpieza declarada.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

from .red_ad import redactar_evidencia

ESQUEMA = "optimus-post-explotacion/1"
ACCION_REQUERIDA = "post_explotacion"
PROHIBIDO_SIEMPRE = ("exfiltracion", "destruccion_datos", "dos",
                     "persistencia", "salir_del_alcance")
# Resultado real medido por el operador en su VPS (2026-12-17).
RESULTADO_AD_LAB = {"esperados": 15, "detectados": 15, "porcentaje": 100.0,
                    "fecha": "2026-12-17", "version": "0.18.5"}


class ErrorPostExplotacion(ValueError):
    """Contrato o datos que no autorizan la fase."""


# (id, patrones, titulo, impacto, prueba_segura, limpieza)
_REGLAS = [
    ("asrep-roast", ("as-rep", "asrep", "preautenticación", "preautenticacion"),
     "AS-REP roasting → credencial crackeable fuera de línea",
     "Una cuenta sin preautenticación entrega material Kerberos que se "
     "ataca fuera de línea; si la clave es débil, entra como ese usuario.",
     "Solicitar solo el AS-REP de la cuenta de laboratorio y registrar "
     "únicamente que existe (hash redactado, nunca completo).",
     "Sin cambios en el objetivo; rotar la clave de la cuenta de prueba."),
    ("kerberoast", ("spn", "kerberoast"),
     "Kerberoasting → cuenta de servicio comprometida",
     "Un SPN permite pedir un ticket de servicio y atacar su clave "
     "fuera de línea; las cuentas de servicio suelen tener privilegios.",
     "Pedir el ticket del SPN de laboratorio y guardar solo metadatos "
     "(cuenta, cifrado), sin el ticket completo.",
     "Sin cambios; rotar la clave de la cuenta de servicio de prueba."),
    ("delegacion", ("delegación", "delegacion"),
     "Abuso de delegación → suplantación hacia servicios",
     "La delegación mal acotada permite actuar en nombre de otro "
     "usuario ante servicios, hasta escalar a administrador del dominio.",
     "Verificar por LDAP el alcance de la delegación (solo lectura) y "
     "dibujar la ruta; no ejecutar la suplantación.",
     "Sin cambios; retirar la delegación de laboratorio al cerrar."),
    ("smb-relay", ("firma smb", "smb-signing", "signing"),
     "SMB sin firma → relay de autenticación",
     "Sin firma SMB, una autenticación capturada puede reenviarse a "
     "otro host y entrar sin conocer la clave.",
     "Confirmar con nmap smb-security-mode que la firma no se exige; "
     "no capturar ni reenviar autenticaciones reales.",
     "Sin cambios en el objetivo."),
    ("smbv1", ("smbv1", "nt lm 0.12"),
     "SMBv1 → superficie de explotación remota antigua",
     "SMBv1 expone fallos históricos de ejecución remota y facilita "
     "movimiento lateral entre equipos viejos.",
     "Confirmar dialectos con nmap smb-protocols (solo lectura).",
     "Sin cambios; desactivar SMBv1 en el laboratorio al cerrar."),
    ("ldap-anonimo", ("ldap anónimo", "ldap anonimo", "bind simple",
                      "ldap en claro", "ldap-anonimo", "bind-simple"),
     "LDAP anónimo/en claro → mapa completo del dominio",
     "La enumeración LDAP entrega usuarios, grupos, SPN y políticas: "
     "el mapa para elegir la ruta de escalada más corta.",
     "Bind anónimo de laboratorio y conteo de objetos (sin volcar "
     "atributos sensibles ni claves).",
     "Sin cambios en el objetivo."),
    ("secreto-descripcion", ("secreto", "descripción", "descripcion"),
     "Secreto en descripción → acceso directo",
     "Una clave escrita en la descripción de una cuenta es acceso "
     "inmediato con los privilegios de esa cuenta.",
     "Registrar solo que el patrón existe (valor redactado) y probar "
     "la cuenta de laboratorio con whoami de solo lectura.",
     "Borrar el secreto de la descripción y rotar la clave."),
    ("cuenta-privilegiada", ("privilegiada", "domain admins", "privilegio"),
     "Cuenta privilegiada débil → control del dominio",
     "Si la cuenta privilegiada cae (clave débil, sin expiración o "
     "PASSWD_NOTREQD), el dominio entero queda comprometido.",
     "Verificar membresía y política por LDAP (solo lectura); nunca "
     "usar la cuenta real fuera del laboratorio.",
     "Sin cambios; endurecer la cuenta de laboratorio al cerrar."),
    ("gpo", ("gpo", "group policy", "política de grupo", "politica"),
     "GPO débil → ejecución en equipos del dominio",
     "Quien controla una GPO enlazada ejecuta código/configuración en "
     "los equipos que la aplican: movimiento lateral masivo.",
     "Listar GPO y enlaces por LDAP/SYSVOL en solo lectura; no "
     "modificar ninguna política.",
     "Sin cambios; retirar la GPO de laboratorio al cerrar."),
    ("clave-debil", ("passwd_notreqd", "nunca expira", "pwd-nunca",
                     "passwd-notreqd", "contraseña débil"),
     "Política de claves débil → adivinación y reutilización",
     "Claves sin expiración o no requeridas facilitan adivinación, "
     "rociado y reutilización entre servicios.",
     "Leer la política por LDAP (solo lectura) y contrastarla con el "
     "mínimo recomendado; sin rociar claves reales.",
     "Sin cambios en el objetivo."),
    ("sqli", ("inyección sql", "inyeccion sql", "sqli"),
     "SQLi → lectura de la base de datos de la aplicación",
     "La inyección permite leer datos de la aplicación y, según el "
     "motor, escribir archivos o ejecutar comandos.",
     "Diferencial booleano sobre un registro propio de laboratorio, "
     "con conteos redactados; sin volcar tablas.",
     "Borrar el registro de laboratorio creado."),
    ("xss", ("xss", "cross-site scripting"),
     "XSS almacenado → sesión de quien visita",
     "El script almacenado corre en el navegador de otros usuarios "
     "y puede actuar con su sesión.",
     "Marcador inocuo .invalid en contenido propio; verificar que se "
     "sirve sin ejecutar acciones sobre terceros.",
     "Borrar el contenido de laboratorio con el marcador."),
    ("ssrf", ("ssrf",),
     "SSRF → red interna desde el servidor",
     "El servidor pide URLs del atacante: alcanza servicios internos "
     "y metadatos que no están expuestos.",
     "Pedir solo el loopback del propio blanco con marcador de "
     "versión; nunca destinos de terceros.",
     "Borrar el recurso de laboratorio creado por la sonda."),
    ("idor", ("idor", "control de acceso", "bola"),
     "IDOR/BOLA → datos de otros usuarios",
     "Cambiar el identificador expone objetos ajenos sin autorización.",
     "Acceder solo a dos cuentas propias de laboratorio y comparar; "
     "sin leer datos de usuarios reales.",
     "Borrar las cuentas/objetos de laboratorio."),
    ("auth-jwt", ("jwt", "autenticación", "autenticacion", "sesión",
                  "sesion"),
     "Sesión/JWT débil → suplantación de usuario",
     "Tokens predecibles o sin expiración permiten entrar como otro "
     "usuario, incluido un administrador.",
     "Emitir un token de la cuenta propia de laboratorio y verificar "
     "firma/expiración localmente; sin usar sesiones ajenas.",
     "Cerrar la sesión de laboratorio e invalidar el token."),
    ("subida-rce", ("subida", "upload", "rce", "ejecución remota",
                    "ejecucion remota", "comando"),
     "Subida/RCE → ejecución en el servidor",
     "Ejecutar código en el servidor da acceso a su red interna y a "
     "las credenciales que el proceso pueda leer.",
     "Canario de texto .invalid que solo devuelve un marcador fijo; "
     "sin shell, sin persistencia y sin leer archivos del sistema.",
     "Borrar el canario y verificar que ya no responde."),
]


def _texto_hallazgo(h: dict) -> str:
    return " ".join(str(h.get(k, "")) for k in
                    ("titulo", "clase", "descripcion", "evidencia")).lower()


def verificar_autorizacion(contrato, ahora=None) -> None:
    if not contrato.vigente(ahora):
        raise ErrorPostExplotacion(
            "contrato fuera de ventana: post-explotación denegada")
    if not contrato.permite_accion(ACCION_REQUERIDA):
        raise ErrorPostExplotacion(
            "el contrato no permite post_explotacion: denegado")
    for prohibida in ("exfiltracion", "destruccion_datos"):
        if prohibida not in contrato.acciones_prohibidas:
            raise ErrorPostExplotacion(
                f"el contrato debe prohibir {prohibida} para esta fase")


def _cadenas(hallazgos: list[dict], contrato) -> tuple[list[dict], list[dict]]:
    cadenas, fuera = [], []
    for h in hallazgos:
        if not isinstance(h, dict):
            continue
        host = h.get("host")
        if host and not contrato.permite_objetivo(str(host),
                                                   h.get("puerto")):
            fuera.append({"titulo": h.get("titulo"), "host": host,
                          "motivo": "fuera del contrato"})
            continue
        texto = _texto_hallazgo(h)
        for cid, patrones, titulo, impacto, prueba, limpieza in _REGLAS:
            if any(p in texto for p in patrones):
                cadenas.append({
                    "id": cid, "titulo": titulo,
                    "severidad": h.get("severidad", "media"),
                    "host": host, "hallazgo": h.get("titulo"),
                    "impacto": impacto,
                    "pasos": [
                        {"fase": "entrada", "accion": redactar_evidencia(
                            h.get("titulo", ""), 200)},
                        {"fase": "prueba_segura", "accion": prueba},
                        {"fase": "limpieza", "accion": limpieza}],
                    "limites": list(PROHIBIDO_SIEMPRE),
                    "estado": "impacto_demostrable_sin_dano"})
                break
    # Deduplicar por (id, host) conservando la severidad mayor.
    orden = {"critica": 0, "alta": 1, "media": 2, "baja": 3}
    unicas: dict[tuple, dict] = {}
    for c in cadenas:
        clave = (c["id"], c["host"])
        if clave not in unicas or orden.get(c["severidad"], 9) < \
                orden.get(unicas[clave]["severidad"], 9):
            unicas[clave] = c
    return sorted(unicas.values(),
                  key=lambda c: (orden.get(c["severidad"], 9), c["id"])), fuera


def plan_post_explotacion(contrato, datos: dict, ahora=None) -> dict:
    """Plan determinista desde hallazgos (dict con hallazgos/rutas_da)."""
    verificar_autorizacion(contrato, ahora)
    if not isinstance(datos, dict):
        raise ErrorPostExplotacion("datos: objeto JSON obligatorio")
    hallazgos = datos.get("hallazgos") or []
    if not isinstance(hallazgos, list):
        raise ErrorPostExplotacion("hallazgos: lista obligatoria")
    cadenas, fuera = _cadenas(hallazgos, contrato)
    rutas = []
    for ruta in datos.get("rutas_da") or []:
        if isinstance(ruta, dict) and ruta.get("texto"):
            rutas.append({"tipo": "escalada_ad",
                          "saltos": ruta.get("saltos"),
                          "texto": redactar_evidencia(ruta["texto"], 300),
                          "prueba_segura": "Ruta calculada del grafo; "
                          "no se ejecuta la escalada real.",
                          "limpieza": "Sin cambios en el objetivo."})
    ids = {c["id"] for c in cadenas}
    if {"ldap-anonimo", "asrep-roast"} <= ids or \
            {"ldap-anonimo", "kerberoast"} <= ids:
        rutas.append({"tipo": "cadena_compuesta",
                      "texto": "Enumeración LDAP → material Kerberos → "
                               "cuenta comprometida → movimiento lateral",
                      "prueba_segura": "Cada eslabón se prueba por "
                      "separado con su marcador; sin encadenar acceso real.",
                      "limpieza": "Rotar claves de laboratorio y borrar "
                                  "marcadores."})
    if {"smb-relay", "gpo"} <= ids:
        rutas.append({"tipo": "cadena_compuesta",
                      "texto": "SMB sin firma → relay → GPO → equipos "
                               "del dominio",
                      "prueba_segura": "Solo confirmación de firma y "
                      "enlaces GPO en lectura; sin relay real.",
                      "limpieza": "Sin cambios en el objetivo."})
    plan = {
        "esquema": ESQUEMA, "contrato": contrato.nombre,
        "generado": datetime.now(timezone.utc).isoformat(),
        "cadenas": cadenas, "rutas": rutas, "fuera_de_alcance": fuera,
        "limpieza_global": [
            "Borrar marcadores/canarios .invalid y cuentas de laboratorio.",
            "Rotar claves de cuentas de prueba tocadas.",
            "Detener el laboratorio (detener.sh) y verificar sin puertos "
            "públicos."],
        "prohibido_siempre": list(PROHIBIDO_SIEMPRE),
        "benchmark_ad_lab": dict(RESULTADO_AD_LAB),
    }
    canonico = json.dumps({k: plan[k] for k in
                           ("cadenas", "rutas", "fuera_de_alcance")},
                          ensure_ascii=False, sort_keys=True)
    plan["evidencia_sha256"] = hashlib.sha256(
        canonico.encode("utf-8")).hexdigest()
    return plan


def benchmark_sintetico(contrato, ahora=None) -> dict:
    """Fixture determinista: cada regla debe producir su cadena."""
    hallazgos = [{"titulo": patrones[0], "severidad": "alta",
                  "host": None} for _, patrones, *_ in _REGLAS]
    plan = plan_post_explotacion(contrato, {"hallazgos": hallazgos}, ahora)
    detectadas = {c["id"] for c in plan["cadenas"]}
    esperadas = {r[0] for r in _REGLAS}
    return {"esperadas": len(esperadas), "detectadas": len(detectadas),
            "faltantes": sorted(esperadas - detectadas),
            "porcentaje": round(100.0 * len(detectadas) /
                                len(esperadas), 1),
            "benchmark_ad_lab": dict(RESULTADO_AD_LAB)}


def informe_markdown(plan: dict) -> str:
    lineas = ["# Post-explotación de laboratorio — Optimus Prime", "",
              f"- Contrato: {plan['contrato']}",
              f"- Cadenas de impacto: {len(plan['cadenas'])}",
              f"- Rutas: {len(plan['rutas'])}",
              f"- Evidencia SHA-256: `{plan['evidencia_sha256']}`",
              f"- Benchmark AD-Lab real: "
              f"{plan['benchmark_ad_lab']['detectados']}/"
              f"{plan['benchmark_ad_lab']['esperados']} "
              f"({plan['benchmark_ad_lab']['porcentaje']}%)", "",
              "> Solo laboratorio o encargo contratado con "
              "post_explotacion en el contrato. Sin exfiltración, "
              "destrucción ni persistencia real.", ""]
    for c in plan["cadenas"]:
        lineas += [f"## [{c['severidad']}] {c['titulo']}", "",
                   c["impacto"], ""]
        for paso in c["pasos"]:
            lineas.append(f"- **{paso['fase']}**: {paso['accion']}")
        lineas.append("")
    if plan["rutas"]:
        lineas += ["## Rutas de escalada / movimiento lateral", ""]
        for r in plan["rutas"]:
            lineas.append(f"- {r['texto']} · Prueba segura: "
                          f"{r['prueba_segura']} · Limpieza: {r['limpieza']}")
        lineas.append("")
    lineas += ["## Limpieza global", ""]
    lineas += [f"- {item}" for item in plan["limpieza_global"]]
    return "\n".join(lineas) + "\n"


def registrar_plan(estado, encargo_id: int, plan: dict) -> dict:
    """Guarda un hallazgo resumen + nodos de cadena en el encargo."""
    estado.obtener_encargo(encargo_id)
    estado.registrar_hallazgo(
        encargo_id, "Post-explotación de laboratorio: cadenas de impacto",
        "informativa",
        descripcion=f"{len(plan['cadenas'])} cadenas y "
                    f"{len(plan['rutas'])} rutas demostradas sin daño; "
                    "limpieza declarada por cadena.",
        evidencia=f"sha256={plan['evidencia_sha256']}",
        cwe=None, host=None, puerto=None)
    nodos = 0
    for c in plan["cadenas"]:
        estado.registrar_nodo_grafo(
            encargo_id, "cadena_impacto", c["id"], c["titulo"],
            {"severidad": c["severidad"], "host": c["host"]})
        nodos += 1
    return {"cadenas_registradas": nodos}
