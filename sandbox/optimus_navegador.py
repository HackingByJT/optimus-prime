#!/usr/bin/env python3
"""Navegador headless acotado de Optimus Prime (Fase 16).

Corre SOLO dentro del sandbox, tras la puerta del contrato y con el
egress ya limitado al objetivo. No acepta shell ni flags libres: la
única entrada es la URL semilla del contrato y límites numéricos.

Hace crawl del DOM ya renderizado por JavaScript (mismo host/puerto,
rutas SPA con fragmento incluidas) y sondas DOM XSS con un marcador
inocuo que solo escribe un atributo ``data-optimus-dom`` en el propio
documento si el payload se ejecuta. No roba sesión, no exfiltra, no
envía formularios POST ni toca enlaces de salida/borrado.

Salida: un JSON compacto por stdout. Si Chromium no está en la
imagen, ``disponible: false`` y código 3 (degradación honesta).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse, urlunparse

CANDIDATOS = ("chromium", "chromium-browser", "google-chrome",
              "google-chrome-stable", "chrome")
PARAMS_COMUNES = ("q", "search", "query", "buscar", "busqueda", "name",
                  "nombre", "term", "keyword", "texto")
_RUTA_PELIGROSA = re.compile(
    r"(logout|sign[-_]?out|delete|eliminar|borrar|destroy|remove)",
    re.I)
_MAX_SALIDA = 7400


def encontrar_chromium() -> str | None:
    propio = os.environ.get("OPTIMUS_CHROMIUM", "").strip()
    if propio and os.path.isfile(propio) and os.access(propio, os.X_OK):
        return propio
    for nombre in CANDIDATOS:
        ruta = shutil.which(nombre)
        if ruta:
            return ruta
    return None


def payload(marcador: str) -> str:
    """Payload inocuo: solo marca el propio <html> si se ejecuta."""
    return ('"><svg onload="document.documentElement'
            f".setAttribute('data-optimus-dom','{marcador}')\">")


def confirmado(html: str, marcador: str) -> bool:
    """True solo si el JS corrió y escribió el atributo en <html>.

    La reflexión escapada del payload no produce este atributo, así
    que no cuenta como confirmación.
    """
    return bool(re.search(
        r"<html[^>]*\bdata-optimus-dom=[\"']" + re.escape(marcador)
        + r"[\"']", html or "", re.I))


def _puerto(u) -> int:
    return u.port or (443 if u.scheme == "https" else 80)


def _misma(url: str, base: str) -> bool:
    u, b = urlparse(url), urlparse(base)
    return (u.scheme in ("http", "https")
            and (u.hostname or "").lower() == (b.hostname or "").lower()
            and _puerto(u) == _puerto(b)
            and not u.username and not u.password)


def normalizar_renderizada(url: str, base: str) -> str | None:
    """URL del DOM renderizado, solo mismo host/puerto.

    Conserva fragmentos de ruta SPA (``#/buscar``) porque ahí vive
    el flujo JS; descarta anclas simples y recursos estáticos.
    """
    if not url or url.startswith(("javascript:", "mailto:", "tel:",
                                   "data:", "blob:")):
        return None
    u = urlparse(urljoin(base, url.strip()))
    if not _misma(u.geturl(), base):
        return None
    if u.path.lower().endswith((".png", ".jpg", ".jpeg", ".gif",
                                 ".svg", ".ico", ".woff", ".woff2",
                                 ".pdf", ".zip", ".css")):
        return None
    fragmento = u.fragment if u.fragment.startswith("/") else ""
    return urlunparse((u.scheme, u.netloc, u.path or "/", "",
                       u.query, fragmento))


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.enlaces: list[str] = []
        self.scripts: list[str] = []
        self.formularios: list[dict] = []
        self.titulo = ""
        self._form = None
        self._en_titulo = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._en_titulo = True
        if tag == "a" and a.get("href"):
            self.enlaces.append(a["href"])
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag == "form":
            self._form = {"accion": a.get("action", ""),
                          "metodo": (a.get("method") or "get").lower(),
                          "campos": []}
        if self._form is not None and tag in ("input", "select",
                                              "textarea") and a.get("name"):
            self._form["campos"].append({
                "nombre": a["name"],
                "tipo": (a.get("type") or "text").lower(),
                "valor": a.get("value", "")})

    def handle_data(self, data):
        if self._en_titulo:
            self.titulo += data

    def handle_endtag(self, tag):
        if tag == "title":
            self._en_titulo = False
        if tag == "form" and self._form is not None:
            self.formularios.append(self._form)
            self._form = None


def extraer_renderizado(html: str, url: str) -> dict:
    p = _Parser()
    try:
        p.feed(html or "")
    except Exception:
        pass
    enlaces: list[str] = []
    for crudo in p.enlaces:
        n = normalizar_renderizada(crudo, url)
        if n and n not in enlaces and not _RUTA_PELIGROSA.search(
                urlparse(n).path):
            enlaces.append(n)
    scripts: list[str] = []
    for crudo in p.scripts:
        n = normalizar_renderizada(crudo, url)
        if n and n not in scripts:
            scripts.append(n)
    formularios = []
    for f in p.formularios:
        destino = normalizar_renderizada(f["accion"] or url, url)
        if destino:
            formularios.append({**f, "accion": destino})
    return {"titulo": " ".join(p.titulo.split())[:160],
            "enlaces": enlaces[:40], "scripts": scripts[:20],
            "formularios": formularios[:10]}


def _con_param(url: str, nombre: str, valor: str) -> str:
    u = urlparse(url)
    q = dict(parse_qsl(u.query, keep_blank_values=True))
    q[nombre] = valor
    return urlunparse((u.scheme, u.netloc, u.path, "",
                       urlencode(q), u.fragment))


def urls_sonda(paginas: list[dict], formularios: list[dict],
               marcador: str, maximo: int) -> list[dict]:
    """Sondas DOM XSS: query existente, comunes, fragmento y GET."""
    carga = payload(marcador)
    sondas: list[dict] = []
    vistas: set[str] = set()

    def add(url, fuente, parametro):
        if url not in vistas and len(sondas) < maximo:
            vistas.add(url)
            sondas.append({"url": url, "fuente": fuente,
                           "parametro": parametro})

    urls = [p["url"] for p in paginas]
    for url in urls:
        u = urlparse(url)
        for nombre, _ in parse_qsl(u.query, keep_blank_values=True)[:8]:
            add(_con_param(url, nombre, carga), "query", nombre)
    for url in urls[:4]:
        for nombre in PARAMS_COMUNES:
            add(_con_param(url, nombre, carga), "query-comun", nombre)
        u = urlparse(url)
        base = urlunparse((u.scheme, u.netloc, u.path, "", u.query, ""))
        add(base + "#" + quote(carga, safe=""), "fragmento", "#")
        add(base + "#/" + quote(carga, safe=""), "fragmento-ruta", "#/")
    for f in formularios:
        if f.get("metodo") != "get":
            continue
        campos = [c for c in f.get("campos", [])
                  if c.get("tipo") in ("text", "search", "")]
        for campo in campos[:4]:
            datos = {c["nombre"]: (c.get("valor") or "optimus")
                     for c in f.get("campos", [])
                     if c.get("tipo") not in ("password", "file",
                                              "hidden", "submit")}
            datos[campo["nombre"]] = carga
            u = urlparse(f["accion"])
            destino = urlunparse((u.scheme, u.netloc, u.path, "",
                                  urlencode(datos), ""))
            add(destino, "formulario-get", campo["nombre"])
    return sondas[:maximo]


def _limpiar_perfil(ruta: str) -> None:
    """Borra el perfil temporal de Chromium sin lanzar excepción.

    Con ``--headless=new`` Chromium deja procesos que siguen escribiendo
    en ``Default/Cache`` un instante tras el dump; un ``rmtree`` normal
    (o el ``__exit__`` de ``TemporaryDirectory``) lanzaría entonces
    ``OSError: [Errno 39] Directory not empty`` y mataría el envoltorio
    DESPUÉS de haber hecho el crawl, sin imprimir el JSON. Se reintenta
    unas veces y, si queda algún archivo bloqueado, se ignora (el perfil
    vive en tmpfs acotado del sandbox)."""
    for _ in range(5):
        try:
            shutil.rmtree(ruta, ignore_errors=True)
        except OSError:
            pass
        if not os.path.exists(ruta):
            return
        time.sleep(0.2)


def _matar_arbol(proc) -> None:
    """Mata TODO el grupo de procesos de Chromium.

    Con ``--headless=new`` Chromium deja procesos hijos sueltos tras el
    dump; si no se matan, se acumulan dentro del sandbox hasta agotar el
    límite de PIDs y entonces ``docker exec`` falla con "procReady not
    received" y aborta la corrida. Se lanza en su propio grupo
    (``start_new_session``) para poder matarlo entero."""
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def visitar(chromium: str, url: str, espera_ms: int,
            timeout_s: float = 20.0) -> tuple[str, str]:
    """Dump del DOM renderizado; devuelve (html, error_acotado)."""
    perfil = tempfile.mkdtemp(prefix="optimus-chrome-")
    proc = None
    try:
        argv = [chromium, "--headless=new", "--dump-dom",
                "--no-sandbox", "--disable-gpu",
                "--disable-dev-shm-usage", "--disable-extensions",
                "--disable-background-networking", "--disable-sync",
                "--disable-default-apps", "--no-first-run",
                "--mute-audio", "--hide-scrollbars",
                f"--user-data-dir={perfil}",
                f"--virtual-time-budget={max(espera_ms, 500)}",
                url]
        try:
            proc = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, start_new_session=True)
            salida, err = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            _matar_arbol(proc)
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            return "", "timeout de Chromium"
        except OSError as exc:
            return "", f"no se pudo lanzar Chromium: {exc}"
        error = ""
        if proc.returncode != 0 and not salida:
            error = (err or "").strip()[-300:]
        return salida or "", error
    finally:
        # Chromium headless=new deja hijos sueltos aunque el proceso
        # principal haya terminado: matar el grupo evita agotar PIDs.
        _matar_arbol(proc)
        _limpiar_perfil(perfil)


def _acotar(resultado: dict) -> dict:
    """JSON bajo el tope de salida del ejecutor (evidencia íntegra)."""
    while len(json.dumps(resultado, ensure_ascii=False)) > _MAX_SALIDA:
        recorto = False
        for pagina in resultado.get("paginas", []):
            for clave in ("enlaces", "scripts", "formularios"):
                if len(pagina.get(clave, [])) > 3:
                    pagina[clave] = pagina[clave][:3]
                    recorto = True
        if recorto:
            continue
        if len(resultado.get("paginas", [])) > 4:
            resultado["paginas"] = resultado["paginas"][:4]
            continue
        if len(resultado.get("sondas", [])) > 8:
            resultado["sondas"] = [
                s for s in resultado["sondas"] if s.get("confirmado")
            ] + [s for s in resultado["sondas"]
                 if not s.get("confirmado")][:4]
            continue
        break
    return resultado


def ejecutar(semilla: str, ritmo: int, max_paginas: int,
             max_sondas: int, espera_ms: int,
             chromium: str | None = None) -> tuple[dict, int]:
    chromium = chromium or encontrar_chromium()
    if not chromium:
        return ({"disponible": False, "estado": "sin_chromium",
                 "motivo": "Chromium no está en la imagen sandbox; "
                           "reconstruye el sandbox (optimus-abrir) o "
                           "sigue con las sondas curl",
                 "paginas": [], "sondas": []}, 3)
    marcador = "optimus-dom-" + secrets.token_hex(4)
    pausa = 1.0 / max(ritmo, 1)
    cola = [semilla]
    visitadas: list[dict] = []
    formularios: list[dict] = []
    errores: list[str] = []
    while cola and len(visitadas) < max_paginas:
        url = cola.pop(0)
        if any(p["url"] == url for p in visitadas):
            continue
        html, error = visitar(chromium, url, espera_ms)
        if error and not html:
            errores.append(f"{url}: {error}"[:220])
            continue
        superficie = extraer_renderizado(html, url)
        visitadas.append({"url": url, **superficie})
        for f in superficie["formularios"]:
            if f not in formularios:
                formularios.append(f)
        for enlace in superficie["enlaces"]:
            if enlace not in cola and not any(
                    p["url"] == enlace for p in visitadas):
                cola.append(enlace)
        if cola and len(visitadas) < max_paginas:
            time.sleep(pausa)
    sondas = []
    for sonda in urls_sonda(visitadas, formularios, marcador,
                            max_sondas):
        time.sleep(pausa)
        html, error = visitar(chromium, sonda["url"], espera_ms)
        sondas.append({**sonda,
                       "confirmado": confirmado(html, marcador),
                       "error": error[:160] if error and not html else ""})
    resultado = {
        "disponible": True, "estado": "ejecutado",
        "chromium": os.path.basename(chromium),
        "marcador": marcador,
        "paginas": visitadas,
        "formularios": formularios[:10],
        "sondas": sondas,
        "confirmadas": sum(1 for s in sondas if s["confirmado"]),
        "errores": errores[:6],
    }
    return _acotar(resultado), 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="optimus-navegador")
    parser.add_argument("--url", required=True)
    parser.add_argument("--ritmo", type=int, default=2)
    parser.add_argument("--max-paginas", type=int, default=8)
    parser.add_argument("--max-sondas", type=int, default=16)
    parser.add_argument("--espera-ms", type=int, default=3000)
    args = parser.parse_args(argv)
    u = urlparse(args.url)
    if u.scheme not in ("http", "https") or not u.hostname \
            or u.username or u.password:
        print(json.dumps({"disponible": False, "estado": "url_invalida",
                          "motivo": "URL semilla no válida",
                          "paginas": [], "sondas": []}))
        return 2
    resultado, codigo = ejecutar(
        args.url, ritmo=min(max(args.ritmo, 1), 20),
        max_paginas=min(max(args.max_paginas, 1), 30),
        max_sondas=min(max(args.max_sondas, 0), 60),
        espera_ms=min(max(args.espera_ms, 0), 10000))
    print(json.dumps(resultado, ensure_ascii=False,
                     separators=(",", ":")))
    return codigo


if __name__ == "__main__":
    sys.exit(main())
