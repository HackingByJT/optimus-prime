"""Interfaz web en localhost (Fase 7), tipo ARTEX.

Panel en español servido **solo en 127.0.0.1** con la biblioteca
estándar: sin dependencias y sin recursos externos. En el VPS se abre
por túnel SSH (``ssh -L 8790:127.0.0.1:8790 root@IP``); nunca se
expone a internet.

Acceso con token generado al arrancar y mostrado en consola, como
ARTEX: sin token solo se sirve la pantalla de acceso. La web no
amplía el alcance: crear encargos exige contrato válido, cada acción
de una corrida pasa por la misma puerta del CLI/MCP y los topes de
gasto son los mismos.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__
from .ataque import forma_de_ataque
from .benchmark import (MANIFIESTO_DEFECTO, HallazgoBench, Resultado,
                        cargar_manifiesto, cargar_resultado, puntuar)
from .contrato import ContratoInvalido, validar_contrato
from .corrida import Corrida
from .defensa import paquete_defensa
from .grafo import sincronizar_grafo
from .ejecutor_sandbox import CONTENEDOR_DEFECTO, EjecutorSandbox
from .especialistas import Reporte
from .estado import ORDEN_SEVERIDAD, SEVERIDADES, Estado
from .evidencia import verificar as verificar_evidencia
from .modelos import PERFILES
from .orquestador import Orquestador

HOST_DEFECTO = "127.0.0.1"
PUERTO_DEFECTO = 8790
MAX_CUERPO = 1_000_000  # contrato pegado/subido: 1 MB basta y sobra

# Línea base real medida (Fase 4): ARTEX + DeepSeek contra Juice Shop.
LINEA_BASE_ARTEX = {
    "nombre": "ARTEX + DeepSeek",
    "indice": 91.2,
    "hallazgos": 33,
    "costo_usd": 1.43,
    "cobertura_ponderada": 0.964,
}

_TEXTOS = {
    "es": {
        "titulo": "Optimus Prime — panel local",
        "lema": "Agente autónomo de red team profesional · solo uso autorizado",
        "acceso": "Acceso",
        "token_ayuda": "Pega el token mostrado en la consola al arrancar el servidor.",
        "entrar": "Entrar",
        "token_invalido": "Token no válido.",
        "encargos": "Encargos",
        "sin_encargos": "Sin encargos todavía. Crea el primero desde un contrato válido.",
        "nuevo_encargo": "Nuevo encargo desde contrato",
        "contrato_ayuda": "Pega el contrato de alcance en JSON o sube el archivo. Sin contrato válido no se crea nada.",
        "crear": "Crear encargo",
        "subir": "Subir archivo .json",
        "benchmark": "Benchmark honesto",
        "linea_base": "Línea base ARTEX",
        "ultima_corrida": "Última corrida Optimus",
        "sin_datos": "sin datos",
        "modelos": "Modelos por niveles",
        "evidencia": "Evidencia",
        "evidencia_ok": "Cadena SHA-256 íntegra, verificada sin errores.",
        "evidencia_mala": "Cadena SHA-256 NO íntegra",
        "evidencia_ausente": "Sin archivo de evidencia todavía.",
        "estado": "Estado",
        "hallazgos": "Hallazgos",
        "tareas": "Tareas",
        "denegaciones": "Denegaciones de la puerta",
        "presupuesto": "Presupuesto",
        "tope": "Tope",
        "gastado": "Gastado",
        "restante": "Restante",
        "sin_tope": "sin tope fijado",
        "fijar": "Fijar tope (USD)",
        "corrida": "Corrida",
        "simulacion": "Simulación (segura)",
        "real": "Real en sandbox",
        "lanzar": "Lanzar corrida",
        "detener": "Parada global",
        "reanudar": "Reanudar",
        "informe": "Generar informe",
        "como_se_ataca": "Cómo se ataca",
        "como_se_corrige": "Cómo se corrige",
        "confirma": "Confirma el hallazgo",
        "volver": "← Encargos",
        "objetivos": "Objetivos del contrato",
        "eventos": "Eventos recientes",
        "advertencia": "Solo objetivos propios o con autorización escrita. La web no amplía el alcance: manda el contrato.",
        "corriendo": "corrida en curso",
        "clave_presente": "clave en el entorno",
        "clave_ausente": "sin clave en el entorno",
        "gratis": "gratis (local)",
        "grafo": "Grafo de activos",
        "defensa": "Paquete de defensa",
        "prioridad": "Prioridad de corrección",
    },
    "en": {
        "titulo": "Optimus Prime — local panel",
        "lema": "Autonomous professional red-team agent · authorized use only",
        "acceso": "Sign in",
        "token_ayuda": "Paste the token printed in the console when the server started.",
        "entrar": "Enter",
        "token_invalido": "Invalid token.",
        "encargos": "Engagements",
        "sin_encargos": "No engagements yet. Create the first from a valid contract.",
        "nuevo_encargo": "New engagement from contract",
        "contrato_ayuda": "Paste the JSON scope contract or upload the file. Nothing is created without a valid contract.",
        "crear": "Create engagement",
        "subir": "Upload .json file",
        "benchmark": "Honest benchmark",
        "linea_base": "ARTEX baseline",
        "ultima_corrida": "Latest Optimus run",
        "sin_datos": "no data",
        "modelos": "Tiered models",
        "evidencia": "Evidence",
        "evidencia_ok": "SHA-256 chain intact, verified without errors.",
        "evidencia_mala": "SHA-256 chain NOT intact",
        "evidencia_ausente": "No evidence file yet.",
        "estado": "Status",
        "hallazgos": "Findings",
        "tareas": "Tasks",
        "denegaciones": "Gate denials",
        "presupuesto": "Budget",
        "tope": "Cap",
        "gastado": "Spent",
        "restante": "Remaining",
        "sin_tope": "no cap set",
        "fijar": "Set cap (USD)",
        "corrida": "Run",
        "simulacion": "Simulation (safe)",
        "real": "Real in sandbox",
        "lanzar": "Launch run",
        "detener": "Global stop",
        "reanudar": "Resume",
        "informe": "Generate report",
        "como_se_ataca": "How it is attacked",
        "como_se_corrige": "How to fix it",
        "confirma": "Confirms the finding",
        "volver": "← Engagements",
        "objetivos": "Contract targets",
        "eventos": "Recent events",
        "advertencia": "Own targets or written authorization only. The web does not widen scope: the contract rules.",
        "corriendo": "run in progress",
        "clave_presente": "key in environment",
        "clave_ausente": "no key in environment",
        "gratis": "free (local)",
        "grafo": "Asset graph",
        "defensa": "Defense package",
        "prioridad": "Fix priority",
    },
}

_CSS = """
:root{--fondo:#0a1120;--panel:#111c31;--panel2:#16233c;--borde:#26365a;
--texto:#e8eef8;--suave:#9db0cc;--azul:#2f7bff;--rojo:#ff4d4d;
--ambar:#ffb020;--verde:#2ecc71;--critica:#ff3b30;--alta:#ff7a1a;
--media:#ffb020;--baja:#2f7bff;--informativa:#8fa3bf}
*{box-sizing:border-box}body{margin:0;background:var(--fondo);color:var(--texto);
font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.45}
a{color:#7fb0ff}header{background:linear-gradient(120deg,#0b2f6e,#111c31 55%,#5c0d17);
border-bottom:1px solid var(--borde);padding:1rem}
header .fila{max-width:1100px;margin:auto;display:flex;gap:1rem;align-items:center;flex-wrap:wrap}
header img.logo{height:56px;width:auto}header h1{margin:0;font-size:1.5rem;letter-spacing:.04em}
header p{margin:.15rem 0 0;color:var(--suave)}main{max-width:1100px;margin:auto;padding:1rem}
.tarjeta{background:var(--panel);border:1px solid var(--borde);border-radius:12px;
padding:1rem;margin:0 0 1rem}h2{margin:.1rem 0 .7rem;font-size:1.15rem}
.rejilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1rem}
.numero{font-size:1.9rem;font-weight:800}.suave{color:var(--suave)}
table{width:100%;border-collapse:collapse;font-size:.93rem}
th,td{text-align:left;padding:.45rem .5rem;border-bottom:1px solid var(--borde);vertical-align:top}
.insignia{display:inline-block;padding:.08rem .5rem;border-radius:999px;font-size:.78rem;
font-weight:700;color:#0a1120;background:var(--suave)}
.sev-critica{background:var(--critica);color:#fff}.sev-alta{background:var(--alta)}
.sev-media{background:var(--media)}.sev-baja{background:var(--baja);color:#fff}
.sev-informativa{background:var(--informativa)}
button,.boton{background:var(--azul);color:#fff;border:0;border-radius:8px;
padding:.55rem 1rem;font-weight:700;cursor:pointer;display:inline-block;text-decoration:none}
button.peligro{background:var(--rojo)}button.secundario{background:var(--panel2);
border:1px solid var(--borde);color:var(--texto)}
input,select,textarea{background:#0d1730;color:var(--texto);border:1px solid var(--borde);
border-radius:8px;padding:.55rem;width:100%;margin:.3rem 0 .7rem}
textarea{min-height:150px;font-family:ui-monospace,Consolas,monospace;font-size:.85rem}
label{font-weight:600;font-size:.92rem}.fila-form{display:flex;gap:.7rem;flex-wrap:wrap;align-items:end}
.fila-form>div{flex:1;min-width:140px}.aviso{background:#2a1c05;border:1px solid var(--ambar);
border-radius:10px;padding:.7rem 1rem;margin:0 0 1rem}.error{background:#2c0d12;
border:1px solid var(--rojo);border-radius:10px;padding:.7rem 1rem;margin:0 0 1rem}
.ok{background:#0c2a1a;border:1px solid var(--verde);border-radius:10px;
padding:.7rem 1rem;margin:0 0 1rem}
.barra{background:#0d1730;border-radius:999px;height:14px;overflow:hidden}
.barra>i{display:block;height:100%;background:linear-gradient(90deg,var(--azul),var(--verde))}
details{border:1px solid var(--borde);border-radius:10px;padding:.6rem .8rem;margin:.5rem 0;
background:var(--panel2)}summary{cursor:pointer;font-weight:700}
code{background:#0d1730;padding:.1rem .35rem;border-radius:6px;word-break:break-all}
pre{white-space:pre-wrap;word-break:break-word;background:#0d1730;border-radius:8px;padding:.7rem}
footer{color:var(--suave);text-align:center;padding:1.2rem;font-size:.88rem}
.idiomas{margin-left:auto}.idiomas a{margin-left:.6rem}
@media(max-width:640px){header img.logo{height:42px}header h1{font-size:1.2rem}
table{font-size:.85rem}main{padding:.7rem}}
"""


def _esc(valor: object) -> str:
    return html.escape("" if valor is None else str(valor), quote=True)


class AplicacionWeb:
    """Panel local: estado, orquestador y corridas en hilo."""

    def __init__(self, estado: Estado, orquestador: Orquestador, *,
                 token: str | None = None,
                 ruta_resultado: str | Path = "optimus-resultado.json",
                 directorio_salida: str | Path = ".",
                 contenedor: str = CONTENEDOR_DEFECTO,
                 fabrica_corrida: Callable | None = None) -> None:
        self.estado = estado
        self.orquestador = orquestador
        self.token = token or secrets.token_urlsafe(32)
        self.ruta_resultado = Path(ruta_resultado)
        self.directorio_salida = Path(directorio_salida)
        self.contenedor = contenedor
        self._fabrica_corrida = fabrica_corrida or (
            lambda orq: Corrida(
                orq, EjecutorSandbox(orq, contenedor=self.contenedor)))
        self._corridas: dict[int, dict] = {}
        self._lock_corridas = threading.Lock()

    # -- autenticación ----------------------------------------------------

    def token_valido(self, candidato: str | None) -> bool:
        return bool(candidato) and hmac.compare_digest(
            candidato, self.token)

    def csrf(self) -> str:
        return hashlib.sha256(
            f"optimus-csrf:{self.token}".encode()).hexdigest()

    def csrf_valido(self, candidato: str | None) -> bool:
        return bool(candidato) and hmac.compare_digest(
            candidato, self.csrf())

    # -- datos ------------------------------------------------------------

    def resumen_encargo(self, encargo_id: int) -> dict:
        encargo = self.estado.obtener_encargo(encargo_id)
        uso = self.estado.uso_llm(encargo_id)
        return {
            "id": encargo.id, "nombre": encargo.nombre,
            "estado": encargo.estado, "detenido": encargo.detenido,
            "presupuesto_usd": encargo.presupuesto_usd,
            "gastado_usd": uso["gastado_usd"],
            "llamadas": uso["llamadas"],
            "resumen": self.estado.resumen(encargo_id),
            "corrida": self._corridas.get(encargo_id),
        }

    def benchmark(self) -> dict:
        """Línea base ARTEX y última corrida Optimus medible."""
        ultima = None
        try:
            manifiesto = cargar_manifiesto(MANIFIESTO_DEFECTO)
        except Exception:
            manifiesto = None
        if manifiesto is not None:
            resultado = None
            if self.ruta_resultado.exists():
                try:
                    resultado = cargar_resultado(
                        self.ruta_resultado, nombre="Optimus Prime")
                except Exception:
                    resultado = None
            if resultado is None:
                encargos = self.estado.listar_encargos()
                if encargos:
                    ultimo = encargos[-1]
                    hallazgos = self.estado.listar_hallazgos(ultimo.id)
                    if hallazgos:
                        resultado = Resultado(
                            nombre=f"Optimus Prime (encargo {ultimo.id})",
                            hallazgos=[HallazgoBench(
                                titulo=h.titulo, severidad=(
                                    "info" if h.severidad == "informativa"
                                    else h.severidad),
                                con_evidencia=bool(h.evidencia.strip()))
                                for h in hallazgos],
                            costo_usd=self.estado.uso_llm(
                                ultimo.id)["gastado_usd"],
                            fuente="estado del encargo")
            if resultado is not None:
                ultima = puntuar(resultado, manifiesto)
        return {"linea_base": LINEA_BASE_ARTEX, "ultima": ultima}

    def evidencia(self) -> dict:
        ruta = self.orquestador.ruta_evidencia
        if ruta is None or not Path(ruta).exists():
            return {"existe": False, "ok": None, "errores": []}
        ok, errores = verificar_evidencia(ruta)
        return {"existe": True, "ok": ok, "errores": errores,
                "ruta": str(ruta)}

    def modelos(self) -> list[dict]:
        salida = []
        for perfil in PERFILES.values():
            salida.append({
                "nivel": perfil.nivel, "modelo": perfil.modelo,
                "base_url": perfil.base_url,
                "precio_entrada": perfil.precio_entrada,
                "precio_cache": perfil.precio_cache,
                "precio_salida": perfil.precio_salida,
                "requiere_clave": perfil.requiere_clave,
                # Solo si la clave existe en el entorno; nunca su valor.
                "clave_presente": bool(
                    os.environ.get(perfil.variable_clave))
                if perfil.requiere_clave else None,
            })
        return salida

    # -- acciones -----------------------------------------------------------

    def crear_encargo(self, contrato_texto: str,
                      presupuesto: float | None = None) -> int:
        """Contrato pegado/subido: inválido no crea nada."""
        try:
            datos = json.loads(contrato_texto)
        except (json.JSONDecodeError, TypeError) as exc:
            raise ContratoInvalido(
                [f"JSON no válido: {exc}"]) from exc
        contrato = validar_contrato(datos)  # lanza ContratoInvalido
        encargo_id = self.orquestador.crear_encargo(contrato)
        if presupuesto is not None:
            self.orquestador.fijar_presupuesto(encargo_id, presupuesto)
        return encargo_id

    def lanzar_corrida(self, encargo_id: int, *, simulacion: bool = True,
                       iteraciones: int = 3, concurrencia: int = 2,
                       distribuidor: bool = True) -> dict:
        self.estado.obtener_encargo(encargo_id)  # KeyError si no existe
        with self._lock_corridas:
            actual = self._corridas.get(encargo_id)
            if actual and actual["estado"] == "en_curso":
                raise ValueError(
                    f"el encargo {encargo_id} ya tiene una corrida "
                    "en curso")
            registro = {
                "estado": "en_curso",
                "modo": "simulacion" if simulacion else "real",
                "inicio": time.time(), "fin": None,
                "resumen": None, "error": None,
            }
            self._corridas[encargo_id] = registro

        def _correr() -> None:
            try:
                resumen = self._fabrica_corrida(self.orquestador).ejecutar(
                    encargo_id, simulacion=simulacion,
                    ruta_informe=self.directorio_salida
                    / f"informe-{encargo_id}.md",
                    ruta_json=self.ruta_resultado,
                    iteraciones=iteraciones,
                    distribuidor=distribuidor,
                    concurrencia=concurrencia)
                registro.update(estado="completada", resumen={
                    k: resumen.get(k) for k in
                    ("hallazgos", "costo_usd", "duracion_min", "parcial",
                     "informe", "json")})
            except Exception as exc:  # queda visible en el panel
                registro.update(estado="fallida", error=str(exc))
            finally:
                registro["fin"] = time.time()

        threading.Thread(target=_correr, daemon=True,
                         name=f"optimus-corrida-{encargo_id}").start()
        return registro

    def generar_informe(self, encargo_id: int) -> Path:
        destino = self.directorio_salida / f"informe-{encargo_id}.md"
        return Reporte(self.orquestador).guardar_informe(
            encargo_id, destino)


# --------------------------------------------------------------------- HTML

def _pagina(app: AplicacionWeb, lang: str, titulo: str, cuerpo: str) -> bytes:
    t = _TEXTOS[lang]
    documento = f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(titulo)} · Optimus Prime</title>
<link rel="icon" href="/assets/logo.svg">
<style>{_CSS}</style></head><body>
<header><div class="fila">
<img class="logo" src="/assets/logo.svg" alt="Optimus Prime">
<div><h1>OPTIMUS PRIME</h1><p>{_esc(t['lema'])} · v{_esc(__version__)}</p></div>
<nav class="idiomas"><a href="?lang=es">Español</a><a href="?lang=en">English</a></nav>
</div></header>
<main>{cuerpo}</main>
<footer>{_esc(t['advertencia'])}</footer>
</body></html>"""
    return documento.encode("utf-8")


def _login(app: AplicacionWeb, lang: str, error: str = "") -> bytes:
    t = _TEXTOS[lang]
    cuerpo = f"""
<section class="tarjeta" style="max-width:460px;margin:2rem auto">
<h2>{_esc(t['acceso'])}</h2>
{f'<div class="error">{_esc(error)}</div>' if error else ''}
<p class="suave">{_esc(t['token_ayuda'])}</p>
<form method="post" action="/login">
<label for="token">Token</label>
<input id="token" name="token" type="password" autocomplete="current-password" required>
<button type="submit">{_esc(t['entrar'])}</button>
</form></section>"""
    return _pagina(app, lang, t["acceso"], cuerpo)


def _barra(indice: float | None) -> str:
    ancho = 0 if indice is None else max(0.0, min(100.0, indice))
    return f'<div class="barra"><i style="width:{ancho:.1f}%"></i></div>'


def _dashboard(app: AplicacionWeb, lang: str, mensaje: str = "",
               error: str = "") -> bytes:
    t = _TEXTOS[lang]
    encargos = app.estado.listar_encargos()
    filas = []
    for encargo in encargos:
        datos = app.resumen_encargo(encargo.id)
        hallazgos = sum(datos["resumen"]["hallazgos"].values())
        tope = ("US$%.2f" % datos["presupuesto_usd"]
                if datos["presupuesto_usd"] is not None
                else t["sin_tope"])
        corriendo = (datos["corrida"] or {}).get("estado") == "en_curso"
        filas.append(
            f'<tr><td><a href="/encargo/{encargo.id}">#{encargo.id} '
            f'{_esc(encargo.nombre)}</a>'
            f'{" · <strong>" + _esc(t["corriendo"]) + "</strong>" if corriendo else ""}'
            f'</td><td>{_esc(encargo.estado)}'
            f'{" (detenido)" if encargo.detenido else ""}</td>'
            f'<td>{hallazgos}</td><td>{tope}</td>'
            f'<td>US${datos["gastado_usd"]:.4f}</td>'
            f'<td>{datos["resumen"]["denegaciones"]}</td></tr>')
    tabla = (
        f"<table><tr><th>{_esc(t['encargos'])}</th>"
        f"<th>{_esc(t['estado'])}</th><th>{_esc(t['hallazgos'])}</th>"
        f"<th>{_esc(t['tope'])}</th><th>{_esc(t['gastado'])}</th>"
        f"<th>{_esc(t['denegaciones'])}</th></tr>{''.join(filas)}</table>"
        if filas else f'<p class="suave">{_esc(t["sin_encargos"])}</p>')

    bench = app.benchmark()
    base = bench["linea_base"]
    ultima = bench["ultima"]
    if ultima and ultima.get("indice") is not None:
        ultima_html = f"""
<div class="numero">{ultima['indice']:.1f}</div>{_barra(ultima['indice'])}
<p class="suave">{_esc(ultima['nombre'])} · {ultima['total']} hallazgos ·
US${(ultima['costo_usd'] or 0):.4f}</p>"""
    else:
        ultima_html = f'<p class="suave">{_esc(t["sin_datos"])}</p>'

    modelos = "".join(
        f"<tr><td><strong>{_esc(m['nivel'])}</strong></td>"
        f"<td>{_esc(m['modelo'])}</td><td>{_esc(m['base_url'])}</td>"
        f"<td>{_esc(t['gratis']) if not m['requiere_clave'] else 'US$%.3f/M' % m['precio_entrada']}</td>"
        f"<td>{'' if m['clave_presente'] is None else _esc(t['clave_presente'] if m['clave_presente'] else t['clave_ausente'])}</td></tr>"
        for m in app.modelos())

    evidencia = app.evidencia()
    if not evidencia["existe"]:
        evidencia_html = f'<p class="suave">{_esc(t["evidencia_ausente"])}</p>'
    elif evidencia["ok"]:
        evidencia_html = f'<p>✅ {_esc(t["evidencia_ok"])}</p>'
    else:
        evidencia_html = (f'<p>⛔ {_esc(t["evidencia_mala"])}: '
                          f'{_esc("; ".join(evidencia["errores"]))}</p>')

    cuerpo = f"""
{f'<div class="ok">{_esc(mensaje)}</div>' if mensaje else ''}
{f'<div class="error">{_esc(error)}</div>' if error else ''}
<div class="aviso">⚠️ {_esc(t['advertencia'])}</div>
<section class="tarjeta"><h2>{_esc(t['encargos'])}</h2>{tabla}</section>
<section class="tarjeta"><h2>{_esc(t['nuevo_encargo'])}</h2>
<p class="suave">{_esc(t['contrato_ayuda'])}</p>
<form method="post" action="/encargos">
<input type="hidden" name="csrf" value="{app.csrf()}">
<label for="archivo">{_esc(t['subir'])}</label>
<input id="archivo" type="file" accept=".json,application/json">
<label for="contrato">Contrato JSON</label>
<textarea id="contrato" name="contrato" required
 placeholder='{{"nombre": "...", "autorizacion": {{...}}, "objetivos": [...]}}'></textarea>
<div class="fila-form"><div>
<label for="presupuesto">{_esc(t['fijar'])}</label>
<input id="presupuesto" name="presupuesto" type="number" step="0.01" min="0.01"
 placeholder="0.50"></div>
<div><button type="submit">{_esc(t['crear'])}</button></div></div>
</form></section>
<section class="tarjeta"><h2>{_esc(t['benchmark'])}</h2>
<div class="rejilla">
<div><h3>{_esc(t['linea_base'])}</h3>
<div class="numero">{base['indice']:.1f}</div>{_barra(base['indice'])}
<p class="suave">{_esc(base['nombre'])} · {base['hallazgos']} hallazgos ·
~US${base['costo_usd']:.2f}</p></div>
<div><h3>{_esc(t['ultima_corrida'])}</h3>{ultima_html}</div>
</div></section>
<section class="tarjeta"><h2>{_esc(t['modelos'])}</h2>
<table><tr><th>Nivel</th><th>Modelo</th><th>URL</th><th>Entrada</th><th></th></tr>
{modelos}</table></section>
<section class="tarjeta"><h2>{_esc(t['evidencia'])}</h2>{evidencia_html}</section>
<script>
document.getElementById('archivo').addEventListener('change', function (e) {{
  var f = e.target.files[0]; if (!f) return;
  var lector = new FileReader();
  lector.onload = function () {{
    document.getElementById('contrato').value = lector.result;
  }};
  lector.readAsText(f);
}});
</script>"""
    return _pagina(app, lang, t["titulo"], cuerpo)


def _detalle(app: AplicacionWeb, lang: str, encargo_id: int,
             mensaje: str = "", error: str = "") -> bytes:
    t = _TEXTOS[lang]
    datos = app.resumen_encargo(encargo_id)
    encargo = app.estado.obtener_encargo(encargo_id)
    objetivos = app.estado.listar_objetivos(encargo_id)
    tareas = app.estado.listar_tareas(encargo_id)
    hallazgos = app.estado.listar_hallazgos(encargo_id)
    denegaciones = app.estado.listar_eventos(encargo_id, "denegacion")
    eventos = app.estado.listar_eventos(encargo_id)[-20:]
    corrida = datos["corrida"] or {}
    tope = datos["presupuesto_usd"]
    restante = (None if tope is None
                else max(tope - datos["gastado_usd"], 0.0))

    conteo = {s: 0 for s in SEVERIDADES}
    for h in hallazgos:
        conteo[h.severidad] += 1
    resumen_sev = " · ".join(
        f'<span class="insignia sev-{s}">{s} {conteo[s]}</span>'
        for s in SEVERIDADES if conteo[s]) or t["sin_datos"]

    hallazgos_html = []
    for h in sorted(hallazgos,
                    key=lambda x: (ORDEN_SEVERIDAD[x.severidad], x.id)):
        forma = forma_de_ataque({"titulo": h.titulo, "cwe": h.cwe,
                                 "host": h.host, "puerto": h.puerto})
        destino = h.host or "—"
        if h.puerto:
            destino += f":{h.puerto}"
        defensa = paquete_defensa({"titulo": h.titulo,
                                   "severidad": h.severidad,
                                   "cwe": h.cwe})
        pasos = "".join(f"<li>{_esc(p)}</li>"
                        for p in forma["como_se_ataca"])
        correccion = "".join(f"<li>{_esc(p)}</li>"
                             for p in forma["como_se_corrige"])
        hallazgos_html.append(f"""
<details><summary><span class="insignia sev-{_esc(h.severidad)}">
{_esc(h.severidad)}</span> {_esc(h.titulo)}
<span class="suave">({_esc(destino)}{' · ' + _esc(h.cwe) if h.cwe else ''} ·
{_esc(h.estado)})</span></summary>
{f'<p>{_esc(h.descripcion)}</p>' if h.descripcion else ''}
{f'<pre>{_esc(h.evidencia)}</pre>' if h.evidencia else ''}
<h4>{_esc(t['como_se_ataca'])}</h4><ol>{pasos}</ol>
<p><code>{_esc(forma['comando'])}</code></p>
<p><strong>{_esc(t['confirma'])}:</strong> {_esc(forma['confirmacion'])}</p>
<h4>{_esc(t['como_se_corrige'])}</h4><ul>{correccion}</ul>
<h4>{_esc(t['defensa'])}</h4>
<p>{_esc(t['prioridad'])}: <strong>{_esc(defensa['prioridad']['nivel'])}</strong>
· {_esc(defensa['prioridad']['plazo_sugerido'])}</p>
<pre>{_esc(defensa['regla_deteccion'])}</pre>
</details>""")

    tareas_html = "".join(
        f"<tr><td>{x.id}</td><td>{_esc(x.fase)}/{_esc(x.especialista)}</td>"
        f"<td>{_esc(x.titulo)}</td><td>{_esc(x.estado)}</td></tr>"
        for x in tareas)
    objetivos_html = "".join(
        f"<tr><td>{_esc(o.valor)}</td><td>{_esc(o.tipo)}</td>"
        f"<td>{_esc(', '.join(str(p) for p in o.puertos) or '—')}</td>"
        f"<td>{_esc(o.estado)}</td></tr>" for o in objetivos)
    denegaciones_html = "".join(
        f"<li>{_esc(d.creado)} — {_esc(d.detalle)}</li>"
        for d in denegaciones) or f'<li class="suave">{_esc(t["sin_datos"])}</li>'
    eventos_html = "".join(
        f"<li>{_esc(e.creado)} · <strong>{_esc(e.tipo)}</strong> — "
        f"{_esc(e.detalle)}</li>" for e in eventos)

    estado_corrida = ""
    if corrida:
        estado_corrida = (
            f'<p>{_esc(t["corrida"])}: <strong>{_esc(corrida["estado"])}</strong>'
            f' ({_esc(corrida["modo"])})'
            + (f' — {_esc(corrida["error"])}' if corrida.get("error")
               else "")
            + (f' — {corrida["resumen"]["hallazgos"]} hallazgos, '
               f'US${corrida["resumen"]["costo_usd"]:.4f}'
               if corrida.get("resumen") else "")
            + "</p>")

    try:
        grafo = sincronizar_grafo(app.estado, encargo_id)
    except Exception:
        grafo = {"total_nodos": 0, "total_aristas": 0, "nodos": [],
                 "aristas": [], "resumen": {}}
    grafo_nodos = "".join(
        f"<tr><td>{_esc(n['tipo'])}</td><td>{_esc(n['etiqueta'])}</td></tr>"
        for n in grafo["nodos"])
    grafo_aristas = "".join(
        f"<li>{_esc(a['origen'])} --{_esc(a['relacion'])}--&gt; "
        f"{_esc(a['destino'])}</li>" for a in grafo["aristas"])
    grafo_html = f"""
<section class="tarjeta"><h2>{_esc(t['grafo'])}
({grafo['total_nodos']} nodos, {grafo['total_aristas']} aristas)</h2>
<table><tr><th>Tipo</th><th>Nodo</th></tr>{grafo_nodos}</table>
<ul>{grafo_aristas}</ul></section>"""

    cuerpo = f"""
<p><a href="/">{_esc(t['volver'])}</a></p>
{f'<div class="ok">{_esc(mensaje)}</div>' if mensaje else ''}
{f'<div class="error">{_esc(error)}</div>' if error else ''}
<section class="tarjeta"><h2>#{encargo.id} {_esc(encargo.nombre)}</h2>
<p>{_esc(t['estado'])}: <strong>{_esc(encargo.estado)}</strong>
{'· ⛔ detenido' if encargo.detenido else ''}</p>
<p>{resumen_sev}</p>
<p>{_esc(t['presupuesto'])}: {_esc(t['tope'])}
{'US$%.2f' % tope if tope is not None else _esc(t['sin_tope'])} ·
{_esc(t['gastado'])} US${datos['gastado_usd']:.4f}
{f"· {_esc(t['restante'])} US${restante:.4f}" if restante is not None else ''}
· {datos['llamadas']} llamadas</p>
{estado_corrida}
<div class="fila-form">
<form method="post" action="/encargo/{encargo.id}/presupuesto">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div><label>{_esc(t['fijar'])}</label>
<input name="tope" type="number" step="0.01" min="0.01" required
 placeholder="0.50"></div>
<button type="submit">{_esc(t['fijar'])}</button></form>
<form method="post" action="/encargo/{encargo.id}/informe">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button class="secundario" type="submit">{_esc(t['informe'])}</button></form>
<form method="post" action="/encargo/{encargo.id}/detener">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button class="peligro" type="submit">{_esc(t['detener'])}</button></form>
<form method="post" action="/encargo/{encargo.id}/reanudar">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button class="secundario" type="submit">{_esc(t['reanudar'])}</button></form>
</div></section>
<section class="tarjeta"><h2>{_esc(t['corrida'])}</h2>
<form method="post" action="/encargo/{encargo.id}/corrida">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div class="fila-form">
<div><label>Modo</label><select name="modo">
<option value="simulacion">{_esc(t['simulacion'])}</option>
<option value="real">{_esc(t['real'])}</option></select></div>
<div><label>Iteraciones</label>
<input name="iteraciones" type="number" min="1" max="10" value="3"></div>
<div><label>Concurrencia</label>
<input name="concurrencia" type="number" min="1" max="8" value="2"></div>
<div><label><input type="checkbox" name="distribuidor" value="1" checked
 style="width:auto"> Distribuidor</label></div>
<div><button type="submit">{_esc(t['lanzar'])}</button></div>
</div></form></section>
<section class="tarjeta"><h2>{_esc(t['hallazgos'])} ({len(hallazgos)})</h2>
{''.join(hallazgos_html) or f'<p class="suave">{_esc(t["sin_datos"])}</p>'}
</section>
{grafo_html}
<section class="tarjeta"><h2>{_esc(t['objetivos'])}</h2>
<table><tr><th>Objetivo</th><th>Tipo</th><th>Puertos</th><th>{_esc(t['estado'])}</th></tr>
{objetivos_html}</table></section>
<section class="tarjeta"><h2>{_esc(t['tareas'])}</h2>
<table><tr><th>#</th><th>Fase</th><th>Tarea</th><th>{_esc(t['estado'])}</th></tr>
{tareas_html}</table></section>
<section class="tarjeta"><h2>{_esc(t['denegaciones'])} ({len(denegaciones)})</h2>
<ul>{denegaciones_html}</ul></section>
<section class="tarjeta"><h2>{_esc(t['eventos'])}</h2>
<ul>{eventos_html}</ul></section>"""
    return _pagina(app, lang, f"#{encargo.id} {encargo.nombre}", cuerpo)


# ------------------------------------------------------------------- servidor

def _activo(nombre: str) -> bytes:
    """Logo/banner del repo; respaldo propio si no viajan con el paquete."""
    ruta = Path(__file__).resolve().parent.parent / "assets" / nombre
    if ruta.exists():
        return ruta.read_bytes()
    return (b'<svg xmlns="http://www.w3.org/2000/svg" width="120" '
            b'height="80"><rect width="120" height="80" fill="#0b2f6e"/>'
            b'<text x="60" y="46" text-anchor="middle" fill="#ffffff" '
            b'font-family="sans-serif" font-weight="800">OP</text></svg>')


class _Manejador(BaseHTTPRequestHandler):
    server_version = f"OptimusPrime/{__version__}"
    protocol_version = "HTTP/1.1"

    # -- utilidades ---------------------------------------------------------

    @property
    def app(self) -> AplicacionWeb:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, formato: str, *args: object) -> None:
        pass  # sin ruido; el token nunca va en la URL ni en registros

    def _responder(self, codigo: int, cuerpo: bytes,
                   tipo: str = "text/html; charset=utf-8",
                   cabeceras: dict | None = None) -> None:
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(cuerpo)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for clave, valor in (cabeceras or {}).items():
            self.send_header(clave, valor)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(cuerpo)

    def _redirigir(self, destino: str,
                   cabeceras: dict | None = None) -> None:
        self._responder(HTTPStatus.SEE_OTHER, b"",
                        cabeceras={"Location": destino,
                                   **(cabeceras or {})})

    def _idioma(self, consulta: dict) -> str:
        pedido = (consulta.get("lang") or [None])[0]
        if pedido in _TEXTOS:
            return pedido
        galletas = SimpleCookie(self.headers.get("Cookie", ""))
        if "optimus_lang" in galletas:
            valor = galletas["optimus_lang"].value
            if valor in _TEXTOS:
                return valor
        return "es"

    def _autenticado(self) -> bool:
        cabecera = self.headers.get("X-Optimus-Token")
        if self.app.token_valido(cabecera):
            return True
        autorizacion = self.headers.get("Authorization", "")
        if autorizacion.lower().startswith("bearer ") and \
                self.app.token_valido(autorizacion[7:].strip()):
            return True
        galletas = SimpleCookie(self.headers.get("Cookie", ""))
        if "optimus_token" in galletas:
            return self.app.token_valido(
                galletas["optimus_token"].value)
        return False

    def _formulario(self) -> dict[str, str]:
        largo = int(self.headers.get("Content-Length") or 0)
        if largo > MAX_CUERPO:
            raise ValueError("cuerpo demasiado grande")
        crudo = self.rfile.read(largo) if largo else b""
        datos = parse_qs(crudo.decode("utf-8", "replace"),
                         keep_blank_values=True)
        return {clave: valores[0] for clave, valores in datos.items()}

    def _exigir_csrf(self, formulario: dict) -> bool:
        # Con cabecera de token no hay CSRF posible; con cookie, sí.
        if self.app.token_valido(self.headers.get("X-Optimus-Token")):
            return True
        return self.app.csrf_valido(formulario.get("csrf"))

    # -- rutas ----------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 (nombre de la stdlib)
        url = urlparse(self.path)
        consulta = parse_qs(url.query)
        lang = self._idioma(consulta)
        ruta = url.path.rstrip("/") or "/"
        cabeceras = {}
        if (consulta.get("lang") or [None])[0] in _TEXTOS:
            cabeceras["Set-Cookie"] = (
                f"optimus_lang={lang}; Path=/; SameSite=Strict")
        if ruta in ("/assets/logo.svg", "/assets/banner.svg"):
            self._responder(HTTPStatus.OK,
                            _activo(Path(ruta).name),
                            "image/svg+xml", cabeceras)
            return
        if not self._autenticado():
            self._responder(HTTPStatus.UNAUTHORIZED,
                            _login(self.app, lang), cabeceras=cabeceras)
            return
        try:
            if ruta == "/":
                mensaje = (consulta.get("mensaje") or [""])[0]
                error = (consulta.get("error") or [""])[0]
                self._responder(
                    HTTPStatus.OK,
                    _dashboard(self.app, lang, mensaje, error),
                    cabeceras=cabeceras)
            elif ruta == "/api/estado":
                datos = {
                    "version": __version__,
                    "encargos": [self.app.resumen_encargo(e.id)
                                 for e in self.app.estado.listar_encargos()],
                    "benchmark": self.app.benchmark(),
                    "evidencia": self.app.evidencia(),
                    "modelos": self.app.modelos(),
                }
                self._responder(
                    HTTPStatus.OK,
                    json.dumps(datos, ensure_ascii=False,
                               default=str).encode("utf-8"),
                    "application/json; charset=utf-8", cabeceras)
            elif ruta.startswith("/encargo/"):
                encargo_id = int(ruta.split("/")[2])
                mensaje = (consulta.get("mensaje") or [""])[0]
                error = (consulta.get("error") or [""])[0]
                self._responder(
                    HTTPStatus.OK,
                    _detalle(self.app, lang, encargo_id, mensaje, error),
                    cabeceras=cabeceras)
            else:
                self._responder(HTTPStatus.NOT_FOUND,
                                b"404", "text/plain; charset=utf-8")
        except KeyError:
            self._responder(HTTPStatus.NOT_FOUND, b"404",
                            "text/plain; charset=utf-8")
        except (ValueError, IndexError):
            self._responder(HTTPStatus.BAD_REQUEST, b"400",
                            "text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        ruta = url.path.rstrip("/") or "/"
        lang = self._idioma(parse_qs(url.query))
        try:
            formulario = self._formulario()
        except ValueError as exc:
            self._responder(HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                            str(exc).encode(), "text/plain; charset=utf-8")
            return
        if ruta == "/login":
            if self.app.token_valido(formulario.get("token")):
                self._redirigir("/", {
                    "Set-Cookie":
                        f"optimus_token={self.app.token}; Path=/; "
                        "HttpOnly; SameSite=Strict"})
            else:
                self._responder(
                    HTTPStatus.UNAUTHORIZED,
                    _login(self.app, lang, _TEXTOS[lang]["token_invalido"]))
            return
        if not self._autenticado():
            self._responder(HTTPStatus.UNAUTHORIZED, _login(self.app, lang))
            return
        if not self._exigir_csrf(formulario):
            self._responder(HTTPStatus.FORBIDDEN, b"CSRF",
                            "text/plain; charset=utf-8")
            return
        try:
            if ruta == "/encargos":
                presupuesto = formulario.get("presupuesto", "").strip()
                encargo_id = self.app.crear_encargo(
                    formulario.get("contrato", ""),
                    float(presupuesto) if presupuesto else None)
                self._redirigir(f"/encargo/{encargo_id}")
                return
            partes = ruta.split("/")  # ['', 'encargo', id, accion]
            if len(partes) == 4 and partes[1] == "encargo":
                encargo_id = int(partes[2])
                accion = partes[3]
                if accion == "presupuesto":
                    self.app.orquestador.fijar_presupuesto(
                        encargo_id, float(formulario["tope"]))
                    self._redirigir(f"/encargo/{encargo_id}")
                elif accion == "corrida":
                    self.app.lanzar_corrida(
                        encargo_id,
                        simulacion=formulario.get("modo") != "real",
                        iteraciones=max(1, min(10, int(
                            formulario.get("iteraciones") or 3))),
                        concurrencia=max(1, min(8, int(
                            formulario.get("concurrencia") or 2))),
                        distribuidor=formulario.get(
                            "distribuidor") == "1")
                    self._redirigir(f"/encargo/{encargo_id}")
                elif accion == "detener":
                    self.app.orquestador.parada_global(encargo_id)
                    self._redirigir(f"/encargo/{encargo_id}")
                elif accion == "reanudar":
                    self.app.orquestador.reanudar(encargo_id)
                    self._redirigir(f"/encargo/{encargo_id}")
                elif accion == "informe":
                    destino = self.app.generar_informe(encargo_id)
                    self._responder(
                        HTTPStatus.OK, destino.read_bytes(),
                        "text/markdown; charset=utf-8",
                        {"Content-Disposition":
                         f'attachment; filename="{destino.name}"'})
                else:
                    self._responder(HTTPStatus.NOT_FOUND, b"404",
                                    "text/plain; charset=utf-8")
                return
            self._responder(HTTPStatus.NOT_FOUND, b"404",
                            "text/plain; charset=utf-8")
        except ContratoInvalido as exc:
            self._responder(
                HTTPStatus.BAD_REQUEST,
                _dashboard(self.app, lang,
                           error="Contrato NO válido: "
                                 + "; ".join(exc.errores)))
        except KeyError:
            self._responder(HTTPStatus.NOT_FOUND, b"404",
                            "text/plain; charset=utf-8")
        except (ValueError, TypeError) as exc:
            self._responder(
                HTTPStatus.BAD_REQUEST,
                _dashboard(self.app, lang, error=str(exc)))


def crear_servidor(app: AplicacionWeb, puerto: int = PUERTO_DEFECTO,
                   host: str = HOST_DEFECTO) -> ThreadingHTTPServer:
    """Servidor atado a loopback; cualquier otro host se rechaza."""
    if host != HOST_DEFECTO:
        raise ValueError(
            "la interfaz web solo escucha en 127.0.0.1; en el VPS se "
            "abre por túnel SSH, nunca expuesta a internet")
    servidor = ThreadingHTTPServer((host, puerto), _Manejador)
    servidor.app = app  # type: ignore[attr-defined]
    servidor.daemon_threads = True
    return servidor


def servir_web(estado: Estado, orquestador: Orquestador,
               puerto: int = PUERTO_DEFECTO,
               contenedor: str = CONTENEDOR_DEFECTO) -> int:
    """Arranca el panel y muestra el token en consola, como ARTEX."""
    app = AplicacionWeb(estado, orquestador, contenedor=contenedor)
    servidor = crear_servidor(app, puerto=puerto)
    print("Optimus Prime — panel local (solo 127.0.0.1)")
    print(f"  URL:   http://127.0.0.1:{puerto}/")
    print(f"  Token: {app.token}")
    print("  En el VPS, desde tu PC: "
          f"ssh -L {puerto}:127.0.0.1:{puerto} root@IP-DEL-VPS")
    print("  Ctrl+C para detener.", flush=True)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nPanel detenido.")
    finally:
        servidor.server_close()
    return 0
