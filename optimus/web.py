"""Interfaz web profesional en localhost (Fase 9).

Rediseño completo del panel de la Fase 7 tras compararlo con ARTEX:
barra lateral con secciones, tarjetas KPI, gráficas SVG propias,
feed de actividad, hallazgos filtrables, grafo de activos visual,
benchmark, modelos, evidencia, WiFi y ajustes. Diseño propio de
Optimus Prime —sin copiar código ni marca de ARTEX—, oscuro premium,
responsive, solo biblioteca estándar y sin recursos externos.

Sigue servido **solo en 127.0.0.1** con token generado al arrancar y
mostrado en consola; en el VPS se abre por túnel SSH. La web no
amplía el alcance: crear encargos exige contrato válido y cada acción
pasa por la misma puerta y topes del CLI/MCP.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import itertools
import json
import math
import os
import secrets
import threading
import time
from collections import Counter
from collections.abc import Callable
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__
from .ataque import forma_de_ataque
from .benchmark import (MANIFIESTO_DEFECTO, HallazgoBench, Resultado,
                        cargar_manifiesto, cargar_resultado, clasificar,
                        puntuar)
from .contrato import ContratoInvalido, validar_contrato
from .corrida import Corrida
from .defensa import clase_defensa, paquete_defensa
from .ejecutor_sandbox import CONTENEDOR_DEFECTO, EjecutorSandbox
from .especialistas import Reporte
from .estado import ORDEN_SEVERIDAD, SEVERIDADES, Estado
from .evidencia import verificar as verificar_evidencia
from .grafo import sincronizar_grafo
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

_COLORES_SEV = {
    "critica": "#ff3b30", "alta": "#ff7a1a", "media": "#ffb020",
    "baja": "#2f7bff", "informativa": "#8fa3bf",
}
_COLORES_NODO = {
    "objetivo": "#2f7bff", "servicio": "#00c2a8", "endpoint": "#7c5cff",
    "hallazgo": "#ff7a1a", "credencial_laboratorio": "#ff3b30",
}

_TEXTOS = {
    "es": {
        "titulo": "Optimus Prime — panel local",
        "lema": "Agente autónomo de red team profesional",
        "solo_autorizado": "Solo uso autorizado",
        "acceso": "Acceso",
        "token_ayuda": "Pega el token mostrado en la consola al arrancar el servidor.",
        "entrar": "Entrar",
        "token_invalido": "Token no válido.",
        "resumen": "Resumen",
        "encargos": "Encargos",
        "hallazgos": "Hallazgos",
        "activos": "Activos / Grafo",
        "benchmark": "Benchmark",
        "modelos": "Modelos",
        "evidencia": "Evidencia",
        "wifi": "WiFi",
        "host": "Máquina / PC",
        "ajustes": "Ajustes",
        "buscar": "Buscar hallazgos, títulos, CWE…",
        "buscar_btn": "Buscar",
        "estado_sistema": "Estado del sistema",
        "actualizado": "Datos del estado local · sin recursos externos",
        "kpi_encargos": "Encargos activos",
        "kpi_hallazgos": "Hallazgos confirmados",
        "kpi_nodos": "Nodos del grafo",
        "kpi_gasto": "Gasto / tope",
        "kpi_costo": "Costo por hallazgo",
        "por_severidad": "Hallazgos por severidad",
        "por_clase": "Hallazgos por clase",
        "benchmark_honesto": "Benchmark honesto",
        "linea_base": "Línea base ARTEX",
        "ultima_corrida": "Última corrida Optimus",
        "sin_datos": "sin datos",
        "feed": "Actividad reciente",
        "sin_eventos": "Sin eventos todavía.",
        "top_hallazgos": "Hallazgos más graves",
        "encargos_recientes": "Encargos recientes",
        "ver_todo": "Ver todo",
        "sin_encargos": "Sin encargos todavía. Crea el primero desde un contrato válido.",
        "nuevo_encargo": "Nuevo encargo desde contrato",
        "contrato_ayuda": "Pega el contrato de alcance en JSON o sube el archivo. Sin contrato válido no se crea nada.",
        "crear": "Crear encargo",
        "subir": "Subir archivo .json",
        "estado": "Estado",
        "tareas": "Tareas",
        "progreso": "Progreso",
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
        "filtrar": "Filtrar",
        "severidad": "Severidad",
        "clase": "Clase",
        "encargo": "Encargo",
        "todas": "Todas",
        "todos": "Todos",
        "sin_hallazgos": "Ningún hallazgo coincide con el filtro.",
        "destino": "Destino",
        "evidencia_ok": "Cadena SHA-256 íntegra, verificada sin errores.",
        "evidencia_mala": "Cadena SHA-256 NO íntegra",
        "evidencia_ausente": "Sin archivo de evidencia todavía.",
        "registros": "registros encadenados",
        "sandbox": "Sandbox",
        "egress": "Egress",
        "egress_nota": "solo al contrato; se verifica al aplicar, no desde la web",
        "clave_modelo": "Clave del modelo",
        "presente": "presente (valor nunca mostrado)",
        "ausente": "ausente en el entorno",
        "modelos_niveles": "Modelos por niveles",
        "uso_acumulado": "Uso acumulado",
        "llamadas": "llamadas",
        "entrada": "Entrada",
        "cache": "Caché",
        "salida": "Salida",
        "wifi_titulo": "Auditoría WiFi autorizada",
        "wifi_nota": "Solo redes propias o contratadas declaradas en el contrato por SSID/BSSID. Sin desautenticación: deauth es DoS y está prohibido siempre.",
        "wifi_local": "La captura corre en el agente local con adaptador en modo monitor; el VPS no tiene adaptador WiFi. Aquí se ven los objetivos WiFi del contrato y sus hallazgos.",
        "wifi_sin": "Sin objetivos WiFi en los contratos actuales.",
        "host_titulo": "Auditoría de máquina/PC autorizada",
        "host_nota": "Solo la máquina del contrato o la propia con el agente local de solo lectura. Sin explotación de terceros, sin movimiento lateral no contratado y sin credenciales ajenas.",
        "host_local": "Remota: nmap seguro contra la IP del contrato. Propia: python3 -m optimus host agente-local y luego host importar optimus-host.json.",
        "ajustes_titulo": "Ajustes del panel",
        "version": "Versión",
        "escucha": "Escucha",
        "contenedor": "Contenedor sandbox",
        "ruta_evidencia": "Ruta de evidencia",
        "ruta_resultado": "JSON de benchmark",
        "seguridad": "Seguridad del panel",
        "seguridad_nota": "Token en consola, cookie HttpOnly SameSite=Strict, CSRF en formularios, CSP sin recursos externos y solo loopback. El token nunca se muestra en la web.",
        "idioma": "Idioma",
        "distribucion": "Distribución por tipo",
        "nodos": "Nodos",
        "aristas": "Aristas",
        "relacion": "Relación",
        "tipo": "Tipo",
        "cobertura": "Cobertura ponderada",
        "con_evidencia": "Con evidencia",
        "metodologia": "Índice transparente 0-100: cobertura ponderada 60, evidencia 25, profundidad crítica/alta 15. Sin datos no se inventa ganador.",
        "historial": "Índice por encargo",
        "grafo_leyenda": "Leyenda",
        "grafo_filtros": "Filtros",
        "grafo_detalle": "Detalle del nodo",
        "grafo_clic_nodo": "Haz clic en un nodo para ver su detalle y conexiones.",
        "grafo_ayuda": "Arrastra para mover · rueda o pellizca para zoom · clic en un nodo para detalle · doble clic en un grupo de endpoints para expandirlo",
        "grafo_clave": "Clave",
        "grafo_conexiones": "Conexiones",
        "grafo_sin_conexiones": "Sin conexiones registradas.",
        "grafo_miembros": "Endpoints del grupo",
        "grafo_expandir": "Expandir grupo",
        "grafo_colapsar": "Colapsar grupo",
        "grafo_agrupar": "Agrupar endpoints por prefijo",
        "grafo_zoom_mas": "Acercar",
        "grafo_zoom_menos": "Alejar",
        "grafo_zoom_restablecer": "Restablecer vista",
        "grafo_truncado": "Mostrando {mostrados} de {total} nodos (límite de render); la tabla completa sigue abajo.",
        "nodo_objetivo": "Objetivo",
        "nodo_servicio": "Servicio",
        "nodo_endpoint": "Endpoint",
        "nodo_hallazgo": "Hallazgo",
        "nodo_credencial_laboratorio": "Credencial de laboratorio",
        "nodo_grupo_endpoint": "Grupo de endpoints",
    },
    "en": {
        "titulo": "Optimus Prime — local panel",
        "lema": "Autonomous professional red-team agent",
        "solo_autorizado": "Authorized use only",
        "acceso": "Sign in",
        "token_ayuda": "Paste the token printed in the console when the server started.",
        "entrar": "Enter",
        "token_invalido": "Invalid token.",
        "resumen": "Overview",
        "encargos": "Engagements",
        "hallazgos": "Findings",
        "activos": "Assets / Graph",
        "benchmark": "Benchmark",
        "modelos": "Models",
        "evidencia": "Evidence",
        "wifi": "WiFi",
        "host": "Machine / PC",
        "ajustes": "Settings",
        "buscar": "Search findings, titles, CWE…",
        "buscar_btn": "Search",
        "estado_sistema": "System status",
        "actualizado": "Local state data · no external resources",
        "kpi_encargos": "Active engagements",
        "kpi_hallazgos": "Confirmed findings",
        "kpi_nodos": "Graph nodes",
        "kpi_gasto": "Spend / cap",
        "kpi_costo": "Cost per finding",
        "por_severidad": "Findings by severity",
        "por_clase": "Findings by class",
        "benchmark_honesto": "Honest benchmark",
        "linea_base": "ARTEX baseline",
        "ultima_corrida": "Latest Optimus run",
        "sin_datos": "no data",
        "feed": "Recent activity",
        "sin_eventos": "No events yet.",
        "top_hallazgos": "Most severe findings",
        "encargos_recientes": "Recent engagements",
        "ver_todo": "View all",
        "sin_encargos": "No engagements yet. Create the first from a valid contract.",
        "nuevo_encargo": "New engagement from contract",
        "contrato_ayuda": "Paste the JSON scope contract or upload the file. Nothing is created without a valid contract.",
        "crear": "Create engagement",
        "subir": "Upload .json file",
        "estado": "Status",
        "tareas": "Tasks",
        "progreso": "Progress",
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
        "filtrar": "Filter",
        "severidad": "Severity",
        "clase": "Class",
        "encargo": "Engagement",
        "todas": "All",
        "todos": "All",
        "sin_hallazgos": "No finding matches the filter.",
        "destino": "Target",
        "evidencia_ok": "SHA-256 chain intact, verified without errors.",
        "evidencia_mala": "SHA-256 chain NOT intact",
        "evidencia_ausente": "No evidence file yet.",
        "registros": "chained records",
        "sandbox": "Sandbox",
        "egress": "Egress",
        "egress_nota": "contract-only; verified when applied, not from the web",
        "clave_modelo": "Model key",
        "presente": "present (value never shown)",
        "ausente": "absent from environment",
        "modelos_niveles": "Tiered models",
        "uso_acumulado": "Accumulated usage",
        "llamadas": "calls",
        "entrada": "Input",
        "cache": "Cache",
        "salida": "Output",
        "wifi_titulo": "Authorized WiFi audit",
        "wifi_nota": "Own or contracted networks only, declared in the contract by SSID/BSSID. No deauthentication: deauth is DoS and always prohibited.",
        "wifi_local": "Capture runs on the local agent with a monitor-mode adapter; the VPS has no WiFi adapter. Contract WiFi targets and their findings show here.",
        "wifi_sin": "No WiFi targets in current contracts.",
        "host_titulo": "Authorized machine/PC audit",
        "host_nota": "Contracted machine only, or your own with the read-only local agent. No third-party exploitation, no uncontracted lateral movement, no other people's credentials.",
        "host_local": "Remote: safe nmap against the contract IP. Own: python3 -m optimus host local-agent, then host import optimus-host.json.",
        "ajustes_titulo": "Panel settings",
        "version": "Version",
        "escucha": "Listening",
        "contenedor": "Sandbox container",
        "ruta_evidencia": "Evidence path",
        "ruta_resultado": "Benchmark JSON",
        "seguridad": "Panel security",
        "seguridad_nota": "Console token, HttpOnly SameSite=Strict cookie, CSRF on forms, CSP with no external resources, loopback only. The token is never shown on the web.",
        "idioma": "Language",
        "distribucion": "Distribution by type",
        "nodos": "Nodes",
        "aristas": "Edges",
        "relacion": "Relation",
        "tipo": "Type",
        "cobertura": "Weighted coverage",
        "con_evidencia": "With evidence",
        "metodologia": "Transparent 0-100 index: weighted coverage 60, evidence 25, critical/high depth 15. No data, no invented winner.",
        "historial": "Index by engagement",
        "grafo_leyenda": "Legend",
        "grafo_filtros": "Filters",
        "grafo_detalle": "Node detail",
        "grafo_clic_nodo": "Click a node to see its detail and connections.",
        "grafo_ayuda": "Drag to pan · wheel or pinch to zoom · click a node for detail · double-click an endpoint group to expand it",
        "grafo_clave": "Key",
        "grafo_conexiones": "Connections",
        "grafo_sin_conexiones": "No recorded connections.",
        "grafo_miembros": "Endpoints in group",
        "grafo_expandir": "Expand group",
        "grafo_colapsar": "Collapse group",
        "grafo_agrupar": "Group endpoints by prefix",
        "grafo_zoom_mas": "Zoom in",
        "grafo_zoom_menos": "Zoom out",
        "grafo_zoom_restablecer": "Reset view",
        "grafo_truncado": "Showing {mostrados} of {total} nodes (render limit); the full table is below.",
        "nodo_objetivo": "Target",
        "nodo_servicio": "Service",
        "nodo_endpoint": "Endpoint",
        "nodo_hallazgo": "Finding",
        "nodo_credencial_laboratorio": "Lab credential",
        "nodo_grupo_endpoint": "Endpoint group",
    },
}

# Iconos SVG propios (trazo, currentColor), sin recursos externos.
_ICONOS = {
    "resumen": '<rect x="3" y="3" width="8" height="8" rx="2"/><rect x="13" y="3" width="8" height="8" rx="2"/><rect x="3" y="13" width="8" height="8" rx="2"/><rect x="13" y="13" width="8" height="8" rx="2"/>',
    "encargos": '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M3 13h18"/>',
    "hallazgos": '<path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17.5v.5"/>',
    "activos": '<circle cx="6" cy="6" r="3"/><circle cx="18" cy="8" r="3"/><circle cx="9" cy="18" r="3"/><path d="M8.5 7.5 15 8M7.5 8.8 8.5 15M16 10.5 11 16"/>',
    "benchmark": '<path d="M4 20V10M10 20V4M16 20v-8M22 20H2"/>',
    "modelos": '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    "evidencia": '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6l7-3z"/><path d="m9 12 2 2 4-4"/>',
    "wifi": '<path d="M2 9c6-5 14-5 20 0M5 13c4-3.5 10-3.5 14 0M8.5 16.5c2-1.7 5-1.7 7 0"/><circle cx="12" cy="20" r="1" fill="currentColor"/>',
    "host": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    "ajustes": '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M19.1 4.9 17 7M7 17l-2.1 2.1"/>',
}

_NAV = (
    ("/", "resumen"), ("/encargos", "encargos"),
    ("/hallazgos", "hallazgos"), ("/activos", "activos"),
    ("/benchmark", "benchmark"), ("/modelos", "modelos"),
    ("/evidencia", "evidencia"), ("/wifi", "wifi"),
    ("/host", "host"),
    ("/ajustes", "ajustes"),
)

_CSS = """
:root{--fondo:#070d1a;--fondo2:#0a1326;--panel:#0e1930;--panel2:#12213e;
--borde:#1e3260;--borde2:#2a4478;--texto:#e9effa;--suave:#93a7c9;
--tenue:#64789c;--azul:#2f7bff;--cian:#00c2a8;--rojo:#ff4d4d;
--ambar:#ffb020;--verde:#2ecc71;--critica:#ff3b30;--alta:#ff7a1a;
--media:#ffb020;--baja:#2f7bff;--informativa:#8fa3bf;
--sombra:0 10px 30px rgba(0,0,0,.45)}
*{box-sizing:border-box}html{scrollbar-color:#2a4478 #070d1a}
body{margin:0;background:radial-gradient(1100px 520px at 85% -10%,#14305e 0,transparent 55%),radial-gradient(800px 420px at -10% 0,#3a0d1c 0,transparent 50%),var(--fondo);
color:var(--texto);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.45}
a{color:#82b4ff;text-decoration:none}a:hover{text-decoration:underline}
.disposicion{display:grid;grid-template-columns:252px minmax(0,1fr);min-height:100vh}
.lateral{position:sticky;top:0;height:100vh;overflow:auto;padding:1.1rem .9rem;
background:linear-gradient(180deg,rgba(10,22,45,.96),rgba(7,13,26,.98));
border-right:1px solid var(--borde);display:flex;flex-direction:column;gap:1rem}
.marca{display:flex;gap:.75rem;align-items:center;padding:.2rem .3rem}
.marca img{height:52px;width:auto;filter:drop-shadow(0 4px 14px rgba(47,123,255,.45))}
.marca h1{margin:0;font-size:1.12rem;letter-spacing:.09em;line-height:1.1}
.marca p{margin:.2rem 0 0;color:var(--suave);font-size:.76rem}
.sello{display:inline-block;margin-top:.35rem;padding:.08rem .5rem;border-radius:999px;
border:1px solid #6b4a08;background:#2a1c05;color:#ffcf6b;font-size:.7rem;font-weight:700}
nav.menu{display:flex;flex-direction:column;gap:.25rem}
nav.menu a{display:flex;align-items:center;gap:.65rem;padding:.58rem .7rem;border-radius:10px;
color:var(--suave);font-weight:600;border:1px solid transparent}
nav.menu a svg{width:19px;height:19px;flex:none}
nav.menu a:hover{background:var(--panel2);color:var(--texto);text-decoration:none}
nav.menu a.activo{background:linear-gradient(90deg,rgba(47,123,255,.28),rgba(0,194,168,.14));
border-color:var(--borde2);color:#fff}
nav.menu .conteo{margin-left:auto;background:#0d1730;border:1px solid var(--borde);
border-radius:999px;padding:0 .45rem;font-size:.74rem;color:var(--suave)}
.lateral .pie{margin-top:auto;color:var(--tenue);font-size:.78rem;padding:0 .3rem}
.principal{min-width:0;display:flex;flex-direction:column}
.barra-superior{position:sticky;top:0;z-index:5;display:flex;gap:1rem;align-items:center;
flex-wrap:wrap;padding:.8rem 1.4rem;background:rgba(7,13,26,.86);
backdrop-filter:blur(10px);border-bottom:1px solid var(--borde)}
.barra-superior h2{margin:0;font-size:1.28rem}
.barra-superior .sub{color:var(--suave);font-size:.84rem}
.buscador{display:flex;gap:.45rem;margin-left:auto;flex:1;max-width:460px}
.buscador input{margin:0}
.estado-pill{display:inline-flex;align-items:center;gap:.4rem;border:1px solid var(--borde);
background:var(--panel);border-radius:999px;padding:.32rem .7rem;font-size:.8rem;color:var(--suave)}
.punto{width:8px;height:8px;border-radius:50%;background:var(--verde);box-shadow:0 0 8px var(--verde)}
.punto.malo{background:var(--rojo);box-shadow:0 0 8px var(--rojo)}
.idiomas a{margin-left:.55rem;font-weight:600}
main{padding:1.3rem 1.4rem 2rem;max-width:1440px;width:100%;margin:auto}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(205px,1fr));gap:1rem;margin:0 0 1rem}
.kpi{background:linear-gradient(160deg,var(--panel2),var(--panel));border:1px solid var(--borde);
border-radius:16px;padding:1rem 1.1rem;box-shadow:var(--sombra)}
.kpi .etiqueta{color:var(--suave);font-size:.8rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em}
.kpi .numero{font-size:2.15rem;font-weight:850;line-height:1.15;margin:.25rem 0}
.kpi .detalle{color:var(--suave);font-size:.86rem}
.rejilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:1rem}
.rejilla.ancha{grid-template-columns:repeat(auto-fit,minmax(430px,1fr))}
.tarjeta{background:linear-gradient(170deg,rgba(18,33,62,.72),rgba(14,25,48,.96));
border:1px solid var(--borde);border-radius:16px;padding:1.05rem 1.15rem;
margin:0 0 1rem;box-shadow:var(--sombra)}
.tarjeta h3,.tarjeta h2{margin:.05rem 0 .8rem;font-size:1.05rem}
.tarjeta .cab{display:flex;align-items:center;gap:.7rem}.tarjeta .cab a{margin-left:auto;font-size:.86rem}
.suave{color:var(--suave)}.tenue{color:var(--tenue)}.numero{font-size:2rem;font-weight:850}
.tabla-envoltura{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:.92rem}
th,td{text-align:left;padding:.5rem .55rem;border-bottom:1px solid rgba(30,50,96,.75);vertical-align:top}
th{color:var(--suave);font-size:.76rem;text-transform:uppercase;letter-spacing:.05em}
tr:hover td{background:rgba(47,123,255,.05)}
.insignia{display:inline-block;padding:.1rem .55rem;border-radius:999px;font-size:.76rem;
font-weight:800;color:#0a1120;background:var(--suave);white-space:nowrap}
.sev-critica{background:var(--critica);color:#fff}.sev-alta{background:var(--alta)}
.sev-media{background:var(--media)}.sev-baja{background:var(--baja);color:#fff}
.sev-informativa{background:var(--informativa)}
.chip{display:inline-block;border:1px solid var(--borde2);background:#0d1730;color:var(--suave);
border-radius:999px;padding:.12rem .6rem;margin:.12rem .2rem .12rem 0;font-size:.8rem}
button,.boton{background:linear-gradient(120deg,#2f7bff,#1c5fe0);color:#fff;border:0;border-radius:9px;
padding:.56rem 1rem;font-weight:750;cursor:pointer;display:inline-block;text-decoration:none}
button:hover,.boton:hover{filter:brightness(1.12);text-decoration:none}
button.peligro{background:linear-gradient(120deg,#ff4d4d,#c81e2b)}
button.secundario{background:var(--panel2);border:1px solid var(--borde2);color:var(--texto)}
input,select,textarea{background:#0a152c;color:var(--texto);border:1px solid var(--borde2);
border-radius:9px;padding:.56rem;width:100%;margin:.3rem 0 .7rem}
input:focus,select:focus,textarea:focus{outline:2px solid rgba(47,123,255,.55);border-color:var(--azul)}
textarea{min-height:150px;font-family:ui-monospace,Consolas,monospace;font-size:.85rem}
label{font-weight:650;font-size:.9rem}.fila-form{display:flex;gap:.7rem;flex-wrap:wrap;align-items:end}
.fila-form>div{flex:1;min-width:140px}
.aviso{background:#2a1c05;border:1px solid #6b4a08;color:#ffe1a1;border-radius:12px;
padding:.72rem 1rem;margin:0 0 1rem}
.error{background:#2c0d12;border:1px solid var(--rojo);border-radius:12px;padding:.72rem 1rem;margin:0 0 1rem}
.ok{background:#0c2a1a;border:1px solid var(--verde);border-radius:12px;padding:.72rem 1rem;margin:0 0 1rem}
.barra{background:#0a152c;border:1px solid rgba(30,50,96,.7);border-radius:999px;height:13px;overflow:hidden}
.barra>i{display:block;height:100%;background:linear-gradient(90deg,var(--azul),var(--cian),var(--verde))}
.barra.gasto>i{background:linear-gradient(90deg,var(--cian),var(--ambar))}
details{border:1px solid var(--borde);border-radius:12px;padding:.65rem .85rem;margin:.5rem 0;background:rgba(10,21,44,.72)}
summary{cursor:pointer;font-weight:700}summary:hover{color:#fff}
code{background:#0a152c;padding:.1rem .35rem;border-radius:6px;word-break:break-all}
pre{white-space:pre-wrap;word-break:break-word;background:#081126;border:1px solid rgba(30,50,96,.65);
border-radius:10px;padding:.75rem;overflow-x:auto}
.feed{list-style:none;margin:0;padding:0}.feed li{display:flex;gap:.7rem;padding:.55rem 0;
border-bottom:1px solid rgba(30,50,96,.6)}.feed li:last-child{border-bottom:0}
.feed .cuando{color:var(--tenue);font-size:.78rem;white-space:nowrap;padding-top:.15rem}
.feed .tipo{font-weight:800;color:#9fc2ff}
.tarjetas-encargo{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:1rem}
.encargo-card{background:linear-gradient(165deg,var(--panel2),var(--panel));border:1px solid var(--borde);
border-radius:16px;padding:1rem;box-shadow:var(--sombra)}
.encargo-card h3{margin:.1rem 0 .4rem}.encargo-card .meta{color:var(--suave);font-size:.88rem}
.grafico{width:100%;height:auto;display:block}
.grafico text{fill:var(--suave);font-size:12px}
.grafico .valor{fill:var(--texto);font-weight:800}
.grafo-red{display:grid;grid-template-columns:minmax(0,1fr) 308px;gap:1rem;align-items:start}
.grafo-barra{display:flex;flex-wrap:wrap;gap:.45rem 1.1rem;align-items:center;margin:0 0 .55rem}
.grafo-leyenda{display:flex;flex-wrap:wrap;gap:.35rem .85rem;font-size:.82rem;color:var(--suave)}
.grafo-leyenda .titulo{font-weight:800;color:var(--texto);text-transform:uppercase;letter-spacing:.05em;font-size:.72rem}
.grafo-leyenda .item{display:inline-flex;align-items:center;gap:.35rem}
.grafo-leyenda .punto-tipo{width:11px;height:11px;border-radius:50%;flex:none;border:1.5px solid rgba(219,231,255,.85)}
.grafo-ayuda{margin-left:auto;color:var(--tenue);font-size:.78rem}
.grafo-escenario{position:relative}
.grafo-svg{width:100%;height:auto;display:block;background:radial-gradient(720px 420px at 50% 42%,rgba(20,48,94,.5),rgba(8,17,38,.72) 72%);border:1px solid rgba(30,50,96,.7);border-radius:14px;cursor:grab;touch-action:none;user-select:none}
.grafo-svg:active{cursor:grabbing}
.grafo-svg text{fill:var(--texto);font-size:11px}
.grafo-svg .etiqueta-nodo{font-size:10.5px;font-weight:650;paint-order:stroke;stroke:#070d1a;stroke-width:3.5px;stroke-linejoin:round;pointer-events:none}
.grafo-svg .conteo-grupo{font-size:12px;font-weight:850;fill:#fff;pointer-events:none}
.grafo-svg .conteo-arista{font-size:10px;font-weight:800;fill:#9fc2ff;paint-order:stroke;stroke:#070d1a;stroke-width:3px;pointer-events:none}
.grafo-svg .nodo{cursor:pointer}
.grafo-svg .nodo .forma{stroke:#dbe7ff;stroke-width:1.5;transition:opacity .15s}
.grafo-svg .nodo:hover .forma,.grafo-svg .nodo:focus .forma{stroke:#fff;stroke-width:2.6}
.grafo-svg .nodo:focus{outline:none}
.grafo-svg .nodo.seleccionado .forma{stroke:#fff;stroke-width:3.2;filter:drop-shadow(0 0 7px rgba(130,180,255,.95))}
.grafo-svg .nodo.atenuado,.grafo-svg .arista.atenuada{opacity:.13}
.grafo-svg .arista path{fill:none;stroke:#3d5c96;stroke-width:1.4;opacity:.8}
.grafo-svg .arista.resaltada path{stroke:#82b4ff;stroke-width:2.6;opacity:1}
.grafo-controles{position:absolute;top:.6rem;right:.6rem;display:flex;gap:.35rem}
.grafo-controles button{padding:.28rem .62rem;font-size:.95rem;line-height:1.2;background:rgba(13,23,48,.92);border:1px solid var(--borde2);color:var(--texto)}
.grafo-filtros{display:flex;flex-wrap:wrap;gap:.6rem 1.4rem;margin-top:.65rem;font-size:.86rem}
.grafo-filtros fieldset{border:1px solid rgba(30,50,96,.75);border-radius:10px;padding:.45rem .8rem .6rem;margin:0;display:flex;flex-wrap:wrap;gap:.3rem .9rem}
.grafo-filtros legend{color:var(--suave);font-size:.72rem;font-weight:800;text-transform:uppercase;letter-spacing:.05em;padding:0 .3rem}
.grafo-filtros label{display:inline-flex;align-items:center;gap:.38rem;font-weight:600;cursor:pointer}
.grafo-filtros input{width:auto;margin:0;accent-color:var(--azul)}
.grafo-detalle{background:rgba(10,21,44,.78);border:1px solid var(--borde);border-radius:14px;padding:.9rem 1rem;min-height:180px;max-height:760px;overflow:auto}
.grafo-detalle h4{margin:.05rem 0 .6rem;font-size:.95rem}
.grafo-detalle .etiqueta-detalle{font-weight:800;word-break:break-word;margin:.35rem 0}
.grafo-detalle code{font-size:.8rem}
.grafo-detalle table{font-size:.84rem}
.grafo-detalle .conexion{display:block;width:100%;text-align:left;background:rgba(18,33,62,.65);border:1px solid rgba(30,50,96,.8);color:var(--texto);border-radius:8px;padding:.38rem .55rem;margin:.3rem 0;font-weight:600;font-size:.83rem;word-break:break-word}
.grafo-detalle .conexion:hover{border-color:var(--borde2);filter:none}
.grafo-detalle .relacion{color:#9fc2ff;font-family:ui-monospace,Consolas,monospace;font-size:.78rem}
@media(max-width:980px){.grafo-red{grid-template-columns:1fr}.grafo-ayuda{margin-left:0}}
footer{color:var(--tenue);text-align:center;padding:1.2rem;font-size:.86rem}
.acceso-envoltura{min-height:100vh;display:grid;place-items:center;padding:1rem}
.acceso{width:min(460px,100%);background:linear-gradient(165deg,var(--panel2),var(--panel));
border:1px solid var(--borde2);border-radius:20px;padding:1.6rem;box-shadow:var(--sombra);text-align:left}
.acceso img{height:76px}.acceso h1{letter-spacing:.08em;margin:.5rem 0 .2rem}
@media(max-width:980px){.disposicion{grid-template-columns:1fr}
.lateral{position:static;height:auto;border-right:0;border-bottom:1px solid var(--borde)}
nav.menu{flex-direction:row;flex-wrap:wrap}nav.menu a{padding:.45rem .6rem}
nav.menu .conteo{display:none}.lateral .pie{display:none}
.barra-superior{top:0}.buscador{max-width:none;order:3;flex-basis:100%}
main{padding:1rem}.rejilla.ancha{grid-template-columns:1fr}}
@media(max-width:560px){.kpi .numero{font-size:1.7rem}table{font-size:.84rem}
.marca img{height:42px}.barra-superior{padding:.7rem 1rem}}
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
        self._manifiesto = None
        self._manifiesto_intentado = False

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

    def manifiesto(self):
        if not self._manifiesto_intentado:
            self._manifiesto_intentado = True
            try:
                self._manifiesto = cargar_manifiesto(MANIFIESTO_DEFECTO)
            except Exception:
                self._manifiesto = None
        return self._manifiesto

    def clase_hallazgo(self, hallazgo) -> str:
        manifiesto = self.manifiesto()
        if manifiesto is not None:
            clase = clasificar(hallazgo.titulo, manifiesto)
            if clase:
                return clase
        return clase_defensa(hallazgo.titulo, hallazgo.cwe)

    def resumen_encargo(self, encargo_id: int) -> dict:
        encargo = self.estado.obtener_encargo(encargo_id)
        uso = self.estado.uso_llm(encargo_id)
        tareas = self.estado.listar_tareas(encargo_id)
        completadas = sum(1 for x in tareas if x.estado == "completada")
        return {
            "id": encargo.id, "nombre": encargo.nombre,
            "estado": encargo.estado, "detenido": encargo.detenido,
            "presupuesto_usd": encargo.presupuesto_usd,
            "gastado_usd": uso["gastado_usd"],
            "llamadas": uso["llamadas"],
            "resumen": self.estado.resumen(encargo_id),
            "corrida": self._corridas.get(encargo_id),
            "tareas_total": len(tareas),
            "tareas_completadas": completadas,
            "progreso": (completadas / len(tareas)) if tareas else 0.0,
        }

    def hallazgos_todos(self) -> list[dict]:
        salida = []
        for encargo in self.estado.listar_encargos():
            for h in self.estado.listar_hallazgos(encargo.id):
                salida.append({
                    "hallazgo": h, "encargo_id": encargo.id,
                    "encargo_nombre": encargo.nombre,
                    "clase": self.clase_hallazgo(h),
                    "defensa": paquete_defensa({
                        "titulo": h.titulo, "severidad": h.severidad,
                        "cwe": h.cwe}),
                })
        salida.sort(key=lambda d: (
            ORDEN_SEVERIDAD[d["hallazgo"].severidad],
            -d["hallazgo"].id))
        return salida

    def eventos_todos(self, limite: int = 30) -> list[dict]:
        salida = []
        for encargo in self.estado.listar_encargos():
            for evento in self.estado.listar_eventos(encargo.id):
                salida.append({"evento": evento,
                               "encargo_id": encargo.id,
                               "encargo_nombre": encargo.nombre})
        salida.sort(key=lambda d: d["evento"].id, reverse=True)
        return salida[:limite]

    def grafo_encargo(self, encargo_id: int) -> dict:
        try:
            return sincronizar_grafo(self.estado, encargo_id)
        except Exception:
            return {"encargo_id": encargo_id, "total_nodos": 0,
                    "total_aristas": 0, "nodos": [], "aristas": [],
                    "resumen": {}}

    def grafos(self) -> list[dict]:
        return [self.grafo_encargo(e.id)
                for e in self.estado.listar_encargos()]

    def kpis(self) -> dict:
        encargos = self.estado.listar_encargos()
        hallazgos = self.hallazgos_todos()
        por_sev = Counter(d["hallazgo"].severidad for d in hallazgos)
        por_clase = Counter(d["clase"] for d in hallazgos)
        gasto = 0.0
        tope = 0.0
        sin_tope = 0
        for encargo in encargos:
            gasto += self.estado.uso_llm(encargo.id)["gastado_usd"]
            if encargo.presupuesto_usd is None:
                sin_tope += 1
            else:
                tope += encargo.presupuesto_usd
        nodos = sum(g["total_nodos"] for g in self.grafos())
        activos = sum(
            1 for e in encargos
            if e.estado in ("creado", "en_curso")
            or (self._corridas.get(e.id) or {}).get("estado")
            == "en_curso")
        return {
            "encargos_total": len(encargos), "encargos_activos": activos,
            "hallazgos_total": len(hallazgos),
            "por_severidad": {s: por_sev.get(s, 0) for s in SEVERIDADES},
            "por_clase": dict(por_clase.most_common()),
            "nodos": nodos, "gasto_usd": round(gasto, 6),
            "tope_usd": round(tope, 6), "sin_tope": sin_tope,
            "costo_por_hallazgo": (gasto / len(hallazgos)
                                   if hallazgos else None),
        }

    def benchmark(self) -> dict:
        """Línea base ARTEX y última corrida Optimus medible."""
        ultima = None
        manifiesto = self.manifiesto()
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

    def benchmark_por_encargo(self) -> list[dict]:
        manifiesto = self.manifiesto()
        if manifiesto is None:
            return []
        salida = []
        for encargo in self.estado.listar_encargos():
            hallazgos = self.estado.listar_hallazgos(encargo.id)
            if not hallazgos:
                continue
            resultado = Resultado(
                nombre=f"#{encargo.id} {encargo.nombre}",
                hallazgos=[HallazgoBench(
                    titulo=h.titulo,
                    severidad=("info" if h.severidad == "informativa"
                               else h.severidad),
                    con_evidencia=bool(h.evidencia.strip()))
                    for h in hallazgos],
                costo_usd=self.estado.uso_llm(encargo.id)["gastado_usd"],
                fuente="estado del encargo")
            puntos = puntuar(resultado, manifiesto)
            puntos["encargo_id"] = encargo.id
            salida.append(puntos)
        return salida

    def evidencia(self) -> dict:
        ruta = self.orquestador.ruta_evidencia
        if ruta is None or not Path(ruta).exists():
            return {"existe": False, "ok": None, "errores": [],
                    "registros": 0,
                    "ruta": str(ruta) if ruta else ""}
        ok, errores = verificar_evidencia(ruta)
        try:
            registros = sum(
                1 for linea in Path(ruta).read_text(
                    encoding="utf-8", errors="replace").splitlines()
                if linea.strip())
        except OSError:
            registros = 0
        return {"existe": True, "ok": ok, "errores": errores,
                "registros": registros, "ruta": str(ruta)}

    def modelos(self) -> list[dict]:
        uso = {}
        if hasattr(self.estado, "uso_llm_por_nivel"):
            for fila in self.estado.uso_llm_por_nivel():
                uso.setdefault(fila["nivel"], []).append(fila)
        salida = []
        for perfil in PERFILES.values():
            filas = uso.get(perfil.nivel, [])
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
                "uso": {
                    "llamadas": sum(f["llamadas"] for f in filas),
                    "tokens_entrada": sum(
                        f["tokens_entrada"] for f in filas),
                    "tokens_cache": sum(
                        f["tokens_cache"] for f in filas),
                    "tokens_salida": sum(
                        f["tokens_salida"] for f in filas),
                    "gastado_usd": round(sum(
                        f["gastado_usd"] for f in filas), 6),
                },
            })
        return salida

    def estado_sistema(self) -> dict:
        evidencia = self.evidencia()
        clave = any(m["clave_presente"] for m in self.modelos()
                    if m["requiere_clave"])
        return {
            "sandbox": self.contenedor,
            "egress": "contrato",
            "clave_presente": clave,
            "evidencia": evidencia,
            "version": __version__,
            "escucha": f"{HOST_DEFECTO} (loopback)",
        }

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

def _icono(nombre: str) -> str:
    return (f'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">'
            f'{_ICONOS.get(nombre, "")}</svg>')


def _pagina(app: AplicacionWeb, lang: str, titulo: str, cuerpo: str,
            activa: str = "/", subtitulo: str = "") -> bytes:
    t = _TEXTOS[lang]
    encargos = app.estado.listar_encargos()
    total_hallazgos = sum(
        len(app.estado.listar_hallazgos(e.id)) for e in encargos)
    conteos = {"/encargos": len(encargos), "/hallazgos": total_hallazgos}
    nav = "".join(
        f'<a href="{ruta}" class="{"activo" if ruta == activa else ""}">'
        f'{_icono(clave)}<span>{_esc(t[clave])}</span>'
        + (f'<span class="conteo">{conteos[ruta]}</span>'
           if ruta in conteos else "")
        + "</a>"
        for ruta, clave in _NAV)
    sistema = app.estado_sistema()
    evidencia_ok = sistema["evidencia"]["ok"]
    punto = "punto" if evidencia_ok is not False else "punto malo"
    documento = f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(titulo)} · Optimus Prime</title>
<link rel="icon" href="/assets/logo.svg">
<style>{_CSS}</style></head><body>
<div class="disposicion">
<aside class="lateral">
<div class="marca"><img src="/assets/logo.svg" alt="Optimus Prime">
<div><h1>OPTIMUS<br>PRIME</h1><p>{_esc(t['lema'])}</p>
<span class="sello">{_esc(t['solo_autorizado'])}</span></div></div>
<nav class="menu">{nav}</nav>
<div class="pie">v{_esc(__version__)} · {_esc(t['actualizado'])}<br>
{_esc(t['advertencia'])}</div>
</aside>
<div class="principal">
<header class="barra-superior">
<div><h2>{_esc(titulo)}</h2>
<div class="sub">{_esc(subtitulo or t['actualizado'])}</div></div>
<form class="buscador" method="get" action="/hallazgos">
<input name="q" type="search" placeholder="{_esc(t['buscar'])}"
 aria-label="{_esc(t['buscar'])}">
<button type="submit">{_esc(t['buscar_btn'])}</button></form>
<span class="estado-pill"><span class="{punto}"></span>
{_esc(t['estado_sistema'])}</span>
<nav class="idiomas"><a href="{_esc(activa)}?lang=es">Español</a>
<a href="{_esc(activa)}?lang=en">English</a></nav>
</header>
<main>{cuerpo}</main>
<footer>{_esc(t['advertencia'])}</footer>
</div></div>
</body></html>"""
    return documento.encode("utf-8")


def _login(app: AplicacionWeb, lang: str, error: str = "") -> bytes:
    t = _TEXTOS[lang]
    documento = f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(t['acceso'])} · Optimus Prime</title>
<link rel="icon" href="/assets/logo.svg">
<style>{_CSS}</style></head><body>
<div class="acceso-envoltura"><section class="acceso">
<img src="/assets/logo.svg" alt="Optimus Prime">
<h1>OPTIMUS PRIME</h1>
<p class="suave">{_esc(t['lema'])} · {_esc(t['solo_autorizado'])}</p>
<h2>{_esc(t['acceso'])}</h2>
{f'<div class="error">{_esc(error)}</div>' if error else ''}
<p class="suave">{_esc(t['token_ayuda'])}</p>
<form method="post" action="/login">
<label for="token">Token</label>
<input id="token" name="token" type="password"
 autocomplete="current-password" required>
<button type="submit">{_esc(t['entrar'])}</button>
</form>
<p class="tenue">{_esc(t['advertencia'])}</p>
</section></div></body></html>"""
    return documento.encode("utf-8")


def _barra(indice: float | None, clase: str = "") -> str:
    ancho = 0 if indice is None else max(0.0, min(100.0, indice))
    return (f'<div class="barra {clase}">'
            f'<i style="width:{ancho:.1f}%"></i></div>')


def _grafico_barras(datos: list[tuple[str, float, str]]) -> str:
    """Gráfica de barras horizontales SVG propia, sin librerías."""
    if not datos or all(valor == 0 for _, valor, _ in datos):
        return '<p class="suave">—</p>'
    maximo = max(valor for _, valor, _ in datos) or 1
    alto_fila = 30
    alto = alto_fila * len(datos) + 8
    filas = []
    for i, (etiqueta, valor, color) in enumerate(datos):
        y = 6 + i * alto_fila
        ancho = 300 * (valor / maximo)
        filas.append(
            f'<text x="0" y="{y + 15}">{_esc(etiqueta[:34])}</text>'
            f'<rect x="185" y="{y + 3}" width="300" height="14" rx="7" '
            f'fill="#0a152c"/>'
            f'<rect x="185" y="{y + 3}" width="{ancho:.1f}" height="14" '
            f'rx="7" fill="{_esc(color)}"/>'
            f'<text class="valor" x="493" y="{y + 15}">{valor:g}</text>')
    return (f'<svg class="grafico" viewBox="0 0 530 {alto}" '
            f'role="img">{"".join(filas)}</svg>')


def _insignia_sev(severidad: str) -> str:
    return (f'<span class="insignia sev-{_esc(severidad)}">'
            f'{_esc(severidad)}</span>')


def _chips_severidad(conteo: dict) -> str:
    return " ".join(
        f'<span class="insignia sev-{s}">{s} {conteo.get(s, 0)}</span>'
        for s in SEVERIDADES if conteo.get(s))


def _mensajes(mensaje: str, error: str) -> str:
    return ((f'<div class="ok">{_esc(mensaje)}</div>' if mensaje else "")
            + (f'<div class="error">{_esc(error)}</div>' if error else ""))


def _tarjeta_sistema(app: AplicacionWeb, lang: str) -> str:
    t = _TEXTOS[lang]
    sistema = app.estado_sistema()
    evidencia = sistema["evidencia"]
    if not evidencia["existe"]:
        evidencia_html = _esc(t["evidencia_ausente"])
    elif evidencia["ok"]:
        evidencia_html = (
            f'✅ {_esc(t["evidencia_ok"])} '
            f'({evidencia["registros"]} {_esc(t["registros"])})')
    else:
        evidencia_html = (
            f'⛔ {_esc(t["evidencia_mala"])}: '
            f'{_esc("; ".join(evidencia["errores"]))}')
    clave = t["presente"] if sistema["clave_presente"] else t["ausente"]
    return f"""
<section class="tarjeta"><h3>{_esc(t['estado_sistema'])}</h3>
<table>
<tr><td>{_esc(t['sandbox'])}</td><td><code>{_esc(sistema['sandbox'])}</code></td></tr>
<tr><td>{_esc(t['egress'])}</td><td>{_esc(t['egress_nota'])}</td></tr>
<tr><td>{_esc(t['clave_modelo'])}</td><td>{_esc(clave)}</td></tr>
<tr><td>{_esc(t['evidencia'])}</td><td>{evidencia_html}</td></tr>
<tr><td>{_esc(t['escucha'])}</td><td><code>{_esc(sistema['escucha'])}</code></td></tr>
</table></section>"""


def _tarjeta_benchmark(app: AplicacionWeb, lang: str) -> str:
    t = _TEXTOS[lang]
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
    return f"""
<section class="tarjeta"><div class="cab">
<h3>{_esc(t['benchmark_honesto'])}</h3>
<a href="/benchmark">{_esc(t['ver_todo'])}</a></div>
<div class="rejilla">
<div><h4>{_esc(t['linea_base'])}</h4>
<div class="numero">{base['indice']:.1f}</div>{_barra(base['indice'])}
<p class="suave">{_esc(base['nombre'])} · {base['hallazgos']} hallazgos ·
~US${base['costo_usd']:.2f}</p></div>
<div><h4>{_esc(t['ultima_corrida'])}</h4>{ultima_html}</div>
</div></section>"""


def _resumen(app: AplicacionWeb, lang: str, mensaje: str = "",
             error: str = "") -> bytes:
    t = _TEXTOS[lang]
    kpis = app.kpis()
    encargos = app.estado.listar_encargos()
    hallazgos = app.hallazgos_todos()
    eventos = app.eventos_todos(14)
    costo = kpis["costo_por_hallazgo"]
    gasto_pct = (100 * kpis["gasto_usd"] / kpis["tope_usd"]
                 if kpis["tope_usd"] else None)
    sev_html = _chips_severidad(kpis["por_severidad"]) or t["sin_datos"]
    grafico_sev = _grafico_barras([
        (s, kpis["por_severidad"][s], _COLORES_SEV[s])
        for s in SEVERIDADES])
    colores_clase = ["#2f7bff", "#00c2a8", "#7c5cff", "#ff7a1a",
                     "#ffb020", "#ff3b30", "#38bdf8", "#a3e635"]
    grafico_clase = _grafico_barras([
        (clase, cantidad, colores_clase[i % len(colores_clase)])
        for i, (clase, cantidad) in enumerate(
            list(kpis["por_clase"].items())[:10])])
    feed = "".join(
        f'<li><span class="cuando">{_esc(d["evento"].creado[:16])}</span>'
        f'<span><span class="tipo">{_esc(d["evento"].tipo)}</span> · '
        f'<a href="/encargo/{d["encargo_id"]}">#{d["encargo_id"]}</a> '
        f'{_esc(d["evento"].detalle[:180])}</span></li>'
        for d in eventos) or (
        f'<li class="suave">{_esc(t["sin_eventos"])}</li>')
    top = "".join(
        f'<tr><td>{_insignia_sev(d["hallazgo"].severidad)}</td>'
        f'<td><a href="/hallazgos?encargo={d["encargo_id"]}">'
        f'{_esc(d["hallazgo"].titulo[:110])}</a></td>'
        f'<td>{_esc(d["clase"])}</td>'
        f'<td>{_esc(d["defensa"]["prioridad"]["nivel"])}</td></tr>'
        for d in hallazgos[:8]) or (
        f'<tr><td class="suave">{_esc(t["sin_hallazgos"])}</td></tr>')
    recientes = []
    for encargo in encargos[-6:][::-1]:
        datos = app.resumen_encargo(encargo.id)
        total_h = sum(datos["resumen"]["hallazgos"].values())
        recientes.append(
            f'<tr><td><a href="/encargo/{encargo.id}">#{encargo.id} '
            f'{_esc(encargo.nombre)}</a></td>'
            f'<td>{_esc(encargo.estado)}</td><td>{total_h}</td>'
            f'<td style="min-width:130px">'
            f'{_barra(100 * datos["progreso"])}'
            f'<span class="suave">{datos["tareas_completadas"]}/'
            f'{datos["tareas_total"]}</span></td>'
            f'<td>US${datos["gastado_usd"]:.4f}</td></tr>')
    recientes_html = "".join(recientes) or (
        f'<tr><td class="suave">{_esc(t["sin_encargos"])}</td></tr>')
    modelos_mini = " · ".join(
        f'{_esc(m["nivel"])}: {_esc(m["modelo"])}'
        for m in app.modelos())
    cuerpo = f"""
{_mensajes(mensaje, error)}
<div class="aviso">⚠️ {_esc(t['advertencia'])}</div>
<div class="kpis">
<div class="kpi"><div class="etiqueta">{_esc(t['kpi_encargos'])}</div>
<div class="numero">{kpis['encargos_activos']}</div>
<div class="detalle">{kpis['encargos_total']} {_esc(t['encargos'].lower())}</div></div>
<div class="kpi"><div class="etiqueta">{_esc(t['kpi_hallazgos'])}</div>
<div class="numero">{kpis['hallazgos_total']}</div>
<div class="detalle">{sev_html}</div></div>
<div class="kpi"><div class="etiqueta">{_esc(t['kpi_nodos'])}</div>
<div class="numero">{kpis['nodos']}</div>
<div class="detalle"><a href="/activos">{_esc(t['activos'])}</a></div></div>
<div class="kpi"><div class="etiqueta">{_esc(t['kpi_gasto'])}</div>
<div class="numero">US${kpis['gasto_usd']:.4f}</div>
{_barra(gasto_pct, 'gasto')}
<div class="detalle">{_esc(t['tope'])} US${kpis['tope_usd']:.2f}
{f"· {kpis['sin_tope']} {_esc(t['sin_tope'])}" if kpis['sin_tope'] else ''}</div></div>
<div class="kpi"><div class="etiqueta">{_esc(t['kpi_costo'])}</div>
<div class="numero">{f"US${costo:.4f}" if costo is not None else _esc(t['sin_datos'])}</div>
<div class="detalle">{_esc(modelos_mini)}</div></div>
</div>
<div class="rejilla">
<section class="tarjeta"><h3>{_esc(t['por_severidad'])}</h3>{grafico_sev}</section>
<section class="tarjeta"><h3>{_esc(t['por_clase'])}</h3>{grafico_clase}</section>
</div>
{_tarjeta_benchmark(app, lang)}
<div class="rejilla ancha">
<section class="tarjeta"><div class="cab"><h3>{_esc(t['feed'])}</h3>
<a href="/evidencia">{_esc(t['evidencia'])}</a></div>
<ul class="feed">{feed}</ul></section>
{_tarjeta_sistema(app, lang)}
</div>
<div class="rejilla ancha">
<section class="tarjeta"><div class="cab"><h3>{_esc(t['top_hallazgos'])}</h3>
<a href="/hallazgos">{_esc(t['ver_todo'])}</a></div>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['severidad'])}</th><th>{_esc(t['hallazgos'])}</th>
<th>{_esc(t['clase'])}</th><th>{_esc(t['prioridad'])}</th></tr>
{top}</table></div></section>
<section class="tarjeta"><div class="cab">
<h3>{_esc(t['encargos_recientes'])}</h3>
<a href="/encargos">{_esc(t['ver_todo'])}</a></div>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['encargo'])}</th><th>{_esc(t['estado'])}</th>
<th>{_esc(t['hallazgos'])}</th><th>{_esc(t['progreso'])}</th>
<th>{_esc(t['gastado'])}</th></tr>{recientes_html}</table></div></section>
</div>"""
    return _pagina(app, lang, t["resumen"], cuerpo, activa="/")


# Compatibilidad con la Fase 7: el dashboard es ahora el Resumen.
_dashboard = _resumen



def _formulario_nuevo_encargo(app: AplicacionWeb, lang: str) -> str:
    t = _TEXTOS[lang]
    return f"""
<section class="tarjeta"><h3>{_esc(t['nuevo_encargo'])}</h3>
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
<input id="presupuesto" name="presupuesto" type="number" step="0.01"
 min="0.01" placeholder="0.50"></div>
<div><button type="submit">{_esc(t['crear'])}</button></div></div>
</form></section>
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


def _encargos(app: AplicacionWeb, lang: str, mensaje: str = "",
              error: str = "") -> bytes:
    t = _TEXTOS[lang]
    tarjetas = []
    filas = []
    for encargo in app.estado.listar_encargos():
        datos = app.resumen_encargo(encargo.id)
        hallazgos = sum(datos["resumen"]["hallazgos"].values())
        conteo = datos["resumen"]["hallazgos"]
        tope = datos["presupuesto_usd"]
        tope_html = (f"US${tope:.2f}" if tope is not None
                     else _esc(t["sin_tope"]))
        gasto_pct = (100 * datos["gastado_usd"] / tope
                     if tope else None)
        corriendo = (datos["corrida"] or {}).get("estado") == "en_curso"
        tarjetas.append(f"""
<article class="encargo-card">
<h3><a href="/encargo/{encargo.id}">#{encargo.id}
{_esc(encargo.nombre)}</a></h3>
<p class="meta">{_esc(t['estado'])}: <strong>{_esc(encargo.estado)}</strong>
{'· ⛔ detenido' if encargo.detenido else ''}
{f"· <strong>{_esc(t['corriendo'])}</strong>" if corriendo else ''}</p>
<p>{_chips_severidad(conteo) or f'<span class="suave">{_esc(t["sin_datos"])}</span>'}</p>
<p class="meta">{_esc(t['progreso'])} {datos['tareas_completadas']}/
{datos['tareas_total']} {_esc(t['tareas'].lower())}</p>
{_barra(100 * datos['progreso'])}
<p class="meta">{_esc(t['gastado'])} US${datos['gastado_usd']:.4f} ·
{_esc(t['tope'])} {tope_html} ·
{datos['resumen']['denegaciones']} {_esc(t['denegaciones'].lower())}</p>
{_barra(gasto_pct, 'gasto')}
<p><a class="boton" href="/encargo/{encargo.id}">{_esc(t['ver_todo'])}</a></p>
</article>""")
        filas.append(
            f'<tr><td><a href="/encargo/{encargo.id}">#{encargo.id} '
            f'{_esc(encargo.nombre)}</a></td>'
            f'<td>{_esc(encargo.estado)}</td><td>{hallazgos}</td>'
            f'<td>{tope_html}</td>'
            f'<td>US${datos["gastado_usd"]:.4f}</td>'
            f'<td>{datos["resumen"]["denegaciones"]}</td></tr>')
    cuerpo = f"""
{_mensajes(mensaje, error)}
<div class="aviso">⚠️ {_esc(t['advertencia'])}</div>
<div class="tarjetas-encargo">{''.join(tarjetas) or
 f'<section class="tarjeta"><p class="suave">{_esc(t["sin_encargos"])}</p></section>'}</div>
<section class="tarjeta"><h3>{_esc(t['encargos'])}</h3>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['encargos'])}</th><th>{_esc(t['estado'])}</th>
<th>{_esc(t['hallazgos'])}</th><th>{_esc(t['tope'])}</th>
<th>{_esc(t['gastado'])}</th><th>{_esc(t['denegaciones'])}</th></tr>
{''.join(filas)}</table></div></section>
{_formulario_nuevo_encargo(app, lang)}"""
    return _pagina(app, lang, t["encargos"], cuerpo, activa="/encargos")


def _detalle_hallazgo(app: AplicacionWeb, lang: str, dato: dict) -> str:
    t = _TEXTOS[lang]
    h = dato["hallazgo"]
    forma = forma_de_ataque({"titulo": h.titulo, "cwe": h.cwe,
                             "host": h.host, "puerto": h.puerto})
    destino = h.host or "—"
    if h.puerto:
        destino += f":{h.puerto}"
    defensa = dato["defensa"]
    pasos = "".join(f"<li>{_esc(p)}</li>"
                    for p in forma["como_se_ataca"])
    correccion = "".join(f"<li>{_esc(p)}</li>"
                         for p in forma["como_se_corrige"])
    return f"""
<details><summary>{_insignia_sev(h.severidad)} {_esc(h.titulo)}
<span class="suave">({_esc(destino)}{' · ' + _esc(h.cwe) if h.cwe else ''} ·
{_esc(dato['clase'])} · {_esc(defensa['prioridad']['nivel'])} ·
{_esc(h.estado)})</span></summary>
<p class="suave">{_esc(t['encargo'])}:
<a href="/encargo/{dato['encargo_id']}">#{dato['encargo_id']}
{_esc(dato['encargo_nombre'])}</a></p>
{f'<p>{_esc(h.descripcion)}</p>' if h.descripcion else ''}
{f'<pre>{_esc(h.evidencia)}</pre>' if h.evidencia else ''}
<h4>{_esc(t['como_se_ataca'])}</h4><ol>{pasos}</ol>
<p><code>{_esc(forma['comando'])}</code></p>
<p><strong>{_esc(t['confirma'])}:</strong> {_esc(forma['confirmacion'])}</p>
<h4>{_esc(t['como_se_corrige'])}</h4><ul>{correccion}</ul>
<h4>{_esc(t['defensa'])}</h4>
<p>{_esc(t['prioridad'])}:
<strong>{_esc(defensa['prioridad']['nivel'])}</strong>
· {_esc(defensa['prioridad']['plazo_sugerido'])}</p>
<pre>{_esc(defensa['regla_deteccion'])}</pre>
</details>"""


def _hallazgos(app: AplicacionWeb, lang: str, consulta: dict) -> bytes:
    t = _TEXTOS[lang]
    severidad = (consulta.get("severidad") or [""])[0]
    clase = (consulta.get("clase") or [""])[0]
    encargo_sel = (consulta.get("encargo") or [""])[0]
    q = (consulta.get("q") or [""])[0].strip().lower()
    todos = app.hallazgos_todos()
    clases = sorted({d["clase"] for d in todos})
    encargos = app.estado.listar_encargos()
    filtrados = []
    for dato in todos:
        h = dato["hallazgo"]
        if severidad and h.severidad != severidad:
            continue
        if clase and dato["clase"] != clase:
            continue
        if encargo_sel and str(dato["encargo_id"]) != encargo_sel:
            continue
        if q and q not in " ".join([
                h.titulo, h.cwe or "", h.host or "", dato["clase"],
                dato["encargo_nombre"]]).lower():
            continue
        filtrados.append(dato)
    opciones_sev = "".join(
        f'<option value="{s}"{" selected" if s == severidad else ""}>'
        f'{s}</option>' for s in SEVERIDADES)
    opciones_clase = "".join(
        f'<option value="{_esc(c)}"{" selected" if c == clase else ""}>'
        f'{_esc(c)}</option>' for c in clases)
    opciones_encargo = "".join(
        f'<option value="{e.id}"'
        f'{" selected" if str(e.id) == encargo_sel else ""}>'
        f'#{e.id} {_esc(e.nombre)}</option>' for e in encargos)
    conteo = Counter(d["hallazgo"].severidad for d in filtrados)
    detalle = "".join(
        _detalle_hallazgo(app, lang, d) for d in filtrados) or (
        f'<p class="suave">{_esc(t["sin_hallazgos"])}</p>')
    filas = "".join(
        f'<tr><td>{_insignia_sev(d["hallazgo"].severidad)}</td>'
        f'<td>{_esc(d["hallazgo"].titulo[:130])}</td>'
        f'<td>{_esc(d["clase"])}</td>'
        f'<td>{_esc(d["hallazgo"].cwe or "—")}</td>'
        f'<td><a href="/encargo/{d["encargo_id"]}">'
        f'#{d["encargo_id"]}</a></td>'
        f'<td>{_esc(d["defensa"]["prioridad"]["nivel"])}</td></tr>'
        for d in filtrados)
    cuerpo = f"""
<section class="tarjeta"><h3>{_esc(t['filtrar'])}</h3>
<form method="get" action="/hallazgos"><div class="fila-form">
<div><label>{_esc(t['buscar_btn'])}</label>
<input name="q" type="search" value="{_esc(q)}"
 placeholder="{_esc(t['buscar'])}"></div>
<div><label>{_esc(t['severidad'])}</label><select name="severidad">
<option value="">{_esc(t['todas'])}</option>{opciones_sev}</select></div>
<div><label>{_esc(t['clase'])}</label><select name="clase">
<option value="">{_esc(t['todas'])}</option>{opciones_clase}</select></div>
<div><label>{_esc(t['encargo'])}</label><select name="encargo">
<option value="">{_esc(t['todos'])}</option>{opciones_encargo}</select></div>
<div><button type="submit">{_esc(t['filtrar'])}</button></div>
</div></form>
<p>{len(filtrados)} / {len(todos)} {_esc(t['hallazgos'].lower())} ·
{_chips_severidad(dict(conteo))}</p></section>
<section class="tarjeta"><div class="tabla-envoltura"><table>
<tr><th>{_esc(t['severidad'])}</th><th>{_esc(t['hallazgos'])}</th>
<th>{_esc(t['clase'])}</th><th>CWE</th><th>{_esc(t['encargo'])}</th>
<th>{_esc(t['prioridad'])}</th></tr>{filas}</table></div></section>
<section class="tarjeta"><h3>{_esc(t['hallazgos'])}</h3>{detalle}</section>"""
    return _pagina(app, lang, t["hallazgos"], cuerpo, activa="/hallazgos")


# ---------------------------------------------------------- grafo (Fase 10)
# Red interactiva: layout de fuerzas determinista anclado por tipo,
# endpoints agrupados por prefijo de ruta (expandibles), aristas
# curvas con flecha, leyenda, filtros por tipo/severidad, zoom/pan y
# panel de detalle al clic. JS propio inline (la CSP ya permite
# script-src 'unsafe-inline' y no hay recursos externos); las
# etiquetas van escapadas en HTML y el panel se pinta con textContent.

_ORDEN_TIPO_GRAFO = ("objetivo", "servicio", "endpoint", "hallazgo",
                     "credencial_laboratorio")
_RADIO_TIPO_GRAFO = {"objetivo": 17.0, "servicio": 15.0,
                     "endpoint": 11.0, "hallazgo": 12.0,
                     "credencial_laboratorio": 14.0}
_ANCHO_GRAFO, _ALTO_GRAFO = 1280, 800
_MAX_NODOS_GRAFO = 400  # límite de render; la tabla sigue completa
_UMBRAL_GRUPO_ENDPOINT = 3   # prefijos con >=3 endpoints se colapsan
_MAX_GRUPO_ENDPOINT = 14     # grupos mayores se subdividen un nivel
_CONTADOR_GRAFO = itertools.count(1)


def _mezclar_color(color: str, otro: str, fraccion: float) -> str:
    """Mezcla dos colores #rrggbb (para el degradado de los nodos)."""
    try:
        a = [int(color[i:i + 2], 16) for i in (1, 3, 5)]
        b = [int(otro[i:i + 2], 16) for i in (1, 3, 5)]
    except (ValueError, IndexError):
        return color
    mezcla = [round(x + (y - x) * fraccion) for x, y in zip(a, b)]
    return "#" + "".join(f"{v:02x}" for v in mezcla)


def _prefijo_endpoint(ruta: str, niveles: int) -> str:
    segmentos = [s for s in str(ruta).split("/") if s]
    if not segmentos:
        return "/"
    return "/" + "/".join(segmentos[:niveles])


def _grupos_endpoints(nodos: list[dict]) -> tuple[list[dict], dict]:
    """Colapsa endpoints por (host:puerto, prefijo de ruta).

    Devuelve (grupos, miembro_de): cada grupo es un nodo sintético
    con sus miembros; miembro_de mapea id de endpoint -> id de grupo.
    Un prefijo con demasiados endpoints se subdivide un nivel más
    (/rest -> /rest/user, /rest/products…) para no crear un nodo
    gigante que oculte todo.
    """
    endpoints = [n for n in nodos if n["tipo"] == "endpoint"]

    def ruta_de(nodo: dict) -> str:
        datos = nodo.get("datos") or {}
        return str(datos.get("ruta") or nodo["etiqueta"] or "/")

    def host_de(nodo: dict) -> str:
        datos = nodo.get("datos") or {}
        return str(datos.get("host_puerto") or "")

    por_prefijo: dict[tuple[str, str], list[dict]] = {}
    for nodo in endpoints:
        clave = (host_de(nodo), _prefijo_endpoint(ruta_de(nodo), 1))
        por_prefijo.setdefault(clave, []).append(nodo)
    finales: dict[tuple[str, str], list[dict]] = {}
    for (host, prefijo), miembros in por_prefijo.items():
        if len(miembros) > _MAX_GRUPO_ENDPOINT and prefijo != "/":
            for nodo in miembros:
                clave = (host, _prefijo_endpoint(ruta_de(nodo), 2))
                finales.setdefault(clave, []).append(nodo)
        else:
            finales[(host, prefijo)] = miembros
    grupos: list[dict] = []
    miembro_de: dict[object, str] = {}
    for (host, prefijo), miembros in sorted(finales.items()):
        if len(miembros) < _UMBRAL_GRUPO_ENDPOINT:
            continue
        grupo_id = f"grupo:{host}:{prefijo}"
        etiqueta = "/" if prefijo == "/" else f"{prefijo}/*"
        grupos.append({
            "id": grupo_id, "tipo": "endpoint", "grupo": True,
            "etiqueta": etiqueta,
            "clave": f"{host}{etiqueta}",
            "datos": {"host_puerto": host, "prefijo": prefijo,
                      "endpoints": len(miembros)},
            "miembros": [n["id"] for n in miembros],
        })
        for nodo in miembros:
            miembro_de[nodo["id"]] = grupo_id
    return grupos, miembro_de


def _layout_grafo(nodos: list[dict], pares: list[tuple],
                  radios: dict) -> dict:
    """Capas por tipo + relajación de fuerzas anclada, determinista.

    El grafo real es un hub (un servicio con decenas de aristas): un
    force-directed puro colapsa todo sobre el servicio. En su lugar:
    bandas izquierda→derecha objetivo→servicio→endpoint→hallazgo→
    credencial, subcolumnas cuando una banda pasa de 15 nodos, orden
    vertical por baricentro de vecinos (menos cruces) y una
    relajación corta de fuerzas anclada a esa posición para que no
    parezca una tabla. Sin aleatoriedad: misma entrada, mismo dibujo.
    """
    ancho, alto = _ANCHO_GRAFO, _ALTO_GRAFO
    if len(nodos) == 1:
        return {nodos[0]["id"]: (ancho / 2, alto / 2)}
    vecinos: dict[object, list] = {n["id"]: [] for n in nodos}
    for origen, destino in pares:
        if origen in vecinos and destino in vecinos \
                and origen != destino:
            vecinos[origen].append(destino)
            vecinos[destino].append(origen)
    por_tipo: dict[str, list[dict]] = {}
    for nodo in nodos:
        por_tipo.setdefault(nodo["tipo"], []).append(nodo)
    tipos = [t for t in _ORDEN_TIPO_GRAFO if t in por_tipo]
    tipos += sorted(t for t in por_tipo if t not in _ORDEN_TIPO_GRAFO)
    for lista in por_tipo.values():
        lista.sort(key=lambda n: (-len(vecinos[n["id"]]),
                                  str(n["etiqueta"])))
    # Orden vertical por baricentro de vecinos, ida y vuelta.
    y_prov: dict[object, float] = {}
    for lista in por_tipo.values():
        for i, nodo in enumerate(lista):
            y_prov[nodo["id"]] = (i + 0.5) / len(lista)
    for orden in (tipos, list(reversed(tipos))) * 2:
        for tipo in orden:
            lista = por_tipo[tipo]

            def baricentro(nodo: dict) -> float:
                ys = [y_prov[v] for v in vecinos[nodo["id"]]]
                return sum(ys) / len(ys) if ys else y_prov[nodo["id"]]

            lista.sort(key=baricentro)
            for i, nodo in enumerate(lista):
                y_prov[nodo["id"]] = (i + 0.5) / len(lista)
    # Columnas: una por tipo, más si la banda no cabe en 15 filas.
    columnas: list[list[dict]] = []
    for tipo in tipos:
        lista = por_tipo[tipo]
        n_sub = max(1, math.ceil(len(lista) / 15))
        tam = math.ceil(len(lista) / n_sub)
        for s in range(n_sub):
            columnas.append(lista[s * tam:(s + 1) * tam])
    pos: dict[object, list[float]] = {}
    for c, columna in enumerate(columnas):
        x_base = (c + 0.5) * ancho / len(columnas)
        for i, nodo in enumerate(columna):
            pos[nodo["id"]] = [
                x_base + 24 * math.sin(i * 2.399963 + c),
                72 + (i + 0.5) * (alto - 144) / len(columna),
            ]
    anclas = {i: tuple(p) for i, p in pos.items()}
    ids = [n["id"] for n in nodos]
    # Relajación: repulsión + muelles ponderados por grado (el hub no
    # colapsa la red) + ancla firme a la posición en capas.
    grado: Counter = Counter()
    for origen, destino in pares:
        grado[origen] += 1
        grado[destino] += 1
    k = math.sqrt(ancho * alto / max(len(nodos), 1)) * 0.78
    iteraciones = 150
    for paso in range(iteraciones):
        temperatura = max(1.5, (ancho / 18)
                          * (1 - paso / iteraciones))
        disp = {i: [0.0, 0.0] for i in ids}
        for a in range(len(ids)):
            xa, ya = pos[ids[a]]
            for b in range(a + 1, len(ids)):
                xb, yb = pos[ids[b]]
                dx, dy = xa - xb, ya - yb
                dist = max(math.hypot(dx, dy), 1.0)
                fuerza = k * k / dist
                fx, fy = dx / dist * fuerza, dy / dist * fuerza
                disp[ids[a]][0] += fx
                disp[ids[a]][1] += fy
                disp[ids[b]][0] -= fx
                disp[ids[b]][1] -= fy
        for origen, destino in pares:
            if origen not in pos or destino not in pos \
                    or origen == destino:
                continue
            xo, yo = pos[origen]
            xd, yd = pos[destino]
            dx, dy = xo - xd, yo - yd
            dist = max(math.hypot(dx, dy), 1.0)
            peso = 2.4 / math.sqrt(max(grado[origen], 1)
                                   * max(grado[destino], 1))
            fuerza = dist * dist / k * min(peso, 1.0) * 0.7
            fx, fy = dx / dist * fuerza, dy / dist * fuerza
            disp[origen][0] -= fx
            disp[origen][1] -= fy
            disp[destino][0] += fx
            disp[destino][1] += fy
        for i in ids:
            disp[i][0] += (anclas[i][0] - pos[i][0]) * 34.0
            disp[i][1] += (anclas[i][1] - pos[i][1]) * 14.0
            norma = max(math.hypot(*disp[i]), 0.001)
            avance = min(norma, temperatura)
            pos[i][0] = min(max(
                pos[i][0] + disp[i][0] / norma * avance, 62),
                ancho - 62)
            pos[i][1] = min(max(
                pos[i][1] + disp[i][1] / norma * avance, 52),
                alto - 64)
    # Separación de círculos solapados (con hueco para la etiqueta).
    for _ in range(160):
        movido = False
        for a in range(len(ids)):
            for b in range(a + 1, len(ids)):
                pa, pb = pos[ids[a]], pos[ids[b]]
                minima = radios[ids[a]] + radios[ids[b]] + 24
                dx, dy = pb[0] - pa[0], pb[1] - pa[1]
                dist = math.hypot(dx, dy)
                if dist >= minima:
                    continue
                if dist < 0.01:
                    dx, dy, dist = 1.0, 0.0, 1.0
                empuje = (minima - dist) / 2
                ux, uy = dx / dist, dy / dist
                pa[0] -= ux * empuje
                pa[1] -= uy * empuje
                pb[0] += ux * empuje
                pb[1] += uy * empuje
                movido = True
        for p in pos.values():
            p[0] = min(max(p[0], 58), ancho - 58)
            p[1] = min(max(p[1], 50), alto - 62)
        if not movido:
            break
    return {i: (round(p[0], 1), round(p[1], 1))
            for i, p in pos.items()}


def _forma_nodo(tipo: str, relleno: str, radio: float,
                conteo: int = 0) -> str:
    """Forma por tipo: círculo, rectángulo, rombo, triángulo, llave."""
    r = radio
    if tipo == "servicio":
        return (f'<rect class="forma" x="{-r:.1f}" y="{-r * 0.82:.1f}" '
                f'width="{2 * r:.1f}" height="{1.64 * r:.1f}" '
                f'rx="{r * 0.38:.1f}" fill="{relleno}"/>'
                f'<circle r="{r * 0.26:.1f}" fill="rgba(255,255,255,.85)"/>')
    if tipo == "endpoint" and not conteo:
        return (f'<polygon class="forma" points="0,{-r:.1f} {r:.1f},0 '
                f'0,{r:.1f} {-r:.1f},0" fill="{relleno}"/>')
    if tipo == "hallazgo":
        return (f'<polygon class="forma" points="0,{-r:.1f} '
                f'{r * 0.95:.1f},{r * 0.8:.1f} '
                f'{-r * 0.95:.1f},{r * 0.8:.1f}" fill="{relleno}"/>'
                f'<text y="{r * 0.52:.1f}" text-anchor="middle" '
                f'font-size="{r * 1.05:.1f}" font-weight="850" '
                f'fill="#fff" style="pointer-events:none">!</text>')
    if tipo == "credencial_laboratorio":
        return (f'<circle class="forma" r="{r:.1f}" fill="{relleno}"/>'
                f'<circle cx="{-r * 0.28:.1f}" cy="{-r * 0.28:.1f}" '
                f'r="{r * 0.3:.1f}" fill="none" stroke="#fff" '
                f'stroke-width="2"/>'
                f'<path d="M{-r * 0.05:.1f} {-r * 0.05:.1f} '
                f'L{r * 0.55:.1f} {r * 0.55:.1f} '
                f'M{r * 0.32:.1f} {r * 0.32:.1f} '
                f'L{r * 0.58:.1f} {r * 0.2:.1f}" stroke="#fff" '
                f'stroke-width="2" fill="none"/>')
    if conteo:  # grupo de endpoints: doble círculo con el conteo
        return (f'<circle class="forma" r="{r:.1f}" fill="{relleno}"/>'
                f'<circle r="{r * 0.78:.1f}" fill="none" '
                f'stroke="rgba(255,255,255,.55)" stroke-width="1.6"/>'
                f'<text class="conteo-grupo" y="4.5" '
                f'text-anchor="middle">{conteo}</text>')
    return (f'<circle class="forma" r="{r:.1f}" fill="{relleno}"/>'
            f'<circle r="{r * 0.45:.1f}" fill="none" '
            f'stroke="rgba(255,255,255,.85)" stroke-width="1.8"/>')


def _arista_curva(origen: tuple, destino: tuple, r_origen: float,
                  r_destino: float, indice: int,
                  marcador: str) -> tuple[str, tuple]:
    """Bézier cuadrática acortada hasta el borde de cada nodo.

    Devuelve (atributo d, punto medio de la curva para la etiqueta).
    """
    x1, y1 = origen
    x2, y2 = destino
    if origen == destino:  # auto-bucle
        r = r_origen
        d = (f"M{x1 + r * 0.7:.1f} {y1 - r * 0.7:.1f} "
             f"C{x1 + r * 2.6:.1f} {y1 - r * 2.8:.1f} "
             f"{x1 - r * 2.6:.1f} {y1 - r * 2.8:.1f} "
             f"{x1 - r * 0.7:.1f} {y1 - r * 0.7:.1f}")
        return d, (x1, y1 - r * 2.5)
    dx, dy = x2 - x1, y2 - y1
    dist = max(math.hypot(dx, dy), 1.0)
    ux, uy = dx / dist, dy / dist
    inicio = (x1 + ux * (r_origen + 2), y1 + uy * (r_origen + 2))
    fin = (x2 - ux * (r_destino + 8), y2 - uy * (r_destino + 8))
    signo = 1 if indice % 2 == 0 else -1
    desvio = min(92.0, dist * 0.18) * signo
    control = ((inicio[0] + fin[0]) / 2 - uy * desvio,
               (inicio[1] + fin[1]) / 2 + ux * desvio)
    medio = (0.25 * inicio[0] + 0.5 * control[0] + 0.25 * fin[0],
             0.25 * inicio[1] + 0.5 * control[1] + 0.25 * fin[1])
    d = (f"M{inicio[0]:.1f} {inicio[1]:.1f} "
         f"Q{control[0]:.1f} {control[1]:.1f} "
         f"{fin[0]:.1f} {fin[1]:.1f}")
    return d, medio


_JS_GRAFO = r"""
(function () {
  "use strict";
  function iniciar(raiz) {
    var datos = JSON.parse(
      raiz.querySelector(".grafo-datos").textContent);
    var textos = datos.textos, nodosDatos = datos.nodos;
    var svg = raiz.querySelector(".grafo-svg");
    var lienzo = raiz.querySelector(".grafo-lienzo");
    var panel = raiz.querySelector(".grafo-detalle-cuerpo");
    var elementos = Array.prototype.slice.call(
      raiz.querySelectorAll(".nodo"));
    var aristas = Array.prototype.slice.call(
      raiz.querySelectorAll(".arista"));
    var porId = {};
    elementos.forEach(function (el) { porId[el.dataset.id] = el; });
    var expandidos = new Set();
    var seleccionado = null;
    var escala = 1, tx = 0, ty = 0;
    var vb = svg.viewBox.baseVal;

    function aplicarTransform() {
      lienzo.setAttribute("transform",
        "translate(" + tx + " " + ty + ") scale(" + escala + ")");
    }
    function zoom(factor, cx, cy) {
      var nueva = Math.min(6, Math.max(0.25, escala * factor));
      var razon = nueva / escala;
      tx = cx - (cx - tx) * razon;
      ty = cy - (cy - ty) * razon;
      escala = nueva;
      aplicarTransform();
    }
    function puntoSvg(evento) {
      var caja = svg.getBoundingClientRect();
      return {
        x: (evento.clientX - caja.left) / caja.width * vb.width,
        y: (evento.clientY - caja.top) / caja.height * vb.height,
        fx: vb.width / caja.width, fy: vb.height / caja.height
      };
    }
    svg.addEventListener("wheel", function (evento) {
      evento.preventDefault();
      var p = puntoSvg(evento);
      zoom(Math.exp(-evento.deltaY * 0.0016), p.x, p.y);
    }, { passive: false });

    var punteros = new Map(), movido = 0, pinzaPrevia = 0;
    svg.addEventListener("pointerdown", function (evento) {
      svg.setPointerCapture(evento.pointerId);
      punteros.set(evento.pointerId,
        { x: evento.clientX, y: evento.clientY });
      movido = 0; pinzaPrevia = 0;
    });
    svg.addEventListener("pointermove", function (evento) {
      if (!punteros.has(evento.pointerId)) { return; }
      var previo = punteros.get(evento.pointerId);
      var dx = evento.clientX - previo.x;
      var dy = evento.clientY - previo.y;
      punteros.set(evento.pointerId,
        { x: evento.clientX, y: evento.clientY });
      movido += Math.abs(dx) + Math.abs(dy);
      if (punteros.size === 1) {
        var p = puntoSvg(evento);
        tx += dx * p.fx; ty += dy * p.fy;
        aplicarTransform();
      } else if (punteros.size === 2) {
        var pts = Array.from(punteros.values());
        var distancia = Math.hypot(pts[0].x - pts[1].x,
                                   pts[0].y - pts[1].y);
        if (pinzaPrevia > 0) {
          var caja = svg.getBoundingClientRect();
          var cx = ((pts[0].x + pts[1].x) / 2 - caja.left)
            / caja.width * vb.width;
          var cy = ((pts[0].y + pts[1].y) / 2 - caja.top)
            / caja.height * vb.height;
          zoom(distancia / pinzaPrevia, cx, cy);
        }
        pinzaPrevia = distancia;
      }
    });
    function soltar(evento) { punteros.delete(evento.pointerId); }
    svg.addEventListener("pointerup", soltar);
    svg.addEventListener("pointercancel", soltar);
    raiz.querySelectorAll("[data-zoom]").forEach(function (boton) {
      boton.addEventListener("click", function () {
        var accion = boton.dataset.zoom;
        if (accion === "restablecer") {
          escala = 1; tx = 0; ty = 0; aplicarTransform();
        } else {
          zoom(accion === "mas" ? 1.35 : 1 / 1.35,
               vb.width / 2, vb.height / 2);
        }
      });
    });

    function oculta(filtro) {
      var conjunto = new Set();
      raiz.querySelectorAll("[data-filtro-" + filtro + "]")
        .forEach(function (caja) {
          if (!caja.checked) { conjunto.add(caja.value); }
        });
      return conjunto;
    }
    function visibilidad() {
      var tipos = oculta("tipo"), sevs = oculta("severidad");
      var visibles = new Set();
      elementos.forEach(function (el) {
        var id = el.dataset.id, visible = true;
        if (tipos.has(el.dataset.tipo)) { visible = false; }
        if (el.dataset.severidad && sevs.has(el.dataset.severidad)) {
          visible = false;
        }
        if (el.classList.contains("miembro")) {
          visible = visible && expandidos.has(el.dataset.grupo);
        }
        if (el.dataset.grupoPropio) {
          visible = visible && !expandidos.has(id);
        }
        el.style.display = visible ? "" : "none";
        if (visible) { visibles.add(id); }
      });
      aristas.forEach(function (el) {
        var visible = visibles.has(el.dataset.origen)
          && visibles.has(el.dataset.destino);
        el.style.display = visible ? "" : "none";
      });
      var agrupar = raiz.querySelector("[data-agrupar]");
      if (agrupar) {
        var total = raiz.querySelectorAll("[data-grupo-propio]").length;
        agrupar.checked = expandidos.size === 0;
        agrupar.indeterminate = expandidos.size > 0
          && expandidos.size < total;
      }
    }
    raiz.querySelectorAll("[data-filtro-tipo],[data-filtro-severidad]")
      .forEach(function (caja) {
        caja.addEventListener("change", visibilidad);
      });
    var cajaAgrupar = raiz.querySelector("[data-agrupar]");
    if (cajaAgrupar) {
      cajaAgrupar.addEventListener("change", function () {
        expandidos.clear();
        if (!cajaAgrupar.checked) {
          elementos.forEach(function (el) {
            if (el.dataset.grupoPropio) {
              expandidos.add(el.dataset.id);
            }
          });
        }
        visibilidad();
        if (seleccionado) { pintarPanel(seleccionado); }
      });
    }
    function alternarGrupo(id) {
      if (expandidos.has(id)) { expandidos.delete(id); }
      else { expandidos.add(id); }
      visibilidad();
    }

    function elemento(tag, clase, texto) {
      var el = document.createElement(tag);
      if (clase) { el.className = clase; }
      if (texto !== undefined) { el.textContent = texto; }
      return el;
    }
    function pintarPanel(id) {
      var dato = nodosDatos[id];
      panel.textContent = "";
      if (!dato) {
        panel.appendChild(elemento("p", "suave", textos.clic));
        return;
      }
      var insignia = elemento("span",
        "insignia" + (dato.severidad ? " sev-" + dato.severidad : ""),
        datos.tipos[dato.tipo] || dato.tipo);
      panel.appendChild(insignia);
      if (dato.severidad) {
        panel.appendChild(document.createTextNode(" "));
        panel.appendChild(elemento("span",
          "insignia sev-" + dato.severidad, dato.severidad));
      }
      panel.appendChild(elemento("p", "etiqueta-detalle",
                                 dato.etiqueta));
      var tabla = elemento("table");
      function fila(clave, valor) {
        var tr = elemento("tr");
        tr.appendChild(elemento("td", "suave", clave));
        var td = elemento("td");
        td.appendChild(elemento("code", "", valor));
        tr.appendChild(td);
        tabla.appendChild(tr);
      }
      fila(textos.clave, dato.clave);
      Object.keys(dato.datos).forEach(function (clave) {
        fila(clave, dato.datos[clave]);
      });
      panel.appendChild(tabla);
      if (dato.miembros && dato.miembros.length) {
        var boton = elemento("button", "secundario",
          expandidos.has(id) ? textos.colapsar : textos.expandir);
        boton.type = "button";
        boton.addEventListener("click", function () {
          alternarGrupo(id); pintarPanel(id);
        });
        panel.appendChild(elemento("p")).appendChild(boton);
        panel.appendChild(elemento("h4", "", textos.miembros
          + " (" + dato.miembros.length + ")"));
        dato.miembros.forEach(function (miembroId) {
          var miembro = nodosDatos[miembroId];
          if (!miembro) { return; }
          var enlace = elemento("button", "conexion",
                                miembro.etiqueta);
          enlace.type = "button";
          enlace.addEventListener("click", function () {
            seleccionar(miembroId);
          });
          panel.appendChild(enlace);
        });
      }
      panel.appendChild(elemento("h4", "", textos.conexiones
        + " (" + dato.conexiones.length + ")"));
      if (!dato.conexiones.length) {
        panel.appendChild(elemento("p", "suave",
                                   textos.sin_conexiones));
      }
      dato.conexiones.forEach(function (conexion) {
        var enlace = elemento("button", "conexion");
        enlace.type = "button";
        var flecha = conexion.dir === "salida" ? "→ " : "← ";
        enlace.appendChild(document.createTextNode(flecha));
        enlace.appendChild(elemento("span", "relacion",
                                    conexion.relacion));
        enlace.appendChild(document.createTextNode(
          " " + conexion.etiqueta
          + (conexion.conteo > 1 ? " ×" + conexion.conteo : "")));
        enlace.addEventListener("click", function () {
          seleccionar(conexion.otro);
        });
        panel.appendChild(enlace);
      });
    }
    function resaltar(id) {
      var dato = id ? nodosDatos[id] : null;
      var vecinos = new Set();
      if (dato) {
        vecinos.add(id);
        dato.conexiones.forEach(function (c) {
          vecinos.add(c.otro);
        });
        if (dato.grupo) { vecinos.add(dato.grupo); }
      }
      elementos.forEach(function (el) {
        el.classList.toggle("seleccionado",
                            el.dataset.id === id);
        el.classList.toggle("atenuado",
                            !!dato && !vecinos.has(el.dataset.id));
      });
      aristas.forEach(function (el) {
        var toca = !!dato && (el.dataset.origen === id
          || el.dataset.destino === id
          || (dato.grupo && (el.dataset.origen === dato.grupo
                             || el.dataset.destino === dato.grupo)));
        el.classList.toggle("resaltada", toca);
        el.classList.toggle("atenuada", !!dato && !toca);
      });
    }
    function seleccionar(id) {
      var dato = nodosDatos[id];
      if (!dato) { return; }
      if (dato.grupo && !expandidos.has(dato.grupo)) {
        expandidos.add(dato.grupo);
      }
      if (dato.miembros && expandidos.has(id)) {
        expandidos.delete(id);
      }
      seleccionado = id;
      visibilidad();
      resaltar(id);
      pintarPanel(id);
    }
    elementos.forEach(function (el) {
      el.addEventListener("click", function (evento) {
        evento.stopPropagation();
        if (movido > 6) { return; }
        seleccionar(el.dataset.id);
      });
      el.addEventListener("dblclick", function (evento) {
        evento.stopPropagation();
        if (el.dataset.grupoPropio) {
          alternarGrupo(el.dataset.id);
          if (seleccionado === el.dataset.id) {
            pintarPanel(seleccionado);
          }
        }
      });
      el.addEventListener("keydown", function (evento) {
        if (evento.key === "Enter" || evento.key === " ") {
          evento.preventDefault();
          seleccionar(el.dataset.id);
        }
      });
    });
    svg.addEventListener("click", function () {
      if (movido > 6) { return; }
      seleccionado = null;
      resaltar(null);
      pintarPanel(null);
    });
    svg.addEventListener("keydown", function (evento) {
      if (evento.key === "Escape") {
        seleccionado = null; resaltar(null); pintarPanel(null);
      }
    });
    visibilidad();
  }
  document.querySelectorAll(".grafo-red:not([data-listo])")
    .forEach(function (raiz) {
      raiz.dataset.listo = "1";
      iniciar(raiz);
    });
})();
"""


def _grafo_svg(grafo: dict, lang: str = "es") -> str:
    """Red de activos interactiva (Fase 10); ver bloque superior."""
    t = _TEXTOS[lang]
    todos = grafo["nodos"]
    if not todos:
        return '<p class="suave">—</p>'
    nodos = todos[:_MAX_NODOS_GRAFO]
    ids_render = {n["id"] for n in nodos}
    por_id = {n["id"]: n for n in nodos}
    aristas = [a for a in grafo["aristas"]
               if a["origen_id"] in ids_render
               and a["destino_id"] in ids_render]
    grupos, miembro_de = _grupos_endpoints(nodos)
    grupo_por_id = {g["id"]: g for g in grupos}
    visibles = [n for n in nodos if n["id"] not in miembro_de] + grupos

    def severidad_de(nodo: dict) -> str:
        if nodo["tipo"] != "hallazgo":
            return ""
        sev = str((nodo.get("datos") or {}).get("severidad") or "")
        return sev if sev in _COLORES_SEV else ""

    def color_de(nodo: dict) -> str:
        sev = severidad_de(nodo)
        if sev:
            return _COLORES_SEV[sev]
        return _COLORES_NODO.get(nodo["tipo"], "#8fa3bf")

    grado: Counter = Counter()
    for arista in aristas:
        grado[arista["origen_id"]] += 1
        grado[arista["destino_id"]] += 1
    radios: dict[object, float] = {}
    for nodo in visibles + [por_id[i] for i in miembro_de]:
        if nodo.get("grupo"):
            radios[nodo["id"]] = 16.0 + min(8.0, len(nodo["miembros"]))
        else:
            extra = {"critica": 3.0, "alta": 1.5}.get(
                severidad_de(nodo), 0.0)
            radios[nodo["id"]] = (
                _RADIO_TIPO_GRAFO.get(nodo["tipo"], 12.0) + extra
                + min(5.0, grado[nodo["id"]] * 0.7))

    # Aristas agregadas (miembro -> su grupo) e individuales de
    # miembros, que solo se ven al expandir el grupo.
    def mapeado(nodo_id: object) -> object:
        return miembro_de.get(nodo_id, nodo_id)

    agregadas: dict[tuple, int] = {}
    for arista in aristas:
        origen, destino = mapeado(arista["origen_id"]), \
            mapeado(arista["destino_id"])
        if origen != destino:
            clave = (origen, destino, arista["relacion"])
            agregadas[clave] = agregadas.get(clave, 0) + 1
    pares = sorted({(o, d) for o, d, _ in agregadas},
                   key=lambda p: (str(p[0]), str(p[1])))
    posiciones = _layout_grafo(visibles, pares, radios)
    # Miembros en anillo alrededor de su grupo, listos al expandir.
    for grupo in grupos:
        cx, cy = posiciones[grupo["id"]]
        miembros = grupo["miembros"]
        radio_anillo = max(66.0, len(miembros) * 6.4)
        for i, miembro_id in enumerate(miembros):
            angulo = -math.pi / 2 + 2 * math.pi * i / len(miembros)
            posiciones[miembro_id] = (
                round(min(max(cx + radio_anillo * math.cos(angulo),
                              52), _ANCHO_GRAFO - 52), 1),
                round(min(max(cy + radio_anillo * math.sin(angulo),
                              46), _ALTO_GRAFO - 58), 1))

    uid = next(_CONTADOR_GRAFO)
    marcador = f"flecha-grafo-{uid}"
    colores = sorted({color_de(n) for n in visibles
                      + [por_id[i] for i in miembro_de]})
    definiciones = [
        f'<marker id="{marcador}" viewBox="0 0 10 10" refX="8.5" '
        f'refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse">'
        f'<path d="M0 0L10 5L0 10z" fill="#5b7fb8"/></marker>']
    for color in colores:
        definiciones.append(
            f'<radialGradient id="grad-{uid}-{color[1:]}" '
            f'cx="35%" cy="30%" r="80%">'
            f'<stop offset="0%" '
            f'stop-color="{_mezclar_color(color, "#ffffff", 0.45)}"/>'
            f'<stop offset="55%" stop-color="{color}"/>'
            f'<stop offset="100%" '
            f'stop-color="{_mezclar_color(color, "#000000", 0.35)}"/>'
            f'</radialGradient>')

    piezas_aristas = []
    indice = 0

    def pieza_arista(origen, destino, relacion, conteo, agregada):
        nonlocal indice
        indice += 1
        d, medio = _arista_curva(
            posiciones[origen], posiciones[destino],
            radios[origen], radios[destino], indice, marcador)
        etiqueta_conteo = (
            f'<text class="conteo-arista" x="{medio[0]:.1f}" '
            f'y="{medio[1] - 4:.1f}" text-anchor="middle">'
            f'×{conteo}</text>' if conteo > 1 else "")
        return (
            f'<g class="arista" data-origen="{_esc(origen)}" '
            f'data-destino="{_esc(destino)}" '
            f'data-relacion="{_esc(relacion)}"'
            f'{" data-agregada=\"1\"" if agregada else ""}>'
            f'<path d="{d}" marker-end="url(#{marcador})">'
            f'<title>{_esc(relacion)}</title></path>'
            f'{etiqueta_conteo}</g>')

    for (origen, destino, relacion), conteo in sorted(
            agregadas.items(),
            key=lambda kv: (str(kv[0][0]), str(kv[0][1]), kv[0][2])):
        piezas_aristas.append(pieza_arista(
            origen, destino, relacion, conteo, agregada=True))
    for arista in aristas:
        if arista["origen_id"] in miembro_de \
                or arista["destino_id"] in miembro_de:
            piezas_aristas.append(pieza_arista(
                arista["origen_id"], arista["destino_id"],
                arista["relacion"], 1, agregada=False))

    def pieza_nodo(nodo: dict) -> str:
        x, y = posiciones[nodo["id"]]
        radio = radios[nodo["id"]]
        color = color_de(nodo)
        etiqueta = str(nodo["etiqueta"])
        limite = 28 if nodo["tipo"] == "hallazgo" else 26
        corta = (etiqueta if len(etiqueta) <= limite
                 else etiqueta[:limite - 1] + "…")
        if nodo["tipo"] == "credencial_laboratorio":
            corta = t["nodo_credencial_laboratorio"]
        sev = severidad_de(nodo)
        es_miembro = nodo["id"] in miembro_de
        clases = "nodo miembro" if es_miembro else "nodo"
        atributos = (
            f'data-id="{_esc(nodo["id"])}" '
            f'data-tipo="{_esc(nodo["tipo"])}"'
            + (f' data-severidad="{_esc(sev)}"' if sev else "")
            + (f' data-grupo="{_esc(miembro_de[nodo["id"]])}"'
               if es_miembro else "")
            + (f' data-grupo-propio="{_esc(nodo["id"])}"'
               if nodo.get("grupo") else "")
            + (' style="display:none"' if es_miembro else ""))
        return (
            f'<g class="{clases}" {atributos} tabindex="0" '
            f'role="button" aria-label="{_esc(etiqueta)}" '
            f'transform="translate({x} {y})">'
            f'<title>{_esc(etiqueta)}</title>'
            + _forma_nodo(
                nodo["tipo"], f"url(#grad-{uid}-{color[1:]})", radio,
                len(nodo["miembros"]) if nodo.get("grupo") else 0)
            + f'<text class="etiqueta-nodo" y="{radio + 15:.1f}" '
            f'text-anchor="middle">{_esc(corta)}</text></g>')

    piezas_nodos = [pieza_nodo(n) for n in visibles]
    piezas_nodos += [pieza_nodo(por_id[i]) for i in miembro_de]

    # Datos para el panel de detalle (JSON escapado; sin </script>).
    def conexiones_de(nodo_id: object, agregada: bool) -> list[dict]:
        conexiones = []
        if agregada:
            for (origen, destino, relacion), conteo in \
                    agregadas.items():
                if origen == nodo_id:
                    otro, direccion = destino, "salida"
                elif destino == nodo_id:
                    otro, direccion = origen, "entrada"
                else:
                    continue
                nodo_otro = grupo_por_id.get(otro) or por_id[otro]
                conexiones.append({
                    "dir": direccion, "relacion": relacion,
                    "otro": str(otro), "conteo": conteo,
                    "etiqueta": str(nodo_otro["etiqueta"])})
        else:
            for arista in aristas:
                if arista["origen_id"] == nodo_id:
                    otro, direccion = arista["destino_id"], "salida"
                elif arista["destino_id"] == nodo_id:
                    otro, direccion = arista["origen_id"], "entrada"
                else:
                    continue
                conexiones.append({
                    "dir": direccion,
                    "relacion": arista["relacion"],
                    "otro": str(otro), "conteo": 1,
                    "etiqueta": str(por_id[otro]["etiqueta"])})
        return conexiones

    detalle: dict[str, dict] = {}
    for nodo in visibles + [por_id[i] for i in miembro_de]:
        datos = {str(k): str(v) for k, v in
                 (nodo.get("datos") or {}).items() if v is not None}
        detalle[str(nodo["id"])] = {
            "tipo": ("grupo_endpoint" if nodo.get("grupo")
                     else nodo["tipo"]),
            "etiqueta": str(nodo["etiqueta"]),
            "clave": str(nodo["clave"]),
            "severidad": severidad_de(nodo) or None,
            "datos": datos,
            "grupo": (str(miembro_de[nodo["id"]])
                      if nodo["id"] in miembro_de else None),
            "miembros": [str(m) for m in nodo.get("miembros", [])],
            "conexiones": conexiones_de(nodo["id"],
                                        bool(nodo.get("grupo"))),
        }
    tipos_nombre = {tipo: t.get(f"nodo_{tipo}", tipo)
                    for tipo in (*_ORDEN_TIPO_GRAFO, "grupo_endpoint")}
    carga = json.dumps({
        "textos": {
            "clic": t["grafo_clic_nodo"], "clave": t["grafo_clave"],
            "conexiones": t["grafo_conexiones"],
            "sin_conexiones": t["grafo_sin_conexiones"],
            "miembros": t["grafo_miembros"],
            "expandir": t["grafo_expandir"],
            "colapsar": t["grafo_colapsar"],
        },
        "tipos": tipos_nombre,
        "nodos": detalle,
    }, ensure_ascii=False)
    carga = (carga.replace("<", "\\u003c").replace(">", "\\u003e")
             .replace("&", "\\u0026"))

    # Leyenda y filtros según lo presente en este grafo.
    conteo_tipos = Counter(n["tipo"] for n in nodos)
    tipos_presentes = [tipo for tipo in _ORDEN_TIPO_GRAFO
                       if conteo_tipos.get(tipo)]
    tipos_presentes += sorted(
        tipo for tipo in conteo_tipos
        if tipo not in _ORDEN_TIPO_GRAFO)
    conteo_sev = Counter(severidad_de(n) for n in nodos
                         if severidad_de(n))
    leyenda = "".join(
        f'<span class="item"><span class="punto-tipo" '
        f'style="background:{_COLORES_NODO.get(tipo, "#8fa3bf")}">'
        f'</span>{_esc(tipos_nombre.get(tipo, tipo))} '
        f'({conteo_tipos[tipo]})</span>'
        for tipo in tipos_presentes)
    if conteo_sev:
        leyenda += "".join(
            f'<span class="item"><span class="punto-tipo" '
            f'style="background:{_COLORES_SEV[sev]}"></span>'
            f'{_esc(sev)} ({conteo_sev[sev]})</span>'
            for sev in SEVERIDADES if conteo_sev.get(sev))
    filtros_tipo = "".join(
        f'<label><input type="checkbox" data-filtro-tipo '
        f'value="{_esc(tipo)}" checked>'
        f'{_esc(tipos_nombre.get(tipo, tipo))} '
        f'({conteo_tipos[tipo]})</label>'
        for tipo in tipos_presentes)
    filtros_sev = ""
    if conteo_sev:
        cajas = "".join(
            f'<label><input type="checkbox" data-filtro-severidad '
            f'value="{sev}" checked>{sev} ({conteo_sev[sev]})</label>'
            for sev in SEVERIDADES if conteo_sev.get(sev))
        filtros_sev = (f'<fieldset><legend>{_esc(t["severidad"])}'
                       f'</legend>{cajas}</fieldset>')
    filtro_grupo = ""
    if grupos:
        filtro_grupo = (
            f'<fieldset><legend>{_esc(t["nodo_endpoint"])}</legend>'
            f'<label><input type="checkbox" data-agrupar checked>'
            f'{_esc(t["grafo_agrupar"])} ({len(grupos)})</label>'
            f'</fieldset>')
    nota_truncado = ""
    if len(todos) > len(nodos):
        aviso = t["grafo_truncado"].format(
            mostrados=len(nodos), total=len(todos))
        nota_truncado = f'<p class="aviso">{_esc(aviso)}</p>'

    return f"""
<div class="grafo-red" data-grafo>
<div class="grafo-principal">
<div class="grafo-barra">
<div class="grafo-leyenda"><span class="titulo">{_esc(t['grafo_leyenda'])}</span>{leyenda}</div>
<span class="grafo-ayuda">{_esc(t['grafo_ayuda'])}</span>
</div>
{nota_truncado}
<div class="grafo-escenario">
<svg class="grafo-svg" viewBox="0 0 {_ANCHO_GRAFO} {_ALTO_GRAFO}"
 role="img" aria-label="{_esc(t['grafo'])}">
<defs>{''.join(definiciones)}</defs>
<g class="grafo-lienzo">{''.join(piezas_aristas)}{''.join(piezas_nodos)}</g>
</svg>
<div class="grafo-controles">
<button type="button" data-zoom="menos" aria-label="{_esc(t['grafo_zoom_menos'])}">−</button>
<button type="button" data-zoom="mas" aria-label="{_esc(t['grafo_zoom_mas'])}">+</button>
<button type="button" data-zoom="restablecer" aria-label="{_esc(t['grafo_zoom_restablecer'])}">⌂</button>
</div></div>
<div class="grafo-filtros">
<fieldset><legend>{_esc(t['tipo'])}</legend>{filtros_tipo}</fieldset>
{filtros_sev}{filtro_grupo}
</div></div>
<aside class="grafo-detalle" aria-live="polite">
<h4>{_esc(t['grafo_detalle'])}</h4>
<div class="grafo-detalle-cuerpo"><p class="suave">{_esc(t['grafo_clic_nodo'])}</p></div>
</aside>
<script type="application/json" class="grafo-datos">{carga}</script>
<script>{_JS_GRAFO}</script>
</div>"""


def _activos(app: AplicacionWeb, lang: str, consulta: dict) -> bytes:
    t = _TEXTOS[lang]
    encargos = app.estado.listar_encargos()
    seleccionado = (consulta.get("encargo") or [""])[0]
    if seleccionado:
        try:
            grafos = [app.grafo_encargo(int(seleccionado))]
        except (ValueError, KeyError):
            grafos = []
    else:
        grafos = app.grafos()
    opciones = "".join(
        f'<option value="{e.id}"'
        f'{" selected" if str(e.id) == seleccionado else ""}>'
        f'#{e.id} {_esc(e.nombre)}</option>' for e in encargos)
    secciones = []
    for grafo in grafos:
        distribucion = _grafico_barras([
            (tipo, cantidad, _COLORES_NODO.get(tipo, "#8fa3bf"))
            for tipo, cantidad in sorted(grafo["resumen"].items())])
        nodos_html = "".join(
            f"<tr><td>{_esc(n['tipo'])}</td>"
            f"<td>{_esc(n['etiqueta'])}</td>"
            f"<td><code>{_esc(n['clave'])}</code></td></tr>"
            for n in grafo["nodos"])
        aristas_html = "".join(
            f"<tr><td>{_esc(a['origen'])}</td>"
            f"<td><code>{_esc(a['relacion'])}</code></td>"
            f"<td>{_esc(a['destino'])}</td></tr>"
            for a in grafo["aristas"])
        secciones.append(f"""
<section class="tarjeta"><div class="cab">
<h3>{_esc(t['grafo'])} · {_esc(t['encargo'])} #{grafo['encargo_id']}</h3>
<span class="chip">{grafo['total_nodos']} {_esc(t['nodos'].lower())}</span>
<span class="chip">{grafo['total_aristas']} {_esc(t['aristas'].lower())}</span></div>
{_grafo_svg(grafo, lang)}
<div class="rejilla">
<div><h4>{_esc(t['distribucion'])}</h4>{distribucion}</div>
<div><h4>{_esc(t['nodos'])}</h4><div class="tabla-envoltura"><table>
<tr><th>{_esc(t['tipo'])}</th><th>{_esc(t['nodos'])}</th><th>Clave</th></tr>
{nodos_html}</table></div></div>
</div>
<h4>{_esc(t['aristas'])}</h4><div class="tabla-envoltura"><table>
<tr><th>Origen</th><th>{_esc(t['relacion'])}</th><th>Destino</th></tr>
{aristas_html}</table></div></section>""")
    cuerpo = f"""
<section class="tarjeta"><form method="get" action="/activos">
<div class="fila-form"><div><label>{_esc(t['encargo'])}</label>
<select name="encargo"><option value="">{_esc(t['todos'])}</option>
{opciones}</select></div>
<div><button type="submit">{_esc(t['filtrar'])}</button></div>
</div></form></section>
{''.join(secciones) or f'<section class="tarjeta"><p class="suave">{_esc(t["sin_datos"])}</p></section>'}"""
    return _pagina(app, lang, t["activos"], cuerpo, activa="/activos")



def _benchmark(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    bench = app.benchmark()
    base = bench["linea_base"]
    ultima = bench["ultima"]
    historial = app.benchmark_por_encargo()
    if ultima:
        sev = ultima["por_severidad"]
        grafico = _grafico_barras([
            (s, sev.get(s, 0), _COLORES_SEV.get(s, "#8fa3bf"))
            for s in ("critica", "alta", "media", "baja", "info")])
        clases = "".join(
            f'<span class="chip">{_esc(c)}</span>'
            for c in ultima["clases_detectadas"]) or _esc(t["sin_datos"])
        cobertura = ultima.get("cobertura_ponderada")
        evidencia_pct = ultima.get("tasa_evidencia")
        detalle = f"""
<div class="rejilla">
<section class="tarjeta"><h3>{_esc(t['por_severidad'])}</h3>{grafico}</section>
<section class="tarjeta"><h3>{_esc(t['por_clase'])}</h3><p>{clases}</p>
<table>
<tr><td>{_esc(t['cobertura'])}</td>
<td>{f"{100 * cobertura:.1f}%" if cobertura is not None else _esc(t['sin_datos'])}</td></tr>
<tr><td>{_esc(t['con_evidencia'])}</td>
<td>{ultima.get('con_evidencia')} / {ultima['total']}
{f"({100 * evidencia_pct:.1f}%)" if evidencia_pct is not None else ''}</td></tr>
<tr><td>{_esc(t['kpi_costo'])}</td>
<td>{f"US${ultima['costo_por_hallazgo_usd']:.4f}" if ultima.get('costo_por_hallazgo_usd') is not None else _esc(t['sin_datos'])}</td></tr>
</table></section></div>"""
    else:
        detalle = ""
    filas_hist = "".join(
        f'<tr><td><a href="/encargo/{p["encargo_id"]}">'
        f'{_esc(p["nombre"])}</a></td><td>{p["total"]}</td>'
        f'<td>{p["indice"]:.1f}</td>'
        f'<td style="min-width:150px">{_barra(p["indice"])}</td>'
        f'<td>US${(p["costo_usd"] or 0):.4f}</td></tr>'
        for p in historial if p.get("indice") is not None)
    cuerpo = f"""
{_tarjeta_benchmark(app, lang)}
<p class="suave">{_esc(t['metodologia'])}</p>
{detalle}
<section class="tarjeta"><h3>{_esc(t['historial'])}</h3>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['encargo'])}</th><th>{_esc(t['hallazgos'])}</th>
<th>Índice</th><th></th><th>{_esc(t['gastado'])}</th></tr>
{filas_hist or f'<tr><td class="suave">{_esc(t["sin_datos"])}</td></tr>'}
</table></div>
<p class="suave">{_esc(base['nombre'])}: {base['indice']:.1f} ·
{base['hallazgos']} hallazgos · ~US${base['costo_usd']:.2f}</p></section>"""
    return _pagina(app, lang, t["benchmark"], cuerpo, activa="/benchmark")


def _modelos(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    tarjetas = []
    filas = []
    for m in app.modelos():
        uso = m["uso"]
        precio = (_esc(t["gratis"]) if not m["requiere_clave"] else
                  f"US${m['precio_entrada']:.3f}/M · "
                  f"cache US${m['precio_cache']:.3f}/M · "
                  f"salida US${m['precio_salida']:.3f}/M")
        clave = ("" if m["clave_presente"] is None else
                 _esc(t["clave_presente"] if m["clave_presente"]
                      else t["clave_ausente"]))
        tarjetas.append(f"""
<article class="encargo-card"><h3>{_esc(m['nivel'])} ·
{_esc(m['modelo'])}</h3>
<p class="meta"><code>{_esc(m['base_url'])}</code></p>
<p class="meta">{precio}</p><p class="meta">{clave}</p>
<div class="numero">US${uso['gastado_usd']:.4f}</div>
<p class="meta">{uso['llamadas']} {_esc(t['llamadas'])} ·
{_esc(t['entrada'])} {uso['tokens_entrada']:,} ·
{_esc(t['cache'])} {uso['tokens_cache']:,} ·
{_esc(t['salida'])} {uso['tokens_salida']:,}</p></article>""")
        filas.append(
            f"<tr><td><strong>{_esc(m['nivel'])}</strong></td>"
            f"<td>{_esc(m['modelo'])}</td><td>{_esc(m['base_url'])}</td>"
            f"<td>{precio}</td><td>{uso['llamadas']}</td>"
            f"<td>US${uso['gastado_usd']:.4f}</td><td>{clave}</td></tr>")
    cuerpo = f"""
<div class="tarjetas-encargo">{''.join(tarjetas)}</div>
<section class="tarjeta"><h3>{_esc(t['modelos_niveles'])} ·
{_esc(t['uso_acumulado'])}</h3>
<div class="tabla-envoltura"><table>
<tr><th>Nivel</th><th>Modelo</th><th>URL</th><th>Precios</th>
<th>{_esc(t['llamadas'])}</th><th>{_esc(t['gastado'])}</th><th></th></tr>
{''.join(filas)}</table></div>
<p class="suave">{_esc(t['clave_modelo'])}: {_esc(t['presente'])}.</p>
</section>"""
    return _pagina(app, lang, t["modelos"], cuerpo, activa="/modelos")


def _evidencia(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    eventos = app.eventos_todos(60)
    feed = "".join(
        f'<li><span class="cuando">{_esc(d["evento"].creado[:19])}</span>'
        f'<span><span class="tipo">{_esc(d["evento"].tipo)}</span> · '
        f'<a href="/encargo/{d["encargo_id"]}">#{d["encargo_id"]} '
        f'{_esc(d["encargo_nombre"])}</a><br>{_esc(d["evento"].detalle)}'
        + (f'<br><code>{_esc(d["evento"].hash_evidencia[:24])}…</code>'
           if d["evento"].hash_evidencia else "")
        + "</span></li>" for d in eventos) or (
        f'<li class="suave">{_esc(t["sin_eventos"])}</li>')
    denegaciones = sum(
        1 for d in app.eventos_todos(10000)
        if d["evento"].tipo == "denegacion")
    cuerpo = f"""
{_tarjeta_sistema(app, lang)}
<div class="kpis">
<div class="kpi"><div class="etiqueta">{_esc(t['registros'])}</div>
<div class="numero">{app.evidencia()['registros']}</div></div>
<div class="kpi"><div class="etiqueta">{_esc(t['denegaciones'])}</div>
<div class="numero">{denegaciones}</div></div>
<div class="kpi"><div class="etiqueta">{_esc(t['eventos'])}</div>
<div class="numero">{len(eventos)}</div></div>
</div>
<section class="tarjeta"><h3>{_esc(t['feed'])}</h3>
<ul class="feed">{feed}</ul></section>"""
    return _pagina(app, lang, t["evidencia"], cuerpo, activa="/evidencia")


def _wifi(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    objetivos = []
    for encargo in app.estado.listar_encargos():
        for objetivo in app.estado.listar_objetivos(encargo.id):
            if objetivo.tipo == "wifi":
                objetivos.append((encargo, objetivo))
    filas = "".join(
        f'<tr><td><a href="/encargo/{e.id}">#{e.id} {_esc(e.nombre)}</a></td>'
        f'<td>{_esc(o.valor)}</td><td>{_esc(o.estado)}</td>'
        f'<td><code>{_esc(json.dumps(o.servicios, ensure_ascii=False))}</code></td></tr>'
        for e, o in objetivos)
    hallazgos_wifi = [
        d for d in app.hallazgos_todos()
        if d["clase"] == "wifi"
        or "wifi" in d["hallazgo"].titulo.lower()
        or "wps" in d["hallazgo"].titulo.lower()]
    detalle = "".join(
        _detalle_hallazgo(app, lang, d) for d in hallazgos_wifi) or (
        f'<p class="suave">{_esc(t["sin_hallazgos"])}</p>')
    cuerpo = f"""
<div class="aviso">⚠️ {_esc(t['wifi_nota'])}</div>
<section class="tarjeta"><h3>{_esc(t['wifi_titulo'])}</h3>
<p class="suave">{_esc(t['wifi_local'])}</p>
<p><code>python3 -m optimus wifi analizar-csv captura.csv
--ssid CasaLab --bssid AA:BB:CC:DD:EE:FF</code></p>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['encargo'])}</th><th>SSID/BSSID</th>
<th>{_esc(t['estado'])}</th><th>Datos</th></tr>
{filas or f'<tr><td class="suave">{_esc(t["wifi_sin"])}</td></tr>'}
</table></div></section>
<section class="tarjeta"><h3>{_esc(t['hallazgos'])} WiFi
({len(hallazgos_wifi)})</h3>{detalle}</section>"""
    return _pagina(app, lang, t["wifi"], cuerpo, activa="/wifi")


def _host(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    hallazgos_host = [
        d for d in app.hallazgos_todos()
        if d["clase"] == "host"
        or d["hallazgo"].titulo.lower().startswith("host:")]
    detalle = "".join(
        _detalle_hallazgo(app, lang, d) for d in hallazgos_host) or (
        f'<p class="suave">{_esc(t["sin_hallazgos"])}</p>')
    cuerpo = f"""
<div class="aviso">⚠️ {_esc(t['host_nota'])}</div>
<section class="tarjeta"><h3>{_esc(t['host_titulo'])}</h3>
<p class="suave">{_esc(t['host_local'])}</p>
<p><code>python3 -m optimus host analizar nmap.txt
--objetivo 10.77.0.1</code></p>
<p><code>python3 -m optimus host agente-local</code> ·
<code>python3 -m optimus host importar optimus-host.json</code></p>
</section>
<section class="tarjeta"><h3>{_esc(t['hallazgos'])}
({len(hallazgos_host)})</h3>{detalle}</section>"""
    return _pagina(app, lang, t["host"], cuerpo, activa="/host")


def _ajustes(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    sistema = app.estado_sistema()
    cuerpo = f"""
<section class="tarjeta"><h3>{_esc(t['ajustes_titulo'])}</h3>
<table>
<tr><td>{_esc(t['version'])}</td><td>{_esc(__version__)}</td></tr>
<tr><td>{_esc(t['escucha'])}</td><td><code>{_esc(sistema['escucha'])}</code></td></tr>
<tr><td>{_esc(t['contenedor'])}</td><td><code>{_esc(app.contenedor)}</code></td></tr>
<tr><td>{_esc(t['ruta_evidencia'])}</td>
<td><code>{_esc(sistema['evidencia'].get('ruta') or '—')}</code></td></tr>
<tr><td>{_esc(t['ruta_resultado'])}</td>
<td><code>{_esc(app.ruta_resultado)}</code></td></tr>
<tr><td>{_esc(t['clave_modelo'])}</td>
<td>{_esc(t['presente'] if sistema['clave_presente'] else t['ausente'])}</td></tr>
<tr><td>{_esc(t['idioma'])}</td>
<td><a href="/ajustes?lang=es">Español</a> ·
<a href="/ajustes?lang=en">English</a></td></tr>
</table></section>
<section class="tarjeta"><h3>{_esc(t['seguridad'])}</h3>
<p class="suave">{_esc(t['seguridad_nota'])}</p>
<p class="suave">{_esc(t['advertencia'])}</p></section>
{_tarjeta_sistema(app, lang)}"""
    return _pagina(app, lang, t["ajustes"], cuerpo, activa="/ajustes")


def _detalle(app: AplicacionWeb, lang: str, encargo_id: int,
             mensaje: str = "", error: str = "") -> bytes:
    t = _TEXTOS[lang]
    datos = app.resumen_encargo(encargo_id)
    encargo = app.estado.obtener_encargo(encargo_id)
    objetivos = app.estado.listar_objetivos(encargo_id)
    tareas = app.estado.listar_tareas(encargo_id)
    hallazgos = [d for d in app.hallazgos_todos()
                 if d["encargo_id"] == encargo_id]
    denegaciones = app.estado.listar_eventos(encargo_id, "denegacion")
    eventos = app.estado.listar_eventos(encargo_id)[-20:][::-1]
    corrida = datos["corrida"] or {}
    tope = datos["presupuesto_usd"]
    restante = (None if tope is None
                else max(tope - datos["gastado_usd"], 0.0))
    conteo = datos["resumen"]["hallazgos"]
    resumen_sev = _chips_severidad(conteo) or t["sin_datos"]
    hallazgos_html = "".join(
        _detalle_hallazgo(app, lang, d) for d in hallazgos)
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
        for d in denegaciones) or (
        f'<li class="suave">{_esc(t["sin_datos"])}</li>')
    eventos_html = "".join(
        f'<li><span class="cuando">{_esc(e.creado[:16])}</span>'
        f'<span><span class="tipo">{_esc(e.tipo)}</span> — '
        f'{_esc(e.detalle)}</span></li>' for e in eventos)
    estado_corrida = ""
    if corrida:
        estado_corrida = (
            f'<p>{_esc(t["corrida"])}: '
            f'<strong>{_esc(corrida["estado"])}</strong>'
            f' ({_esc(corrida["modo"])})'
            + (f' — {_esc(corrida["error"])}' if corrida.get("error")
               else "")
            + (f' — {corrida["resumen"]["hallazgos"]} hallazgos, '
               f'US${corrida["resumen"]["costo_usd"]:.4f}'
               if corrida.get("resumen") else "")
            + "</p>")
    grafo = app.grafo_encargo(encargo_id)
    grafo_html = f"""
<section class="tarjeta"><div class="cab"><h3>{_esc(t['grafo'])}
({grafo['total_nodos']} nodos, {grafo['total_aristas']} aristas)</h3>
<a href="/activos?encargo={encargo_id}">{_esc(t['ver_todo'])}</a></div>
{_grafo_svg(grafo, lang)}</section>"""
    gasto_pct = (100 * datos["gastado_usd"] / tope if tope else None)
    cuerpo = f"""
<p><a href="/encargos">{_esc(t['volver'])}</a></p>
{_mensajes(mensaje, error)}
<div class="kpis">
<div class="kpi"><div class="etiqueta">{_esc(t['estado'])}</div>
<div class="numero" style="font-size:1.45rem">{_esc(encargo.estado)}</div>
<div class="detalle">{'⛔ detenido' if encargo.detenido else ''}</div></div>
<div class="kpi"><div class="etiqueta">{_esc(t['hallazgos'])}</div>
<div class="numero">{len(hallazgos)}</div>
<div class="detalle">{resumen_sev}</div></div>
<div class="kpi"><div class="etiqueta">{_esc(t['progreso'])}</div>
<div class="numero">{datos['tareas_completadas']}/{datos['tareas_total']}</div>
{_barra(100 * datos['progreso'])}</div>
<div class="kpi"><div class="etiqueta">{_esc(t['presupuesto'])}</div>
<div class="numero">US${datos['gastado_usd']:.4f}</div>
{_barra(gasto_pct, 'gasto')}
<div class="detalle">{_esc(t['tope'])}
{'US$%.2f' % tope if tope is not None else _esc(t['sin_tope'])}
{f"· {_esc(t['restante'])} US${restante:.4f}" if restante is not None else ''}
· {datos['llamadas']} {_esc(t['llamadas'])}</div></div>
</div>
<section class="tarjeta"><h3>#{encargo.id} {_esc(encargo.nombre)}</h3>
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
<section class="tarjeta"><h3>{_esc(t['corrida'])}</h3>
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
<section class="tarjeta"><h3>{_esc(t['hallazgos'])} ({len(hallazgos)})</h3>
{hallazgos_html or f'<p class="suave">{_esc(t["sin_datos"])}</p>'}
</section>
{grafo_html}
<div class="rejilla ancha">
<section class="tarjeta"><h3>{_esc(t['objetivos'])}</h3>
<div class="tabla-envoltura"><table>
<tr><th>Objetivo</th><th>{_esc(t['tipo'])}</th><th>Puertos</th>
<th>{_esc(t['estado'])}</th></tr>{objetivos_html}</table></div></section>
<section class="tarjeta"><h3>{_esc(t['tareas'])}</h3>
<div class="tabla-envoltura"><table>
<tr><th>#</th><th>Fase</th><th>Tarea</th><th>{_esc(t['estado'])}</th></tr>
{tareas_html}</table></div></section>
</div>
<div class="rejilla ancha">
<section class="tarjeta"><h3>{_esc(t['denegaciones'])}
({len(denegaciones)})</h3><ul>{denegaciones_html}</ul></section>
<section class="tarjeta"><h3>{_esc(t['eventos'])}</h3>
<ul class="feed">{eventos_html}</ul></section>
</div>"""
    return _pagina(app, lang, f"#{encargo.id} {encargo.nombre}", cuerpo,
                   activa="/encargos")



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
            self._responder(HTTPStatus.OK, _activo(Path(ruta).name),
                            "image/svg+xml", cabeceras)
            return
        if not self._autenticado():
            self._responder(HTTPStatus.UNAUTHORIZED,
                            _login(self.app, lang), cabeceras=cabeceras)
            return
        mensaje = (consulta.get("mensaje") or [""])[0]
        error = (consulta.get("error") or [""])[0]
        try:
            if ruta == "/":
                cuerpo = _resumen(self.app, lang, mensaje, error)
            elif ruta == "/encargos":
                cuerpo = _encargos(self.app, lang, mensaje, error)
            elif ruta == "/hallazgos":
                cuerpo = _hallazgos(self.app, lang, consulta)
            elif ruta == "/activos":
                cuerpo = _activos(self.app, lang, consulta)
            elif ruta == "/benchmark":
                cuerpo = _benchmark(self.app, lang)
            elif ruta == "/modelos":
                cuerpo = _modelos(self.app, lang)
            elif ruta == "/evidencia":
                cuerpo = _evidencia(self.app, lang)
            elif ruta == "/wifi":
                cuerpo = _wifi(self.app, lang)
            elif ruta == "/host":
                cuerpo = _host(self.app, lang)
            elif ruta == "/ajustes":
                cuerpo = _ajustes(self.app, lang)
            elif ruta == "/api/estado":
                datos = {
                    "version": __version__,
                    "kpis": self.app.kpis(),
                    "encargos": [self.app.resumen_encargo(e.id)
                                 for e in self.app.estado.listar_encargos()],
                    "hallazgos": [{
                        "id": d["hallazgo"].id,
                        "encargo_id": d["encargo_id"],
                        "titulo": d["hallazgo"].titulo,
                        "severidad": d["hallazgo"].severidad,
                        "clase": d["clase"],
                        "cwe": d["hallazgo"].cwe,
                        "prioridad": d["defensa"]["prioridad"]["nivel"],
                    } for d in self.app.hallazgos_todos()],
                    "benchmark": self.app.benchmark(),
                    "evidencia": self.app.evidencia(),
                    "modelos": self.app.modelos(),
                    "sistema": self.app.estado_sistema(),
                }
                self._responder(
                    HTTPStatus.OK,
                    json.dumps(datos, ensure_ascii=False,
                               default=str).encode("utf-8"),
                    "application/json; charset=utf-8", cabeceras)
                return
            elif ruta.startswith("/encargo/"):
                encargo_id = int(ruta.split("/")[2])
                cuerpo = _detalle(self.app, lang, encargo_id,
                                  mensaje, error)
            else:
                self._responder(HTTPStatus.NOT_FOUND, b"404",
                                "text/plain; charset=utf-8")
                return
            self._responder(HTTPStatus.OK, cuerpo, cabeceras=cabeceras)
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
                            str(exc).encode(),
                            "text/plain; charset=utf-8")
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
                    _login(self.app, lang,
                           _TEXTOS[lang]["token_invalido"]))
            return
        if not self._autenticado():
            self._responder(HTTPStatus.UNAUTHORIZED,
                            _login(self.app, lang))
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
                _encargos(self.app, lang,
                          error="Contrato NO válido: "
                                + "; ".join(exc.errores)))
        except KeyError:
            self._responder(HTTPStatus.NOT_FOUND, b"404",
                            "text/plain; charset=utf-8")
        except (ValueError, TypeError) as exc:
            self._responder(
                HTTPStatus.BAD_REQUEST,
                _encargos(self.app, lang, error=str(exc)))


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
