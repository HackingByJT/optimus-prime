"""Interfaz web profesional en localhost (Fase 9 + W1).

Rediseño completo del panel de la Fase 7 tras compararlo con ARTEX
(red de activos interactiva de la Fase 10):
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

import contextvars
import copy
import gzip
import hashlib
import hmac
import html
import itertools
import json
import math
import re
import secrets
import shutil
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

from . import __version__
from .ataque import forma_de_ataque
from .benchmark import (MANIFIESTO_DEFECTO, HallazgoBench, Resultado,
                        cargar_manifiesto, cargar_resultado, clasificar,
                        puntuar)
from .contrato import (PLATAFORMAS_MOVIL, TIPOS_OBJETIVO, ContratoInvalido,
                       validar_contrato)
from .corrida import Corrida
from .agente_local import importar as importar_agente_local
from .agente_local import registrar as registrar_agente_local
from .wifi import EspecialistaWiFi
from .placeholders import (mensaje_placeholders,
                           placeholders_sin_confirmar)
from .defensa import clase_defensa, paquete_defensa
from .ejecutor_sandbox import CONTENEDOR_DEFECTO, EjecutorSandbox
from .especialistas import Reporte
from .estado import ORDEN_SEVERIDAD, SEVERIDADES, Estado
from .evidencia import contar_por_encargos as contar_evidencia
from .evidencia import filtrar_encargos as filtrar_evidencia
from .evidencia import verificar as verificar_evidencia
from .grafo import sincronizar_grafo
from .modelos import ErrorModelo, PerfilModelo
from .orquestador import Orquestador
from .plantillas_ejemplo import (CLAVES_EJEMPLO, CLAVES_PLAYBOOK,
                                 plantilla_ejemplo, plantillas_ejemplo,
                                 playbooks_ejemplo)
from .post_explotacion import (ErrorPostExplotacion, plan_post_explotacion,
                               registrar_plan, verificar_autorizacion)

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
    "critica": "#ef4444", "alta": "#f97316", "media": "#eab308",
    "baja": "#3b82f6", "informativa": "#94a3b8",
}
_COLORES_NODO = {
    "objetivo": "#3b82f6", "servicio": "#10b981", "endpoint": "#8b5cf6",
    "hallazgo": "#ec4899", "credencial_laboratorio": "#f59e0b",
    "ad_usuario": "#06b6d4", "ad_grupo": "#f97316",
    "ad_equipo": "#22c55e", "ad_gpo": "#eab308", "ad_ou": "#a78bfa",
    "ad_dominio": "#ef4444", "ad_contenedor": "#94a3b8",
    "ad_objeto": "#64748b", "ad_plantilla_certificado": "#f59e0b",
    "ad_ca": "#f59e0b",
}

_TEXTOS = {
    "es": {
        "cumplimiento": "Cumplimiento",
        "cve": "Inteligencia CVE/KEV",
        "cve_ayuda": "Coincidencias por banner (servicio y versión) con un catálogo local de CVEs públicas y del catálogo KEV de CISA. Es una señal para confirmar la versión exacta, no un hallazgo probado.",
        "cve_sin": "Sin coincidencias de CVE/KEV en los servicios detectados de este encargo.",
        "cve_servicio": "Servicio / versión",
        "cve_corte": "Catálogo al corte",
        "cumpl_ayuda": "Correspondencia orientativa de las brechas abiertas con controles de SOC 2, ISO/IEC 27001, PCI DSS y HIPAA. No sustituye el criterio de un auditor.",
        "cumpl_sin_brechas": "Sin brechas abiertas que mapear a controles en este encargo.",
        "cumpl_sin_controles": "Sin controles implicados.",
        "cumpl_control": "Control",
        "webhook_titulo": "Webhook de avisos",
        "webhook_guardar_btn": "Guardar webhook",
        "webhook_ayuda": "Opcional. URL a la que Optimus enviará cada aviso por HTTP POST (JSON), dentro del egress permitido. Los secretos van redactados; no se envían claves ni tokens.",
        "programaciones": "Programaciones",
        "alertas": "Alertas",
        "cadencia_diaria": "Diaria",
        "cadencia_semanal": "Semanal",
        "cadencia_horas": "Cada N horas",
        "schedule_active_ui": "Activa",
        "schedule_paused_ui": "En pausa",
        "pausar": "Pausar",
        "confirmar_eliminar": "¿Eliminar?",
        "eliminar": "Eliminar",
        "proxima": "Próxima",
        "ultima": "Última",
        "cadencia": "Cadencia",
        "prog_vacia": "No hay programaciones. Crea una para automatizar corridas recurrentes.",
        "prog_nueva": "Nueva programación",
        "prog_horas": "Horas",
        "prog_crear_btn": "Programar",
        "prog_ayuda": "El pentest continuo repite la corrida de un encargo. Lánzalas con «optimus programar correr» desde un cron del sistema; cada corrida respeta el contrato y el tope de gasto.",
        "prog_creada": "Programación creada.",
        "prog_eliminada": "Programación eliminada.",
        "no_leidas": "No leídas",
        "marcar_leida": "Marcar leída",
        "marcar_todas": "Marcar todas leídas",
        "alerts_empty_ui": "No hay avisos. Aparecerán aquí al terminar una corrida con hallazgos nuevos o al cruzar un umbral de gasto.",
        "alerts_ayuda": "Avisos de pentest continuo: hallazgos nuevos respecto a la corrida anterior y gasto al 80 % y 95 % del tope del encargo.",
        "webhook_guardado": "Webhook guardado.",
        "titulo": "Optimus Prime — panel local",
        "lema": "Agente autónomo de red team profesional",
        "solo_autorizado": "Solo uso autorizado",
        "acceso": "Acceso",
        "token_ayuda": "Pega el token mostrado en la consola al arrancar el servidor.",
        "entrar": "Entrar",
        "saltar_animacion": "Saltar animación",
        "ver_animacion": "Ver animación",
        "acceso_estado": "Núcleo en línea · solo 127.0.0.1",
        "acceso_titulo": "Panel de operación autorizado",
        "token_invalido": "Token no válido.",
        "login_bloqueado": "Demasiados intentos. Espera {seg} s antes de volver a intentar.",
        "salir": "Cerrar sesión",
        "sandbox_titulo": "Sandbox de ejecución",
        "sandbox_ayuda": "El modo real ejecuta las herramientas en un sandbox Docker. Prepáralo una vez desde aquí; el egress al objetivo del contrato se aplica solo en cada corrida real.",
        "sandbox_preparar_btn": "Preparar sandbox",
        "sandbox_listo": "listo",
        "sandbox_no_preparado": "no preparado",
        "sandbox_preparando": "preparando…",
        "sandbox_sin_docker": "Docker no disponible aquí",
        "sandbox_error": "error",
        "sandbox_falta": "Prepara el sandbox antes de una corrida real: pulsa «Preparar sandbox» y espera a que diga «listo».",
        "resumen": "Resumen",
        "encargos": "Encargos",
        "hallazgos": "Hallazgos",
        "activos": "Activos / Grafo",
        "benchmark": "Benchmark",
        "modelos": "Modelos",
        "evidencia": "Evidencia",
        "wifi": "WiFi",
        "host": "Máquina / PC",
        "red_ad": "Red interna / AD",
        "empresa": '<path d="M4 21V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v16"/><path d="M16 9h2a2 2 0 0 1 2 2v10"/><path d="M2 21h20M8 7h2m-2 4h2m-2 4h2m4-8h0m-4 4h0"/>',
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
        "desc_resumen": "Visión general de encargos, hallazgos, gasto y actividad en vivo.",
        "desc_encargos": "Cada encargo nace de un contrato de alcance; aquí ves su avance y su gasto.",
        "desc_aprobaciones": "Acciones sensibles que esperan tu decisión antes de ejecutarse.",
        "desc_hallazgos": "Todos los hallazgos con filtros, orden y prioridad de corrección.",
        "desc_activos": "Red de activos descubiertos: objetivos, servicios, endpoints y hallazgos.",
        "desc_benchmark": "Comparativa honesta contra la línea base, con costo por hallazgo.",
        "desc_modelos": "Niveles de modelo, perfiles LLM y consumo acumulado.",
        "desc_evidencia": "Cadena de evidencia encadenada con SHA-256 y tráfico registrado.",
        "desc_wifi": "Auditoría WiFi local en modo pasivo, solo redes autorizadas.",
        "desc_host": "Auditoría de la máquina del contrato o de la propia, en solo lectura.",
        "desc_red_ad": "Inventario interno acotado al contrato, grafo AD y rutas a Domain Admins.",
        "desc_ajustes": "Tema visual, configuración del panel y estado de seguridad.",
        "vacio_titulo": "Nada por aquí todavía",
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
        "cc_titulo": "Progreso de la corrida",
        "cc_trabajando": "Trabajando",
        "cc_esperando_modelo": "Esperando al modelo",
        "cc_detenido": "Detenido",
        "cc_terminado": "Terminado",
        "cc_inactivo": "Inactivo",
        "cc_quedan": "quedan",
        "cc_sin_limite": "sin límite de tiempo",
        "cc_ultima_hace": "última acción hace",
        "cc_sin_actividad": "sin actividad hace",
        "cc_de": "de",
        "retest_btn": "Re-probar corrección",
        "retest_ayuda": "Relanza la prueba de este hallazgo; si ya no se reproduce, lo cierra como corregido con evidencia.",
        "retest_confirma": "¿Re-probar la corrección de este hallazgo? Si ya no se reproduce, pasará a corregido.",
        "retest_corregido": "Re-test: hallazgo corregido; cierre registrado en la evidencia.",
        "retest_sigue": "Re-test: el hallazgo sigue reproduciéndose.",
        "retest_requiere_sonda": "Re-test: necesita el sandbox/objetivo real; no se cambió el estado.",
        "retest_estado_no_apto": "Re-test: el hallazgo no está en un estado re-probable.",
        "retest_denegada": "Re-test denegado por la puerta: ",
        "retest_corregido_insignia": "Corregido (re-probado)",
        "aprobar_prueba": "Aprobar siguiente prueba",
        "aprobar_prueba_ayuda": "Crea una aprobación de un solo uso "
        "revalidada contra el contrato y lanza la cadena de "
        "post-explotación de laboratorio de este hallazgo.",
        "aprobar_prueba_lanzada": "Prueba aprobada; cadena de "
        "post-explotación en curso",
        "aprobar_prueba_denegada": "La puerta denegó la prueba: "
        "fuera del contrato o acción no permitida",
        "aprobar_prueba_no_confirmado": "La prueba solo se aprueba "
        "sobre hallazgos confirmados",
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
        "tok_titulo": "Tokens usados",
        "tok_sub": "Consumo de tokens y costo estimado de la empresa activa, en vivo.",
        "tok_total": "Tokens (total)",
        "tok_costo": "Costo estimado",
        "tok_por_modelo": "Por modelo",
        "tok_por_encargo": "Por encargo",
        "tok_sin_uso": "Todavía no hay consumo de modelos en esta empresa.",
        "tok_aviso_80": "Cerca del tope",
        "tok_aviso_95": "Tope casi agotado",
        "tok_aviso_sub": "Encargos que superan el 80% de su tope de gasto.",
        "tok_vivo": "Actualiza en vivo mientras corre.",
        "wifi_titulo": "Auditoría WiFi autorizada",
        "wifi_nota": "Solo redes propias o contratadas declaradas en el contrato por SSID/BSSID. Sin desautenticación: deauth es DoS y está prohibido siempre.",
        "wifi_local": "La captura corre en el agente local con adaptador en modo monitor; el VPS no tiene adaptador WiFi. Aquí se ven los objetivos WiFi del contrato y sus hallazgos.",
        "wifi_sin": "Sin objetivos WiFi en los contratos actuales.",
        "host_titulo": "Auditoría de máquina/PC autorizada",
        "host_nota": "Solo la máquina del contrato o la propia con el agente local de solo lectura. Sin explotación de terceros, sin movimiento lateral no contratado y sin credenciales ajenas.",
        "host_local": "Remota: nmap seguro contra la IP del contrato. Propia: python3 -m optimus host agente-local y luego host importar optimus-host.json.",
        "host_remota": "Remota autorizada",
        "host_propia": "Propia máquina (agente local)",
        "red_ad_titulo": "Red interna y Active Directory autorizados",
        "red_ad_nota": "Solo rangos del contrato o laboratorio. Detección, validación segura y rutas: sin relay, coerción, DCSync ni hashes completos. Credenciales solo en memoria/entorno o secreto montado.",
        "red_ad_local": "Plan seguro desde el contrato e importación BloodHound/LDAP/nmap; con --encargo los hallazgos y el grafo AD quedan aquí y en Activos/Grafo.",
        "red_ad_nodos": "Nodos AD",
        "red_ad_rutas": "Rutas a DA",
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
        "grafo_ayuda": "Arrastra para mover · rueda o pellizca para hacer zoom (al acercar se ven las etiquetas completas) · clic en un nodo para iluminar su camino · doble clic en un grupo o rama para expandirla",
        "grafo_diseno": "Diseño del grafo",
        "diseno_flujo": "Flujo",
        "diseno_flujo_ayuda": "Columnas: objetivo → servicio → endpoints → hallazgos → credenciales",
        "diseno_radial": "Radial",
        "diseno_radial_ayuda": "Objetivo al centro y anillos por servicio, endpoints y hallazgos",
        "diseno_viva": "Red viva",
        "diseno_viva_ayuda": "Nodos flotando con física suave y pulsos de flujo",
        "diseno_arbol": "Árbol",
        "diseno_arbol_ayuda": "Jerarquía vertical; doble clic en un nodo pliega o despliega su rama",
        "diseno_constelacion": "Constelación",
        "diseno_constelacion_ayuda": "Fondo estelar con nodos que brillan según su severidad",
        "diseno_terminal": "Terminal hacker",
        "diseno_terminal_ayuda": "Consola oscura con rejilla, nodos hexagonales de borde neón y paquetes viajando por las conexiones",
        "diseno_nucleo": "Núcleo Prime",
        "diseno_nucleo_ayuda": "El objetivo es un núcleo de energía; servicios, endpoints y hallazgos giran en órbitas",
        "diseno_ataque": "Mapa de ataque",
        "diseno_ataque_ayuda": "Etapas de izquierda a derecha con las rutas hacia hallazgos críticos y altos destacadas",
        "diseno_matriz": "Matriz",
        "diseno_matriz_ayuda": "Rejilla con lluvia de caracteres de fondo y nodos como terminales con barrido",
        "diseno_circuito": "Circuito",
        "diseno_circuito_ayuda": "Nodos como chips con pistas y pulsos de energía recorriendo las conexiones",
        "diseno_radar": "Radar",
        "diseno_radar_ayuda": "Barrido circular continuo; los nodos se iluminan al pasar el haz",
        "diseno_telarana": "Telaraña viva",
        "diseno_telarana_ayuda": "Física de resortes: los nodos flotan y reaccionan al cursor",
        "etapa_objetivo": "Objetivo",
        "etapa_servicio": "Servicio",
        "etapa_endpoint": "Endpoint",
        "etapa_hallazgo": "Hallazgo",
        "etapa_credencial": "Credencial",
        "grafo_pausar": "Pausar animaciones",
        "grafo_reanudar": "Reanudar animaciones",
        "grafo_relacion": "Relación",
        "grafo_redundantes": "Mostrar servicio → hallazgo redundante",
        "grafo_trabajando": "Trabajando · flujo en vivo",
        "grafo_actualizado": "El grafo creció · actualizar",
        "grafo_pantalla": "Pantalla completa",
        "grafo_cerrar": "Cerrar detalle",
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
        "nodo_ad_ca": "CA",
        "nodo_ad_plantilla_certificado": "Plantilla de certificado",
        "nodo_ad_objeto": "Objeto AD",
        "nodo_ad_contenedor": "Contenedor AD",
        "nodo_ad_dominio": "Dominio",
        "nodo_ad_ou": "OU",
        "nodo_ad_gpo": "GPO",
        "nodo_ad_equipo": "Equipo AD",
        "nodo_ad_grupo": "Grupo AD",
        "nodo_ad_usuario": "Usuario AD",
        "seccion_operacion": "Operación",
        "seccion_analisis": "Análisis",
        "seccion_sistema": "Sistema",
        "menu": "Menú",
        "tema": "Cambiar tema claro/oscuro",
        "lateral": "Contraer o expandir la barra lateral",
        "en_vivo": "En vivo",
        "pausado": "En pausa",
        "actividad_dias": "Actividad (14 días)",
        "total": "total",
        "tendencia": "Tendencia por encargo",
        "leyenda": "Leyenda",
        "tipos": "Tipos",
        "detalle_nodo": "Detalle del nodo",
        "selecciona_nodo": "Haz clic en un nodo para ver su detalle y sus conexiones.",
        "conexiones": "Conexiones",
        "acercar": "Acercar",
        "alejar": "Alejar",
        "restablecer": "Restablecer vista",
        "ayuda_grafo": "Rueda: zoom · Arrastrar: desplazar · Clic: detalle",
        "sin_grafo": "Sin nodos todavía: el grafo se construye al registrar objetivos, acciones y hallazgos.",
        "tab_operacion": "Operación", "tab_trafico": "Tráfico / Evidencia",
        "tab_activos": "Activos", "actividad_vivo": "Actividad en vivo",
        "buscar_global": "Buscar encargos, hallazgos, CWE, endpoints…",
        "buscar_global_ayuda": "Ctrl+K para buscar · ↑↓ para moverte · Enter para abrir · Esc para cerrar",
        "sin_resultados": "Sin resultados para esa búsqueda.",
        "cargando": "Cargando…", "trafico_ayuda": "Intercambios y evidencia registrados por la corrida, enlazados al hallazgo cuando existe. Secretos redactados.",
        "hash_evidencia": "Hash de evidencia", "ver_hallazgo": "Ver hallazgo",
        "sin_trafico": "Sin tráfico ni evidencia registrados todavía.",
        "tr_intercambios": "Intercambios HTTP",
        "tr_sin_intercambios": "Sin intercambios HTTP registrados todavía.",
        "tr_peticion": "Petición", "tr_respuesta": "Respuesta",
        "tr_cabeceras": "Cabeceras", "tr_cuerpo": "Cuerpo",
        "tr_f_metodo": "Método", "tr_f_estado": "Estado",
        "tr_f_host": "Host", "tr_f_texto": "Buscar en URL o cuerpo",
        "tr_todos": "Todos", "tr_copiar_curl": "Copiar como curl",
        "tr_copiado": "Copiado", "tr_simulado": "simulado",
        "tr_herramienta": "Herramienta", "tr_duracion": "Duración",
        "tr_tam": "Tamaño", "tr_estado_col": "Estado",
        "tr_curl_nota": "curl con secretos redactados; vuelve a poner tu "
        "token antes de reproducir.",
        "tr_sel_ayuda": "Elige un intercambio para ver petición y "
        "respuesta.",
        "conexion_vivo": "Conectado en vivo", "conexion_pausa": "Reconectando…",
        "aprobaciones": "Aprobaciones",
        "aprobaciones_ayuda": "Acciones dentro del contrato que esperan tu decisión. Aprobar nunca amplía el alcance: la puerta se revalida al solicitar, al resolver y al consumir, y cada aprobación es de un solo uso y expira.",
        "pendiente": "pendiente", "aprobada": "aprobada",
        "denegada": "denegada", "expirada": "expirada",
        "consumida": "consumida", "aprobar": "Aprobar",
        "denegar": "Denegar", "solicitar_aprobacion": "Solicitar aprobación",
        "accion": "Acción", "descripcion": "Descripción",
        "expira": "Expira", "motivo": "Motivo",
        "sin_aprobaciones": "Sin aprobaciones registradas.",
        "ttl_minutos": "Vigencia (minutos)",
        "perfiles_llm": "Perfiles LLM administrables",
        "perfil_ayuda": "Edita eco/pro/local o crea un perfil personalizado OpenAI-compatible. La clave se guarda solo en memoria del proceso (se pierde al reiniciar) o viene de su variable de entorno: nunca se persiste ni se muestra.",
        "nivel": "Nivel", "modelo": "Modelo", "url_base": "URL base",
        "precio_entrada": "Precio entrada USD/M",
        "precio_cache": "Precio caché USD/M",
        "precio_salida": "Precio salida USD/M",
        "variable_clave": "Variable de entorno de la clave",
        "clave_memoria": "Clave (solo memoria, opcional)",
        "requiere_clave": "Requiere clave",
        "guardar_perfil": "Guardar perfil",
        "cadena_respaldo": "Cadena de respaldo",
        "cadena_ayuda": "Niveles separados por coma, en orden: si el nivel falla, se prueba el siguiente. Vacío = sin respaldo.",
        "guardar_cadena": "Guardar cadena",
        "probar_conexion": "Probar conexión",
        "resultado_prueba": "Resultado de la prueba",
        "temas": "Temas visuales",
        "tema_ayuda": "El tema elegido se guarda en este navegador y se aplica en todo el panel, incluido el grafo.",
        "tema_claro": "Claro", "tema_oscuro": "Oscuro",
        "tema_medianoche": "Medianoche", "tema_esmeralda": "Esmeralda",
        "tema_contraste": "Contraste alto",
        "empresa": "Empresa", "empresas": "Empresas",
        "empresa_activa": "Empresa activa",
        "empresa_ayuda": "Todo el panel muestra solo los trabajos de la empresa activa. Archivar deja el panel en cero sin destruir datos.",
        "crear_empresa": "Crear empresa", "nombre_empresa": "Nombre de la empresa",
        "renombrar": "Renombrar", "archivar": "Archivar",
        "desarchivar": "Desarchivar", "archivada": "archivada",
        "activa": "activa", "cambiar_empresa": "Cambiar de empresa",
        "reset_empresa": "Reset de esta empresa",
        "reset_global": "Reset global",
        "reset_ayuda": "Antes de borrar se crea y verifica un respaldo JSON + SQLite (y copia de la evidencia) en la carpeta respaldos junto a la base. Escribe el nombre exacto para confirmar.",
        "reset_global_ayuda": "Borra todas las empresas y encargos tras el respaldo verificado y deja Laboratorio vacía. Escribe RESET para confirmar.",
        "confirmacion": "Confirmación", "respaldo_en": "Respaldo en",
        "panel_cero": "Panel en cero para esta empresa.",
        "csrf_titulo": "La sesión del formulario caducó",
        "csrf_ayuda": "No se guardó ningún cambio. Esto puede pasar si el panel se reinició mientras tenías la página abierta. Vuelve a la página anterior, recárgala e inténtalo de nuevo.",
        "csrf_volver": "Volver y recargar",
        "csrf_inicio": "Ir al resumen",
        "tabla_pagina": "Página", "tabla_de": "de",
        "tabla_anterior": "Anterior", "tabla_siguiente": "Siguiente",
        "tabla_por_pagina": "Por página",
        "tabla_resultados": "resultados",
        "ordenar_por": "Ordenar por",
        "postura_riesgo": "Postura de riesgo",
        "ir_contenido": "Saltar al contenido",
        "informe_hallazgos": "Informe por hallazgo",
        "riesgo_critico": "Crítico", "riesgo_alto": "Alto",
        "riesgo_moderado": "Moderado", "riesgo_bajo": "Bajo",
        "riesgo_sin": "Sin hallazgos",
        "riesgo_desc_critico": "Hay hallazgos críticos confirmados. Corrígelos antes que cualquier otra cosa.",
        "riesgo_desc_alto": "No hay críticos, pero sí hallazgos altos que exponen el entorno.",
        "riesgo_desc_moderado": "Los hallazgos confirmados son de severidad media o menor.",
        "riesgo_desc_bajo": "Solo hay hallazgos de severidad baja o informativa.",
        "riesgo_desc_sin": "Todavía no hay hallazgos confirmados para esta empresa.",
        "proximos_pasos": "Próximos pasos",
        "paso_aprobaciones": "Revisar {n} aprobaciones pendientes",
        "paso_criticos": "Corregir {n} hallazgos críticos (P1)",
        "paso_altos": "Planificar la corrección de {n} hallazgos altos",
        "paso_tope": "Fijar tope de gasto en {n} encargos sin tope",
        "paso_evidencia": "Revisar la cadena de evidencia: no verifica",
        "paso_nuevo": "Crear el primer encargo con un contrato firmado",
        "paso_listo": "Sin acciones pendientes: todo al día.",
        "cobertura_tareas": "Cobertura",
        "cobertura_desc": "tareas completadas",
        "distribucion_sev": "Distribución por severidad",
        "abrir_busqueda": "Buscar (Ctrl K)",
        "acceso_titular": "Consola de operación autorizada",
        "acceso_bajada": "Ingresa el token de arranque para operar el panel en este equipo.",
        "acceso_entrando": "Verificando…",
        "acceso_error_ayuda": "Copia el token completo desde la consola. Cada arranque genera uno nuevo.",
        "acceso_local": "Solo 127.0.0.1", "acceso_cookie": "Sesión HttpOnly",
        "acceso_evidencia": "Evidencia encadenada",
        "mostrar_token": "Mostrar token", "ocultar_token": "Ocultar token",
        "descripcion_impacto": "Descripción e impacto",
        "evidencia_h": "Evidencia", "deteccion": "Detección sugerida",
        "verificado": "Verificado", "verif_etiqueta": "Verificación",
        "verif_diferencial": "respuesta diferencial",
        "verif_tiempo": "basado en tiempo",
        "verif_fuera_de_banda": "fuera de banda (callback)",
        "comparar_corridas": "Comparar corridas",
        "comparar_necesita_dos": "Se necesitan al menos dos corridas para comparar.",
        "comparar_base": "Corrida base (A)",
        "comparar_nueva": "Corrida nueva (B)",
        "comparar_btn": "Comparar",
        "comparar_nuevos": "Nuevos",
        "comparar_corregidos": "Corregidos",
        "comparar_abiertos": "Aún abiertos",
        "comparar_aproximada": "Comparación aproximada: una corrida es anterior a esta función y no guardó instantánea.",
        "informe_html_descargar": "Informe HTML",
        "sarif_descargar": "Descargar SARIF",
        "poc_descargar": "Descargar PoC",
        "plazo": "Plazo",
    },
    "en": {
        "cumplimiento": "Compliance",
        "cve": "CVE/KEV intelligence",
        "cve_ayuda": "Banner matches (service and version) against a local catalog of public CVEs and CISA's KEV catalog. A signal to confirm the exact version, not a proven finding.",
        "cve_sin": "No CVE/KEV matches in this engagement's detected services.",
        "cve_servicio": "Service / version",
        "cve_corte": "Catalog as of",
        "cumpl_ayuda": "Indicative mapping of open gaps to SOC 2, ISO/IEC 27001, PCI DSS and HIPAA controls. It does not replace an auditor's judgment.",
        "cumpl_sin_brechas": "No open gaps to map to controls in this engagement.",
        "cumpl_sin_controles": "No controls implicated.",
        "cumpl_control": "Control",
        "webhook_titulo": "Alerts webhook",
        "webhook_guardar_btn": "Save webhook",
        "webhook_ayuda": "Optional. URL Optimus will POST each alert to as JSON, within the allowed egress. Secrets are redacted; no keys or tokens are sent.",
        "programaciones": "Schedules",
        "alertas": "Alerts",
        "cadencia_diaria": "Daily",
        "cadencia_semanal": "Weekly",
        "cadencia_horas": "Every N hours",
        "schedule_active_ui": "Active",
        "schedule_paused_ui": "Paused",
        "pausar": "Pause",
        "confirmar_eliminar": "Delete?",
        "eliminar": "Delete",
        "proxima": "Next",
        "ultima": "Last",
        "cadencia": "Cadence",
        "prog_vacia": "No schedules yet. Create one to automate recurring runs.",
        "prog_nueva": "New schedule",
        "prog_horas": "Hours",
        "prog_crear_btn": "Schedule",
        "prog_ayuda": "Continuous pentest repeats an engagement's run. Launch them with “optimus programar correr” from a system cron; each run respects the contract and the budget cap.",
        "prog_creada": "Schedule created.",
        "prog_eliminada": "Schedule deleted.",
        "no_leidas": "Unread",
        "marcar_leida": "Mark read",
        "marcar_todas": "Mark all read",
        "alerts_empty_ui": "No alerts. They appear here when a run finishes with new findings or crosses a spend threshold.",
        "alerts_ayuda": "Continuous-pentest alerts: new findings vs the previous run, and spend at 80% and 95% of the engagement budget.",
        "webhook_guardado": "Webhook saved.",
        "titulo": "Optimus Prime — local panel",
        "lema": "Autonomous professional red-team agent",
        "solo_autorizado": "Authorized use only",
        "acceso": "Sign in",
        "token_ayuda": "Paste the token printed in the console when the server started.",
        "entrar": "Enter",
        "saltar_animacion": "Skip animation",
        "ver_animacion": "Play animation",
        "acceso_estado": "Core online · 127.0.0.1 only",
        "acceso_titulo": "Authorized operations panel",
        "token_invalido": "Invalid token.",
        "login_bloqueado": "Too many attempts. Wait {seg} s before trying again.",
        "salir": "Sign out",
        "sandbox_titulo": "Execution sandbox",
        "sandbox_ayuda": "Real mode runs the tools in a Docker sandbox. Prepare it once from here; egress to the contract target is applied automatically on each real run.",
        "sandbox_preparar_btn": "Prepare sandbox",
        "sandbox_listo": "ready",
        "sandbox_no_preparado": "not prepared",
        "sandbox_preparando": "preparing…",
        "sandbox_sin_docker": "Docker not available here",
        "sandbox_error": "error",
        "sandbox_falta": "Prepare the sandbox before a real run: click “Prepare sandbox” and wait until it says “ready”.",
        "resumen": "Overview",
        "encargos": "Engagements",
        "hallazgos": "Findings",
        "activos": "Assets / Graph",
        "benchmark": "Benchmark",
        "modelos": "Models",
        "evidencia": "Evidence",
        "wifi": "WiFi",
        "host": "Machine / PC",
        "red_ad": "Internal network / AD",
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
        "desc_resumen": "Overview of engagements, findings, spend and live activity.",
        "desc_encargos": "Every engagement starts from a scope contract; track progress and spend here.",
        "desc_aprobaciones": "Sensitive actions waiting for your decision before they run.",
        "desc_hallazgos": "All findings with filters, sorting and remediation priority.",
        "desc_activos": "Discovered asset network: targets, services, endpoints and findings.",
        "desc_benchmark": "Honest comparison against the baseline, with cost per finding.",
        "desc_modelos": "Model tiers, LLM profiles and cumulative usage.",
        "desc_evidencia": "SHA-256 chained evidence and recorded traffic.",
        "desc_wifi": "Local passive WiFi audit, authorized networks only.",
        "desc_host": "Read-only audit of the contract machine or your own.",
        "desc_red_ad": "Contract-bounded internal inventory, AD graph, and paths to Domain Admins.",
        "desc_ajustes": "Visual theme, panel settings and security status.",
        "vacio_titulo": "Nothing here yet",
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
        "cc_titulo": "Run progress",
        "cc_trabajando": "Working",
        "cc_esperando_modelo": "Waiting for model",
        "cc_detenido": "Stopped",
        "cc_terminado": "Finished",
        "cc_inactivo": "Idle",
        "cc_quedan": "left",
        "cc_sin_limite": "no time limit",
        "cc_ultima_hace": "last action",
        "cc_sin_actividad": "no activity for",
        "cc_de": "of",
        "retest_btn": "Re-test fix",
        "retest_ayuda": "Re-runs this finding's test; if it no longer reproduces, it is closed as fixed with evidence.",
        "retest_confirma": "Re-test this finding's fix? If it no longer reproduces, it will be marked fixed.",
        "retest_corregido": "Re-test: finding fixed; closure recorded in the evidence.",
        "retest_sigue": "Re-test: the finding still reproduces.",
        "retest_requiere_sonda": "Re-test: needs the real sandbox/target; state unchanged.",
        "retest_estado_no_apto": "Re-test: the finding is not in a re-testable state.",
        "retest_denegada": "Re-test denied by the gate: ",
        "retest_corregido_insignia": "Fixed (re-tested)",
        "aprobar_prueba": "Approve next test",
        "aprobar_prueba_ayuda": "Creates a one-use approval "
        "re-validated against the contract and launches this "
        "finding's lab post-exploitation chain.",
        "aprobar_prueba_lanzada": "Test approved; post-exploitation "
        "chain running",
        "aprobar_prueba_denegada": "The gate denied the test: out of "
        "contract or action not allowed",
        "aprobar_prueba_no_confirmado": "The test is only approved on "
        "confirmed findings",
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
        "tok_titulo": "Tokens used",
        "tok_sub": "Token consumption and estimated cost for the active company, live.",
        "tok_total": "Tokens (total)",
        "tok_costo": "Estimated cost",
        "tok_por_modelo": "By model",
        "tok_por_encargo": "By engagement",
        "tok_sin_uso": "No model usage in this company yet.",
        "tok_aviso_80": "Near the cap",
        "tok_aviso_95": "Cap almost spent",
        "tok_aviso_sub": "Engagements over 80% of their spend cap.",
        "tok_vivo": "Updates live while running.",
        "wifi_titulo": "Authorized WiFi audit",
        "wifi_nota": "Own or contracted networks only, declared in the contract by SSID/BSSID. No deauthentication: deauth is DoS and always prohibited.",
        "wifi_local": "Capture runs on the local agent with a monitor-mode adapter; the VPS has no WiFi adapter. Contract WiFi targets and their findings show here.",
        "wifi_sin": "No WiFi targets in current contracts.",
        "host_titulo": "Authorized machine/PC audit",
        "host_nota": "Contracted machine only, or your own with the read-only local agent. No third-party exploitation, no uncontracted lateral movement, no other people's credentials.",
        "host_local": "Remote: safe nmap against the contract IP. Own: python3 -m optimus host local-agent, then host import optimus-host.json.",
        "host_remota": "Authorized remote",
        "host_propia": "Own machine (local agent)",
        "red_ad_titulo": "Authorized internal network and Active Directory",
        "red_ad_nota": "Contract ranges or lab only. Detection, safe validation, and paths: no relay, coercion, DCSync, or full hashes. Credentials only in memory/environment or a mounted secret.",
        "red_ad_local": "Safe plan from the contract plus BloodHound/LDAP/nmap import; with --engagement, findings and the AD graph land here and in Assets/Graph.",
        "red_ad_nodos": "AD nodes",
        "red_ad_rutas": "Paths to DA",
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
        "grafo_ayuda": "Drag to pan · wheel or pinch to zoom (zoom in to see full labels) · click a node to light up its path · double-click a group or branch to expand it",
        "grafo_diseno": "Graph layout",
        "diseno_flujo": "Flow",
        "diseno_flujo_ayuda": "Columns: target → service → endpoints → findings → credentials",
        "diseno_radial": "Radial",
        "diseno_radial_ayuda": "Target in the center with rings for services, endpoints and findings",
        "diseno_viva": "Live network",
        "diseno_viva_ayuda": "Floating nodes with soft physics and flow pulses",
        "diseno_arbol": "Tree",
        "diseno_arbol_ayuda": "Vertical hierarchy; double-click a node to fold or unfold its branch",
        "diseno_constelacion": "Constellation",
        "diseno_constelacion_ayuda": "Starfield background with nodes glowing by severity",
        "diseno_terminal": "Hacker terminal",
        "diseno_terminal_ayuda": "Dark console with a grid, neon-edged hexagonal nodes and packets travelling along links",
        "diseno_nucleo": "Prime core",
        "diseno_nucleo_ayuda": "The target is an energy core; services, endpoints and findings move in orbits",
        "diseno_ataque": "Attack map",
        "diseno_ataque_ayuda": "Stages left to right with the routes to critical and high findings highlighted",
        "diseno_matriz": "Matrix",
        "diseno_matriz_ayuda": "Grid with a character-rain background and nodes as terminals with a sweep",
        "diseno_circuito": "Circuit",
        "diseno_circuito_ayuda": "Nodes as chips with traces and energy pulses running along the links",
        "diseno_radar": "Radar",
        "diseno_radar_ayuda": "Continuous circular sweep; nodes light up as the beam passes",
        "diseno_telarana": "Living web",
        "diseno_telarana_ayuda": "Spring physics: nodes float and react to the cursor",
        "etapa_objetivo": "Target",
        "etapa_servicio": "Service",
        "etapa_endpoint": "Endpoint",
        "etapa_hallazgo": "Finding",
        "etapa_credencial": "Credential",
        "grafo_pausar": "Pause animations",
        "grafo_reanudar": "Resume animations",
        "grafo_relacion": "Relation",
        "grafo_redundantes": "Show redundant service → finding",
        "grafo_trabajando": "Working · live flow",
        "grafo_actualizado": "The graph grew · update",
        "grafo_pantalla": "Fullscreen",
        "grafo_cerrar": "Close detail",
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
        "nodo_ad_ca": "CA",
        "nodo_ad_plantilla_certificado": "Certificate template",
        "nodo_ad_objeto": "AD object",
        "nodo_ad_contenedor": "AD container",
        "nodo_ad_dominio": "Domain",
        "nodo_ad_ou": "OU",
        "nodo_ad_gpo": "GPO",
        "nodo_ad_equipo": "AD computer",
        "nodo_ad_grupo": "AD group",
        "nodo_ad_usuario": "AD user",
        "seccion_operacion": "Operations",
        "seccion_analisis": "Analysis",
        "seccion_sistema": "System",
        "menu": "Menu",
        "tema": "Toggle light/dark theme",
        "lateral": "Collapse or expand the sidebar",
        "en_vivo": "Live",
        "pausado": "Paused",
        "actividad_dias": "Activity (14 days)",
        "total": "total",
        "tendencia": "Trend per engagement",
        "leyenda": "Legend",
        "tipos": "Types",
        "detalle_nodo": "Node detail",
        "selecciona_nodo": "Click a node to see its detail and connections.",
        "conexiones": "Connections",
        "acercar": "Zoom in",
        "alejar": "Zoom out",
        "restablecer": "Reset view",
        "ayuda_grafo": "Wheel: zoom · Drag: pan · Click: detail",
        "sin_grafo": "No nodes yet: the graph is built as targets, actions and findings are recorded.",
        "tab_operacion": "Operation", "tab_trafico": "Traffic / Evidence",
        "tab_activos": "Assets", "actividad_vivo": "Live activity",
        "buscar_global": "Search engagements, findings, CWE, endpoints…",
        "buscar_global_ayuda": "Ctrl+K to search · ↑↓ to move · Enter to open · Esc to close",
        "sin_resultados": "No results for that search.",
        "cargando": "Loading…", "trafico_ayuda": "Exchanges and evidence recorded by the run, linked to the finding when one exists. Secrets redacted.",
        "hash_evidencia": "Evidence hash", "ver_hallazgo": "View finding",
        "sin_trafico": "No traffic or evidence recorded yet.",
        "tr_intercambios": "HTTP exchanges",
        "tr_sin_intercambios": "No HTTP exchanges recorded yet.",
        "tr_peticion": "Request", "tr_respuesta": "Response",
        "tr_cabeceras": "Headers", "tr_cuerpo": "Body",
        "tr_f_metodo": "Method", "tr_f_estado": "Status",
        "tr_f_host": "Host", "tr_f_texto": "Search URL or body",
        "tr_todos": "All", "tr_copiar_curl": "Copy as curl",
        "tr_copiado": "Copied", "tr_simulado": "simulated",
        "tr_herramienta": "Tool", "tr_duracion": "Duration",
        "tr_tam": "Size", "tr_estado_col": "Status",
        "tr_curl_nota": "curl with secrets redacted; put your token back "
        "before replaying.",
        "tr_sel_ayuda": "Pick an exchange to see request and response.",
        "conexion_vivo": "Live connected", "conexion_pausa": "Reconnecting…",
        "aprobaciones": "Approvals",
        "aprobaciones_ayuda": "In-contract actions waiting for your decision. Approving never widens scope: the gate is revalidated when requesting, resolving and consuming, and each approval is single-use and expires.",
        "pendiente": "pending", "aprobada": "approved",
        "denegada": "denied", "expirada": "expired",
        "consumida": "consumed", "aprobar": "Approve",
        "denegar": "Deny", "solicitar_aprobacion": "Request approval",
        "accion": "Action", "descripcion": "Description",
        "expira": "Expires", "motivo": "Reason",
        "sin_aprobaciones": "No approvals recorded.",
        "ttl_minutos": "Validity (minutes)",
        "perfiles_llm": "Manageable LLM profiles",
        "perfil_ayuda": "Edit eco/pro/local or create a custom OpenAI-compatible profile. The key is kept only in process memory (lost on restart) or comes from its environment variable: never persisted, never shown.",
        "nivel": "Tier", "modelo": "Model", "url_base": "Base URL",
        "precio_entrada": "Input price USD/M",
        "precio_cache": "Cache price USD/M",
        "precio_salida": "Output price USD/M",
        "variable_clave": "Key environment variable",
        "clave_memoria": "Key (memory only, optional)",
        "requiere_clave": "Requires key",
        "guardar_perfil": "Save profile",
        "cadena_respaldo": "Fallback chain",
        "cadena_ayuda": "Comma-separated tiers, in order: if the tier fails, the next one is tried. Empty = no fallback.",
        "guardar_cadena": "Save chain",
        "probar_conexion": "Test connection",
        "resultado_prueba": "Test result",
        "temas": "Visual themes",
        "tema_ayuda": "The chosen theme is stored in this browser and applies across the whole panel, graph included.",
        "tema_claro": "Light", "tema_oscuro": "Dark",
        "tema_medianoche": "Midnight", "tema_esmeralda": "Emerald",
        "tema_contraste": "High contrast",
        "empresa": "Company", "empresas": "Companies",
        "empresa_activa": "Active company",
        "empresa_ayuda": "The whole panel shows only the active company's work. Archiving zeroes the panel without destroying data.",
        "crear_empresa": "Create company", "nombre_empresa": "Company name",
        "renombrar": "Rename", "archivar": "Archive",
        "desarchivar": "Unarchive", "archivada": "archived",
        "activa": "active", "cambiar_empresa": "Switch company",
        "reset_empresa": "Reset this company",
        "reset_global": "Global reset",
        "reset_ayuda": "Before deleting, a verified JSON + SQLite backup (plus an evidence copy) is created in the respaldos folder next to the database. Type the exact name to confirm.",
        "reset_global_ayuda": "Deletes every company and engagement after the verified backup and leaves an empty Laboratorio. Type RESET to confirm.",
        "confirmacion": "Confirmation", "respaldo_en": "Backup at",
        "panel_cero": "Panel zeroed for this company.",
        "csrf_titulo": "The form session expired",
        "csrf_ayuda": "No change was saved. This can happen if the panel restarted while the page was open. Go back, reload the page, and try again.",
        "csrf_volver": "Go back and reload",
        "csrf_inicio": "Go to overview",
        "tabla_pagina": "Page", "tabla_de": "of",
        "tabla_anterior": "Previous", "tabla_siguiente": "Next",
        "tabla_por_pagina": "Per page",
        "tabla_resultados": "results",
        "ordenar_por": "Sort by",
        "postura_riesgo": "Risk posture",
        "ir_contenido": "Skip to content",
        "informe_hallazgos": "Per-finding report",
        "riesgo_critico": "Critical", "riesgo_alto": "High",
        "riesgo_moderado": "Moderate", "riesgo_bajo": "Low",
        "riesgo_sin": "No findings",
        "riesgo_desc_critico": "There are confirmed critical findings. Fix them before anything else.",
        "riesgo_desc_alto": "No criticals, but high findings expose the environment.",
        "riesgo_desc_moderado": "Confirmed findings are medium severity or lower.",
        "riesgo_desc_bajo": "Only low or informational findings remain.",
        "riesgo_desc_sin": "No confirmed findings for this company yet.",
        "proximos_pasos": "Next steps",
        "paso_aprobaciones": "Review {n} pending approvals",
        "paso_criticos": "Fix {n} critical findings (P1)",
        "paso_altos": "Plan remediation for {n} high findings",
        "paso_tope": "Set a spend cap on {n} engagements without one",
        "paso_evidencia": "Check the evidence chain: it does not verify",
        "paso_nuevo": "Create the first engagement with a signed contract",
        "paso_listo": "Nothing pending: all caught up.",
        "cobertura_tareas": "Coverage",
        "cobertura_desc": "tasks completed",
        "distribucion_sev": "Severity distribution",
        "abrir_busqueda": "Search (Ctrl K)",
        "acceso_titular": "Authorized operations console",
        "acceso_bajada": "Enter the startup token to operate the panel on this machine.",
        "acceso_entrando": "Verifying…",
        "acceso_error_ayuda": "Copy the full token from the console. Every start generates a new one.",
        "acceso_local": "127.0.0.1 only", "acceso_cookie": "HttpOnly session",
        "acceso_evidencia": "Chained evidence",
        "mostrar_token": "Show token", "ocultar_token": "Hide token",
        "descripcion_impacto": "Description and impact",
        "evidencia_h": "Evidence", "deteccion": "Suggested detection",
        "verificado": "Verified", "verif_etiqueta": "Verification",
        "verif_diferencial": "differential response",
        "verif_tiempo": "time-based",
        "verif_fuera_de_banda": "out-of-band (callback)",
        "comparar_corridas": "Compare runs",
        "comparar_necesita_dos": "At least two runs are needed to compare.",
        "comparar_base": "Base run (A)",
        "comparar_nueva": "New run (B)",
        "comparar_btn": "Compare",
        "comparar_nuevos": "New",
        "comparar_corregidos": "Fixed",
        "comparar_abiertos": "Still open",
        "comparar_aproximada": "Approximate comparison: one run predates this feature and stored no snapshot.",
        "informe_html_descargar": "HTML report",
        "sarif_descargar": "Download SARIF",
        "poc_descargar": "Download PoC",
        "plazo": "Timeframe",
    },
}

# W7: más idiomas (zh-CN, pt-BR, fr, de) con paridad de claves.
from .web_idiomas import IDIOMAS, registrar as _registrar_idiomas  # noqa: E402

_registrar_idiomas(_TEXTOS)

# Idioma de la petición en curso, para rótulos que se pintan lejos de
# donde se conoce ``lang`` (severidades). Solo presentación.
_IDIOMA_ACTUAL: contextvars.ContextVar[str] = contextvars.ContextVar(
    "idioma_actual", default="es")


def _sev(severidad: str) -> str:
    """Nombre visible de una severidad en el idioma de la petición; el
    valor guardado (clases, filtros, URLs) no cambia."""
    textos = _TEXTOS.get(_IDIOMA_ACTUAL.get(), _TEXTOS["es"])
    return textos.get(f"sev_{severidad}", severidad)


def _metodo_verif(lang: str, metodo: str | None) -> str:
    """Nombre visible del método de verificación (W15)."""
    if not metodo:
        return ""
    return _TEXTOS[lang].get(f"verif_{metodo}", metodo)


def _selector_idioma(lang: str, accion: str, clase: str = "idiomas",
                     ident: str = "sel-idioma") -> str:
    """Selector de idioma: GET al propio panel, sin JS obligatorio."""
    t = _TEXTOS[lang]
    opciones = "".join(
        f'<option value="{codigo}" lang="{codigo}"'
        f'{" selected" if codigo == lang else ""}>{_esc(nombre)}</option>'
        for codigo, nombre in IDIOMAS)
    return (f'<form class="{clase}" method="get" action="{_esc(accion)}">'
            f'<label class="solo-lector" for="{ident}">'
            f'{_esc(t["idioma_cambiar"])}</label>'
            f'<select id="{ident}" name="lang" data-idioma'
            f' title="{_esc(t["idioma_cambiar"])}">{opciones}</select>'
            f'<noscript><button type="submit">OK</button></noscript></form>')

# Iconos SVG propios (trazo, currentColor), sin recursos externos.
_ICONOS = {
    "resumen": '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    "encargos": '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M3 13h18"/>',
    "hallazgos": '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    "aprobaciones": '<path d="M9 12l2 2 4-4"/><circle cx="12" cy="12" r="9"/>',
    "activos": '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M10.9 7.2 6.2 15.8M13.1 7.2l4.7 8.6M7.5 18h9"/>',
    "benchmark": '<path d="M3 3v18h18"/><path d="m7 15 4-4 3 3 6-7"/>',
    "modelos": '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    "evidencia": '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6l7-3z"/><path d="m9 12 2 2 4-4"/>',
    "host": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    "wifi": '<path d="M2 9c6-5 14-5 20 0M5 13c4-3.5 10-3.5 14 0M8.5 16.5c2-1.7 5-1.7 7 0"/><circle cx="12" cy="20" r="1" fill="currentColor"/>',
    "red_ad": '<circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7.5 6h9M6.5 8l4 7.5M17.5 8l-4 7.5"/>',
    "ajustes": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
    "buscar": '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
    "menu": '<path d="M4 6h16M4 12h16M4 18h16"/>',
    "rayo": '<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8z"/>',
    "dinero": '<circle cx="12" cy="12" r="9"/><path d="M15 9.5c-.5-1-1.6-1.5-3-1.5-1.7 0-3 .9-3 2s1.3 1.7 3 2 3 .9 3 2-1.3 2-3 2c-1.4 0-2.5-.5-3-1.5M12 6v2M12 16v2"/>',
    "diana": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1" fill="currentColor"/>',
    "mas": '<path d="M12 5v14M5 12h14"/>',
    "menos": '<path d="M5 12h14"/>',
    "reiniciar": '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
    "diseno_flujo": '<circle cx="4" cy="12" r="2"/><circle cx="12" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><circle cx="20" cy="12" r="2"/><path d="M6 11l4-4M6 13l4 4M14 7l4 4M14 17l4-4"/>',
    "diseno_radial": '<circle cx="12" cy="12" r="2"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="10"/>',
    "diseno_viva": '<circle cx="6" cy="7" r="2"/><circle cx="17" cy="5" r="2"/><circle cx="18" cy="17" r="2"/><circle cx="7" cy="18" r="2"/><path d="M8 7.5c3 0 5-1.5 7-2M17 7c1 3 1 6 1 8M16 17.5c-3 .5-5 .5-7 .5M6.5 16c-.5-3-.5-5-.5-7"/>',
    "diseno_arbol": '<circle cx="12" cy="4" r="2"/><circle cx="5" cy="20" r="2"/><circle cx="12" cy="20" r="2"/><circle cx="19" cy="20" r="2"/><path d="M12 6v12M5 18v-4h14v4"/>',
    "diseno_terminal": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M12 15h5"/>',
    "diseno_nucleo": '<circle cx="12" cy="12" r="2.5"/><ellipse cx="12" cy="12" rx="10" ry="4"/><ellipse cx="12" cy="12" rx="4" ry="10"/>',
    "diseno_ataque": '<path d="M3 6h4M3 12h4M3 18h4M10 4v16M14 4v16"/><path d="M17 8l4 4-4 4"/>',
    "diseno_constelacion": '<path d="M12 3l1.8 4.6L18 9l-4.2 1.4L12 15l-1.8-4.6L6 9l4.2-1.4z"/><circle cx="19" cy="18" r="1"/><circle cx="5" cy="19" r="1"/><circle cx="20" cy="4" r="1"/>',
    "diseno_matriz": '<rect x="4" y="3" width="4" height="4"/><rect x="10" y="3" width="4" height="4"/><rect x="16" y="3" width="4" height="4"/><rect x="4" y="10" width="4" height="4"/><rect x="10" y="10" width="4" height="4"/><rect x="16" y="10" width="4" height="4"/><rect x="4" y="17" width="4" height="4"/><rect x="10" y="17" width="4" height="4"/>',
    "diseno_circuito": '<rect x="9" y="9" width="6" height="6" rx="1"/><path d="M12 3v6M12 15v6M3 12h6M15 12h6"/><circle cx="12" cy="3" r="1"/><circle cx="12" cy="21" r="1"/><circle cx="3" cy="12" r="1"/><circle cx="21" cy="12" r="1"/>',
    "diseno_radar": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l7-4"/><circle cx="12" cy="12" r="1.5"/>',
    "diseno_telarana": '<path d="M12 2v20M2 12h20M5 5l14 14M19 5L5 19"/><circle cx="12" cy="12" r="4"/><circle cx="12" cy="12" r="8"/>',
    "pausar": '<rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/>',
    "reanudar": '<path d="M7 4l13 8-13 8z"/>',
    "panel": '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M9 3v18"/>',
    "sol": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    "luna": '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
    "empresa": '<path d="M4 21V5a1 1 0 0 1 1-1h9a1 1 0 0 1 1 1v16M15 9h4a1 1 0 0 1 1 1v11M3 21h18"/><path d="M8 8h3M8 12h3M8 16h3"/>',
    "alerta": '<path d="M12 3.5 2.6 19.5a1 1 0 0 0 .9 1.5h17a1 1 0 0 0 .9-1.5L12 3.5z"/><path d="M12 10v4.5M12 17.5h.01"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
    "check": '<circle cx="12" cy="12" r="9"/><path d="m8.5 12.5 2.5 2.5 4.5-5"/>',
    "flecha": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "candado": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    "ojo": '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    "cadena": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    "selector": '<path d="m7 15 5 5 5-5M7 9l5-5 5 5"/>',
    # W9: asistente de nuevo encargo
    "plantilla": '<path d="m12 3 9 4.5-9 4.5-9-4.5z"/><path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5"/>',
    "subir": '<path d="M12 15V4M7.5 8.5 12 4l4.5 4.5"/><path d="M4 15v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>',
    "basura": '<path d="M4 7h16M9.5 7V4.5h5V7M6.5 7l.8 12a2 2 0 0 0 2 1.9h5.4a2 2 0 0 0 2-1.9l.8-12M10 11v6M14 11v6"/>',
    "editar": '<path d="M4 20h4L19 9a2.8 2.8 0 0 0-4-4L4 16z"/><path d="m13.5 6.5 4 4"/>',
    "flecha_izq": '<path d="M19 12H5M11 6l-6 6 6 6"/>',
    # W25: pentest continuo y alertas
    "programaciones": '<circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/>',
    "reloj": '<circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/>',
    "alertas": '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>',
    "cumplimiento": '<path d="M12 3 5 6v5c0 4.2 2.9 8 7 9 4.1-1 7-4.8 7-9V6l-7-3z"/><path d="m9 12 2 2 4-4"/>',
    "cve": '<path d="M12 2 4 5v6c0 5 3.4 8.3 8 10 4.6-1.7 8-5 8-10V5l-8-3z"/><path d="M12 8v4M12 15.5h.01"/>',
    "salir": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
}

_NAV_SECCIONES = (
    ("seccion_operacion", (("/", "resumen"), ("/encargos", "encargos"),
                           ("/programaciones", "programaciones"),
                           ("/aprobaciones", "aprobaciones"),
                           ("/hallazgos", "hallazgos"),
                           ("/alertas", "alertas"),
                           ("/activos", "activos"))),
    ("seccion_analisis", (("/benchmark", "benchmark"),
                          ("/modelos", "modelos"),
                          ("/cve", "cve"),
                          ("/cumplimiento", "cumplimiento"),
                          ("/evidencia", "evidencia"))),
    ("seccion_sistema", (("/wifi", "wifi"), ("/host", "host"),
                         ("/red-ad", "red_ad"),
                         ("/ajustes", "ajustes"))),
)
_NAV = tuple(item for _, items in _NAV_SECCIONES for item in items)

_CSS = """
:root{--fondo:#fafafa;--lienzo:#ffffff;--panel:#ffffff;--panel2:#f4f4f5;--panel3:#f4f4f5;
--lateral:#ffffff;--borde:#e4e4e7;--borde2:#e4e4e7;--borde3:#d4d4d8;
--texto:#09090b;--suave:#71717a;--tenue:#a1a1aa;
--primario:#18181b;--primario-texto:#fafafa;--anillo:#a1a1aa;
--azul:#2563eb;--azul2:#2563eb;--verde:#059669;--verde2:#059669;--cian:#0891b2;
--violeta:#7c3aed;--rojo:#dc2626;--ambar:#d97706;
--critica:#dc2626;--alta:#ea580c;--media:#ca8a04;--baja:#2563eb;--informativa:#71717a;
--radio:12px;--sombra:0 1px 2px rgba(0,0,0,.05);--sombra2:0 1px 3px rgba(0,0,0,.08),0 1px 2px -1px rgba(0,0,0,.06);
--cristal:rgba(250,250,250,.82);--grafo-fondo:#fcfcfd;--grafo-punto:rgba(113,113,122,.22);
--fuente:"Geist","Geist Sans",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC",sans-serif;
--mono:"Geist Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
color-scheme:light}
html.oscuro{--fondo:#09090b;--lienzo:#09090b;--panel:#111113;--panel2:#18181b;--panel3:#27272a;
--lateral:#111113;--borde:rgba(255,255,255,.09);--borde2:rgba(255,255,255,.12);--borde3:rgba(255,255,255,.2);
--texto:#fafafa;--suave:#a1a1aa;--tenue:#71717a;
--primario:#fafafa;--primario-texto:#18181b;--anillo:#52525b;
--azul:#3b82f6;--azul2:#60a5fa;--verde:#10b981;--verde2:#34d399;--cian:#22d3ee;
--violeta:#a78bfa;--rojo:#ef4444;--ambar:#f59e0b;
--critica:#ef4444;--alta:#f97316;--media:#eab308;--baja:#3b82f6;--informativa:#a1a1aa;
--sombra:0 1px 2px rgba(0,0,0,.4);--sombra2:0 1px 3px rgba(0,0,0,.5);
--cristal:rgba(9,9,11,.8);--grafo-fondo:#0c0c0e;--grafo-punto:rgba(161,161,170,.14);
color-scheme:dark}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--fondo);color:var(--texto);font-family:var(--fuente);
font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased;font-feature-settings:"cv11","ss01"}
a{color:var(--texto);text-decoration:underline;text-decoration-color:var(--borde3);text-underline-offset:3px}
a:hover{text-decoration-color:currentColor}
h1,h2,h3,h4{letter-spacing:-.015em}h4{margin:.2rem 0 .6rem;font-size:.875rem;color:var(--suave);font-weight:500}
::selection{background:color-mix(in srgb,var(--azul) 25%,transparent)}
:focus-visible{outline:2px solid var(--anillo);outline-offset:2px}
.disposicion{display:grid;grid-template-columns:16rem minmax(0,1fr);min-height:100vh;transition:grid-template-columns .2s ease}
/* ---- barra lateral flotante ---- */
.lateral{position:sticky;top:.5rem;height:calc(100vh - 1rem);margin:.5rem 0 .5rem .5rem;overflow-y:auto;overflow-x:hidden;
padding:.6rem .5rem;background:var(--lateral);border:1px solid var(--borde);border-radius:var(--radio);
box-shadow:var(--sombra2);display:flex;flex-direction:column;gap:.6rem;z-index:40}
.marca{display:flex;gap:.6rem;align-items:center;padding:.35rem .4rem;border-radius:8px;min-width:0}
.marca img{height:32px;width:32px;flex:none;border-radius:8px;background:var(--primario);padding:3px}
.marca div{min-width:0}
.marca h1{margin:0;font-size:.875rem;font-weight:600;line-height:1.2;letter-spacing:0;white-space:nowrap}
.marca p{margin:0;color:var(--suave);font-size:.72rem;line-height:1.3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sello{display:flex;align-items:center;gap:.45rem;margin:0 .4rem;padding:.35rem .6rem;
border-radius:8px;border:1px solid color-mix(in srgb,var(--ambar) 35%,transparent);
background:color-mix(in srgb,var(--ambar) 8%,transparent);color:var(--ambar);font-size:.72rem;font-weight:500;white-space:nowrap;overflow:hidden}
.sello::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--ambar);flex:none}
nav.menu{display:flex;flex-direction:column;gap:2px}
nav.menu .seccion{color:var(--suave);font-size:.72rem;font-weight:500;padding:.75rem .5rem .3rem;white-space:nowrap}
nav.menu .seccion:first-child{padding-top:.15rem}
nav.menu a{position:relative;display:flex;align-items:center;gap:.6rem;height:2rem;padding:0 .5rem;
border-radius:6px;color:var(--texto);font-weight:400;font-size:.875rem;text-decoration:none;white-space:nowrap;
transition:background .12s,color .12s}
nav.menu a svg{width:16px;height:16px;flex:none;color:var(--suave)}
nav.menu a:hover{background:var(--panel2)}
nav.menu a.activo{background:var(--panel2);font-weight:500}
nav.menu a.activo svg{color:var(--texto)}
nav.menu .conteo{margin-left:auto;font-size:.72rem;color:var(--suave);font-variant-numeric:tabular-nums;font-weight:500}
.lateral .pie{margin-top:auto;color:var(--suave);font-size:.72rem;padding:.7rem .5rem .2rem;
border-top:1px solid var(--borde);line-height:1.45}
.lateral .pie strong{color:var(--texto);font-weight:500}
html.mini .disposicion{grid-template-columns:4.25rem minmax(0,1fr)}
html.mini .lateral{padding:.6rem .4rem;align-items:center}
html.mini .marca{padding:.3rem 0}
html.mini .marca div,html.mini .sello,html.mini nav.menu .seccion,html.mini nav.menu a span,html.mini .lateral .pie{display:none}
html.mini nav.menu{width:100%}
html.mini nav.menu a{justify-content:center;padding:0;width:2.25rem;height:2.25rem;margin:1px auto}
html.mini nav.menu .seccion+a,html.mini nav.menu a+.seccion+a{margin-top:.6rem}
.cubierta{display:none}
#menu-movil{position:absolute;opacity:0;pointer-events:none}
/* ---- barra superior fija ---- */
.principal{min-width:0;display:flex;flex-direction:column}
.barra-superior{position:sticky;top:0;z-index:20;display:flex;gap:.6rem;align-items:center;height:3.5rem;
padding:0 1.5rem;background:var(--cristal);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
border-bottom:1px solid var(--borde)}
.separador{width:1px;height:1rem;background:var(--borde3);flex:none}
.titulo-pagina{min-width:0;display:flex;align-items:baseline;gap:.6rem}
.titulo-pagina h2{margin:0;font-size:.95rem;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.barra-superior .sub{color:var(--suave);font-size:.78rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.icono-btn,.boton-menu{display:inline-flex;width:2rem;height:2rem;padding:0;border-radius:6px;border:0;
align-items:center;justify-content:center;color:var(--texto);background:transparent;cursor:pointer;flex:none;box-shadow:none}
.icono-btn:hover,.boton-menu:hover{background:var(--panel2);filter:none;color:var(--texto)}
.icono-btn svg,.boton-menu svg{width:16px;height:16px}
.boton-menu{display:none}
.icono-btn{color:var(--texto)}
.icono-btn [data-icono-tema]{display:inline-flex;color:var(--texto)}
.icono-btn [data-icono-tema][hidden]{display:none!important}
.icono-btn svg{stroke:currentColor}
.icono-btn:hover{background:var(--panel3);color:var(--texto)}
.icono-btn:focus-visible{outline:2px solid var(--azul);outline-offset:2px;background:var(--panel3)}
.form-salir{margin:0;display:flex;flex:none}
.selector-empresa{display:flex;align-items:center;gap:.35rem;flex:none}
.selector-empresa select{width:auto;max-width:11rem;height:2.1rem;margin:0}
.empresa-activa{margin:0 .4rem;padding:.45rem .6rem;border:1px solid var(--borde);border-radius:8px;background:var(--panel2);font-size:.78rem}
.empresa-activa strong{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
html.mini .empresa-activa{display:none}
@media(max-width:1024px){.selector-empresa select{max-width:7.5rem}}
.buscador{position:relative;display:flex;margin-left:auto;flex:1;max-width:320px}
.buscador svg{position:absolute;left:.65rem;top:50%;width:15px;height:15px;transform:translateY(-50%);color:var(--suave);pointer-events:none}
.buscador input{margin:0;height:2.1rem;padding-left:2rem;background:var(--panel);box-shadow:var(--sombra)}
.buscador button{position:absolute;opacity:0;width:1px;height:1px;padding:0;pointer-events:none}
.estado-pill{display:inline-flex;align-items:center;gap:.45rem;height:2rem;border:1px solid var(--borde);
background:var(--panel);border-radius:8px;padding:0 .7rem;font-size:.78rem;font-weight:500;color:var(--texto);
white-space:nowrap;text-decoration:none;box-shadow:var(--sombra)}
.estado-pill:hover{background:var(--panel2)}
.punto{width:7px;height:7px;border-radius:50%;background:var(--verde);box-shadow:0 0 0 3px color-mix(in srgb,var(--verde) 20%,transparent);flex:none}
.punto.malo{background:var(--rojo);box-shadow:0 0 0 3px color-mix(in srgb,var(--rojo) 20%,transparent)}
.idiomas{display:flex;border:1px solid var(--borde);border-radius:8px;overflow:hidden;flex:none;background:var(--panel);padding:2px;gap:2px}
.idiomas a{padding:.18rem .5rem;font-size:.72rem;font-weight:500;color:var(--suave);text-decoration:none;border-radius:5px}
.idiomas a.activo{background:var(--panel2);color:var(--texto)}
.avatar{width:2rem;height:2rem;border-radius:999px;display:grid;place-items:center;flex:none;
background:var(--panel3);color:var(--texto);font-weight:600;font-size:.72rem;border:1px solid var(--borde)}
main{padding:1.5rem;max-width:1600px;width:100%;margin:0 auto}
footer{color:var(--suave);text-align:center;padding:1.2rem;font-size:.75rem}
/* ---- KPI ---- */
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin:0 0 1rem}
.kpi{position:relative;overflow:hidden;background:linear-gradient(to top,color-mix(in srgb,var(--panel2) 55%,var(--panel)),var(--panel));
border:1px solid var(--borde);border-radius:var(--radio);padding:1.2rem 1.3rem 1.1rem;box-shadow:var(--sombra)}
.kpi-cab{display:flex;align-items:center;gap:.5rem;flex-direction:row-reverse;justify-content:space-between}
.kpi-icono{width:1.75rem;height:1.75rem;border-radius:7px;display:grid;place-items:center;flex:none;
color:var(--acento,var(--suave));border:1px solid var(--borde);background:var(--panel)}
.kpi.verde{--acento:var(--verde)}.kpi.violeta{--acento:var(--violeta)}.kpi.ambar{--acento:var(--ambar)}
.kpi.cian{--acento:var(--cian)}.kpi.rojo{--acento:var(--rojo)}
.kpi-icono svg{width:14px;height:14px}
.kpi .etiqueta{color:var(--suave);font-size:.84rem;font-weight:400}
.kpi .numero{font-size:1.9rem;font-weight:600;line-height:1.15;margin:.35rem 0 .55rem;
font-variant-numeric:tabular-nums;letter-spacing:-.025em}
.kpi{display:flex;flex-direction:column}
.kpi-pie{display:flex;flex-direction:column;gap:.5rem;margin-top:auto}
.kpi .detalle{color:var(--suave);font-size:.8rem;min-width:0;flex:1 1 auto}
.kpi .chips{display:flex;flex-wrap:wrap;gap:.25rem;margin:.1rem 0 .45rem}
.sparkline{width:100%;height:38px;flex:none;display:block}.sparkline circle{display:none}
/* ---- tarjetas ---- */
.rejilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:1rem;margin-bottom:1rem}
.rejilla.ancha{grid-template-columns:repeat(auto-fit,minmax(440px,1fr))}
.rejilla.dos-uno{grid-template-columns:minmax(0,2fr) minmax(0,1fr)}
.rejilla.uno-dos{grid-template-columns:minmax(0,1fr) minmax(0,2fr)}
.tarjeta{background:var(--panel);border:1px solid var(--borde);border-radius:var(--radio);
padding:1.35rem 1.5rem;margin:0 0 1rem;box-shadow:var(--sombra);min-width:0}
.rejilla>.tarjeta,.rejilla>div>.tarjeta{margin-bottom:0}
.tarjeta h3,.tarjeta h2{margin:0 0 1rem;font-size:1rem;font-weight:600;line-height:1.3}
.tarjeta .cab{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap;margin-bottom:1rem}
.tarjeta .cab h3{margin:0}.tarjeta .cab>a,.tarjeta .cab .derecha{margin-left:auto;font-size:.8rem}
.suave{color:var(--suave)}.tenue{color:var(--tenue)}
.numero{font-size:1.9rem;font-weight:600;font-variant-numeric:tabular-nums;letter-spacing:-.025em}
/* ---- tablas ---- */
.tabla-envoltura{overflow-x:auto;border:1px solid var(--borde);border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:.85rem}
th,td{text-align:left;padding:.6rem .75rem;border-bottom:1px solid var(--borde);vertical-align:middle}
th{color:var(--suave);font-size:.8rem;font-weight:500;background:var(--panel2);white-space:nowrap}
tr:last-child td{border-bottom:0}
tbody tr:hover td,table tr:hover td{background:color-mix(in srgb,var(--panel2) 60%,transparent)}
td code{font-size:.78rem}
td a{text-decoration:none;font-weight:500}td a:hover{text-decoration:underline}
.tabla-kv td:first-child{color:var(--suave);width:34%}
.tabla-kv .insignia{white-space:normal}.tabla-kv td{word-break:break-word}
/* ---- insignias ---- */
.insignia{display:inline-flex;align-items:center;gap:.35rem;padding:.08rem .5rem;border-radius:6px;
font-size:.72rem;font-weight:500;white-space:nowrap;border:1px solid var(--borde);line-height:1.6;
color:var(--texto);background:var(--panel)}
.insignia::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--c,var(--tenue))}
.sev-critica,.sev-alta{color:var(--c);background:color-mix(in srgb,var(--c) 9%,var(--panel));border-color:color-mix(in srgb,var(--c) 30%,transparent)}
.sev-critica{--c:var(--critica)}.sev-alta{--c:var(--alta)}.sev-media{--c:var(--media)}
.insignia.verificado{color:var(--ok,#15803d);background:color-mix(in srgb,var(--ok,#15803d) 10%,var(--panel));border-color:color-mix(in srgb,var(--ok,#15803d) 32%,transparent);font-weight:600}
.insignia.verificado::before{display:none}
.sev-baja{--c:var(--baja)}.sev-informativa,.sev-info{--c:var(--informativa)}
.est-ok{--c:var(--verde)}.est-curso{--c:var(--azul)}.est-mal{--c:var(--rojo)}.est-neutro{--c:var(--tenue)}
.chip{display:inline-flex;align-items:center;gap:.3rem;border:1px solid var(--borde);background:var(--panel);
color:var(--suave);border-radius:6px;padding:.08rem .5rem;margin:.12rem .2rem .12rem 0;font-size:.74rem;font-weight:500}
/* ---- formularios ---- */
button,.boton{background:var(--primario);color:var(--primario-texto);border:1px solid transparent;border-radius:8px;
height:2.25rem;padding:0 1rem;font:inherit;font-weight:500;font-size:.85rem;cursor:pointer;display:inline-flex;
align-items:center;justify-content:center;gap:.45rem;text-decoration:none;box-shadow:var(--sombra);transition:opacity .15s,background .15s;white-space:nowrap}
button:hover,.boton:hover{opacity:.9;color:var(--primario-texto)}
button.peligro{background:var(--rojo);color:#fff}
button.secundario,.boton.secundario{background:var(--panel);border-color:var(--borde);color:var(--texto)}
button.secundario:hover,.boton.secundario:hover{background:var(--panel2);opacity:1;color:var(--texto)}
button.exito{background:var(--verde);color:#fff}
button svg,.boton svg{width:15px;height:15px;flex:none}
input,select,textarea{background:var(--panel);color:var(--texto);border:1px solid var(--borde);box-shadow:var(--sombra);
border-radius:8px;padding:.45rem .7rem;width:100%;margin:.3rem 0 .75rem;font:inherit;font-size:.85rem}
input,select{min-height:2.25rem}
input::placeholder,textarea::placeholder{color:var(--suave)}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--anillo);box-shadow:0 0 0 3px color-mix(in srgb,var(--anillo) 30%,transparent)}
textarea{min-height:160px;font-family:var(--mono);font-size:.8rem}
label{font-weight:500;font-size:.85rem;color:var(--texto)}
.fila-form{display:flex;gap:.75rem;flex-wrap:wrap;align-items:end}
.fila-form>div,.fila-form>form{flex:1;min-width:150px}
.fila-acciones{display:flex;gap:.6rem;flex-wrap:wrap;align-items:end}
.fila-acciones form{margin:0}
/* ---- avisos ---- */
.aviso,.error,.ok{display:flex;gap:.6rem;align-items:flex-start;border-radius:10px;padding:.75rem 1rem;margin:0 0 1rem;font-size:.85rem;
border:1px solid var(--borde);background:var(--panel)}
.aviso{border-color:color-mix(in srgb,var(--ambar) 35%,transparent);background:color-mix(in srgb,var(--ambar) 7%,var(--panel));color:color-mix(in srgb,var(--ambar) 70%,var(--texto))}
.error{border-color:color-mix(in srgb,var(--rojo) 35%,transparent);background:color-mix(in srgb,var(--rojo) 7%,var(--panel));color:color-mix(in srgb,var(--rojo) 75%,var(--texto))}
.ok{border-color:color-mix(in srgb,var(--verde) 35%,transparent);background:color-mix(in srgb,var(--verde) 7%,var(--panel));color:color-mix(in srgb,var(--verde) 75%,var(--texto))}
/* ---- barras de progreso ---- */
.barra{background:var(--panel3);border-radius:999px;height:6px;overflow:hidden;margin:.3rem 0}
.barra>i{display:block;height:100%;border-radius:999px;background:var(--primario)}
.barra.gasto>i{background:var(--ambar)}
/* ---- detalle plegable ---- */
details{border:1px solid var(--borde);border-radius:10px;padding:.7rem .95rem;margin:.55rem 0;background:var(--panel)}
details[open]{background:var(--panel)}
details:hover{border-color:var(--borde3)}
summary{cursor:pointer;font-weight:500;font-size:.875rem;display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;list-style:none}
summary::-webkit-details-marker{display:none}
summary::after{content:"";margin-left:auto;width:7px;height:7px;border-right:1.5px solid var(--suave);
border-bottom:1.5px solid var(--suave);transform:rotate(45deg);transition:transform .2s}
details[open]>summary::after{transform:rotate(225deg)}
summary .suave{font-weight:400;font-size:.8rem}
details h4{color:var(--texto);margin-top:1rem}
code{font-family:var(--mono);font-size:.82em;background:var(--panel2);padding:.1rem .35rem;border-radius:5px;word-break:break-all}
pre{font-family:var(--mono);font-size:.78rem;white-space:pre-wrap;word-break:break-word;background:var(--panel2);
border:1px solid var(--borde);border-radius:8px;padding:.8rem;overflow-x:auto}
/* ---- feed de actividad ---- */
.feed{list-style:none;margin:0;padding:0;position:relative}
.feed li{position:relative;display:flex;gap:.8rem;padding:.65rem 0 .65rem 1.4rem;border-bottom:1px solid var(--borde);font-size:.85rem}
.feed li::before{content:"";position:absolute;left:.25rem;top:1.05rem;width:7px;height:7px;border-radius:50%;
background:var(--cian);box-shadow:0 0 0 3px color-mix(in srgb,var(--cian) 18%,transparent)}
.feed li.denegacion::before{background:var(--rojo);box-shadow:0 0 0 3px color-mix(in srgb,var(--rojo) 18%,transparent)}
.feed li.hallazgo::before{background:var(--alta);box-shadow:0 0 0 3px color-mix(in srgb,var(--alta) 18%,transparent)}
.feed li.corrida::before,.feed li.accion::before{background:var(--verde);box-shadow:0 0 0 3px color-mix(in srgb,var(--verde) 18%,transparent)}
.feed li:last-child{border-bottom:0}
.feed li.nuevo{animation:entrar .6s ease-out}
@keyframes entrar{from{background:color-mix(in srgb,var(--azul) 10%,transparent);opacity:0;transform:translateY(-4px)}to{opacity:1}}
.feed .cuando{color:var(--suave);font-size:.74rem;white-space:nowrap;padding-top:.1rem;font-variant-numeric:tabular-nums;order:2;margin-left:auto}
.feed .tipo{font-weight:600;color:var(--texto)}
.feed-scroll{max-height:420px;overflow-y:auto;padding-right:.3rem}
.vivo{display:inline-flex;align-items:center;gap:.4rem;font-size:.72rem;font-weight:500;color:var(--verde);
border:1px solid var(--borde);border-radius:6px;padding:.05rem .5rem;background:var(--panel)}
.vivo i{width:6px;height:6px;border-radius:50%;background:var(--verde);animation:latido 1.8s infinite}
.vivo.pausa{color:var(--suave)}.vivo.pausa i{background:var(--tenue);animation:none}
@keyframes latido{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--verde) 60%,transparent)}70%{box-shadow:0 0 0 6px transparent}100%{box-shadow:0 0 0 0 transparent}}
/* ---- encargos ---- */
.tarjetas-encargo{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:1rem;margin-bottom:1rem}
.encargo-card{background:var(--panel);border:1px solid var(--borde);border-radius:var(--radio);
padding:1.2rem 1.3rem;box-shadow:var(--sombra);display:flex;flex-direction:column;gap:.35rem;transition:border-color .15s,box-shadow .15s}
.encargo-card:hover{border-color:var(--borde3);box-shadow:var(--sombra2)}
.encargo-card h3{margin:0 0 .2rem;font-size:1rem;font-weight:600}.encargo-card h3 a{color:var(--texto);text-decoration:none}
.encargo-card .meta{color:var(--suave);font-size:.8rem;margin:.15rem 0}
.encargo-card p{margin:.2rem 0}
.encargo-card .pie-card{margin-top:auto;padding-top:.6rem}
.metrica-fila{display:flex;justify-content:space-between;font-size:.8rem;color:var(--suave);margin-top:.35rem}
.metrica-fila strong{color:var(--texto);font-weight:500;font-variant-numeric:tabular-nums}
/* ---- gráficas ---- */
.grafico{width:100%;height:auto;display:block;overflow:visible}
.grafico text{fill:var(--suave);font-size:12px;font-family:var(--fuente)}
.grafico .valor{fill:var(--texto);font-weight:600}
.grafico .eje{stroke:var(--borde)}
.grafico .col{transition:opacity .15s}.grafico .col:hover{opacity:.75}
.donut-envoltura{display:flex;align-items:center;gap:1.4rem;flex-wrap:wrap}
.donut-envoltura .grafico{width:170px;flex:none}
.donut-centro{fill:var(--texto)!important;font-size:26px!important;font-weight:650}
.donut-sub{fill:var(--suave)!important;font-size:9.5px!important;text-transform:uppercase;letter-spacing:.05em}
.leyenda{list-style:none;margin:0;padding:0;display:grid;gap:.45rem;flex:1;min-width:150px}
.leyenda li{display:flex;align-items:center;gap:.55rem;font-size:.84rem;color:var(--suave)}
.leyenda li b{margin-left:auto;color:var(--texto);font-weight:600;font-variant-numeric:tabular-nums}
.leyenda i{width:10px;height:10px;border-radius:3px;flex:none}
.gauge-num{font-size:2.2rem;font-weight:650;letter-spacing:-.03em}
.comparativa{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:1rem}
.comparativa .bloque{background:var(--panel2);border:1px solid var(--borde);border-radius:10px;padding:1rem}
/* ---- grafo / red ---- */
.grafo-red{position:relative}
.grafo-principal{min-width:0}
.grafo-barra{display:flex;flex-wrap:wrap;gap:.45rem 1.1rem;align-items:center;margin:0 0 .7rem}
.grafo-leyenda{display:flex;flex-wrap:wrap;gap:.35rem .9rem;font-size:.8rem;color:var(--suave)}
.grafo-leyenda .titulo{font-weight:500;color:var(--texto);font-size:.8rem}
.grafo-leyenda .item{display:inline-flex;align-items:center;gap:.38rem}
.grafo-leyenda .punto-tipo{width:9px;height:9px;border-radius:50%;flex:none}
.grafo-ayuda{margin-left:auto;color:var(--suave);font-size:.74rem}
.grafo-escenario{position:relative}
.grafo-svg{width:100%;height:clamp(440px,66vh,760px);display:block;position:relative;z-index:1;cursor:grab;touch-action:none;user-select:none;
background:radial-gradient(circle,var(--grafo-punto) 1px,transparent 1.2px) 0 0/22px 22px,var(--grafo-fondo);
border:1px solid var(--borde);border-radius:10px}
.grafo-svg:active{cursor:grabbing}
.grafo-svg text{fill:var(--texto);font-size:11px;font-family:var(--fuente)}
.grafo-svg .etiqueta-nodo{font-size:var(--fs,10.5px);font-weight:500;fill:var(--suave);paint-order:stroke;stroke:var(--grafo-fondo);stroke-width:3.5px;stroke-linejoin:round;pointer-events:none}
.grafo-svg .nodo:hover .etiqueta-nodo,.grafo-svg .nodo.seleccionado .etiqueta-nodo{fill:var(--texto)}
.grafo-svg .conteo-grupo{font-size:12px;font-weight:700;fill:#fff;pointer-events:none}
.grafo-svg .conteo-arista{font-size:10px;font-weight:600;fill:var(--suave);paint-order:stroke;stroke:var(--grafo-fondo);stroke-width:3px;pointer-events:none}
.grafo-svg .nodo{cursor:pointer;transition:opacity .2s}
.grafo-svg .nodo .forma{stroke:var(--grafo-fondo);stroke-width:2;transition:opacity .15s}
.grafo-svg .nodo:hover .forma,.grafo-svg .nodo:focus .forma{stroke:var(--texto);stroke-width:2}
.grafo-svg .nodo:focus{outline:none}
.grafo-svg .nodo.seleccionado .forma{stroke:var(--texto);stroke-width:2.6;filter:drop-shadow(0 0 6px color-mix(in srgb,var(--azul) 70%,transparent))}
.grafo-svg .nodo.atenuado,.grafo-svg .arista.atenuada{opacity:.12}
.grafo-svg .arista{transition:opacity .2s}
.grafo-svg .arista path{fill:none}
.grafo-svg .arista .base{stroke:var(--c,#94a3b8);stroke-opacity:.38;stroke-width:1.3;transition:stroke-opacity .2s,stroke-width .2s}
.grafo-svg .arista .flujo{stroke:var(--c,#94a3b8);stroke-width:2.2;stroke-linecap:round;stroke-dasharray:2 16;opacity:0;pointer-events:none}
.grafo-svg .arista:hover .base{stroke-opacity:.85;stroke-width:2}
.grafo-svg .arista.resaltada .base{stroke-opacity:.95;stroke-width:2.2}
.grafo-svg .arista.resaltada .flujo,.grafo-red.trabajando .grafo-svg .arista .flujo{opacity:.95;animation:flujo-arista 1s linear infinite}
.grafo-red.trabajando .grafo-svg .arista .base{stroke-opacity:.5}
.grafo-red.trabajando .grafo-svg .arista:nth-child(3n) .flujo{animation-duration:1.35s}
.grafo-red.trabajando .grafo-svg .arista:nth-child(4n+1) .flujo{animation-duration:.8s}
.grafo-red.trabajando .grafo-svg .nodo[data-tipo="objetivo"] .forma,
.grafo-red.trabajando .grafo-svg .nodo[data-tipo="servicio"] .forma{animation:radar 1.6s ease-out infinite}
.grafo-red.trabajando .grafo-svg .nodo[data-tipo="endpoint"] .forma{animation:respirar 2.4s ease-in-out infinite}
.grafo-red.trabajando .grafo-svg .nodo[data-tipo="endpoint"]:nth-child(odd) .forma{animation-delay:-1.2s}
@keyframes radar{0%{filter:drop-shadow(0 0 0 rgba(59,130,246,.9))}60%{filter:drop-shadow(0 0 9px rgba(59,130,246,.55))}100%{filter:drop-shadow(0 0 14px rgba(59,130,246,0))}}
@keyframes respirar{50%{filter:drop-shadow(0 0 5px rgba(139,92,246,.75));opacity:.85}}
.grafo-recargar:not(.oculto){animation:latido-btn 1.6s ease-in-out infinite}
@keyframes latido-btn{50%{box-shadow:0 0 0 4px color-mix(in srgb,var(--azul) 30%,transparent)}}
.grafo-red:not(.con-redundantes) .grafo-svg .arista.redundante{display:none}
@keyframes flujo-arista{to{stroke-dashoffset:-18}}
.grafo-svg .nodo{animation:aparecer-nodo .5s ease-out backwards}
@keyframes aparecer-nodo{from{opacity:0}}
.grafo-svg .nodo[data-severidad="critica"] .forma{animation:pulso-critico 2.6s ease-in-out infinite}
@keyframes pulso-critico{50%{filter:drop-shadow(0 0 7px rgba(239,68,68,.85))}}
.grafo-vivo{display:inline-flex;align-items:center;gap:.4rem;font-size:.72rem;font-weight:500;color:var(--verde);
padding:.1rem .55rem;border-radius:6px;background:color-mix(in srgb,var(--verde) 8%,var(--panel));border:1px solid color-mix(in srgb,var(--verde) 30%,transparent)}
.grafo-vivo i{width:6px;height:6px;border-radius:50%;background:var(--verde);animation:latido 1.8s infinite}
.grafo-recargar{height:1.75rem;padding:0 .7rem;font-size:.76rem}
.grafo-red .oculto{display:none!important}
.corrida-contador{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem .9rem;margin:.5rem 0 .2rem;padding:.55rem .8rem;border:1px solid var(--borde);border-radius:var(--r-m);background:var(--panel2)}
.corrida-contador .cc-chip{display:inline-flex;align-items:center;gap:.45rem;font-weight:600;font-size:var(--t-s)}
.corrida-contador .cc-chip i{width:8px;height:8px;border-radius:50%;background:var(--suave);flex:none}
.corrida-contador.estado-trabajando .cc-chip i{background:var(--verde);animation:latido 1.8s infinite}
.corrida-contador.estado-esperando_modelo .cc-chip i{background:var(--ambar);animation:latido 1.8s infinite}
.corrida-contador.estado-detenido .cc-chip i{background:var(--rojo)}
.corrida-contador.estado-terminado .cc-chip i{background:var(--azul)}
.corrida-contador .cc-reloj{font-variant-numeric:tabular-nums;font-weight:600;letter-spacing:.02em}
.corrida-contador .cc-act{font-size:var(--t-xs)}
.corrida-contador .cc-act.alerta{color:var(--ambar);font-weight:600}
@media (prefers-reduced-motion:reduce){.corrida-contador .cc-chip i{animation:none}}
.grafo-escenario:fullscreen{background:var(--fondo);display:flex;align-items:center;padding:1rem}
.grafo-escenario:fullscreen .grafo-svg{height:100%;max-height:100vh}
.grafo-controles{position:absolute;z-index:2;top:.7rem;left:.7rem;display:flex;flex-direction:column;gap:0;border:1px solid var(--borde);
border-radius:8px;overflow:hidden;background:var(--panel);box-shadow:var(--sombra2)}
.grafo-controles button{width:30px;height:30px;padding:0;justify-content:center;font-size:.95rem;line-height:1;border-radius:0;
background:var(--panel);border:0;border-bottom:1px solid var(--borde);color:var(--texto);box-shadow:none}
.grafo-controles button:last-child{border-bottom:0}
.grafo-controles button:hover{background:var(--panel2);opacity:1;color:var(--texto)}
.grafo-filtros{display:flex;flex-wrap:wrap;gap:.7rem;margin-top:.8rem;font-size:.84rem}
.grafo-filtros fieldset{border:1px solid var(--borde);background:var(--panel);border-radius:10px;
padding:.45rem .85rem .6rem;margin:0;display:flex;flex-wrap:wrap;gap:.35rem 1rem}
.grafo-filtros legend{color:var(--suave);font-size:.74rem;font-weight:500;padding:0 .3rem}
.grafo-filtros label{display:inline-flex;align-items:center;gap:.4rem;font-weight:400;font-size:.83rem;color:var(--texto);cursor:pointer}
.grafo-filtros input{width:auto;min-height:0;margin:0;box-shadow:none;accent-color:var(--primario)}
.grafo-detalle{position:absolute;top:var(--detalle-top,3.2rem);right:.7rem;width:320px;max-height:var(--detalle-max,520px);overflow:auto;font-size:.84rem;background:var(--panel);border:1px solid var(--borde);border-radius:10px;padding:.9rem 1rem;box-shadow:0 10px 30px -10px rgba(0,0,0,.25);opacity:0;transform:translateX(12px);pointer-events:none;transition:opacity .2s,transform .2s;z-index:3}
.grafo-red.con-detalle .grafo-detalle{opacity:1;transform:none;pointer-events:auto}
.grafo-cerrar{position:absolute;top:.5rem;right:.5rem;width:26px;height:26px;padding:0;justify-content:center;background:transparent;border:0;color:var(--suave);box-shadow:none}
.grafo-cerrar:hover{background:var(--panel2);color:var(--texto);opacity:1}
.grafo-detalle h4{margin:.1rem 0 .65rem;color:var(--suave);font-size:.78rem;font-weight:500}
.grafo-detalle .etiqueta-detalle{font-weight:600;font-size:.92rem;word-break:break-word;margin:.45rem 0}
.grafo-detalle table{font-size:.8rem;margin-bottom:.6rem}
.grafo-detalle td{padding:.35rem .4rem;word-break:break-word}
.grafo-detalle code{font-size:.76rem}
.grafo-detalle .conexion{display:block;width:100%;height:auto;text-align:left;white-space:normal;background:var(--panel);
border:1px solid var(--borde);color:var(--texto);border-radius:8px;padding:.4rem .6rem;margin:.3rem 0;
font-weight:400;font-size:.8rem;word-break:break-word;box-shadow:none}
.grafo-detalle .conexion:hover{background:var(--panel2);opacity:1;color:var(--texto)}
.grafo-detalle .relacion{color:var(--suave);font-family:var(--mono);font-size:.72rem}

/* ---- diseños del grafo ---- */
.grafo-herramientas{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;margin:0 0 .8rem}
.grafo-disenos{display:inline-flex;gap:2px;padding:3px;border:1px solid var(--borde);border-radius:10px;background:var(--panel2);overflow-x:auto;max-width:100%;scrollbar-width:none}
.grafo-disenos button{height:2rem;padding:0 .75rem;background:transparent;color:var(--suave);border:0;box-shadow:none;border-radius:7px;font-size:.82rem;font-weight:500;gap:.4rem}
.grafo-disenos button:hover{color:var(--texto);background:color-mix(in srgb,var(--panel) 70%,transparent);opacity:1}
.grafo-disenos button[aria-pressed="true"]{background:var(--panel);color:var(--texto);box-shadow:var(--sombra2)}
.grafo-disenos button[aria-pressed="true"] svg{color:var(--azul)}
.grafo-pausa{height:2.1rem;font-size:.8rem}
.grafo-pausa .icono-reanudar,.grafo-red.pausado .grafo-pausa .icono-pausar{display:none}
.grafo-red.pausado .grafo-pausa .icono-reanudar{display:inline-flex}
.grafo-pausa span{display:inline-flex}
.grafo-svg .nodo{--nc:#94a3b8}
.grafo-svg .nodo[data-tipo="objetivo"]{--nc:#3b82f6}.grafo-svg .nodo[data-tipo="servicio"]{--nc:#10b981}
.grafo-svg .nodo[data-tipo="endpoint"]{--nc:#8b5cf6}.grafo-svg .nodo[data-tipo="hallazgo"]{--nc:#ec4899}
.grafo-svg .nodo[data-tipo="credencial_laboratorio"]{--nc:#f59e0b}
.grafo-svg .nodo[data-tipo="ad_usuario"]{--nc:#06b6d4}.grafo-svg .nodo[data-tipo="ad_grupo"]{--nc:#f97316}.grafo-svg .nodo[data-tipo="ad_equipo"]{--nc:#22c55e}.grafo-svg .nodo[data-tipo="ad_dominio"]{--nc:#ef4444}.grafo-svg .nodo[data-tipo="ad_gpo"]{--nc:#eab308}.grafo-svg .nodo[data-tipo="ad_ou"]{--nc:#a78bfa}
.grafo-svg .nodo[data-severidad="critica"]{--nc:#ef4444}.grafo-svg .nodo[data-severidad="alta"]{--nc:#f97316}
.grafo-svg .nodo[data-severidad="media"]{--nc:#eab308}.grafo-svg .nodo[data-severidad="baja"]{--nc:#3b82f6}
.grafo-svg .nodo:hover .forma,.grafo-svg .nodo:focus-visible .forma{filter:drop-shadow(0 0 7px var(--nc)) drop-shadow(0 0 2px var(--nc))}
.grafo-red.con-camino .grafo-svg .nodo.en-camino .forma{filter:drop-shadow(0 0 5px var(--nc))}
.grafo-red.con-camino .grafo-svg .nodo.en-camino .etiqueta-nodo{fill:var(--texto);font-weight:600}
.grafo-svg .particula{pointer-events:none}
.grafo-svg .particula.fuerte{r:3.6px;filter:drop-shadow(0 0 4px currentColor)}
.grafo-svg .molde{display:none}
.grafo-svg .anillo-guia{fill:none;stroke:var(--borde3);stroke-width:1;stroke-dasharray:3 7;pointer-events:none}
.grafo-svg .nodo.plegado .forma{stroke:var(--texto);stroke-width:2.2;stroke-dasharray:3 2}
.grafo-red.lod-lejos .grafo-svg .nodo:not([data-tipo="objetivo"]):not([data-tipo="servicio"]):not([data-grupo-propio]):not(:hover):not(.seleccionado) .etiqueta-nodo{display:none}
.grafo-red.lod-lejos .grafo-svg .conteo-arista{display:none}
.grafo-red.actualizado .grafo-svg .nodo{animation:none}
.grafo-red.actualizado .grafo-svg .nodo.nuevo{animation:aparecer-nodo .7s ease-out backwards}
.grafo-red.pausado .grafo-svg *{animation-play-state:paused!important}
.grafo-red.grafo-grande.trabajando .grafo-svg .arista:not(.resaltada) .flujo{animation:none;opacity:0}
.grafo-red.grafo-grande .grafo-svg .nodo:not([data-severidad="critica"]) .forma{animation:none}
.grafo-red.diseno-viva .grafo-svg .arista .base{stroke-opacity:.45}
.grafo-red.diseno-constelacion .grafo-escenario::before,.grafo-red.diseno-constelacion .grafo-escenario::after{content:"";position:absolute;inset:0;border-radius:10px;pointer-events:none;z-index:0}
.grafo-red.diseno-constelacion .grafo-escenario::before{background-image:
radial-gradient(1.3px 1.3px at 23px 37px,rgba(255,255,255,.9),transparent 70%),
radial-gradient(1px 1px at 113px 81px,rgba(255,255,255,.65),transparent 70%),
radial-gradient(1.5px 1.5px at 61px 143px,rgba(190,210,255,.95),transparent 70%),
radial-gradient(1px 1px at 171px 17px,rgba(255,255,255,.55),transparent 70%),
radial-gradient(1px 1px at 151px 121px,rgba(255,240,220,.7),transparent 70%),
radial-gradient(ellipse at 28% 22%,rgba(91,33,182,.32),transparent 55%),
radial-gradient(ellipse at 78% 78%,rgba(30,64,175,.34),transparent 55%),
linear-gradient(160deg,#04050d,#0a0f26);
background-size:197px 167px,197px 167px,197px 167px,197px 167px,197px 167px,100% 100%,100% 100%,100% 100%}
.grafo-red.diseno-constelacion .grafo-escenario::after{background-image:
radial-gradient(1.6px 1.6px at 40px 60px,#fff,transparent 70%),
radial-gradient(1.2px 1.2px at 190px 30px,#dbeafe,transparent 70%),
radial-gradient(1.4px 1.4px at 120px 200px,#fff,transparent 70%);
background-size:263px 229px;animation:titilar 3.6s ease-in-out infinite alternate}
@keyframes titilar{from{opacity:.2}to{opacity:1}}
.grafo-red.diseno-constelacion .grafo-svg{background:transparent;border-color:#1b2140}
.grafo-red.diseno-constelacion .grafo-svg .nodo .forma{stroke:rgba(255,255,255,.75);stroke-width:1;filter:drop-shadow(0 0 4px var(--nc)) drop-shadow(0 0 11px var(--nc))}
.grafo-red.diseno-constelacion .grafo-svg .nodo[data-severidad="critica"] .forma{animation:brillo-critico 2s ease-in-out infinite}
@keyframes brillo-critico{50%{filter:drop-shadow(0 0 8px var(--nc)) drop-shadow(0 0 22px var(--nc))}}
.grafo-red.diseno-constelacion .grafo-svg .arista .base{stroke:color-mix(in srgb,var(--c) 55%,#fff);stroke-opacity:.32;stroke-width:1}
.grafo-red.diseno-constelacion .grafo-svg .arista.resaltada .base{stroke-opacity:.95;stroke-width:1.6;filter:drop-shadow(0 0 3px var(--c))}
.grafo-red.diseno-constelacion .grafo-svg .etiqueta-nodo{fill:#c7d2fe;stroke:#060918}
.grafo-red.diseno-constelacion .grafo-svg .nodo:hover .etiqueta-nodo,.grafo-red.diseno-constelacion .grafo-svg .nodo.en-camino .etiqueta-nodo{fill:#fff}
.grafo-red.diseno-constelacion .grafo-svg .conteo-arista{fill:#a5b4fc;stroke:#060918}
.grafo-red.diseno-constelacion .grafo-svg .particula{r:2px}
/* ---- W5: Terminal hacker, Núcleo Prime y Mapa de ataque ---- */
.grafo-svg .nodo .hex{display:none}
.grafo-etapas{display:none}
.grafo-red.diseno-terminal .grafo-svg{border-color:#12352a;background:
linear-gradient(rgba(52,211,153,.07) 1px,transparent 1px) 0 0/26px 26px,
linear-gradient(90deg,rgba(52,211,153,.07) 1px,transparent 1px) 0 0/26px 26px,
radial-gradient(ellipse at 50% -10%,rgba(16,185,129,.18),transparent 60%),
radial-gradient(ellipse at 100% 110%,rgba(14,165,233,.12),transparent 55%),#03080a}
.grafo-red.diseno-terminal .grafo-escenario{border-radius:10px;overflow:hidden}
.grafo-red.diseno-terminal .grafo-escenario::after{content:"";position:absolute;left:0;right:0;top:0;height:22%;z-index:1;pointer-events:none;
background:linear-gradient(to bottom,transparent,rgba(52,211,153,.035) 85%,rgba(110,231,183,.08));
border-bottom:1px solid rgba(110,231,183,.14);animation:barrido 6s linear infinite;will-change:transform}
@keyframes barrido{from{transform:translateY(-100%)}to{transform:translateY(560%)}}
.grafo-red.diseno-terminal .grafo-svg .nodo>.forma,.grafo-red.diseno-terminal .grafo-svg .nodo>circle:not(.forma),
.grafo-red.diseno-terminal .grafo-svg .nodo>path,.grafo-red.diseno-terminal .grafo-svg .nodo>text:not(.etiqueta-nodo):not(.conteo-grupo){display:none}
.grafo-red.diseno-terminal .grafo-svg .nodo .hex{display:inline;fill:color-mix(in srgb,var(--nc) 18%,#04110d);stroke:var(--nc);stroke-width:1.7;
filter:drop-shadow(0 0 3px var(--nc));transition:stroke-width .15s}
.grafo-red.diseno-terminal .grafo-svg .nodo:hover .hex,.grafo-red.diseno-terminal .grafo-svg .nodo:focus-visible .hex,
.grafo-red.diseno-terminal .grafo-svg .nodo.en-camino .hex{stroke-width:2.6;filter:drop-shadow(0 0 7px var(--nc)) drop-shadow(0 0 2px var(--nc))}
.grafo-red.diseno-terminal .grafo-svg .nodo.seleccionado .hex{stroke:#ecfdf5;stroke-width:2.8}
.grafo-red.diseno-terminal .grafo-svg .nodo[data-severidad="critica"] .hex{animation:pulso-neon 1.6s ease-in-out infinite}
@keyframes pulso-neon{50%{filter:drop-shadow(0 0 10px #ef4444) drop-shadow(0 0 3px #ef4444);stroke-width:2.8}}
.grafo-red.diseno-terminal .grafo-svg .etiqueta-nodo{font-family:var(--mono);fill:#a7f3d0;stroke:#03080a;font-weight:500;letter-spacing:.01em}
.grafo-red.diseno-terminal .grafo-svg .nodo:hover .etiqueta-nodo,.grafo-red.diseno-terminal .grafo-svg .nodo.en-camino .etiqueta-nodo{fill:#f0fdf4}
.grafo-red.diseno-terminal .grafo-svg .arista .base{stroke:color-mix(in srgb,var(--c) 55%,#34d399);stroke-opacity:.42;stroke-width:1.2;stroke-linejoin:round}
.grafo-red.diseno-terminal .grafo-svg .arista.resaltada .base{stroke-opacity:1;stroke-width:2.2;filter:drop-shadow(0 0 3px var(--c))}
.grafo-red.diseno-terminal .grafo-svg .conteo-arista{font-family:var(--mono);fill:#6ee7b7;stroke:#03080a}
.grafo-red.diseno-terminal .grafo-svg .particula{r:2.2px;filter:drop-shadow(0 0 3px currentColor)}
.grafo-red.diseno-terminal .grafo-controles,.grafo-red.diseno-nucleo .grafo-controles{z-index:3}
.grafo-red.diseno-nucleo .grafo-svg{border-color:color-mix(in srgb,var(--azul) 30%,var(--borde));background:
radial-gradient(circle at 50% 50%,rgba(220,38,38,.16),transparent 16%),
radial-gradient(circle at 50% 50%,rgba(59,130,246,.2),transparent 42%),
radial-gradient(circle,var(--grafo-punto) 1px,transparent 1.2px) 0 0/22px 22px,var(--grafo-fondo)}
.grafo-red.diseno-nucleo .grafo-svg .anillo-guia{stroke:color-mix(in srgb,var(--azul) 55%,transparent);stroke-width:1.3;stroke-dasharray:2 12;stroke-linecap:round}
.grafo-red.diseno-nucleo .grafo-svg .anillo-guia.orbita{animation:orbita 40s linear infinite}
.grafo-red.diseno-nucleo .grafo-svg .anillo-guia.inversa{animation-direction:reverse;stroke:color-mix(in srgb,#dc2626 45%,transparent)}
@keyframes orbita{to{stroke-dashoffset:-420}}
.grafo-svg .nucleo-halo{fill:rgba(59,130,246,.12);stroke:#60a5fa;stroke-width:1.6;pointer-events:none;animation:halo 2.6s ease-in-out infinite}
.grafo-svg .nucleo-halo.exterior{fill:none;stroke:#ef4444;stroke-width:1;stroke-dasharray:4 6;animation-delay:-1.3s}
@keyframes halo{50%{opacity:.35}}
.grafo-red.diseno-nucleo .grafo-svg .nodo[data-tipo="objetivo"] .forma{filter:drop-shadow(0 0 8px #3b82f6) drop-shadow(0 0 18px rgba(239,68,68,.6))}
.grafo-red.diseno-nucleo .grafo-svg .nodo[data-tipo="hallazgo"] .forma{filter:drop-shadow(0 0 5px var(--nc))}
.grafo-red.diseno-nucleo .grafo-svg .arista .base{stroke-opacity:.34}
.grafo-red.diseno-nucleo .grafo-svg .arista.resaltada .base{stroke-opacity:.95;filter:drop-shadow(0 0 3px var(--c))}
.grafo-red.diseno-ataque .grafo-etapas{display:inline}
.grafo-svg .etapa-banda{fill:color-mix(in srgb,var(--panel2) 60%,transparent);stroke:var(--borde3);stroke-dasharray:5 7;stroke-width:1}
.grafo-svg .etapa-titulo{font-size:14px;font-weight:650;fill:var(--suave);letter-spacing:.08em;text-transform:uppercase}
.grafo-red.diseno-ataque .grafo-svg .arista .base{stroke-opacity:.16}
.grafo-red.diseno-ataque .grafo-svg .arista.ruta-ataque .base{stroke-opacity:.85;stroke-width:2.3}
.grafo-red.diseno-ataque .grafo-svg .arista.ruta-ataque .flujo{opacity:.85;animation:flujo-arista 1s linear infinite}
.grafo-red.diseno-ataque .grafo-svg .arista.resaltada .base{stroke-opacity:1;stroke-width:2.6}
.grafo-red.diseno-ataque .grafo-svg .nodo:not(.en-ruta):not(.en-camino) .forma{opacity:.55}
.grafo-red.diseno-ataque .grafo-svg .nodo.en-ruta .forma{filter:drop-shadow(0 0 5px var(--nc))}
.grafo-red.diseno-ataque .grafo-svg .nodo.en-ruta .etiqueta-nodo{fill:var(--texto)}
/* W12: Matriz — lluvia de caracteres de fondo + barrido */
.grafo-red.diseno-matriz .grafo-svg{border-color:#10351f;background:linear-gradient(180deg,#030b06,#04120a)}
.grafo-red.diseno-matriz .grafo-escenario{border-radius:10px;overflow:hidden}
.grafo-red.diseno-matriz .grafo-escenario::before{content:"";position:absolute;inset:0;z-index:0;pointer-events:none;opacity:.5;
background-image:repeating-linear-gradient(90deg,rgba(16,185,129,.12) 0 1px,transparent 1px 22px),repeating-linear-gradient(0deg,rgba(16,185,129,.09) 0 1px,transparent 1px 16px)}
.grafo-red.diseno-matriz .grafo-escenario::after{content:"";position:absolute;left:0;right:0;top:0;height:40%;z-index:1;pointer-events:none;
background:linear-gradient(180deg,rgba(16,185,129,.16),transparent);animation:barrido 4.5s linear infinite}
.grafo-red.diseno-matriz .grafo-svg .nodo .forma{fill:color-mix(in srgb,var(--nc) 20%,#041007);stroke:color-mix(in srgb,var(--nc) 80%,#34d399);stroke-width:1.5;rx:3px}
.grafo-red.diseno-matriz .grafo-svg .nodo[data-severidad="critica"] .forma{animation:pulso-critico 1.8s ease-in-out infinite}
.grafo-red.diseno-matriz .grafo-svg .etiqueta-nodo{font-family:var(--mono);fill:#86efac;stroke:#02110a}
.grafo-red.diseno-matriz .grafo-svg .arista .base{stroke:#10b981;stroke-opacity:.3}
.grafo-red.diseno-matriz .grafo-svg .arista.resaltada .base{stroke-opacity:.95;filter:drop-shadow(0 0 3px #10b981)}
/* W12: Circuito — chips con pistas y pulsos */
.grafo-red.diseno-circuito .grafo-svg{border-color:color-mix(in srgb,var(--azul) 28%,var(--borde));background:
radial-gradient(circle at 50% 40%,color-mix(in srgb,var(--azul) 8%,var(--panel)),var(--panel))}
.grafo-red.diseno-circuito .grafo-escenario::before{content:"";position:absolute;inset:0;z-index:0;pointer-events:none;opacity:.45;
background-image:repeating-linear-gradient(0deg,color-mix(in srgb,var(--azul) 18%,transparent) 0 1px,transparent 1px 30px),repeating-linear-gradient(90deg,color-mix(in srgb,var(--azul) 18%,transparent) 0 1px,transparent 1px 30px)}
.grafo-red.diseno-circuito .grafo-svg .nodo .forma{rx:4px;stroke-width:1.6;stroke:color-mix(in srgb,var(--nc) 75%,var(--azul));fill:color-mix(in srgb,var(--nc) 16%,var(--panel2))}
.grafo-red.diseno-circuito .grafo-svg .arista .base{stroke-opacity:.28;stroke-width:1.4;stroke-linejoin:miter}
.grafo-red.diseno-circuito .grafo-svg .arista .flujo{opacity:.8;animation:flujo-arista 1.1s linear infinite}
.grafo-red.diseno-circuito .grafo-svg .arista.resaltada .base{stroke-opacity:1;stroke-width:2.4;filter:drop-shadow(0 0 3px var(--c))}
.grafo-red.diseno-circuito .grafo-svg .nodo[data-severidad="critica"] .forma{animation:pulso-critico 1.8s ease-in-out infinite}
/* W12: Radar — barrido circular continuo + anillos */
.grafo-red.diseno-radar .grafo-svg{border-color:#0d3b2e;background:radial-gradient(circle at 50% 50%,#04140e,#020a07)}
.grafo-red.diseno-radar .grafo-escenario{border-radius:10px;overflow:hidden}
.grafo-red.diseno-radar .grafo-escenario::after{content:"";position:absolute;left:50%;top:50%;width:150%;height:150%;z-index:1;pointer-events:none;
transform-origin:0 0;border-radius:50%;
background:conic-gradient(from 0deg,rgba(16,185,129,.28),transparent 28%);animation:radar-barrido 4s linear infinite}
@keyframes radar-barrido{to{transform:translate(-50%,-50%) rotate(360deg)}}
.grafo-red.diseno-radar .grafo-svg .anillo-guia{stroke:rgba(16,185,129,.4);stroke-width:1.1;stroke-dasharray:3 10}
.grafo-red.diseno-radar .grafo-svg .nodo .forma{stroke:#6ee7b7;stroke-width:1.3;filter:drop-shadow(0 0 3px var(--nc))}
.grafo-red.diseno-radar .grafo-svg .nodo[data-severidad="critica"] .forma{animation:pulso-critico 1.8s ease-in-out infinite}
.grafo-red.diseno-radar .grafo-svg .etiqueta-nodo{fill:#a7f3d0;stroke:#02110a}
.grafo-red.diseno-radar .grafo-svg .arista .base{stroke:#10b981;stroke-opacity:.3}
.grafo-red.diseno-radar .grafo-svg .arista.resaltada .base{stroke-opacity:.95;filter:drop-shadow(0 0 3px #10b981)}
/* W12: Telaraña viva — malla elástica */
.grafo-red.diseno-telarana .grafo-svg .arista .base{stroke-opacity:.5;stroke-width:1.1}
.grafo-red.diseno-telarana .grafo-svg .arista.resaltada .base{stroke-opacity:1;stroke-width:2;filter:drop-shadow(0 0 3px var(--c))}
.grafo-red.diseno-telarana .grafo-svg .nodo .forma{filter:drop-shadow(0 0 3px var(--nc))}
.grafo-red.diseno-telarana .grafo-svg .nodo[data-severidad="critica"] .forma{animation:pulso-critico 1.8s ease-in-out infinite}
/* Pausa y movimiento reducido: cortan los fondos animados nuevos */
.grafo-red.pausado .grafo-escenario::before,.grafo-red.pausado .grafo-escenario::after{animation-play-state:paused!important}
@media(prefers-reduced-motion:reduce){.grafo-red .grafo-escenario::before,.grafo-red .grafo-escenario::after{animation:none!important}}
/* ---- acceso ---- */
.acceso-envoltura{min-height:100vh;display:grid;place-items:center;padding:1.2rem;background:var(--fondo)}
.acceso{width:min(400px,100%);background:var(--panel);border:1px solid var(--borde);border-radius:14px;
padding:2rem;box-shadow:var(--sombra2)}
.acceso img{height:44px;border-radius:10px;background:var(--primario);padding:4px}
.acceso h1{margin:.9rem 0 .2rem;font-size:1.25rem;font-weight:600}
.acceso h2{font-size:1rem;font-weight:600;margin:1.4rem 0 .4rem}
.acceso button{width:100%}
/* ---- responsive ---- */
@media(max-width:1200px){.grafo-ayuda{margin-left:0}
.rejilla.dos-uno,.rejilla.uno-dos{grid-template-columns:1fr}}
@media(max-width:1024px){.disposicion,html.mini .disposicion{grid-template-columns:1fr}
.lateral{position:fixed;left:0;top:0;bottom:0;height:auto;width:17rem;margin:.5rem;transform:translateX(calc(-100% - 1rem));
transition:transform .25s ease;box-shadow:0 20px 40px rgba(0,0,0,.25)}
html.mini .lateral{align-items:stretch;padding:.6rem .5rem}
html.mini .marca div,html.mini nav.menu a span,html.mini .lateral .pie{display:block}
html.mini .sello{display:flex}html.mini nav.menu .seccion{display:block}
html.mini nav.menu a{justify-content:flex-start;padding:0 .5rem;width:auto;height:2rem;margin:0}
#menu-movil:checked~.disposicion .lateral{transform:none}
#menu-movil:checked~.disposicion .cubierta{display:block;position:fixed;inset:0;background:rgba(0,0,0,.4);z-index:30}
.boton-menu{display:inline-flex}.boton-lateral{display:none}
.barra-superior{flex-wrap:wrap;height:auto;padding:.6rem 1rem;row-gap:.5rem}
.buscador{order:5;flex-basis:100%;max-width:none}
main{padding:1rem 1rem 2rem}.rejilla.ancha{grid-template-columns:1fr}}
@media(max-width:640px){.kpi .numero{font-size:1.6rem}table{font-size:.82rem}
.estado-pill .texto,.avatar,.barra-superior .sub,.separador{display:none}.grafo-svg{height:420px}
.rejilla{grid-template-columns:1fr}.donut-envoltura{justify-content:center}.grafo-ayuda{display:none}
.grafo-detalle{position:static;width:auto;max-height:none;margin-top:.8rem;transform:none}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}

/* Fase W1: pestañas, Ctrl+K, toasts, esqueletos, tráfico */
.pestanas{display:flex;gap:.35rem;flex-wrap:wrap;margin:1rem 0}
.pestanas button{background:var(--panel2);color:var(--suave);border:1px solid var(--borde)}
.pestanas button[aria-selected="true"]{background:var(--primario);color:var(--primario-texto)}
.panel-pestana[hidden]{display:none}
.paleta-fondo{position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:80;display:none;align-items:flex-start;justify-content:center;padding:8vh 1rem 1rem}
.paleta-fondo.abierta{display:flex}
.paleta{background:var(--panel);color:var(--texto);border:1px solid var(--borde);border-radius:14px;box-shadow:var(--sombra2);width:min(640px,100%);overflow:hidden}
.paleta input{width:100%;border:0;border-bottom:1px solid var(--borde);padding:1rem;font-size:1rem;background:transparent;color:var(--texto)}
.paleta .resultados{max-height:50vh;overflow:auto}
.paleta .resultado{display:block;padding:.65rem 1rem;text-decoration:none}
.paleta .resultado.activo,.paleta .resultado:hover{background:var(--panel2)}
.paleta .ayuda{padding:.5rem 1rem;color:var(--suave);font-size:.78rem;border-top:1px solid var(--borde)}
.toasts{position:fixed;right:1rem;bottom:1rem;z-index:90;display:grid;gap:.5rem;max-width:min(360px,90vw)}
.toast{background:var(--panel);color:var(--texto);border:1px solid var(--borde);border-left:4px solid var(--azul);border-radius:10px;box-shadow:var(--sombra2);padding:.7rem .9rem}
.toast.error{border-left-color:var(--rojo)}.toast.ok{border-left-color:var(--verde)}
.esqueleto{border-radius:8px;min-height:1rem;background:linear-gradient(90deg,var(--panel2),var(--panel3),var(--panel2));background-size:200% 100%;animation:esqueleto 1.2s infinite}
@keyframes esqueleto{to{background-position:-200% 0}}
kbd{font-family:var(--mono);font-size:.72rem;border:1px solid var(--borde3);border-bottom-width:2px;border-radius:5px;padding:.05rem .35rem;color:var(--suave)}
.trafico-item{border-top:1px solid var(--borde);padding:.7rem 0}.trafico-item pre{white-space:pre-wrap;word-break:break-word}
/* W11: intercambios HTTP */
.tr-filtros{display:flex;flex-wrap:wrap;gap:.6rem;margin:.4rem 0 .8rem}
.tr-filtros label{display:flex;flex-direction:column;font-size:.74rem;color:var(--tenue);gap:.2rem}
.tr-filtros input,.tr-filtros select{min-height:40px;padding:.3rem .5rem;border:1px solid var(--borde);border-radius:var(--r-s);background:var(--fondo);color:var(--texto)}
.tr-filtros .tr-buscar{flex:1 1 12rem}.tr-filtros .tr-buscar input{width:100%}
.tr-cuerpo{display:grid;grid-template-columns:minmax(0,22rem) minmax(0,1fr);gap:1rem;align-items:start}
.tr-lista{list-style:none;margin:0;padding:0;max-height:30rem;overflow:auto;border:1px solid var(--borde);border-radius:var(--r-m)}
.tr-item{display:grid;grid-template-columns:auto auto 1fr;grid-template-areas:"met cod url" "meta meta meta";gap:.2rem .5rem;padding:.5rem .6rem;border-bottom:1px solid var(--borde);cursor:pointer;align-items:center}
.tr-item:last-child{border-bottom:0}.tr-item:hover,.tr-item.sel{background:var(--fondo-2)}
.tr-item.sel{box-shadow:inset 3px 0 0 var(--energia)}
.tr-met{grid-area:met;font-weight:600;font-size:.72rem;padding:.1rem .4rem;border-radius:999px;background:var(--fondo-2);border:1px solid var(--borde)}
.tr-cod{grid-area:cod;font-variant-numeric:tabular-nums;font-weight:600;font-size:.78rem}
.tr-cod.e-2xx{color:var(--verde)}.tr-cod.e-3xx{color:var(--energia)}
.tr-cod.e-4xx{color:var(--ambar,#b7791f)}.tr-cod.e-5xx{color:var(--critica)}.tr-cod.e-na{color:var(--tenue)}
.tr-url{grid-area:url;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:.82rem}
.tr-meta{grid-area:meta;color:var(--tenue);font-size:.72rem}
.tr-detalle{border:1px solid var(--borde);border-radius:var(--r-m);padding:.8rem;min-height:8rem}
.tr-cols{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}
.tr-col h4{margin:.1rem 0 .3rem}.tr-col h5{margin:.5rem 0 .2rem;font-size:.76rem;color:var(--tenue)}
.tr-col pre{white-space:pre-wrap;word-break:break-word;background:var(--fondo-2);border:1px solid var(--borde);border-radius:var(--r-s);padding:.4rem .5rem;max-height:16rem;overflow:auto;font-size:.8rem}
.tr-linea{font-family:var(--mono,monospace);font-size:.8rem;word-break:break-all}
.tr-acc{display:flex;align-items:center;gap:.7rem;flex-wrap:wrap;margin-top:.7rem}
.tr-acc .suave{font-size:.76rem;max-width:40ch}
@media(max-width:860px){.tr-cuerpo{grid-template-columns:1fr}.tr-cols{grid-template-columns:1fr}}
/* ---- Fase W2: temas, tablas profesionales, aprobaciones, perfiles ---- */
html[data-tema="medianoche"]{--fondo:#070b1a;--lienzo:#070b1a;--panel:#0d1430;--panel2:#131c42;--panel3:#1b2760;
--lateral:#0a1028;--borde:rgba(147,197,253,.16);--borde2:rgba(147,197,253,.22);--borde3:rgba(147,197,253,.38);
--texto:#eef2ff;--suave:#a5b4fc;--tenue:#818cf8;--primario:#6366f1;--primario-texto:#ffffff;--anillo:#818cf8;
--azul:#60a5fa;--azul2:#93c5fd;--verde:#34d399;--verde2:#6ee7b7;--cian:#22d3ee;--violeta:#a78bfa;
--cristal:rgba(7,11,26,.85);--grafo-fondo:#0a1028;--grafo-punto:rgba(165,180,252,.16);color-scheme:dark}
html[data-tema="esmeralda"]{--fondo:#06120d;--lienzo:#06120d;--panel:#0b1f16;--panel2:#10291d;--panel3:#173828;
--lateral:#081a12;--borde:rgba(110,231,183,.15);--borde2:rgba(110,231,183,.22);--borde3:rgba(110,231,183,.38);
--texto:#ecfdf5;--suave:#6ee7b7;--tenue:#34d399;--primario:#059669;--primario-texto:#ffffff;--anillo:#34d399;
--azul:#38bdf8;--azul2:#7dd3fc;--verde:#10b981;--verde2:#34d399;--cian:#2dd4bf;--violeta:#c4b5fd;
--cristal:rgba(6,18,13,.85);--grafo-fondo:#081a12;--grafo-punto:rgba(110,231,183,.15);color-scheme:dark}
html[data-tema="contraste"]{--fondo:#000000;--lienzo:#000000;--panel:#0a0a0a;--panel2:#161616;--panel3:#262626;
--lateral:#000000;--borde:#f5f5f5;--borde2:#f5f5f5;--borde3:#ffffff;
--texto:#ffffff;--suave:#e5e5e5;--tenue:#d4d4d4;--primario:#ffff00;--primario-texto:#000000;--anillo:#ffff00;
--azul:#66ccff;--azul2:#99ddff;--verde:#00ff88;--verde2:#66ffaa;--cian:#00ffff;--violeta:#ff99ff;
--rojo:#ff5555;--ambar:#ffcc00;--critica:#ff5555;--alta:#ff9933;--media:#ffff00;--baja:#66ccff;--informativa:#ffffff;
--cristal:rgba(0,0,0,.92);--grafo-fondo:#000000;--grafo-punto:rgba(255,255,255,.35);color-scheme:dark}
.selector-tema{display:flex;gap:.4rem;flex-wrap:wrap;align-items:center}
.selector-tema select{width:auto}
.temas-rejilla{display:flex;gap:.6rem;flex-wrap:wrap}
.tema-opcion{display:flex;flex-direction:column;gap:.35rem;align-items:flex-start;padding:.6rem .8rem;border:1px solid var(--borde);border-radius:10px;background:var(--panel);color:var(--texto);cursor:pointer;font:inherit}
.tema-opcion[aria-pressed="true"]{border-color:var(--azul);box-shadow:0 0 0 2px color-mix(in srgb,var(--azul) 35%,transparent)}
.tema-muestra{display:flex;gap:3px}.tema-muestra i{width:18px;height:18px;border-radius:5px;border:1px solid var(--borde3);display:block}
th a.orden{color:inherit;text-decoration:none;white-space:nowrap}
th a.orden:hover{text-decoration:underline}
.paginacion{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin-top:.7rem;color:var(--suave)}
.paginacion .boton{padding:.3rem .7rem}
.aprobacion-pendiente{border-left:4px solid var(--ambar)}
.acciones-aprobacion{display:flex;gap:.5rem;flex-wrap:wrap}
.acciones-aprobacion form{margin:0}
.perfil-form .fila-form{align-items:end}
/* ---- W2.1: lateral fijo pegado, sin flotar; contenido estable ---- */
.disposicion{display:grid;grid-template-columns:16rem minmax(0,1fr);
min-height:100dvh;align-items:start}
.lateral{position:sticky;top:0;left:0;height:100dvh;max-height:100dvh;
margin:0;border:0;border-right:1px solid var(--borde);border-radius:0;
box-shadow:none;overflow-y:auto;overflow-x:hidden;z-index:40}
html.mini .disposicion{grid-template-columns:4.25rem minmax(0,1fr)}
.contenido{min-width:0;width:100%}
main{min-width:0}
.tarjeta,.kpi,.encargo-card{min-width:0}
.tabla-envoltura{overflow-x:auto;max-width:100%}
table{max-width:100%}
td,th{overflow-wrap:anywhere}
.filtros{display:flex;flex-wrap:wrap;gap:.6rem;align-items:end}
.filtros label{min-width:0}
.filtros select,.filtros input{max-width:100%}
.grafico text{overflow:visible}
.leyenda li{min-width:0}.leyenda li span:first-of-type{overflow-wrap:anywhere}
@media(max-width:1024px){.disposicion,html.mini .disposicion{
grid-template-columns:minmax(0,1fr)}
.lateral{position:fixed;left:0;top:0;bottom:0;height:100dvh;width:17rem;
max-width:88vw;margin:0;border-radius:0;transform:translateX(-102%);
transition:transform .25s ease;box-shadow:0 20px 40px rgba(0,0,0,.25)}
#menu-movil:checked~.disposicion .lateral{transform:none}}
/* ---- W3: pulido visual de producto (solo presentación) ---- */
:root{--esp:1.25rem;--radio-s:8px;--transicion:.16s cubic-bezier(.2,.7,.3,1)}
body{font-size:14px;text-rendering:optimizeLegibility}
main{padding:1.75rem 2rem 2.5rem;max-width:1560px}
.cab-pagina{display:flex;align-items:flex-end;justify-content:space-between;gap:1rem;margin:0 0 1.5rem}
.cab-pagina h1{margin:0;font-size:1.5rem;font-weight:650;letter-spacing:-.025em;line-height:1.2}
.cab-pagina p{margin:.35rem 0 0;color:var(--suave);font-size:.9rem;max-width:72ch}
.titulo-pagina{align-items:center;gap:.5rem}
.titulo-pagina .miga{color:var(--suave);font-size:.84rem;white-space:nowrap}
.titulo-pagina .miga-sep{color:var(--borde3);font-size:.84rem}
.titulo-pagina h2{font-size:.875rem;font-weight:550}
.barra-superior .sub{display:none}
.barra-superior{gap:.5rem;padding:0 1.25rem 0 1rem}
/* buscador con atajo integrado */
.buscador{max-width:340px}
.buscador input{padding-right:3.6rem;border-radius:var(--radio-s);background:var(--panel2);box-shadow:none;border-color:transparent;transition:background var(--transicion),border-color var(--transicion)}
.buscador input:hover{border-color:var(--borde)}
.buscador input:focus{background:var(--panel);border-color:var(--anillo)}
.buscador kbd{position:absolute;right:.5rem;top:50%;transform:translateY(-50%);white-space:nowrap;pointer-events:none;background:var(--panel);font-size:.68rem;line-height:1.5}
kbd{white-space:nowrap}
.selector-tema select{margin:0;height:2rem;min-height:2rem;padding:0 1.8rem 0 .65rem;font-size:.78rem;font-weight:500;border-radius:var(--radio-s);
appearance:none;-webkit-appearance:none;cursor:pointer;
background-image:linear-gradient(45deg,transparent 50%,var(--suave) 50%),linear-gradient(135deg,var(--suave) 50%,transparent 50%);
background-position:calc(100% - 13px) 52%,calc(100% - 9px) 52%;background-size:4px 4px,4px 4px;background-repeat:no-repeat}
select:not([multiple]){appearance:none;-webkit-appearance:none;padding-right:2rem;
background-image:linear-gradient(45deg,transparent 50%,var(--suave) 50%),linear-gradient(135deg,var(--suave) 50%,transparent 50%);
background-position:calc(100% - 15px) 52%,calc(100% - 10px) 52%;background-size:5px 5px,5px 5px;background-repeat:no-repeat}
/* lateral: indicador del activo y transiciones */
nav.menu a{transition:background var(--transicion),color var(--transicion)}
nav.menu a.activo::before{content:"";position:absolute;left:-.5rem;top:.45rem;bottom:.45rem;width:3px;border-radius:0 3px 3px 0;background:var(--azul)}
nav.menu a.activo svg{color:var(--azul)}
nav.menu .conteo{min-width:1.4rem;text-align:center;padding:0 .35rem;border-radius:999px;background:var(--panel2);line-height:1.35rem}
nav.menu a.activo .conteo{background:var(--panel)}
html.mini nav.menu a.activo::before{left:-.4rem}
/* tarjetas: ritmo y microinteracciones */
.tarjeta{padding:1.25rem 1.4rem;border-radius:var(--radio);transition:border-color var(--transicion),box-shadow var(--transicion)}
.tarjeta:hover,.kpi:hover{border-color:var(--borde3)}
.tarjeta h3,.tarjeta h2{font-size:.95rem;font-weight:600;letter-spacing:-.01em}
.tarjeta .cab{margin-bottom:.9rem;min-height:1.6rem}
.tarjeta .cab>a,.tarjeta .cab .derecha{color:var(--suave);text-decoration:none;font-weight:500;padding:.15rem .5rem;border-radius:6px;transition:background var(--transicion),color var(--transicion)}
.tarjeta .cab>a:hover{background:var(--panel2);color:var(--texto)}
.tarjeta>p.suave:first-of-type{margin-top:-.4rem}
.rejilla,.kpis,.tarjetas-encargo{gap:var(--esp);margin-bottom:var(--esp)}
.tarjeta{margin-bottom:var(--esp)}
.kpi{padding:1.1rem 1.25rem 1rem;transition:border-color var(--transicion),box-shadow var(--transicion),transform var(--transicion)}
.kpi .etiqueta{font-size:.8rem;font-weight:500;line-height:1.35}
.kpi .numero{font-size:1.75rem}
.kpis:has(>.kpi:only-child){grid-template-columns:minmax(0,340px)}
.encargo-card{transition:border-color var(--transicion),box-shadow var(--transicion),transform var(--transicion)}
.encargo-card:hover,.kpi:hover{transform:translateY(-1px);box-shadow:var(--sombra2)}
.encargo-card .pie-card .boton{height:2rem;font-size:.8rem}
/* tablas legibles */
.tabla-envoltura{border-radius:10px;background:var(--panel)}
td,th{overflow-wrap:break-word}
th{font-size:.74rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em;padding:.55rem .8rem;position:sticky;top:0;z-index:1}
td{padding:.65rem .8rem;font-variant-numeric:tabular-nums}
tbody tr,table tr{transition:background var(--transicion)}
td code,td .chip,td .insignia{white-space:nowrap;word-break:normal}
td .chip{margin:0}
.tabla-kv td{padding:.6rem .8rem}
.tabla-kv code{white-space:normal;word-break:break-all}
th a.orden{display:inline-flex;align-items:center;gap:.2rem}
tr.aprobacion-pendiente td:first-child{box-shadow:inset 3px 0 0 var(--ambar)}
tr.aprobacion-pendiente{border-left:0}
tr.aprobacion-pendiente td{background:color-mix(in srgb,var(--ambar) 4%,transparent)}
.acciones-aprobacion{flex-wrap:nowrap;gap:.4rem}
.acciones-aprobacion button{height:1.9rem;padding:0 .7rem;font-size:.78rem}
/* estados vacíos */
.vacio{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;gap:.35rem;padding:2.2rem 1rem;
border:1px dashed var(--borde3);border-radius:10px;background:color-mix(in srgb,var(--panel2) 45%,transparent)}
.vacio svg{width:22px;height:22px;color:var(--suave);padding:9px;box-sizing:content-box;border-radius:10px;background:var(--panel);border:1px solid var(--borde);box-shadow:var(--sombra);margin-bottom:.3rem}
.vacio strong{font-size:.9rem;font-weight:600}
.vacio p{margin:0;max-width:46ch;font-size:.84rem}
td.suave[colspan]{text-align:center;padding:2rem 1rem;font-size:.84rem;background:transparent!important}
.feed li.vacio{display:block;border:0;background:none;padding:1.5rem 0;text-align:center}
.feed li.vacio::before{display:none}
/* paginación */
.paginacion{justify-content:flex-start;gap:.5rem;margin-top:.9rem;font-size:.8rem}
.paginacion .boton{height:2rem;font-size:.8rem}
.paginacion form{margin:0 0 0 auto}
.paginacion label{display:flex;align-items:center;gap:.5rem;font-weight:400;font-size:.8rem;color:var(--suave);white-space:nowrap}
.paginacion select{margin:0;width:auto;min-height:2rem;height:2rem;padding-top:0;padding-bottom:0}
/* formularios */
button,.boton{transition:opacity var(--transicion),background var(--transicion),transform .08s ease,box-shadow var(--transicion)}
button:active,.boton:active{transform:scale(.98)}
input,select,textarea{transition:border-color var(--transicion),box-shadow var(--transicion)}
input:hover,select:hover,textarea:hover{border-color:var(--borde3)}
input[type="file"]{padding:.3rem;min-height:2.5rem;cursor:pointer}
input[type="file"]::file-selector-button{font:inherit;font-size:.8rem;font-weight:500;margin-right:.75rem;height:1.85rem;padding:0 .8rem;
border:1px solid var(--borde);border-radius:6px;background:var(--panel2);color:var(--texto);cursor:pointer}
input[type="checkbox"],input[type="radio"]{width:auto;min-height:0;box-shadow:none;accent-color:var(--azul)}
.fila-form{gap:.9rem}
.fila-form>div>button,.fila-form>div>.boton{margin:.3rem 0 .75rem}
.cab-pagina+a,.cab-pagina+p>a:only-child{display:inline-flex;margin:-.9rem 0 1rem;color:var(--suave);text-decoration:none;font-size:.84rem}
.filtros{gap:.75rem}
label{color:var(--texto)}
/* pestañas del encargo: control segmentado */
.pestanas{display:inline-flex;gap:2px;padding:3px;border:1px solid var(--borde);border-radius:10px;background:var(--panel2);margin:0 0 var(--esp);max-width:100%;overflow-x:auto;scrollbar-width:none}
.pestanas button{height:2rem;background:transparent;color:var(--suave);border:0;box-shadow:none;border-radius:7px;font-size:.82rem;padding:0 .85rem}
.pestanas button:hover{color:var(--texto);opacity:1;background:color-mix(in srgb,var(--panel) 60%,transparent)}
.pestanas button[aria-selected="true"]{background:var(--panel);color:var(--texto);box-shadow:var(--sombra2)}
.panel-pestana:not([hidden]){animation:aparecer .2s ease-out}
@keyframes aparecer{from{opacity:0;transform:translateY(3px)}}
/* insignias y chips */
.insignia{border-radius:999px;padding:.05rem .55rem}
.chip{border-radius:6px}
.aviso,.error,.ok{border-radius:10px;padding:.8rem 1rem;line-height:1.5}
details{transition:border-color var(--transicion),background var(--transicion)}
details>summary{min-height:1.5rem}
/* feed */
.feed li{gap:.75rem;padding:.7rem 0 .7rem 1.4rem}
.feed li>span:not(.cuando),.feed li>div{min-width:0;flex:1}
/* gráficas */
.donut-envoltura .grafico{width:156px}
.comparativa .bloque{background:color-mix(in srgb,var(--panel2) 60%,var(--panel))}
footer{padding:1.5rem 2rem 2rem;color:var(--tenue)}
/* responsive real */
@media(max-width:1280px){main{padding:1.5rem}}
@media(max-width:1024px){main{padding:1.1rem 1rem 2rem}
.cab-pagina{margin-bottom:1.1rem}.cab-pagina h1{font-size:1.3rem}
.titulo-pagina .miga,.titulo-pagina .miga-sep{display:none}
.selector-tema{display:none}}
@media(max-width:640px){
:root{--esp:.85rem}
.cab-pagina h1{font-size:1.2rem}.cab-pagina p{font-size:.84rem}
.tarjeta{padding:1rem}
.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
.kpis:has(>.kpi:only-child){grid-template-columns:1fr}
.kpi{padding:.9rem}.kpi .numero{font-size:1.35rem}.kpi .etiqueta{font-size:.74rem}
.kpi-icono{display:none}
.kpi-cab{flex-direction:row;justify-content:flex-start}
.tarjetas-encargo{grid-template-columns:1fr}
.paginacion form{margin-left:0;width:100%}
.donut-envoltura{flex-direction:column;align-items:stretch}.donut-envoltura .grafico{margin:0 auto}
.acciones-aprobacion{flex-wrap:wrap}
.barra-superior{padding:.5rem .75rem}
.pestanas{display:flex}
.vacio{padding:1.6rem .8rem}}
@media(prefers-reduced-motion:reduce){.encargo-card:hover,.kpi:hover{transform:none}}
/* ==== W6: sistema de diseño S+ (tokens, superficies, componentes) ==== */
:root{--t-xs:.75rem;--t-sm:.8125rem;--t-base:.875rem;--t-md:1rem;--t-lg:1.125rem;--t-xl:1.625rem;
--e1:.25rem;--e2:.5rem;--e3:.75rem;--e4:1rem;--e5:1.25rem;--e6:1.5rem;--e8:2rem;
--r-s:6px;--r-m:10px;--r-l:14px;--radio:14px;--dur:.18s;--curva:cubic-bezier(.2,.7,.3,1);
--marca:#d42a3a;--energia:#2563eb;--foco:#2563eb;
--fondo:#f5f6f8;--lienzo:#f5f6f8;--panel:#ffffff;--panel2:#f1f3f6;--panel3:#e8ebf0;--lateral:#fbfbfc;
--borde:#e2e5ea;--borde2:#e2e5ea;--borde3:#cbd1da;--texto:#0c111b;--suave:#556070;--tenue:#68717f;
--primario:#111827;--primario-texto:#ffffff;--anillo:#94a3b8;
--sombra:0 1px 2px rgba(16,24,40,.05);--sombra2:0 1px 2px rgba(16,24,40,.04),0 3px 10px -2px rgba(16,24,40,.06);
--sombra3:0 16px 40px -10px rgba(16,24,40,.22),0 2px 6px rgba(16,24,40,.06);--brillo:inset 0 1px 0 rgba(255,255,255,.7);
--cristal:rgba(245,246,248,.84);--grafo-fondo:#fbfcfd}
html.oscuro{--marca:#f0505c;--energia:#5b8cff;--foco:#7aa2ff;--brillo:inset 0 1px 0 rgba(255,255,255,.04);
--sombra3:0 20px 48px -12px rgba(0,0,0,.75),0 2px 8px rgba(0,0,0,.4)}
html[data-tema="oscuro"]{--fondo:#08090c;--lienzo:#08090c;--panel:#0f1218;--panel2:#151922;--panel3:#1d222d;--lateral:#0b0d12;
--borde:rgba(255,255,255,.075);--borde2:rgba(255,255,255,.1);--borde3:rgba(255,255,255,.18);
--texto:#eceff4;--suave:#9aa3b2;--tenue:#808a9a;--primario:#eceff4;--primario-texto:#0c0f14;--anillo:#5b6474;
--sombra:0 1px 2px rgba(0,0,0,.5);--sombra2:0 1px 2px rgba(0,0,0,.45),0 6px 18px -6px rgba(0,0,0,.55);
--cristal:rgba(8,9,12,.8);--grafo-fondo:#0b0d12;--grafo-punto:rgba(154,163,178,.13)}
html[data-tema="medianoche"]{--marca:#fb7185;--energia:#818cf8;--foco:#a5b4fc}
html[data-tema="esmeralda"]{--marca:#fb7185;--energia:#34d399;--foco:#6ee7b7}
html[data-tema="contraste"]{--marca:#ff5555;--energia:#66ccff;--foco:#ffff00;--brillo:none}
body{font-size:var(--t-base);letter-spacing:-.003em}
:focus-visible{outline:2px solid var(--foco);outline-offset:2px}
.saltar-contenido{position:absolute;left:.75rem;top:-3rem;z-index:100;background:var(--primario);color:var(--primario-texto);
padding:.5rem .9rem;border-radius:var(--r-s);font-weight:600;text-decoration:none;transition:top var(--dur) var(--curva)}
.saltar-contenido:focus{top:.75rem}
/* ---- barra lateral ---- */
.lateral{background:var(--lateral);padding:.9rem .75rem .75rem;gap:.9rem}
.marca{padding:.15rem .35rem;gap:.7rem}
.marca img{width:34px;height:34px;border-radius:9px;padding:4px;
background:linear-gradient(145deg,color-mix(in srgb,var(--marca) 92%,#fff),color-mix(in srgb,var(--marca) 70%,#000));
box-shadow:inset 0 1px 0 rgba(255,255,255,.25),0 2px 8px -2px color-mix(in srgb,var(--marca) 55%,transparent)}
.marca h1{font-size:.8rem;font-weight:700;letter-spacing:.14em}
.marca p{font-size:var(--t-xs);color:var(--suave)}
.empresa-activa{margin:0;padding:.6rem .65rem .65rem;border:1px solid var(--borde);border-radius:var(--r-m);
background:var(--panel);box-shadow:var(--sombra),var(--brillo);display:flex;flex-direction:column;gap:.35rem}
.empresa-activa>strong{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.empresa-rotulo,.rotulo{font-size:.6875rem;font-weight:600;letter-spacing:.07em;text-transform:uppercase;color:var(--suave)}
.empresa-activa .selector-empresa{position:relative;display:flex;width:100%}
.empresa-activa .selector-empresa select{max-width:none;width:100%;height:2.25rem;margin:0;padding:0 1.9rem 0 2.1rem;
appearance:none;-webkit-appearance:none;font-weight:600;font-size:var(--t-sm);background:var(--panel2);box-shadow:none;cursor:pointer;
text-overflow:ellipsis}
.empresa-icono,.empresa-flecha{position:absolute;top:50%;transform:translateY(-50%);display:inline-flex;pointer-events:none;color:var(--suave)}
.empresa-icono{left:.6rem}.empresa-flecha{right:.55rem}
.empresa-icono svg,.empresa-flecha svg{width:15px;height:15px}
nav.menu{gap:1px}
nav.menu .seccion{font-size:.6875rem;font-weight:600;letter-spacing:.07em;text-transform:uppercase;padding:.9rem .6rem .35rem}
nav.menu a{height:2.25rem;padding:0 .6rem;border-radius:8px;color:var(--suave);font-weight:500;transition:background var(--dur),color var(--dur)}
nav.menu a:hover{color:var(--texto);background:var(--panel2)}
nav.menu a.activo{color:var(--texto);background:var(--panel2);font-weight:600}
nav.menu a.activo::before{content:"";position:absolute;left:-.75rem;top:.45rem;bottom:.45rem;width:3px;border-radius:0 3px 3px 0;background:var(--energia)}
nav.menu a.activo svg{color:var(--energia)}
nav.menu .conteo{min-width:1.5rem;height:1.25rem;padding:0 .4rem;display:inline-grid;place-items:center;border-radius:999px;
background:var(--panel2);border:1px solid var(--borde);color:var(--suave);font-size:.6875rem}
nav.menu a.activo .conteo{background:var(--panel)}
.lateral .pie{border-top:1px solid var(--borde);padding:.75rem .25rem 0;display:flex;flex-direction:column;gap:.55rem}
.lateral .pie .sello{margin:0;padding:.4rem .6rem;gap:.45rem}
.lateral .pie .sello::before{display:none}
.lateral .pie .sello svg{width:13px;height:13px;flex:none}
.pie-meta{display:flex;align-items:center;gap:.45rem;padding:0 .35rem;font-size:var(--t-xs);color:var(--suave);font-variant-numeric:tabular-nums}
.pie-meta span:last-child{font-family:var(--mono);font-size:.6875rem;margin-left:auto}
html.mini .empresa-activa{display:none}
html.mini nav.menu a.activo::before{left:-.4rem}
/* ---- barra superior ---- */
.barra-superior{height:3.5rem;gap:.6rem;padding:0 1.25rem 0 1rem;background:var(--cristal);border-bottom:1px solid var(--borde)}
.barra-acciones{display:flex;align-items:center;gap:.5rem;margin-left:auto;min-width:0}
.barra-acciones .buscador{margin-left:0;width:clamp(12rem,24vw,20rem);flex:none}
.buscador input{height:2.25rem;border-radius:9px;background:var(--panel);font-size:var(--t-sm);padding-right:3.6rem}
.buscador kbd{position:absolute;right:.5rem;top:50%;transform:translateY(-50%);pointer-events:none;background:var(--panel2);font-size:.6875rem}
.boton-paleta,.empresa-chip{display:none}
.estado-pill{height:2.25rem;border-radius:9px}
.idiomas{height:2.25rem;align-items:center;border-radius:9px}
.idiomas a{padding:.3rem .55rem}
.selector-tema select{height:2.25rem;margin:0;font-size:var(--t-sm);border-radius:9px}
.icono-btn{width:2.25rem;height:2.25rem;border-radius:9px;border:1px solid var(--borde);background:var(--panel);box-shadow:var(--sombra)}
.boton-lateral{border-color:transparent;background:transparent;box-shadow:none}
.titulo-pagina h2{font-size:var(--t-base);font-weight:600}
/* ---- página ---- */
main{padding:2rem 2.25rem 3rem;animation:entrada-pagina .2s var(--curva) both}
@keyframes entrada-pagina{from{opacity:.4;transform:translateY(4px)}}
.cab-pagina{margin-bottom:1.75rem}
.cab-pagina h1{font-size:var(--t-xl);font-weight:680;letter-spacing:-.03em}
.cab-pagina p{font-size:.9375rem}
.tarjeta{border-radius:var(--radio);padding:1.35rem 1.5rem;box-shadow:var(--sombra2),var(--brillo)}
.tarjeta h3,.tarjeta .cab h3{font-size:.9375rem;font-weight:620;letter-spacing:-.01em}
.tarjeta .cab{margin-bottom:1.1rem}
.tarjeta .cab>a,.tarjeta .cab .derecha{font-size:var(--t-sm);color:var(--suave);text-decoration:none;font-weight:500}
.tarjeta .cab>a:hover{color:var(--texto)}
.rejilla{gap:1.25rem;margin-bottom:1.25rem}
.kpis{gap:1.25rem;margin-bottom:1.25rem}
.kpi{background:var(--panel);border-radius:var(--radio);padding:1.15rem 1.25rem 1rem;box-shadow:var(--sombra2),var(--brillo);transition:border-color var(--dur),box-shadow var(--dur)}
.kpi:hover{border-color:var(--borde3)}
.kpi .etiqueta{font-size:var(--t-sm);font-weight:500;color:var(--suave)}
.kpi .numero{font-size:1.75rem;font-weight:650;margin:.4rem 0 .5rem}
.kpi-icono{border-radius:8px;background:color-mix(in srgb,var(--acento,var(--suave)) 10%,var(--panel));border-color:color-mix(in srgb,var(--acento,var(--suave)) 25%,var(--borde))}
.sparkline{height:32px}
/* ---- postura de riesgo (Resumen) ---- */
.postura{--nivel:var(--verde);display:grid;grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);margin:0 0 1.25rem;
background:var(--panel);border:1px solid var(--borde);border-radius:var(--radio);box-shadow:var(--sombra2),var(--brillo);overflow:hidden;position:relative}
.postura::before{content:"";position:absolute;inset:0 0 auto 0;height:3px;background:var(--nivel)}
.postura.nivel-critico{--nivel:var(--critica)}.postura.nivel-alto{--nivel:var(--alta)}
.postura.nivel-moderado{--nivel:var(--media)}.postura.nivel-bajo{--nivel:var(--baja)}.postura.nivel-sin{--nivel:var(--tenue)}
.postura-principal{padding:1.5rem 1.6rem;display:flex;flex-direction:column;gap:1.1rem;min-width:0}
.postura-cab{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap}
.nivel-insignia{display:inline-flex;align-items:center;gap:.45rem;height:2rem;padding:0 .8rem 0 .6rem;border-radius:999px;font-weight:650;font-size:var(--t-base);
color:color-mix(in srgb,var(--nivel) 82%,var(--texto));background:color-mix(in srgb,var(--nivel) 11%,var(--panel));
border:1px solid color-mix(in srgb,var(--nivel) 35%,transparent)}
.nivel-insignia svg{width:16px;height:16px}
.postura-desc{margin:0;font-size:1.0625rem;font-weight:500;line-height:1.45;letter-spacing:-.01em;max-width:60ch}
.postura-sev .rotulo{display:flex;align-items:baseline;gap:.5rem;margin-bottom:.55rem}
.postura-sev .rotulo b{font-size:var(--t-sm);color:var(--texto);letter-spacing:0;font-variant-numeric:tabular-nums}
.segmentos{display:flex;gap:2px;height:10px;border-radius:999px;overflow:hidden;background:var(--panel3)}
.segmentos i{display:block;min-width:4px;background:var(--c);transition:filter var(--dur)}
.segmentos i:hover{filter:brightness(1.15)}
.segmentos-leyenda{list-style:none;margin:.7rem 0 0;padding:0;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:.5rem}
.segmentos-leyenda li{display:grid;grid-template-columns:auto 1fr;grid-template-areas:"p n" "p c";column-gap:.45rem;font-size:var(--t-xs);color:var(--suave);min-width:0}
.segmentos-leyenda li i{grid-area:p;width:8px;height:8px;border-radius:2px;background:var(--c);margin-top:.3rem}
.segmentos-leyenda li span{grid-area:n;text-transform:capitalize;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.segmentos-leyenda li b{grid-area:c;color:var(--texto);font-size:var(--t-base);font-weight:650;font-variant-numeric:tabular-nums}
.segmentos-leyenda li em{display:none}
.postura-dato{display:grid;grid-template-columns:auto auto 1fr;align-items:baseline;column-gap:.6rem;row-gap:.35rem}
.postura-dato .rotulo{grid-column:1/-1}
.postura-dato strong{font-size:1.25rem;font-weight:650;font-variant-numeric:tabular-nums}
.postura-dato .barra{grid-column:1/-1;margin:0}
.postura-pasos{padding:1.5rem 1.4rem;border-left:1px solid var(--borde);background:color-mix(in srgb,var(--panel2) 50%,var(--panel));display:flex;flex-direction:column;gap:.7rem;min-width:0}
.postura-pasos ul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:.4rem}
.paso{display:flex;align-items:center;gap:.7rem;min-height:2.75rem;padding:.45rem .65rem;border-radius:var(--r-m);text-decoration:none;
color:var(--texto);font-weight:500;font-size:var(--t-sm);border:1px solid var(--borde);background:var(--panel);
transition:border-color var(--dur),background var(--dur),transform var(--dur) var(--curva)}
.paso:hover{border-color:var(--borde3);transform:translateX(2px)}
.paso>span:nth-child(2){flex:1;min-width:0}
.paso>svg{width:15px;height:15px;color:var(--suave);flex:none;transition:transform var(--dur) var(--curva)}
.paso:hover>svg{transform:translateX(2px);color:var(--texto)}
.paso-icono{width:1.9rem;height:1.9rem;flex:none;display:grid;place-items:center;border-radius:8px;color:var(--c);
background:color-mix(in srgb,var(--c) 11%,var(--panel));border:1px solid color-mix(in srgb,var(--c) 28%,transparent)}
.paso-icono svg{width:15px;height:15px}
.paso-listo{display:flex;align-items:center;gap:.6rem;color:var(--suave);font-size:var(--t-sm);padding:.6rem .2rem}
.paso-listo svg{width:18px;height:18px;color:var(--verde)}
.postura .paso,.segmentos-leyenda li{color:var(--texto);background:var(--panel);border-color:var(--borde)}
.segmentos-leyenda li{background:none;border:0;color:var(--suave)}
/* ---- tablas ---- */
.tabla-envoltura{border-radius:var(--r-m);background:var(--panel)}
th{font-size:.6875rem;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--suave);background:color-mix(in srgb,var(--panel2) 70%,var(--panel));padding:.6rem .875rem}
td{padding:.7rem .875rem;font-variant-numeric:tabular-nums}
tbody tr,table tr{transition:background var(--dur)}
.insignia{font-size:var(--t-xs);font-weight:600;letter-spacing:.01em}
.insignia[class*="sev-"]{text-transform:capitalize}
/* ---- avisos y estados ---- */
.aviso,.error,.ok{align-items:flex-start;gap:.65rem;font-size:var(--t-sm);border-radius:var(--r-m)}
.aviso>svg,.error>svg,.ok>svg{width:16px;height:16px;flex:none;margin-top:.12rem}
.vacio{border-radius:var(--r-l);padding:2.5rem 1.25rem}
.vacio svg{border-radius:12px;color:var(--energia)}
/* ---- botones y formularios ---- */
button,.boton{height:2.25rem;border-radius:9px;font-weight:550;letter-spacing:-.005em}
button:not(.secundario):not(.icono-btn):not(.peligro):not(.exito):hover,.boton:not(.secundario):hover{opacity:.88}
button:focus-visible,.boton:focus-visible{outline:2px solid var(--foco);outline-offset:2px}
button.peligro{background:#c81e1e;color:#fff}
button.exito{background:#047857;color:#fff}
html[data-tema="contraste"] button.peligro,html[data-tema="contraste"] button.exito{background:var(--panel);color:var(--texto);border:2px solid var(--texto)}
button.peligro:hover{filter:brightness(1.08);opacity:1}
.cargando{position:relative;pointer-events:none;opacity:.8}
.cargando::before{content:"";width:13px;height:13px;border-radius:50%;border:2px solid currentColor;border-right-color:transparent;animation:girar .7s linear infinite;flex:none}
@keyframes girar{to{transform:rotate(360deg)}}
input,select,textarea{border-radius:9px}
input:focus,select:focus,textarea:focus{border-color:var(--foco);box-shadow:0 0 0 3px color-mix(in srgb,var(--foco) 22%,transparent)}
input[aria-invalid="true"]{border-color:var(--rojo)}
/* ---- pestañas, detalles e informe de hallazgo ---- */
.pestanas{border-radius:11px}
.pestanas button{font-weight:550}
details{border-radius:var(--r-m);padding:.75rem 1rem;transition:border-color var(--dur),box-shadow var(--dur)}
details[open]{box-shadow:var(--sombra2);border-color:var(--borde3)}
details.informe-h>summary{gap:.6rem}
.informe-titulo{font-weight:600}
.informe-cuerpo{margin-top:.9rem;padding-top:1rem;border-top:1px solid var(--borde);display:flex;flex-direction:column;gap:1rem;animation:aparecer .22s var(--curva)}
.informe-cuerpo h4{margin:0 0 .5rem;font-size:.6875rem;font-weight:650;letter-spacing:.07em;text-transform:uppercase;color:var(--suave)}
.informe-cuerpo h5{margin:.8rem 0 .35rem;font-size:var(--t-xs);font-weight:600;color:var(--suave)}
.informe-cuerpo p{margin:.25rem 0}.informe-cuerpo ol,.informe-cuerpo ul{margin:.2rem 0;padding-left:1.2rem}
.informe-cuerpo li{margin:.2rem 0}
.informe-meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.75rem 1.25rem;margin:0;padding:.85rem 1rem;
background:var(--panel2);border:1px solid var(--borde);border-radius:var(--r-m)}
.informe-meta dt{font-size:.6875rem;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--suave)}
.informe-meta dd{margin:.15rem 0 0;font-size:var(--t-sm);overflow-wrap:anywhere}
.informe-dos{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}
.cmp-resumen{display:flex;flex-wrap:wrap;gap:.6rem;margin:.9rem 0}
.cmp-chip{font-size:.78rem;font-weight:650;padding:.28em .7em;border-radius:999px;
border:1px solid var(--borde)}
.cmp-nuevos{color:var(--critica);border-color:color-mix(in srgb,var(--critica) 40%,var(--borde));
background:color-mix(in srgb,var(--critica) 10%,transparent)}
.cmp-corregidos{color:var(--verde);border-color:color-mix(in srgb,var(--verde) 40%,var(--borde));
background:color-mix(in srgb,var(--verde) 10%,transparent)}
.cmp-abiertos{color:var(--suave)}
.cmp-lista{list-style:none;margin:.3rem 0;padding:0;display:flex;flex-direction:column;gap:.35rem}
.cmp-lista li{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
.informe-ataque,.informe-correccion,.informe-defensa{padding:.9rem 1rem;border:1px solid var(--borde);border-radius:var(--r-m);border-left:3px solid var(--c)}
.informe-ataque{--c:var(--critica)}.informe-correccion{--c:var(--verde)}.informe-defensa{--c:var(--energia)}
.informe-aprobar form,.informe-retest form{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap}
.informe-aprobar .suave,.informe-retest .suave{font-size:.82rem;max-width:46ch}
.informe-aprobar button,.informe-retest button{min-height:44px}
.informe-retest{margin-top:.6rem}
/* ---- feed, toasts y paleta ---- */
.feed li{font-size:var(--t-sm)}
.toast{border-radius:12px;box-shadow:var(--sombra3);padding:.8rem 1rem;font-size:var(--t-sm);animation:toast-entrar .28s var(--curva)}
@keyframes toast-entrar{from{opacity:0;transform:translateY(8px) scale(.98)}}
.paleta-fondo{background:rgba(8,10,14,.5);backdrop-filter:blur(3px);-webkit-backdrop-filter:blur(3px)}
.paleta{border-radius:16px;box-shadow:var(--sombra3);animation:toast-entrar .2s var(--curva)}
.paleta .resultado{border-radius:8px;margin:2px 6px}
/* ---- temas en Ajustes ---- */
.temas-rejilla{display:grid;grid-template-columns:repeat(auto-fill,minmax(8.5rem,1fr));gap:.6rem}
.tema-opcion{border-radius:var(--r-m);padding:.7rem .8rem;min-height:2.75rem;transition:border-color var(--dur),box-shadow var(--dur)}
.tema-opcion:hover{border-color:var(--borde3)}
.tema-opcion[aria-pressed="true"]{border-color:var(--foco);box-shadow:0 0 0 2px color-mix(in srgb,var(--foco) 30%,transparent)}
.tema-muestra i{width:20px;height:20px;border-radius:6px}
footer{font-size:var(--t-xs);color:var(--suave)}
/* ---- controles del grafo ---- */
.grafo-filtros fieldset{border-radius:var(--r-m);padding:.6rem .75rem .7rem;display:flex;flex-wrap:wrap;gap:.35rem .4rem;align-items:center}
.grafo-filtros fieldset code{background:none;padding:0;font-size:.6875rem}
.grafo-filtros fieldset>label,.grafo-filtros fieldset>span>label{padding:.2rem .6rem .2rem .45rem;border:1px solid var(--borde);border-radius:999px;background:var(--panel);
font-size:var(--t-xs);transition:border-color var(--dur),background var(--dur)}
.grafo-filtros label:has(input:checked){border-color:var(--borde3);background:var(--panel2)}
.grafo-filtros label:has(input:not(:checked)){color:var(--suave)}
.grafo-filtros label:hover{border-color:var(--borde3)}
.grafo-disenos{border-radius:11px}
/* ---- empresas en Ajustes ---- */
.empresas-lista{display:flex;flex-direction:column;gap:.6rem;margin:1rem 0}
.empresa-fila{display:grid;grid-template-columns:minmax(12rem,1fr) minmax(16rem,1.3fr) auto;gap:.6rem 1rem;align-items:center;
padding:.85rem 1rem;border:1px solid var(--borde);border-radius:var(--r-m);background:var(--panel)}
.empresa-fila.es-activa{border-color:color-mix(in srgb,var(--verde) 45%,var(--borde));box-shadow:inset 3px 0 0 var(--verde)}
.empresa-id{display:flex;align-items:center;gap:.7rem;min-width:0}
.empresa-id strong{overflow-wrap:anywhere}
.empresa-avatar{width:2.25rem;height:2.25rem;flex:none;display:grid;place-items:center;border-radius:9px;font-weight:700;font-size:.875rem;
background:var(--panel2);border:1px solid var(--borde);color:var(--texto)}
.empresa-n{display:block;font-size:var(--t-xs)}
.empresa-fila form.en-linea{display:flex;gap:.5rem;align-items:center;margin:0}
.empresa-fila form input{margin:0;min-width:0}
.zona-peligro{grid-column:1/-1;margin:0;padding:.45rem .75rem;border-style:dashed;background:transparent;box-shadow:none}
.zona-peligro[open]{border-color:color-mix(in srgb,var(--rojo) 45%,transparent);box-shadow:none}
.zona-peligro summary{font-size:var(--t-sm);color:color-mix(in srgb,var(--rojo) 80%,var(--texto));gap:.45rem}
.zona-peligro summary svg{width:15px;height:15px}
.zona-peligro p{font-size:var(--t-sm);margin:.6rem 0}
.empresa-crear{display:flex;gap:.6rem;align-items:flex-end;flex-wrap:wrap;margin:0 0 1.25rem}
.empresa-crear label{flex:1;min-width:14rem}
.empresa-crear input{margin:.35rem 0 0}
.zona-peligro-global{border:1px solid color-mix(in srgb,var(--rojo) 35%,var(--borde));border-radius:var(--r-m);padding:1rem 1.1rem;
background:color-mix(in srgb,var(--rojo) 4%,var(--panel))}
.zona-peligro-global h4{display:flex;align-items:center;gap:.45rem;margin:0 0 .35rem;color:color-mix(in srgb,var(--rojo) 85%,var(--texto));font-size:var(--t-base);font-weight:650}
.zona-peligro-global h4 svg{width:16px;height:16px}
.zona-peligro-global p{font-size:var(--t-sm);margin:.2rem 0 .8rem}
.zona-peligro-global form{display:flex;gap:.6rem;align-items:flex-end;flex-wrap:wrap}
.zona-peligro-global label{flex:1;min-width:14rem;font-weight:500;font-size:var(--t-sm)}
.zona-peligro-global input,.zona-peligro form input{margin:.35rem 0 0}
@media(max-width:900px){.empresa-fila{grid-template-columns:1fr}}
/* ---- responsive ---- */
@media(max-width:1200px){.postura{grid-template-columns:1fr}.postura-pasos{border-left:0;border-top:1px solid var(--borde)}}
@media(max-width:1024px){
.barra-superior{flex-wrap:nowrap;height:3.5rem;padding:0 .75rem;gap:.4rem}
.barra-acciones .buscador{display:none}
.boton-paleta{display:inline-flex}
.empresa-chip{display:inline-flex;align-items:center;gap:.35rem;min-width:0;max-width:11rem;height:2.25rem;padding:0 .65rem;border:1px solid var(--borde);
border-radius:9px;background:var(--panel);font-size:var(--t-xs);font-weight:600;cursor:pointer;box-shadow:var(--sombra)}
.empresa-chip svg{width:14px;height:14px;flex:none;color:var(--suave)}
.empresa-chip span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.titulo-pagina{min-width:0;flex:1}
main{padding:1.25rem 1rem 2.5rem}
nav.menu a{height:2.75rem}
.lateral{padding-bottom:1rem}}
@media(max-width:640px){
.estado-pill .texto,.barra-superior .separador,.idiomas{display:none}
.estado-pill{width:2.25rem;padding:0;justify-content:center}
.empresa-chip{max-width:8rem}
.cab-pagina{margin-bottom:1.1rem}.cab-pagina h1{font-size:1.3rem}
.postura-principal,.postura-pasos{padding:1.1rem}
.postura-desc{font-size:.9375rem}
.segmentos-leyenda{grid-template-columns:repeat(3,minmax(0,1fr))}
.informe-dos{grid-template-columns:1fr}
.informe-meta{grid-template-columns:repeat(2,minmax(0,1fr))}
.kpi .numero{font-size:1.3rem}
button,.boton{min-height:2.5rem}
.toasts{left:1rem;right:1rem;max-width:none}}
@media(prefers-reduced-motion:reduce){main,.toast,.paleta,.informe-cuerpo{animation:none}.paso:hover,.paso:hover>svg{transform:none}}

/* W7 · selector de idioma */
.solo-lector{position:absolute!important;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;border:0}
form.idiomas{margin:0;padding:0;border:0;background:none;display:flex;align-items:center}
form.idiomas select{height:2.25rem;width:auto;max-width:11rem;margin:0;padding:0 1.9rem 0 .7rem;font-size:.8125rem;font-weight:500;border:1px solid var(--borde);border-radius:9px;background-color:var(--panel);color:var(--texto);cursor:pointer}
form.idiomas select:focus-visible{outline:2px solid var(--foco,#3b82f6);outline-offset:2px}
form.idiomas-acceso{position:absolute;top:1.25rem;right:1.25rem;z-index:3}
@media(max-width:900px){form.idiomas-acceso{top:.75rem;right:.75rem}}
@media(max-width:640px){.barra-superior form.idiomas{display:none}}
:lang(zh-CN) body,:lang(zh-CN) .numero{letter-spacing:0}
.chip-modelo{display:inline-block;font-size:.68rem;font-weight:700;padding:.08rem .45rem;border-radius:5px;text-transform:uppercase;letter-spacing:.05em;border:1px solid transparent}
.m-eco{background:color-mix(in srgb,var(--verde) 14%,transparent);color:var(--verde);border-color:color-mix(in srgb,var(--verde) 30%,transparent)}
.m-pro{background:color-mix(in srgb,var(--violeta) 14%,transparent);color:var(--violeta);border-color:color-mix(in srgb,var(--violeta) 30%,transparent)}
.m-local{background:var(--panel2);color:var(--suave);border-color:var(--borde)}
/* Tokens usados en Resumen (W12) */
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.tok-tarjeta .tok-sub{margin:.1rem 0 0;font-size:.82rem}
.tok-cuerpo{display:grid;grid-template-columns:minmax(150px,220px) 1fr;gap:1.25rem;align-items:center;margin-top:.5rem}
.tok-cifras{display:flex;flex-wrap:wrap;gap:1rem 1.5rem;align-items:flex-end}
.tok-cifra{display:flex;flex-direction:column;gap:.1rem}
.tok-num{font-size:1.6rem;font-weight:700;line-height:1;font-variant-numeric:tabular-nums}
.tok-mini{display:flex;gap:1.1rem;margin:0;flex-wrap:wrap}
.tok-mini div{display:flex;flex-direction:column;gap:.05rem}
.tok-mini dt{font-size:.72rem;color:var(--suave);text-transform:uppercase;letter-spacing:.04em}
.tok-mini dd{margin:0;font-weight:600;font-variant-numeric:tabular-nums}
.tok-tablas{display:grid;grid-template-columns:1fr 1fr;gap:1.1rem;margin-top:1rem}
.tok-bloque h4{margin:0 0 .45rem;font-size:.9rem}
.tok-tabla{width:100%}
.tok-tabla th{font-size:.72rem;text-transform:uppercase;letter-spacing:.04em;color:var(--suave)}
.tok-mod-nombre{margin-left:.45rem;color:var(--suave);font-size:.82rem}
.tok-avisos{margin-top:.9rem}
.tok-avisos>p{margin:0 0 .4rem;font-size:.8rem}
.tok-avisos ul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:.4rem}
.tok-aviso{display:flex;align-items:center;gap:.55rem;padding:.5rem .7rem;border-radius:9px;border:1px solid var(--borde);background:var(--panel2);font-size:.85rem}
.tok-aviso svg{width:18px;height:18px;flex:0 0 auto}
.tok-aviso span{flex:1;min-width:0}
.tok-aviso b{font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;padding:.1rem .5rem;border-radius:999px;white-space:nowrap}
.tok-aviso.a-aviso{border-color:color-mix(in srgb,var(--ambar) 45%,var(--borde))}
.tok-aviso.a-aviso svg,.tok-aviso.a-aviso b{color:var(--ambar)}
.tok-aviso.a-aviso b{background:color-mix(in srgb,var(--ambar) 16%,transparent)}
.tok-aviso.a-critico{border-color:color-mix(in srgb,var(--rojo) 50%,var(--borde))}
.tok-aviso.a-critico svg,.tok-aviso.a-critico b{color:var(--rojo)}
.tok-aviso.a-critico b{background:color-mix(in srgb,var(--rojo) 16%,transparent)}
.barra.gasto.tope-aviso>i{background:var(--ambar)}
.barra.gasto.tope-critico>i{background:var(--rojo)}
@media (max-width:860px){.tok-cuerpo{grid-template-columns:1fr}.tok-tablas{grid-template-columns:1fr}}
"""



# Temas visuales (W2) y barra lateral contraída, en localStorage.
# El tema se aplica antes de pintar para que no parpadee; los temas
# oscuros conservan la clase .oscuro que ya usa el diseño SaaS.
_TEMAS = ("claro", "oscuro", "medianoche", "esmeralda", "contraste")
_TEMAS_OSCUROS = ("oscuro", "medianoche", "esmeralda", "contraste")
_JS_TEMA_INICIO = (
    "(function(){try{var d=document.documentElement;"
    "var t=localStorage.getItem('op-tema')||'claro';"
    "if(['claro','oscuro','medianoche','esmeralda','contraste']"
    ".indexOf(t)<0)t='claro';"
    "d.dataset.tema=t;"
    "if(t!=='claro')d.classList.add('oscuro');"
    "if(localStorage.getItem('op-lateral')==='mini')d.classList.add('mini');"
    "}catch(e){}})();")
_JS_TEMA = r"""
(function () {
  var d = document.documentElement;
  function guardar(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  function aplicar(tema) {
    if (['claro','oscuro','medianoche','esmeralda','contraste']
        .indexOf(tema) < 0) tema = 'claro';
    d.dataset.tema = tema;
    d.classList.toggle('oscuro', tema !== 'claro');
    guardar('op-tema', tema);
    document.querySelectorAll('[data-tema-opcion]').forEach(function (b) {
      b.setAttribute('aria-pressed',
        b.dataset.temaOpcion === tema ? 'true' : 'false');
    });
    document.querySelectorAll('[data-tema-selector]').forEach(function (s) {
      s.value = tema;
    });
    document.querySelectorAll('[data-tema-alternar]').forEach(function (b) {
      var oscuro = tema !== 'claro';
      b.setAttribute('aria-pressed', oscuro ? 'true' : 'false');
      b.dataset.temaActual = tema;
      var sol = b.querySelector('[data-icono-tema="sol"]');
      var luna = b.querySelector('[data-icono-tema="luna"]');
      if (sol) sol.hidden = !oscuro;
      if (luna) luna.hidden = oscuro;
    });
  }
  aplicar(d.dataset.tema || 'claro');
  // W2.1: solo el botón alterna. Antes el selector era [data-tema] y
  // también cazaba <html data-tema="...">, así que cualquier clic
  // (incluido navegar por pestañas) burbujeaba hasta <html> y
  // alternaba Claro/Oscuro.
  document.querySelectorAll('button[data-tema-alternar]')
    .forEach(function (b) {
      b.addEventListener('click', function (ev) {
        ev.preventDefault();
        ev.stopPropagation();
        aplicar(d.dataset.tema === 'claro' ? 'oscuro' : 'claro');
      });
    });
  document.querySelectorAll('[data-tema-opcion]').forEach(function (b) {
    b.addEventListener('click', function () {
      aplicar(b.dataset.temaOpcion);
    });
  });
  document.querySelectorAll('[data-tema-selector]').forEach(function (s) {
    s.addEventListener('change', function () { aplicar(s.value); });
  });
  document.querySelectorAll('[data-lateral]').forEach(function (b) {
    b.addEventListener('click', function () {
      guardar('op-lateral', d.classList.toggle('mini') ? 'mini' : 'normal');
    });
  });
})();
"""

def _esc(valor: object) -> str:
    return html.escape("" if valor is None else str(valor), quote=True)


def _fecha_corta(iso: str | None) -> str:
    """Fecha ISO → 'dd/mm HH:MM' local legible; '' si no hay."""
    if not iso:
        return ""
    try:
        marca = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return str(iso)
    return marca.strftime("%d/%m %H:%M")


# Ventanas para considerar que un encargo "está trabajando" (grafo animado).
_VENTANA_ACTIVIDAD_S = 120.0
_VENTANA_TAREA_S = 900.0
# Eventos que delatan una corrida de verdad en marcha (no creación ni
# configuración del encargo): base del estado "trabajando" del contador.
_ACTIVIDAD_TIPOS = frozenset({
    "accion", "accion_sandbox", "corrida", "hallazgo", "detectores",
    "navegador_headless", "llamada_modelo", "modelo_degradado",
    "post_explotacion", "aprobacion_consumida"})


# ------------------------------------------------- Fase W1: datos en vivo

_PATRONES_SECRETO = (
    (re.compile(r"sk-[A-Za-z0-9_-]{8,}"), "[redactado]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/-]{8,}"), "Bearer [redactado]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"),
     "[jwt-redactado]"),
    (re.compile(r"(?i)(api[_-]?key|token|password|passwd|clave|secret|authorization)"
                r"(\s*[:=]\s*)[^\s,;\"']+"), r"\1\2[redactado]"),
)


def _redactar(texto: object, limite: int = 600) -> str:
    """Texto seguro para SSE/búsqueda: sin secretos y acotado."""
    salida = "" if texto is None else str(texto)
    for patron, reemplazo in _PATRONES_SECRETO:
        salida = patron.sub(reemplazo, salida)
    return salida[:limite]


def _parsear_multipart(crudo: bytes, tipo: str) -> dict[str, str]:
    """Parsea ``multipart/form-data`` a un dict campo→texto (W29).

    Pensado para subir texto (JSON del agente / CSV de airodump) desde
    el panel sin depender de la CLI. Cada parte se decodifica como UTF-8
    y, si un campo llega varias veces, se queda con la primera. No usa
    ``cgi`` (retirado en Python 3.13); el límite de tamaño ya lo aplica
    ``_formulario`` sobre el cuerpo completo antes de llamar aquí.
    """
    coincidencia = re.search(r'boundary="?([^";]+)"?', tipo)
    if not coincidencia:
        return {}
    limite = b"--" + coincidencia.group(1).encode("utf-8", "replace")
    campos: dict[str, str] = {}
    for bloque in crudo.split(limite):
        bloque = bloque.strip(b"\r\n")
        if not bloque or bloque == b"--":
            continue
        cabecera, separador, cuerpo = bloque.partition(b"\r\n\r\n")
        if not separador:
            continue
        texto_cab = cabecera.decode("utf-8", "replace")
        nombre = re.search(r'name="([^"]*)"', texto_cab)
        if not nombre or nombre.group(1) in campos:
            continue
        campos[nombre.group(1)] = cuerpo.decode("utf-8", "replace")
    return campos


def _evento_publico(evento, encargo_nombre: str = "") -> dict:
    datos = {}
    for clave, valor in (evento.datos or {}).items():
        if clave.lower() in ("token", "clave", "password", "secret",
                             "api_key", "authorization", "cookie"):
            continue
        if isinstance(valor, (str, int, float, bool)) or valor is None:
            datos[clave] = _redactar(valor, 200) if isinstance(valor, str) else valor
    return {"id": evento.id, "encargo_id": evento.encargo_id,
            "encargo_nombre": encargo_nombre, "tipo": evento.tipo,
            "detalle": _redactar(evento.detalle), "datos": datos,
            "hash_evidencia": evento.hash_evidencia,
            "creado": evento.creado}


class AplicacionWeb:
    """Panel local: estado, orquestador y corridas en hilo."""

    def __init__(self, estado: Estado, orquestador: Orquestador, *,
                 token: str | None = None,
                 ruta_resultado: str | Path = "optimus-resultado.json",
                 directorio_salida: str | Path = ".",
                 contenedor: str = CONTENEDOR_DEFECTO,
                 fabrica_corrida: Callable | None = None,
                 sandbox_runner: Callable | None = None) -> None:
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
        self.sse_latido_s = 15.0  # heartbeat SSE; tests lo acortan
        self.sse_sondeo_s = 0.5
        # W2.1: cachés de agregados invalidadas por huella barata de
        # SQLite + stat de evidencia. Nada de verificar la cadena
        # SHA-256 ni sincronizar grafos en cada pestaña.
        self._cache_lock = threading.Lock()
        self._cache: dict[str, tuple[object, object]] = {}
        self._grafo_sincronizado: dict[int, tuple] = {}
        self._clase_cache: dict[tuple, str] = {}
        # W4: empresa activa del operador único; la cookie la restaura
        # por petición y todo el panel filtra por ella.
        self.empresa_activa_id = estado.empresa_activa_defecto().id
        # W8: contraseñas de cuentas de prueba solo en memoria de la
        # sesión del panel; nunca en SQLite, plantillas ni evidencia.
        self._cuentas_sesion: dict[int, list[dict]] = {}
        # Pausa entre pasos de la cadena de post-explotación, para que
        # el avance se vea en vivo con el contador. Las pruebas la bajan
        # a 0 para terminar sin esperar.
        self._post_paso_s = 0.6
        # W28: endurecimiento del acceso. Límite de intentos de inicio
        # de sesión por origen (defensa contra fuerza bruta local) y
        # vida de la cookie de sesión (expiración del navegador). El
        # token de cabecera/bearer (uso API/CLI) no caduca; esto solo
        # afecta al acceso por formulario y cookie del panel.
        self.login_max_intentos = 5
        self.login_bloqueo_s = 300.0
        self.sesion_vida_s = 8 * 3600
        self._login_intentos: dict[str, list[float]] = {}
        self._login_lock = threading.Lock()
        # W30: preparación del sandbox desde el panel (una sola vez). El
        # runner por defecto llama a `docker compose`; las pruebas inyectan
        # uno falso. El preflight de corrida real solo se aplica con el
        # ejecutor real (fábrica no inyectada), nunca en las pruebas.
        self._sandbox_runner = sandbox_runner
        self._fabrica_inyectada = fabrica_corrida is not None
        self._sandbox_estado = {"fase": "desconocido", "detalle": "",
                                "ts": 0.0}
        self._sandbox_lock = threading.Lock()

    # -- autenticación ----------------------------------------------------

    def token_valido(self, candidato: str | None) -> bool:
        return bool(candidato) and hmac.compare_digest(
            candidato, self.token)

    def login_espera(self, origen: str) -> float:
        """Segundos de bloqueo que le quedan a este origen (0 si libre)."""
        ahora = time.monotonic()
        with self._login_lock:
            recientes = [x for x in self._login_intentos.get(origen, [])
                         if ahora - x < self.login_bloqueo_s]
            self._login_intentos[origen] = recientes
            if len(recientes) >= self.login_max_intentos:
                return max(1.0, self.login_bloqueo_s - (ahora - recientes[0]))
            return 0.0

    def registrar_login_fallido(self, origen: str) -> None:
        ahora = time.monotonic()
        with self._login_lock:
            recientes = [x for x in self._login_intentos.get(origen, [])
                         if ahora - x < self.login_bloqueo_s]
            recientes.append(ahora)
            self._login_intentos[origen] = recientes

    def limpiar_login(self, origen: str) -> None:
        with self._login_lock:
            self._login_intentos.pop(origen, None)

    def cookie_sesion(self) -> str:
        """Cookie de sesión con vida acotada (expira en el navegador)."""
        return (f"optimus_token={self.token}; Path=/; HttpOnly; "
                f"SameSite=Strict; Max-Age={int(self.sesion_vida_s)}")

    # -- sandbox (W30): preparación desde el panel -------------------------

    def _docker(self, argv: list[str], timeout: float) -> tuple[int, str]:
        """Ejecuta un comando Docker fijo (sin interpolar entrada)."""
        if self._sandbox_runner is not None:
            return self._sandbox_runner(argv, timeout)
        import subprocess
        try:
            hecho = subprocess.run(argv, capture_output=True, text=True,
                                   timeout=timeout)
        except FileNotFoundError:
            return 127, "docker no está instalado"
        except subprocess.TimeoutExpired:
            return 124, "tiempo agotado"
        return hecho.returncode, (hecho.stdout or "") + (hecho.stderr or "")

    def sandbox_disponible(self) -> dict:
        """Estado del sandbox: docker presente y contenedor en marcha."""
        with self._sandbox_lock:
            if self._sandbox_estado["fase"] == "preparando":
                return dict(self._sandbox_estado, docker=True, listo=False)
        rc, salida = self._docker(
            ["docker", "ps", "--format", "{{.Names}}"], 8.0)
        if rc == 127:
            return {"fase": "sin_docker", "detalle": salida,
                    "docker": False, "listo": False}
        if rc != 0:
            return {"fase": "error", "detalle": salida.strip()[:300],
                    "docker": True, "listo": False}
        listo = any(linea.strip() == CONTENEDOR_DEFECTO
                    for linea in salida.splitlines())
        with self._sandbox_lock:
            fase_prev = self._sandbox_estado["fase"]
        fase = "listo" if listo else (
            "error" if fase_prev == "error" else "no_preparado")
        return {"fase": fase, "detalle": self._sandbox_estado["detalle"],
                "docker": True, "listo": listo}

    def preparar_sandbox(self) -> dict:
        """Construye y enciende el sandbox en segundo plano (idempotente)."""
        with self._sandbox_lock:
            if self._sandbox_estado["fase"] == "preparando":
                return dict(self._sandbox_estado)
            self._sandbox_estado = {"fase": "preparando",
                                    "detalle": "", "ts": time.time()}

        def _trabajo() -> None:
            rc, salida = self._docker(
                ["docker", "compose", "-f", "docker-compose.sandbox.yml",
                 "up", "-d", "--build"], 1800.0)
            with self._sandbox_lock:
                self._sandbox_estado = {
                    "fase": "listo" if rc == 0 else "error",
                    "detalle": salida.strip()[-500:], "ts": time.time()}

        threading.Thread(target=_trabajo, daemon=True).start()
        return {"fase": "preparando", "detalle": "", "ts": time.time()}

    def csrf(self) -> str:
        return hashlib.sha256(
            f"optimus-csrf:{self.token}".encode()).hexdigest()

    def csrf_valido(self, candidato: str | None) -> bool:
        return bool(candidato) and hmac.compare_digest(
            candidato, self.csrf())

    # -- empresas (W4) ------------------------------------------------------

    def empresa_activa(self):
        try:
            empresa = self.estado.obtener_empresa(self.empresa_activa_id)
            if empresa.archivada:
                raise KeyError(empresa.id)
            return empresa
        except KeyError:
            empresa = self.estado.empresa_activa_defecto()
            self.empresa_activa_id = empresa.id
            return empresa

    def fijar_empresa(self, empresa_id: int):
        empresa = self.estado.obtener_empresa(empresa_id)
        if empresa.archivada:
            raise ValueError("la empresa está archivada")
        self.empresa_activa_id = empresa.id
        return empresa

    def encargos_activos(self):
        return self.estado.listar_encargos(self.empresa_activa().id)

    def encargo_de_empresa(self, encargo_id: int):
        encargo = self.estado.obtener_encargo(encargo_id)
        if encargo.empresa_id != self.empresa_activa().id:
            raise KeyError(f"encargo no existe: {encargo_id}")
        return encargo

    def importar_captura_wifi(self, encargo_id: int, *,
                              json_texto: str = "",
                              csv_texto: str = "") -> dict:
        """W29: importa al encargo una captura del agente local (JSON) y/o
        un CSV de airodump, reutilizando la lógica existente sin duplicarla.

        Revalida el contrato (ventana/acciones/objetivos): lo que cae fuera
        de alcance nace denegado y queda contado como ``denegados`` y en la
        cadena de evidencia. Respeta el aislamiento por empresa
        (``encargo_de_empresa`` lanza ``KeyError`` fuera de la empresa).
        """
        encargo = self.encargo_de_empresa(int(encargo_id))
        contrato = self.orquestador.contrato_de(encargo.id)
        resumen = {"encargo_id": encargo.id, "registrados": 0,
                   "denegados": 0, "fuentes": []}
        if json_texto.strip():
            datos = json.loads(json_texto)
            original = len([h for h in (datos.get("hallazgos") or [])
                            if isinstance(h, dict)]) \
                if isinstance(datos, dict) else 0
            # importar() valida esquema/contrato y filtra fuera de alcance.
            datos = importar_agente_local(datos, contrato)
            registro = registrar_agente_local(
                self.estado, encargo.id, datos)
            resumen["registrados"] += registro["hallazgos_registrados"]
            resumen["denegados"] += max(
                0, original - len(datos.get("hallazgos", [])))
            resumen["fuentes"].append("agente")
        if csv_texto.strip():
            objetivos = [o for o in contrato.objetivos if o.tipo == "wifi"]
            # analizar() solo audita las redes del contrato: las ajenas
            # quedan fuera de alcance (denegadas), no se registran.
            resultado = EspecialistaWiFi().analizar(csv_texto, objetivos)
            registro = registrar_agente_local(
                self.estado, encargo.id,
                {"hallazgos": resultado["hallazgos"]})
            resumen["registrados"] += registro["hallazgos_registrados"]
            resumen["denegados"] += resultado["aps_ajenos_no_auditados"]
            resumen["fuentes"].append("airodump")
        fuentes = ", ".join(resumen["fuentes"]) or "—"
        if resumen["denegados"]:
            self.orquestador.registrar_evento(
                encargo.id, "denegacion",
                f"Importación WiFi ({fuentes}): {resumen['denegados']} "
                "elemento(s) fuera de alcance, denegados por el contrato.",
                {"fuentes": resumen["fuentes"],
                 "denegados": resumen["denegados"]})
        if resumen["registrados"]:
            self.orquestador.registrar_evento(
                encargo.id, "hallazgo",
                f"Importación WiFi ({fuentes}): "
                f"{resumen['registrados']} hallazgo(s) registrado(s).",
                {"fuentes": resumen["fuentes"],
                 "registrados": resumen["registrados"]})
        return resumen

    # -- W25: pentest continuo y alertas (aislado por empresa) ----------
    def programaciones(self):
        return self.estado.listar_programaciones(self.empresa_activa().id)

    def crear_programacion(self, encargo_id, cadencia, horas, simular):
        from .programacion import proxima_ejecucion
        enc = self.encargo_de_empresa(int(encargo_id))
        horas = int(horas or 24)
        proxima = proxima_ejecucion(cadencia, horas)
        return self.estado.crear_programacion(
            self.empresa_activa().id, enc.id, cadencia, horas, proxima,
            simulacion=bool(simular))

    def _programacion_de_empresa(self, prog_id):
        prog = self.estado.obtener_programacion(int(prog_id))
        if prog.empresa_id != self.empresa_activa().id:
            raise KeyError(prog_id)
        return prog

    def eliminar_programacion(self, prog_id):
        prog = self._programacion_de_empresa(prog_id)
        self.estado.eliminar_programacion(prog.id)

    def alternar_programacion(self, prog_id):
        prog = self._programacion_de_empresa(prog_id)
        return self.estado.actualizar_programacion(
            prog.id, activa=not prog.activa)

    def alertas(self, solo_no_leidas=False):
        return self.estado.listar_alertas(
            self.empresa_activa().id, solo_no_leidas=solo_no_leidas)

    def alertas_no_leidas(self) -> int:
        return self.estado.contar_alertas_no_leidas(self.empresa_activa().id)

    def marcar_alerta(self, alerta_id):
        ids = {a.id for a in self.estado.listar_alertas(
            self.empresa_activa().id)}
        if int(alerta_id) not in ids:
            raise KeyError(alerta_id)
        self.estado.marcar_alerta_leida(int(alerta_id))

    def marcar_alertas_leidas(self):
        self.estado.marcar_alertas_leidas(self.empresa_activa().id)

    def webhook(self) -> str:
        return self.estado.obtener_ajuste(
            self.empresa_activa().id, "webhook_url", "") or ""

    def guardar_webhook(self, url):
        url = (url or "").strip()
        if url and not (url.startswith("http://")
                        or url.startswith("https://")):
            raise ValueError("el webhook debe empezar por http:// o https://")
        self.estado.fijar_ajuste(
            self.empresa_activa().id, "webhook_url", url)

    def reset_seguro(self, *, empresa_id: int | None,
                     confirmacion: str) -> dict:
        """Respaldo verificable primero; solo después borra (W4)."""
        if empresa_id is None:
            if confirmacion.strip() != "RESET":
                raise ValueError("escribe RESET para confirmar")
            ids = [e.id for e in self.encargos_activos()]
            nombre = "global"
        else:
            empresa = self.estado.obtener_empresa(empresa_id)
            if confirmacion.strip() != empresa.nombre:
                raise ValueError(
                    "escribe el nombre exacto de la empresa para confirmar")
            ids = [e.id for e in
                   self.estado.listar_encargos(empresa_id)]
            nombre = empresa.nombre
        en_curso = [i for i in ids if self.corrida_en_curso(i)]
        if en_curso:
            raise ValueError(
                f"hay corridas en curso en encargos {en_curso}; "
                "detenlas antes del reset")
        if self.estado.ruta != ":memory:":
            directorio = Path(self.estado.ruta).resolve().parent / "respaldos"
        else:
            directorio = self.directorio_salida / "respaldos"
        respaldo = self.estado.crear_respaldo(directorio, empresa_id)
        ruta_ev = self.orquestador.ruta_evidencia
        if ruta_ev is not None and Path(ruta_ev).exists():
            copia_ev = Path(respaldo["manifiesto"]).with_suffix(
                ".evidencia.jsonl")
            shutil.copyfile(ruta_ev, copia_ev)
            origen = hashlib.sha256(Path(ruta_ev).read_bytes()).hexdigest()
            copia = hashlib.sha256(copia_ev.read_bytes()).hexdigest()
            if origen != copia:
                raise OSError("copia de evidencia no verificable")
            respaldo["evidencia"] = str(copia_ev)
            respaldo["sha256"][copia_ev.name] = copia
        resultado = (self.estado.reset_global() if empresa_id is None
                     else self.estado.reset_empresa(empresa_id))
        if ruta_ev is not None and Path(ruta_ev).exists() and ids:
            filtrado = filtrar_evidencia(ruta_ev, set(ids))
            self.estado.actualizar_hashes_evidencia(
                filtrado["mapa_hashes"])
            resultado["evidencia_eliminados"] = filtrado["eliminados"]
            resultado["evidencia_conservados"] = filtrado["conservados"]
        with self._lock_corridas:
            for i in ids:
                self._corridas.pop(i, None)
                self._grafo_sincronizado.pop(i, None)
        with self._cache_lock:
            self._cache.clear()
        self.empresa_activa_id = (
            1 if empresa_id is None else empresa_id)
        self.empresa_activa()
        return {**resultado, "nombre": nombre, "respaldo": respaldo}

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
        clave = (hallazgo.titulo, hallazgo.cwe)
        if clave in self._clase_cache:
            return self._clase_cache[clave]
        manifiesto = self.manifiesto()
        clase = None
        if manifiesto is not None:
            clase = clasificar(hallazgo.titulo, manifiesto)
        if not clase:
            clase = clase_defensa(hallazgo.titulo, hallazgo.cwe)
        if len(self._clase_cache) < 5000:
            self._clase_cache[clave] = clase
        return clase

    def _huella(self) -> tuple:
        try:
            huella = self.estado.huella_web()
        except Exception:
            huella = ()
        ruta = self.orquestador.ruta_evidencia
        stat = None
        if ruta:
            try:
                info = Path(ruta).stat()
                stat = (info.st_size, info.st_mtime_ns)
            except OSError:
                stat = None
        corridas = tuple(sorted(
            (k, (v or {}).get("estado"))
            for k, v in self._corridas.items()))
        return (huella, stat, corridas, self.empresa_activa_id)

    def _cacheado(self, clave: str, fabrica):
        clave = f"{clave}:empresa:{self.empresa_activa_id}"
        huella = self._huella()
        with self._cache_lock:
            guardado = self._cache.get(clave)
            if guardado is not None and guardado[0] == huella:
                return copy.deepcopy(guardado[1])
        valor = fabrica()
        with self._cache_lock:
            self._cache[clave] = (huella, copy.deepcopy(valor))
        return valor

    def _enriquecer(self, filas: list[dict], *,
                    con_defensa: bool = True) -> list[dict]:
        """Clase (+defensa solo si se va a mostrar) para filas acotadas."""
        for d in filas:
            h = d["hallazgo"]
            d["clase"] = self.clase_hallazgo(h)
            if con_defensa:
                d["defensa"] = paquete_defensa({
                    "titulo": h.titulo, "severidad": h.severidad,
                    "cwe": h.cwe})
        return filas

    def resumen_encargo(self, encargo_id: int) -> dict:
        encargo = self.encargo_de_empresa(encargo_id)
        uso = self.estado.uso_llm_por_encargo(self.empresa_activa_id).get(encargo_id, {
            "llamadas": 0, "gastado_usd": 0.0})
        tareas = self.estado.listar_tareas(encargo_id)
        completadas = sum(1 for x in tareas if x.estado == "completada")
        conteos = self.estado.conteos_por_encargo(self.empresa_activa_id).get(encargo_id, {})
        severidades = self.estado.severidades_por_encargo(self.empresa_activa_id).get(
            encargo_id, {sev: 0 for sev in SEVERIDADES})
        resumen = {
            "encargo": encargo.nombre, "estado": encargo.estado,
            "detenido": encargo.detenido,
            "objetivos": conteos.get("objetivos", 0),
            "tareas": {e: sum(1 for x in tareas if x.estado == e)
                       for e in ("pendiente", "en_curso", "completada",
                                 "denegada", "fallida")},
            "hallazgos": severidades,
            "eventos": conteos.get("eventos", 0),
            "denegaciones": conteos.get("denegaciones", 0),
        }
        return {
            "id": encargo.id, "nombre": encargo.nombre,
            "estado": encargo.estado, "detenido": encargo.detenido,
            "presupuesto_usd": encargo.presupuesto_usd,
            "gastado_usd": uso["gastado_usd"],
            "llamadas": uso["llamadas"],
            "resumen": resumen,
            "corrida": self._corridas.get(encargo_id),
            "tareas_total": len(tareas),
            "tareas_completadas": completadas,
            "progreso": (completadas / len(tareas)) if tareas else 0.0,
        }

    def resumenes_encargos(self) -> list[dict]:
        """Todos los resúmenes con agregados SQL (sin N+1 por encargo)."""
        encargos = self.encargos_activos()
        usos = self.estado.uso_llm_por_encargo(self.empresa_activa_id)
        conteos = self.estado.conteos_por_encargo(self.empresa_activa_id)
        severidades = self.estado.severidades_por_encargo(self.empresa_activa_id)
        salida = []
        for encargo in encargos:
            uso = usos.get(encargo.id, {"llamadas": 0, "gastado_usd": 0.0})
            c = conteos.get(encargo.id, {})
            tareas = self.estado.listar_tareas(encargo.id)
            completadas = sum(1 for x in tareas
                              if x.estado == "completada")
            salida.append({
                "id": encargo.id, "nombre": encargo.nombre,
                "estado": encargo.estado, "detenido": encargo.detenido,
                "presupuesto_usd": encargo.presupuesto_usd,
                "gastado_usd": uso["gastado_usd"],
                "llamadas": uso["llamadas"],
                "resumen": {
                    "encargo": encargo.nombre, "estado": encargo.estado,
                    "detenido": encargo.detenido,
                    "objetivos": c.get("objetivos", 0),
                    "tareas": {e: sum(1 for x in tareas if x.estado == e)
                               for e in ("pendiente", "en_curso",
                                         "completada", "denegada",
                                         "fallida")},
                    "hallazgos": severidades.get(
                        encargo.id, {sev: 0 for sev in SEVERIDADES}),
                    "eventos": c.get("eventos", 0),
                    "denegaciones": c.get("denegaciones", 0)},
                "corrida": self._corridas.get(encargo.id),
                "tareas_total": len(tareas),
                "tareas_completadas": completadas,
                "progreso": (completadas / len(tareas)) if tareas else 0.0,
            })
        return salida

    def hallazgos_todos(self, limite: int | None = None) -> list[dict]:
        """Hallazgos con JOIN; defensa solo para lo que se devuelve."""
        filas = self.estado.hallazgos_con_encargo(
            limite=limite, empresa_id=self.empresa_activa_id)
        return self._enriquecer(filas)

    def hallazgos_pagina(self, *, limite: int, desplazamiento: int = 0,
                         encargo_id: int | None = None,
                         severidad: str | None = None, texto: str = "",
                         clase: str | None = None,
                         orden: str = "severidad") -> dict:
        """Página filtrada en servidor; defensa solo para la página."""
        if not clase:
            conteo = self.estado.conteos_hallazgos_filtrados(
                encargo_id=encargo_id, severidad=severidad, texto=texto,
                empresa_id=self.empresa_activa_id)
            pagina = self.estado.hallazgos_con_encargo(
                limite=limite, desplazamiento=desplazamiento,
                encargo_id=encargo_id, severidad=severidad, texto=texto,
                empresa_id=self.empresa_activa_id, orden=orden)
            self._enriquecer(pagina)
            return {"filas": pagina, "total": conteo["total"],
                    "por_severidad": conteo["por_severidad"],
                    "por_clase": {}}
        filas = self.estado.hallazgos_con_encargo(
            encargo_id=encargo_id, severidad=severidad, texto=texto,
            empresa_id=self.empresa_activa_id, orden=orden)
        self._enriquecer(filas, con_defensa=False)
        filas = [d for d in filas if d["clase"] == clase]
        total = len(filas)
        pagina = filas[desplazamiento:desplazamiento + limite]
        for d in pagina:
            h = d["hallazgo"]
            d["defensa"] = paquete_defensa({
                "titulo": h.titulo, "severidad": h.severidad,
                "cwe": h.cwe})
        conteo = Counter(d["hallazgo"].severidad for d in filas)
        return {"filas": pagina, "total": total,
                "por_severidad": {sev: conteo.get(sev, 0)
                                  for sev in SEVERIDADES},
                "por_clase": dict(Counter(
                    d["clase"] for d in filas).most_common())}

    def eventos_todos(self, limite: int = 30,
                      encargo_id: int | None = None,
                      tipo: str | None = None) -> list[dict]:
        return self.estado.eventos_recientes(
            limite, encargo_id=encargo_id, tipo=tipo,
            empresa_id=self.empresa_activa_id)

    def eventos_desde(self, encargo_id: int | None, desde: int,
                      limite: int = 100) -> list[dict]:
        """Eventos con id > cursor, en orden, redactados (SSE W1).

        W2.1: consulta por cursor con LIMIT; antes cargaba todos los
        eventos de todos los encargos cada 0,5 s por cliente.
        """
        limite = max(1, min(limite, 500))
        if encargo_id is not None:
            self.encargo_de_empresa(encargo_id)
        eventos = self.estado.eventos_desde_id(
            desde, encargo_id=encargo_id, limite=limite,
            empresa_id=self.empresa_activa_id)
        nombres = {e.id: e.nombre
                   for e in self.encargos_activos()}
        return [_evento_publico(ev, nombres.get(ev.encargo_id, ""))
                for ev in eventos]

    def buscar_global(self, consulta: str, limite: int = 30) -> list[dict]:
        """Índice Ctrl+K acotado en SQL; no sincroniza grafos."""
        q = _redactar(consulta, 120).strip().lower()
        limite = max(1, min(limite, 100))
        resultados = []
        for ruta, clave in _NAV:
            if not q or q in _TEXTOS["es"][clave].lower() or q in ruta:
                resultados.append({"tipo": "seccion",
                                   "titulo": _TEXTOS["es"][clave],
                                   "detalle": ruta, "href": ruta})
        for encargo in self.encargos_activos():
            titulo = f"#{encargo.id} {encargo.nombre}"
            if not q or q in (titulo + " " + encargo.estado).lower():
                resultados.append({
                    "tipo": "encargo", "titulo": titulo,
                    "detalle": encargo.estado,
                    "href": f"/encargo/{encargo.id}"})
        if q:
            for nodo in self.estado.buscar_endpoints(
                    q, limite=12, empresa_id=self.empresa_activa_id):
                resultados.append({
                    "tipo": "endpoint",
                    "titulo": _redactar(nodo["etiqueta"], 160),
                    "detalle": f"#{nodo['encargo_id']}",
                    "href": f"/activos?encargo={nodo['encargo_id']}"})
            filas = self.estado.buscar_hallazgos(
                    q, limite=20, empresa_id=self.empresa_activa_id)
            # La clase también es buscable sin cargar todos los títulos.
            if len(filas) < 20:
                vistos = {d["hallazgo"].id for d in filas}
                for d in self.estado.hallazgos_con_encargo(
                        limite=300, empresa_id=self.empresa_activa_id):
                    if d["hallazgo"].id in vistos:
                        continue
                    if q in self.clase_hallazgo(d["hallazgo"]):
                        filas.append(d)
                    if len(filas) >= 20:
                        break
            for d in self._enriquecer(filas, con_defensa=False):
                h = d["hallazgo"]
                resultados.append({
                    "tipo": "hallazgo",
                    "titulo": _redactar(h.titulo, 200),
                    "detalle": " · ".join(x for x in (
                        h.severidad, h.cwe or "", d["clase"],
                        f"#{d['encargo_id']}") if x),
                    "href": f"/encargo/{d['encargo_id']}#h-{h.id}"})
        return resultados[:limite]

    def trafico_evidencia(self, encargo_id: int,
                          limite: int = 100) -> list[dict]:
        """Tráfico/evidencia acotado y enlazado a hallazgos (W1/W2.1)."""
        self.encargo_de_empresa(encargo_id)
        hallazgos = self.estado.hallazgos_con_encargo(
            encargo_id=encargo_id, limite=limite,
            empresa_id=self.empresa_activa_id)
        por_tarea = {}
        items = []
        for d in hallazgos:
            h = d["hallazgo"]
            if h.tarea_id:
                por_tarea.setdefault(h.tarea_id, h.id)
            if h.evidencia:
                items.append({
                    "tipo": "evidencia", "creado": h.creado,
                    "titulo": _redactar(h.titulo, 200),
                    "detalle": _redactar(h.evidencia, 800),
                    "hash_evidencia": None, "hallazgo_id": h.id,
                    "severidad": h.severidad})
        tipos = ("accion", "corrida", "denegacion", "detectores",
                 "hallazgo", "encargo_completado", "parada_global",
                 "parada_tiempo", "post_explotacion")
        for d in self.estado.eventos_recientes(
                limite, encargo_id=encargo_id, tipos=tipos,
                empresa_id=self.empresa_activa_id):
            evento = d["evento"]
            enlazado = por_tarea.get((evento.datos or {}).get("tarea_id"))
            if enlazado is None:
                for fila in hallazgos:
                    h = fila["hallazgo"]
                    if h.titulo and h.titulo in evento.detalle:
                        enlazado = h.id
                        break
            items.append({
                "tipo": evento.tipo, "creado": evento.creado,
                "titulo": _redactar(evento.detalle, 240),
                "detalle": _redactar(evento.detalle, 800),
                "hash_evidencia": evento.hash_evidencia,
                "hallazgo_id": enlazado, "severidad": None})
        items.sort(key=lambda d: d["creado"], reverse=True)
        return items[:limite]

    def intercambios_http(self, encargo_id: int,
                          limite: int = 100) -> list[dict]:
        """Intercambios HTTP del encargo (W11), ya redactados, para el
        panel. Respeta el aislamiento por empresa."""
        self.encargo_de_empresa(encargo_id)
        filas = self.estado.listar_intercambios(
            encargo_id, limite=limite, empresa_id=self.empresa_activa_id)
        return [{
            "id": x.id, "herramienta": x.herramienta, "metodo": x.metodo,
            "url": x.url, "host": x.host, "puerto": x.puerto,
            "esquema": x.esquema, "estado": x.estado_codigo,
            "req_cabeceras": x.req_cabeceras, "req_cuerpo": x.req_cuerpo,
            "resp_cabeceras": x.resp_cabeceras,
            "resp_cuerpo": x.resp_cuerpo, "duracion_ms": x.duracion_ms,
            "tam_bytes": x.tam_bytes, "simulado": x.simulado,
            "hallazgo_id": x.hallazgo_id, "creado": x.creado}
            for x in filas]

    def intercambio_de_hallazgo(self, hallazgo_id: int) -> dict | None:
        """Primer intercambio HTTP probatorio de un hallazgo, o None."""
        filas = self.estado.listar_intercambios(
            limite=1, hallazgo_id=hallazgo_id,
            empresa_id=self.empresa_activa_id)
        if not filas:
            return None
        x = filas[0]
        return {"id": x.id, "metodo": x.metodo, "url": x.url,
                "estado": x.estado_codigo}

    def grafo_encargo(self, encargo_id: int,
                      sincronizar: bool = True) -> dict:
        """Grafo del encargo; sincroniza solo si cambió su huella.

        Antes cada visita (y cada KPI/búsqueda) reescribía nodos y
        aristas idempotentes de todos los encargos.
        """
        try:
            if sincronizar:
                huella = self.estado.huella_web()
                if self._grafo_sincronizado.get(encargo_id) != huella:
                    resultado = sincronizar_grafo(self.estado, encargo_id)
                    self._grafo_sincronizado[encargo_id] = \
                        self.estado.huella_web()
                    return resultado
            nodos = self.estado.listar_nodos_grafo(encargo_id)
            aristas = self.estado.listar_aristas_grafo(encargo_id)
            etiquetas = {n.id: n.etiqueta for n in nodos}
            return {
                "encargo_id": encargo_id,
                "total_nodos": len(nodos), "total_aristas": len(aristas),
                "nodos": [{"id": n.id, "tipo": n.tipo, "clave": n.clave,
                           "etiqueta": n.etiqueta, "datos": n.datos}
                          for n in nodos],
                "aristas": [{"id": a.id, "origen_id": a.origen_id,
                             "destino_id": a.destino_id,
                             "origen": etiquetas.get(a.origen_id,
                                                     str(a.origen_id)),
                             "destino": etiquetas.get(a.destino_id,
                                                      str(a.destino_id)),
                             "relacion": a.relacion, "datos": a.datos}
                            for a in aristas],
                "resumen": self.estado.nodos_por_tipo(encargo_id)}
        except Exception:
            return {"encargo_id": encargo_id, "total_nodos": 0,
                    "total_aristas": 0, "nodos": [], "aristas": [],
                    "resumen": {}}

    def grafos(self) -> list[dict]:
        """Resumen de grafos por encargo sin renderizar ni sincronizar."""
        conteos = self.estado.conteos_por_encargo(self.empresa_activa_id)
        return [{"encargo_id": e.id,
                 "total_nodos": conteos.get(e.id, {}).get("nodos", 0),
                 "total_aristas": conteos.get(e.id, {}).get("aristas", 0),
                 "nodos": [], "aristas": [], "resumen": {}}
                for e in self.encargos_activos()]

    def kpis(self) -> dict:
        return self._cacheado("kpis", self._kpis_sin_cache)

    def _kpis_sin_cache(self) -> dict:
        encargos = self.encargos_activos()
        conteo = self.estado.conteos_hallazgos(empresa_id=self.empresa_activa_id)
        filas = self.estado.hallazgos_con_encargo(
            empresa_id=self.empresa_activa_id)
        por_clase = Counter(self.clase_hallazgo(d["hallazgo"])
                            for d in filas)
        usos = self.estado.uso_llm_por_encargo(self.empresa_activa_id)
        gasto = sum(u["gastado_usd"] for u in usos.values())
        tope = sum(e.presupuesto_usd or 0 for e in encargos)
        sin_tope = sum(1 for e in encargos
                       if e.presupuesto_usd is None)
        tok_entrada = sum(u["tokens_entrada"] for u in usos.values())
        tok_cache = sum(u["tokens_cache"] for u in usos.values())
        tok_salida = sum(u["tokens_salida"] for u in usos.values())
        llamadas_llm = sum(u["llamadas"] for u in usos.values())
        por_modelo = self.estado.uso_llm_por_nivel(self.empresa_activa_id)
        # Avisos por tope de encargo (80% / 95%), solo con tope fijado.
        alertas_tope = []
        for e in encargos:
            if not e.presupuesto_usd:
                continue
            g = usos.get(e.id, {}).get("gastado_usd", 0.0)
            pct = 100 * g / e.presupuesto_usd if e.presupuesto_usd else 0.0
            if pct >= 80:
                alertas_tope.append({
                    "encargo_id": e.id, "nombre": e.nombre,
                    "pct": round(pct, 1), "gastado_usd": round(g, 6),
                    "tope_usd": round(e.presupuesto_usd, 6),
                    "nivel": "critico" if pct >= 95 else "aviso"})
        activos = sum(
            1 for e in encargos
            if e.estado in ("creado", "en_curso")
            or (self._corridas.get(e.id) or {}).get("estado")
            == "en_curso")
        total = conteo["total"]
        return {
            "encargos_total": len(encargos), "encargos_activos": activos,
            "hallazgos_total": total,
            "por_severidad": conteo["por_severidad"],
            "por_clase": dict(por_clase.most_common()),
            "nodos": self.estado.totales_grafo(self.empresa_activa_id)["nodos"],
            "gasto_usd": round(gasto, 6),
            "tope_usd": round(tope, 6), "sin_tope": sin_tope,
            "costo_por_hallazgo": (gasto / total if total else None),
            "tokens_entrada": tok_entrada, "tokens_cache": tok_cache,
            "tokens_salida": tok_salida,
            "tokens_total": tok_entrada + tok_cache + tok_salida,
            "llamadas_llm": llamadas_llm,
            "por_modelo": por_modelo,
            "alertas_tope": sorted(
                alertas_tope, key=lambda a: a["pct"], reverse=True),
        }

    def benchmark(self) -> dict:
        return self._cacheado("benchmark", self._benchmark_sin_cache)

    def _benchmark_sin_cache(self) -> dict:
        """Línea base ARTEX y última corrida Optimus medible."""
        ultima = None
        manifiesto = self.manifiesto()
        if manifiesto is not None:
            # W4: el JSON global no lleva empresa; la última corrida
            # se deriva solo de encargos de la empresa activa.
            resultado = None
            if resultado is None:
                for ultimo in reversed(self.encargos_activos()):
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
        return self._cacheado("benchmark_por_encargo",
                              self._benchmark_por_encargo_sin_cache)

    def _benchmark_por_encargo_sin_cache(self) -> list[dict]:
        manifiesto = self.manifiesto()
        if manifiesto is None:
            return []
        salida = []
        usos = self.estado.uso_llm_por_encargo(self.empresa_activa_id)
        for encargo in self.encargos_activos():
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
                costo_usd=usos.get(encargo.id, {}).get("gastado_usd", 0.0),
                fuente="estado del encargo")
            puntos = puntuar(resultado, manifiesto)
            puntos["encargo_id"] = encargo.id
            salida.append(puntos)
        return salida

    def evidencia(self) -> dict:
        """Verificación SHA-256 cacheada por stat del archivo."""
        return self._cacheado("evidencia", self._evidencia_sin_cache)

    def _evidencia_sin_cache(self) -> dict:
        ruta = self.orquestador.ruta_evidencia
        if ruta is None or not Path(ruta).exists():
            return {"existe": False, "ok": None, "errores": [],
                    "registros": 0,
                    "ruta": str(ruta) if ruta else ""}
        ok, errores = verificar_evidencia(ruta)
        try:
            ids = {e.id for e in self.encargos_activos()}
            registros = contar_evidencia(ruta, ids)
        except OSError:
            registros = 0
        return {"existe": True, "ok": ok, "errores": errores,
                "registros": registros, "ruta": str(ruta)}

    def modelos(self) -> list[dict]:
        uso = {}
        if hasattr(self.estado, "uso_llm_por_nivel"):
            for fila in self.estado.uso_llm_por_nivel(self.empresa_activa_id):
                uso.setdefault(fila["nivel"], []).append(fila)
        salida = []
        cliente = self.orquestador.cliente_modelo
        for perfil in cliente.perfiles.values():
            filas = uso.get(perfil.nivel, [])
            salida.append({
                "nivel": perfil.nivel, "modelo": perfil.modelo,
                "base_url": perfil.base_url,
                "precio_entrada": perfil.precio_entrada,
                "precio_cache": perfil.precio_cache,
                "precio_salida": perfil.precio_salida,
                "requiere_clave": perfil.requiere_clave,
                "variable_clave": perfil.variable_clave,
                "cadena": cliente.cadena_de(perfil.nivel),
                # Solo si hay clave (memoria o entorno); nunca su valor.
                "clave_presente": cliente.clave_presente(perfil)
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

    # -- perfiles LLM y aprobaciones (Fase W2) ----------------------------

    def guardar_perfil(self, formulario: dict) -> str:
        """Crea/edita un perfil en memoria; la clave nunca se persiste."""
        nivel = (formulario.get("nivel") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", nivel):
            raise ValueError(
                "nivel no válido: letras minúsculas, dígitos, - o _")
        modelo = (formulario.get("modelo") or "").strip()
        if not modelo or len(modelo) > 120 or any(
                c.isspace() for c in modelo):
            raise ValueError("modelo obligatorio, sin espacios")
        base_url = (formulario.get("base_url") or "").strip().rstrip("/")
        url = urlparse(base_url)
        if url.scheme not in ("http", "https") or not url.netloc \
                or url.username or url.password:
            raise ValueError(
                "URL base no válida (sin credenciales en la URL)")
        if url.scheme == "http" and url.hostname not in (
                "127.0.0.1", "localhost", "::1"):
            raise ValueError(
                "URL base http solo en loopback; fuera usa https")
        precios = {}
        for campo in ("precio_entrada", "precio_cache", "precio_salida"):
            try:
                valor = float(formulario.get(campo) or 0)
            except ValueError:
                raise ValueError(f"{campo} debe ser un número") from None
            if not math.isfinite(valor) or valor < 0 or valor > 10000:
                raise ValueError(f"{campo} fuera de rango")
            precios[campo] = valor
        variable = (formulario.get("variable_clave")
                    or "DEEPSEEK_API_KEY").strip().upper()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", variable):
            raise ValueError("variable de entorno no válida")
        requiere = formulario.get("requiere_clave") == "1"
        perfil = PerfilModelo(
            nivel=nivel, modelo=modelo, base_url=base_url,
            precio_entrada=precios["precio_entrada"],
            precio_cache=precios["precio_cache"],
            precio_salida=precios["precio_salida"],
            requiere_clave=requiere, variable_clave=variable)
        clave = (formulario.get("clave") or "").strip()
        # Solo memoria del proceso; no va a SQLite, eventos ni HTML.
        self.orquestador.cliente_modelo.registrar_perfil(
            perfil, clave=clave if requiere else None)
        return nivel

    def guardar_cadena(self, formulario: dict) -> str:
        nivel = (formulario.get("nivel") or "").strip().lower()
        respaldo = [x.strip().lower() for x in
                    (formulario.get("cadena") or "").split(",")]
        self.orquestador.cliente_modelo.fijar_cadena(nivel, respaldo)
        return nivel

    def probar_perfil(self, nivel: str) -> dict:
        """Prueba mínima de conexión; respuesta redactada y acotada."""
        respuesta = self.orquestador.cliente_modelo.completar(
            nivel, [{"role": "user", "content": "Responde solo: ok"}])
        return {"nivel": respuesta.nivel, "modelo": respuesta.modelo,
                "texto": _redactar(respuesta.texto, 200),
                "tokens_entrada": respuesta.tokens_entrada,
                "tokens_salida": respuesta.tokens_salida,
                "costo_usd": round(respuesta.costo_usd, 6)}

    def aprobaciones(self, encargo_id: int | None = None) -> list:
        if encargo_id is not None:
            self.encargo_de_empresa(encargo_id)
        return self.estado.listar_aprobaciones(
            encargo_id, empresa_id=self.empresa_activa_id)

    def aprobaciones_pendientes(self) -> int:
        return len(self.estado.listar_aprobaciones(
            estado="pendiente", empresa_id=self.empresa_activa_id))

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

    @staticmethod
    def _configuracion_formulario(formulario: dict) -> dict:
        def entero(clave, defecto, minimo, maximo):
            try:
                return max(minimo, min(maximo, int(
                    formulario.get(clave) or defecto)))
            except (TypeError, ValueError):
                return defecto
        modo = (formulario.get("modo") or "equilibrado").strip()
        if modo not in ("meta", "cobertura", "equilibrado"):
            modo = "equilibrado"
        intensidad = (formulario.get("intensidad") or "suave").strip()
        if intensidad not in ("suave", "intenso"):
            intensidad = "suave"
        modelo = (formulario.get("modelo") or "eco").strip()
        if modelo not in ("eco", "pro", "local"):
            modelo = "eco"
        cuentas = []
        usuario = (formulario.get("cuenta_usuario") or "").strip()[:120]
        if usuario:
            cuentas.append({
                "usuario": usuario,
                "rol": (formulario.get("cuenta_rol") or "").strip()[:80]})
        return {
            "nombre_encargo": (formulario.get("nombre_encargo") or "").strip()[:160],
            "categoria": (formulario.get("categoria") or "").strip()[:80],
            "objetivo": (formulario.get("objetivo") or "").strip()[:2000],
            "tiempo_limite_min": entero("tiempo_limite_min", 0, 0, 1440),
            "modo": modo,
            "intensidad": intensidad,
            "cobertura_activos": entero("cobertura_activos", 100, 1, 100),
            "concurrencia": entero("concurrencia", 2, 1, 8),
            "iteraciones": entero("iteraciones", 3, 1, 10),
            "modelo": modelo,
            "cuentas_prueba": cuentas,
        }

    def crear_encargo(self, contrato_texto: str,
                      presupuesto: float | None = None,
                      descripcion: str = "",
                      formulario: dict | None = None) -> int:
        """Contrato pegado/subido: inválido no crea nada."""
        try:
            datos = json.loads(contrato_texto)
        except (json.JSONDecodeError, TypeError) as exc:
            raise ContratoInvalido(
                [f"JSON no válido: {exc}"]) from exc
        contrato = validar_contrato(datos)  # lanza ContratoInvalido
        formulario = formulario or {}
        configuracion = self._configuracion_formulario(formulario)
        encargo_id = self.orquestador.crear_encargo(
            contrato, empresa_id=self.empresa_activa().id,
            descripcion=descripcion, configuracion=configuracion,
            nombre=(formulario.get("nombre_encargo") or "").strip()
            or None)
        clave_cuenta = formulario.get("cuenta_clave") or ""
        if clave_cuenta and configuracion["cuentas_prueba"]:
            cuenta = dict(configuracion["cuentas_prueba"][0])
            cuenta["clave"] = clave_cuenta
            self._cuentas_sesion[encargo_id] = [cuenta]
        if presupuesto is not None:
            self.orquestador.fijar_presupuesto(encargo_id, presupuesto)
        return encargo_id

    def plantillas(self) -> list:
        return self.estado.listar_plantillas(self.empresa_activa().id)

    def plantilla(self, plantilla_id: int):
        return self.estado.obtener_plantilla(
            plantilla_id, self.empresa_activa().id)

    def guardar_plantilla(self, formulario: dict):
        try:
            datos = json.loads(formulario.get("contrato", ""))
        except (json.JSONDecodeError, TypeError) as exc:
            raise ContratoInvalido([f"JSON no válido: {exc}"]) from exc
        contrato = validar_contrato(datos)
        presupuesto = (formulario.get("presupuesto") or "").strip()
        return self.estado.guardar_plantilla(
            self.empresa_activa().id,
            formulario.get("plantilla_nombre", ""),
            formulario.get("descripcion", ""),
            contrato.datos_crudos or datos,
            float(presupuesto) if presupuesto else None,
            int(formulario.get("concurrencia") or 2),
            int(formulario.get("iteraciones") or 3),
            (formulario.get("modelo") or "eco").strip(),
            self._configuracion_formulario(formulario))

    def eliminar_plantilla(self, plantilla_id: int) -> None:
        self.estado.eliminar_plantilla(
            plantilla_id, self.empresa_activa().id)

    def plantilla_ejemplo(self, clave: str, lang: str = "es"):
        return plantilla_ejemplo(clave, lang)

    def guardar_plantilla_ejemplo(self, clave: str, lang: str = "es"):
        """Copia el ejemplo a las plantillas de la empresa activa."""
        ejemplo = plantilla_ejemplo(clave, lang)
        validar_contrato(ejemplo.contrato)
        return self.estado.guardar_plantilla(
            self.empresa_activa().id, ejemplo.nombre,
            ejemplo.descripcion, ejemplo.contrato,
            ejemplo.presupuesto_usd, ejemplo.concurrencia,
            ejemplo.iteraciones, ejemplo.modelo, ejemplo.configuracion)

    def lanzar_corrida(self, encargo_id: int, *, simulacion: bool = True,
                       iteraciones: int = 3, concurrencia: int = 2,
                       distribuidor: bool = True) -> dict:
        self.encargo_de_empresa(encargo_id)
        placeholders = placeholders_sin_confirmar(
            self.orquestador.contrato_de(encargo_id))
        if placeholders and not simulacion:
            # Mismo guardarraíl que Corrida, pero síncrono: el panel
            # muestra qué sustituir sin crear una corrida fallida.
            raise ValueError(mensaje_placeholders(placeholders))
        if not simulacion and not self._fabrica_inyectada:
            # W30: con el ejecutor real, una corrida real necesita el
            # sandbox en marcha. Avisa en vez de fallar acción por acción.
            sb = self.sandbox_disponible()
            if not sb["listo"]:
                textos = _TEXTOS.get(_IDIOMA_ACTUAL.get(), _TEXTOS["es"])
                raise ValueError(textos["sandbox_falta"])
        with self._lock_corridas:
            actual = self._corridas.get(encargo_id)
            if actual and actual["estado"] == "en_curso":
                raise ValueError(
                    f"el encargo {encargo_id} ya tiene una corrida "
                    "en curso")
            registro = {
                "estado": "en_curso",
                "modo": "simulacion" if simulacion else "real",
                "placeholders_sin_sustituir": placeholders,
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
                     "informe", "json", "egress")})
            except Exception as exc:  # queda visible en el panel
                registro.update(estado="fallida", error=str(exc))
            finally:
                registro["fin"] = time.time()

        threading.Thread(target=_correr, daemon=True,
                         name=f"optimus-corrida-{encargo_id}").start()
        limite = (self.estado.obtener_encargo(encargo_id)
                  .configuracion or {}).get("tiempo_limite_min") or 0
        if limite:
            def _parar_por_tiempo():
                if self.corrida_en_curso(encargo_id):
                    self.orquestador.parada_global(encargo_id,
                                                   motivo="tiempo")
            temporizador = threading.Timer(limite * 60, _parar_por_tiempo)
            temporizador.daemon = True
            temporizador.start()
        return registro

    def corrida_en_curso(self, encargo_id: int) -> bool:
        corrida = self._corridas.get(encargo_id) or {}
        return corrida.get("estado") == "en_curso"

    def trabajando_ahora(self, encargo_id: int) -> bool:
        """Actividad reciente sin cargar todos los eventos."""
        if self.corrida_en_curso(encargo_id):
            return True
        recientes = self.estado.eventos_recientes(
            1, encargo_id=encargo_id,
            empresa_id=self.empresa_activa_id)
        if not recientes:
            return False
        try:
            ultimo = datetime.fromisoformat(recientes[0]["evento"].creado)
        except (TypeError, ValueError):
            return False
        if ultimo.tzinfo is None:
            ultimo = ultimo.replace(tzinfo=timezone.utc)
        edad = (datetime.now(timezone.utc) - ultimo).total_seconds()
        if edad < _VENTANA_ACTIVIDAD_S:
            return True
        return (edad < _VENTANA_TAREA_S and bool(
            self.estado.listar_tareas(encargo_id, estado="en_curso")))

    def estado_corrida(self, encargo_id: int) -> dict:
        """Estado en vivo de la corrida para el contador del panel.

        Solo lectura: tiempo transcurrido/límite, última actividad y un
        estado real (trabajando / esperando modelo / detenido /
        terminado / inactivo). Sin secretos; respeta el aislamiento por
        empresa (encargo_de_empresa lanza 404 fuera de la empresa).
        """
        encargo = self.encargo_de_empresa(encargo_id)
        config = encargo.configuracion or {}
        limite_min = 0
        try:
            limite_min = int(config.get("tiempo_limite_min") or 0)
        except (TypeError, ValueError):
            limite_min = 0
        with self._lock_corridas:
            registro = dict(self._corridas.get(encargo_id) or {})
        ahora = time.time()
        inicio = registro.get("inicio")
        fin = registro.get("fin")
        en_curso = registro.get("estado") == "en_curso" \
            and not encargo.detenido
        transcurrido = None
        if inicio is not None:
            transcurrido = max(0.0, (fin if (fin and not en_curso)
                                     else ahora) - inicio)
        recientes = self.estado.eventos_recientes(
            1, encargo_id=encargo_id, empresa_id=self.empresa_activa_id)
        ultimo_tipo = None
        edad = None
        if recientes:
            evento = recientes[0]["evento"]
            ultimo_tipo = evento.tipo
            try:
                marca = datetime.fromisoformat(evento.creado)
                if marca.tzinfo is None:
                    marca = marca.replace(tzinfo=timezone.utc)
                edad = max(0.0, (datetime.now(timezone.utc)
                                 - marca).total_seconds())
            except (TypeError, ValueError):
                edad = None
        if encargo.detenido:
            estado = "detenido"
        elif en_curso:
            if ultimo_tipo in ("llamada_modelo", "modelo_degradado") \
                    and (edad is None or edad < 90):
                estado = "esperando_modelo"
            else:
                estado = "trabajando"
        elif registro.get("estado") in ("completada", "fallida"):
            estado = "terminado"
        elif (ultimo_tipo in _ACTIVIDAD_TIPOS and edad is not None
              and edad < _VENTANA_ACTIVIDAD_S):
            # Corrida lanzada fuera del panel (CLI): la delatan acciones
            # recientes, no un evento de creación o de configuración.
            estado = ("esperando_modelo"
                      if ultimo_tipo in ("llamada_modelo",
                                         "modelo_degradado")
                      else "trabajando")
        else:
            estado = "inactivo"
        sin_actividad = bool(
            estado in ("trabajando", "esperando_modelo")
            and edad is not None and edad >= 60)
        return {
            "encargo_id": encargo_id,
            "estado": estado,
            "en_curso": en_curso,
            "modo": registro.get("modo"),
            "ahora_epoch": ahora,
            "inicio_epoch": inicio,
            "fin_epoch": fin if not en_curso else None,
            "transcurrido_s": (round(transcurrido, 1)
                               if transcurrido is not None else None),
            "limite_s": limite_min * 60 if limite_min else None,
            "ultimo_tipo": ultimo_tipo,
            "ultimo_hace_s": round(edad, 1) if edad is not None else None,
            "sin_actividad": sin_actividad,
            "resumen": registro.get("resumen"),
        }

    def aprobar_prueba_hallazgo(self, hallazgo_id: int) -> dict:
        """Aprueba una prueba de un solo uso sobre un hallazgo confirmado
        y lanza su cadena de post-explotación de laboratorio (Fase 13).

        La aprobación se revalida tres veces contra el contrato (al
        solicitar, al resolver y al consumir): objetivo, acción y ritmo
        dentro de alcance; lo prohibido o fuera de contrato nace denegado
        y nunca es aprobable. Todo queda en la cadena de evidencia
        SHA-256. Respeta el aislamiento por empresa (encargo_de_empresa
        lanza 404 fuera de la empresa).
        """
        hallazgo = self.estado.obtener_hallazgo(hallazgo_id)
        encargo = self.encargo_de_empresa(hallazgo.encargo_id)
        base = {"encargo_id": encargo.id, "hallazgo_id": hallazgo_id}
        if hallazgo.estado != "confirmado":
            return {**base, "ok": False, "motivo": "no_confirmado"}
        contrato = self.orquestador.contrato_de(encargo.id)
        # 1) La fase exige ventana vigente, post_explotacion permitida y
        #    exfiltración/destrucción prohibidas: si no, nace denegada.
        try:
            verificar_autorizacion(contrato)
        except ErrorPostExplotacion as exc:
            self.orquestador.registrar_evento(
                encargo.id, "denegacion",
                f"Prueba desde el hallazgo #{hallazgo_id} denegada: {exc}",
                {"hallazgo_id": hallazgo_id, "motivo": str(exc)})
            return {**base, "ok": False, "motivo": "denegada",
                    "detalle": str(exc)}
        # 2) Aprobación de un solo uso; la puerta valida objetivo/acción/
        #    ritmo. Fuera de alcance => estado "denegada".
        aprob = self.orquestador.solicitar_aprobacion(
            encargo.id, (hallazgo.host or "").strip(), "post_explotacion",
            puerto=hallazgo.puerto,
            descripcion=(f"Post-explotación del hallazgo #{hallazgo_id}: "
                         f"{hallazgo.titulo}")[:300])
        if aprob.estado == "denegada":
            return {**base, "ok": False, "motivo": "denegada",
                    "detalle": aprob.motivo, "aprobacion_id": aprob.id}
        # 3) El clic del operador ES la decisión de aprobar (se revalida).
        aprob = self.orquestador.resolver_aprobacion(
            aprob.id, aprobar=True,
            motivo="prueba aprobada desde el hallazgo")
        if aprob.estado != "aprobada":
            return {**base, "ok": False, "motivo": "denegada",
                    "detalle": aprob.motivo, "aprobacion_id": aprob.id}
        self._lanzar_cadena_post(encargo.id, hallazgo, aprob.id)
        return {**base, "ok": True, "aprobacion_id": aprob.id}

    def retest_hallazgo(self, hallazgo_id: int) -> dict:
        """W23: re-prueba la corrección de un hallazgo y, si procede, lo

        cierra como ``corregido`` dejando evidencia del cierre. Pasa por
        la puerta del contrato y respeta el aislamiento por empresa. En
        modo real con sandbox usa una sonda automática; sin sandbox el
        cierre es atestiguado por el operador (queda registrado como tal).
        """
        from .retest import retest_hallazgo as _retest, sonda_sandbox
        hallazgo = self.estado.obtener_hallazgo(hallazgo_id)
        self.encargo_de_empresa(hallazgo.encargo_id)  # 404 fuera de empresa
        ejecutor = getattr(self, "_ejecutor_real", None)
        sonda = None
        if ejecutor is not None:
            sonda = sonda_sandbox(ejecutor, hallazgo.encargo_id)
        # Sin sonda real (p. ej. sin sandbox), el clic del operador
        # atestigua la corrección; queda registrado como atestiguado.
        return _retest(self.estado, self.orquestador, hallazgo_id,
                       sonda=sonda, atestiguado=(sonda is None))

    def _lanzar_cadena_post(self, encargo_id: int, hallazgo,
                            aprobacion_id: int) -> None:
        """Ejecuta la cadena de post-explotación en segundo plano, con el
        contador en vivo. Consume el permiso de un solo uso y, por cada
        paso, deja un evento en la cadena SHA-256; se detiene si el
        operador para el encargo."""
        with self._lock_corridas:
            actual = self._corridas.get(encargo_id)
            if actual and actual.get("estado") == "en_curso":
                registro = None  # no pisar una corrida en curso
            else:
                registro = {
                    "estado": "en_curso", "modo": "post_explotacion",
                    "placeholders_sin_sustituir": [],
                    "inicio": time.time(), "fin": None,
                    "resumen": None, "error": None,
                }
                self._corridas[encargo_id] = registro

        def _correr() -> None:
            try:
                decision = self.orquestador.consumir_aprobacion(
                    aprobacion_id)
                if not decision.permitido:
                    if registro is not None:
                        registro.update(error=decision.motivo)
                    return
                contrato = self.orquestador.contrato_de(encargo_id)
                datos = {"hallazgos": [{
                    "titulo": hallazgo.titulo, "clase": "",
                    "descripcion": hallazgo.descripcion,
                    "evidencia": hallazgo.evidencia,
                    "severidad": hallazgo.severidad,
                    "host": hallazgo.host, "puerto": hallazgo.puerto}]}
                plan = plan_post_explotacion(contrato, datos)
                registrar_plan(self.estado, encargo_id, plan)
                cadenas = plan["cadenas"]
                self.orquestador.registrar_evento(
                    encargo_id, "post_explotacion",
                    f"Cadena de post-explotación del hallazgo "
                    f"«{hallazgo.titulo[:80]}»: {len(cadenas)} cadena(s) "
                    f"demostrada(s) sin daño "
                    f"(sha256={plan['evidencia_sha256'][:16]}…)",
                    {"hallazgo_id": hallazgo.id,
                     "aprobacion_id": aprobacion_id,
                     "cadenas": [c["id"] for c in cadenas],
                     "evidencia_sha256": plan["evidencia_sha256"]})
                total = sum(len(c["pasos"]) for c in cadenas)
                hechos = 0
                for cadena in cadenas:
                    if self.estado.obtener_encargo(encargo_id).detenido:
                        break
                    for paso in cadena["pasos"]:
                        if self.estado.obtener_encargo(
                                encargo_id).detenido:
                            break
                        hechos += 1
                        self.orquestador.registrar_evento(
                            encargo_id, "post_explotacion",
                            f"[{cadena['id']} · {paso['fase']}] "
                            f"{str(paso['accion'])[:200]}",
                            {"hallazgo_id": hallazgo.id,
                             "cadena": cadena["id"], "fase": paso["fase"],
                             "paso": hechos, "pasos_totales": total})
                        if self._post_paso_s:
                            time.sleep(self._post_paso_s)
                if registro is not None:
                    registro.update(resumen={
                        "cadenas": len(cadenas), "pasos": hechos,
                        "evidencia_sha256": plan["evidencia_sha256"]})
            except ErrorPostExplotacion as exc:
                self.orquestador.registrar_evento(
                    encargo_id, "denegacion",
                    f"Post-explotación detenida: {exc}",
                    {"hallazgo_id": hallazgo.id, "motivo": str(exc)})
                if registro is not None:
                    registro.update(error=str(exc))
            except Exception as exc:  # queda visible en el panel
                if registro is not None:
                    registro.update(error=str(exc))
            finally:
                if registro is not None:
                    registro.update(estado="completada", fin=time.time())

        hilo = threading.Thread(
            target=_correr, daemon=True,
            name=f"optimus-post-{encargo_id}")
        hilo.start()
        self._hilo_post = hilo  # las pruebas lo esperan con join()

    def generar_informe(self, encargo_id: int) -> Path:
        self.encargo_de_empresa(encargo_id)
        destino = self.directorio_salida / f"informe-{encargo_id}.md"
        return Reporte(self.orquestador).guardar_informe(
            encargo_id, destino)



# --------------------------------------------------------------------- HTML

def _icono(nombre: str) -> str:
    return (f'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">'
            f'{_ICONOS.get(nombre, "")}</svg>')


def _vacio(texto: str, lang: str = "es", icono: str = "hallazgos") -> str:
    """Estado vacío consistente: icono, título y texto explicativo."""
    t = _TEXTOS[lang]
    return (f'<div class="vacio">{_icono(icono)}'
            f'<strong>{_esc(t["vacio_titulo"])}</strong>'
            f'<p class="suave">{_esc(texto)}</p></div>')


def _json_en_html(datos: object) -> str:
    """JSON seguro dentro de <script type="application/json">."""
    return (json.dumps(datos, ensure_ascii=False, default=str)
            .replace("&", "\\u0026").replace("<", "\\u003c")
            .replace(">", "\\u003e"))


def _entero_consulta(consulta: dict, clave: str, defecto: int,
                     minimo: int, maximo: int) -> int:
    try:
        valor = int((consulta.get(clave) or [defecto])[0])
    except (TypeError, ValueError):
        return defecto
    return max(minimo, min(maximo, valor))


def _ordenar(filas: list, consulta: dict, claves: dict,
             defecto: str) -> tuple[list, str, str]:
    """Ordena por columna permitida (?orden=&direccion=asc|desc)."""
    orden = (consulta.get("orden") or [defecto])[0]
    if orden not in claves:
        orden = defecto
    direccion = (consulta.get("direccion") or ["asc"])[0]
    if direccion not in ("asc", "desc"):
        direccion = "asc"
    return (sorted(filas, key=claves[orden],
                   reverse=direccion == "desc"), orden, direccion)


def _paginar(filas: list, consulta: dict) -> tuple[list, int, int, int]:
    por_pagina = _entero_consulta(consulta, "por_pagina", 25, 5, 200)
    paginas = max(1, math.ceil(len(filas) / por_pagina))
    pagina = min(_entero_consulta(consulta, "pagina", 1, 1, 100000),
                 paginas)
    inicio = (pagina - 1) * por_pagina
    return filas[inicio:inicio + por_pagina], pagina, paginas, por_pagina


def _enlace_orden(ruta: str, consulta: dict, campo: str, etiqueta: str,
                  orden: str, direccion: str, lang: str) -> str:
    t = _TEXTOS[lang]
    nueva = "desc" if orden == campo and direccion == "asc" else "asc"
    flecha = ""
    if orden == campo:
        flecha = " ↑" if direccion == "asc" else " ↓"
    params = {k: v[0] for k, v in consulta.items() if v}
    params.update(orden=campo, direccion=nueva, pagina="1")
    return (f'<a class="orden" href="{ruta}?{_esc(urlencode(params))}" '
            f'title="{_esc(t["ordenar_por"])} {_esc(etiqueta)}">'
            f'{_esc(etiqueta)}{flecha}</a>')


def _paginacion_html(ruta: str, consulta: dict, pagina: int,
                     paginas: int, total: int, por_pagina: int,
                     lang: str) -> str:
    t = _TEXTOS[lang]
    params = {k: v[0] for k, v in consulta.items() if v}

    def enlace(destino: int, etiqueta: str) -> str:
        params["pagina"] = str(destino)
        return (f'<a class="boton secundario" '
                f'href="{ruta}?{_esc(urlencode(params))}">'
                f'{_esc(etiqueta)}</a>')

    anterior = (enlace(pagina - 1, t["tabla_anterior"])
                if pagina > 1 else "")
    siguiente = (enlace(pagina + 1, t["tabla_siguiente"])
                 if pagina < paginas else "")
    opciones = "".join(
        f'<option value="{n}"{" selected" if n == por_pagina else ""}>'
        f'{n}</option>' for n in (10, 25, 50, 100))
    ocultos = "".join(
        f'<input type="hidden" name="{_esc(k)}" value="{_esc(v)}">'
        for k, v in params.items()
        if k not in ("pagina", "por_pagina"))
    return f"""
<div class="paginacion"><span>{total} {_esc(t['tabla_resultados'])} ·
{_esc(t['tabla_pagina_de'].format(p=pagina, n=paginas))}</span>
{anterior}{siguiente}
<form method="get" action="{ruta}">{ocultos}
<label>{_esc(t['tabla_por_pagina'])}
<select name="por_pagina" onchange="this.form.submit()">{opciones}</select>
</label></form></div>"""


def _selector_tema(lang: str) -> str:
    t = _TEXTOS[lang]
    opciones = "".join(
        f'<option value="{tema}">{_esc(t["tema_" + tema])}</option>'
        for tema in _TEMAS)
    return (f'<span class="selector-tema"><select data-tema-selector '
            f'aria-label="{_esc(t["temas"])}" '
            f'title="{_esc(t["temas"])}">{opciones}</select></span>')


def _selector_empresa(app: AplicacionWeb, lang: str) -> str:
    t = _TEXTOS[lang]
    activa = app.empresa_activa()
    opciones = "".join(
        f'<option value="{e.id}"'
        f'{" selected" if e.id == activa.id else ""}>'
        f'{_esc(e.nombre)}</option>'
        for e in app.estado.listar_empresas(incluir_archivadas=False))
    return f"""<form class="selector-empresa" method="post"
 action="/empresas/activar" title="{_esc(t['cambiar_empresa'])}">
<input type="hidden" name="csrf" value="{app.csrf()}">
<span class="empresa-icono">{_icono('empresa')}</span>
<select name="empresa_id" aria-label="{_esc(t['empresa_activa'])}"
 title="{_esc(t['empresa_activa'])}: {_esc(activa.nombre)}"
 onchange="this.form.submit()">{opciones}</select>
<span class="empresa-flecha">{_icono('selector')}</span></form>"""


def _pagina(app: AplicacionWeb, lang: str, titulo: str, cuerpo: str,
            activa: str = "/", subtitulo: str = "",
            scripts: str = "", estilos: str = "") -> bytes:
    t = _TEXTOS[lang]
    encargos = app.encargos_activos()
    total_hallazgos = app.estado.conteos_hallazgos(empresa_id=app.empresa_activa_id)["total"]
    conteos = {"/encargos": len(encargos), "/hallazgos": total_hallazgos,
               "/aprobaciones": app.aprobaciones_pendientes()}
    _no_leidas = app.alertas_no_leidas()
    if _no_leidas:
        conteos["/alertas"] = _no_leidas
    nav = []
    for seccion, items in _NAV_SECCIONES:
        nav.append(f'<div class="seccion">{_esc(t[seccion])}</div>')
        for ruta, clave in items:
            nav.append(
                f'<a href="{ruta}" class="{"activo" if ruta == activa else ""}"'
                f' title="{_esc(t[clave])}"'
                + (' aria-current="page"' if ruta == activa else "")
                + f'>{_icono(clave)}<span>{_esc(t[clave])}</span>'
                + (f'<span class="conteo">{conteos[ruta]}</span>'
                   if ruta in conteos else "")
                + "</a>")
    seccion_activa, clave_activa = "", ""
    for seccion, items in _NAV_SECCIONES:
        for ruta, clave in items:
            if ruta == activa:
                seccion_activa, clave_activa = t[seccion], clave
    descripcion = subtitulo
    if not descripcion and clave_activa and titulo == t[clave_activa]:
        descripcion = t.get("desc_" + clave_activa, "")
    cabecera = (f'<div class="cab-pagina"><div><h1>{_esc(titulo)}</h1>'
                + (f'<p>{_esc(descripcion)}</p>' if descripcion else "")
                + '</div></div>')
    sistema = app.estado_sistema()
    evidencia_ok = sistema["evidencia"]["ok"]
    punto = "punto" if evidencia_ok is not False else "punto malo"
    idiomas = _selector_idioma(lang, activa)
    documento = f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<script>{_JS_TEMA_INICIO}</script>
<title>{_esc(titulo)} · Optimus Prime</title>
<link rel="icon" href="/assets/logo.svg">
<style>{_CSS}{estilos}</style></head><body>
<a class="saltar-contenido" href="#contenido">{_esc(t['ir_contenido'])}</a>
<input type="checkbox" id="menu-movil" aria-hidden="true" tabindex="-1">
<div class="disposicion">
<label class="cubierta" for="menu-movil"></label>
<aside class="lateral" aria-label="{_esc(t['menu'])}">
<div class="marca"><img src="/assets/logo.svg" alt="Optimus Prime">
<div><h1>OPTIMUS PRIME</h1><p>{_esc(t['lema'])}</p></div></div>
<div class="empresa-activa"><span class="empresa-rotulo">{_esc(t['empresa_activa'])}</span>
<strong>{_esc(app.empresa_activa().nombre)}</strong>
{_selector_empresa(app, lang)}</div>
<nav class="menu" aria-label="{_esc(t['menu'])}">{''.join(nav)}</nav>
<div class="pie"><div class="sello">{_icono('candado')}<span>{_esc(t['solo_autorizado'])}</span></div>
<div class="pie-meta"><span class="{punto}"></span><strong>v{_esc(__version__)}</strong>
<span>{_esc(sistema['escucha'])}</span></div></div>
</aside>
<div class="principal">
<header class="barra-superior">
<label class="boton-menu" for="menu-movil" title="{_esc(t['menu'])}">{_icono('menu')}</label>
<button type="button" class="icono-btn boton-lateral" data-lateral
 title="{_esc(t['lateral'])}" aria-label="{_esc(t['lateral'])}">{_icono('panel')}</button>
<span class="separador" aria-hidden="true"></span>
<div class="titulo-pagina"><span class="miga">{_esc(seccion_activa or 'Optimus Prime')}</span>
<span class="miga-sep" aria-hidden="true">/</span><h2>{_esc(titulo)}</h2>
<div class="sub">{_esc(t['actualizado'])}</div></div>
<label class="empresa-chip" for="menu-movil" title="{_esc(t['empresa_activa'])}">{_icono('empresa')}<span>{_esc(app.empresa_activa().nombre)}</span></label>
<div class="barra-acciones">
<form class="buscador" method="get" action="/hallazgos" role="search">
{_icono('buscar')}
<input name="q" type="search" placeholder="{_esc(t['buscar'])}"
 aria-label="{_esc(t['buscar'])}"><kbd>Ctrl K</kbd>
<button type="submit">{_esc(t['buscar_btn'])}</button></form>
<button type="button" class="icono-btn boton-paleta" data-abrir-paleta
 title="{_esc(t['abrir_busqueda'])}" aria-label="{_esc(t['abrir_busqueda'])}">{_icono('buscar')}</button>
<a class="estado-pill" href="/evidencia" title="{_esc(t['estado_sistema'])}"><span class="{punto}"></span>
<span class="texto">{_esc(t['estado_sistema'])}</span></a>
<span class="separador" aria-hidden="true"></span>
{idiomas}
{_selector_tema(lang)}
<button type="button" class="icono-btn" data-tema-alternar
 aria-pressed="false" title="{_esc(t['tema'])}"
 aria-label="{_esc(t['tema'])}"><span class="luna" data-icono-tema="luna">{_icono('luna')}</span><span class="sol" data-icono-tema="sol">{_icono('sol')}</span></button>
<form method="post" action="/salir" class="form-salir">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button type="submit" class="icono-btn" title="{_esc(t['salir'])}"
 aria-label="{_esc(t['salir'])}">{_icono('salir')}</button></form>
</div>
</header>
<main id="contenido">{cabecera}{cuerpo}</main>
<div class="paleta-fondo" id="paleta-fondo" hidden>
<div class="paleta" role="dialog" aria-modal="true" aria-label="{_esc(t['buscar_global'])}">
<input id="paleta-entrada" type="search" placeholder="{_esc(t['buscar_global'])}"
 aria-label="{_esc(t['buscar_global'])}" autocomplete="off">
<div class="resultados" id="paleta-resultados">
<div class="esqueleto" style="margin:1rem" aria-label="{_esc(t['cargando'])}"></div></div>
<div class="ayuda">{_esc(t['buscar_global_ayuda'])}</div></div></div>
<div class="toasts" id="toasts" aria-live="polite"></div>
<footer>Optimus Prime v{_esc(__version__)} · {_esc(t['advertencia'])}</footer>
</div></div>
<script>{_JS_TEMA}</script>
<script>{_JS_W1}</script>
<script>{_JS_W6}</script>
<script>{_JS_CONTADOR}</script>
<script>{_JS_TRAFICO}</script>
<script>{_JS_SANDBOX}</script>
{scripts}
</body></html>"""
    return documento.encode("utf-8")


_CSS_ACCESO = r"""
/* ---- W6: acceso como escena única (arte vectorial propio) ---- */
body.pagina-acceso{--fondo:#05070c;--panel:#0d1119;--panel2:#141a25;--panel3:#1b2230;--borde:rgba(148,163,184,.16);--borde3:rgba(148,163,184,.32);
--texto:#eef2f7;--suave:#a6b0bf;--tenue:#8892a2;--primario:#f3f5f9;--primario-texto:#0a0d14;--foco:#7aa2ff;--rojo:#f87171;--ambar:#fbbf24;
color-scheme:dark;background:#05070c;color:var(--texto)}
.acceso-robot{position:relative;min-height:100dvh;display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,.85fr);align-items:center;
gap:clamp(1rem,4vw,4rem);padding:clamp(1.25rem,4vw,3.5rem) clamp(1.25rem,6vw,6rem);overflow:hidden;isolation:isolate;
background:radial-gradient(ellipse 60% 55% at 30% 52%,rgba(37,99,235,.24),transparent 70%),
radial-gradient(ellipse 40% 35% at 30% 92%,rgba(220,38,38,.18),transparent 70%),
radial-gradient(ellipse 50% 50% at 85% 20%,rgba(56,189,248,.07),transparent 70%),#05070c}
.acceso-robot::before{content:"";position:absolute;inset:0;z-index:-1;pointer-events:none;
background:linear-gradient(rgba(148,163,184,.055) 1px,transparent 1px) 0 0/44px 44px,linear-gradient(90deg,rgba(148,163,184,.055) 1px,transparent 1px) 0 0/44px 44px;
mask-image:radial-gradient(ellipse 75% 70% at 40% 50%,#000 35%,transparent 85%);-webkit-mask-image:radial-gradient(ellipse 75% 70% at 40% 50%,#000 35%,transparent 85%)}
.acceso-robot::after{content:"";position:absolute;left:-10%;right:30%;bottom:-6%;height:38%;z-index:-1;pointer-events:none;
background:linear-gradient(rgba(96,165,250,.2) 1px,transparent 1px) 0 0/100% 28px,linear-gradient(90deg,rgba(96,165,250,.2) 1px,transparent 1px) 0 0/48px 100%;
transform:perspective(520px) rotateX(64deg);transform-origin:top;mask-image:linear-gradient(to bottom,#000,transparent 80%);-webkit-mask-image:linear-gradient(to bottom,#000,transparent 80%)}
.acceso-arte{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1.1rem;min-width:0}
.robot{position:relative;width:min(460px,100%);max-height:78dvh;height:auto;overflow:visible;filter:drop-shadow(0 30px 50px rgba(0,0,0,.6))}
.robot-halo circle{fill:none;stroke:rgba(125,170,255,.2);stroke-width:1}
.robot-halo .halo-guiones{stroke:rgba(125,170,255,.38);stroke-dasharray:2 9;transform-box:fill-box;transform-origin:center;animation:girar-halo 60s linear 2.4s infinite}
.robot-halo .halo-arco{stroke:rgba(248,113,113,.55);stroke-width:2;stroke-dasharray:60 640;stroke-linecap:round;transform-box:fill-box;transform-origin:center;animation:girar-halo 14s linear 2.4s infinite}
@keyframes girar-halo{to{transform:rotate(360deg)}}
.robot-halo{animation:aparecer-suave 1.2s ease-out .1s both}
.robot .pieza{transform-box:fill-box;transform-origin:center;animation:ensamblar .7s cubic-bezier(.2,.85,.25,1.08) both;animation-delay:var(--d)}
.robot .metal{fill:url(#robot-metal);stroke:rgba(15,23,42,.65);stroke-width:1}
.robot .rojo{fill:url(#robot-rojo);stroke:rgba(15,23,42,.7);stroke-width:1}
.robot .rojo2{fill:url(#robot-rojo2);stroke:rgba(15,23,42,.7);stroke-width:1}
.robot .azul{fill:url(#robot-azul);stroke:rgba(15,23,42,.7);stroke-width:1}
.robot .cristal{fill:url(#robot-cristal);stroke:rgba(147,197,253,.55);stroke-width:1}
.robot .oscura{fill:#1a2230;stroke:#0b111c;stroke-width:1}
.robot .linea{fill:none;stroke:rgba(15,23,42,.55);stroke-width:1.4;stroke-linecap:round}
@keyframes ensamblar{from{transform:translate(var(--dx),var(--dy)) rotate(var(--giro)) scale(.6);opacity:0}60%{opacity:1}}
@keyframes aparecer-suave{from{opacity:0}}
.robot-piso{fill:url(#robot-piso);animation:aparecer-suave 1s ease-out both}
.robot-nucleo{transform-box:fill-box;transform-origin:center}
.nucleo-anillo{fill:#0b1220;stroke:#93c5fd;stroke-width:2;animation:aparecer-suave .5s ease-out 1.55s both}
.nucleo-luz{fill:url(#robot-nucleo);transform-box:fill-box;transform-origin:center;animation:encender .8s ease-out 1.7s both,latir-nucleo 3.2s ease-in-out 2.6s infinite;
filter:drop-shadow(0 0 6px #60a5fa) drop-shadow(0 0 16px rgba(96,165,250,.75))}
@keyframes encender{from{opacity:.05;transform:scale(.3)}60%{opacity:1;transform:scale(1.18)}}
@keyframes latir-nucleo{50%{opacity:.78}}
.robot-visor{fill:#67e8f9;filter:drop-shadow(0 0 5px #22d3ee);animation:aparecer-suave .45s steps(3) 1.95s both}
.robot-escaneo{fill:#7dd3fc;opacity:0;filter:drop-shadow(0 0 6px #38bdf8);animation:escanear 1.4s ease-in-out 2.05s 1}
@keyframes escanear{0%{opacity:0;transform:translateY(10px)}15%{opacity:.8}85%{opacity:.8}100%{opacity:0;transform:translateY(325px)}}
.acceso-estado{display:inline-flex;align-items:center;gap:.55rem;margin:0;padding:.35rem .8rem;border:1px solid rgba(148,163,184,.2);border-radius:999px;
background:rgba(10,14,22,.6);color:#cbd5e1;font-size:.75rem;font-family:var(--mono);letter-spacing:.03em;animation:aparecer-suave .5s ease-out 2.3s both}
.acceso-estado i{width:7px;height:7px;border-radius:50%;background:#34d399;box-shadow:0 0 0 3px rgba(52,211,153,.2)}
.acceso-saltar{position:absolute;left:0;bottom:0;height:2rem;font-size:.75rem;font-weight:500;background:rgba(10,14,22,.6);color:#cbd5e1;
border:1px solid rgba(148,163,184,.25);box-shadow:none;border-radius:8px}
.acceso-saltar:hover{background:rgba(30,41,59,.85);color:#fff;opacity:1}
.acceso-lado{display:flex;justify-content:center;min-width:0}
.acceso{position:relative;width:min(420px,100%);padding:2rem 2rem 1.6rem;border-radius:18px;
background:linear-gradient(180deg,rgba(20,26,38,.86),rgba(11,15,23,.9));border:1px solid rgba(148,163,184,.18);
box-shadow:0 40px 80px -30px rgba(0,0,0,.8),0 0 0 1px rgba(255,255,255,.02) inset,0 1px 0 rgba(255,255,255,.06) inset;
backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);animation:entrar-form .5s var(--curva) .15s both}
.acceso::before{content:"";position:absolute;inset:-1px;border-radius:inherit;pointer-events:none;padding:1px;
background:linear-gradient(150deg,rgba(96,165,250,.45),transparent 35%,transparent 70%,rgba(248,113,113,.3));
-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude}
@keyframes entrar-form{from{opacity:.001;transform:translateY(12px)}}
.acceso-marca{display:flex;align-items:center;gap:.75rem}
.acceso-marca img{width:42px;height:42px;border-radius:11px;padding:5px;background:linear-gradient(145deg,#ef4444,#991b1b);
box-shadow:inset 0 1px 0 rgba(255,255,255,.25),0 6px 18px -6px rgba(239,68,68,.6)}
.acceso-marca h1{margin:0;font-size:.875rem;font-weight:750;letter-spacing:.16em}
.acceso-marca p{margin:.1rem 0 0;font-size:.75rem;color:var(--suave)}
.acceso .sello{margin:1.25rem 0 0;display:inline-flex}
.acceso h2{margin:1rem 0 .35rem;font-size:1.45rem;font-weight:680;letter-spacing:-.025em;line-height:1.2}
.acceso .bajada{margin:0 0 1.25rem;color:var(--suave);font-size:.875rem;line-height:1.55}
.acceso form{display:flex;flex-direction:column;gap:.45rem}
.acceso label{font-size:.8125rem;font-weight:600;color:var(--texto)}
.campo-token{position:relative}
.campo-token input{margin:0;height:2.75rem;padding-right:2.9rem;font-family:var(--mono);font-size:.875rem;background:rgba(5,8,14,.7);border-color:rgba(148,163,184,.25)}
.campo-token input:focus{border-color:var(--foco);box-shadow:0 0 0 3px rgba(122,162,255,.25)}
.acceso .ver-token{position:absolute;right:.35rem;top:50%;transform:translateY(-50%);width:2.2rem;height:2.2rem;padding:0;border-radius:8px;
background:transparent;border:0;box-shadow:none;color:var(--suave)}
.acceso .ver-token:hover{background:rgba(148,163,184,.12);color:var(--texto);opacity:1}
.ver-token svg{width:17px;height:17px}
.ver-token[aria-pressed="true"]{color:var(--foco)}
.acceso button[type="submit"]{width:100%;height:2.75rem;margin-top:.55rem;font-size:.9375rem;font-weight:650;border-radius:10px;
background:linear-gradient(180deg,#ffffff,#dfe5ee);color:#0a0d14;box-shadow:0 1px 0 rgba(255,255,255,.4) inset,0 8px 20px -8px rgba(96,165,250,.55)}
.acceso button[type="submit"]:hover{filter:brightness(1.04);opacity:1;box-shadow:0 1px 0 rgba(255,255,255,.4) inset,0 10px 26px -8px rgba(96,165,250,.75)}
.acceso button[type="submit"]:active{transform:translateY(1px)}
.acceso button[type="submit"] svg{width:16px;height:16px;transition:transform .18s var(--curva)}
.acceso button[type="submit"]:hover svg{transform:translateX(3px)}
.acceso .error{margin:0 0 .4rem;background:rgba(248,113,113,.1);border-color:rgba(248,113,113,.35);color:#fecaca}
.acceso .error-ayuda{margin:-.1rem 0 .7rem;font-size:.8125rem;color:var(--suave)}
.acceso input[aria-invalid="true"]{border-color:var(--rojo);box-shadow:0 0 0 3px rgba(248,113,113,.2)}
.acceso-confianza{list-style:none;margin:1.4rem 0 0;padding:1rem 0 0;border-top:1px solid rgba(148,163,184,.14);display:flex;flex-wrap:wrap;gap:.5rem 1rem}
.acceso-confianza li{display:inline-flex;align-items:center;gap:.4rem;font-size:.75rem;color:var(--suave)}
.acceso-confianza svg{width:14px;height:14px;color:#7aa2ff}
.acceso .advertencia{margin:.9rem 0 0;font-size:.75rem;line-height:1.5;color:var(--tenue)}
html.sin-animacion .acceso-robot *,html.sin-animacion .acceso-robot *::before,.con-error .robot *,.con-error .acceso-estado,.con-error .acceso{animation:none!important}
html.sin-animacion .robot-escaneo,.con-error .robot-escaneo{display:none}
@media(max-width:900px){.acceso-robot{grid-template-columns:1fr;align-content:start;gap:.5rem;padding:1.25rem 1rem 2rem}
.acceso-robot::after{right:-10%}
.acceso-arte{padding-bottom:2.6rem}.robot{width:min(250px,64vw)}
.acceso-saltar{left:50%;transform:translateX(-50%)}
.acceso{padding:1.5rem 1.25rem 1.25rem}.acceso h2{font-size:1.25rem}}
@media(max-width:900px) and (max-height:700px){.robot{width:min(190px,52vw)}}
@media(prefers-reduced-motion:reduce){.acceso-saltar{display:none}.robot-escaneo{display:none}
.acceso-robot *,.acceso-robot *::before{animation:none!important}}
"""
_JS_ACCESO_INICIO = (
    "try{if(localStorage.getItem('op-acceso-anim')==='no')"
    "document.documentElement.classList.add('sin-animacion');}catch(e){}")
_JS_ACCESO = (
    "(function(){document.querySelectorAll('select[data-idioma]').forEach("
    "function(s){s.addEventListener('change',function(){s.form.submit();});});"
    "var b=document.querySelector('[data-saltar]');"
    "var d=document.documentElement;"
    "var v=document.querySelector('[data-ver-token]');"
    "var c=document.getElementById('token');"
    "if(v&&c)v.addEventListener('click',function(){"
    "var ver=c.type==='password';c.type=ver?'text':'password';"
    "v.setAttribute('aria-pressed',ver?'true':'false');"
    "v.setAttribute('aria-label',ver?v.dataset.ocultar:v.dataset.mostrar);"
    "v.title=v.getAttribute('aria-label');c.focus();});"
    "var f=document.querySelector('.acceso form');"
    "if(f)f.addEventListener('submit',function(){"
    "var e=f.querySelector('button[type=submit]');"
    "if(e){e.classList.add('cargando');e.setAttribute('aria-busy','true');"
    "var s=e.querySelector('span');if(s)s.textContent=e.dataset.cargando;}});"
    "if(!b)return;"
    "function pintar(){b.textContent=d.classList.contains('sin-animacion')"
    "?b.dataset.textoVer:b.dataset.textoSaltar;}"
    "b.addEventListener('click',function(){"
    "var no=d.classList.toggle('sin-animacion');"
    "try{localStorage.setItem('op-acceso-anim',no?'no':'si');}catch(e){}"
    "pintar();if(c)c.focus();});"
    "pintar();})();")


# Pantalla de acceso (W5): robot mecánico original hecho con SVG/CSS que
# se ensambla pieza a pieza. Solo presentación: el formulario es visible
# y usable desde el primer instante y la animación se puede saltar.
_ROBOT_PIEZAS = (
    # (clase, forma SVG, dx, dy, giro, retardo s): se ensambla de abajo
    # arriba. Arte geométrico original: ningún personaje ni insignia.
    ("pieza oscura", '<polygon points="100,316 148,316 150,330 96,330"/>', -70, 40, -10, .05),
    ("pieza oscura", '<polygon points="152,316 200,316 204,330 150,330"/>', 70, 40, 10, .08),
    ("pieza azul", '<polygon points="110,274 148,274 146,318 112,318"/>', -60, 70, -12, .16),
    ("pieza azul", '<polygon points="152,274 190,274 188,318 154,318"/>', 60, 70, 12, .2),
    ("pieza oscura", '<rect x="113" y="264" width="36" height="13" rx="4"/>', -50, 20, 0, .28),
    ("pieza oscura", '<rect x="151" y="264" width="36" height="13" rx="4"/>', 50, 20, 0, .3),
    ("pieza metal", '<polygon points="116,228 146,228 145,266 119,266"/>', -40, 60, -8, .36),
    ("pieza metal", '<polygon points="154,228 184,228 181,266 155,266"/>', 40, 60, 8, .4),
    ("pieza azul", '<polygon points="106,204 194,204 188,226 162,234 138,234 112,226"/>', 0, 60, 0, .48),
    ("pieza metal", '<polygon points="141,207 159,207 157,226 143,226"/>', 0, 40, 0, .54),
    ("pieza metal", '<polygon points="114,176 186,176 180,206 120,206"/>', 0, 50, 0, .6),
    ("pieza linea", '<path d="M126 186H174M128 195H172"/>', 0, 40, 0, .64),
    ("pieza rojo", '<polygon points="102,90 198,90 210,114 194,178 106,178 90,114"/>', 0, -110, 0, .72),
    ("pieza cristal", '<polygon points="110,98 144,98 144,124 116,128"/>', -30, -80, -10, .84),
    ("pieza cristal", '<polygon points="156,98 190,98 184,128 156,124"/>', 30, -80, 10, .86),
    ("pieza rojo2", '<polygon points="58,98 104,88 114,100 110,134 70,136 54,118"/>', -110, -40, -35, .94),
    ("pieza rojo2", '<polygon points="242,98 196,88 186,100 190,134 230,136 246,118"/>', 110, -40, 35, .98),
    ("pieza metal", '<rect x="72" y="132" width="26" height="42" rx="7"/>', -90, 10, -25, 1.06),
    ("pieza metal", '<rect x="202" y="132" width="26" height="42" rx="7"/>', 90, 10, 25, 1.08),
    ("pieza azul", '<polygon points="66,170 102,170 106,220 70,222"/>', -100, 40, -20, 1.14),
    ("pieza azul", '<polygon points="234,170 198,170 194,220 230,222"/>', 100, 40, 20, 1.16),
    ("pieza oscura", '<rect x="72" y="220" width="30" height="22" rx="7"/>', -90, 70, 0, 1.22),
    ("pieza oscura", '<rect x="198" y="220" width="30" height="22" rx="7"/>', 90, 70, 0, 1.24),
    ("pieza oscura", '<rect x="139" y="78" width="22" height="14" rx="3"/>', 0, -50, 0, 1.3),
    ("pieza azul", '<polygon points="126,32 174,32 183,47 181,70 168,80 132,80 119,70 117,47"/>', 0, -140, 180, 1.38),
    ("pieza metal", '<polygon points="135,58 165,58 161,75 150,80 139,75"/>', 0, -80, 0, 1.48),
    ("pieza metal", '<polygon points="117,46 106,28 111,58 118,66"/>', -60, -60, -40, 1.52),
    ("pieza metal", '<polygon points="183,46 194,28 189,58 182,66"/>', 60, -60, 40, 1.54),
    ("pieza metal", '<polygon points="144,18 156,18 161,34 139,34"/>', 0, -90, 0, 1.6),
)


def _robot_svg() -> str:
    piezas = "".join(
        f'<g class="{clase}" style="--dx:{dx}px;--dy:{dy}px;'
        f'--giro:{giro}deg;--d:{retardo}s">{forma}</g>'
        for clase, forma, dx, dy, giro, retardo in _ROBOT_PIEZAS)
    return (
        '<svg class="robot" viewBox="0 0 300 340" aria-hidden="true" '
        'focusable="false"><defs>'
        '<linearGradient id="robot-rojo" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="#f05252"/><stop offset=".5" stop-color="#c81e1e"/>'
        '<stop offset="1" stop-color="#7f1d1d"/></linearGradient>'
        '<linearGradient id="robot-rojo2" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0" stop-color="#ef4444"/>'
        '<stop offset="1" stop-color="#8b1a1a"/></linearGradient>'
        '<linearGradient id="robot-azul" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="#3b82f6"/><stop offset=".55" stop-color="#1d4ed8"/>'
        '<stop offset="1" stop-color="#172554"/></linearGradient>'
        '<linearGradient id="robot-metal" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0" stop-color="#f8fafc"/><stop offset=".5" stop-color="#a8b3c4"/>'
        '<stop offset="1" stop-color="#5b6678"/></linearGradient>'
        '<linearGradient id="robot-cristal" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0" stop-color="#bfdbfe" stop-opacity=".95"/>'
        '<stop offset=".45" stop-color="#3b82f6" stop-opacity=".8"/>'
        '<stop offset="1" stop-color="#0f172a" stop-opacity=".9"/></linearGradient>'
        '<radialGradient id="robot-nucleo">'
        '<stop offset="0" stop-color="#ffffff"/>'
        '<stop offset=".45" stop-color="#93c5fd"/>'
        '<stop offset="1" stop-color="#2563eb"/></radialGradient>'
        '<radialGradient id="robot-piso">'
        '<stop offset="0" stop-color="#3b82f6" stop-opacity=".45"/>'
        '<stop offset="1" stop-color="#3b82f6" stop-opacity="0"/></radialGradient>'
        '</defs>'
        '<g class="robot-halo"><circle cx="150" cy="168" r="142"/>'
        '<circle class="halo-guiones" cx="150" cy="168" r="128"/>'
        '<circle class="halo-arco" cx="150" cy="168" r="142"/></g>'
        '<ellipse class="robot-piso" cx="150" cy="331" rx="120" ry="10"/>'
        + piezas
        + '<g class="robot-nucleo"><circle class="nucleo-anillo" cx="150" '
        'cy="150" r="19"/><circle class="nucleo-luz" cx="150" cy="150" '
        'r="12"/></g>'
        '<rect class="robot-visor" x="129" y="49" width="42" height="6" rx="3"/>'
        '<rect class="robot-escaneo" x="30" y="0" width="240" height="3" rx="1.5"/>'
        '</svg>')


def _login(app: AplicacionWeb, lang: str, error: str = "") -> bytes:
    t = _TEXTOS[lang]
    error_html = (f'<div class="error" role="alert" id="error-token">'
                  f'{_esc(error)}</div>'
                  f'<p class="error-ayuda">{_esc(t["acceso_error_ayuda"])}</p>'
                  if error else "")
    invalido = (' aria-invalid="true" aria-describedby="error-token"'
                if error else "")
    documento = f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<script>{_JS_TEMA_INICIO}{_JS_ACCESO_INICIO}</script>
<title>{_esc(t['acceso'])} · Optimus Prime</title>
<link rel="icon" href="/assets/logo.svg">
<style>{_CSS}{_CSS_ACCESO}</style></head><body class="pagina-acceso{" con-error" if error else ""}">
<main class="acceso-robot">
{_selector_idioma(lang, "/", "idiomas idiomas-acceso", "sel-idioma-acceso")}
<div class="acceso-arte">
{_robot_svg()}
<p class="acceso-estado" aria-hidden="true"><i></i>{_esc(t['acceso_estado'])}</p>
<button type="button" class="acceso-saltar" data-saltar
 data-texto-saltar="{_esc(t['saltar_animacion'])}"
 data-texto-ver="{_esc(t['ver_animacion'])}">{_esc(t['saltar_animacion'])}</button>
</div>
<div class="acceso-lado"><section class="acceso" aria-labelledby="acceso-titulo">
<div class="acceso-marca"><img src="/assets/logo.svg" alt="">
<div><h1>OPTIMUS PRIME</h1><p>{_esc(t['lema'])}</p></div></div>
<div class="sello">{_esc(t['solo_autorizado'])}</div>
<h2 id="acceso-titulo">{_esc(t['acceso_titular'])}</h2>
<p class="bajada">{_esc(t['acceso_bajada'])}</p>
{error_html}
<form method="post" action="/login">
<label for="token">Token</label>
<div class="campo-token">
<input id="token" name="token" type="password"
 autocomplete="current-password" required autofocus{invalido}
 spellcheck="false" autocapitalize="off">
<button type="button" class="ver-token" data-ver-token aria-pressed="false"
 aria-controls="token" aria-label="{_esc(t['mostrar_token'])}"
 title="{_esc(t['mostrar_token'])}"
 data-mostrar="{_esc(t['mostrar_token'])}"
 data-ocultar="{_esc(t['ocultar_token'])}">{_icono('ojo')}</button></div>
<p class="suave" style="margin:.1rem 0 0;font-size:.8125rem">{_esc(t['token_ayuda'])}</p>
<button type="submit" data-cargando="{_esc(t['acceso_entrando'])}"><span>{_esc(t['entrar'])}</span>{_icono('flecha')}</button>
</form>
<ul class="acceso-confianza">
<li>{_icono('candado')}{_esc(t['acceso_local'])}</li>
<li>{_icono('evidencia')}{_esc(t['acceso_cookie'])}</li>
<li>{_icono('cadena')}{_esc(t['acceso_evidencia'])}</li></ul>
<p class="advertencia">{_esc(t['advertencia'])}</p>
</section></div></main>
<script>{_JS_ACCESO}</script></body></html>"""
    return documento.encode("utf-8")


def _error_csrf(lang: str, volver: str = "/ajustes") -> bytes:
    """403 amable: el CSRF sigue exigido, pero sin texto pelado."""
    t = _TEXTOS[lang]
    documento = f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<script>{_JS_TEMA_INICIO}</script>
<title>{_esc(t['csrf_titulo'])} · Optimus Prime</title>
<link rel="icon" href="/assets/logo.svg">
<style>{_CSS}</style></head><body>
<div class="acceso-envoltura"><section class="acceso">
<img src="/assets/logo.svg" alt="Optimus Prime">
<h1>OPTIMUS PRIME</h1>
<h2>{_esc(t['csrf_titulo'])}</h2>
<div class="error">CSRF</div>
<p class="suave">{_esc(t['csrf_ayuda'])}</p>
<p><a class="boton" href="{_esc(volver)}">{_esc(t['csrf_volver'])}</a></p>
<p><a class="boton secundario" href="/">{_esc(t['csrf_inicio'])}</a></p>
<p class="tenue" style="font-size:.78rem">{_esc(t['advertencia'])}</p>
</section></div></body></html>"""
    return documento.encode("utf-8")


# ------------------------------------------------------- gráficas SVG propias

def _barra(indice: float | None, clase: str = "") -> str:
    ancho = 0 if indice is None else max(0.0, min(100.0, indice))
    return (f'<div class="barra {clase}">'
            f'<i style="width:{ancho:.1f}%"></i></div>')


def _sparkline(valores: list, color: str = "#3b82f6") -> str:
    """Mini tendencia SVG (línea + área), sin librerías."""
    serie = [float(v or 0) for v in valores][-24:]
    if not serie:
        serie = [0.0]
    if len(serie) == 1:
        serie = serie * 2
    ancho, alto, margen = 110, 34, 3
    minimo, maximo = min(serie), max(serie)
    rango = maximo - minimo
    puntos = []
    for i, valor in enumerate(serie):
        x = i * ancho / (len(serie) - 1)
        y = (alto / 2 if not rango else
             alto - margen - (valor - minimo) / rango * (alto - 2 * margen))
        puntos.append((x, y))
    linea = " ".join(f"{x:.1f},{y:.1f}" for x, y in puntos)
    area = (f"M0,{alto} L" + " L".join(f"{x:.1f},{y:.1f}" for x, y in puntos)
            + f" L{ancho},{alto} Z")
    ux, uy = puntos[-1]
    return (f'<svg class="sparkline" viewBox="0 0 {ancho} {alto}" '
            f'preserveAspectRatio="none" aria-hidden="true">'
            f'<path d="{area}" fill="{_esc(color)}" fill-opacity=".12"/>'
            f'<polyline points="{linea}" fill="none" stroke="{_esc(color)}" '
            f'stroke-width="1.8" stroke-linejoin="round" '
            f'stroke-linecap="round" vector-effect="non-scaling-stroke"/>'
            f'<circle cx="{ux:.1f}" cy="{uy:.1f}" r="2.4" '
            f'fill="{_esc(color)}"/></svg>')


def _grafico_barras(datos: list[tuple[str, float, str]]) -> str:
    """Barras horizontales SVG propias, sin librerías."""
    if not datos or all(valor == 0 for _, valor, _ in datos):
        return '<p class="suave">—</p>'
    maximo = max(valor for _, valor, _ in datos) or 1
    alto_fila = 32
    alto = alto_fila * len(datos) + 4
    filas = []
    for i, (etiqueta, valor, color) in enumerate(datos):
        y = 4 + i * alto_fila
        ancho = 190 * (valor / maximo)
        filas.append(
            f'<g><title>{_esc(etiqueta)}: {valor:g}</title>'
            f'<text x="0" y="{y + 16}"><title>{_esc(etiqueta)}</title>'
            f'{_esc(etiqueta[:20] + ("…" if len(etiqueta) > 20 else ""))}</text>'
            f'<rect x="135" y="{y + 6}" width="190" height="11" rx="5.5" '
            f'fill="rgba(148,163,184,.08)"/>'
            f'<rect class="col" x="135" y="{y + 6}" width="{max(ancho, 3):.1f}" '
            f'height="11" rx="5.5" fill="{_esc(color)}"/>'
            f'<text class="valor" x="336" y="{y + 16}">{valor:g}</text></g>')
    return (f'<svg class="grafico" viewBox="0 0 370 {alto}" '
            f'role="img">{"".join(filas)}</svg>')


def _grafico_columnas(datos: list[tuple[str, float]],
                      color: str = "#3b82f6") -> str:
    """Columnas verticales SVG con rejilla, sin librerías."""
    if not datos:
        return '<p class="suave">—</p>'
    ancho, alto, base, arriba, izquierda = 560, 190, 160, 12, 30
    bruto = max(v for _, v in datos) or 1
    potencia = 10 ** math.floor(math.log10(bruto)) if bruto >= 10 else 1
    maximo = next(n * potencia for n in (1, 2, 2.5, 5, 10)
                  if n * potencia >= bruto)
    paso = (ancho - izquierda) / len(datos)
    ancho_col = paso * 0.58
    id_grad = "gc" + "".join(c for c in color if c.isalnum())
    piezas = [
        f'<defs><linearGradient id="{id_grad}" x1="0" y1="0" x2="0" y2="1">'
        f'<stop offset="0" stop-color="{_esc(color)}"/>'
        f'<stop offset="1" stop-color="{_esc(color)}" stop-opacity=".35"/>'
        f'</linearGradient></defs>']
    for fraccion in (0, .5, 1):
        y = base - (base - arriba) * fraccion
        piezas.append(
            f'<line class="eje" x1="{izquierda}" y1="{y:.1f}" x2="{ancho}" '
            f'y2="{y:.1f}"/><text x="{izquierda - 6}" y="{y + 4:.1f}" '
            f'text-anchor="end">{maximo * fraccion:,.0f}</text>')
    salto = max(1, round(len(datos) / 7))
    for i, (etiqueta, valor) in enumerate(datos):
        x = izquierda + i * paso + (paso - ancho_col) / 2
        h = (base - arriba) * (valor / maximo)
        piezas.append(
            f'<g><title>{_esc(etiqueta)}: {valor:g}</title>'
            f'<rect class="col" x="{x:.1f}" y="{base - max(h, 2):.1f}" '
            f'width="{ancho_col:.1f}" height="{max(h, 2):.1f}" rx="4" '
            f'fill="url(#{id_grad})"/></g>')
        if i % salto == 0 or i == len(datos) - 1:
            piezas.append(
                f'<text x="{x + ancho_col / 2:.1f}" y="{base + 20}" '
                f'text-anchor="middle">{_esc(etiqueta)}</text>')
    return (f'<svg class="grafico" viewBox="0 0 {ancho} {alto}" '
            f'role="img">{"".join(piezas)}</svg>')


def _grafico_donut(datos: list[tuple[str, float, str]], centro: str,
                   sub: str = "") -> str:
    """Donut SVG con leyenda, sin librerías."""
    total = sum(v for _, v, _ in datos)
    radio = 52
    circ = 2 * math.pi * radio
    piezas = [f'<circle cx="70" cy="70" r="{radio}" fill="none" '
              f'stroke="rgba(148,163,184,.1)" stroke-width="16"/>']
    acumulado = 0.0
    if total:
        for etiqueta, valor, color in datos:
            if not valor:
                continue
            largo = circ * valor / total
            visible = max(largo - (2 if largo > 6 else 0), 0.5)
            piezas.append(
                f'<circle cx="70" cy="70" r="{radio}" fill="none" '
                f'stroke="{_esc(color)}" stroke-width="16" '
                f'stroke-dasharray="{visible:.2f} {circ - visible:.2f}" '
                f'stroke-dashoffset="{-acumulado:.2f}" '
                f'transform="rotate(-90 70 70)"><title>{_esc(etiqueta)}: '
                f'{valor:g}</title></circle>')
            acumulado += largo
    piezas.append(
        f'<text class="donut-centro" x="70" y="74" text-anchor="middle">'
        f'{_esc(centro)}</text>'
        f'<text class="donut-sub" x="70" y="92" text-anchor="middle">'
        f'{_esc(sub)}</text>')
    leyenda = "".join(
        f'<li><i style="background:{_esc(color)}"></i>{_esc(etiqueta)}'
        f'<b>{valor:g}</b><span class="tenue">'
        f'{(100 * valor / total if total else 0):.0f}%</span></li>'
        for etiqueta, valor, color in datos)
    return (f'<div class="donut-envoltura"><svg class="grafico" '
            f'viewBox="0 0 140 140" role="img">{"".join(piezas)}</svg>'
            f'<ul class="leyenda">{leyenda}</ul></div>')


def _medidor(valor: float | None, color: str = "#3b82f6") -> str:
    """Anillo de 0 a 100 con el valor al centro."""
    radio = 46
    circ = 2 * math.pi * radio
    fraccion = 0 if valor is None else max(0.0, min(100.0, valor)) / 100
    texto = "—" if valor is None else f"{valor:.1f}"
    return (f'<svg class="grafico" viewBox="0 0 120 120" role="img" '
            f'style="width:120px;flex:none">'
            f'<circle cx="60" cy="60" r="{radio}" fill="none" '
            f'stroke="rgba(148,163,184,.1)" stroke-width="10"/>'
            f'<circle cx="60" cy="60" r="{radio}" fill="none" '
            f'stroke="{_esc(color)}" stroke-width="10" stroke-linecap="round" '
            f'stroke-dasharray="{circ * fraccion:.2f} {circ:.2f}" '
            f'transform="rotate(-90 60 60)"/>'
            f'<text class="donut-centro" x="60" y="66" '
            f'text-anchor="middle">{texto}</text>'
            f'<text class="donut-sub" x="60" y="84" '
            f'text-anchor="middle">/ 100</text></svg>')


# ------------------------------------------------------------ componentes

def _insignia_sev(severidad: str) -> str:
    return (f'<span class="insignia sev-{_esc(severidad)}">'
            f'{_esc(_sev(severidad))}</span>')


def _insignia_estado(estado: str) -> str:
    valor = (estado or "").lower()
    if valor in ("completada", "completado", "confirmado", "ok",
                 "terminado", "cerrado"):
        clase = "est-ok"
    elif valor in ("en_curso", "creado", "pendiente", "activo"):
        clase = "est-curso"
    elif valor in ("fallida", "fallido", "detenido", "denegada",
                   "cancelada", "error"):
        clase = "est-mal"
    else:
        clase = "est-neutro"
    return f'<span class="insignia {clase}">{_esc(estado)}</span>'


def _chips_severidad(conteo: dict) -> str:
    return " ".join(
        f'<span class="insignia sev-{s}">{_esc(_sev(s))} {conteo.get(s, 0)}</span>'
        for s in SEVERIDADES if conteo.get(s))


def _mensajes(mensaje: str, error: str) -> str:
    return ((f'<div class="ok" data-toast="ok">{_esc(mensaje)}</div>'
             if mensaje else "")
            + (f'<div class="error" data-toast="error">{_esc(error)}</div>'
               if error else ""))


def _kpi(etiqueta: str, numero: str, detalle: str = "",
         icono: str = "resumen", color: str = "",
         spark: str = "", extra: str = "") -> str:
    return (f'<div class="kpi {color}"><div class="kpi-cab">'
            f'<span class="kpi-icono">{_icono(icono)}</span>'
            f'<span class="etiqueta">{_esc(etiqueta)}</span></div>'
            f'<div class="numero">{numero}</div>{extra}'
            f'<div class="kpi-pie"><div class="detalle">{detalle}</div>'
            f'{spark}</div></div>')


_COLORES_SPARK = {"": "#3b82f6", "verde": "#10b981", "violeta": "#8b5cf6",
                  "ambar": "#f59e0b", "cian": "#22d3ee", "rojo": "#ef4444"}
_TIPOS_FEED = {"denegacion", "hallazgo", "corrida", "accion",
               "parada_global", "parada_tiempo", "post_explotacion",
               "aprobacion_aprobada", "aprobacion_consumida"}


def _item_feed(dato: dict, largo: int = 180, completo: bool = False) -> str:
    evento = dato["evento"]
    clase = evento.tipo if evento.tipo in _TIPOS_FEED else ""
    detalle = evento.detalle if completo else evento.detalle[:largo]
    hash_html = (f'<br><code>{_esc(evento.hash_evidencia[:24])}…</code>'
                 if completo and evento.hash_evidencia else "")
    return (f'<li class="{clase}">'
            f'<span class="cuando">{_esc(evento.creado[:16].replace("T", " "))}</span>'
            f'<span><span class="tipo">{_esc(evento.tipo)}</span> · '
            f'<a href="/encargo/{dato["encargo_id"]}">#{dato["encargo_id"]}'
            f'{" " + _esc(dato["encargo_nombre"]) if completo else ""}</a> '
            f'{"<br>" if completo else ""}{_esc(detalle)}{hash_html}</span></li>')


def _feed_vivo(app: AplicacionWeb, lang: str, eventos: list[dict],
               maximo: int = 14, completo: bool = False) -> str:
    t = _TEXTOS[lang]
    ultimo = max((d["evento"].id for d in eventos), default=0)
    items = "".join(_item_feed(d, completo=completo) for d in eventos) or (
        f'<li class="suave vacio">{_esc(t["sin_eventos"])}</li>')
    return (f'<ul class="feed" id="feed-vivo" data-ultimo="{ultimo}" '
            f'data-max="{maximo}" data-completo="{1 if completo else 0}" '
            f'data-pausa="{_esc(t["pausado"])}" '
            f'data-vivo="{_esc(t["en_vivo"])}">{items}</ul>')


def _indicador_vivo(lang: str) -> str:
    return (f'<span class="vivo derecha" id="vivo-ind"><i></i>'
            f'<span>{_esc(_TEXTOS[lang]["en_vivo"])}</span></span>')


def _actividad_por_dia(app: AplicacionWeb, dias: int = 14) -> list:
    """Últimos días UTC agregados en SQL; etiqueta dd/mm, título ISO."""
    hoy = datetime.now(timezone.utc).date()
    conteo = dict(app.estado.actividad_por_dia(dias, empresa_id=app.empresa_activa_id))
    salida = []
    for i in range(dias - 1, -1, -1):
        dia = hoy - timedelta(days=i)
        salida.append((dia.strftime("%d/%m"),
                       conteo.get(dia.isoformat(), 0)))
    return salida


def _tarjeta_sistema(app: AplicacionWeb, lang: str) -> str:
    t = _TEXTOS[lang]
    sistema = app.estado_sistema()
    evidencia = sistema["evidencia"]
    if not evidencia["existe"]:
        evidencia_html = (f'<span class="insignia est-neutro">'
                          f'{_esc(t["evidencia_ausente"])}</span>')
    elif evidencia["ok"]:
        evidencia_html = (
            f'<span class="insignia est-ok">{_esc(t["evidencia_ok"])}</span> '
            f'<span class="suave">{evidencia["registros"]} '
            f'{_esc(t["registros"])}</span>')
    else:
        evidencia_html = (
            f'<span class="insignia est-mal">{_esc(t["evidencia_mala"])}'
            f'</span> {_esc("; ".join(evidencia["errores"]))}')
    clave = (f'<span class="insignia est-ok">{_esc(t["presente"])}</span>'
             if sistema["clave_presente"] else
             f'<span class="insignia est-neutro">{_esc(t["ausente"])}</span>')
    modelos = "".join(
        f'<span class="chip">{_esc(m["nivel"])}: {_esc(m["modelo"])}</span>'
        for m in app.modelos())
    return f"""
<section class="tarjeta"><div class="cab"><h3>{_esc(t['estado_sistema'])}</h3>
<a href="/ajustes">{_esc(t['ajustes'])}</a></div>
<div class="tabla-envoltura"><table class="tabla-kv">
<tr><td>{_esc(t['sandbox'])}</td><td><code>{_esc(sistema['sandbox'])}</code></td></tr>
<tr><td>{_esc(t['egress'])}</td><td>{_esc(t['egress_nota'])}</td></tr>
<tr><td>{_esc(t['clave_modelo'])}</td><td>{clave}</td></tr>
<tr><td>{_esc(t['evidencia'])}</td><td>{evidencia_html}</td></tr>
<tr><td>{_esc(t['escucha'])}</td><td><code>{_esc(sistema['escucha'])}</code></td></tr>
<tr><td>{_esc(t['modelos'])}</td><td>{modelos}</td></tr>
</table></div></section>"""


def _tarjeta_benchmark(app: AplicacionWeb, lang: str) -> str:
    t = _TEXTOS[lang]
    bench = app.benchmark()
    base = bench["linea_base"]
    ultima = bench["ultima"]
    if ultima and ultima.get("indice") is not None:
        ultima_html = f"""
<div class="donut-envoltura">{_medidor(ultima['indice'], '#10b981')}
<div><div class="suave">{_esc(ultima['nombre'])}</div>
<div class="metrica-fila"><span>{_esc(t['hallazgos'])}</span>
<strong>{ultima['total']}</strong></div>
<div class="metrica-fila"><span>{_esc(t['gastado'])}</span>
<strong>US${(ultima['costo_usd'] or 0):.4f}</strong></div></div></div>"""
    else:
        ultima_html = (f'<div class="donut-envoltura">{_medidor(None)}'
                       f'<p class="suave">{_esc(t["sin_datos"])}</p></div>')
    return f"""
<section class="tarjeta"><div class="cab">
<h3>{_esc(t['benchmark_honesto'])}</h3>
<a href="/benchmark">{_esc(t['ver_todo'])}</a></div>
<div class="comparativa">
<div class="bloque"><h4>{_esc(t['linea_base'])}</h4>
<div class="donut-envoltura">{_medidor(base['indice'], '#3b82f6')}
<div><div class="suave">{_esc(base['nombre'])}</div>
<div class="metrica-fila"><span>{_esc(t['hallazgos'])}</span>
<strong>{base['hallazgos']}</strong></div>
<div class="metrica-fila"><span>{_esc(t['gastado'])}</span>
<strong>~US${base['costo_usd']:.2f}</strong></div></div></div></div>
<div class="bloque"><h4>{_esc(t['ultima_corrida'])}</h4>{ultima_html}</div>
</div></section>"""


def _barra_severidad(por_severidad: dict, lang: str) -> str:
    """Barra segmentada por severidad (mejor que un donut con valores
    parecidos): segmentos proporcionales con hueco de 2px, leyenda con
    texto y conteo, y título por segmento como capa de hover."""
    total = sum(por_severidad.get(s, 0) for s in SEVERIDADES)
    if not total:
        return (f'<div class="segmentos vacia" aria-hidden="true"></div>')
    segmentos, leyenda = [], []
    for sev in SEVERIDADES:
        n = por_severidad.get(sev, 0)
        pct = 100 * n / total
        if n:
            segmentos.append(
                f'<i class="sev-{sev}" style="flex:{n} 1 0"'
                f' title="{_esc(_sev(sev))}: {n} ({pct:.0f}%)"></i>')
        leyenda.append(
            f'<li class="sev-{sev}"><i></i><span>{_esc(_sev(sev))}</span>'
            f'<b>{n}</b><em>{pct:.0f}%</em></li>')
    return (f'<div class="segmentos" role="img" aria-label="'
            + _esc(", ".join(f"{_sev(s)} {por_severidad.get(s, 0)}"
                             for s in SEVERIDADES))
            + f'">{"".join(segmentos)}</div>'
            f'<ul class="segmentos-leyenda">{"".join(leyenda)}</ul>')


def _postura(app: AplicacionWeb, lang: str, kpis: dict) -> str:
    """Bloque ejecutivo del Resumen: riesgo, cobertura y próximos pasos.
    Todo sale del estado real de la empresa activa; nada se inventa."""
    t = _TEXTOS[lang]
    sev = kpis["por_severidad"]
    if sev.get("critica"):
        nivel = "critico"
    elif sev.get("alta"):
        nivel = "alto"
    elif sev.get("media"):
        nivel = "moderado"
    elif kpis["hallazgos_total"]:
        nivel = "bajo"
    else:
        nivel = "sin"
    icono_nivel = {"critico": "alerta", "alto": "alerta",
                   "moderado": "info", "bajo": "check",
                   "sin": "check"}[nivel]
    resumenes = app.resumenes_encargos()
    hechas = sum(d["tareas_completadas"] for d in resumenes)
    totales = sum(d["tareas_total"] for d in resumenes)
    cobertura = round(100 * hechas / totales) if totales else None
    pendientes = app.aprobaciones_pendientes()
    evidencia = app.estado_sistema()["evidencia"]
    pasos = []
    if pendientes:
        pasos.append(("/aprobaciones", "aprobaciones", "alta",
                      t["paso_aprobaciones"].format(n=pendientes)))
    if sev.get("critica"):
        pasos.append(("/hallazgos?severidad=critica", "hallazgos", "critica",
                      t["paso_criticos"].format(n=sev["critica"])))
    if sev.get("alta"):
        pasos.append(("/hallazgos?severidad=alta", "hallazgos", "alta",
                      t["paso_altos"].format(n=sev["alta"])))
    if evidencia["existe"] and evidencia["ok"] is False:
        pasos.append(("/evidencia", "evidencia", "critica",
                      t["paso_evidencia"]))
    if kpis["sin_tope"]:
        pasos.append(("/encargos", "dinero", "media",
                      t["paso_tope"].format(n=kpis["sin_tope"])))
    if not kpis["encargos_total"]:
        pasos.append(("/encargos#nuevo", "encargos", "baja",
                      t["paso_nuevo"]))
    pasos_html = "".join(
        f'<li><a href="{_esc(ruta)}" class="paso sev-{sev_paso}">'
        f'<span class="paso-icono">{_icono(icono)}</span>'
        f'<span>{_esc(texto)}</span>{_icono("flecha")}</a></li>'
        for ruta, icono, sev_paso, texto in pasos[:5]) or (
        f'<li class="paso-listo">{_icono("check")}'
        f'<span>{_esc(t["paso_listo"])}</span></li>')
    cobertura_html = (
        f'<div class="postura-dato"><span class="rotulo">{_esc(t["cobertura_tareas"])}</span>'
        f'<strong>{cobertura}%</strong><span class="suave">{hechas}/{totales} '
        f'{_esc(t["cobertura_desc"])}</span>{_barra(cobertura)}</div>'
        if cobertura is not None else
        f'<div class="postura-dato"><span class="rotulo">{_esc(t["cobertura_tareas"])}</span>'
        f'<strong>—</strong><span class="suave">{_esc(t["sin_datos"])}</span></div>')
    return f"""
<section class="postura nivel-{nivel}" aria-labelledby="postura-titulo">
<div class="postura-principal">
<div class="postura-cab"><span class="rotulo" id="postura-titulo">{_esc(t['postura_riesgo'])}</span>
<span class="nivel-insignia">{_icono(icono_nivel)}{_esc(t['riesgo_' + nivel])}</span></div>
<p class="postura-desc">{_esc(t['riesgo_desc_' + nivel])}</p>
<div class="postura-sev"><span class="rotulo">{_esc(t['distribucion_sev'])}
<b>{kpis['hallazgos_total']}</b></span>{_barra_severidad(sev, lang)}</div>
{cobertura_html}
</div>
<div class="postura-pasos"><span class="rotulo">{_esc(t['proximos_pasos'])}</span>
<ul>{pasos_html}</ul></div>
</section>"""


# ----------------------------------------------------------------- páginas

def _tokens_resumen(app: "AplicacionWeb", lang: str, kpis: dict,
                    encargos: list) -> str:
    """Tarjeta de tokens usados en Resumen: totales, costo estimado,
    desglose por modelo (eco/pro/local), por encargo con barra de tope
    y avisos al 80%/95%. Solo datos reales del estado; se actualiza en
    vivo por /api/estado (ver _JS_TOKENS). Nunca muestra claves."""
    t = _TEXTOS[lang]
    tot = kpis["tokens_total"]
    entrada = kpis["tokens_entrada"]
    cache = kpis["tokens_cache"]
    salida = kpis["tokens_salida"]
    costo = kpis["gasto_usd"]
    llamadas = kpis["llamadas_llm"]
    # Donut entrada/caché/salida (reaprovecha el componente existente).
    donut = _grafico_donut(
        [(t["entrada"], entrada, "#3b82f6"),
         (t["cache"], cache, "#22d3ee"),
         (t["salida"], salida, "#10b981")],
        f"{tot:,}", t["tok_total"])
    # Desglose por modelo.
    filas_mod = []
    for m in kpis["por_modelo"]:
        nivel = m["nivel"] if m["nivel"] in ("eco", "pro", "local") else "eco"
        sub = (m["tokens_entrada"] + m["tokens_cache"] + m["tokens_salida"])
        filas_mod.append(
            f'<tr><td><span class="chip-modelo m-{nivel}">{_esc(nivel)}</span>'
            f'<span class="tok-mod-nombre">{_esc(m["modelo"])}</span></td>'
            f'<td class="num">{m["llamadas"]:,}</td>'
            f'<td class="num">{sub:,}</td>'
            f'<td class="num">US${m["gastado_usd"]:.4f}</td></tr>')
    por_modelo_html = "".join(filas_mod) or (
        f'<tr><td colspan="4" class="suave">{_esc(t["tok_sin_uso"])}</td></tr>')
    # Por encargo (equivale a por corrida en este panel): barra vs tope.
    usos = app.estado.uso_llm_por_encargo(app.empresa_activa_id)
    filas_enc = []
    for e in encargos[-8:][::-1]:
        u = usos.get(e.id, {})
        et = (u.get("tokens_entrada", 0) + u.get("tokens_cache", 0)
              + u.get("tokens_salida", 0))
        g = u.get("gastado_usd", 0.0)
        if e.presupuesto_usd:
            pct = 100 * g / e.presupuesto_usd
            clase = ("tope-critico" if pct >= 95
                     else "tope-aviso" if pct >= 80 else "")
            tope_cel = (f'{_barra(pct, "gasto " + clase)}'
                        f'<span class="tenue">{pct:.0f}% · '
                        f'US${g:.4f} / US${e.presupuesto_usd:.2f}</span>')
        else:
            tope_cel = f'<span class="tenue">{_esc(t["sin_tope"])}</span>'
        filas_enc.append(
            f'<tr><td><a href="/encargo/{e.id}">#{e.id} '
            f'{_esc(e.nombre[:46])}</a></td>'
            f'<td class="num">{et:,}</td>'
            f'<td class="num">US${g:.4f}</td>'
            f'<td style="min-width:150px">{tope_cel}</td></tr>')
    por_encargo_html = "".join(filas_enc) or (
        f'<tr><td colspan="4" class="suave">{_esc(t["tok_sin_uso"])}</td></tr>')
    # Avisos de tope (80% / 95%).
    avisos = []
    for a in kpis["alertas_tope"]:
        es95 = a["nivel"] == "critico"
        avisos.append(
            f'<li class="tok-aviso {"a-critico" if es95 else "a-aviso"}">'
            f'{_icono("alerta")}'
            f'<span><a href="/encargo/{a["encargo_id"]}">#{a["encargo_id"]} '
            f'{_esc(a["nombre"][:40])}</a> · '
            f'{a["pct"]:.0f}% · US${a["gastado_usd"]:.4f} / '
            f'US${a["tope_usd"]:.2f}</span>'
            f'<b>{_esc(t["tok_aviso_95"] if es95 else t["tok_aviso_80"])}</b>'
            f'</li>')
    avisos_html = (
        f'<div class="tok-avisos"><p class="suave">{_esc(t["tok_aviso_sub"])}</p>'
        f'<ul>{"".join(avisos)}</ul></div>' if avisos else "")
    return f"""
<section class="tarjeta tok-tarjeta" id="tok-resumen"
 data-ruta="/api/estado">
<div class="cab"><div><h3>{_esc(t['tok_titulo'])}</h3>
<p class="suave tok-sub">{_esc(t['tok_sub'])}</p></div>
<span class="derecha chip" title="{_esc(t['tok_vivo'])}">{_icono('rayo')}
<span data-tok="llamadas">{llamadas:,}</span> {_esc(t['llamadas'])}</span></div>
<div class="tok-cuerpo">
<div class="tok-donut">{donut}</div>
<div class="tok-cifras">
<div class="tok-cifra"><span class="tok-num" data-tok="total">{tot:,}</span>
<span class="suave">{_esc(t['tok_total'])}</span></div>
<div class="tok-cifra"><span class="tok-num" data-tok="costo">US${costo:.4f}</span>
<span class="suave">{_esc(t['tok_costo'])}</span></div>
<dl class="tok-mini">
<div><dt>{_esc(t['entrada'])}</dt><dd class="num" data-tok="entrada">{entrada:,}</dd></div>
<div><dt>{_esc(t['cache'])}</dt><dd class="num" data-tok="cache">{cache:,}</dd></div>
<div><dt>{_esc(t['salida'])}</dt><dd class="num" data-tok="salida">{salida:,}</dd></div>
</dl></div></div>
{avisos_html}
<div class="tok-tablas">
<div class="tok-bloque"><h4>{_esc(t['tok_por_modelo'])}</h4>
<div class="tabla-envoltura"><table class="tok-tabla">
<tr><th>{_esc(t['modelo'])}</th><th class="num">{_esc(t['llamadas'])}</th>
<th class="num">{_esc(t['tok_total'])}</th><th class="num">{_esc(t['gastado'])}</th></tr>
<tbody data-tok-modelos>{por_modelo_html}</tbody></table></div></div>
<div class="tok-bloque"><h4>{_esc(t['tok_por_encargo'])}</h4>
<div class="tabla-envoltura"><table class="tok-tabla">
<tr><th>{_esc(t['encargo'])}</th><th class="num">{_esc(t['tok_total'])}</th>
<th class="num">{_esc(t['gastado'])}</th><th>{_esc(t['kpi_gasto'])}</th></tr>
{por_encargo_html}</table></div></div>
</div></section>"""


def _resumen(app: AplicacionWeb, lang: str, mensaje: str = "",
             error: str = "") -> bytes:
    t = _TEXTOS[lang]
    kpis = app.kpis()
    encargos = app.encargos_activos()
    hallazgos = app.hallazgos_todos(limite=8)
    eventos = app.eventos_todos(14)
    costo = kpis["costo_por_hallazgo"]
    gasto_pct = (100 * kpis["gasto_usd"] / kpis["tope_usd"]
                 if kpis["tope_usd"] else None)
    sev_html = _chips_severidad(kpis["por_severidad"]) or _esc(t["sin_datos"])
    # Series para las sparklines (solo datos reales del estado).
    actividad = _actividad_por_dia(app, 14)
    usos = app.estado.uso_llm_por_encargo(app.empresa_activa_id)
    conteos = app.estado.conteos_por_encargo(app.empresa_activa_id)
    por_encargo = [
        (usos.get(e.id, {}).get("gastado_usd", 0.0),
         conteos.get(e.id, {}).get("hallazgos", 0)) for e in encargos]
    acumulado_h = list(range(1, kpis["hallazgos_total"] + 1))
    gasto_acum, suma = [], 0.0
    for gasto, _ in por_encargo:
        suma += gasto
        gasto_acum.append(suma)
    costos = [g / n for g, n in por_encargo if n]
    nodos_serie = [g["total_nodos"] for g in app.grafos()]
    donut_sev = _grafico_donut(
        [(_sev(s), kpis["por_severidad"][s], _COLORES_SEV[s]) for s in SEVERIDADES],
        str(kpis["hallazgos_total"]), t["total"])
    colores_clase = ["#3b82f6", "#10b981", "#8b5cf6", "#22d3ee",
                     "#f59e0b", "#f97316", "#ec4899", "#84cc16"]
    grafico_clase = _grafico_barras([
        (clase, cantidad, colores_clase[i % len(colores_clase)])
        for i, (clase, cantidad) in enumerate(
            list(kpis["por_clase"].items())[:10])])
    top = "".join(
        f'<tr><td>{_insignia_sev(d["hallazgo"].severidad)}</td>'
        f'<td><a href="/hallazgos?encargo={d["encargo_id"]}">'
        f'{_esc(d["hallazgo"].titulo[:110])}</a></td>'
        f'<td><span class="chip">{_esc(d["clase"])}</span></td>'
        f'<td><strong>{_esc(d["defensa"]["prioridad"]["nivel"])}</strong></td></tr>'
        for d in hallazgos[:8]) or (
        f'<tr><td class="suave" colspan="4">{_esc(t["sin_hallazgos"])}</td></tr>')
    recientes = []
    resumenes = {d["id"]: d for d in app.resumenes_encargos()}
    for encargo in encargos[-6:][::-1]:
        datos = resumenes[encargo.id]
        total_h = sum(datos["resumen"]["hallazgos"].values())
        recientes.append(
            f'<tr><td><a href="/encargo/{encargo.id}">#{encargo.id} '
            f'{_esc(encargo.nombre)}</a></td>'
            f'<td>{_insignia_estado(encargo.estado)}</td><td>{total_h}</td>'
            f'<td style="min-width:140px">'
            f'{_barra(100 * datos["progreso"])}'
            f'<span class="tenue">{datos["tareas_completadas"]}/'
            f'{datos["tareas_total"]}</span></td>'
            f'<td>US${datos["gastado_usd"]:.4f}</td></tr>')
    recientes_html = "".join(recientes) or (
        f'<tr><td class="suave" colspan="5">{_esc(t["sin_encargos"])}</td></tr>')
    tope_html = (f"{_esc(t['tope'])} US${kpis['tope_usd']:.2f}"
                 + (f" · {kpis['sin_tope']} {_esc(t['sin_tope'])}"
                    if kpis['sin_tope'] else ""))
    kpis_html = "".join((
        _kpi(t["kpi_encargos"], str(kpis["encargos_activos"]),
             f'{kpis["encargos_total"]} {_esc(t["encargos"].lower())}',
             "encargos", "", _sparkline([v for _, v in actividad],
                                        _COLORES_SPARK[""])),
        _kpi(t["kpi_hallazgos"], str(kpis["hallazgos_total"]), "",
             "hallazgos", "rojo",
             _sparkline(acumulado_h, _COLORES_SPARK["rojo"]),
             f'<div class="chips">{sev_html}</div>'),
        _kpi(t["kpi_nodos"], str(kpis["nodos"]),
             f'<a href="/activos">{_esc(t["activos"])}</a>', "activos",
             "violeta", _sparkline(nodos_serie, _COLORES_SPARK["violeta"])),
        _kpi(t["kpi_gasto"], f"US${kpis['gasto_usd']:.4f}", tope_html,
             "dinero", "verde",
             _sparkline(gasto_acum, _COLORES_SPARK["verde"]),
             _barra(gasto_pct, "gasto")),
        _kpi(t["kpi_costo"],
             f"US${costo:.4f}" if costo is not None else _esc(t["sin_datos"]),
             _esc(t["tendencia"]), "rayo", "cian",
             _sparkline(costos, _COLORES_SPARK["cian"])),
    ))
    cuerpo = f"""
{_mensajes(mensaje, error)}
{_postura(app, lang, kpis)}
<div class="kpis">{kpis_html}</div>
<div class="rejilla dos-uno">
<section class="tarjeta"><div class="cab"><h3>{_esc(t['actividad_dias'])}</h3>
<span class="derecha chip">{sum(v for _, v in actividad)} {_esc(t['eventos'].lower())}</span></div>
{_grafico_columnas(actividad, '#3b82f6')}</section>
<section class="tarjeta"><div class="cab"><h3>{_esc(t['por_severidad'])}</h3>
<a href="/hallazgos">{_esc(t['ver_todo'])}</a></div>{donut_sev}</section>
</div>
<div class="rejilla uno-dos">
<section class="tarjeta"><h3>{_esc(t['por_clase'])}</h3>{grafico_clase}</section>
{_tarjeta_benchmark(app, lang)}
</div>
<div class="rejilla dos-uno">
<section class="tarjeta"><div class="cab"><h3>{_esc(t['top_hallazgos'])}</h3>
<a href="/hallazgos">{_esc(t['ver_todo'])}</a></div>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['severidad'])}</th><th>{_esc(t['hallazgos'])}</th>
<th>{_esc(t['clase'])}</th><th>{_esc(t['prioridad'])}</th></tr>
{top}</table></div></section>
<section class="tarjeta"><div class="cab"><h3>{_esc(t['feed'])}</h3>
{_indicador_vivo(lang)}</div>
<div class="feed-scroll">{_feed_vivo(app, lang, eventos, 14)}</div></section>
</div>
<div class="rejilla dos-uno">
<section class="tarjeta"><div class="cab">
<h3>{_esc(t['encargos_recientes'])}</h3>
<a href="/encargos">{_esc(t['ver_todo'])}</a></div>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['encargo'])}</th><th>{_esc(t['estado'])}</th>
<th>{_esc(t['hallazgos'])}</th><th>{_esc(t['progreso'])}</th>
<th>{_esc(t['gastado'])}</th></tr>{recientes_html}</table></div></section>
{_tarjeta_sistema(app, lang)}
</div>
{_tokens_resumen(app, lang, kpis, encargos)}"""
    return _pagina(app, lang, t["resumen"], cuerpo, activa="/",
                   scripts=f"<script>{_JS_FEED}</script><script>{_JS_TOKENS}</script>")


# Compatibilidad con la Fase 7: el dashboard es ahora el Resumen.
_dashboard = _resumen


_CATEGORIAS_ASIS = ("web", "api", "pc", "wifi", "red", "ad", "movil")
_MODOS_ASIS = ("equilibrado", "meta", "cobertura")


def _precio_modelo(nivel: str) -> PerfilModelo | None:
    from .modelos import PERFILES
    return PERFILES.get(nivel)


def _asis_cab_paso(n: int, t: dict, extra: str = "",
                   titulo: str = "") -> str:
    return (f'<header class="asis-paso-cab"><span class="asis-num" '
            f'aria-hidden="true">{n}</span><div>'
            f'<h4 id="asis-t{n}" tabindex="-1">{_esc(titulo or t[f"asis_p{n}"])}</h4>'
            f'<p class="suave">{_esc(t[f"asis_p{n}_sub"])}</p></div>'
            f'{extra}</header>')


def _plantillas_html(app: AplicacionWeb, lang: str,
                     actual=None, ejemplo_actual: str = ""
                     ) -> tuple[str, str]:
    """Paso 1 del asistente: tarjetas de plantillas de la empresa activa.

    Devuelve (contenido del paso, formularios de borrado). Los
    formularios de borrado van fuera del formulario principal (no se
    anidan formularios) y sus botones los usan con ``form=``."""
    t = _TEXTOS[lang]
    plantillas = app.plantillas()
    tarjetas, borrados = [], []
    csrf = app.csrf()
    for p in plantillas:
        config = p.configuracion or {}
        categoria = (config.get("categoria") or "").strip()
        tope = (f"US${p.presupuesto_usd:.2f}"
                if p.presupuesto_usd is not None else t["sin_tope"])
        en_uso = actual is not None and actual.id == p.id
        modelo = p.modelo if p.modelo in ("eco", "pro", "local") else "eco"
        borrados.append(
            f'<form id="borrar-plantilla-{p.id}" method="post"'
            f' action="/plantillas/{p.id}/eliminar" hidden'
            f' data-confirmar="{_esc(t["asis_confirmar_texto"].format(nombre=p.nombre))}">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="confirmar" value="1"></form>')
        tarjetas.append(f"""
<article class="plantilla-card{' en-uso' if en_uso else ''}" aria-labelledby="pl-{p.id}">
<div class="pc-cab"><span class="pc-icono">{_icono('plantilla')}</span>
<div class="pc-titulo"><h5 id="pl-{p.id}">{_esc(p.nombre)}</h5>
<span class="chip-cat{'' if categoria else ' vacia'}">{_esc(categoria or t['asis_sin_categoria'])}</span></div>
{f'<span class="insignia est-ok pc-uso">{_icono("check")}{_esc(t["asis_en_uso"])}</span>' if en_uso else ''}</div>
<p class="pc-desc">{_esc(p.descripcion or '')}</p>
<dl class="pc-meta">
<div><dt>{_esc(t['tope'])}</dt><dd>{_esc(tope)}</dd></div>
<div><dt>{_esc(t['modelo'])}</dt><dd><span class="chip-modelo m-{modelo}">{modelo}</span></dd></div>
<div><dt>{_esc(t['lbl_concurrencia'])} · {_esc(t['lbl_iteraciones'])}</dt><dd>{p.concurrencia} · {p.iteraciones}</dd></div>
</dl>
<div class="pc-pie">
<a class="boton pc-aplicar" data-aplicar href="/encargos?plantilla={p.id}#nuevo"
 aria-describedby="pl-{p.id}">{_icono('check') if en_uso else _icono('flecha')}<span>{_esc(t['plantilla_aplicar'])}</span></a>
<button type="submit" form="borrar-plantilla-{p.id}" class="secundario pc-borrar"
 data-gestion title="{_esc(t['plantilla_eliminar'])}: {_esc(p.nombre)}"
 aria-label="{_esc(t['plantilla_eliminar'])}: {_esc(p.nombre)}">{_icono('basura')}<span>{_esc(t['plantilla_eliminar'])}</span></button>
</div></article>""")
    tarjetas_ejemplo = []
    for clave, ejemplo in zip(CLAVES_EJEMPLO, plantillas_ejemplo(lang)):
        config_e = ejemplo.configuracion or {}
        en_uso_e = clave == ejemplo_actual
        borrados.append(
            f'<form id="guardar-ejemplo-{clave}" method="post"'
            f' action="/plantillas/ejemplo/{clave}" hidden>'
            f'<input type="hidden" name="csrf" value="{csrf}"></form>')
        tarjetas_ejemplo.append(f"""
<article class="plantilla-card ejemplo{' en-uso' if en_uso_e else ''}" aria-labelledby="ej-{clave}">
<div class="pc-cab"><span class="pc-icono">{_icono('plantilla')}</span>
<div class="pc-titulo"><h5 id="ej-{clave}">{_esc(ejemplo.nombre)}</h5>
<span class="chip-cat">{_esc(config_e.get('categoria', ''))}</span></div>
<span class="insignia est-neutro pc-uso">{_esc(t['asis_ejemplo_insignia'])}</span></div>
<p class="pc-desc">{_esc(ejemplo.descripcion)}</p>
<dl class="pc-meta">
<div><dt>{_esc(t['tope'])}</dt><dd>US${ejemplo.presupuesto_usd:.2f}</dd></div>
<div><dt>{_esc(t['modelo'])}</dt><dd><span class="chip-modelo m-eco">eco</span></dd></div>
<div><dt>{_esc(t['lbl_concurrencia'])} · {_esc(t['lbl_iteraciones'])}</dt><dd>{ejemplo.concurrencia} · {ejemplo.iteraciones}</dd></div>
</dl>
<div class="pc-pie">
<a class="boton pc-aplicar" data-aplicar href="/encargos?ejemplo={clave}#nuevo"
 aria-describedby="ej-{clave}">{_icono('check') if en_uso_e else _icono('flecha')}<span>{_esc(t['plantilla_aplicar'])}</span></a>
<button type="submit" form="guardar-ejemplo-{clave}" class="secundario pc-borrar"
 title="{_esc(t['asis_ejemplo_guardar'])}: {_esc(ejemplo.nombre)}"
 aria-label="{_esc(t['asis_ejemplo_guardar'])}: {_esc(ejemplo.nombre)}">{_icono('plantilla')}<span>{_esc(t['asis_ejemplo_guardar'])}</span></button>
</div></article>""")
    tarjetas_playbook = []
    for clave, pb in zip(CLAVES_PLAYBOOK, playbooks_ejemplo(lang)):
        config_p = pb.configuracion or {}
        en_uso_p = clave == ejemplo_actual
        borrados.append(
            f'<form id="guardar-ejemplo-{clave}" method="post"'
            f' action="/plantillas/ejemplo/{clave}" hidden>'
            f'<input type="hidden" name="csrf" value="{csrf}"></form>')
        tarjetas_playbook.append(f"""
<article class="plantilla-card ejemplo playbook{' en-uso' if en_uso_p else ''}" aria-labelledby="pb-{clave}">
<div class="pc-cab"><span class="pc-icono">{_icono('rayo')}</span>
<div class="pc-titulo"><h5 id="pb-{clave}">{_esc(pb.nombre)}</h5>
<span class="chip-cat">{_esc(config_p.get('categoria', ''))}</span></div>
<span class="insignia est-neutro pc-uso">{_esc(t['asis_playbook_insignia'])}</span></div>
<p class="pc-desc">{_esc(pb.descripcion)}</p>
<dl class="pc-meta">
<div><dt>{_esc(t['tope'])}</dt><dd>US${pb.presupuesto_usd:.2f}</dd></div>
<div><dt>{_esc(t['modo'])}</dt><dd>{_esc(config_p.get('modo', ''))}</dd></div>
<div><dt>{_esc(t['lbl_iteraciones'])}</dt><dd>{pb.iteraciones}</dd></div>
</dl>
<div class="pc-pie">
<a class="boton pc-aplicar" data-aplicar href="/encargos?ejemplo={clave}#nuevo"
 aria-describedby="pb-{clave}">{_icono('check') if en_uso_p else _icono('flecha')}<span>{_esc(t['plantilla_aplicar'])}</span></a>
<button type="submit" form="guardar-ejemplo-{clave}" class="secundario pc-borrar"
 title="{_esc(t['asis_ejemplo_guardar'])}: {_esc(pb.nombre)}"
 aria-label="{_esc(t['asis_ejemplo_guardar'])}: {_esc(pb.nombre)}">{_icono('plantilla')}<span>{_esc(t['asis_ejemplo_guardar'])}</span></button>
</div></article>""")
    ejemplos_html = (
        f'<h5 class="asis-ejemplos-t">{_esc(t["asis_ejemplos_t"])}</h5>'
        f'<p class="suave asis-intro">{_esc(t["asis_ejemplos_ayuda"])}</p>'
        f'<div class="plantillas-rejilla">{"".join(tarjetas_ejemplo)}</div>'
        f'<h5 class="asis-ejemplos-t">{_esc(t["asis_playbooks_t"])}</h5>'
        f'<p class="suave asis-intro">{_esc(t["asis_playbooks_ayuda"])}</p>'
        f'<div class="plantillas-rejilla">{"".join(tarjetas_playbook)}</div>')
    en_blanco_href = "/encargos#nuevo"
    blanco_ir = "" if actual else ' data-ir="2"'
    if plantillas:
        cuerpo = (f'<a class="plantilla-card en-blanco" href="{en_blanco_href}"'
                  f'{blanco_ir}>'
                  f'<span class="pc-icono">{_icono("mas")}</span>'
                  f'<strong>{_esc(t["asis_en_blanco"])}</strong>'
                  f'<span class="suave">{_esc(t["asis_en_blanco_sub"])}</span></a>'
                  + "".join(tarjetas))
        cuerpo = f'<div class="plantillas-rejilla">{cuerpo}</div>'
    else:
        cuerpo = f"""
<div class="asis-vacio"><span class="asis-vacio-icono">{_icono('plantilla')}</span>
<h5>{_esc(t['sin_plantillas'])}</h5>
<p class="suave">{_esc(t['asis_vacio_texto'])}</p>
<a class="boton" href="#asis-paso-2" data-ir="2">{_icono('mas')}<span>{_esc(t['asis_en_blanco'])}</span></a></div>"""
    opciones = "".join(
        f'<option value="{p.id}"'
        f'{" selected" if actual is not None and p.id == actual.id else ""}>'
        f"{_esc(p.nombre)}</option>" for p in plantillas)
    opciones += "".join(
        f'<option value="ejemplo:{clave}"'
        f'{" selected" if clave == ejemplo_actual else ""}>'
        f"{_esc(ejemplo.nombre)}</option>"
        for clave, ejemplo in zip(CLAVES_EJEMPLO,
                                  plantillas_ejemplo(lang)))
    opciones += "".join(
        f'<option value="ejemplo:{clave}"'
        f'{" selected" if clave == ejemplo_actual else ""}>'
        f"{_esc(pb.nombre)}</option>"
        for clave, pb in zip(CLAVES_PLAYBOOK,
                             playbooks_ejemplo(lang)))
    deshabilitar = "" 
    herramientas = f"""
<div class="asis-herr">
<div class="asis-rapido"><label for="sel-plantilla">{_esc(t['asis_aplicar_rapido'])}</label>
<select id="sel-plantilla"{deshabilitar} onchange="if(this.value)
 location.href='/encargos?'+(this.value.startsWith('ejemplo:')
 ?'ejemplo='+this.value.slice(8):'plantilla='+this.value)+'#nuevo'">
<option value="">{_esc(t['plantilla_elegir'])}</option>{opciones}</select></div>
<button type="button" class="secundario" data-gestionar aria-pressed="false"{deshabilitar}
 data-texto-listo="{_esc(t['asis_listo'])}" data-texto-gestionar="{_esc(t['plantillas_gestionar'])}">{_esc(t['plantillas_gestionar'])}</button></div>"""
    contenido = (_asis_cab_paso(1, t, herramientas, t["plantillas"])
                 + f'<p class="suave asis-intro">{_esc(t["plantillas_ayuda"])}</p>'
                 + cuerpo + ejemplos_html)
    return contenido, "".join(borrados)


def _campo_contador(ident: str, etiqueta: str, valor: str, maximo: int,
                    t: dict, placeholder: str) -> str:
    return f"""
<div class="campo"><div class="campo-cab"><label for="{ident}">{_esc(etiqueta)}</label>
<span class="contador" data-contador="{ident}" data-max="{maximo}">{_esc(t['asis_caracteres'].format(n=len(valor), max=maximo))}</span></div>
<textarea id="{ident}" name="{ident}" maxlength="{maximo}" rows="4"
 placeholder="{_esc(placeholder)}">{_esc(valor)}</textarea></div>"""


def _stepper(ident: str, etiqueta: str, valor: int, minimo: int, maximo: int,
             ayuda: str, t: dict) -> str:
    return f"""
<div class="campo"><label for="{ident}">{_esc(etiqueta)}</label>
<div class="stepper">
<button type="button" class="secundario" data-paso-num="-1" aria-controls="{ident}"
 aria-label="{_esc(t['asis_menos'])}: {_esc(etiqueta)}">{_icono('menos')}</button>
<input id="{ident}" name="{ident}" type="number" inputmode="numeric" min="{minimo}" max="{maximo}"
 value="{valor}" aria-describedby="{ident}-ayuda">
<button type="button" class="secundario" data-paso-num="1" aria-controls="{ident}"
 aria-label="{_esc(t['asis_mas'])}: {_esc(etiqueta)}">{_icono('mas')}</button></div>
<p class="ayuda" id="{ident}-ayuda">{_esc(ayuda)}</p></div>"""


def _formulario_nuevo_encargo(app: AplicacionWeb, lang: str,
                              plantilla=None, ejemplo: str = "") -> str:
    """Asistente de nuevo encargo (W9): cinco pasos sobre UN solo
    formulario POST /encargos con los mismos nombres de campo de W8.
    Sin JS se ven todos los pasos seguidos y todo sigue funcionando."""
    t = _TEXTOS[lang]
    config = (plantilla.configuracion or {}) if plantilla else {}
    contrato_txt = (json.dumps(plantilla.contrato, ensure_ascii=False,
                                indent=2) if plantilla else "")
    descripcion = plantilla.descripcion if plantilla else ""
    presupuesto = (f"{plantilla.presupuesto_usd:.2f}"
                   if plantilla and plantilla.presupuesto_usd is not None
                   else "")
    concurrencia = plantilla.concurrencia if plantilla else 2
    iteraciones = plantilla.iteraciones if plantilla else 3
    modelo = plantilla.modelo if plantilla else "eco"
    nombre_p = plantilla.nombre if plantilla else ""
    cuentas = config.get("cuentas_prueba") or [{}]
    cuenta = cuentas[0] if cuentas else {}
    modo = config.get("modo", "equilibrado")
    tiempo = config.get("tiempo_limite_min", 0)
    cobertura = config.get("cobertura_activos", 100)
    categoria = config.get("categoria", "")
    objetivo = config.get("objetivo", "")
    avanzada_abierta = bool(tiempo or modo != "equilibrado"
                            or cobertura != 100 or cuenta.get("usuario"))
    paso1, borrados = _plantillas_html(app, lang, plantilla, ejemplo)

    chips = "".join(
        f'<button type="button" class="chip" data-categoria="{_esc(t["asis_cat_" + c])}"'
        f' aria-pressed="{"true" if categoria.strip().lower() == t["asis_cat_" + c].lower() else "false"}">'
        f'{_esc(t["asis_cat_" + c])}</button>' for c in _CATEGORIAS_ASIS)

    precios = {}
    tarjetas_modelo = []
    for nivel in ("eco", "pro", "local"):
        perfil = _precio_modelo(nivel)
        if perfil is None:
            continue
        precios[nivel] = {"salida": perfil.precio_salida, "modelo": perfil.modelo}
        precio = (t["asis_precio"].format(entrada=f"{perfil.precio_entrada:.2f}",
                                          salida=f"{perfil.precio_salida:.2f}")
                  if perfil.precio_salida else t["asis_precio_local"])
        tarjetas_modelo.append(f"""
<label class="radio-card"><input type="radio" name="modelo" value="{nivel}"{" checked" if nivel == modelo else ""}>
<span class="rc-cab"><b class="chip-modelo m-{nivel}">{nivel}</b><small>{_esc(perfil.modelo)}</small></span>
<span class="rc-desc">{_esc(t['asis_modelo_' + nivel])}</span>
<span class="rc-precio">{_esc(precio)}</span></label>""")

    tarjetas_modo = "".join(f"""
<label class="radio-card compacta"><input type="radio" name="modo" value="{m}"{" checked" if m == modo else ""}>
<span class="rc-cab"><b>{_esc(t['modo_' + m])}</b></span>
<span class="rc-desc">{_esc(t['asis_modo_' + m])}</span></label>""" for m in _MODOS_ASIS)

    textos_js = {
        k[5:]: v for k, v in t.items() if k.startswith("asis_")}
    textos_js.update({
        "sin_tope": t["sin_tope"], "lang": lang,
        "precios": precios,
        "modos": {m: t["modo_" + m] for m in _MODOS_ASIS},
        # Fuente de verdad del servidor (contrato.py) para que el
        # validador del asistente no duplique la lista de tipos.
        "tipos_objetivo": list(TIPOS_OBJETIVO),
        "plataformas_movil": list(PLATAFORMAS_MOVIL),
        "re_paquete": r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*){1,}$",
        "re_sha256": r"^[0-9a-fA-F]{64}$",
    })
    textos_json = json.dumps(textos_js, ensure_ascii=False).replace("</", "<\\/")

    def rev(clave: str, etiqueta: str) -> str:
        return (f'<div><dt>{_esc(etiqueta)}</dt>'
                f'<dd data-rev="{clave}">{_esc(t["asis_sin_definir"])}</dd></div>')

    def rev_bloque(n: int, filas: str) -> str:
        return (f'<section class="rev-bloque"><header><h5>{_esc(t[f"asis_p{n}"])}</h5>'
                f'<a class="enlace-btn" href="#asis-paso-{n}" data-ir="{n}">'
                f'{_icono("editar")}<span>{_esc(t["asis_editar"])}</span></a></header>'
                f'<dl>{filas}</dl></section>')

    actual_paso = ' aria-current="step"'
    nav = "".join(
        f'<li><a href="#asis-paso-{n}" data-ir="{n}" data-nav-paso="{n}"'
        f'{actual_paso if n == 1 else ""}>'
        f'<span class="asis-num" aria-hidden="true"><i>{n}</i>{_icono("check")}{_icono("alerta")}</span>'
        f'<span class="asis-nav-txt"><b>{_esc(t[f"asis_p{n}"])}</b>'
        f'<small>{_esc(t[f"asis_p{n}_sub"])}</small></span>'
        f'<span class="solo-lector" data-nav-estado></span></a></li>'
        for n in range(1, 6))
    paso_inicial = 2 if plantilla else 1

    return f"""
<section class="tarjeta asistente" id="nuevo" data-asistente data-paso-inicial="{paso_inicial}"
 aria-labelledby="asis-titulo">
<header class="asis-cab">
<div class="asis-cab-txt"><span class="asis-eyebrow">{_icono('rayo')}{_esc(t['asis_eyebrow'])}</span>
<h3 id="asis-titulo">{_esc(t['nuevo_encargo'])}</h3>
<p class="suave">{_esc(t['asis_bajada'])}</p></div>
<div class="asis-progreso"><span data-progreso-texto>{_esc(t['asis_paso_de'].format(n=1, total=5))}</span>
<div class="asis-barra-prog" role="progressbar" aria-valuemin="1" aria-valuemax="5" aria-valuenow="1"
 aria-label="{_esc(t['asis_pasos'])}"><i style="width:20%"></i></div></div>
</header>
<div class="asis-cuerpo">
<nav class="asis-nav" aria-label="{_esc(t['asis_pasos'])}"><ol>{nav}</ol></nav>
<form method="post" action="/encargos" id="form-encargo" class="asis-form">
<button type="submit" class="asis-defecto" tabindex="-1" aria-hidden="true">{_esc(t['crear'])}</button>
<input type="hidden" name="csrf" value="{app.csrf()}">

<section class="asis-paso" data-paso="1" id="asis-paso-1" aria-labelledby="asis-t1">
<div id="plantillas">{paso1}</div></section>

<section class="asis-paso" data-paso="2" id="asis-paso-2" aria-labelledby="asis-t2">
{_asis_cab_paso(2, t)}
<div class="asis-grid">
<div class="asis-campos">
<div class="campo"><label for="nombre_encargo">{_esc(t['nombre_encargo'])}</label>
<input id="nombre_encargo" name="nombre_encargo" maxlength="160" autocomplete="off"
 value="{_esc(config.get('nombre_encargo', ''))}" aria-describedby="nombre_encargo-ayuda">
<p class="ayuda" id="nombre_encargo-ayuda">{_esc(t['asis_nombre_ayuda'])}</p></div>
<div class="campo"><label for="categoria">{_esc(t['categoria'])}</label>
<input id="categoria" name="categoria" maxlength="80" autocomplete="off"
 value="{_esc(categoria)}" placeholder="{_esc(t['categoria_ayuda'])}">
<div class="chips" role="group" aria-label="{_esc(t['asis_cat_sugeridas'])}">{chips}</div></div>
{_campo_contador('descripcion', t['descripcion'], descripcion, 4000, t, t['descripcion_ayuda'])}
{_campo_contador('objetivo', t['objetivo_meta'], objetivo, 2000, t, t['objetivo_ayuda'])}
</div>
<aside class="asis-consejo">{_icono('info')}<div><h5>{_esc(t['asis_consejo_t'])}</h5>
<p>{_esc(t['asis_consejo'])}</p></div></aside>
</div></section>

<section class="asis-paso" data-paso="3" id="asis-paso-3" aria-labelledby="asis-t3">
{_asis_cab_paso(3, t)}
<p class="suave asis-intro">{_esc(t['contrato_ayuda'])}</p>
<div class="asis-grid asis-grid-contrato">
<div class="asis-campos">
<input id="archivo" type="file" accept=".json,application/json" class="archivo-oculto">
<label class="zona-soltar" for="archivo" data-soltar>
<span class="zs-icono">{_icono('subir')}</span>
<strong>{_esc(t['asis_soltar'])}</strong>
<span>{_esc(t['asis_soltar_o'])} <span class="solo-lector">({_esc(t['subir'])})</span></span>
<small>{_esc(t['asis_soltar_nota'])}</small></label>
<p class="asis-archivo-estado" data-archivo-estado role="status"></p>
<div class="campo"><div class="campo-cab"><label for="contrato">{_esc(t['lbl_contrato_json'])}</label>
<button type="button" class="enlace-btn" data-formatear>{_icono('diseno_arbol')}<span>{_esc(t['asis_formatear'])}</span></button></div>
<textarea id="contrato" name="contrato" required spellcheck="false" autocapitalize="off" rows="14"
 class="mono" aria-describedby="asis-validacion"
 placeholder='{{"nombre": "...", "autorizacion": {{...}}, "objetivos": [...]}}'
>{_esc(contrato_txt)}</textarea></div>
</div>
<aside class="asis-lateral">
<div class="validacion" id="asis-validacion" data-validacion data-estado="vacio">
<div class="val-cab" role="status"><span class="val-icono">{_icono('info')}{_icono('check')}{_icono('alerta')}</span>
<strong data-val-titulo>{_esc(t['asis_val_vacio'])}</strong></div>
<ul class="val-lista" data-val-lista></ul>
<p class="val-nota">{_esc(t['asis_val_nota'])}</p></div>
<div class="alcance" data-alcance hidden><h5>{_esc(t['asis_alcance'])}</h5>
<dl>
<div><dt>{_esc(t['asis_autorizacion'])}</dt><dd data-alc="autorizacion"></dd></div>
<div><dt>{_esc(t['objetivos'])}</dt><dd><ul class="alc-objetivos" data-alc="objetivos"></ul></dd></div>
<div><dt>{_esc(t['asis_ventana'])}</dt><dd data-alc="ventana"></dd></div>
<div><dt>{_esc(t['asis_ritmo'])}</dt><dd data-alc="ritmo"></dd></div>
<div><dt>{_esc(t['asis_permitidas'])}</dt><dd class="alc-chips" data-alc="permitidas"></dd></div>
<div><dt>{_esc(t['asis_prohibidas'])}</dt><dd class="alc-chips" data-alc="prohibidas"></dd></div>
</dl></div>
</aside>
</div></section>

<section class="asis-paso" data-paso="4" id="asis-paso-4" aria-labelledby="asis-t4">
{_asis_cab_paso(4, t)}
<div class="asis-campos">
<div class="campo campo-tope"><label for="presupuesto">{_esc(t['fijar'])}</label>
<div class="con-prefijo"><span aria-hidden="true">US$</span>
<input id="presupuesto" name="presupuesto" type="number" step="0.01" inputmode="decimal"
 min="0.01" placeholder="0.50" value="{presupuesto}" aria-describedby="presupuesto-ayuda presupuesto-estimacion"></div>
<p class="ayuda" id="presupuesto-ayuda">{_esc(t['asis_tope_ayuda'])}</p>
<p class="ayuda estimacion" id="presupuesto-estimacion" data-estimacion aria-live="polite"></p></div>
<fieldset class="campo"><legend>{_esc(t['modelo'])}</legend>
<div class="tarjetas-radio">{''.join(tarjetas_modelo)}</div></fieldset>
<div class="fila-2">
{_stepper('concurrencia', t['lbl_concurrencia'], concurrencia, 1, 8, t['asis_concurrencia_ayuda'], t)}
{_stepper('iteraciones', t['lbl_iteraciones'], iteraciones, 1, 10, t['asis_iteraciones_ayuda'], t)}
</div>
<details{" open" if avanzada_abierta else ""}><summary>{_esc(t['config_avanzada'])}</summary>
<div class="avanzada-cuerpo">
<div class="fila-2">
<div class="campo"><label for="tiempo_limite_min">{_esc(t['tiempo_limite'])}</label>
<div class="con-prefijo sufijo"><input id="tiempo_limite_min" name="tiempo_limite_min" type="number"
 inputmode="numeric" min="0" max="1440" value="{tiempo}"><span aria-hidden="true">min</span></div></div>
<div class="campo"><label for="cobertura_activos">{_esc(t['cobertura_activos'])}</label>
<div class="con-prefijo sufijo"><input id="cobertura_activos" name="cobertura_activos" type="number"
 inputmode="numeric" min="1" max="100" value="{cobertura}"><span aria-hidden="true">%</span></div></div>
</div>
<fieldset class="campo"><legend>{_esc(t['modo'])}</legend>
<div class="tarjetas-radio tres">{tarjetas_modo}</div></fieldset>
<div class="campo"><label for="intensidad">Intensidad autorizada</label>
<select id="intensidad" name="intensidad">
<option value="suave">Suave (descubrimiento + sondas acotadas)</option>
<option value="intenso">Intenso (más crawl/sondas/sqlmap si el contrato permite explotación; sin DoS, ritmo del contrato)</option>
</select></div>
<fieldset class="campo cuenta"><legend>{_esc(t['asis_cuenta_t'])}</legend>
<div class="fila-3">
<div class="campo"><label for="cuenta_usuario">{_esc(t['cuenta_usuario'])}</label>
<input id="cuenta_usuario" name="cuenta_usuario" maxlength="120"
 autocomplete="off" value="{_esc(cuenta.get('usuario', ''))}"></div>
<div class="campo"><label for="cuenta_rol">{_esc(t['cuenta_rol'])}</label>
<input id="cuenta_rol" name="cuenta_rol" maxlength="80"
 value="{_esc(cuenta.get('rol', ''))}"></div>
<div class="campo"><label for="cuenta_clave">{_esc(t['cuenta_clave'])}</label>
<input id="cuenta_clave" name="cuenta_clave" type="password"
 autocomplete="new-password" aria-describedby="cuenta-aviso"></div></div>
<p class="aviso-candado" id="cuenta-aviso">{_icono('candado')}<span>{_esc(t['cuenta_aviso'])}</span></p>
</fieldset></div>
</details>
</div></section>

<section class="asis-paso" data-paso="5" id="asis-paso-5" aria-labelledby="asis-t5">
{_asis_cab_paso(5, t)}
<p class="suave asis-intro">{_esc(t['asis_revision_ayuda'])}</p>
<div class="revision" data-revision>
{rev_bloque(2, rev('nombre_encargo', t['nombre_encargo']) + rev('categoria', t['categoria']) + rev('descripcion', t['descripcion']) + rev('objetivo', t['objetivo_meta']))}
{rev_bloque(3, rev('contrato_nombre', t['lbl_contrato_json']) + rev('contrato_objetivos', t['objetivos']) + rev('contrato_ventana', t['asis_ventana']) + rev('contrato_ritmo', t['asis_ritmo']))}
{rev_bloque(4, rev('presupuesto', t['tope']) + rev('modelo', t['modelo']) + rev('ritmo_tareas', t['lbl_concurrencia'] + ' · ' + t['lbl_iteraciones']) + rev('tiempo', t['tiempo_limite']) + rev('modo', t['modo']) + rev('cobertura', t['cobertura_activos']) + rev('cuenta', t['asis_cuenta_t']) + rev('clave', t['cuenta_clave']))}
</div>
<div class="guardar-plantilla">
<div class="gp-texto"><h5>{_esc(t['asis_guardar_t'])}</h5>
<p class="suave">{_esc(t['asis_guardar_ayuda'])}</p></div>
<div class="gp-fila">
<div class="campo"><label for="plantilla_nombre">{_esc(t['plantilla_nombre'])}</label>
<input id="plantilla_nombre" name="plantilla_nombre" maxlength="120"
 value="{_esc(nombre_p)}" autocomplete="off"></div>
<button type="submit" class="secundario" formaction="/plantillas" data-guardar
 data-cargando="{_esc(t['asis_guardando'])}">{_icono('plantilla')}<span>{_esc(t['guardar_plantilla'])}</span></button></div></div>
</section>

<div class="asis-barra">
<button type="button" class="secundario" data-anterior>{_icono('flecha_izq')}<span>{_esc(t['asis_anterior'])}</span></button>
<span class="asis-barra-estado" data-estado-paso aria-hidden="true">{_esc(t['asis_paso_de'].format(n=1, total=5))}</span>
<div class="asis-barra-acc">
<button type="submit" class="secundario" formaction="/plantillas" data-guardar-barra
 data-cargando="{_esc(t['asis_guardando'])}">{_icono('plantilla')}<span>{_esc(t['guardar_plantilla'])}</span></button>
<button type="button" class="secundario" data-siguiente><span>{_esc(t['asis_siguiente'])}</span>{_icono('flecha')}</button>
<button type="submit" class="crear-encargo" data-crear
 data-cargando="{_esc(t['asis_creando'])}">{_icono('mas')}<span>{_esc(t['crear'])}</span></button>
</div></div>
</form>
</div>
{borrados}
<div class="asis-aplicando" aria-hidden="true"><span class="asis-spinner"></span>{_esc(t['asis_aplicando'])}</div>
<dialog class="asis-dialogo" id="asis-dialogo" aria-labelledby="asis-dialogo-t">
<form method="dialog"><h4 id="asis-dialogo-t">{_icono('alerta')}{_esc(t['asis_confirmar_t'])}</h4>
<p data-dialogo-texto></p>
<div class="dlg-acc"><button value="no" class="secundario" autofocus>{_esc(t['asis_cancelar'])}</button>
<button value="si" class="peligro">{_icono('basura')}<span>{_esc(t['plantilla_eliminar'])}</span></button></div></form></dialog>
</section>
<script type="application/json" id="asis-textos">{textos_json}</script>
<script>{_JS_ASISTENTE}</script>"""


_CSS_ASISTENTE = """
/* W9 · asistente de nuevo encargo (solo se envía en /encargos) */
.asistente{position:relative;padding:0;scroll-margin-top:4.5rem}
.asistente label{margin:0}
.asistente input,.asistente select,.asistente textarea{margin:0}
.asistente input:not([type=radio]):not([type=checkbox]):not([type=file]),.asistente select{min-height:2.75rem}
.asistente textarea:not(.mono){font-family:var(--fuente);font-size:var(--t-base);min-height:6.5rem;line-height:1.5}
.asistente textarea.mono{min-height:17rem;line-height:1.55;tab-size:2}
.asistente button svg,.asistente .boton svg{width:16px;height:16px;flex:none}
.asistente fieldset{display:block;border:0;padding:0;margin:0;min-width:0;border-radius:0}
.asistente legend{color:var(--texto);font-size:.85rem;font-weight:500;padding:0;margin-bottom:.5rem}
.asis-cab{display:flex;justify-content:space-between;align-items:flex-end;gap:1.5rem;padding:1.5rem 1.75rem 1.25rem;border-bottom:1px solid var(--borde)}
.asis-cab h3{margin:.35rem 0 .3rem;font-size:var(--t-xl);letter-spacing:-.02em}
.asis-cab p{margin:0;max-width:62ch;font-size:var(--t-sm)}
.asis-eyebrow{display:inline-flex;align-items:center;gap:.4rem;font-size:var(--t-xs);font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--energia)}
.asis-eyebrow svg{width:14px;height:14px}
.asis-progreso{flex:none;width:min(260px,100%);display:flex;flex-direction:column;gap:.45rem;font-size:var(--t-sm);color:var(--suave);font-variant-numeric:tabular-nums}
.asis-barra-prog{height:6px;border-radius:999px;background:var(--panel2);overflow:hidden;box-shadow:inset 0 0 0 1px var(--borde)}
.asis-barra-prog i{display:block;height:100%;border-radius:inherit;background:var(--energia);transition:width .35s var(--curva)}
.asis-cuerpo{display:grid;grid-template-columns:232px minmax(0,1fr)}
.asis-nav{border-right:1px solid var(--borde);padding:1.25rem .75rem}
.asis-nav ol{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:.35rem;position:sticky;top:5rem}
.asis-nav li{position:relative}
.asis-nav li:not(:last-child)::after{content:"";position:absolute;left:calc(.7rem + 14px);top:calc(.6rem + 30px);height:calc(100% - 30px - .25rem);width:1.5px;background:var(--borde);transition:background var(--dur)}
.asis-nav li:has(a[data-estado=ok])::after{background:var(--verde)}
.asis-nav a{display:flex;align-items:flex-start;gap:.75rem;padding:.6rem .7rem;border-radius:var(--r-m);color:var(--texto);text-decoration:none;min-height:44px;transition:background var(--dur)}
.asis-nav a:hover{background:var(--panel2)}
.asis-nav a[aria-current=step]{background:color-mix(in srgb,var(--energia) 10%,transparent)}
.asis-nav a:focus-visible{outline:2px solid var(--foco);outline-offset:2px}
.asis-num{flex:none;width:28px;height:28px;border-radius:50%;display:grid;place-items:center;border:1.5px solid var(--borde3);background:var(--panel);font-size:.78rem;font-weight:650;color:var(--suave);font-variant-numeric:tabular-nums;transition:background var(--dur),border-color var(--dur),color var(--dur)}
.asis-num i{font-style:normal}
.asis-num svg{display:none;width:15px;height:15px}
a[aria-current=step] .asis-num{border-color:var(--energia);background:var(--energia);color:#fff}
a[data-estado=ok] .asis-num{border-color:var(--verde);background:var(--verde);color:#fff}
a[data-estado=ok] .asis-num i,a[data-estado=error] .asis-num i{display:none}
a[data-estado=ok] .asis-num svg:first-of-type{display:block}
a[data-estado=error] .asis-num{border-color:var(--rojo);background:color-mix(in srgb,var(--rojo) 12%,var(--panel));color:var(--rojo)}
a[data-estado=error] .asis-num svg:last-of-type{display:block}
.asis-nav-txt{display:flex;flex-direction:column;min-width:0;padding-top:.2rem}
.asis-nav-txt b{font-size:var(--t-sm);font-weight:600;line-height:1.25}
.asis-nav-txt small{font-size:var(--t-xs);color:var(--suave);line-height:1.35}
.asis-form{padding:1.5rem 1.75rem 0;min-width:0;position:relative}
.asis-defecto{position:absolute;width:1px;height:1px;min-height:0;padding:0;border:0;overflow:hidden;clip:rect(0 0 0 0)}
.asis-paso{min-width:0}
html:not(.asis-js) .asis-paso{padding-bottom:2rem;margin-bottom:2rem;border-bottom:1px dashed var(--borde3)}
.asis-js .asis-paso{display:none}
.asis-js .asis-paso.activo{display:block;animation:asis-entra .26s var(--curva) both}
.asis-js .asis-paso.activo.desde-atras{animation-name:asis-entra-atras}
@keyframes asis-entra{from{opacity:0;transform:translateX(14px)}to{opacity:1;transform:none}}
@keyframes asis-entra-atras{from{opacity:0;transform:translateX(-14px)}to{opacity:1;transform:none}}
.asis-paso-cab{display:flex;align-items:flex-start;gap:.85rem;margin-bottom:1.25rem;flex-wrap:wrap}
.asis-paso-cab .asis-num{width:34px;height:34px;font-size:.9rem;border-color:color-mix(in srgb,var(--energia) 40%,var(--borde));background:color-mix(in srgb,var(--energia) 10%,var(--panel));color:var(--energia)}
.asis-paso-cab h4{margin:0;font-size:var(--t-lg);font-weight:650;color:var(--texto);letter-spacing:-.01em;line-height:1.3}
.asis-paso-cab h4:focus{outline:none}
.asis-paso-cab p{margin:.1rem 0 0;font-size:var(--t-sm)}
.asis-intro{margin:-.5rem 0 1.1rem;font-size:var(--t-sm)}
.asis-herr{margin-left:auto;display:flex;align-items:flex-end;gap:.5rem;flex-wrap:wrap}
.asis-rapido{display:flex;flex-direction:column;gap:.3rem}
.asis-rapido label{font-size:var(--t-xs);color:var(--suave)}
.asis-rapido select{min-width:13rem}
.asis-herr>button{min-height:2.75rem}
.asis-ejemplos-t{margin:1.5rem 0 .25rem;font-size:var(--t-base)}
.plantillas-rejilla{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:1rem}
.plantilla-card{position:relative;display:flex;flex-direction:column;gap:.75rem;padding:1.1rem;border:1px solid var(--borde);border-radius:var(--r-l);background:var(--panel);box-shadow:var(--sombra);transition:border-color var(--dur),box-shadow var(--dur),transform var(--dur) var(--curva)}
.plantilla-card:hover{border-color:var(--borde3);box-shadow:var(--sombra2);transform:translateY(-1px)}
.plantilla-card.en-uso{border-color:var(--energia);box-shadow:0 0 0 3px color-mix(in srgb,var(--energia) 18%,transparent)}
.plantilla-card.en-blanco{align-items:center;justify-content:center;text-align:center;gap:.4rem;border-style:dashed;border-width:1.5px;border-color:var(--borde3);background:var(--panel2);box-shadow:none;color:var(--texto);text-decoration:none;min-height:12rem}
.plantilla-card.en-blanco:hover{border-color:var(--energia);background:color-mix(in srgb,var(--energia) 6%,var(--panel))}
.plantilla-card.en-blanco:focus-visible{outline:2px solid var(--foco);outline-offset:2px}
.plantilla-card.en-blanco .suave{font-size:var(--t-sm)}
.pc-cab{display:flex;gap:.7rem;align-items:flex-start}
.pc-icono{flex:none;width:36px;height:36px;border-radius:10px;display:grid;place-items:center;background:color-mix(in srgb,var(--energia) 12%,transparent);color:var(--energia)}
.pc-icono svg{width:18px;height:18px}
.pc-titulo{min-width:0}
.pc-titulo h5{margin:0;font-size:var(--t-md);font-weight:600;line-height:1.3;overflow-wrap:anywhere}
.chip-cat{display:inline-block;margin-top:.3rem;font-size:var(--t-xs);padding:.05rem .5rem;border-radius:999px;background:var(--panel2);color:var(--suave);border:1px solid var(--borde)}
.chip-cat.vacia{font-style:italic}
.pc-uso{position:absolute;top:-.7rem;right:.9rem;display:inline-flex;align-items:center;gap:.25rem;background:var(--panel);box-shadow:var(--sombra)}
.pc-uso svg{width:12px;height:12px}
.pc-desc{margin:0;color:var(--suave);font-size:var(--t-sm);line-height:1.45;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;min-height:2.9em}
.pc-meta{display:flex;flex-wrap:wrap;gap:.35rem 1.25rem;margin:0;padding-top:.75rem;border-top:1px solid var(--borde)}
.pc-meta dt{font-size:var(--t-xs);color:var(--suave)}
.pc-meta dd{margin:0;font-weight:600;font-size:var(--t-sm);font-variant-numeric:tabular-nums}
.pc-pie{display:flex;gap:.5rem;margin-top:auto}
.pc-aplicar{flex:1;justify-content:center;min-height:2.75rem;height:auto;display:inline-flex;align-items:center;gap:.4rem;text-decoration:none}
.pc-borrar{min-height:2.75rem;height:auto;display:inline-flex;align-items:center;gap:.35rem;color:var(--rojo)!important}
.pc-borrar:hover{border-color:color-mix(in srgb,var(--rojo) 45%,var(--borde))!important;background:color-mix(in srgb,var(--rojo) 7%,var(--panel))!important}
.asis-js .asistente:not(.gestionando) .pc-borrar{display:none}
.gestionando .plantilla-card:not(.en-blanco){border-style:dashed}
.asis-vacio{text-align:center;padding:2.5rem 1.25rem;border:1.5px dashed var(--borde3);border-radius:var(--r-l);background:radial-gradient(120% 80% at 50% 0%,color-mix(in srgb,var(--energia) 7%,transparent),transparent 70%),var(--panel2)}
.asis-vacio-icono{width:56px;height:56px;margin:0 auto .9rem;border-radius:16px;display:grid;place-items:center;background:var(--panel);border:1px solid var(--borde);color:var(--energia);box-shadow:var(--sombra2)}
.asis-vacio-icono svg{width:24px;height:24px}
.asis-vacio h5{margin:0 0 .35rem;font-size:var(--t-md)}
.asis-vacio p{margin:0 auto 1.1rem;max-width:46ch;font-size:var(--t-sm)}
.asis-vacio .boton{display:inline-flex;align-items:center;gap:.4rem;min-height:2.75rem;height:auto;text-decoration:none}
.asis-grid{display:grid;grid-template-columns:minmax(0,1fr) 290px;gap:1.75rem;align-items:start}
.asis-grid-contrato{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr)}
.asis-campos{display:flex;flex-direction:column;gap:1.15rem;min-width:0}
.asis-paso .campo{display:flex;flex-direction:column;gap:.35rem;min-width:0}
.campo-cab{display:flex;justify-content:space-between;align-items:center;gap:.5rem}
.contador{font-size:var(--t-xs);color:var(--suave);font-variant-numeric:tabular-nums}
.contador.cerca{color:var(--ambar);font-weight:600}
.asis-paso .ayuda{margin:0;font-size:var(--t-xs);color:var(--suave);line-height:1.45}
.asis-paso .ayuda:empty,.error-campo:empty,.asis-archivo-estado:empty{display:none}
.error-campo{margin:0;font-size:var(--t-xs);color:var(--rojo);font-weight:550}
.asistente [aria-invalid=true]{border-color:var(--rojo)!important;box-shadow:0 0 0 3px color-mix(in srgb,var(--rojo) 16%,transparent)!important}
.chips{display:flex;flex-wrap:wrap;gap:.4rem;margin-top:.15rem}
.chip{height:auto;min-height:2.25rem;padding:.25rem .8rem;border-radius:999px;font-size:var(--t-sm);font-weight:500;background:var(--panel);color:var(--texto);border:1px solid var(--borde)}
.chip:hover{background:var(--panel2);border-color:var(--borde3);color:var(--texto)}
.chip[aria-pressed=true]{background:color-mix(in srgb,var(--energia) 12%,var(--panel));border-color:var(--energia);color:var(--texto);font-weight:600}
.asis-consejo{display:flex;gap:.75rem;padding:1rem 1.1rem;border-radius:var(--r-l);background:color-mix(in srgb,var(--energia) 6%,var(--panel));border:1px solid color-mix(in srgb,var(--energia) 24%,var(--borde));font-size:var(--t-sm);line-height:1.5;position:sticky;top:5rem}
.asis-consejo>svg{flex:none;width:18px;height:18px;color:var(--energia);margin-top:.1rem}
.asis-consejo h5{margin:0 0 .25rem;font-size:var(--t-sm)}
.asis-consejo p{margin:0;color:var(--texto)}
.archivo-oculto{position:absolute;width:1px;height:1px;opacity:0;overflow:hidden;min-height:0!important}
.archivo-oculto:focus-visible+.zona-soltar{outline:2px solid var(--foco);outline-offset:2px}
.zona-soltar{display:flex;flex-direction:column;align-items:center;gap:.25rem;padding:1.4rem 1rem;border:1.5px dashed var(--borde3);border-radius:var(--r-l);background:var(--panel2);text-align:center;cursor:pointer;font-size:var(--t-sm);transition:border-color var(--dur),background var(--dur),transform var(--dur) var(--curva)}
.zona-soltar:hover,.zona-soltar.arrastrando{border-color:var(--energia);background:color-mix(in srgb,var(--energia) 7%,var(--panel))}
.zona-soltar.arrastrando{transform:scale(1.01)}
.zona-soltar strong{font-size:var(--t-base)}
.zona-soltar small{color:var(--suave);font-size:var(--t-xs)}
.zs-icono{width:44px;height:44px;margin-bottom:.35rem;border-radius:12px;display:grid;place-items:center;background:var(--panel);border:1px solid var(--borde);color:var(--energia);box-shadow:var(--sombra)}
.zs-icono svg{width:20px;height:20px}
.asis-archivo-estado{margin:-.4rem 0 0;font-size:var(--t-xs);font-weight:550}
.asis-archivo-estado.ok{color:var(--verde)}
.asis-archivo-estado.error{color:var(--rojo)}
.enlace-btn{display:inline-flex;align-items:center;gap:.3rem;height:auto;min-height:2rem;padding:.2rem .5rem;border:0;border-radius:6px;background:none;color:var(--energia);font-size:var(--t-xs);font-weight:600;text-decoration:none;cursor:pointer}
.enlace-btn:hover{background:color-mix(in srgb,var(--energia) 9%,transparent);color:var(--energia);opacity:1}
.enlace-btn svg{width:14px!important;height:14px!important}
.asis-lateral{display:flex;flex-direction:column;gap:1rem;position:sticky;top:5rem;min-width:0}
.validacion{padding:1rem 1.1rem;border-radius:var(--r-l);border:1px solid var(--borde);background:var(--panel);transition:border-color var(--dur),background var(--dur)}
.validacion[data-estado=ok]{border-color:color-mix(in srgb,var(--verde) 45%,var(--borde));background:color-mix(in srgb,var(--verde) 6%,var(--panel))}
.validacion[data-estado=error]{border-color:color-mix(in srgb,var(--rojo) 45%,var(--borde));background:color-mix(in srgb,var(--rojo) 5%,var(--panel))}
.val-cab{display:flex;gap:.6rem;align-items:center;font-size:var(--t-sm)}
.val-icono{display:grid;place-items:center;flex:none}
.val-icono svg{display:none;width:18px;height:18px}
[data-estado=vacio] .val-icono svg:nth-child(1){display:block;color:var(--suave)}
[data-estado=ok] .val-icono svg:nth-child(2){display:block;color:var(--verde)}
[data-estado=error] .val-icono svg:nth-child(3){display:block;color:var(--rojo)}
.val-lista{margin:.65rem 0 0;padding-left:1.1rem;font-size:var(--t-xs);color:var(--rojo);display:flex;flex-direction:column;gap:.25rem;font-family:var(--mono);overflow-wrap:anywhere}
.val-lista:empty{display:none}
.val-nota{margin:.65rem 0 0;font-size:var(--t-xs);color:var(--suave)}
.alcance{padding:1rem 1.1rem;border:1px solid var(--borde);border-radius:var(--r-l);background:var(--panel);animation:asis-aparece .25s var(--curva)}
.alcance h5,.rev-bloque h5{margin:0 0 .8rem;font-size:var(--t-xs);font-weight:650;text-transform:uppercase;letter-spacing:.06em;color:var(--suave)}
.alcance dl{margin:0;display:flex;flex-direction:column;gap:.75rem}
.alcance dt,.rev-bloque dt{font-size:var(--t-xs);color:var(--suave)}
.alcance dd{margin:.2rem 0 0;font-size:var(--t-sm);overflow-wrap:anywhere}
.alc-objetivos{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:.35rem}
.alc-objetivos li{display:flex;gap:.45rem;align-items:center;flex-wrap:wrap}
.alc-objetivos code{font-family:var(--mono);font-size:.78rem}
.chip-tipo{font-size:.66rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;padding:.05rem .4rem;border-radius:5px;background:var(--panel2);border:1px solid var(--borde);color:var(--suave)}
.alc-chips{display:flex;flex-wrap:wrap;gap:.3rem}
.chip-alc{font-size:var(--t-xs);padding:.1rem .55rem;border-radius:999px;background:color-mix(in srgb,var(--verde) 10%,var(--panel));border:1px solid color-mix(in srgb,var(--verde) 30%,var(--borde))}
[data-alc=prohibidas] .chip-alc{background:color-mix(in srgb,var(--rojo) 8%,var(--panel));border-color:color-mix(in srgb,var(--rojo) 30%,var(--borde))}
@keyframes asis-aparece{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
.con-prefijo{position:relative}
.con-prefijo>span{position:absolute;left:.8rem;top:50%;transform:translateY(-50%);color:var(--suave);font-size:var(--t-sm);pointer-events:none}
.con-prefijo>input{width:100%;padding-left:2.9rem}
.con-prefijo.sufijo>span{left:auto;right:.85rem}
.con-prefijo.sufijo>input{padding-left:.75rem;padding-right:3rem}
.campo-tope .con-prefijo{max-width:15rem}
.asis-paso .estimacion{color:var(--energia);font-weight:550}
.tarjetas-radio{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.75rem}
.radio-card{position:relative;display:flex;flex-direction:column;gap:.3rem;padding:.9rem 1rem;border:1px solid var(--borde);border-radius:var(--r-l);background:var(--panel);cursor:pointer;min-height:44px;transition:border-color var(--dur),box-shadow var(--dur),background var(--dur)}
.radio-card:hover{border-color:var(--borde3)}
.radio-card input{position:absolute;opacity:0;width:1px;height:1px;min-height:0!important}
.radio-card::after{content:"";position:absolute;top:.95rem;right:.95rem;width:16px;height:16px;box-sizing:border-box;border-radius:50%;border:1.5px solid var(--borde3);background:var(--panel);transition:border var(--dur)}
.radio-card:has(input:checked){border-color:var(--energia);background:color-mix(in srgb,var(--energia) 5%,var(--panel));box-shadow:0 0 0 3px color-mix(in srgb,var(--energia) 15%,transparent)}
.radio-card:has(input:checked)::after{border:5px solid var(--energia)}
.radio-card:has(input:focus-visible){outline:2px solid var(--foco);outline-offset:2px}
.rc-cab{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap;padding-right:1.6rem}
.rc-cab small{color:var(--suave);font-family:var(--mono);font-size:.72rem}
.rc-desc{font-size:var(--t-sm);font-weight:500;line-height:1.4}
.rc-precio{font-size:var(--t-xs);color:var(--suave);font-variant-numeric:tabular-nums;line-height:1.4}
.radio-card.compacta .rc-cab b{font-size:var(--t-sm)}
.radio-card.compacta .rc-desc{font-weight:400;color:var(--suave);font-size:var(--t-xs)}
.fila-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}
.fila-3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:1rem}
.stepper{display:flex;align-items:stretch;max-width:12rem}
.stepper button{width:2.75rem;min-width:2.75rem;height:2.75rem;min-height:2.75rem;padding:0;display:grid;place-items:center}
.stepper button:first-child{border-radius:9px 0 0 9px}
.stepper button:last-child{border-radius:0 9px 9px 0}
.stepper input{flex:1;min-width:0;margin:0;height:2.75rem;text-align:center;border-radius:0;border-left:0;border-right:0;font-variant-numeric:tabular-nums;font-weight:600;-moz-appearance:textfield;appearance:textfield}
.stepper input::-webkit-inner-spin-button,.stepper input::-webkit-outer-spin-button{-webkit-appearance:none;margin:0}
.asis-paso details{padding:0;margin:0}
.asis-paso details>summary{padding:.85rem 1rem;min-height:2.75rem;font-weight:600}
.avanzada-cuerpo{padding:.25rem 1rem 1.1rem;display:flex;flex-direction:column;gap:1.15rem}
.aviso-candado{display:flex;gap:.55rem;align-items:flex-start;margin:.75rem 0 0;font-size:var(--t-xs);line-height:1.45;color:var(--suave);padding:.65rem .8rem;border-radius:var(--r-m);background:var(--panel2);border:1px solid var(--borde)}
.aviso-candado svg{flex:none;width:15px;height:15px;color:var(--verde);margin-top:.05rem}
.revision{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:1rem;margin-bottom:1.25rem}
html:not(.asis-js) .revision{display:none}
.rev-bloque{border:1px solid var(--borde);border-radius:var(--r-l);padding:1rem 1.1rem;background:var(--panel);min-width:0}
.rev-bloque header{display:flex;justify-content:space-between;align-items:center;margin-bottom:.3rem}
.rev-bloque h5{margin:0}
.rev-bloque dl{margin:0;display:flex;flex-direction:column;gap:.6rem}
.rev-bloque dd{margin:.1rem 0 0;font-size:var(--t-sm);font-weight:500;overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.rev-bloque dd.rev-vacio{color:var(--tenue);font-weight:400;font-style:italic}
.rev-bloque dd.error{color:var(--rojo)}
.guardar-plantilla{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr);gap:1.25rem;align-items:end;padding:1.1rem 1.25rem;border-radius:var(--r-l);border:1px dashed var(--borde3);background:var(--panel2)}
.gp-texto h5{margin:0 0 .25rem;font-size:var(--t-md)}
.gp-texto p{margin:0;font-size:var(--t-sm)}
.gp-fila{display:flex;gap:.6rem;align-items:flex-end;min-width:0}
.gp-fila .campo{flex:1}
.gp-fila>button{flex:none;min-height:2.75rem;display:inline-flex;align-items:center;gap:.4rem}
.asis-barra{position:sticky;bottom:0;z-index:6;display:flex;align-items:center;gap:.75rem;margin:1.5rem -1.75rem 0;padding:.8rem 1.75rem;border-top:1px solid var(--borde);background:var(--panel);box-shadow:0 -8px 24px -12px rgba(0,0,0,.35);border-radius:0 0 var(--radio) 0}
.asis-barra button{min-height:2.75rem;height:2.75rem;display:inline-flex;align-items:center;gap:.45rem;padding:0 1rem;white-space:nowrap}
.asis-barra button[disabled],.asis-herr [disabled]{opacity:.45;cursor:not-allowed}
.asis-barra button[hidden]{display:none}
.asis-barra-estado{font-size:var(--t-xs);color:var(--suave);font-variant-numeric:tabular-nums}
.asis-barra-acc{margin-left:auto;display:flex;gap:.5rem;align-items:center}
.crear-encargo{padding:0 1.3rem!important;font-weight:650;background:var(--primario);color:var(--primario-texto);box-shadow:0 1px 2px rgba(0,0,0,.1),0 8px 20px -8px color-mix(in srgb,var(--energia) 70%,transparent)}
.crear-encargo:hover{transform:translateY(-1px)}
html:not(.asis-js) [data-anterior],html:not(.asis-js) [data-siguiente],html:not(.asis-js) .asis-barra-estado{display:none}
.asis-aplicando{display:none}
.asistente.aplicando .asis-aplicando{display:flex;position:absolute;inset:0;z-index:20;align-items:center;justify-content:center;gap:.6rem;font-weight:600;background:color-mix(in srgb,var(--panel) 55%,transparent);border-radius:var(--radio)}
.asistente.aplicando .asis-paso.activo :is(input:not([type=radio]),textarea,select,.radio-card,.plantilla-card){background:linear-gradient(90deg,var(--panel2) 20%,var(--panel) 50%,var(--panel2) 80%);background-size:220% 100%;animation:asis-brillo 1.1s linear infinite;color:transparent}
@keyframes asis-brillo{from{background-position:120% 0}to{background-position:-120% 0}}
.asis-spinner{width:18px;height:18px;border-radius:50%;border:2px solid var(--borde3);border-top-color:var(--energia);animation:asis-gira .7s linear infinite}
@keyframes asis-gira{to{transform:rotate(360deg)}}
body:has(.asistente) .toasts{bottom:5.75rem}
html:has(.asistente){scroll-padding-bottom:6rem}
.asis-dialogo{border:1px solid var(--borde);border-radius:var(--r-l);padding:1.3rem 1.4rem;width:min(92vw,27rem);background:var(--panel);color:var(--texto);box-shadow:var(--sombra3)}
.asis-dialogo[open]{animation:asis-aparece .2s var(--curva)}
.asis-dialogo::backdrop{background:rgba(9,9,11,.5);-webkit-backdrop-filter:blur(2px);backdrop-filter:blur(2px)}
.asis-dialogo h4{display:flex;gap:.55rem;align-items:center;margin:0 0 .5rem;font-size:var(--t-lg)}
.asis-dialogo h4 svg{width:20px;height:20px;color:var(--rojo)}
.asis-dialogo p{margin:0 0 1.2rem;color:var(--suave);font-size:var(--t-sm);line-height:1.5}
.dlg-acc{display:flex;justify-content:flex-end;gap:.5rem}
.dlg-acc button{min-height:2.75rem;display:inline-flex;align-items:center;gap:.4rem}
@media(max-width:1180px){.asis-grid,.asis-grid-contrato{grid-template-columns:1fr}.asis-consejo,.asis-lateral{position:static}.revision{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:900px){.asis-cuerpo{grid-template-columns:1fr}
.asis-nav{border-right:0;border-bottom:1px solid var(--borde);padding:.6rem .75rem;overflow-x:auto;scrollbar-width:none}
.asis-nav ol{position:static;flex-direction:row;gap:.25rem}
.asis-nav li{flex:1 0 auto}
.asis-nav li:not(:last-child)::after{display:none}
.asis-nav a{flex-direction:column;align-items:center;text-align:center;gap:.3rem;padding:.45rem .5rem}
.asis-nav-txt{padding:0}
.asis-nav-txt small{display:none}
.asis-nav-txt b{font-size:.72rem}
.tarjetas-radio,.fila-3{grid-template-columns:1fr}
.guardar-plantilla{grid-template-columns:1fr}
.asis-barra{border-radius:0 0 var(--radio) var(--radio)}}
@media(max-width:640px){.asis-cab{flex-direction:column;align-items:stretch;padding:1.1rem 1rem 1rem;gap:.9rem}
.asis-progreso{width:100%}
.asis-form{padding:1.1rem 1rem 0}
.revision,.fila-2{grid-template-columns:1fr}
.asis-herr{margin-left:0;width:100%}
.asis-rapido{flex:1}
.asis-rapido select{min-width:0;width:100%}
.plantillas-rejilla{grid-template-columns:1fr}
.plantilla-card.en-blanco{min-height:0;padding:1rem}
.gp-fila{flex-direction:column;align-items:stretch}
.asis-barra{margin:1.25rem -1rem 0;padding:.6rem 1rem calc(.6rem + env(safe-area-inset-bottom));gap:.5rem}
.asis-barra-estado{display:none}
.asis-barra-acc{flex:1;gap:.4rem}
.asis-barra [data-anterior],.asis-barra [data-guardar-barra],.asis-barra [data-siguiente]{width:2.75rem;padding:0;justify-content:center;flex:none}
.asis-barra [data-anterior] span,.asis-barra [data-guardar-barra] span,.asis-barra [data-siguiente] span{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.asis-barra .crear-encargo{flex:1;justify-content:center;padding:0 .8rem!important;order:3}
.asis-barra [data-siguiente]{order:2}
.asis-cab h3{font-size:1.375rem}}
@media(max-width:480px){.asis-nav{padding:.5rem}
.asis-nav ol{gap:.15rem}
.asis-nav li{flex:0 0 auto}
.asis-nav li:has(a[aria-current=step]){flex:1 1 auto}
.asis-nav a{flex-direction:row;padding:.4rem;gap:.45rem}
.asis-nav a:not([aria-current=step]) .asis-nav-txt{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.asis-nav-txt b{font-size:var(--t-sm)}}
@media(pointer:coarse){.chip,.enlace-btn{min-height:2.75rem}}
@media(prefers-reduced-motion:reduce){.asis-js .asis-paso.activo,.alcance,.asis-dialogo[open]{animation:none}
.asis-barra-prog i,.plantilla-card,.zona-soltar,.asis-nav a,.asis-num{transition:none}
.plantilla-card:hover,.crear-encargo:hover,.zona-soltar.arrastrando{transform:none}
.asistente.aplicando .asis-paso.activo :is(input:not([type=radio]),textarea,select,.radio-card,.plantilla-card){animation:none}
.asis-spinner{animation-duration:2.4s}}
"""

_JS_ASISTENTE = r"""
(function () {
  var raiz = document.querySelector('[data-asistente]');
  var datos = document.getElementById('asis-textos');
  if (!raiz || !datos) return;
  var T = JSON.parse(datos.textContent);
  var form = document.getElementById('form-encargo');
  var pasos = [].slice.call(raiz.querySelectorAll('.asis-paso'));
  var enlacesNav = [].slice.call(raiz.querySelectorAll('[data-nav-paso]'));
  var total = pasos.length, actual = 0, visitados = {};
  var reducido = window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var contrato = document.getElementById('contrato');
  var ultimoContrato = {ok: false, vacio: true, datos: null, errores: []};
  document.documentElement.classList.add('asis-js');
  form.noValidate = true;

  function fmt(s, o) {
    return String(s).replace(/\{(\w+)\}/g, function (m, k) {
      return Object.prototype.hasOwnProperty.call(o, k) ? o[k] : m;
    });
  }
  function q(sel, base) { return (base || raiz).querySelector(sel); }
  function qa(sel, base) { return [].slice.call((base || raiz).querySelectorAll(sel)); }
  function vaciar(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  function el(tag, clase, texto) {
    var e = document.createElement(tag);
    if (clase) e.className = clase;
    if (texto != null) e.textContent = texto;
    return e;
  }
  function campoDe(c) { return c.closest('.campo') || c.parentNode; }

  /* ---------- errores junto al campo ---------- */
  function marcar(c, msg) {
    c.setAttribute('aria-invalid', 'true');
    var id = (c.id || c.name) + '-error';
    var p = document.getElementById(id);
    if (!p) {
      p = el('p', 'error-campo');
      p.id = id;
      campoDe(c).appendChild(p);
      var desc = (c.getAttribute('aria-describedby') || '').split(' ')
        .filter(Boolean);
      if (desc.indexOf(id) < 0) desc.push(id);
      c.setAttribute('aria-describedby', desc.join(' '));
    }
    p.textContent = msg;
  }
  function limpiar(c) {
    c.removeAttribute('aria-invalid');
    var p = document.getElementById((c.id || c.name) + '-error');
    if (p) p.textContent = '';
  }

  /* ---------- validación del contrato (subconjunto del servidor) ---------- */
  function texto(v) { return typeof v === 'string' && v.trim() !== ''; }
  function entero(v) { return typeof v === 'number' && isFinite(v) && Math.floor(v) === v; }
  function fechaIso(v) {
    if (!texto(v)) return null;
    if (!/(Z|[+-]\d{2}:?\d{2})$/.test(v.trim())) return null;
    var d = new Date(v);
    return isNaN(d.getTime()) ? null : d;
  }
  function validarDatos(dat) {
    var e = [];
    if (!dat || typeof dat !== 'object' || Array.isArray(dat)) {
      return [T.err_objeto];
    }
    if (!texto(dat.nombre)) e.push(fmt(T.err_obligatorio, {campo: 'nombre'}));
    var a = dat.autorizacion;
    if (!a || typeof a !== 'object') {
      e.push(fmt(T.err_obligatorio, {campo: 'autorizacion'}));
    } else {
      ['referencia', 'otorgada_por', 'fecha'].forEach(function (k) {
        if (!texto(a[k])) e.push(fmt(T.err_obligatorio, {campo: 'autorizacion.' + k}));
      });
    }
    var obs = dat.objetivos;
    if (!Array.isArray(obs) || !obs.length) {
      e.push(T.err_objetivos);
    } else {
      var tipos = T.tipos_objetivo || ['ip', 'cidr', 'dominio', 'wifi', 'movil'];
      var plataformas = T.plataformas_movil || ['android', 'ios'];
      var rePaquete = new RegExp(T.re_paquete || '^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*){1,}$');
      var reSha = new RegExp(T.re_sha256 || '^[0-9a-fA-F]{64}$');
      obs.forEach(function (o, i) {
        var base = 'objetivos[' + i + ']';
        if (!o || typeof o !== 'object') { e.push(fmt(T.err_obligatorio, {campo: base})); return; }
        if (tipos.indexOf(o.tipo) < 0)
          e.push(fmt(T.err_tipo, {campo: base + '.tipo'}));
        if (!texto(o.valor)) {
          e.push(fmt(T.err_obligatorio, {campo: base + '.valor'}));
        } else if (o.tipo === 'movil' && !rePaquete.test(o.valor.trim())) {
          e.push(fmt(T.err_paquete, {campo: base + '.valor'}));
        }
        if (o.puertos !== undefined && (!Array.isArray(o.puertos) ||
            o.puertos.some(function (p) { return !entero(p) || p < 1 || p > 65535; })))
          e.push(fmt(T.err_puertos, {campo: base + '.puertos'}));
        if (o.tipo === 'movil') {
          if (plataformas.indexOf(o.plataforma) < 0)
            e.push(fmt(T.err_plataforma, {campo: base + '.plataforma'}));
          if (!texto(o.binario_sha256) || !reSha.test(o.binario_sha256.trim()))
            e.push(fmt(T.err_hash, {campo: base + '.binario_sha256'}));
          var bk = o.backend;
          if (!bk || typeof bk !== 'object' || Array.isArray(bk)) {
            e.push(fmt(T.err_backend, {campo: base + '.backend'}));
          } else {
            if (!texto(bk.host)) e.push(fmt(T.err_backend_host, {campo: base + '.backend.host'}));
            if (!entero(bk.puerto) || bk.puerto < 1 || bk.puerto > 65535)
              e.push(fmt(T.err_backend_puerto, {campo: base + '.backend.puerto'}));
          }
        }
      });
    }
    var v = dat.ventana;
    if (!v || typeof v !== 'object') {
      e.push(fmt(T.err_obligatorio, {campo: 'ventana'}));
    } else {
      var ini = fechaIso(v.inicio), fin = fechaIso(v.fin);
      if (!ini) e.push(fmt(T.err_fecha, {campo: 'ventana.inicio'}));
      if (!fin) e.push(fmt(T.err_fecha, {campo: 'ventana.fin'}));
      if (ini && fin && ini >= fin) e.push(T.err_ventana);
    }
    function acciones(campo, obligatoria) {
      var l = dat[campo];
      if (l === undefined && !obligatoria) return [];
      if (!Array.isArray(l) || (obligatoria && !l.length) ||
          l.some(function (x) { return !texto(x); })) {
        e.push(fmt(T.err_acciones, {campo: campo}));
        return [];
      }
      return l.map(function (x) { return x.trim(); });
    }
    var per = acciones('acciones_permitidas', true);
    var pro = acciones('acciones_prohibidas', false);
    var choque = per.filter(function (x) { return pro.indexOf(x) >= 0; });
    if (choque.length) e.push(fmt(T.err_conflicto, {lista: choque.join(', ')}));
    var lim = dat.limites;
    var ritmo = lim && typeof lim === 'object' ? lim.max_peticiones_por_segundo : null;
    if (!entero(ritmo) || ritmo <= 0) e.push(T.err_ritmo);
    return e;
  }
  function fecha(v) {
    var d = fechaIso(v);
    if (!d) return String(v || '');
    try {
      return d.toLocaleString(T.lang, {dateStyle: 'medium', timeStyle: 'short'});
    } catch (x) { return d.toISOString(); }
  }
  function chips(dd, lista) {
    vaciar(dd);
    if (!lista || !lista.length) { dd.appendChild(el('span', 'suave', T.ninguna)); return; }
    lista.forEach(function (x) { dd.appendChild(el('span', 'chip-alc', String(x))); });
  }
  function pintarAlcance(dat) {
    var caja = q('[data-alcance]');
    if (!dat) { caja.hidden = true; return; }
    caja.hidden = false;
    var a = dat.autorizacion || {};
    q('[data-alc="autorizacion"]').textContent =
      [a.referencia, a.otorgada_por, fecha(a.fecha)].filter(Boolean).join(' · ');
    var ul = q('[data-alc="objetivos"]');
    vaciar(ul);
    (dat.objetivos || []).forEach(function (o) {
      var li = el('li');
      li.appendChild(el('span', 'chip-tipo', String(o.tipo || '?')));
      li.appendChild(el('code', '', String(o.valor || '')));
      if (Array.isArray(o.puertos) && o.puertos.length)
        li.appendChild(el('span', 'suave', ':' + o.puertos.join(', ')));
      ul.appendChild(li);
    });
    var v = dat.ventana || {};
    q('[data-alc="ventana"]').textContent = fecha(v.inicio) + ' → ' + fecha(v.fin);
    var r = (dat.limites || {}).max_peticiones_por_segundo;
    q('[data-alc="ritmo"]').textContent = fmt(T.ritmo_valor, {n: r});
    chips(q('[data-alc="permitidas"]'), dat.acciones_permitidas);
    chips(q('[data-alc="prohibidas"]'), dat.acciones_prohibidas);
  }
  function validarContrato() {
    var caja = q('[data-validacion]'), titulo = q('[data-val-titulo]');
    var lista = q('[data-val-lista]');
    var valor = contrato.value.trim();
    var res = {ok: false, vacio: !valor, datos: null, errores: []};
    vaciar(lista);
    if (!valor) {
      caja.dataset.estado = 'vacio';
      titulo.textContent = T.val_vacio;
      contrato.removeAttribute('aria-invalid');
      pintarAlcance(null);
      ultimoContrato = res;
      return res;
    }
    try {
      res.datos = JSON.parse(valor);
      res.errores = validarDatos(res.datos);
    } catch (x) {
      res.errores = [fmt(T.err_json, {detalle: x.message})];
    }
    res.ok = !res.errores.length;
    caja.dataset.estado = res.ok ? 'ok' : 'error';
    titulo.textContent = res.ok ? T.val_ok : fmt(T.val_errores, {n: res.errores.length});
    res.errores.slice(0, 12).forEach(function (m) { lista.appendChild(el('li', '', m)); });
    if (res.ok) contrato.removeAttribute('aria-invalid');
    else contrato.setAttribute('aria-invalid', 'true');
    pintarAlcance(res.ok ? res.datos : null);
    ultimoContrato = res;
    return res;
  }

  /* ---------- validación por paso ---------- */
  function validarPaso(n, mostrar) {
    var p = pasos[n - 1], ok = true, primero = null;
    qa('input,textarea,select', p).forEach(function (c) {
      if (c.type === 'file' || c.type === 'hidden' || c.disabled || c.id === 'contrato') return;
      if (!c.checkValidity()) {
        ok = false;
        if (!primero) primero = c;
        if (mostrar) marcar(c, c.validationMessage);
      } else {
        limpiar(c);
      }
    });
    if (n === 3) {
      var r = validarContrato();
      if (!r.ok) {
        ok = false;
        if (!primero) primero = contrato;
        if (r.vacio && mostrar) {
          contrato.setAttribute('aria-invalid', 'true');
          q('[data-validacion]').dataset.estado = 'error';
          q('[data-val-titulo]').textContent = T.contrato_falta;
        }
      }
    }
    return {ok: ok, primero: primero};
  }
  function estadoNav(n, estado) {
    var a = enlacesNav[n - 1];
    if (!a) return;
    a.dataset.estado = estado || '';
    var s = q('[data-nav-estado]', a);
    if (s) s.textContent = estado === 'ok' ? ' · ' + T.listo_paso :
      estado === 'error' ? ' · ' + T.con_error : '';
  }
  function refrescarNav() {
    for (var n = 1; n <= total; n++) {
      if (!visitados[n] || n === actual) { if (n !== actual) estadoNav(n, ''); continue; }
      estadoNav(n, validarPaso(n, false).ok ? 'ok' : 'error');
    }
    if (actual) estadoNav(actual, '');
  }

  /* ---------- navegación ---------- */
  function ir(n, enfocar) {
    n = Math.max(1, Math.min(total, n));
    if (actual) visitados[actual] = true;
    var antes = actual;
    actual = n;
    pasos.forEach(function (p, i) {
      var activo = i + 1 === n;
      p.classList.toggle('activo', activo);
      p.classList.toggle('desde-atras', activo && antes > n);
    });
    enlacesNav.forEach(function (a, i) {
      if (i + 1 === n) a.setAttribute('aria-current', 'step');
      else a.removeAttribute('aria-current');
    });
    var txt = fmt(T.paso_de, {n: n, total: total});
    q('[data-progreso-texto]').textContent = txt + ' · ' + T['p' + n];
    q('[data-estado-paso]').textContent = txt;
    var barra = q('.asis-barra-prog');
    barra.setAttribute('aria-valuenow', n);
    barra.setAttribute('aria-valuetext', txt + ' · ' + T['p' + n]);
    q('.asis-barra-prog i').style.width = (100 * n / total) + '%';
    q('[data-anterior]').disabled = n === 1;
    q('[data-siguiente]').hidden = n === total;
    raiz.dataset.paso = n;
    if (n === total) revisar();
    refrescarNav();
    if (enfocar) {
      var h = q('#asis-t' + n);
      var top = raiz.getBoundingClientRect().top;
      if (top < 0 || top > window.innerHeight * 0.6)
        raiz.scrollIntoView({behavior: reducido ? 'auto' : 'smooth', block: 'start'});
      if (h) h.focus({preventScroll: true});
    }
  }
  function siguiente() {
    var r = validarPaso(actual, true);
    if (!r.ok) {
      estadoNav(actual, 'error');
      if (r.primero) r.primero.focus();
      return;
    }
    ir(actual + 1, true);
  }
  raiz.addEventListener('click', function (e) {
    var a = e.target.closest('[data-ir]');
    if (a && raiz.contains(a)) { e.preventDefault(); ir(+a.dataset.ir, true); return; }
    if (e.target.closest('[data-siguiente]')) { siguiente(); return; }
    if (e.target.closest('[data-anterior]')) { ir(actual - 1, true); return; }
    var b = e.target.closest('[data-paso-num]');
    if (b) {
      var inp = document.getElementById(b.getAttribute('aria-controls'));
      if (!inp) return;
      if (+b.dataset.pasoNum > 0) inp.stepUp(); else inp.stepDown();
      inp.dispatchEvent(new Event('input', {bubbles: true}));
      return;
    }
    var ch = e.target.closest('[data-categoria]');
    if (ch) {
      var cat = document.getElementById('categoria');
      cat.value = ch.dataset.categoria;
      cat.dispatchEvent(new Event('input', {bubbles: true}));
      return;
    }
    var g = e.target.closest('[data-gestionar]');
    if (g) {
      var on = !raiz.classList.contains('gestionando');
      raiz.classList.toggle('gestionando', on);
      g.setAttribute('aria-pressed', on ? 'true' : 'false');
      g.textContent = on ? g.dataset.textoListo : g.dataset.textoGestionar;
      return;
    }
    if (e.target.closest('[data-formatear]')) {
      try {
        contrato.value = JSON.stringify(JSON.parse(contrato.value), null, 2);
        validarContrato();
      } catch (x) { validarContrato(); contrato.focus(); }
      return;
    }
    if (e.target.closest('[data-aplicar]')) raiz.classList.add('aplicando');
  });
  var selRapido = document.getElementById('sel-plantilla');
  if (selRapido) selRapido.addEventListener('change', function () {
    if (selRapido.value) raiz.classList.add('aplicando');
  });

  /* Enter en un campo de una línea avanza de paso en vez de enviar. */
  form.addEventListener('keydown', function (e) {
    var c = e.target;
    if (e.key !== 'Enter' || e.isComposing || c.tagName !== 'INPUT' ||
        ['submit', 'button', 'file', 'radio', 'checkbox'].indexOf(c.type) >= 0) return;
    e.preventDefault();
    if (c.id === 'plantilla_nombre') { q('[data-guardar]').click(); return; }
    if (actual < total) siguiente();
  });

  /* ---------- campos vivos ---------- */
  var temporizador = null;
  form.addEventListener('input', function (e) {
    var c = e.target;
    if (c.getAttribute('aria-invalid') === 'true' && c.id !== 'contrato' && c.checkValidity()) limpiar(c);
    if (c.id === 'contrato') {
      clearTimeout(temporizador);
      temporizador = setTimeout(function () { validarContrato(); refrescarNav(); }, 180);
    }
    if (c.dataset && c.id && q('[data-contador="' + c.id + '"]')) contador(c);
    if (c.id === 'categoria') marcarChips();
    if (c.id === 'presupuesto' || c.name === 'modelo') estimar();
    if (c.id === 'plantilla_nombre' && c.value.trim()) limpiar(c);
  });
  form.addEventListener('change', function (e) {
    if (e.target.name === 'modelo') estimar();
  });
  function contador(c) {
    var s = q('[data-contador="' + c.id + '"]');
    var max = +s.dataset.max;
    s.textContent = fmt(T.caracteres, {n: c.value.length, max: max});
    s.classList.toggle('cerca', c.value.length > max * 0.9);
  }
  function marcarChips() {
    var v = document.getElementById('categoria').value.trim().toLowerCase();
    qa('[data-categoria]').forEach(function (b) {
      b.setAttribute('aria-pressed', b.dataset.categoria.toLowerCase() === v ? 'true' : 'false');
    });
  }
  function numero(n, opciones) {
    try { return new Intl.NumberFormat(T.lang, opciones).format(n); }
    catch (x) { return String(Math.round(n)); }
  }
  function estimar() {
    var s = q('[data-estimacion]');
    var tope = parseFloat(document.getElementById('presupuesto').value);
    var m = (q('input[name="modelo"]:checked') || {}).value;
    var p = T.precios[m];
    if (!(tope > 0) || !p || !p.salida) { s.textContent = ''; return; }
    s.textContent = fmt(T.estimacion, {
      tokens: numero(tope / p.salida * 1e6, {notation: 'compact', maximumFractionDigits: 1}),
      modelo: p.modelo});
  }

  /* ---------- archivo: arrastrar y soltar ---------- */
  var zona = q('[data-soltar]'), estadoArchivo = q('[data-archivo-estado]');
  var entrada = document.getElementById('archivo');
  function leer(f) {
    if (!f) return;
    var lector = new FileReader();
    lector.onload = function () {
      contrato.value = String(lector.result);
      estadoArchivo.textContent = fmt(T.archivo_cargado, {nombre: f.name});
      estadoArchivo.className = 'asis-archivo-estado ok';
      validarContrato();
      refrescarNav();
    };
    lector.onerror = function () {
      estadoArchivo.textContent = T.archivo_error;
      estadoArchivo.className = 'asis-archivo-estado error';
    };
    lector.readAsText(f);
  }
  entrada.addEventListener('change', function () { leer(entrada.files[0]); });
  ['dragenter', 'dragover'].forEach(function (ev) {
    zona.addEventListener(ev, function (e) { e.preventDefault(); zona.classList.add('arrastrando'); });
  });
  ['dragleave', 'dragend', 'drop'].forEach(function (ev) {
    zona.addEventListener(ev, function () { zona.classList.remove('arrastrando'); });
  });
  zona.addEventListener('drop', function (e) {
    e.preventDefault();
    if (e.dataTransfer && e.dataTransfer.files.length) leer(e.dataTransfer.files[0]);
  });

  /* ---------- revisión ---------- */
  function valor(id) { var c = document.getElementById(id); return c ? c.value.trim() : ''; }
  function poner(clave, texto) {
    var dd = q('[data-rev="' + clave + '"]');
    if (!dd) return;
    dd.textContent = texto || T.sin_definir;
    dd.classList.toggle('rev-vacio', !texto);
  }
  function revisar() {
    poner('nombre_encargo', valor('nombre_encargo'));
    poner('categoria', valor('categoria'));
    poner('descripcion', valor('descripcion'));
    poner('objetivo', valor('objetivo'));
    var r = validarContrato(), d = r.ok ? r.datos : null;
    poner('contrato_nombre', d ? d.nombre : (r.vacio ? '' : T.contrato_falta));
    poner('contrato_objetivos', d ? d.objetivos.map(function (o) {
      return o.tipo + ' ' + o.valor + (o.puertos && o.puertos.length ? ':' + o.puertos.join(',') : '');
    }).join(' · ') : '');
    poner('contrato_ventana', d ? fecha(d.ventana.inicio) + ' → ' + fecha(d.ventana.fin) : '');
    poner('contrato_ritmo', d ? fmt(T.ritmo_valor, {n: d.limites.max_peticiones_por_segundo}) : '');
    var tope = valor('presupuesto');
    poner('presupuesto', tope ? 'US$' + tope : T.sin_tope);
    var m = (q('input[name="modelo"]:checked') || {}).value || '';
    poner('modelo', m && T.precios[m] ? m + ' · ' + T.precios[m].modelo : m);
    poner('ritmo_tareas', valor('concurrencia') + ' · ' + valor('iteraciones'));
    var min = parseInt(valor('tiempo_limite_min'), 10);
    poner('tiempo', min > 0 ? fmt(T.minutos, {n: min}) : T.sin_limite);
    var modo = (q('input[name="modo"]:checked') || {}).value;
    poner('modo', modo ? T.modos[modo] : '');
    poner('cobertura', valor('cobertura_activos') ? valor('cobertura_activos') + '%' : '');
    var u = valor('cuenta_usuario'), rol = valor('cuenta_rol');
    poner('cuenta', u ? u + (rol ? ' · ' + rol : '') : '');
    /* La contraseña nunca se muestra: solo si está definida. */
    poner('clave', document.getElementById('cuenta_clave').value ? T.clave_memoria : '');
    var dc = q('[data-rev="contrato_nombre"]');
    if (dc) dc.classList.toggle('error', !r.ok && !r.vacio);
  }

  /* ---------- envío: crear o guardar plantilla ---------- */
  form.addEventListener('submit', function (e) {
    var b = e.submitter;
    var guardar = b && b.getAttribute('formaction') === '/plantillas';
    if (guardar) {
      var nom = document.getElementById('plantilla_nombre');
      if (!nom.value.trim()) {
        e.preventDefault();
        ir(total, false);
        marcar(nom, T.nombre_falta);
        nom.focus();
        return;
      }
      if (!validarContrato().ok) {
        e.preventDefault();
        ir(3, true);
        contrato.focus();
        return;
      }
    } else {
      for (var n = 1; n <= total; n++) {
        var r = validarPaso(n, true);
        if (!r.ok) {
          e.preventDefault();
          ir(n, true);
          estadoNav(n, 'error');
          if (r.primero) r.primero.focus();
          return;
        }
      }
    }
    if (b && b.dataset.cargando) {
      var s = q('span', b);
      if (s) s.textContent = b.dataset.cargando;
    }
  });

  /* ---------- eliminar plantilla con confirmación ---------- */
  var dialogo = document.getElementById('asis-dialogo');
  qa('form[data-confirmar]', document).forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (f.dataset.confirmado === '1') return;
      e.preventDefault();
      if (!dialogo || typeof dialogo.showModal !== 'function') {
        if (window.confirm(f.dataset.confirmar)) { f.dataset.confirmado = '1'; f.submit(); }
        return;
      }
      q('[data-dialogo-texto]', dialogo).textContent = f.dataset.confirmar;
      dialogo.returnValue = '';
      dialogo.onclose = function () {
        if (dialogo.returnValue === 'si') {
          f.dataset.confirmado = '1';
          var boton = document.querySelector('[form="' + f.id + '"]');
          if (boton) { boton.classList.add('cargando'); boton.setAttribute('aria-busy', 'true'); }
          f.submit();
        }
      };
      dialogo.showModal();
    });
  });

  /* ---------- arranque ---------- */
  qa('[data-contador]').forEach(function (s) {
    var c = document.getElementById(s.dataset.contador);
    if (c) contador(c);
  });
  marcarChips();
  estimar();
  if (contrato.value.trim()) validarContrato();
  var inicial = +raiz.dataset.pasoInicial || 1;
  if (location.hash === '#plantillas') inicial = 1;
  ir(inicial, false);
  window.addEventListener('pageshow', function () { raiz.classList.remove('aplicando'); });
})();
"""


def _encargos(app: AplicacionWeb, lang: str, mensaje: str = "",
              error: str = "", consulta: dict | None = None) -> bytes:
    t = _TEXTOS[lang]
    consulta = consulta or {}
    tarjetas = []
    filas_datos = []
    resumenes = {d["id"]: d for d in app.resumenes_encargos()}
    for encargo in app.encargos_activos():
        datos = resumenes[encargo.id]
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
<div class="cab" style="display:flex;gap:.5rem;align-items:center">
{_insignia_estado(encargo.estado)}
{'<span class="insignia est-mal">⛔ detenido</span>' if encargo.detenido else ''}
{f'<span class="vivo"><i></i>{_esc(t["corriendo"])}</span>' if corriendo else ''}
</div>
<h3><a href="/encargo/{encargo.id}">#{encargo.id}
{_esc(encargo.nombre)}</a></h3>
{f'<p class="suave">{_esc(encargo.descripcion)}</p>' if encargo.descripcion else ''}
<p>{_chips_severidad(conteo) or f'<span class="tenue">{_esc(t["sin_datos"])}</span>'}</p>
<div class="metrica-fila"><span>{_esc(t['progreso'])}</span>
<strong>{datos['tareas_completadas']}/{datos['tareas_total']} {_esc(t['tareas'].lower())}</strong></div>
{_barra(100 * datos['progreso'])}
<div class="metrica-fila"><span>{_esc(t['gastado'])} · {_esc(t['tope'])}</span>
<strong>US${datos['gastado_usd']:.4f} / {tope_html}</strong></div>
{_barra(gasto_pct, 'gasto')}
<div class="metrica-fila"><span>{_esc(t['denegaciones'])}</span>
<strong>{datos['resumen']['denegaciones']}</strong></div>
<div class="pie-card"><a class="boton secundario" href="/encargo/{encargo.id}">{_esc(t['ver_todo'])} →</a></div>
</article>""")
        filas_datos.append({
            "id": encargo.id, "nombre": encargo.nombre,
            "estado": encargo.estado, "hallazgos": hallazgos,
            "tope": tope if tope is not None else -1,
            "tope_html": tope_html, "gastado": datos["gastado_usd"],
            "denegaciones": datos["resumen"]["denegaciones"]})
    claves = {
        "nombre": lambda d: d["nombre"].lower(),
        "estado": lambda d: d["estado"],
        "hallazgos": lambda d: d["hallazgos"],
        "tope": lambda d: d["tope"],
        "gastado": lambda d: d["gastado"],
        "denegaciones": lambda d: d["denegaciones"],
    }
    total_filas = len(filas_datos)
    filas_datos, orden, direccion = _ordenar(
        filas_datos, consulta, claves, "nombre")
    filas_datos, pagina, paginas, por_pagina = _paginar(
        filas_datos, consulta)
    ids_pagina = {d["id"] for d in filas_datos}
    tarjetas = [tarjeta for tarjeta, encargo in zip(
        tarjetas, app.encargos_activos())
        if encargo.id in ids_pagina]
    cab = lambda campo, etiqueta: _enlace_orden(  # noqa: E731
        "/encargos", consulta, campo, etiqueta, orden, direccion, lang)
    filas = [
        f'<tr><td><a href="/encargo/{d["id"]}">#{d["id"]} '
        f'{_esc(d["nombre"])}</a></td>'
        f'<td>{_insignia_estado(d["estado"])}</td><td>{d["hallazgos"]}</td>'
        f'<td>{d["tope_html"]}</td>'
        f'<td>US${d["gastado"]:.4f}</td>'
        f'<td>{d["denegaciones"]}</td></tr>' for d in filas_datos]
    plantilla = None
    ejemplo = (consulta.get("ejemplo") or [""])[0]
    plantilla_id = (consulta.get("plantilla") or [""])[0]
    if ejemplo:
        try:
            plantilla = app.plantilla_ejemplo(ejemplo, lang)
            mensaje = mensaje or f"{t['asis_aplicada']}: {plantilla.nombre}"
        except (ValueError, KeyError):
            ejemplo = ""
            error = error or t["sin_plantillas"]
    elif plantilla_id:
        try:
            plantilla = app.plantilla(int(plantilla_id))
            mensaje = mensaje or f"{t['asis_aplicada']}: {plantilla.nombre}"
        except (ValueError, KeyError):
            error = error or t["sin_plantillas"]
    cuerpo = f"""
{_mensajes(mensaje, error)}
<div class="aviso" role="note">{_icono('alerta')}<span>{_esc(t['advertencia'])}</span></div>
<div class="tarjetas-encargo">{''.join(tarjetas) or
 f'<section class="tarjeta">{_vacio(t["sin_encargos"], lang, "encargos")}</section>'}</div>
<section class="tarjeta"><div class="cab"><h3>{_esc(t['encargos'])}</h3>
<a class="boton" href="#nuevo">{_icono('mas')}<span>{_esc(t['asis_titulo'])}</span></a></div>
<div class="tabla-envoltura"><table>
<tr><th>{cab('nombre', t['encargos'])}</th>
<th>{cab('estado', t['estado'])}</th>
<th>{cab('hallazgos', t['hallazgos'])}</th>
<th>{cab('tope', t['tope'])}</th>
<th>{cab('gastado', t['gastado'])}</th>
<th>{cab('denegaciones', t['denegaciones'])}</th></tr>
{''.join(filas)}</table></div>
{_paginacion_html('/encargos', consulta, pagina, paginas, total_filas, por_pagina, lang)}
</section>
{_formulario_nuevo_encargo(app, lang, plantilla, ejemplo)}"""
    return _pagina(app, lang, t["encargos"], cuerpo, activa="/encargos",
                   estilos=_CSS_ASISTENTE)


def _insignia_aprobacion(estado: str, lang: str) -> str:
    t = _TEXTOS[lang]
    clase = {"pendiente": "est-curso", "aprobada": "est-ok",
             "denegada": "est-mal", "expirada": "est-neutro",
             "consumida": "est-neutro"}.get(estado, "est-neutro")
    return (f'<span class="insignia {clase}">'
            f'{_esc(t.get(estado, estado))}</span>')


def _fila_aprobacion(app: AplicacionWeb, lang: str, aprobacion,
                     nombre_encargo: str = "") -> str:
    t = _TEXTOS[lang]
    destino = aprobacion.host
    if aprobacion.puerto:
        destino += f":{aprobacion.puerto}"
    acciones = ""
    if aprobacion.estado == "pendiente":
        acciones = f"""
<div class="acciones-aprobacion">
<form method="post" action="/aprobaciones/{aprobacion.id}/aprobar">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button class="exito" type="submit">{_esc(t['aprobar'])}</button></form>
<form method="post" action="/aprobaciones/{aprobacion.id}/denegar">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button class="peligro" type="submit">{_esc(t['denegar'])}</button></form>
</div>"""
    return f"""
<tr class="{'aprobacion-pendiente' if aprobacion.estado == 'pendiente' else ''}">
<td>#{aprobacion.id}</td>
<td><a href="/encargo/{aprobacion.encargo_id}">#{aprobacion.encargo_id}
{_esc(nombre_encargo)}</a></td>
<td><code>{_esc(aprobacion.accion)}</code></td>
<td>{_esc(destino)}</td>
<td>{_esc(_redactar(aprobacion.descripcion, 240))}</td>
<td>{_insignia_aprobacion(aprobacion.estado, lang)}</td>
<td>{_esc(aprobacion.expira[:16].replace('T', ' '))}</td>
<td>{_esc(_redactar(aprobacion.motivo, 240))}</td>
<td>{acciones}</td></tr>"""


def _aprobaciones(app: AplicacionWeb, lang: str, consulta: dict,
                  mensaje: str = "", error: str = "") -> bytes:
    t = _TEXTOS[lang]
    estado_sel = (consulta.get("estado") or [""])[0]
    encargo_sel = (consulta.get("encargo") or [""])[0]
    q = (consulta.get("q") or [""])[0].strip().lower()
    nombres = {e.id: e.nombre for e in app.encargos_activos()}
    todas = app.aprobaciones()
    filtradas = []
    for a in todas:
        if estado_sel and a.estado != estado_sel:
            continue
        if encargo_sel and str(a.encargo_id) != encargo_sel:
            continue
        if q and q not in " ".join([
                a.accion, a.host, a.descripcion, a.estado,
                nombres.get(a.encargo_id, "")]).lower():
            continue
        filtradas.append(a)
    claves = {
        "id": lambda a: a.id,
        "accion": lambda a: a.accion,
        "destino": lambda a: a.host,
        "estado": lambda a: a.estado,
        "expira": lambda a: a.expira,
    }
    filtradas, orden, direccion = _ordenar(
        filtradas, consulta, claves, "id")
    if "orden" not in consulta:
        filtradas.sort(key=lambda a: a.id, reverse=True)
        orden, direccion = "id", "desc"
    pagina_filas, pagina, paginas, por_pagina = _paginar(
        filtradas, consulta)
    filas = "".join(
        _fila_aprobacion(app, lang, a, nombres.get(a.encargo_id, ""))
        for a in pagina_filas) or (
        f'<tr><td class="suave" colspan="9">'
        f'{_esc(t["sin_aprobaciones"])}</td></tr>')
    opciones_estado = "".join(
        f'<option value="{e}"{" selected" if e == estado_sel else ""}>'
        f'{_esc(t[e])}</option>'
        for e in ("pendiente", "aprobada", "denegada", "expirada",
                  "consumida"))
    opciones_encargo = "".join(
        f'<option value="{eid}"'
        f'{" selected" if str(eid) == encargo_sel else ""}>'
        f'#{eid} {_esc(nombre)}</option>'
        for eid, nombre in nombres.items())
    pendientes = sum(1 for a in todas if a.estado == "pendiente")
    cab = lambda campo, etiqueta: _enlace_orden(  # noqa: E731
        "/aprobaciones", consulta, campo, etiqueta, orden, direccion,
        lang)
    cuerpo = f"""
{_mensajes(mensaje, error)}
<div class="aviso" role="note">{_icono('alerta')}<span>{_esc(t['aprobaciones_ayuda'])}</span></div>
<div class="kpis">{_kpi(t['pendiente'], str(pendientes), '', 'aprobaciones', 'ambar')}</div>
<section class="tarjeta"><h3>{_esc(t['filtrar'])}</h3>
<form method="get" action="/aprobaciones"><div class="fila-form">
<div><label>{_esc(t['buscar_btn'])}</label>
<input name="q" type="search" value="{_esc(q)}"></div>
<div><label>{_esc(t['estado'])}</label><select name="estado">
<option value="">{_esc(t['todos'])}</option>{opciones_estado}</select></div>
<div><label>{_esc(t['encargo'])}</label><select name="encargo">
<option value="">{_esc(t['todos'])}</option>{opciones_encargo}</select></div>
<div style="flex:0"><button type="submit">{_esc(t['filtrar'])}</button></div>
</div></form></section>
<section class="tarjeta"><h3>{_esc(t['aprobaciones'])}
({len(filtradas)} / {len(todas)})</h3>
<div class="tabla-envoltura"><table>
<tr><th>{cab('id', '#')}</th><th>{_esc(t['encargo'])}</th>
<th>{cab('accion', t['accion'])}</th><th>{cab('destino', t['destino'])}</th>
<th>{_esc(t['descripcion'])}</th><th>{cab('estado', t['estado'])}</th>
<th>{cab('expira', t['expira'])}</th><th>{_esc(t['motivo'])}</th><th></th></tr>
{filas}</table></div>
{_paginacion_html('/aprobaciones', consulta, pagina, paginas, len(filtradas), por_pagina, lang)}
</section>"""
    return _pagina(app, lang, t["aprobaciones"], cuerpo,
                   activa="/aprobaciones")


def _formulario_solicitar_aprobacion(app: AplicacionWeb, lang: str,
                                     encargo_id: int) -> str:
    """Solicitud manual: solo objetivos/acciones del contrato."""
    t = _TEXTOS[lang]
    try:
        contrato = app.orquestador.contrato_de(encargo_id)
    except Exception:
        return ""
    objetivos = "".join(
        f'<option value="{_esc(o.bssid or o.valor)}">'
        f'{_esc(o.valor)}</option>' for o in contrato.objetivos)
    acciones = "".join(
        f'<option value="{_esc(a)}">{_esc(a)}</option>'
        for a in sorted(contrato.acciones_permitidas))
    puerto = (contrato.objetivos[0].puertos[0]
              if contrato.objetivos and contrato.objetivos[0].puertos
              else "")
    return f"""
<section class="tarjeta"><h3>{_esc(t['solicitar_aprobacion'])}</h3>
<p class="suave">{_esc(t['aprobaciones_ayuda'])}</p>
<form method="post" action="/encargo/{encargo_id}/aprobaciones">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div class="fila-form">
<div><label>{_esc(t['destino'])}</label>
<select name="host">{objetivos}</select></div>
<div><label>{_esc(t['accion'])}</label>
<select name="accion">{acciones}</select></div>
<div><label>Puerto</label>
<input name="puerto" type="number" min="1" max="65535" value="{puerto}"></div>
<div><label>{_esc(t['ttl_minutos'])}</label>
<input name="ttl_minutos" type="number" min="1" max="1440" value="30"></div>
</div>
<label>{_esc(t['descripcion'])}</label>
<input name="descripcion" maxlength="500">
<div class="fila-acciones"><button type="submit">
{_esc(t['solicitar_aprobacion'])}</button></div>
</form></section>"""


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
    meta = "".join(
        f'<div><dt>{_esc(k)}</dt><dd>{v}</dd></div>' for k, v in (
            (t['encargo'], f'<a href="/encargo/{dato["encargo_id"]}">'
                           f'#{dato["encargo_id"]} {_esc(dato["encargo_nombre"])}</a>'),
            (t['destino'], f'<code>{_esc(destino)}</code>'),
            ("CWE", _esc(h.cwe) if h.cwe else "—"),
            ("CVSS", (f'<strong>{h.cvss_base:.1f}</strong>'
                      f' <code class="suave">{_esc(h.cvss_vector or "")}</code>'
                      if h.cvss_base is not None else "—")),
            (t['clase'], f'<span class="chip">{_esc(dato["clase"])}</span>'),
            (t['prioridad'], f'<strong>{_esc(defensa["prioridad"]["nivel"])}</strong>'
                             f' · {_esc(defensa["prioridad"]["plazo_sugerido"])}'),
            (t['verif_etiqueta'], (
                f'<span class="insignia verificado">✓ {_esc(t["verificado"])}</span>'
                f' · {_esc(_metodo_verif(lang, h.metodo_verificacion))}'
                + (f' · {_esc(h.detalle_verificacion)}'
                   if h.detalle_verificacion else '')
                if h.verificado else "—")),
            (t['estado'], _esc(h.estado))))
    insignia_ver = (
        f'<span class="insignia verificado">✓ {_esc(t["verificado"])}</span> '
        if h.verificado else "")
    return f"""
<details id="h-{h.id}" class="informe-h"><summary>{_insignia_sev(h.severidad)}
{insignia_ver}<span class="informe-titulo">{_esc(h.titulo)}</span>
<span class="suave">({_esc(destino)}{' · ' + _esc(h.cwe) if h.cwe else ''} ·
{_esc(dato['clase'])} · {_esc(defensa['prioridad']['nivel'])} ·
{_esc(h.estado)})</span></summary>
<div class="informe-cuerpo">
<dl class="informe-meta">{meta}</dl>
{f'<section><h4>{_esc(t["descripcion_impacto"])}</h4><p>{_esc(h.descripcion)}</p></section>' if h.descripcion else ''}
{f'<section><h4>{_esc(t["evidencia_h"])}</h4><pre>{_esc(_redactar(h.evidencia, 4000))}</pre></section>' if h.evidencia else ''}
<div class="informe-dos">
<section class="informe-ataque"><h4>{_esc(t['como_se_ataca'])}</h4><ol>{pasos}</ol>
<p><code>{_esc(forma['comando'])}</code></p>
<p><strong>{_esc(t['confirma'])}:</strong> {_esc(forma['confirmacion'])}</p></section>
<section class="informe-correccion"><h4>{_esc(t['como_se_corrige'])}</h4><ul>{correccion}</ul></section>
</div>
<section class="informe-defensa"><h4>{_esc(t['defensa'])}</h4>
<p>{_esc(t['prioridad'])}:
<strong>{_esc(defensa['prioridad']['nivel'])}</strong>
· {_esc(defensa['prioridad']['plazo_sugerido'])}</p>
<h5>{_esc(t['deteccion'])}</h5>
<pre>{_esc(defensa['regla_deteccion'])}</pre></section>
{_intercambio_hallazgo_html(app, lang, h)}
{_aprobar_prueba_html(app, lang, h)}
{_retest_html(app, lang, h)}
</div>
</details>"""


def _retest_html(app: AplicacionWeb, lang: str, h) -> str:
    """Botón «Re-probar corrección» (W23) en hallazgos abiertos/confirmados.

    Si ya está corregido, muestra una insignia en vez del botón."""
    t = _TEXTOS[lang]
    if h.estado == "corregido":
        return (f'<section class="informe-retest">'
                f'<span class="insignia verificado">{_icono("check")} '
                f'{_esc(t["retest_corregido_insignia"])}</span></section>')
    if h.estado not in ("abierto", "confirmado"):
        return ""
    return (
        f'<section class="informe-retest"><form method="post" '
        f'action="/hallazgo/{h.id}/retest" '
        f'onsubmit="return confirm(this.dataset.confirma)" '
        f'data-confirma="{_esc(t["retest_confirma"])}">'
        f'<input type="hidden" name="csrf" value="{app.csrf()}">'
        f'<button class="secundario" type="submit" '
        f'title="{_esc(t["retest_ayuda"])}">'
        f'{_icono("check")} {_esc(t["retest_btn"])}</button>'
        f'<span class="suave">{_esc(t["retest_ayuda"])}</span>'
        f'</form></section>')


def _intercambio_hallazgo_html(app: AplicacionWeb, lang: str, h) -> str:
    """Cita el intercambio HTTP probatorio del hallazgo (W11)."""
    try:
        ix = app.intercambio_de_hallazgo(h.id)
    except Exception:
        ix = None
    if not ix:
        return ""
    t = _TEXTOS[lang]
    codigo = f" → HTTP {ix['estado']}" if ix["estado"] is not None else ""
    return (
        f'<section class="informe-intercambio"><h4>'
        f'{_esc(t["tr_intercambios"])}</h4>'
        f'<p><code>{_esc(ix["metodo"])} {_esc(_redactar(ix["url"], 300))}'
        f'{_esc(codigo)}</code></p>'
        f'<button type="button" class="sec" data-ir-intercambio="{ix["id"]}">'
        f'{_esc(t["tr_peticion"])} / {_esc(t["tr_respuesta"])}</button>'
        f'</section>')


def _aprobar_prueba_html(app: AplicacionWeb, lang: str, h) -> str:
    """Botón «Aprobar siguiente prueba» solo en hallazgos confirmados.

    Crea una aprobación de un solo uso y lleva al detalle del encargo,
    donde el contador del punto 1 muestra el avance en vivo y el botón
    de parada queda siempre visible."""
    if h.estado != "confirmado":
        return ""
    t = _TEXTOS[lang]
    return (
        f'<section class="informe-aprobar"><form method="post" '
        f'action="/hallazgo/{h.id}/aprobar">'
        f'<input type="hidden" name="csrf" value="{app.csrf()}">'
        f'<button class="exito" type="submit" '
        f'title="{_esc(t["aprobar_prueba_ayuda"])}">'
        f'{_icono("rayo")} {_esc(t["aprobar_prueba"])}</button>'
        f'<span class="suave">{_esc(t["aprobar_prueba_ayuda"])}</span>'
        f'</form></section>')


def _programaciones(app: AplicacionWeb, lang: str, mensaje: str = "",
                    error: str = "") -> bytes:
    t = _TEXTOS[lang]
    progs = app.programaciones()
    nombres = {e.id: e.nombre for e in app.encargos_activos()}
    activas = sum(1 for p in progs if p.activa)
    cadencias = {"diaria": t["cadencia_diaria"],
                 "semanal": t["cadencia_semanal"],
                 "horas": t["cadencia_horas"]}
    opciones_encargo = "".join(
        f'<option value="{eid}">#{eid} {_esc(nombre)}</option>'
        for eid, nombre in nombres.items())
    opciones_cadencia = "".join(
        f'<option value="{c}">{_esc(txt)}</option>'
        for c, txt in cadencias.items())
    if progs:
        filas = ""
        for p in progs:
            estado_txt = t["schedule_active_ui"] if p.activa \
                else t["schedule_paused_ui"]
            clase_est = "est-ok" if p.activa else "est-neutro"
            accion_alt = t["pausar"] if p.activa else t["reanudar"]
            sim = (f' <span class="insignia est-neutro">'
                   f'{_esc(t["simulacion"])}</span>') if p.simulacion else ""
            filas += f"""<tr>
<td class="mono">#{p.id}</td>
<td>#{p.encargo_id} {_esc(nombres.get(p.encargo_id, "—"))}{sim}</td>
<td>{_esc(cadencias.get(p.cadencia, p.cadencia))}</td>
<td class="mono">{_esc(_fecha_corta(p.proxima))}</td>
<td class="mono suave">{_esc(_fecha_corta(p.ultima) or "—")}</td>
<td><span class="insignia {clase_est}">{_esc(estado_txt)}</span></td>
<td class="fila-acciones">
<form method="post" action="/programaciones/{p.id}/alternar" style="display:inline">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button type="submit" class="secundario">{_esc(accion_alt)}</button></form>
<form method="post" action="/programaciones/{p.id}/eliminar" style="display:inline"
 onsubmit="return confirm('{_esc(t["confirmar_eliminar"])}')">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button type="submit" class="peligro">{_esc(t["eliminar"])}</button></form>
</td></tr>"""
        tabla = f"""<section class="tarjeta"><h3>{_esc(t["programaciones"])}
 ({len(progs)})</h3>
<div class="tabla-envoltura"><table>
<tr><th>#</th><th>{_esc(t["encargo"])}</th><th>{_esc(t["cadencia"])}</th>
<th>{_esc(t["proxima"])}</th><th>{_esc(t["ultima"])}</th>
<th>{_esc(t["estado"])}</th><th></th></tr>
{filas}</table></div></section>"""
    else:
        tabla = (f'<section class="tarjeta"><p class="suave">'
                 f'{_esc(t["prog_vacia"])}</p></section>')
    formulario = f"""<section class="tarjeta"><h3>{_esc(t["prog_nueva"])}</h3>
<form method="post" action="/programaciones/crear"><div class="fila-form">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div><label>{_esc(t["encargo"])}</label>
<select name="encargo_id" required>{opciones_encargo}</select></div>
<div><label>{_esc(t["cadencia"])}</label>
<select name="cadencia">{opciones_cadencia}</select></div>
<div><label>{_esc(t["prog_horas"])}</label>
<input name="horas" type="number" min="1" max="8760" value="24"></div>
<div style="flex:0;align-self:flex-end"><label>
<input type="checkbox" name="simular" value="1"> {_esc(t["simulacion"])}</label></div>
<div style="flex:0;align-self:flex-end"><button type="submit">
{_esc(t["prog_crear_btn"])}</button></div>
</div></form></section>"""
    cuerpo = f"""
{_mensajes(mensaje, error)}
<div class="aviso" role="note">{_icono('reloj')}<span>{_esc(t["prog_ayuda"])}</span></div>
<div class="kpis">{_kpi(t["programaciones"], str(len(progs)), '', 'reloj', '')}
{_kpi(t["schedule_active_ui"], str(activas), '', 'reloj', 'verde')}</div>
{formulario}
{tabla}"""
    return _pagina(app, lang, t["programaciones"], cuerpo,
                   activa="/programaciones")


def _alertas(app: AplicacionWeb, lang: str, mensaje: str = "",
             error: str = "") -> bytes:
    t = _TEXTOS[lang]
    avisos = app.alertas()
    nombres = {e.id: e.nombre for e in app.encargos_activos()}
    no_leidas = sum(1 for a in avisos if not a.leida)
    if avisos:
        tarjetas = ""
        for a in avisos:
            clase = "" if a.leida else " alerta-nueva"
            enc = (f'<a href="/encargo/{a.encargo_id}">#{a.encargo_id} '
                   f'{_esc(nombres.get(a.encargo_id, ""))}</a>'
                   if a.encargo_id else "")
            boton = "" if a.leida else (
                f'<form method="post" action="/alertas/{a.id}/leida"'
                f' style="display:inline">'
                f'<input type="hidden" name="csrf" value="{app.csrf()}">'
                f'<button type="submit" class="secundario">'
                f'{_esc(t["marcar_leida"])}</button></form>')
            tarjetas += f"""<div class="alerta-item{clase}">
<div class="alerta-cab">{_insignia_sev(a.severidad)}
<strong>{_esc(a.titulo)}</strong>
<span class="suave mono" style="margin-left:auto">{_esc(_fecha_corta(a.creado))}</span></div>
<p class="suave">{_esc(a.detalle)}</p>
<div class="alerta-pie">{enc}{boton}</div></div>"""
        lista = f'<section class="tarjeta">{tarjetas}</section>'
    else:
        lista = (f'<section class="tarjeta"><p class="suave">'
                 f'{_esc(t["alerts_empty_ui"])}</p></section>')
    acciones = ""
    if no_leidas:
        acciones = f"""<form method="post" action="/alertas/leidas">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button type="submit" class="secundario">
{_esc(t["marcar_todas"])}</button></form>"""
    cuerpo = f"""
{_mensajes(mensaje, error)}
<div class="aviso" role="note">{_icono('alerta')}<span>{_esc(t["alerts_ayuda"])}</span></div>
<div class="kpis">{_kpi(t["alertas"], str(len(avisos)), '', 'alertas', '')}
{_kpi(t["no_leidas"], str(no_leidas), '', 'alerta',
      'rojo' if no_leidas else 'verde')}</div>
<div class="fila-acciones">{acciones}</div>
{lista}"""
    return _pagina(app, lang, t["alertas"], cuerpo, activa="/alertas")


def _cve_kev(app: AplicacionWeb, lang: str, consulta: dict) -> bytes:
    from .cve_kev import correlacionar_encargo
    t = _TEXTOS[lang]
    encargos = app.encargos_activos()
    seleccionado = (consulta.get("encargo") or [""])[0]
    if not seleccionado and encargos:
        seleccionado = str(encargos[-1].id)
    intel = None
    if seleccionado:
        try:
            app.encargo_de_empresa(int(seleccionado))
            intel = correlacionar_encargo(app.estado, int(seleccionado))
        except (ValueError, KeyError):
            intel = None
    opciones = "".join(
        f'<option value="{e.id}"'
        f'{" selected" if str(e.id) == seleccionado else ""}>'
        f'#{e.id} {_esc(e.nombre)}</option>' for e in encargos)
    selector = f"""<section class="tarjeta"><h3>{_esc(t['encargo'])}</h3>
<form method="get" action="/cve"><div class="fila-form">
<div><label>{_esc(t['encargo'])}</label><select name="encargo"
 onchange="this.form.submit()">{opciones}</select></div>
<div style="flex:0"><button type="submit">{_esc(t['filtrar'])}</button></div>
</div></form></section>"""
    if intel is None:
        bloque = (f'<section class="tarjeta"><p class="suave">'
                  f'{_esc(t["sin_encargos"])}</p></section>')
    elif not intel["total"]:
        bloque = (f'<section class="tarjeta"><p class="suave">'
                  f'{_esc(t["cve_sin"])}</p></section>')
    else:
        filas = ""
        for c in intel["coincidencias"]:
            destino = _esc(c["host"] + (f":{c['puerto']}"
                                        if c["puerto"] else ""))
            banner = _esc(c["version"] or c["servicio"] or "—")
            kev = (f'<span class="insignia sev-critica">KEV</span>'
                   if c["kev"] else '<span class="suave">—</span>')
            filas += (f'<tr><td class="mono">{_esc(c["id"])}</td>'
                      f'<td>{kev}</td>'
                      f'<td>{_insignia_sev(c["severidad"])}</td>'
                      f'<td class="mono">{banner}</td>'
                      f'<td class="mono">{destino}</td>'
                      f'<td class="suave">{_esc(c["desc"])}</td></tr>')
        bloque = f"""<section class="tarjeta">
<h3>{_esc(t['cve'])}
<span class="insignia est-neutro">{intel['total']}</span>
<span class="insignia sev-critica">KEV {intel['kev']}</span></h3>
<div class="tabla-envoltura"><table>
<tr><th>CVE</th><th>KEV</th><th>{_esc(t['severidad'])}</th>
<th>{_esc(t['cve_servicio'])}</th><th>{_esc(t['destino'])}</th>
<th>{_esc(t['descripcion'])}</th></tr>{filas}</table></div>
<p class="suave">{_esc(t['cve_corte'])}: {_esc(intel['fecha_corte'])}</p>
</section>"""
    cuerpo = f"""
<div class="aviso" role="note">{_icono('cve')}<span>{_esc(t['cve_ayuda'])}</span></div>
{selector}
{bloque}"""
    return _pagina(app, lang, t["cve"], cuerpo, activa="/cve")


def _cumplimiento(app: AplicacionWeb, lang: str, consulta: dict) -> bytes:
    from .cumplimiento import resumen_cumplimiento
    t = _TEXTOS[lang]
    encargos = app.encargos_activos()
    seleccionado = (consulta.get("encargo") or [""])[0]
    if not seleccionado and encargos:
        seleccionado = str(encargos[-1].id)
    resumen = None
    if seleccionado:
        try:
            app.encargo_de_empresa(int(seleccionado))
            resumen = resumen_cumplimiento(app.estado, int(seleccionado))
        except (ValueError, KeyError):
            resumen = None
    opciones = "".join(
        f'<option value="{e.id}"'
        f'{" selected" if str(e.id) == seleccionado else ""}>'
        f'#{e.id} {_esc(e.nombre)}</option>' for e in encargos)
    selector = f"""<section class="tarjeta"><h3>{_esc(t['encargo'])}</h3>
<form method="get" action="/cumplimiento"><div class="fila-form">
<div><label>{_esc(t['encargo'])}</label><select name="encargo"
 onchange="this.form.submit()">{opciones}</select></div>
<div style="flex:0"><button type="submit">{_esc(t['filtrar'])}</button></div>
</div></form></section>"""
    bloques = ""
    if resumen is None:
        bloques = (f'<section class="tarjeta"><p class="suave">'
                   f'{_esc(t["sin_encargos"])}</p></section>')
    elif not resumen["total_hallazgos"]:
        bloques = (f'<section class="tarjeta"><p class="suave">'
                   f'{_esc(t["cumpl_sin_brechas"])}</p></section>')
    else:
        for _clave, marco in resumen["marcos"].items():
            filas = ""
            for c in marco["controles"]:
                enlaces = ", ".join(
                    f'<a href="/encargo/{seleccionado}#h-{h["id"]}">'
                    f'#{h["id"]}</a>' for h in c["hallazgos"][:12])
                filas += (f'<tr><td class="mono">{_esc(c["id"])}</td>'
                          f'<td>{_esc(c["etiqueta"])}</td>'
                          f'<td>{_insignia_sev(c["severidad_max"])}</td>'
                          f'<td>{len(c["hallazgos"])}</td>'
                          f'<td class="suave">{enlaces}</td></tr>')
            if not filas:
                cuerpo_marco = (f'<p class="suave">'
                                f'{_esc(t["cumpl_sin_controles"])}</p>')
            else:
                cuerpo_marco = f"""<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['cumpl_control'])}</th><th>{_esc(t['descripcion'])}</th>
<th>{_esc(t['severidad'])}</th><th>{_esc(t['hallazgos'])}</th>
<th></th></tr>{filas}</table></div>"""
            bloques += f"""<section class="tarjeta">
<h3>{_esc(marco['nombre'])}
<span class="insignia est-neutro">{marco['total_controles']}</span></h3>
{cuerpo_marco}</section>"""
    cuerpo = f"""
<div class="aviso" role="note">{_icono('cumplimiento')}<span>{_esc(t['cumpl_ayuda'])}</span></div>
{selector}
{bloques}"""
    return _pagina(app, lang, t["cumplimiento"], cuerpo,
                   activa="/cumplimiento")


def _hallazgos(app: AplicacionWeb, lang: str, consulta: dict) -> bytes:
    t = _TEXTOS[lang]
    severidad = (consulta.get("severidad") or [""])[0]
    clase = (consulta.get("clase") or [""])[0]
    encargo_sel = (consulta.get("encargo") or [""])[0]
    q = (consulta.get("q") or [""])[0].strip().lower()
    encargos = app.encargos_activos()
    total_todos = app.estado.conteos_hallazgos(empresa_id=app.empresa_activa_id)["total"]
    clases = sorted(app.kpis()["por_clase"])
    orden_pedido = (consulta.get("orden") or ["severidad"])[0]
    orden_sql = {"severidad": "severidad", "titulo": "titulo",
                 "encargo": "encargo"}.get(orden_pedido, "severidad")
    por_pagina = _entero_consulta(consulta, "por_pagina", 25, 5, 200)
    pagina_pedida = _entero_consulta(consulta, "pagina", 1, 1, 100000)
    resultado = app.hallazgos_pagina(
        limite=por_pagina,
        desplazamiento=(pagina_pedida - 1) * por_pagina,
        encargo_id=int(encargo_sel) if encargo_sel.isdigit() else None,
        severidad=severidad or None, texto=q, clase=clase or None,
        orden=orden_sql)
    filtrados = resultado["filas"]
    total_filtrados = resultado["total"]
    paginas = max(1, math.ceil(total_filtrados / por_pagina))
    pagina = min(pagina_pedida, paginas)
    if pagina != pagina_pedida:
        resultado = app.hallazgos_pagina(
            limite=por_pagina,
            desplazamiento=(pagina - 1) * por_pagina,
            encargo_id=int(encargo_sel) if encargo_sel.isdigit() else None,
            severidad=severidad or None, texto=q, clase=clase or None,
            orden=orden_sql)
        filtrados = resultado["filas"]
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
    conteo = resultado["por_severidad"]
    claves = {
        "severidad": lambda d: (
            ORDEN_SEVERIDAD[d["hallazgo"].severidad], d["hallazgo"].id),
        "titulo": lambda d: d["hallazgo"].titulo.lower(),
        "clase": lambda d: d["clase"],
        "cwe": lambda d: d["hallazgo"].cwe or "",
        "encargo": lambda d: d["encargo_id"],
        "prioridad": lambda d: d["defensa"]["prioridad"]["nivel"],
    }
    orden = orden_pedido if orden_pedido in claves else "severidad"
    direccion = (consulta.get("direccion") or ["asc"])[0]
    if direccion == "desc" and orden in ("titulo", "encargo", "clase",
                                         "cwe", "prioridad"):
        filtrados = list(reversed(filtrados))
    cab = lambda campo, etiqueta: _enlace_orden(  # noqa: E731
        "/hallazgos", consulta, campo, etiqueta, orden, direccion, lang)
    detalle = "".join(
        _detalle_hallazgo(app, lang, d) for d in filtrados) or (
        _vacio(t["sin_hallazgos"], lang))
    filas = "".join(
        f'<tr><td>{_insignia_sev(d["hallazgo"].severidad)}</td>'
        f'<td><a href="#h-{d["hallazgo"].id}">'
        f'{_esc(d["hallazgo"].titulo[:130])}</a></td>'
        f'<td><span class="chip">{_esc(d["clase"])}</span></td>'
        f'<td><code>{_esc(d["hallazgo"].cwe or "—")}</code></td>'
        f'<td><a href="/encargo/{d["encargo_id"]}">'
        f'#{d["encargo_id"]}</a></td>'
        f'<td><strong>{_esc(d["defensa"]["prioridad"]["nivel"])}</strong></td></tr>'
        for d in filtrados) or (
        f'<tr><td class="suave" colspan="6">{_esc(t["sin_hallazgos"])}</td></tr>')
    donut = _grafico_donut(
        [(_sev(s), conteo.get(s, 0), _COLORES_SEV[s]) for s in SEVERIDADES],
        str(total_filtrados), t["hallazgos"].lower())
    cuerpo = f"""
<div class="rejilla dos-uno">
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
<div style="flex:0"><button type="submit">{_esc(t['filtrar'])}</button></div>
</div></form>
<p class="suave"><strong style="color:var(--texto)">{total_filtrados} / {total_todos}</strong>
{_esc(t['hallazgos'].lower())} · {_chips_severidad(conteo)}</p></section>
<section class="tarjeta"><h3>{_esc(t['por_severidad'])}</h3>{donut}</section>
</div>
<section class="tarjeta"><div class="tabla-envoltura"><table>
<tr><th>{cab('severidad', t['severidad'])}</th>
<th>{cab('titulo', t['hallazgos'])}</th>
<th>{cab('clase', t['clase'])}</th><th>{cab('cwe', 'CWE')}</th>
<th>{cab('encargo', t['encargo'])}</th>
<th>{cab('prioridad', t['prioridad'])}</th></tr>{filas}</table></div>
{_paginacion_html('/hallazgos', consulta, pagina, paginas, total_filtrados, por_pagina, lang)}
</section>
<section class="tarjeta" id="informe"><div class="cab"><h3>{_esc(t['informe_hallazgos'])}</h3>
<span class="derecha">{total_filtrados} {_esc(t['hallazgos'].lower())}</span></div>{detalle}</section>"""
    return _pagina(app, lang, t["hallazgos"], cuerpo, activa="/hallazgos")


# ---------------------------------------------------------- grafo (Fase 10)
# Red interactiva: layout de fuerzas determinista anclado por tipo,
# endpoints agrupados por prefijo de ruta (expandibles), aristas
# curvas con flecha, leyenda, filtros por tipo/severidad, zoom/pan y
# panel de detalle al clic. JS propio inline (la CSP ya permite
# script-src 'unsafe-inline' y no hay recursos externos); las
# etiquetas van escapadas en HTML y el panel se pinta con textContent.

_ORDEN_TIPO_GRAFO = ("objetivo", "ad_dominio", "ad_usuario",
                     "ad_grupo", "ad_equipo", "ad_gpo", "ad_ou",
                     "servicio", "endpoint", "hallazgo",
                     "credencial_laboratorio")
_RADIO_TIPO_GRAFO = {"objetivo": 17.0, "servicio": 15.0,
                     "endpoint": 11.0, "hallazgo": 12.0,
                     "credencial_laboratorio": 14.0,
                     "ad_dominio": 17.0, "ad_usuario": 12.0,
                     "ad_grupo": 14.0, "ad_equipo": 13.0,
                     "ad_gpo": 13.0, "ad_ou": 12.0}
_ANCHO_GRAFO, _ALTO_GRAFO = 1280, 800
_MAX_NODOS_GRAFO = 400  # límite de render; la tabla sigue completa
_UMBRAL_GRUPO_ENDPOINT = 3   # prefijos con >=3 endpoints se colapsan
_MAX_GRUPO_ENDPOINT = 14     # grupos mayores se subdividen un nivel
_CONTADOR_GRAFO = itertools.count(1)
# Diseños del grafo que se cambian en la página (el servidor dibuja
# "flujo"; los demás se calculan en el navegador sobre los mismos nodos).
_DISENOS_GRAFO = ("flujo", "radial", "viva", "arbol", "constelacion",
                  "terminal", "nucleo", "ataque", "matriz", "circuito",
                  "radar", "telarana")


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


_FILAS_MAX_GRAFO = 15      # filas por subcolumna antes de abrir otra
_HUECO_V_GRAFO = 46.0      # separación vertical mínima en una subcolumna
_PASO_SUBCOLUMNA = 150.0   # separación entre subcolumnas de un tipo
_PASO_COLUMNA = 190.0      # separación entre columnas de tipos distintos


def _empaquetar(objetivos: list[float], hueco: float, superior: float,
                inferior: float) -> list[float]:
    """Coloca valores ordenados lo más cerca posible de su objetivo
    respetando un hueco mínimo y los márgenes (1D, determinista)."""
    ys: list[float] = []
    for i, objetivo in enumerate(objetivos):
        ys.append(max(objetivo, superior if i == 0 else ys[-1] + hueco))
    for i in range(len(ys) - 1, -1, -1):
        tope = inferior if i == len(ys) - 1 else ys[i + 1] - hueco
        ys[i] = min(ys[i], tope)
    if ys and ys[0] < superior:  # no cabe: reparto uniforme
        paso = (inferior - superior) / max(len(ys) - 1, 1)
        ys = [superior + i * paso for i in range(len(ys))]
    return ys


def _layout_grafo(nodos: list[dict], pares: list[tuple],
                  radios: dict) -> tuple[dict, float, float]:
    """Columnas por tipo de izquierda a derecha, sin solapes.

    objetivo → servicio → endpoint → hallazgo → credencial. Cada nodo
    se coloca a la altura media de sus vecinos (barrido de ida y
    vuelta, menos cruces) con un hueco mínimo; una banda de más de
    15 nodos se reparte en subcolumnas en zigzag. Así cada arista
    fluye hacia la derecha y se ve a dónde va. Sin aleatoriedad:
    misma entrada, mismo dibujo. Devuelve (posiciones, ancho, alto).
    """
    if not nodos:
        return {}, float(_ANCHO_GRAFO), float(_ALTO_GRAFO)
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
    subcolumnas = {t: max(1, math.ceil(len(por_tipo[t])
                                       / _FILAS_MAX_GRAFO))
                   for t in tipos}
    filas = max(math.ceil(len(por_tipo[t]) / subcolumnas[t])
                for t in tipos)
    alto = max(float(_ALTO_GRAFO) - 80, 170 + _HUECO_V_GRAFO * filas)
    superior, inferior = 70.0, alto - 80
    columna_x: dict[str, float] = {}
    x = 90.0
    for tipo in tipos:
        columna_x[tipo] = x
        x += (subcolumnas[tipo] - 1) * _PASO_SUBCOLUMNA + _PASO_COLUMNA
    ancho = max(float(_ANCHO_GRAFO) - 180, x + 60)

    y: dict[object, float] = {}
    for tipo in tipos:
        lista = sorted(por_tipo[tipo], key=lambda n: (
            -len(vecinos[n["id"]]), str(n["etiqueta"]), str(n["id"])))
        por_tipo[tipo] = lista
        for i, nodo in enumerate(lista):
            y[nodo["id"]] = superior + (inferior - superior) * (
                (i + 0.5) / len(lista))

    def colocar(tipo: str) -> None:
        lista = por_tipo[tipo]
        objetivo = {}
        for nodo in lista:
            ys = [y[v] for v in vecinos[nodo["id"]] if v in y]
            objetivo[nodo["id"]] = sum(ys) / len(ys) if ys \
                else y[nodo["id"]]
        lista.sort(key=lambda n: (objetivo[n["id"]], y[n["id"]],
                                  str(n["id"])))
        nuevas = _empaquetar([objetivo[n["id"]] for n in lista],
                             _HUECO_V_GRAFO / subcolumnas[tipo],
                             superior, inferior)
        for nodo, valor in zip(lista, nuevas):
            y[nodo["id"]] = valor

    for _ in range(4):
        for tipo in tipos:
            colocar(tipo)
        for tipo in reversed(tipos):
            colocar(tipo)
    posiciones = {}
    for tipo in tipos:
        for i, nodo in enumerate(por_tipo[tipo]):
            sub = i % subcolumnas[tipo]
            posiciones[nodo["id"]] = (
                round(columna_x[tipo] + sub * _PASO_SUBCOLUMNA, 1),
                round(y[nodo["id"]], 1))
    return posiciones, ancho, alto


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
    if x2 - x1 > r_origen + r_destino + 30:
        # Curva en S izquierda→derecha: Q hasta el punto medio y T
        # (reflejo suave) hasta el destino; sale y entra horizontal.
        sx, ex = x1 + r_origen + 3, x2 - r_destino - 9
        mx, my = (sx + ex) / 2, (y1 + y2) / 2
        d = (f"M{sx:.1f} {y1:.1f} Q{sx + (ex - sx) * 0.25:.1f} "
             f"{y1:.1f} {mx:.1f} {my:.1f} T{ex:.1f} {y2:.1f}")
        return d, (mx, my)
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
  // Motor del grafo de activos: ocho diseños (flujo, radial, red viva,
  // árbol, constelación, terminal hacker, núcleo Prime y mapa de
  // ataque) con transición animada entre posiciones,
  // partículas por las aristas, camino iluminado, etiquetas según zoom y
  // recarga en sitio que conserva diseño, zoom, filtros y selección.
  // Sin dependencias ni recursos externos; los textos se pintan con
  // textContent y los elementos SVG se clonan de un molde del servidor.
  if (window.__grafoOptimus) { window.__grafoOptimus.escanear(); return; }

  var CLAVE_DISENO = "op-grafo-diseno";
  var DISENOS = ["flujo", "radial", "viva", "arbol", "constelacion",
                 "terminal", "nucleo", "ataque", "matriz", "circuito",
                 "radar", "telarana"];
  // Etapa del mapa de ataque: objetivo → servicio → endpoint → hallazgo
  // → credencial (los nodos de directorio cuentan como servicio).
  function etapa(tipo) {
    if (tipo === "objetivo") { return 0; }
    if (tipo === "servicio" || tipo.indexOf("ad_") === 0) { return 1; }
    if (tipo === "hallazgo") { return 3; }
    if (tipo === "credencial_laboratorio") { return 4; }
    return 2;
  }
  var RANGO = { objetivo: 0, ad_dominio: 1, ad_usuario: 2,
                ad_grupo: 3, ad_equipo: 4, ad_gpo: 5, ad_ou: 6,
                servicio: 7, endpoint: 8, hallazgo: 9,
                credencial_laboratorio: 10 };
  var GRANDE = 220;          // nodos visibles a partir de los que se degrada
  var MAX_PARTICULAS = 220;
  var reducido = !!(window.matchMedia
    && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  function rango(tipo) { return tipo in RANGO ? RANGO[tipo] : 5; }
  function comparar(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
  function suavizar(k) {
    return k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2;
  }
  function aleatorio(semilla) {
    var s = (semilla >>> 0) || 1;
    return function () {
      s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0;
      return s / 4294967296;
    };
  }
  function hash(texto) {
    var h = 2166136261;
    for (var i = 0; i < texto.length; i++) {
      h ^= texto.charCodeAt(i); h = Math.imul(h, 16777619);
    }
    return h >>> 0;
  }
  function leerDiseno() {
    try {
      var d = window.sessionStorage.getItem(CLAVE_DISENO);
      return DISENOS.indexOf(d) >= 0 ? d : "flujo";
    } catch (e) { return "flujo"; }
  }
  function guardarDiseno(d) {
    try { window.sessionStorage.setItem(CLAVE_DISENO, d); } catch (e) {}
  }
  function f1(v) { return (Math.round(v * 10) / 10).toString(); }

  var instancias = new Map();

  function iniciar(raiz, previo) {
    var datos = JSON.parse(raiz.querySelector(".grafo-datos").textContent);
    var textos = datos.textos, nodosDatos = datos.nodos;
    var svg = raiz.querySelector(".grafo-svg");
    var lienzo = raiz.querySelector(".grafo-lienzo");
    var capaGuias = raiz.querySelector(".grafo-guias");
    var capaParticulas = raiz.querySelector(".grafo-particulas");
    var capaEtapas = raiz.querySelector(".grafo-etapas");
    var molde = capaParticulas ? capaParticulas.querySelector(".molde") : null;
    var panel = raiz.querySelector(".grafo-detalle-cuerpo");
    var escenario = raiz.querySelector(".grafo-escenario");
    var destruido = false;

    // ---------------------------------------------------------- modelo
    var nodos = [], porId = {};
    raiz.querySelectorAll(".nodo").forEach(function (el) {
      var m = /translate\(\s*([-\d.]+)[\s,]+([-\d.]+)\s*\)/.exec(
        el.getAttribute("transform") || "");
      var x = m ? parseFloat(m[1]) : 0, y = m ? parseFloat(m[2]) : 0;
      var texto = el.querySelector(".etiqueta-nodo");
      var dato = nodosDatos[el.dataset.id] || {};
      var completo = texto ? texto.textContent : "";
      if (el.dataset.tipo !== "credencial_laboratorio" && dato.etiqueta) {
        completo = dato.etiqueta;
      }
      var n = {
        id: el.dataset.id, el: el, tipo: el.dataset.tipo,
        rango: rango(el.dataset.tipo),
        r: parseFloat(el.dataset.r) || 12,
        x: x, y: y, bx: x, by: y,
        texto: texto, completo: completo, extra: "", limite: -1,
        espacio: 170,
        original: texto ? { x: texto.getAttribute("x"),
                            y: texto.getAttribute("y"),
                            a: texto.getAttribute("text-anchor") } : null,
        fase: (hash(el.dataset.id) % 6283) / 1000,
        visible: el.style.display !== "none", visBase: true,
        visto: el.style.display !== "none"
      };
      nodos.push(n); porId[n.id] = n;
    });
    var aristas = [];
    raiz.querySelectorAll(".arista").forEach(function (el) {
      var a = {
        el: el, o: porId[el.dataset.origen], d: porId[el.dataset.destino],
        rel: el.dataset.relacion, base: el.querySelector(".base"),
        flujo: el.querySelector(".flujo"),
        conteo: el.querySelector(".conteo-arista"),
        color: el.style.getPropertyValue("--c").trim() || "#94a3b8",
        redundante: el.classList.contains("redundante"),
        segs: null, visible: true, visBase: true, i: aristas.length
      };
      if (a.o && a.d) { aristas.push(a); }
    });
    var visibles = nodos.filter(function (n) { return n.visible; });
    var entrantes = {}, salientes = {};
    var grande = false;

    var estado = {
      diseno: "flujo", seleccionado: null, pausado: reducido,
      expandidos: new Set(), plegados: new Set(),
      trabajando: raiz.classList.contains("trabajando")
    };
    var escala = 1, tx = 0, ty = 0;
    var vbActual = (function () {
      var b = svg.viewBox.baseVal;
      return { x: b.x, y: b.y, w: b.width || 1280, h: b.height || 800 };
    })();
    var ultimoArbol = null, guias = [], ultimaFirma = "";

    // ------------------------------------------------------ vista/zoom
    function fijarVb(v) {
      vbActual = { x: v.x, y: v.y, w: v.w, h: v.h };
      svg.setAttribute("viewBox", f1(v.x) + " " + f1(v.y) + " "
                       + f1(v.w) + " " + f1(v.h));
    }
    function aplicarTransform() {
      lienzo.setAttribute("transform", "translate(" + f1(tx) + " " + f1(ty)
                          + ") scale(" + (Math.round(escala * 1000) / 1000)
                          + ")");
      programarEtiquetas();
    }
    function aSvg(clienteX, clienteY) {
      var m = svg.getScreenCTM();
      if (!m) { return { x: 0, y: 0, f: 1 }; }
      var p = svg.createSVGPoint();
      p.x = clienteX; p.y = clienteY;
      var q = p.matrixTransform(m.inverse());
      return { x: q.x, y: q.y, f: 1 / (m.a || 1) };
    }
    function zoom(factor, cx, cy) {
      var nueva = Math.min(8, Math.max(0.2, escala * factor));
      var razon = nueva / escala;
      tx = cx - (cx - tx) * razon;
      ty = cy - (cy - ty) * razon;
      escala = nueva;
      aplicarTransform();
    }
    svg.addEventListener("wheel", function (evento) {
      evento.preventDefault();
      var p = aSvg(evento.clientX, evento.clientY);
      zoom(Math.exp(-evento.deltaY * 0.0016), p.x, p.y);
    }, { passive: false });

    var punteros = new Map(), movido = 0, pinzaPrevia = 0;
    svg.addEventListener("pointerdown", function (evento) {
      // La captura se pide al empezar a arrastrar, no aquí: capturar
      // en pointerdown desvía el clic al SVG y el nodo no lo recibe.
      punteros.set(evento.pointerId,
        { x: evento.clientX, y: evento.clientY });
      movido = 0; pinzaPrevia = 0;
    });
    svg.addEventListener("pointermove", function (evento) {
      if (!punteros.has(evento.pointerId)) { return; }
      var previo = punteros.get(evento.pointerId);
      var dx = evento.clientX - previo.x, dy = evento.clientY - previo.y;
      punteros.set(evento.pointerId,
        { x: evento.clientX, y: evento.clientY });
      movido += Math.abs(dx) + Math.abs(dy);
      if (movido > 6 && !svg.hasPointerCapture(evento.pointerId)) {
        try { svg.setPointerCapture(evento.pointerId); } catch (e) {}
      }
      if (punteros.size === 1) {
        var p = aSvg(evento.clientX, evento.clientY);
        tx += dx * p.f; ty += dy * p.f;
        aplicarTransform();
      } else if (punteros.size === 2) {
        var pts = Array.from(punteros.values());
        var distancia = Math.hypot(pts[0].x - pts[1].x,
                                   pts[0].y - pts[1].y);
        if (pinzaPrevia > 0) {
          var c = aSvg((pts[0].x + pts[1].x) / 2, (pts[0].y + pts[1].y) / 2);
          zoom(distancia / pinzaPrevia, c.x, c.y);
        }
        pinzaPrevia = distancia;
      }
    });
    function soltar(evento) { punteros.delete(evento.pointerId); }
    svg.addEventListener("pointerup", soltar);
    svg.addEventListener("pointercancel", soltar);
    // Telaraña viva: el cursor empuja los nodos cercanos (sin arrastrar).
    svg.addEventListener("pointermove", function (evento) {
      if (estado.diseno !== "telarana" || punteros.size) {
        raton = null; return;
      }
      var p = aSvg(evento.clientX, evento.clientY);
      raton = [(p.x - tx) / escala, (p.y - ty) / escala];
      asegurar();
    });
    svg.addEventListener("pointerleave", function () { raton = null; });
    raiz.querySelectorAll("[data-zoom]").forEach(function (boton) {
      boton.addEventListener("click", function () {
        var accion = boton.dataset.zoom;
        if (accion === "restablecer") {
          animarA(null, { vb: ajustarVb(posicionesActuales()),
                          zoom: { e: 1, tx: 0, ty: 0 }, dur: 450 });
        } else if (accion === "pantalla") {
          if (document.fullscreenElement) { document.exitFullscreen(); }
          else if (escenario.requestFullscreen) {
            escenario.requestFullscreen();
          }
        } else {
          zoom(accion === "mas" ? 1.35 : 1 / 1.35,
               vbActual.x + vbActual.w / 2, vbActual.y + vbActual.h / 2);
        }
      });
    });
    function alCambiarTamano() { programarEtiquetas(); }
    window.addEventListener("resize", alCambiarTamano);
    document.addEventListener("fullscreenchange", alCambiarTamano);

    // ------------------------------------------------------ etiquetas
    // Tamaño de letra constante en pantalla: al acercar hay más espacio
    // y la etiqueta se muestra completa; al alejar se simplifica.
    var etiquetasPendiente = false;
    function programarEtiquetas() {
      if (etiquetasPendiente) { return; }
      etiquetasPendiente = true;
      requestAnimationFrame(function () {
        etiquetasPendiente = false;
        if (!destruido) { etiquetas(); }
      });
    }
    function etiquetas() {
      var m = svg.getScreenCTM();
      var ef = escala * (m ? m.a : 1);
      if (!ef || !isFinite(ef)) { ef = 1; }
      var fs = Math.min(11.5, 10.6 / ef);
      lienzo.style.setProperty("--fs", fs.toFixed(2) + "px");
      raiz.classList.toggle("lod-lejos", ef < 0.48);
      raiz.classList.toggle("lod-cerca", ef >= 1.4);
      nodos.forEach(function (n) {
        if (!n.texto || !n.visible) { return; }
        var limite = Math.max(10, Math.floor(n.espacio / (fs * 0.58)));
        if (n.completo.length <= limite) { limite = 9999; }
        if (limite === n.limite) { return; }
        n.limite = limite;
        var s = n.completo;
        if (s.length > limite) { s = s.slice(0, limite - 1) + "…"; }
        n.texto.textContent = s + n.extra;
      });
    }
    function etiquetaEn(n, x, y, ancla, giro, espacio) {
      if (!n.texto) { return; }
      n.texto.setAttribute("x", f1(x));
      n.texto.setAttribute("y", f1(y));
      n.texto.setAttribute("text-anchor", ancla);
      if (giro) { n.texto.setAttribute("transform", "rotate(" + giro + ")"); }
      else { n.texto.removeAttribute("transform"); }
      n.espacio = espacio;
      n.limite = -1;
    }
    function colocarEtiquetas(calc) {
      var diseno = calc.diseno;
      visibles.forEach(function (n) {
        if (!n.texto) { return; }
        if (diseno === "flujo") {
          var o = n.original;
          etiquetaEn(n, parseFloat(o.x || 0), parseFloat(o.y || 0),
                     o.a || "middle", 0, o.a === "start" ? 178 : 112);
        } else if (diseno === "terminal" || diseno === "ataque"
                   || diseno === "circuito") {
          etiquetaEn(n, n.r + 8, 4, "start", 0,
                     diseno === "terminal" ? 132 : 150);
        } else if (diseno === "radial" || diseno === "nucleo"
                   || diseno === "radar") {
          var ang = calc.angulos ? calc.angulos[n.id] : undefined;
          if (ang === undefined) {
            etiquetaEn(n, 0, n.r + 15, "middle", 0, 130);
            return;
          }
          var c = Math.cos(ang), s = Math.sin(ang);
          if (c > 0.25) {
            etiquetaEn(n, n.r + 7, 4, "start", 0, 150);
          } else if (c < -0.25) {
            etiquetaEn(n, -(n.r + 7), 4, "end", 0, 150);
          } else {
            etiquetaEn(n, 0, s > 0 ? n.r + 15 : -(n.r + 7), "middle", 0, 110);
          }
        } else if (diseno === "arbol") {
          if (calc.hojas && calc.hojas.has(n.id)) {
            etiquetaEn(n, n.r + 6, 4, "start", 0, ANCHO_COL - n.r - 14);
          } else {
            etiquetaEn(n, n.r + 7, 4, "start", 0, 120);
          }
        } else {
          etiquetaEn(n, 0, n.r + 14, "middle", 0,
                     diseno === "constelacion" ? 135 : 125);
        }
      });
      etiquetas();
    }

    // ------------------------------------------------- visibilidad
    function oculta(filtro) {
      var conjunto = new Set();
      raiz.querySelectorAll("[data-filtro-" + filtro + "]")
        .forEach(function (caja) {
          if (!caja.checked) { conjunto.add(caja.value); }
        });
      return conjunto;
    }
    function conRedundantes() {
      return raiz.classList.contains("con-redundantes");
    }
    function arbolDe(lista, usarBase) {
      var dentro = new Set(lista.map(function (n) { return n.id; }));
      var vecinos = {}, hijos = {}, padre = {};
      lista.forEach(function (n) { vecinos[n.id] = []; hijos[n.id] = []; });
      aristas.forEach(function (a) {
        var vale = usarBase ? a.visBase : a.visible;
        if (vale && a.o !== a.d && dentro.has(a.o.id) && dentro.has(a.d.id)) {
          vecinos[a.o.id].push(a.d); vecinos[a.d.id].push(a.o);
        }
      });
      var orden = lista.slice().sort(function (p, q) {
        return p.rango - q.rango || comparar(p.completo, q.completo)
          || comparar(p.id, q.id);
      });
      // Padre: el vecino de nivel inmediato inferior (endpoint antes que
      // servicio para un hallazgo). Nunca forma ciclos.
      orden.forEach(function (n) {
        var mejor = null;
        vecinos[n.id].forEach(function (v) {
          if (v.rango >= n.rango) { return; }
          if (!mejor || v.rango > mejor.rango
              || (v.rango === mejor.rango
                  && comparar(v.completo, mejor.completo) < 0)) {
            mejor = v;
          }
        });
        if (mejor) { padre[n.id] = mejor; hijos[mejor.id].push(n); }
      });
      Object.keys(hijos).forEach(function (k) {
        hijos[k].sort(function (p, q) {
          return p.rango - q.rango || comparar(p.completo, q.completo);
        });
      });
      var raices = orden.filter(function (n) { return !padre[n.id]; });
      return { padre: padre, hijos: hijos, raices: raices };
    }
    function visibilidad(reubicarDespues) {
      var tipos = oculta("tipo"), sevs = oculta("severidad");
      var rels = oculta("relacion");
      var base = [];
      nodos.forEach(function (n) {
        var el = n.el, vis = true;
        if (tipos.has(n.tipo)) { vis = false; }
        if (el.dataset.severidad && sevs.has(el.dataset.severidad)) {
          vis = false;
        }
        if (el.classList.contains("miembro")) {
          vis = vis && estado.expandidos.has(el.dataset.grupo);
        }
        if (el.dataset.grupoPropio) {
          vis = vis && !estado.expandidos.has(n.id);
        }
        n.visBase = vis;
        if (vis) { base.push(n); }
      });
      aristas.forEach(function (a) {
        a.visBase = a.o.visBase && a.d.visBase && !rels.has(a.rel)
          && (!a.redundante || conRedundantes());
      });
      // Árbol: ramas plegadas con doble clic.
      var plegadoOculto = new Set();
      nodos.forEach(function (n) {
        if (n.extra) { n.extra = ""; n.limite = -1; }
        n.el.classList.remove("plegado");
      });
      if (estado.diseno === "arbol" && estado.plegados.size) {
        var t = arbolDe(base, true);
        estado.plegados.forEach(function (id) {
          var n = porId[id];
          if (!n || !n.visBase || plegadoOculto.has(id)) { return; }
          var cuenta = 0;
          (function bajar(m) {
            (t.hijos[m.id] || []).forEach(function (h) {
              plegadoOculto.add(h.id); cuenta += 1; bajar(h);
            });
          })(n);
          if (cuenta) {
            n.extra = " (+" + cuenta + ")"; n.limite = -1;
            n.el.classList.add("plegado");
          }
        });
      }
      visibles = [];
      nodos.forEach(function (n) {
        n.visible = n.visBase && !plegadoOculto.has(n.id);
        n.el.style.display = n.visible ? "" : "none";
        if (n.visible) { visibles.push(n); }
      });
      entrantes = {}; salientes = {};
      aristas.forEach(function (a) {
        var mostrar = a.o.visible && a.d.visible && !rels.has(a.rel);
        a.el.style.display = mostrar ? "" : "none";
        a.visible = mostrar && (!a.redundante || conRedundantes());
        if (a.visible) {
          (entrantes[a.d.id] = entrantes[a.d.id] || []).push(a);
          (salientes[a.o.id] = salientes[a.o.id] || []).push(a);
        }
      });
      var agrupar = raiz.querySelector("[data-agrupar]");
      if (agrupar) {
        var total = raiz.querySelectorAll("[data-grupo-propio]").length;
        agrupar.checked = estado.expandidos.size === 0;
        agrupar.indeterminate = estado.expandidos.size > 0
          && estado.expandidos.size < total;
      }
      grande = visibles.length > GRANDE;
      raiz.classList.toggle("grafo-grande", grande);
      var firma = visibles.map(function (n) { return n.id; }).join("|");
      var cambio = firma !== ultimaFirma;
      ultimaFirma = firma;
      if (reubicarDespues && cambio) { reubicar({}); }
      if (estado.seleccionado && !(porId[estado.seleccionado] || {}).visible) {
        estado.seleccionado = null; pintarPanel(null);
      }
      resaltar(estado.seleccionado, true);
    }

    // ------------------------------------------------------ diseños
    function disenoRadial(lista) {
      var t = arbolDe(lista, false);
      var hojas = {}, total = 0, angulos = {};
      function contar(n) {
        var s = 0;
        t.hijos[n.id].forEach(function (h) { s += contar(h); });
        hojas[n.id] = Math.max(1, s);
        return hojas[n.id];
      }
      t.raices.forEach(function (r) { total += contar(r); });
      function repartir(n, inicio, fin) {
        angulos[n.id] = (inicio + fin) / 2;
        var acumulado = inicio;
        t.hijos[n.id].forEach(function (h) {
          var tramo = (fin - inicio) * hojas[h.id] / hojas[n.id];
          repartir(h, acumulado, acumulado + tramo);
          acumulado += tramo;
        });
      }
      var acumulado = -Math.PI / 2;
      t.raices.forEach(function (r) {
        var tramo = 2 * Math.PI * hojas[r.id] / Math.max(total, 1);
        repartir(r, acumulado, acumulado + tramo);
        acumulado += tramo;
      });
      var porRango = {};
      lista.forEach(function (n) {
        (porRango[n.rango] = porRango[n.rango] || []).push(n);
      });
      var rangos = Object.keys(porRango).map(Number)
        .sort(function (a, b) { return a - b; });
      var pos = {}, radioPrevio = 0, anillos = [], centro = {};
      rangos.forEach(function (k, indice) {
        var grupo = porRango[k];
        if (indice === 0 && grupo.length === 1) {
          pos[grupo[0].id] = [0, 0]; centro[grupo[0].id] = true;
          return;
        }
        var perimetro = 0;
        grupo.forEach(function (n) { perimetro += 2 * n.r + 26; });
        var radio = Math.max(radioPrevio + (radioPrevio ? 150 : 170),
                             perimetro / (2 * Math.PI));
        grupo.sort(function (p, q) { return angulos[p.id] - angulos[q.id]; });
        var angs = grupo.map(function (n) { return angulos[n.id]; });
        var minimos = grupo.map(function (n) { return (2 * n.r + 26) / radio; });
        for (var i = 1; i < angs.length; i++) {
          var hueco = (minimos[i - 1] + minimos[i]) / 2;
          if (angs[i] - angs[i - 1] < hueco) { angs[i] = angs[i - 1] + hueco; }
        }
        if (angs.length > 1) {
          var cierre = (minimos[0] + minimos[angs.length - 1]) / 2;
          var exceso = angs[angs.length - 1] - (angs[0] + 2 * Math.PI - cierre);
          if (exceso > 0) {
            for (i = 0; i < angs.length; i++) {
              angs[i] -= exceso * i / (angs.length - 1);
            }
          }
        }
        grupo.forEach(function (n, j) {
          angulos[n.id] = angs[j];
          pos[n.id] = [radio * Math.cos(angs[j]), radio * Math.sin(angs[j])];
        });
        anillos.push(radio);
        radioPrevio = radio;
      });
      Object.keys(centro).forEach(function (id) { delete angulos[id]; });
      return { diseno: "radial", pos: pos, angulos: angulos, anillos: anillos,
               arbol: t };
    }
    // Árbol vertical: los hijos con rama propia van lado a lado; los
    // hijos sin descendencia se apilan en columnas bajo su padre (con la
    // etiqueta a la derecha), así el árbol no se vuelve una tira enorme.
    var FILAS_HOJA = 10, ANCHO_COL = 128, PASO_HOJA = 32, NIVEL = 120;
    function disenoArbol(lista) {
      var t = arbolDe(lista, false);
      var pos = {}, hojas = new Set(), ancho = {};
      function partes(n) {
        var h = t.hijos[n.id];
        return { internos: h.filter(function (c) { return t.hijos[c.id].length; }),
                 sueltos: h.filter(function (c) { return !t.hijos[c.id].length; }) };
      }
      function medir(n) {
        var p = partes(n), w = 0;
        p.internos.forEach(function (c) { w += medir(c) + 18; });
        w += Math.ceil(p.sueltos.length / FILAS_HOJA) * ANCHO_COL;
        if (p.internos.length && !p.sueltos.length) { w -= 18; }
        ancho[n.id] = Math.max(w, 2 * n.r + 40);
        return ancho[n.id];
      }
      function colocar(n, x0, y) {
        var p = partes(n), x = x0;
        pos[n.id] = [x0 + ancho[n.id] / 2, y];
        p.internos.forEach(function (c) {
          colocar(c, x, y + NIVEL); x += ancho[c.id] + 18;
        });
        p.sueltos.forEach(function (c, i) {
          var col = Math.floor(i / FILAS_HOJA), fila = i % FILAS_HOJA;
          pos[c.id] = [x + col * ANCHO_COL + 16,
                       y + NIVEL * 0.78 + fila * PASO_HOJA];
          hojas.add(c.id);
        });
        if (!p.internos.length && p.sueltos.length) {
          // Padre centrado sobre la primera columna de su pila.
          pos[n.id][0] = Math.min(pos[n.id][0], x0 + 16 + ANCHO_COL * 0.3);
        }
      }
      var x = 0;
      t.raices.forEach(function (r) { medir(r); colocar(r, x, 0); x += ancho[r.id] + 60; });
      return { diseno: "arbol", pos: pos, hojas: hojas, arbol: t };
    }
    // Terminal hacker: columnas por profundidad del árbol, apiladas en
    // rejilla hexagonal (columnas impares desplazadas media fila).
    function disenoTerminal(lista) {
      var t = arbolDe(lista, false), niveles = [], pos = {};
      function bajar(n, d) {
        (niveles[d] = niveles[d] || []).push(n);
        t.hijos[n.id].forEach(function (h) { bajar(h, d + 1); });
      }
      t.raices.forEach(function (r) { bajar(r, 0); });
      var FILAS = 22, PASO = 40, SUBW = 160, COLW = 236, x = 0;
      niveles.forEach(function (grupo) {
        if (!grupo || !grupo.length) { return; }
        var sub = Math.max(1, Math.ceil(grupo.length / FILAS));
        var filas = Math.ceil(grupo.length / sub);
        grupo.forEach(function (n, i) {
          var c = Math.floor(i / filas), f = i % filas;
          pos[n.id] = [x + c * SUBW,
                       (f - (filas - 1) / 2) * PASO + (c % 2 ? PASO / 2 : 0)];
        });
        x += (sub - 1) * SUBW + COLW;
      });
      return { diseno: "terminal", pos: pos };
    }
    // Núcleo Prime: órbitas concéntricas por tipo con los nodos
    // repartidos de forma pareja (el orden sigue a su rama).
    function disenoNucleo(lista) {
      var rad = disenoRadial(lista), porRango = {}, pos = {}, angulos = {};
      var anillos = [], previo = 0, centro = 0;
      lista.forEach(function (n) {
        if (rad.angulos[n.id] === undefined) {
          pos[n.id] = rad.pos[n.id] || [0, 0];
          centro = Math.max(centro, n.r);
          return;
        }
        (porRango[n.rango] = porRango[n.rango] || []).push(n);
      });
      Object.keys(porRango).map(Number).sort(function (a, b) { return a - b; })
        .forEach(function (k, indice) {
          var grupo = porRango[k].sort(function (p, q) {
            return rad.angulos[p.id] - rad.angulos[q.id];
          });
          var perimetro = 0;
          grupo.forEach(function (n) { perimetro += 2 * n.r + 30; });
          var radio = Math.max(previo ? previo + 135 : 175,
                               perimetro / (2 * Math.PI));
          var inicio = rad.angulos[grupo[0].id] + indice * 0.35;
          grupo.forEach(function (n, j) {
            var a = inicio + j * 2 * Math.PI / grupo.length;
            angulos[n.id] = a;
            pos[n.id] = [radio * Math.cos(a), radio * Math.sin(a)];
          });
          anillos.push(radio); previo = radio;
        });
      return { diseno: "nucleo", pos: pos, angulos: angulos,
               anillos: anillos, centro: centro };
    }
    // Mapa de ataque: una columna por etapa; cada nodo se ordena por la
    // altura media de quienes llegan a él para cruzar menos rutas.
    function disenoAtaque(lista) {
      var cols = [[], [], [], [], []], pos = {}, columnas = [], x = 0;
      var FILAS = 16, PASO = 42, SUBW = 158, COLW = 270, alto = 0;
      lista.forEach(function (n) { cols[etapa(n.tipo)].push(n); });
      cols.forEach(function (grupo, k) {
        if (!grupo.length) { columnas.push(null); return; }
        var media = {};
        grupo.forEach(function (n) {
          var ys = (entrantes[n.id] || []).filter(function (a) {
            return pos[a.o.id];
          }).map(function (a) { return pos[a.o.id][1]; });
          media[n.id] = ys.length
            ? ys.reduce(function (s, v) { return s + v; }, 0) / ys.length : 0;
        });
        grupo.sort(function (p, q) {
          return media[p.id] - media[q.id] || comparar(p.completo, q.completo);
        });
        var sub = Math.max(1, Math.ceil(grupo.length / FILAS));
        var filas = Math.ceil(grupo.length / sub);
        grupo.forEach(function (n, i) {
          var c = i % sub, f = Math.floor(i / sub);
          pos[n.id] = [x + c * SUBW, (f - (filas - 1) / 2) * PASO];
        });
        alto = Math.max(alto, filas * PASO);
        columnas[k] = { x0: x, x1: x + (sub - 1) * SUBW };
        x += (sub - 1) * SUBW + COLW;
      });
      return { diseno: "ataque", pos: pos, columnas: columnas, alto: alto };
    }
    // Hexágonos de «Terminal hacker»: se crean una sola vez y solo si
    // se elige ese diseño (el HTML del servidor no los lleva).
    var hexListos = false;
    function asegurarHex() {
      var m = capaParticulas && capaParticulas.querySelector(".hex.molde");
      if (hexListos || !m) { return; }
      hexListos = true;
      nodos.forEach(function (n) {
        var h = m.cloneNode(false), r = n.r + 2.5, pts = [];
        for (var k = 0; k < 6; k++) {
          pts.push(f1(r * Math.cos(Math.PI / 3 * k)) + ","
                   + f1(r * Math.sin(Math.PI / 3 * k)));
        }
        h.setAttribute("class", "hex");
        h.setAttribute("points", pts.join(" "));
        n.el.insertBefore(h, n.texto || null);
      });
    }
    function dibujarEtapas(calc) {
      if (!capaEtapas) { return; }
      capaEtapas.querySelectorAll("[data-etapa]").forEach(function (g) {
        var c = calc.diseno === "ataque" ? calc.columnas[+g.dataset.etapa] : null;
        if (!c) { g.style.display = "none"; return; }
        g.style.display = "";
        var banda = g.querySelector("rect"), titulo = g.querySelector("text");
        var y0 = -calc.alto / 2 - 64;
        banda.setAttribute("x", f1(c.x0 - 40));
        banda.setAttribute("y", f1(y0));
        banda.setAttribute("width", f1(c.x1 - c.x0 + 210));
        banda.setAttribute("height", f1(calc.alto + 100));
        titulo.setAttribute("x", f1(c.x0 - 24));
        titulo.setAttribute("y", f1(y0 + 26));
      });
    }
    function simular(lista, semilla, ticks, opc) {
      var indice = {};
      var P = lista.map(function (n, i) {
        indice[n.id] = i;
        var s = semilla[n.id] || [0, 0];
        return { n: n, x: s[0], y: s[1], vx: 0, vy: 0 };
      });
      var E = [];
      aristas.forEach(function (a) {
        if (a.visible && a.o !== a.d && a.o.id in indice && a.d.id in indice) {
          E.push([P[indice[a.o.id]], P[indice[a.d.id]]]);
        }
      });
      var alfa = 1;
      for (var t = 0; t < ticks; t++) {
        paso(P, E, alfa, opc, 0);
        alfa = Math.max(opc.minimo || 0.02, alfa * 0.975);
      }
      return { P: P, E: E, alfa: alfa };
    }
    function paso(P, E, alfa, opc, tiempo) {
      var i, j, a, b, dx, dy, d2, d, f, minimo, n = P.length;
      var K = opc.repulsion * alfa, cx = 0, cy = 0;
      for (i = 0; i < n; i++) { cx += P[i].x; cy += P[i].y; }
      cx /= n || 1; cy /= n || 1;
      for (i = 0; i < n; i++) {
        a = P[i];
        for (j = i + 1; j < n; j++) {
          b = P[j];
          dx = b.x - a.x; dy = b.y - a.y; d2 = dx * dx + dy * dy;
          if (d2 > 160000) { continue; }
          if (d2 < 0.01) { dx = 0.3 + (i % 7) * 0.1; dy = 0.2; d2 = 0.13; }
          d = Math.sqrt(d2);
          f = K / d2;
          minimo = a.n.r + b.n.r + opc.hueco;
          if (d < minimo) { f += (minimo - d) / d * 0.35; }
          a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f;
        }
      }
      for (i = 0; i < E.length; i++) {
        a = E[i][0]; b = E[i][1];
        dx = b.x - a.x; dy = b.y - a.y; d = Math.sqrt(dx * dx + dy * dy) || 1;
        f = (d - (opc.largo + a.n.r + b.n.r)) / d * opc.resorte * alfa;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      }
      for (i = 0; i < n; i++) {
        a = P[i];
        a.vx += (cx - a.x) * opc.gravedad * alfa - a.x * 0.0008 * alfa;
        a.vy += (cy - a.y) * opc.gravedad * alfa - a.y * 0.0008 * alfa;
        if (tiempo) {  // flotación suave
          a.vx += Math.sin(tiempo * 0.0009 + a.n.fase) * 0.018;
          a.vy += Math.cos(tiempo * 0.0007 + a.n.fase * 1.3) * 0.018;
        }
        a.vx *= opc.friccion; a.vy *= opc.friccion;
        a.x += a.vx; a.y += a.vy;
      }
    }
    var OPC_VIVA = { repulsion: 700, hueco: 20, largo: 34, resorte: 0.1,
                     gravedad: 0.035, friccion: 0.6, minimo: 0.03 };
    var OPC_CONSTELACION = { repulsion: 850, hueco: 24, largo: 46,
                             resorte: 0.08, gravedad: 0.03, friccion: 0.6,
                             minimo: 0.02 };
    // Telaraña viva: resortes más fuertes y menos gravedad, para que la
    // malla se note elástica y reaccione al cursor.
    var OPC_TELARANA = { repulsion: 950, hueco: 22, largo: 52,
                         resorte: 0.16, gravedad: 0.018, friccion: 0.72,
                         minimo: 0.025 };
    function opcFisica(nombre) {
      if (nombre === "viva") { return OPC_VIVA; }
      if (nombre === "telarana") { return OPC_TELARANA; }
      return OPC_CONSTELACION;
    }
    function disenoFisico(lista, nombre) {
      var radial = disenoRadial(lista);
      var rnd = aleatorio(hash(nombre + lista.length));
      var semilla = {};
      var factor = (nombre === "viva" || nombre === "telarana")
        ? 0.55 : 0.75;
      lista.forEach(function (n) {
        var p = radial.pos[n.id] || [0, 0];
        semilla[n.id] = [p[0] * factor + (rnd() - 0.5) * 30,
                         p[1] * factor + (rnd() - 0.5) * 30];
      });
      var ticks = lista.length > GRANDE ? 110 : 260;
      var resultado = simular(lista, semilla, ticks, opcFisica(nombre));
      var pos = {};
      resultado.P.forEach(function (p) { pos[p.n.id] = [p.x, p.y]; });
      return { diseno: nombre, pos: pos };
    }
    // Matriz: rejilla ordenada; el fondo de lluvia y el barrido los pone
    // el CSS. Los nodos se colocan por filas y columnas.
    function disenoMatriz(lista) {
      var pos = {}, n = lista.length;
      var cols = Math.max(1, Math.ceil(Math.sqrt(n * 1.6)));
      var PX = 150, PY = 92;
      lista.forEach(function (nodo, i) {
        var c = i % cols, f = Math.floor(i / cols);
        pos[nodo.id] = [(c - (cols - 1) / 2) * PX,
                        (f - (Math.ceil(n / cols) - 1) / 2) * PY];
      });
      return { diseno: "matriz", pos: pos };
    }
    function calcular(nombre, lista) {
      if (nombre === "radial") { return disenoRadial(lista); }
      if (nombre === "radar") {
        var rr = disenoRadial(lista); rr.diseno = "radar"; return rr;
      }
      if (nombre === "arbol") {
        var r = disenoArbol(lista); ultimoArbol = r.arbol; return r;
      }
      if (nombre === "viva" || nombre === "constelacion"
          || nombre === "telarana") {
        return disenoFisico(lista, nombre);
      }
      if (nombre === "terminal") { return disenoTerminal(lista); }
      if (nombre === "nucleo") { return disenoNucleo(lista); }
      if (nombre === "ataque") { return disenoAtaque(lista); }
      if (nombre === "circuito") {
        var rc = disenoAtaque(lista); rc.diseno = "circuito"; return rc;
      }
      if (nombre === "matriz") { return disenoMatriz(lista); }
      var pos = {};
      lista.forEach(function (n) { pos[n.id] = [n.bx, n.by]; });
      return { diseno: "flujo", pos: pos };
    }
    function ajustarVb(pos) {
      var x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      visibles.forEach(function (n) {
        var p = pos[n.id] || [n.x, n.y];
        x0 = Math.min(x0, p[0] - n.r); y0 = Math.min(y0, p[1] - n.r);
        x1 = Math.max(x1, p[0] + n.r); y1 = Math.max(y1, p[1] + n.r);
      });
      if (!isFinite(x0)) { return vbActual; }
      var m = { flujo: [50, 40, 200, 50], radial: [170, 50, 170, 60],
                arbol: [60, 50, 180, 60], viva: [90, 60, 90, 70],
                constelacion: [100, 70, 100, 80],
                terminal: [70, 60, 170, 60], nucleo: [170, 70, 170, 70],
                ataque: [80, 110, 190, 60], circuito: [80, 110, 190, 60],
                radar: [170, 60, 170, 70], matriz: [90, 60, 180, 70],
                telarana: [100, 70, 100, 80] }[estado.diseno]
        || [60, 60, 60, 60];
      x0 -= m[0]; y0 -= m[1]; x1 += m[2]; y1 += m[3];
      var ancho = svg.clientWidth || 1000, alto = svg.clientHeight || 620;
      var aspecto = ancho / alto;
      var w = x1 - x0, h = y1 - y0;
      if (w / h < aspecto) { var nw = h * aspecto; x0 -= (nw - w) / 2; w = nw; }
      else { var nh = w / aspecto; y0 -= (nh - h) / 2; h = nh; }
      return { x: x0, y: y0, w: w, h: h };
    }
    function posicionesActuales() {
      var pos = {};
      nodos.forEach(function (n) { pos[n.id] = [n.x, n.y]; });
      return pos;
    }
    function dibujarGuias(calc) {
      guias.forEach(function (g) { g.remove(); });
      guias = [];
      if (!capaGuias || !molde
          || (calc.diseno !== "radial" && calc.diseno !== "nucleo"
              && calc.diseno !== "radar")) { return; }
      var centro = [0, 0];
      if (calc.diseno === "nucleo" && calc.centro) {
        [calc.centro + 16, calc.centro + 34].forEach(function (radio, i) {
          var h = molde.cloneNode(false);
          h.setAttribute("class", "nucleo-halo" + (i ? " exterior" : ""));
          h.setAttribute("r", f1(radio));
          h.setAttribute("cx", 0); h.setAttribute("cy", 0);
          capaGuias.appendChild(h); guias.push(h);
        });
      }
      calc.anillos.forEach(function (radio, i) {
        var c = molde.cloneNode(false);
        c.setAttribute("class", "anillo-guia" + (calc.diseno === "nucleo"
          ? " orbita" + (i % 2 ? " inversa" : "") : ""));
        c.setAttribute("r", f1(radio));
        c.setAttribute("cx", centro[0]); c.setAttribute("cy", centro[1]);
        capaGuias.appendChild(c); guias.push(c);
      });
    }

    // ------------------------------------------------------- dibujo
    var FACTOR_CURVA = { flujo: 0.18, radial: 0.1, viva: 0.16, arbol: 0.12,
                         constelacion: 0.05, terminal: 0.12, nucleo: 0.14,
                         ataque: 0.18 };
    function recta(x1, y1, x2, y2) {
      return [x1, y1, (x1 + x2) / 2, (y1 + y2) / 2, x2, y2];
    }
    function curva(a) {
      var o = a.o, d = a.d, x1 = o.x, y1 = o.y, x2 = d.x, y2 = d.y;
      var ro = o.r, rd = d.r, sx, ex, sy, ey, mx, my, cx, cy;
      if (estado.diseno === "terminal" && x2 - x1 > ro + rd + 30) {
        // Traza de circuito: horizontal, vertical y horizontal.
        sx = x1 + ro + 3; ex = x2 - rd - 8;
        mx = Math.round((sx + ex) / 2);
        var giro = Math.min(10, Math.abs(y2 - y1) / 2), sg = y2 > y1 ? 1 : -1;
        a.segs = [recta(sx, y1, mx, y1), recta(mx, y1, mx, y2),
                  recta(mx, y2, ex, y2)];
        a.medio = [mx, (y1 + y2) / 2];
        if (giro < 1) {
          return "M" + f1(sx) + " " + f1(y1) + " L" + f1(ex) + " " + f1(y2);
        }
        return "M" + f1(sx) + " " + f1(y1) + " H" + f1(mx - giro)
          + " Q" + f1(mx) + " " + f1(y1) + " " + f1(mx) + " " + f1(y1 + sg * giro)
          + " V" + f1(y2 - sg * giro)
          + " Q" + f1(mx) + " " + f1(y2) + " " + f1(mx + giro) + " " + f1(y2)
          + " H" + f1(ex);
      }
      if ((estado.diseno === "flujo" || estado.diseno === "ataque")
          && x2 - x1 > ro + rd + 30) {
        sx = x1 + ro + 3; ex = x2 - rd - 9;
        mx = (sx + ex) / 2; my = (y1 + y2) / 2;
        cx = sx + (ex - sx) * 0.25; cy = y1;
        a.segs = [[sx, y1, cx, cy, mx, my], [mx, my, 2 * mx - cx, 2 * my - cy, ex, y2]];
        a.medio = [mx, my];
        return "M" + f1(sx) + " " + f1(y1) + " Q" + f1(cx) + " " + f1(cy)
          + " " + f1(mx) + " " + f1(my) + " T" + f1(ex) + " " + f1(y2);
      }
      if (estado.diseno === "arbol" && y2 - y1 > ro + rd + 30) {
        sy = y1 + ro + 3; ey = y2 - rd - 9;
        mx = (x1 + x2) / 2; my = (sy + ey) / 2;
        cx = x1; cy = sy + (ey - sy) * 0.25;
        a.segs = [[x1, sy, cx, cy, mx, my], [mx, my, 2 * mx - cx, 2 * my - cy, x2, ey]];
        a.medio = [mx, my];
        return "M" + f1(x1) + " " + f1(sy) + " Q" + f1(cx) + " " + f1(cy)
          + " " + f1(mx) + " " + f1(my) + " T" + f1(x2) + " " + f1(ey);
      }
      var dx = x2 - x1, dy = y2 - y1, dist = Math.max(Math.hypot(dx, dy), 1);
      var ux = dx / dist, uy = dy / dist;
      var ix = x1 + ux * (ro + 2), iy = y1 + uy * (ro + 2);
      var fx = x2 - ux * (rd + 8), fy = y2 - uy * (rd + 8);
      var signo = a.i % 2 === 0 ? 1 : -1;
      var desvio = Math.min(92, dist * (FACTOR_CURVA[estado.diseno] || 0.15))
        * signo;
      cx = (ix + fx) / 2 - uy * desvio; cy = (iy + fy) / 2 + ux * desvio;
      a.segs = [[ix, iy, cx, cy, fx, fy]];
      a.medio = [0.25 * ix + 0.5 * cx + 0.25 * fx, 0.25 * iy + 0.5 * cy + 0.25 * fy];
      return "M" + f1(ix) + " " + f1(iy) + " Q" + f1(cx) + " " + f1(cy)
        + " " + f1(fx) + " " + f1(fy);
    }
    function dibujar() {
      visibles.forEach(function (n) {
        n.el.setAttribute("transform", "translate(" + f1(n.x) + " " + f1(n.y) + ")");
      });
      aristas.forEach(function (a) {
        if (!(a.o.visible && a.d.visible)) { return; }
        var d = curva(a);
        a.base.setAttribute("d", d);
        if (a.flujo) { a.flujo.setAttribute("d", d); }
        if (a.conteo) {
          a.conteo.setAttribute("x", f1(a.medio[0]));
          a.conteo.setAttribute("y", f1(a.medio[1] - 4));
        }
      });
    }

    // ----------------------------------------- transición y bucle
    var tween = null, sim = null, rafId = 0, sucio = false, enVista = true;
    var raton = null;  // posición del cursor en coordenadas del grafo
    var observador = null;
    if (window.IntersectionObserver) {
      observador = new IntersectionObserver(function (entradas) {
        enVista = entradas[entradas.length - 1].isIntersecting;
        if (enVista) { asegurar(); }
      });
      observador.observe(escenario);
    }
    function alVolver() { if (!document.hidden) { asegurar(); } }
    document.addEventListener("visibilitychange", alVolver);
    var portadoras = [], pool = [];
    function animarA(destinos, opc) {
      var dur = reducido ? 0 : (opc.dur === undefined ? 800 : opc.dur);
      var desde = {};
      nodos.forEach(function (n) { desde[n.id] = [n.x, n.y]; });
      tween = { t0: performance.now(), dur: dur, desde: desde,
                hasta: destinos, vb0: vbActual, vb1: opc.vb || null,
                z0: { e: escala, tx: tx, ty: ty }, z1: opc.zoom || null,
                fin: opc.fin || null };
      if (!dur) { avanzarTween(tween.t0 + 1); dibujar(); return; }
      asegurar();
    }
    function avanzarTween(ahora) {
      var t = tween;
      var k = t.dur ? Math.min(1, (ahora - t.t0) / t.dur) : 1;
      var e = suavizar(k);
      if (t.hasta) {
        visibles.forEach(function (n) {
          var a = t.desde[n.id], b = t.hasta[n.id];
          if (!a || !b) { return; }
          n.x = a[0] + (b[0] - a[0]) * e; n.y = a[1] + (b[1] - a[1]) * e;
        });
      }
      if (t.vb1) {
        fijarVb({ x: t.vb0.x + (t.vb1.x - t.vb0.x) * e,
                  y: t.vb0.y + (t.vb1.y - t.vb0.y) * e,
                  w: t.vb0.w + (t.vb1.w - t.vb0.w) * e,
                  h: t.vb0.h + (t.vb1.h - t.vb0.h) * e });
      }
      if (t.z1) {
        escala = t.z0.e + (t.z1.e - t.z0.e) * e;
        tx = t.z0.tx + (t.z1.tx - t.z0.tx) * e;
        ty = t.z0.ty + (t.z1.ty - t.z0.ty) * e;
        aplicarTransform();
      }
      if (t.vb1 && !t.z1) { programarEtiquetas(); }
      sucio = true;
      if (k >= 1) {
        tween = null;
        if (t.fin) { t.fin(); }
        return false;
      }
      return true;
    }
    function vivaDinamica() {
      return estado.diseno === "viva" || estado.diseno === "telarana";
    }
    function arrancarSim() {
      if (!vivaDinamica()) { sim = null; return; }
      var semilla = {};
      visibles.forEach(function (n) { semilla[n.id] = [n.x, n.y]; });
      sim = simular(visibles, semilla, 0, opcFisica(estado.diseno));
      // La telaraña no se "apaga": mantiene una vibración viva constante.
      sim.alfa = estado.diseno === "telarana" ? 0.12 : 0.06;
      asegurar();
    }
    function pasoVivo(ahora) {
      if (!sim) { return; }
      var opc = opcFisica(estado.diseno);
      paso(sim.P, sim.E, sim.alfa, opc, grande ? 0 : ahora);
      if (estado.diseno === "telarana") {
        // Resortes sin apagarse del todo + empuje suave desde el cursor.
        sim.alfa = Math.max(0.05, sim.alfa * 0.992);
        if (raton && !grande) {
          for (var i = 0; i < sim.P.length; i++) {
            var p = sim.P[i];
            var dx = p.x - raton[0], dy = p.y - raton[1];
            var d2 = dx * dx + dy * dy;
            if (d2 < 14000 && d2 > 1) {
              var fuerza = (1 - d2 / 14000) * 1.1;
              var d = Math.sqrt(d2);
              p.vx += dx / d * fuerza; p.vy += dy / d * fuerza;
            }
          }
        }
      } else {
        sim.alfa = Math.max(opc.minimo, sim.alfa * 0.985);
      }
      sim.P.forEach(function (p) { p.n.x = p.x; p.n.y = p.y; });
      sucio = true;
    }
    function asegurar() {
      if (!rafId && !destruido) { rafId = requestAnimationFrame(cuadro); }
    }
    function cuadro(ahora) {
      rafId = 0;
      if (destruido) { return; }
      // Fuera de vista (o pestaña oculta) no se anima nada: el bucle se
      // reanuda cuando vuelve a verse.
      if (!tween && (!enVista || document.hidden)) { return; }
      var seguir = false;
      if (tween) { seguir = avanzarTween(ahora) || !!tween; }
      else if (sim && vivaDinamica() && !estado.pausado
               && (estado.diseno === "telarana"
                   || !grande || sim.alfa > OPC_VIVA.minimo)) {
        pasoVivo(ahora); seguir = true;
      }
      if (sucio) { dibujar(); sucio = false; }
      if (!estado.pausado && portadoras.length) {
        moverParticulas(ahora); seguir = true;
      }
      if (seguir || tween) { asegurar(); }
    }
    function punto(segs, t) {
      var k = Math.min(segs.length - 1, Math.floor(t * segs.length));
      var s = segs[k], u;
      t = t * segs.length - k;
      u = 1 - t;
      return [u * u * s[0] + 2 * u * t * s[2] + t * t * s[4],
              u * u * s[1] + 2 * u * t * s[3] + t * t * s[5]];
    }
    function moverParticulas(ahora) {
      for (var i = 0; i < portadoras.length; i++) {
        var p = portadoras[i], c = pool[i];
        if (!p.a.segs || !p.a.visible) { c.style.display = "none"; continue; }
        c.style.display = "";
        var t = ((ahora / p.periodo) + p.off) % 1;
        var q = punto(p.a.segs, t);
        c.setAttribute("cx", f1(q[0])); c.setAttribute("cy", f1(q[1]));
        c.setAttribute("opacity", (Math.sin(Math.PI * t) * 0.9 + 0.1).toFixed(2));
      }
    }
    // Rutas de ataque: todo lo que lleva desde el objetivo hasta un
    // hallazgo crítico o alto visible.
    function marcarRutas() {
      var activa = estado.diseno === "ataque", nodosRuta = new Set();
      var aristasRuta = new Set();
      if (activa) {
        var cola = [];
        visibles.forEach(function (n) {
          var sev = n.el.dataset.severidad;
          if (n.tipo === "hallazgo" && (sev === "critica" || sev === "alta")) {
            nodosRuta.add(n.id); cola.push(n.id);
          }
        });
        while (cola.length) {
          (entrantes[cola.pop()] || []).forEach(function (a) {
            aristasRuta.add(a);
            if (!nodosRuta.has(a.o.id)) { nodosRuta.add(a.o.id); cola.push(a.o.id); }
          });
        }
      }
      nodos.forEach(function (n) {
        n.el.classList.toggle("en-ruta", nodosRuta.has(n.id));
      });
      aristas.forEach(function (a) {
        a.ruta = aristasRuta.has(a);
        a.el.classList.toggle("ruta-ataque", a.ruta);
      });
    }
    function prepararParticulas() {
      if (!molde) { return; }
      marcarRutas();
      var lista = [];
      aristas.forEach(function (a) {
        if (a.visible && a.el.classList.contains("resaltada")) {
          lista.push({ a: a, off: 0, periodo: 1500, fuerte: true });
          lista.push({ a: a, off: 0.5, periodo: 1500, fuerte: true });
        }
      });
      // Con un camino iluminado solo se mueve ese camino.
      var conCamino = raiz.classList.contains("con-camino");
      if (estado.diseno === "ataque" && !conCamino) {
        aristas.forEach(function (a) {
          if (a.visible && a.ruta) {
            lista.push({ a: a, off: (a.i * 0.379) % 1, periodo: 1300,
                         fuerte: true });
          }
        });
      }
      var todas = estado.trabajando || estado.diseno === "viva"
        || estado.diseno === "constelacion" || estado.diseno === "terminal"
        || estado.diseno === "nucleo";
      if (todas && !grande && !conCamino) {
        aristas.forEach(function (a) {
          if (a.visible && !a.el.classList.contains("resaltada") && !a.ruta) {
            lista.push({ a: a, off: (a.i * 0.379) % 1,
                         periodo: estado.diseno === "terminal" ? 1150
                           : estado.trabajando ? 1700 : 3200,
                         fuerte: false });
          }
        });
      }
      lista = lista.slice(0, MAX_PARTICULAS);
      while (pool.length < lista.length) {
        var c = molde.cloneNode(false);
        c.setAttribute("class", "particula");
        capaParticulas.appendChild(c); pool.push(c);
      }
      pool.forEach(function (c, i) {
        if (i < lista.length) {
          c.style.display = "";
          c.style.fill = lista[i].a.color;
          c.setAttribute("class", lista[i].fuerte ? "particula fuerte" : "particula");
        } else { c.style.display = "none"; }
      });
      portadoras = lista;
      if (lista.length) { asegurar(); }
    }

    // ------------------------------------------------- cambio de diseño
    function reubicar(opc) {
      var calc = calcular(estado.diseno, visibles);
      visibles.forEach(function (n) {
        if (n.visto) { return; }
        var grupo = n.el.dataset.grupo && porId[n.el.dataset.grupo];
        var p = grupo ? [grupo.x, grupo.y] : (calc.pos[n.id] || [n.x, n.y]);
        n.x = p[0]; n.y = p[1]; n.visto = true;
      });
      if (estado.diseno === "terminal") { asegurarHex(); }
      colocarEtiquetas(calc);
      dibujarGuias(calc);
      dibujarEtapas(calc);
      if (vivaDinamica() && sim && !opc.ajustar) {
        arrancarSim(); sim.alfa = 0.35; return;
      }
      sim = null;
      animarA(calc.pos, {
        vb: opc.ajustar ? ajustarVb(calc.pos) : null,
        zoom: opc.ajustar ? { e: 1, tx: 0, ty: 0 } : null,
        dur: opc.dur, fin: vivaDinamica() ? arrancarSim : null });
    }
    function cambiarDiseno(nombre, opc) {
      opc = opc || {};
      if (DISENOS.indexOf(nombre) < 0) { nombre = "flujo"; }
      estado.diseno = nombre;
      guardarDiseno(nombre);
      DISENOS.forEach(function (d) {
        raiz.classList.toggle("diseno-" + d, d === nombre);
      });
      raiz.querySelectorAll("[data-diseno]").forEach(function (b) {
        b.setAttribute("aria-pressed", b.dataset.diseno === nombre ? "true" : "false");
      });
      sim = null;
      visibilidad(false);
      reubicar({ ajustar: opc.ajustar !== false, dur: opc.dur });
      prepararParticulas();
    }
    raiz.querySelectorAll("[data-diseno]").forEach(function (boton) {
      boton.addEventListener("click", function () {
        if (boton.dataset.diseno !== estado.diseno) {
          cambiarDiseno(boton.dataset.diseno, {});
        }
      });
    });
    var botonPausa = raiz.querySelector("[data-pausa]");
    function pintarPausa() {
      raiz.classList.toggle("pausado", estado.pausado);
      if (!botonPausa) { return; }
      botonPausa.setAttribute("aria-pressed", estado.pausado ? "true" : "false");
      var etiqueta = botonPausa.querySelector(".texto-pausa");
      var texto = estado.pausado ? textos.reanudar : textos.pausar;
      if (etiqueta) { etiqueta.textContent = texto; }
      botonPausa.title = texto;
    }
    if (botonPausa) {
      botonPausa.addEventListener("click", function () {
        estado.pausado = !estado.pausado;
        pintarPausa();
        if (!estado.pausado) { asegurar(); }
      });
    }

    // ------------------------------------------- selección y panel
    var cerrar = raiz.querySelector(".grafo-cerrar");
    if (cerrar) {
      cerrar.addEventListener("click", function () { deseleccionar(); });
    }
    var cajaRedundantes = raiz.querySelector("[data-redundantes]");
    if (cajaRedundantes) {
      cajaRedundantes.addEventListener("change", function () {
        raiz.classList.toggle("con-redundantes", cajaRedundantes.checked);
        visibilidad(true);
      });
    }
    raiz.querySelectorAll(
      "[data-filtro-tipo],[data-filtro-severidad],[data-filtro-relacion]")
      .forEach(function (caja) {
        caja.addEventListener("change", function () { visibilidad(true); });
      });
    var cajaAgrupar = raiz.querySelector("[data-agrupar]");
    if (cajaAgrupar) {
      cajaAgrupar.addEventListener("change", function () {
        estado.expandidos.clear();
        if (!cajaAgrupar.checked) {
          nodos.forEach(function (n) {
            if (n.el.dataset.grupoPropio) { estado.expandidos.add(n.id); }
          });
        }
        visibilidad(true);
        if (estado.seleccionado) { pintarPanel(estado.seleccionado); }
      });
    }
    function alternarGrupo(id) {
      if (estado.expandidos.has(id)) { estado.expandidos.delete(id); }
      else { estado.expandidos.add(id); }
      visibilidad(true);
    }
    function elemento(tag, clase, texto) {
      var el = document.createElement(tag);
      if (clase) { el.className = clase; }
      if (texto !== undefined) { el.textContent = texto; }
      return el;
    }
    function pintarPanel(id) {
      var dato = id ? nodosDatos[id] : null;
      raiz.style.setProperty("--detalle-top", (escenario.offsetTop + 10) + "px");
      raiz.style.setProperty("--detalle-max",
        Math.max(260, escenario.offsetHeight - 20) + "px");
      raiz.classList.toggle("con-detalle", !!dato);
      panel.textContent = "";
      if (!dato) {
        panel.appendChild(elemento("p", "suave", textos.clic));
        return;
      }
      panel.appendChild(elemento("span",
        "insignia" + (dato.severidad ? " sev-" + dato.severidad : ""),
        datos.tipos[dato.tipo] || dato.tipo));
      if (dato.severidad) {
        panel.appendChild(document.createTextNode(" "));
        panel.appendChild(elemento("span", "insignia sev-" + dato.severidad,
                                   dato.severidad));
      }
      panel.appendChild(elemento("p", "etiqueta-detalle", dato.etiqueta));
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
          estado.expandidos.has(id) ? textos.colapsar : textos.expandir);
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
          var enlace = elemento("button", "conexion", miembro.etiqueta);
          enlace.type = "button";
          enlace.addEventListener("click", function () { seleccionar(miembroId); });
          panel.appendChild(enlace);
        });
      }
      panel.appendChild(elemento("h4", "", textos.conexiones
        + " (" + dato.conexiones.length + ")"));
      if (!dato.conexiones.length) {
        panel.appendChild(elemento("p", "suave", textos.sin_conexiones));
      }
      dato.conexiones.forEach(function (conexion) {
        var enlace = elemento("button", "conexion");
        enlace.type = "button";
        enlace.appendChild(document.createTextNode(
          conexion.dir === "salida" ? "→ " : "← "));
        enlace.appendChild(elemento("span", "relacion", conexion.relacion));
        enlace.appendChild(document.createTextNode(" " + conexion.etiqueta
          + (conexion.conteo > 1 ? " ×" + conexion.conteo : "")));
        enlace.addEventListener("click", function () { seleccionar(conexion.otro); });
        panel.appendChild(enlace);
      });
    }
    // Camino completo: todo lo que llega al nodo (hasta el objetivo) y
    // todo lo que sale de él (hasta hallazgos y credenciales).
    function camino(id) {
      var nodosCamino = new Set([id]), aristasCamino = new Set();
      function recorrer(inicio, mapa, extremo) {
        var cola = [inicio], vistos = new Set([inicio]);
        while (cola.length) {
          var actual = cola.pop();
          (mapa[actual] || []).forEach(function (a) {
            aristasCamino.add(a);
            var otro = a[extremo].id;
            nodosCamino.add(otro);
            if (!vistos.has(otro)) { vistos.add(otro); cola.push(otro); }
          });
        }
      }
      recorrer(id, entrantes, "o");
      recorrer(id, salientes, "d");
      var dato = nodosDatos[id];
      if (dato && dato.grupo) { nodosCamino.add(dato.grupo); }
      return { nodos: nodosCamino, aristas: aristasCamino };
    }
    function vecindad(id) {
      var conjunto = new Set([id]), lados = new Set();
      (entrantes[id] || []).forEach(function (a) { conjunto.add(a.o.id); lados.add(a); });
      (salientes[id] || []).forEach(function (a) { conjunto.add(a.d.id); lados.add(a); });
      return { nodos: conjunto, aristas: lados };
    }
    function resaltar(id, completo) {
      var marca = id && porId[id] ? (completo ? camino(id) : vecindad(id)) : null;
      nodos.forEach(function (n) {
        n.el.classList.toggle("seleccionado", !!marca && completo && n.id === id);
        n.el.classList.toggle("en-camino", !!marca && marca.nodos.has(n.id));
        n.el.classList.toggle("atenuado", !!marca && !marca.nodos.has(n.id));
      });
      aristas.forEach(function (a) {
        var toca = !!marca && marca.aristas.has(a);
        a.el.classList.toggle("resaltada", toca);
        a.el.classList.toggle("atenuada", !!marca && !toca);
      });
      raiz.classList.toggle("con-camino", !!marca);
      prepararParticulas();
    }
    function seleccionar(id) {
      var dato = nodosDatos[id];
      if (!dato) { return; }
      if (dato.grupo && !estado.expandidos.has(dato.grupo)) {
        estado.expandidos.add(dato.grupo);
      }
      if (dato.miembros && estado.expandidos.has(id)) {
        estado.expandidos.delete(id);
      }
      estado.seleccionado = id;
      visibilidad(true);
      resaltar(id, true);
      pintarPanel(id);
    }
    function deseleccionar() {
      estado.seleccionado = null; resaltar(null); pintarPanel(null);
    }
    nodos.forEach(function (n) {
      var el = n.el;
      el.addEventListener("click", function (evento) {
        evento.stopPropagation();
        if (movido > 6) { return; }
        seleccionar(n.id);
      });
      el.addEventListener("mouseenter", function () {
        if (!estado.seleccionado && !punteros.size) { resaltar(n.id, false); }
      });
      el.addEventListener("mouseleave", function () {
        if (!estado.seleccionado) { resaltar(null); }
      });
      el.addEventListener("dblclick", function (evento) {
        evento.stopPropagation();
        if (el.dataset.grupoPropio) {
          alternarGrupo(n.id);
          if (estado.seleccionado === n.id) { pintarPanel(n.id); }
        } else if (estado.diseno === "arbol") {
          var tieneHijos = ultimoArbol && (ultimoArbol.hijos[n.id] || []).length;
          if (estado.plegados.has(n.id)) { estado.plegados.delete(n.id); }
          else if (tieneHijos) { estado.plegados.add(n.id); }
          visibilidad(true);
        }
      });
      el.addEventListener("keydown", function (evento) {
        if (evento.key === "Enter" || evento.key === " ") {
          evento.preventDefault(); seleccionar(n.id);
        }
      });
    });
    svg.addEventListener("click", function () {
      if (movido > 6) { return; }
      deseleccionar();
    });
    svg.addEventListener("keydown", function (evento) {
      if (evento.key === "Escape") { deseleccionar(); }
    });

    // ------------------------------------- trabajo en vivo y recarga
    var vivo = raiz.querySelector(".grafo-vivo");
    var recargar = raiz.querySelector(".grafo-recargar");
    var actualizando = false, temporizador = null;
    if (recargar) {
      recargar.addEventListener("click", function () { actualizar(true); });
    }
    function capturar() {
      var filtros = [];
      raiz.querySelectorAll(
        "[data-filtro-tipo],[data-filtro-severidad],[data-filtro-relacion]")
        .forEach(function (caja) {
          var clase = caja.hasAttribute("data-filtro-tipo") ? "tipo"
            : caja.hasAttribute("data-filtro-severidad") ? "severidad" : "relacion";
          filtros.push([clase, caja.value, caja.checked]);
        });
      var pos = {};
      nodos.forEach(function (n) { if (n.visible) { pos[n.id] = [n.x, n.y]; } });
      return { diseno: estado.diseno, escala: escala, tx: tx, ty: ty,
               vb: vbActual, seleccionado: estado.seleccionado,
               expandidos: Array.from(estado.expandidos),
               plegados: Array.from(estado.plegados),
               pausado: estado.pausado, trabajando: estado.trabajando,
               redundantes: conRedundantes(), filtros: filtros, pos: pos };
    }
    function actualizar(manual) {
      if (actualizando || !window.fetch || !window.DOMParser) { return; }
      actualizando = true;
      fetch(window.location.href, { credentials: "same-origin",
                                    headers: { "Accept": "text/html" } })
        .then(function (r) { if (!r.ok) { throw new Error(r.status); }
                             return r.text(); })
        .then(function (html) {
          var doc = new DOMParser().parseFromString(html, "text/html");
          var nuevo = null;
          doc.querySelectorAll(".grafo-red").forEach(function (candidato) {
            if (candidato.dataset.encargo === raiz.dataset.encargo) {
              nuevo = candidato;
            }
          });
          if (!nuevo || destruido) { throw new Error("sin grafo"); }
          nuevo.querySelectorAll("script:not(.grafo-datos)")
            .forEach(function (s) { s.remove(); });
          nuevo.dataset.listo = "1";
          nuevo.classList.add("actualizado");
          var foto = capturar();
          var importado = document.importNode(nuevo, true);
          destruir();
          raiz.replaceWith(importado);
          instancias.delete(raiz);
          instancias.set(importado, iniciar(importado, foto));
        })
        .catch(function () {
          if (recargar && manual) { window.location.reload(); }
          else if (recargar) { recargar.classList.remove("oculto"); }
        })
        .then(function () { actualizando = false; });
    }
    function sondear() {
      if (document.hidden || !window.fetch || destruido) { return; }
      fetch("/api/grafo?encargo=" + encodeURIComponent(raiz.dataset.encargo),
            { credentials: "same-origin",
              headers: { "Accept": "application/json" } })
        .then(function (r) { if (!r.ok) { throw new Error(r.status); }
                             return r.json(); })
        .then(function (d) {
          if (destruido) { return; }
          var antes = estado.trabajando;
          estado.trabajando = !!d.trabajando;
          raiz.classList.toggle("trabajando", estado.trabajando);
          if (vivo) { vivo.classList.toggle("oculto", !estado.trabajando); }
          if (antes !== estado.trabajando) { prepararParticulas(); }
          if (d.total_nodos + ":" + d.total_aristas !== raiz.dataset.total) {
            // El grafo creció: se actualiza en sitio sin perder la vista
            // (si el usuario está arrastrando, se ofrece el botón).
            if (!punteros.size && !tween) { actualizar(false); }
            else if (punteros.size && recargar) {
              recargar.classList.remove("oculto");
            }
          }
        })
        .catch(function () {});
    }
    if (raiz.dataset.encargo) {
      sondear();
      temporizador = setInterval(sondear, 5000);
    }
    function destruir() {
      destruido = true;
      if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
      if (temporizador) { clearInterval(temporizador); }
      window.removeEventListener("resize", alCambiarTamano);
      document.removeEventListener("fullscreenchange", alCambiarTamano);
      document.removeEventListener("visibilitychange", alVolver);
      if (observador) { observador.disconnect(); }
    }

    // ------------------------------------------------- arranque
    if (previo) {
      raiz.querySelectorAll(
        "[data-filtro-tipo],[data-filtro-severidad],[data-filtro-relacion]")
        .forEach(function (caja) {
          var clase = caja.hasAttribute("data-filtro-tipo") ? "tipo"
            : caja.hasAttribute("data-filtro-severidad") ? "severidad" : "relacion";
          previo.filtros.forEach(function (f) {
            if (f[0] === clase && f[1] === caja.value) { caja.checked = f[2]; }
          });
        });
      if (cajaRedundantes) { cajaRedundantes.checked = previo.redundantes; }
      raiz.classList.toggle("con-redundantes", previo.redundantes);
      previo.expandidos.forEach(function (id) {
        if (porId[id]) { estado.expandidos.add(id); }
      });
      previo.plegados.forEach(function (id) {
        if (porId[id]) { estado.plegados.add(id); }
      });
      estado.pausado = previo.pausado;
      estado.trabajando = previo.trabajando || estado.trabajando;
      raiz.classList.toggle("trabajando", estado.trabajando);
      if (vivo) { vivo.classList.toggle("oculto", !estado.trabajando); }
      escala = previo.escala; tx = previo.tx; ty = previo.ty;
      fijarVb(previo.vb);
      aplicarTransform();
      estado.diseno = previo.diseno;
      DISENOS.forEach(function (d) {
        raiz.classList.toggle("diseno-" + d, d === estado.diseno);
      });
      raiz.querySelectorAll("[data-diseno]").forEach(function (b) {
        b.setAttribute("aria-pressed", b.dataset.diseno === estado.diseno ? "true" : "false");
      });
      visibilidad(false);
      // Los nodos que ya existían parten de donde estaban; los nuevos
      // nacen junto a un vecino conocido y aparecen con un fundido.
      visibles.forEach(function (n) {
        var p = previo.pos[n.id];
        if (!p) {
          n.el.classList.add("nuevo");
          (entrantes[n.id] || []).concat(salientes[n.id] || [])
            .some(function (a) {
              var otro = a.o === n ? a.d : a.o;
              p = previo.pos[otro.id];
              return !!p;
            });
        }
        if (p) { n.x = p[0]; n.y = p[1]; n.visto = true; }
      });
      dibujar();
      if (estado.diseno === "viva") {
        colocarEtiquetas({ diseno: "viva" });
        arrancarSim(); sim.alfa = 0.25;
      } else {
        reubicar({ ajustar: false, dur: 650 });
      }
      pintarPausa();
      if (previo.seleccionado && porId[previo.seleccionado]
          && porId[previo.seleccionado].visible) {
        estado.seleccionado = previo.seleccionado;
        resaltar(estado.seleccionado, true);
        pintarPanel(estado.seleccionado);
      } else { resaltar(null); }
      prepararParticulas();
    } else {
      pintarPausa();
      visibilidad(false);
      var inicial = leerDiseno();
      if (inicial === "flujo") {
        estado.diseno = "flujo";
        raiz.classList.add("diseno-flujo");
        raiz.querySelectorAll("[data-diseno]").forEach(function (b) {
          b.setAttribute("aria-pressed", b.dataset.diseno === "flujo" ? "true" : "false");
        });
        var calc = calcular("flujo", visibles);
        colocarEtiquetas(calc);
        fijarVb(ajustarVb(calc.pos));
        dibujar();
        prepararParticulas();
      } else {
        cambiarDiseno(inicial, { dur: 700 });
      }
      aplicarTransform();
    }

    return { destruir: destruir, capturar: capturar };
  }

  function escanear() {
    document.querySelectorAll(".grafo-red:not([data-listo])")
      .forEach(function (raiz) {
        raiz.dataset.listo = "1";
        instancias.set(raiz, iniciar(raiz, null));
      });
  }
  window.__grafoOptimus = { escanear: escanear };
  escanear();
})();
"""


def _grafo_svg(grafo: dict, lang: str = "es",
               trabajando: bool = False) -> str:
    """Red de activos interactiva; ver bloque superior.

    Con ``trabajando`` (corrida en curso) las aristas muestran flujo
    animado y el panel consulta /api/grafo para avisar si crece.
    """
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
    posiciones, ancho, alto = _layout_grafo(visibles, pares, radios)
    # Miembros en anillo alrededor de su grupo, listos al expandir.
    for grupo in grupos:
        cx, cy = posiciones[grupo["id"]]
        miembros = grupo["miembros"]
        radio_anillo = max(66.0, len(miembros) * 6.4)
        for i, miembro_id in enumerate(miembros):
            angulo = -math.pi / 2 + 2 * math.pi * i / len(miembros)
            posiciones[miembro_id] = (
                round(min(max(cx + radio_anillo * math.cos(angulo),
                              52), ancho - 52), 1),
                round(min(max(cy + radio_anillo * math.sin(angulo),
                              46), alto - 58), 1))

    uid = next(_CONTADOR_GRAFO)
    marcador = f"flecha-grafo-{uid}"
    colores = sorted({color_de(n) for n in visibles
                      + [por_id[i] for i in miembro_de]}
                     | {_COLORES_NODO.get("endpoint", "#8fa3bf")})
    definiciones = [
        f'<marker id="{marcador}" viewBox="0 0 10 10" refX="8.5" '
        f'refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse">'
        f'<path d="M0 0L10 5L0 10z" fill="#5b7fb8"/></marker>']
    for color in colores:
        definiciones.append(
            f'<marker id="{marcador}-{color[1:]}" viewBox="0 0 10 10" '
            f'refX="8.5" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" '
            f'fill="{color}"/></marker>')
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
    # servicio → hallazgo es redundante si el hallazgo ya cuelga de un
    # endpoint (afectado_por): se oculta por defecto para no enredar.
    con_endpoint = {a["destino_id"] for a in aristas
                    if a["relacion"] == "afectado_por"}

    def pieza_arista(origen, destino, relacion, conteo, agregada):
        nonlocal indice
        indice += 1
        nodo_destino = grupo_por_id.get(destino) or por_id[destino]
        color = color_de(nodo_destino)
        redundante = (relacion == "tiene_hallazgo"
                      and destino in con_endpoint)
        d, medio = _arista_curva(
            posiciones[origen], posiciones[destino],
            radios[origen], radios[destino], indice, marcador)
        etiqueta_conteo = (
            f'<text class="conteo-arista" x="{medio[0]:.1f}" '
            f'y="{medio[1] - 4:.1f}" text-anchor="middle">'
            f'×{conteo}</text>' if conteo > 1 else "")
        return (
            f'<g class="arista{" redundante" if redundante else ""}" '
            f'data-origen="{_esc(origen)}" '
            f'data-destino="{_esc(destino)}" '
            f'data-relacion="{_esc(relacion)}"'
            f'{" data-agregada=\"1\"" if agregada else ""} '
            f'style="--c:{color}">'
            f'<path d="{d}" class="base" '
            f'marker-end="url(#{marcador}-{color[1:]})">'
            f'<title>{_esc(relacion)}</title></path>'
            f'<path d="{d}" class="flujo"/>'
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
            f'data-tipo="{_esc(nodo["tipo"])}" '
            f'data-r="{radio:.1f}"'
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
            + (f'<text class="etiqueta-nodo" x="{radio + 7:.1f}" y="4" '
               f'text-anchor="start">{_esc(corta)}</text></g>'
               if nodo["tipo"] in ("hallazgo", "credencial_laboratorio")
               or (nodo["tipo"] == "endpoint" and not nodo.get("grupo"))
               else f'<text class="etiqueta-nodo" y="{radio + 15:.1f}" '
               f'text-anchor="middle">{_esc(corta)}</text></g>'))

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
            "pausar": t["grafo_pausar"], "reanudar": t["grafo_reanudar"],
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
            f'{_esc(_sev(sev))} ({conteo_sev[sev]})</span>'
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
            f'value="{sev}" checked>{_esc(_sev(sev))} ({conteo_sev[sev]})</label>'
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
    conteo_rel = Counter(a["relacion"] for a in aristas)
    filtro_rel = ""
    if conteo_rel:
        cajas = "".join(
            f'<label><input type="checkbox" data-filtro-relacion '
            f'value="{_esc(rel)}" checked><code>{_esc(rel)}</code> '
            f'({conteo_rel[rel]})</label>'
            for rel in sorted(conteo_rel))
        redundantes = sum(1 for a in aristas
                          if a["relacion"] == "tiene_hallazgo"
                          and a["destino_id"] in con_endpoint)
        if redundantes:
            cajas += (f'<label><input type="checkbox" data-redundantes>'
                      f'{_esc(t["grafo_redundantes"])} ({redundantes})'
                      f'</label>')
        filtro_rel = (f'<fieldset><legend>{_esc(t["grafo_relacion"])}'
                      f'</legend>{cajas}</fieldset>')
    estado_vivo = (
        f'<span class="grafo-vivo{"" if trabajando else " oculto"}">'
        f'<i></i>{_esc(t["grafo_trabajando"])}</span>'
        f'<button type="button" class="grafo-recargar oculto">'
        f'{_esc(t["grafo_actualizado"])}</button>')
    botones_diseno = "".join(
        f'<button type="button" data-diseno="{clave}" '
        f'aria-pressed="{"true" if clave == "flujo" else "false"}" '
        f'title="{_esc(t[f"diseno_{clave}_ayuda"])}">'
        f'{_icono(f"diseno_{clave}")}<span>{_esc(t[f"diseno_{clave}"])}</span>'
        f'</button>'
        for clave in _DISENOS_GRAFO)
    etapas = '<g class="grafo-etapas" aria-hidden="true">' + "".join(
        f'<g data-etapa="{i}" style="display:none">'
        f'<rect class="etapa-banda" rx="16"/>'
        f'<text class="etapa-titulo">{i + 1} · {_esc(t["etapa_" + clave])}</text></g>'
        for i, clave in enumerate(("objetivo", "servicio", "endpoint",
                                   "hallazgo", "credencial"))) + "</g>"
    nota_truncado = ""
    if len(todos) > len(nodos):
        aviso = t["grafo_truncado"].format(
            mostrados=len(nodos), total=len(todos))
        nota_truncado = f'<p class="aviso">{_esc(aviso)}</p>'

    return f"""
<div class="grafo-red{' trabajando' if trabajando else ''}" data-grafo
 data-encargo="{_esc(grafo.get('encargo_id', ''))}"
 data-total="{len(todos)}:{len(grafo['aristas'])}"
 data-trabajando="{1 if trabajando else 0}">
<div class="grafo-principal">
<div class="grafo-herramientas">
<div class="grafo-disenos" role="group" aria-label="{_esc(t['grafo_diseno'])}">{botones_diseno}</div>
<button type="button" class="secundario grafo-pausa" data-pausa aria-pressed="false" title="{_esc(t['grafo_pausar'])}"><span class="icono-pausar">{_icono('pausar')}</span><span class="icono-reanudar">{_icono('reanudar')}</span><span class="texto-pausa">{_esc(t['grafo_pausar'])}</span></button>
{estado_vivo}
</div>
<div class="grafo-barra">
<div class="grafo-leyenda"><span class="titulo">{_esc(t['grafo_leyenda'])}</span>{leyenda}</div>
<span class="grafo-ayuda">{_esc(t['grafo_ayuda'])}</span>
</div>
{nota_truncado}
<div class="grafo-escenario">
<svg class="grafo-svg" viewBox="0 0 {ancho:.0f} {alto:.0f}"
 role="img" aria-label="{_esc(t['grafo'])}">
<defs>{''.join(definiciones)}</defs>
<g class="grafo-lienzo">{etapas}<g class="grafo-guias"></g>{''.join(piezas_aristas)}<g class="grafo-particulas"><circle class="particula molde" r="2.6"/><polygon class="hex molde"/></g>{''.join(piezas_nodos)}</g>
</svg>
<div class="grafo-controles">
<button type="button" data-zoom="menos" aria-label="{_esc(t['grafo_zoom_menos'])}">−</button>
<button type="button" data-zoom="mas" aria-label="{_esc(t['grafo_zoom_mas'])}">+</button>
<button type="button" data-zoom="restablecer" aria-label="{_esc(t['grafo_zoom_restablecer'])}">⌂</button>
<button type="button" data-zoom="pantalla" aria-label="{_esc(t['grafo_pantalla'])}" title="{_esc(t['grafo_pantalla'])}">⛶</button>
</div></div>
<div class="grafo-filtros">
<fieldset><legend>{_esc(t['tipo'])}</legend>{filtros_tipo}</fieldset>
{filtros_sev}{filtro_rel}{filtro_grupo}
</div></div>
<aside class="grafo-detalle" aria-live="polite">
<button type="button" class="grafo-cerrar" aria-label="{_esc(t['grafo_cerrar'])}" title="{_esc(t['grafo_cerrar'])}">×</button>
<h4>{_esc(t['grafo_detalle'])}</h4>
<div class="grafo-detalle-cuerpo"><p class="suave">{_esc(t['grafo_clic_nodo'])}</p></div>
</aside>
<script type="application/json" class="grafo-datos">{carga}</script>
<script>{_JS_GRAFO}</script>
</div>"""


def _activos(app: AplicacionWeb, lang: str, consulta: dict) -> bytes:
    t = _TEXTOS[lang]
    encargos = app.encargos_activos()
    seleccionado = (consulta.get("encargo") or [""])[0]
    if not seleccionado and encargos:
        # W2.1: un solo grafo por vista (el más reciente); antes se
        # renderizaban los 16 grafos SVG completos (1,7 MiB).
        seleccionado = str(encargos[-1].id)
    if seleccionado:
        try:
            grafos = [app.grafo_encargo(int(seleccionado))]
        except (ValueError, KeyError):
            grafos = []
    else:
        grafos = []
    opciones = "".join(
        f'<option value="{e.id}"'
        f'{" selected" if str(e.id) == seleccionado else ""}>'
        f'#{e.id} {_esc(e.nombre)}</option>' for e in encargos)
    secciones = []
    for grafo in grafos:
        tipos = sorted(grafo["resumen"].items(), key=lambda par: (
            _ORDEN_TIPO_GRAFO.index(par[0]) if par[0] in _ORDEN_TIPO_GRAFO else 99))
        distribucion = _grafico_donut(
            [(tipo, cantidad, _COLORES_NODO.get(tipo, "#94a3b8"))
             for tipo, cantidad in tipos],
            str(grafo["total_nodos"]), t["nodos"].lower())
        q_nodos = (consulta.get("q") or [""])[0].strip().lower()
        nodos = [n for n in grafo["nodos"] if not q_nodos or q_nodos in
                 (n["tipo"] + " " + n["etiqueta"] + " "
                  + n["clave"]).lower()]
        nodos, orden_n, direccion_n = _ordenar(
            nodos, consulta,
            {"tipo": lambda n: n["tipo"],
             "etiqueta": lambda n: n["etiqueta"].lower(),
             "clave": lambda n: n["clave"]}, "tipo")
        total_nodos = len(nodos)
        nodos, pagina_n, paginas_n, por_pagina_n = _paginar(
            nodos, consulta)
        cab_n = lambda campo, etiqueta: _enlace_orden(  # noqa: E731
            "/activos", consulta, campo, etiqueta, orden_n,
            direccion_n, lang)
        nodos_html = "".join(
            f'<tr><td><span class="insignia" style="--c:'
            f'{_COLORES_NODO.get(n["tipo"], "#94a3b8")}">'
            f'{_esc(n["tipo"])}</span></td>'
            f"<td>{_esc(n['etiqueta'])}</td>"
            f"<td><code>{_esc(n['clave'])}</code></td></tr>"
            for n in nodos)
        aristas = grafo["aristas"]
        total_aristas = len(aristas)
        aristas, pagina_a, paginas_a, por_pagina_a = _paginar(
            aristas, consulta)
        aristas_html = "".join(
            f"<tr><td>{_esc(a['origen'])}</td>"
            f"<td><code>{_esc(a['relacion'])}</code></td>"
            f"<td>{_esc(a['destino'])}</td></tr>"
            for a in aristas)
        secciones.append(f"""
<section class="tarjeta"><div class="cab">
<h3>{_esc(t['grafo'])} · {_esc(t['encargo'])} #{grafo['encargo_id']}</h3>
<span class="chip">{grafo['total_nodos']} {_esc(t['nodos'].lower())}</span>
<span class="chip">{grafo['total_aristas']} {_esc(t['aristas'].lower())}</span>
<a href="/encargo/{grafo['encargo_id']}">{_esc(t['ver_todo'])}</a></div>
{_grafo_svg(grafo, lang, app.corrida_en_curso(grafo['encargo_id']))}</section>
<div class="rejilla uno-dos">
<section class="tarjeta"><h3>{_esc(t['distribucion'])}</h3>{distribucion}</section>
<section class="tarjeta"><h3>{_esc(t['nodos'])}</h3>
<div class="tabla-envoltura feed-scroll"><table>
<tr><th>{cab_n('tipo', t['tipo'])}</th>
<th>{cab_n('etiqueta', t['nodos'])}</th>
<th>{cab_n('clave', 'Clave')}</th></tr>
{nodos_html}</table></div>
{_paginacion_html('/activos', consulta, pagina_n, paginas_n, total_nodos, por_pagina_n, lang)}
</section>
</div>
<section class="tarjeta"><h3>{_esc(t['aristas'])}</h3>
<div class="tabla-envoltura feed-scroll"><table>
<tr><th>Origen</th><th>{_esc(t['relacion'])}</th><th>Destino</th></tr>
{aristas_html}</table></div>
{_paginacion_html('/activos', consulta, pagina_a, paginas_a, total_aristas, por_pagina_a, lang)}
</section>""")
    cuerpo = f"""
<section class="tarjeta"><form method="get" action="/activos">
<div class="fila-form"><div><label>{_esc(t['encargo'])}</label>
<select name="encargo">{opciones}</select></div>
<div><label>{_esc(t['buscar_btn'])}</label>
<input name="q" type="search" value="{_esc((consulta.get('q') or [''])[0])}"></div>
<div style="flex:0"><button type="submit">{_esc(t['filtrar'])}</button></div>
</div></form></section>
{''.join(secciones) or f'<section class="tarjeta">{_vacio(t["sin_datos"], lang, "activos")}</section>'}"""
    return _pagina(app, lang, t["activos"], cuerpo, activa="/activos")


def _benchmark(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    bench = app.benchmark()
    base = bench["linea_base"]
    ultima = bench["ultima"]
    historial = app.benchmark_por_encargo()
    if ultima:
        sev = ultima["por_severidad"]
        grafico = _grafico_donut(
            [(_sev(s), sev.get(s, 0), _COLORES_SEV.get(s, "#94a3b8"))
             for s in ("critica", "alta", "media", "baja", "info")],
            str(ultima["total"]), t["hallazgos"].lower())
        clases = "".join(
            f'<span class="chip">{_esc(c)}</span>'
            for c in ultima["clases_detectadas"]) or _esc(t["sin_datos"])
        cobertura = ultima.get("cobertura_ponderada")
        evidencia_pct = ultima.get("tasa_evidencia")
        detalle = f"""
<div class="rejilla">
<section class="tarjeta"><h3>{_esc(t['por_severidad'])}</h3>{grafico}</section>
<section class="tarjeta"><h3>{_esc(t['por_clase'])}</h3><p>{clases}</p>
<table class="tabla-kv">
<tr><td>{_esc(t['cobertura'])}</td>
<td>{f"{100 * cobertura:.1f}%" if cobertura is not None else _esc(t['sin_datos'])}
{_barra(100 * cobertura) if cobertura is not None else ''}</td></tr>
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
        f'<td><strong>{p["indice"]:.1f}</strong></td>'
        f'<td style="min-width:160px">{_barra(p["indice"])}</td>'
        f'<td>US${(p["costo_usd"] or 0):.4f}</td></tr>'
        for p in historial if p.get("indice") is not None)
    barras_hist = _grafico_barras(
        [(base["nombre"], base["indice"], "#3b82f6")]
        + [(p["nombre"], round(p["indice"], 1), "#10b981")
           for p in historial if p.get("indice") is not None][:10])
    cuerpo = f"""
{_tarjeta_benchmark(app, lang)}
<div class="aviso" style="color:var(--suave);background:rgba(59,130,246,.06);border-color:rgba(59,130,246,.2)">ℹ️ {_esc(t['metodologia'])}</div>
{detalle}
<div class="rejilla uno-dos">
<section class="tarjeta"><h3>{_esc(t['historial'])} · {_esc(t['indice']) if 'indice' in t else 'Índice'}</h3>{barras_hist}</section>
<section class="tarjeta"><h3>{_esc(t['historial'])} · {_esc(t['encargos'])}</h3>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['encargo'])}</th><th>{_esc(t['hallazgos'])}</th>
<th>Índice</th><th></th><th>{_esc(t['gastado'])}</th></tr>
{filas_hist or f'<tr><td class="suave" colspan="5">{_esc(t["sin_datos"])}</td></tr>'}
</table></div>
<p class="suave">{_esc(base['nombre'])}: {base['indice']:.1f} ·
{base['hallazgos']} hallazgos · ~US${base['costo_usd']:.2f}</p></section>
</div>"""
    return _pagina(app, lang, t["benchmark"], cuerpo, activa="/benchmark")


def _formulario_perfil(app: AplicacionWeb, lang: str,
                       m: dict | None = None) -> str:
    t = _TEXTOS[lang]
    m = m or {"nivel": "", "modelo": "", "base_url": "https://",
              "precio_entrada": 0, "precio_cache": 0, "precio_salida": 0,
              "requiere_clave": True, "variable_clave": "DEEPSEEK_API_KEY",
              "cadena": []}
    nivel = m["nivel"]
    sufijo = nivel or "nuevo"
    return f"""
<form class="perfil-form" method="post" action="/modelos/perfil">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div class="fila-form">
<div><label for="nivel-{sufijo}">{_esc(t['nivel'])}</label>
<input id="nivel-{sufijo}" name="nivel" value="{_esc(nivel)}"
 pattern="[a-z0-9][a-z0-9_-]*" required
 {'readonly' if nivel in ('eco', 'pro', 'local') else ''}></div>
<div><label>{_esc(t['modelo'])}</label>
<input name="modelo" value="{_esc(m['modelo'])}" required></div>
<div><label>{_esc(t['url_base'])}</label>
<input name="base_url" value="{_esc(m['base_url'])}" required></div>
</div>
<div class="fila-form">
<div><label>{_esc(t['precio_entrada'])}</label>
<input name="precio_entrada" type="number" step="0.001" min="0"
 value="{m['precio_entrada']}"></div>
<div><label>{_esc(t['precio_cache'])}</label>
<input name="precio_cache" type="number" step="0.001" min="0"
 value="{m['precio_cache']}"></div>
<div><label>{_esc(t['precio_salida'])}</label>
<input name="precio_salida" type="number" step="0.001" min="0"
 value="{m['precio_salida']}"></div>
<div><label>{_esc(t['variable_clave'])}</label>
<input name="variable_clave" value="{_esc(m['variable_clave'])}"></div>
</div>
<div class="fila-form">
<div><label>{_esc(t['clave_memoria'])}</label>
<input name="clave" type="password" autocomplete="off"
 placeholder="••••••••"></div>
<div><label><input type="checkbox" name="requiere_clave" value="1"
 {'checked' if m['requiere_clave'] else ''}
 style="width:auto;margin:0 .4rem 0 0;vertical-align:middle">
{_esc(t['requiere_clave'])}</label></div>
<div style="flex:0"><button type="submit">
{_esc(t['guardar_perfil'])}</button></div>
</div></form>
<form method="post" action="/modelos/cadena">
<input type="hidden" name="csrf" value="{app.csrf()}">
<input type="hidden" name="nivel" value="{_esc(nivel)}">
<div class="fila-form">
<div><label>{_esc(t['cadena_respaldo'])} ({_esc(nivel)})</label>
<input name="cadena" value="{_esc(', '.join(m['cadena']))}"
 placeholder="eco, local"></div>
<div style="flex:0"><button class="secundario" type="submit">
{_esc(t['guardar_cadena'])}</button></div>
</div></form>
<form method="post" action="/modelos/probar">
<input type="hidden" name="csrf" value="{app.csrf()}">
<input type="hidden" name="nivel" value="{_esc(nivel)}">
<button class="secundario" type="submit">
{_esc(t['probar_conexion'])} · {_esc(nivel)}</button></form>"""


def _modelos(app: AplicacionWeb, lang: str, mensaje: str = "",
             error: str = "") -> bytes:
    t = _TEXTOS[lang]
    tarjetas = []
    filas = []
    formularios = []
    modelos = app.modelos()
    for m in modelos:
        uso = m["uso"]
        precio = (_esc(t["gratis"]) if not m["requiere_clave"] else
                  f"US${m['precio_entrada']:.3f}/M · "
                  f"cache US${m['precio_cache']:.3f}/M · "
                  f"salida US${m['precio_salida']:.3f}/M")
        if m["clave_presente"] is None:
            clave = ""
        elif m["clave_presente"]:
            clave = f'<span class="insignia est-ok">{_esc(t["clave_presente"])}</span>'
        else:
            clave = f'<span class="insignia est-neutro">{_esc(t["clave_ausente"])}</span>'
        tokens = (uso["tokens_entrada"], uso["tokens_cache"],
                  uso["tokens_salida"])
        cadena = " → ".join([m["nivel"], *m["cadena"]])
        tarjetas.append(f"""
<article class="encargo-card">
<div style="display:flex;gap:.5rem;align-items:center">
<span class="insignia est-curso">{_esc(m['nivel'])}</span>{clave}</div>
<h3>{_esc(m['modelo'])}</h3>
<p class="meta"><code>{_esc(m['base_url'])}</code></p>
<p class="meta">{precio}</p>
<p class="meta">{_esc(t['cadena_respaldo'])}: <code>{_esc(cadena)}</code></p>
<div class="numero">US${uso['gastado_usd']:.4f}</div>
<p class="meta">{uso['llamadas']} {_esc(t['llamadas'])}</p>
{_grafico_donut([(t['entrada'], tokens[0], '#3b82f6'), (t['cache'], tokens[1], '#22d3ee'), (t['salida'], tokens[2], '#10b981')], f"{sum(tokens):,}", 'tokens')}
</article>""")
        filas.append(
            f"<tr><td><strong>{_esc(m['nivel'])}</strong></td>"
            f"<td>{_esc(m['modelo'])}</td><td><code>{_esc(m['base_url'])}</code></td>"
            f"<td>{precio}</td><td>{uso['llamadas']}</td>"
            f"<td>US${uso['gastado_usd']:.4f}</td><td>{clave}</td></tr>")
        formularios.append(
            f"<details><summary><strong>{_esc(m['nivel'])}</strong> · "
            f"{_esc(m['modelo'])}</summary>"
            f"{_formulario_perfil(app, lang, m)}</details>")
    cuerpo = f"""
{_mensajes(mensaje, error)}
<div class="tarjetas-encargo">{''.join(tarjetas)}</div>
<section class="tarjeta"><h3>{_esc(t['modelos_niveles'])} ·
{_esc(t['uso_acumulado'])}</h3>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['nivel'])}</th><th>{_esc(t['modelo'])}</th><th>URL</th>
<th>Precios</th>
<th>{_esc(t['llamadas'])}</th><th>{_esc(t['gastado'])}</th><th></th></tr>
{''.join(filas)}</table></div>
<p class="suave">{_esc(t['clave_modelo'])}: {_esc(t['presente'])}.</p>
</section>
<section class="tarjeta"><h3>{_esc(t['perfiles_llm'])}</h3>
<p class="suave">{_esc(t['perfil_ayuda'])}</p>
<p class="suave">{_esc(t['cadena_ayuda'])}</p>
{''.join(formularios)}
<details><summary><strong>+ {_esc(t['perfiles_llm'])}</strong></summary>
{_formulario_perfil(app, lang)}</details>
</section>"""
    return _pagina(app, lang, t["modelos"], cuerpo, activa="/modelos")


def _evidencia(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    eventos = app.eventos_todos(60)
    conteos = app.estado.conteos_por_encargo(app.empresa_activa_id)
    denegaciones = sum(c.get("denegaciones", 0)
                       for c in conteos.values())
    total_eventos = sum(c.get("eventos", 0) for c in conteos.values())
    actividad = _actividad_por_dia(app, 14)
    kpis_html = "".join((
        _kpi(t["registros"], str(app.evidencia()["registros"]), "SHA-256",
             "evidencia", "verde"),
        _kpi(t["denegaciones"], str(denegaciones), "", "hallazgos", "rojo"),
        _kpi(t["eventos"], str(total_eventos), "", "rayo", "",
             _sparkline([v for _, v in actividad])),
    ))
    cuerpo = f"""
<div class="kpis">{kpis_html}</div>
<div class="rejilla dos-uno">
<section class="tarjeta"><div class="cab"><h3>{_esc(t['feed'])}</h3>
{_indicador_vivo(lang)}</div>
<div class="feed-scroll" style="max-height:640px">{_feed_vivo(app, lang, eventos, 60, completo=True)}</div></section>
<div>{_tarjeta_sistema(app, lang)}
<section class="tarjeta"><h3>{_esc(t['actividad_dias'])}</h3>
{_grafico_columnas(actividad, '#10b981')}</section></div>
</div>"""
    return _pagina(app, lang, t["evidencia"], cuerpo, activa="/evidencia",
                   scripts=f"<script>{_JS_FEED}</script>")


def _wifi_importar_formulario(app: AplicacionWeb, lang: str) -> str:
    """W29: formulario de subida (JSON del agente / CSV de airodump) al
    encargo elegido, aislado por empresa y con CSRF. Sin encargos de la
    empresa, muestra una nota en lugar del formulario."""
    t = _TEXTOS[lang]
    encargos = app.estado.listar_encargos(app.empresa_activa_id)
    if not encargos:
        return (f'<section class="tarjeta"><h3>'
                f'{_esc(t["wifi_importar_titulo"])}</h3>'
                f'<p class="suave">{_esc(t["wifi_importar_sin_encargos"])}'
                f'</p></section>')
    opciones = "".join(
        f'<option value="{e.id}">#{e.id} {_esc(e.nombre)}</option>'
        for e in encargos)
    return f"""
<section class="tarjeta"><h3>{_esc(t['wifi_importar_titulo'])}</h3>
<p class="suave">{_esc(t['wifi_importar_ayuda'])}</p>
<form method="post" action="/wifi/importar" enctype="multipart/form-data"
 class="fila-form">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div><label for="wifi-imp-encargo">{_esc(t['wifi_importar_encargo'])}</label>
<select id="wifi-imp-encargo" name="encargo_id" required>{opciones}</select></div>
<div><label for="wifi-imp-json">{_esc(t['wifi_importar_json'])}</label>
<input id="wifi-imp-json" type="file" name="agente_json"
 accept=".json,application/json"></div>
<div><label for="wifi-imp-csv">{_esc(t['wifi_importar_csv'])}</label>
<input id="wifi-imp-csv" type="file" name="captura_csv" accept=".csv,text/csv">
</div>
<div style="flex:0;align-self:flex-end">
<button type="submit">{_esc(t['wifi_importar_boton'])}</button></div>
</form>
<p class="ayuda">{_esc(t['wifi_importar_formatos'])}</p></section>"""


def _wifi(app: AplicacionWeb, lang: str, mensaje: str = "",
          error: str = "") -> bytes:
    t = _TEXTOS[lang]
    objetivos = app.estado.objetivos_wifi(app.empresa_activa_id)
    filas = "".join(
        f'<tr><td><a href="/encargo/{o["encargo_id"]}">#{o["encargo_id"]} '
        f'{_esc(o["encargo_nombre"])}</a></td>'
        f'<td><strong>{_esc(o["valor"])}</strong></td>'
        f'<td>{_insignia_estado(o["estado"])}</td>'
        f'<td><code>{_esc(json.dumps(o["servicios"], ensure_ascii=False))}</code></td></tr>'
        for o in objetivos)
    candidatos = app.estado.hallazgos_con_encargo(
        texto="wifi", limite=100, empresa_id=app.empresa_activa_id)
    candidatos += [d for d in app.estado.hallazgos_con_encargo(
        texto="wps", limite=100, empresa_id=app.empresa_activa_id)
        if d["hallazgo"].id not in {x["hallazgo"].id for x in candidatos}]
    hallazgos_wifi = app._enriquecer(candidatos[:50])
    detalle = "".join(
        _detalle_hallazgo(app, lang, d) for d in hallazgos_wifi) or (
        _vacio(t["sin_hallazgos"], lang))
    kpis_html = "".join((
        _kpi(t["objetivos"], str(len(objetivos)), "SSID/BSSID", "wifi", "cian"),
        _kpi(t["hallazgos"], str(len(hallazgos_wifi)), "WiFi", "hallazgos",
             "ambar"),
    ))
    importar_html = _wifi_importar_formulario(app, lang)
    cuerpo = f"""
{_mensajes(mensaje, error)}
<div class="aviso" role="note">{_icono('alerta')}<span>{_esc(t['wifi_nota'])}</span></div>
<div class="kpis">{kpis_html}</div>
{importar_html}
<section class="tarjeta"><h3>{_esc(t['wifi_titulo'])}</h3>
<p class="suave">{_esc(t['wifi_local'])}</p>
<pre>python3 -m optimus wifi analizar-csv captura.csv --ssid CasaLab --bssid AA:BB:CC:DD:EE:FF</pre>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['encargo'])}</th><th>SSID/BSSID</th>
<th>{_esc(t['estado'])}</th><th>Datos</th></tr>
{filas or f'<tr><td class="suave" colspan="4">{_esc(t["wifi_sin"])}</td></tr>'}
</table></div></section>
<section class="tarjeta"><h3>{_esc(t['hallazgos'])} WiFi
({len(hallazgos_wifi)})</h3>{detalle}</section>"""
    return _pagina(app, lang, t["wifi"], cuerpo, activa="/wifi")


def _host(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    candidatos = app.estado.hallazgos_con_encargo(
        texto="host", limite=200, empresa_id=app.empresa_activa_id)
    hallazgos_host = [d for d in app._enriquecer(candidatos)
                      if d["clase"] == "host"
                      or d["hallazgo"].titulo.lower().startswith("host:")][:50]
    detalle = "".join(
        _detalle_hallazgo(app, lang, d) for d in hallazgos_host) or (
        _vacio(t["sin_hallazgos"], lang))
    conteo = Counter(d["hallazgo"].severidad for d in hallazgos_host)
    maquinas = sorted({d["hallazgo"].host for d in hallazgos_host
                       if d["hallazgo"].host})
    kpis_html = "".join((
        _kpi(t["host"], str(len(maquinas)), "IP / hostname", "host",
             "cian"),
        _kpi(t["hallazgos"], str(len(hallazgos_host)),
             _chips_severidad(dict(conteo)) or _esc(t["sin_datos"]),
             "hallazgos", "rojo"),
    ))
    donut = _grafico_donut(
        [(_sev(s), conteo.get(s, 0), _COLORES_SEV[s]) for s in SEVERIDADES],
        str(len(hallazgos_host)), t["hallazgos"].lower())
    cuerpo = f"""
<div class="aviso" role="note">{_icono('alerta')}<span>{_esc(t['host_nota'])}</span></div>
<div class="kpis">{kpis_html}</div>
<div class="rejilla dos-uno">
<section class="tarjeta"><h3>{_esc(t['host_titulo'])}</h3>
<p class="suave">{_esc(t['host_local'])}</p>
<h4>{_esc(t['host_remota'])}</h4>
<pre>python3 -m optimus host analizar nmap.txt --objetivo 10.77.0.1</pre>
<h4>{_esc(t['host_propia'])}</h4>
<p><code>python3 -m optimus host agente-local</code> ·
<code>python3 -m optimus host importar optimus-host.json</code></p>
</section>
<section class="tarjeta"><h3>{_esc(t['por_severidad'])}</h3>{donut}</section>
</div>
<section class="tarjeta"><h3>{_esc(t['hallazgos'])}
({len(hallazgos_host)})</h3>{detalle}</section>"""
    return _pagina(app, lang, t["host"], cuerpo, activa="/host")

def _red_ad(app: AplicacionWeb, lang: str) -> bytes:
    t = _TEXTOS[lang]
    candidatos = app.estado.hallazgos_con_encargo(
        texto="AD:", limite=200, empresa_id=app.empresa_activa_id)
    hallazgos = [d for d in app._enriquecer(candidatos)
                 if d["clase"] == "red_ad"][:50]
    detalle = "".join(
        _detalle_hallazgo(app, lang, d) for d in hallazgos) or (
        _vacio(t["sin_hallazgos"], lang))
    conteo = Counter(d["hallazgo"].severidad for d in hallazgos)
    # Nodos AD registrados en cualquier encargo (consulta acotada).
    nodos_ad = 0
    rutas = sum(1 for d in hallazgos
                if "ruta corta a domain admins"
                in d["hallazgo"].titulo.lower())
    for encargo in app.encargos_activos()[:50]:
        nodos_ad += sum(
            1 for nodo in app.estado.listar_nodos_grafo(encargo.id)
            if nodo.tipo.startswith("ad_"))
    kpis_html = "".join((
        _kpi(t["red_ad_nodos"], str(nodos_ad), "BloodHound/LDAP",
             "red_ad", "cian"),
        _kpi(t["hallazgos"], str(len(hallazgos)),
             _chips_severidad(dict(conteo)) or _esc(t["sin_datos"]),
             "hallazgos", "rojo"),
        _kpi(t["red_ad_rutas"], str(rutas), "Domain Admins",
             "activos", "ambar"),
    ))
    donut = _grafico_donut(
        [(_sev(s), conteo.get(s, 0), _COLORES_SEV[s]) for s in SEVERIDADES],
        str(len(hallazgos)), t["hallazgos"].lower())
    cuerpo = f"""
<div class="aviso" role="note">{_icono('alerta')}<span>{_esc(t['red_ad_nota'])}</span></div>
<div class="kpis">{kpis_html}</div>
<div class="rejilla dos-uno">
<section class="tarjeta"><h3>{_esc(t['red_ad_titulo'])}</h3>
<p class="suave">{_esc(t['red_ad_local'])}</p>
<pre>python3 -m optimus red plan contrato-red.json --max-hosts 256
python3 -m optimus red analizar bloodhound.json --encargo 1 --informe red-ad.md
python3 -m optimus red analizar ldap.ldif --objetivo 10.0.0.10 --anonimo</pre>
</section>
<section class="tarjeta"><h3>{_esc(t['por_severidad'])}</h3>{donut}</section>
</div>
<section class="tarjeta"><h3>{_esc(t['hallazgos'])}
({len(hallazgos)})</h3>{detalle}</section>"""
    return _pagina(app, lang, t["red_ad"], cuerpo, activa="/red-ad")


def _ajustes(app: AplicacionWeb, lang: str, mensaje: str = "",
             error: str = "") -> bytes:
    t = _TEXTOS[lang]
    sistema = app.estado_sistema()
    muestras = {
        "claro": ("#f5f6f8", "#ffffff", "#111827", "#2563eb"),
        "oscuro": ("#08090c", "#0f1218", "#eceff4", "#5b8cff"),
        "medianoche": ("#070b1a", "#0d1430", "#eef2ff", "#6366f1"),
        "esmeralda": ("#06120d", "#0b1f16", "#ecfdf5", "#059669"),
        "contraste": ("#000000", "#0a0a0a", "#ffffff", "#ffff00"),
    }
    temas_html = "".join(
        f'<button type="button" class="tema-opcion" '
        f'data-tema-opcion="{tema}" aria-pressed="false">'
        f'<span class="tema-muestra">'
        + "".join(f'<i style="background:{color}"></i>'
                  for color in muestras[tema])
        + f'</span>{_esc(t["tema_" + tema])}</button>'
        for tema in _TEMAS)
    activa = app.empresa_activa()
    filas_empresas = ""
    for empresa in app.estado.listar_empresas():
        n = len(app.estado.listar_encargos(empresa.id))
        filas_empresas += f"""
<article class="empresa-fila{' es-activa' if empresa.id == activa.id else ''}">
<div class="empresa-id"><span class="empresa-avatar" aria-hidden="true">{_esc((empresa.nombre[:1] or '?').upper())}</span>
<div><strong>{_esc(empresa.nombre)}</strong>
{' <span class="insignia est-ok">' + _esc(t['activa']) + '</span>' if empresa.id == activa.id else ''}
{' <span class="insignia">' + _esc(t['archivada']) + '</span>' if empresa.archivada else ''}
<span class="suave empresa-n">{n} {_esc(t['encargos'].lower())}</span></div></div>
<form method="post" action="/empresas/{empresa.id}/renombrar" class="en-linea empresa-renombrar">
<input type="hidden" name="csrf" value="{app.csrf()}">
<input name="nombre" value="{_esc(empresa.nombre)}" maxlength="120"
 aria-label="{_esc(t['nombre_empresa'])}">
<button type="submit" class="secundario">{_esc(t['renombrar'])}</button></form>
<form method="post" action="/empresas/{empresa.id}/archivar" class="en-linea empresa-archivar">
<input type="hidden" name="csrf" value="{app.csrf()}">
<input type="hidden" name="archivada" value="{'0' if empresa.archivada else '1'}">
<button type="submit" class="secundario">{_esc(t['desarchivar'] if empresa.archivada else t['archivar'])}</button></form>
<details class="zona-peligro"><summary>{_icono('alerta')}{_esc(t['reset_empresa'])}</summary>
<p class="suave">{_esc(t['reset_ayuda'])}</p>
<form method="post" action="/empresas/{empresa.id}/reset" class="en-linea">
<input type="hidden" name="csrf" value="{app.csrf()}">
<input name="confirmacion" placeholder="{_esc(empresa.nombre)}"
 aria-label="{_esc(t['confirmacion'])}" autocomplete="off">
<button type="submit" class="peligro">{_esc(t['reset_empresa'])}</button></form></details>
</article>"""
    empresas_html = f"""
<section class="tarjeta" id="empresas"><div class="cab"><h3>{_esc(t['empresas'])}</h3></div>
<p class="suave">{_esc(t['empresa_ayuda'])}</p>
{f'<div class="ok">{_esc(mensaje)}</div>' if mensaje else ''}
{f'<div class="error">{_esc(error)}</div>' if error else ''}
<div class="empresas-lista">{filas_empresas}</div>
<form method="post" action="/empresas/crear" class="en-linea empresa-crear">
<input type="hidden" name="csrf" value="{app.csrf()}">
<label>{_esc(t['nombre_empresa'])}
<input name="nombre" maxlength="120" required></label>
<button type="submit">{_icono('mas')} {_esc(t['crear_empresa'])}</button></form>
<div class="zona-peligro-global"><h4>{_icono('alerta')}{_esc(t['reset_global'])}</h4>
<p class="suave">{_esc(t['reset_ayuda'])}</p>
<form method="post" action="/empresas/reset-global" class="en-linea">
<input type="hidden" name="csrf" value="{app.csrf()}">
<label>{_esc(t['reset_global_ayuda'])}
<input name="confirmacion" placeholder="RESET"
 aria-label="{_esc(t['confirmacion'])}" autocomplete="off"></label>
<button type="submit" class="peligro">{_esc(t['reset_global'])}</button></form></div>
</section>"""
    cuerpo = f"""
{empresas_html}
<section class="tarjeta"><h3>{_esc(t['temas'])}</h3>
<p class="suave">{_esc(t['tema_ayuda'])}</p>
<div class="temas-rejilla">{temas_html}</div></section>
<section class="tarjeta"><h3>{_esc(t['webhook_titulo'])}</h3>
<p class="suave">{_esc(t['webhook_ayuda'])}</p>
<form method="post" action="/ajustes/webhook"><div class="fila-form">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div><label>URL</label>
<input name="webhook" type="url" inputmode="url" maxlength="500"
 placeholder="https://ejemplo.test/webhook" value="{_esc(app.webhook())}"></div>
<div style="flex:0;align-self:flex-end"><button type="submit">
{_esc(t['webhook_guardar_btn'])}</button></div>
</div></form></section>
<div class="rejilla">
<section class="tarjeta"><h3>{_esc(t['ajustes_titulo'])}</h3>
<div class="tabla-envoltura"><table class="tabla-kv">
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
<td>{" · ".join(f'<a href="/ajustes?lang={c}" lang="{c}">{_esc(n)}</a>' for c, n in IDIOMAS)}</td></tr>
</table></div></section>
<section class="tarjeta"><h3>{_esc(t['seguridad'])}</h3>
<p class="suave">{_esc(t['seguridad_nota'])}</p>
<p>{''.join(f'<span class="insignia est-ok">{x}</span> ' for x in ('127.0.0.1', 'Token', 'HttpOnly', 'SameSite=Strict', 'CSRF', 'CSP'))}</p>
<p class="suave">{_esc(t['advertencia'])}</p></section>
</div>
{_tarjeta_sistema(app, lang)}"""
    return _pagina(app, lang, t["ajustes"], cuerpo, activa="/ajustes")


def _mmss(segundos: float) -> str:
    """Formato mm:ss (o h:mm:ss si pasa de una hora) para el contador."""
    total = int(max(0, segundos))
    if total >= 3600:
        return f"{total // 3600}:{(total % 3600) // 60:02d}:{total % 60:02d}"
    return f"{total // 60:02d}:{total % 60:02d}"


def _contador_corrida(app: AplicacionWeb, lang: str, encargo_id: int,
                      snap: dict) -> str:
    """Contador en vivo: transcurrido/límite y actividad de la corrida.

    Pinta un estado inicial legible sin JavaScript; el script del panel
    lo actualiza cada segundo y consulta ``/api/corrida`` (solo lectura).
    """
    t = _TEXTOS[lang]
    estados = {
        "trabajando": t["cc_trabajando"],
        "esperando_modelo": t["cc_esperando_modelo"],
        "detenido": t["cc_detenido"],
        "terminado": t["cc_terminado"],
        "inactivo": t["cc_inactivo"],
    }
    estado = snap["estado"]
    transcurrido = snap["transcurrido_s"]
    limite = snap["limite_s"]
    if transcurrido is not None:
        reloj = _mmss(transcurrido)
        if limite:
            reloj += (f" / {_mmss(limite)} · {t['cc_quedan']} "
                      f"{_mmss(max(0, limite - transcurrido))}")
        else:
            reloj += f" · {t['cc_sin_limite']}"
    else:
        reloj = "—"
    hace = snap["ultimo_hace_s"]
    if snap["sin_actividad"] and hace is not None:
        act = f"{t['cc_sin_actividad']} {int(hace)}s"
    elif hace is not None:
        act = f"{t['cc_ultima_hace']} {int(hace)}s"
    else:
        act = ""
    textos = json.dumps({
        "estados": estados,
        "quedan": t["cc_quedan"], "sin_limite": t["cc_sin_limite"],
        "ultima": t["cc_ultima_hace"], "sin_actividad": t["cc_sin_actividad"],
    }, ensure_ascii=False).replace("</", "<\\/")
    return (
        f'<div class="corrida-contador estado-{_esc(estado)}" '
        f'id="corrida-contador" data-encargo="{encargo_id}" '
        f'data-transcurrido="{"" if transcurrido is None else transcurrido}" '
        f'data-limite="{"" if not limite else limite}" '
        f'data-encurso="{"1" if snap["en_curso"] else "0"}" '
        f'data-estado="{_esc(estado)}" role="status" aria-live="polite" '
        f'aria-label="{_esc(t["cc_titulo"])}">'
        f'<span class="cc-chip" data-cc-estado><i aria-hidden="true"></i>'
        f'{_esc(estados.get(estado, estado))}</span>'
        f'<span class="cc-reloj" data-cc-reloj>{_esc(reloj)}</span>'
        f'<span class="cc-act suave" data-cc-act>{_esc(act)}</span>'
        f'<script type="application/json" data-cc-textos>{textos}</script>'
        f'</div>')


def _intercambios_html(lang: str, intercambios: list[dict]) -> str:
    """Sección de intercambios HTTP: filtros, lista y detalle lado a lado.

    Los datos van ya redactados en un JSON embebido (acotado) y el JS los
    filtra y muestra sin recargar. No hay secretos que exponer."""
    t = _TEXTOS[lang]
    if not intercambios:
        return (f'<p class="suave">{_esc(t["tr_sin_intercambios"])}</p>')
    metodos = sorted({x["metodo"] for x in intercambios})
    # Acota los cuerpos embebidos para no inflar la página (la base
    # guarda más); el detalle sigue siendo representativo.
    def _corto(texto):
        texto = texto or ""
        return texto if len(texto) <= 4000 else texto[:4000] + "\n…"
    datos = [{
        "id": x["id"], "metodo": x["metodo"], "url": x["url"],
        "host": x["host"], "puerto": x["puerto"], "esquema": x["esquema"],
        "estado": x["estado"], "herramienta": x["herramienta"],
        "duracion_ms": x["duracion_ms"], "tam_bytes": x["tam_bytes"],
        "simulado": x["simulado"], "hallazgo_id": x["hallazgo_id"],
        "creado": x["creado"],
        "req_cabeceras": _corto(x["req_cabeceras"]),
        "req_cuerpo": _corto(x["req_cuerpo"]),
        "resp_cabeceras": _corto(x["resp_cabeceras"]),
        "resp_cuerpo": _corto(x["resp_cuerpo"])} for x in intercambios]
    payload = json.dumps(datos, ensure_ascii=False).replace("</", "<\\/")
    opciones_metodo = "".join(
        f'<option value="{_esc(m)}">{_esc(m)}</option>' for m in metodos)
    textos_js = json.dumps({
        k: t[k] for k in (
            "tr_peticion", "tr_respuesta", "tr_cabeceras", "tr_cuerpo",
            "tr_copiar_curl", "tr_copiado", "tr_simulado", "tr_duracion",
            "tr_tam", "tr_herramienta", "tr_estado_col", "tr_curl_nota",
            "tr_sel_ayuda", "ver_hallazgo")}, ensure_ascii=False
    ).replace("</", "<\\/")
    return f"""
<div class="tr-filtros">
<label>{_esc(t['tr_f_metodo'])}
<select data-tr-metodo><option value="">{_esc(t['tr_todos'])}</option>
{opciones_metodo}</select></label>
<label>{_esc(t['tr_f_estado'])}
<input type="text" inputmode="numeric" data-tr-estado placeholder="2xx…"></label>
<label>{_esc(t['tr_f_host'])}
<input type="text" data-tr-host></label>
<label class="tr-buscar">{_esc(t['tr_f_texto'])}
<input type="search" data-tr-texto></label>
</div>
<div class="tr-cuerpo">
<ul class="tr-lista" data-tr-lista role="listbox" aria-label="{_esc(t['tr_intercambios'])}"></ul>
<div class="tr-detalle" data-tr-detalle>
<p class="suave">{_esc(t['tr_sel_ayuda'])}</p></div>
</div>
<script type="application/json" data-intercambios>{payload}</script>
<script type="application/json" data-intercambios-textos>{textos_js}</script>"""


def _comparar_corridas_html(app: AplicacionWeb, lang: str, encargo_id: int,
                            consulta: dict | None) -> str:
    """Tarjeta «Comparar corridas» (W22): selectores A/B y diff."""

    from .comparar import comparar_corridas, corridas_de
    t = _TEXTOS[lang]
    corridas = corridas_de(app.estado, encargo_id)
    if len(corridas) < 2:
        return (f'<section class="tarjeta"><h3>{_esc(t["comparar_corridas"])}'
                f'</h3><p class="suave">{_esc(t["comparar_necesita_dos"])}'
                f'</p></section>')
    consulta = consulta or {}

    def _entero(nombre: str, defecto: int) -> int:
        try:
            return int((consulta.get(nombre) or [""])[0])
        except (ValueError, TypeError):
            return defecto
    id_a = _entero("cmp_a", corridas[-2]["id"])
    id_b = _entero("cmp_b", corridas[-1]["id"])
    ids = {c["id"] for c in corridas}
    if id_a not in ids:
        id_a = corridas[-2]["id"]
    if id_b not in ids:
        id_b = corridas[-1]["id"]

    def _opciones(sel: int) -> str:
        fuera = []
        for c in corridas:
            etq = (f'#{c["indice"]} · {_esc(c["creado"][:16])} · '
                   f'{c["hallazgos"]} ' + _esc(t["hallazgos"]).lower())
            marca = " selected" if c["id"] == sel else ""
            fuera.append(f'<option value="{c["id"]}"{marca}>{etq}</option>')
        return "".join(fuera)

    diff = comparar_corridas(app.estado, encargo_id, id_a, id_b)
    r = diff["resumen"]

    def _lista(grupo: list, clase: str) -> str:
        if not grupo:
            return f'<li class="suave">{_esc(t["sin_datos"])}</li>'
        filas = []
        for h in grupo:
            destino = _esc(h.get("host") or "—")
            if h.get("puerto"):
                destino += f':{h["puerto"]}'
            filas.append(
                f'<li>{_insignia_sev(h["severidad"])} '
                f'<span>{_esc(h["titulo"])}</span> '
                f'<span class="suave">{destino}</span></li>')
        return "".join(filas)

    aprox = ""
    if diff["a"]["aproximada"] or diff["b"]["aproximada"]:
        aprox = (f'<p class="suave">{_esc(t["comparar_aproximada"])}</p>')
    return f"""<section class="tarjeta"><h3>{_esc(t['comparar_corridas'])}</h3>
<form method="get" action="/encargo/{encargo_id}" class="fila-form"
 style="align-items:flex-end">
<div><label>{_esc(t['comparar_base'])}</label>
<select name="cmp_a">{_opciones(id_a)}</select></div>
<div><label>{_esc(t['comparar_nueva'])}</label>
<select name="cmp_b">{_opciones(id_b)}</select></div>
<div style="flex:0"><button type="submit">{_esc(t['comparar_btn'])}</button></div>
</form>
{aprox}
<div class="cmp-resumen">
<span class="cmp-chip cmp-nuevos">{_esc(t['comparar_nuevos'])}: {r['nuevos']}</span>
<span class="cmp-chip cmp-corregidos">{_esc(t['comparar_corregidos'])}: {r['corregidos']}</span>
<span class="cmp-chip cmp-abiertos">{_esc(t['comparar_abiertos'])}: {r['aun_abiertos']}</span>
</div>
<div class="informe-dos">
<div><h4>{_esc(t['comparar_nuevos'])}</h4>
<ul class="cmp-lista">{_lista(diff['nuevos'], 'nuevos')}</ul></div>
<div><h4>{_esc(t['comparar_corregidos'])}</h4>
<ul class="cmp-lista">{_lista(diff['corregidos'], 'corregidos')}</ul></div>
</div>
<h4>{_esc(t['comparar_abiertos'])}</h4>
<ul class="cmp-lista">{_lista(diff['aun_abiertos'], 'abiertos')}</ul>
</section>"""


def _detalle(app: AplicacionWeb, lang: str, encargo_id: int,
             mensaje: str = "", error: str = "",
             consulta: dict | None = None) -> bytes:
    t = _TEXTOS[lang]
    datos = app.resumen_encargo(encargo_id)
    encargo = app.encargo_de_empresa(encargo_id)
    objetivos = app.estado.listar_objetivos(encargo_id)
    tareas = app.estado.listar_tareas(encargo_id)
    pagina_h = app.hallazgos_pagina(limite=50, encargo_id=encargo_id)
    hallazgos = pagina_h["filas"]
    total_hallazgos = pagina_h["total"]
    denegaciones = [d["evento"] for d in app.estado.eventos_recientes(
        50, encargo_id=encargo_id, tipo="denegacion",
        empresa_id=app.empresa_activa_id)]
    total_denegaciones = datos["resumen"]["denegaciones"]
    eventos = [d["evento"] for d in app.estado.eventos_recientes(
        20, encargo_id=encargo_id,
        empresa_id=app.empresa_activa_id)]
    corrida = datos["corrida"] or {}
    tope = datos["presupuesto_usd"]
    restante = (None if tope is None
                else max(tope - datos["gastado_usd"], 0.0))
    conteo = datos["resumen"]["hallazgos"]
    resumen_sev = _chips_severidad(conteo) or _esc(t["sin_datos"])
    hallazgos_html = "".join(
        _detalle_hallazgo(app, lang, d) for d in hallazgos)
    comparar_html = _comparar_corridas_html(app, lang, encargo_id, consulta)
    tareas_html = "".join(
        f"<tr><td>{x.id}</td><td><code>{_esc(x.fase)}/{_esc(x.especialista)}</code></td>"
        f"<td>{_esc(x.titulo)}</td><td>{_insignia_estado(x.estado)}</td></tr>"
        for x in tareas)
    objetivos_html = "".join(
        f"<tr><td><strong>{_esc(o.valor)}</strong></td><td>{_esc(o.tipo)}</td>"
        f"<td>{_esc(', '.join(str(p) for p in o.puertos) or '—')}</td>"
        f"<td>{_insignia_estado(o.estado)}</td></tr>" for o in objetivos)
    denegaciones_html = "".join(
        f'<li class="denegacion"><span class="cuando">'
        f'{_esc(d.creado[:16].replace("T", " "))}</span>'
        f'<span>{_esc(d.detalle)}</span></li>'
        for d in denegaciones) or (
        f'<li class="suave vacio">{_esc(t["sin_datos"])}</li>')
    eventos_html = "".join(
        f'<li class="{e.tipo if e.tipo in _TIPOS_FEED else ""}">'
        f'<span class="cuando">{_esc(e.creado[:16].replace("T", " "))}</span>'
        f'<span><span class="tipo">{_esc(e.tipo)}</span> — '
        f'{_esc(e.detalle)}</span></li>' for e in eventos) or (
        f'<li class="suave vacio">{_esc(t["sin_eventos"])}</li>')
    estado_corrida = ""
    if corrida:
        estado_corrida = (
            f'<p>{_esc(t["corrida"])}: '
            f'{_insignia_estado(corrida["estado"])}'
            f' <span class="suave">({_esc(corrida["modo"])})</span>'
            + (f' — {_esc(corrida["error"])}' if corrida.get("error")
               else "")
            + (f' — {corrida["resumen"]["hallazgos"]} hallazgos, '
               f'US${corrida["resumen"]["costo_usd"]:.4f}'
               if corrida.get("resumen") else "")
            + "</p>")
    contador_html = _contador_corrida(
        app, lang, encargo_id, app.estado_corrida(encargo_id))
    intercambios = app.intercambios_http(encargo_id, limite=100)
    intercambios_html = _intercambios_html(lang, intercambios)
    trafico = app.trafico_evidencia(encargo_id, limite=50)
    trafico_html = "".join(
        f'<article class="trafico-item"><span class="chip">'
        f'{_esc(item["tipo"])}</span> '
        f'<span class="cuando">{_esc(item["creado"][:16].replace("T", " "))}</span> '
        + (f'<a href="#h-{item["hallazgo_id"]}">{_esc(t["ver_hallazgo"])}'
           f' #{item["hallazgo_id"]}</a>' if item["hallazgo_id"] else "")
        + f'<p><strong>{_esc(item["titulo"])}</strong></p>'
        + (f'<pre>{_esc(item["detalle"])}</pre>'
           if item["detalle"] != item["titulo"] else "")
        + (f'<p class="suave">{_esc(t["hash_evidencia"])}: '
           f'<code>{_esc(item["hash_evidencia"][:32])}…</code></p>'
           if item["hash_evidencia"] else "")
        + "</article>" for item in trafico)
    ultimo_evento = eventos[0].id if eventos else 0
    grafo = app.grafo_encargo(encargo_id)
    grafo_html = f"""
<section class="tarjeta"><div class="cab"><h3>{_esc(t['grafo'])}</h3>
<span class="chip">{grafo['total_nodos']} {_esc(t['nodos'].lower())}</span>
<span class="chip">{grafo['total_aristas']} {_esc(t['aristas'].lower())}</span>
<a href="/activos?encargo={encargo_id}">{_esc(t['ver_todo'])}</a></div>
{_grafo_svg(grafo, lang, app.corrida_en_curso(encargo_id))}</section>"""
    gasto_pct = (100 * datos["gastado_usd"] / tope if tope else None)
    presupuesto_det = (
        f"{_esc(t['tope'])} "
        + ('US$%.2f' % tope if tope is not None else _esc(t['sin_tope']))
        + (f" · {_esc(t['restante'])} US${restante:.4f}"
           if restante is not None else "")
        + f" · {datos['llamadas']} {_esc(t['llamadas'])}")
    kpis_html = "".join((
        _kpi(t["estado"], _insignia_estado(encargo.estado),
             '⛔ detenido' if encargo.detenido else '', "encargos"),
        _kpi(t["hallazgos"], str(total_hallazgos), resumen_sev,
             "hallazgos", "rojo"),
        _kpi(t["progreso"],
             f"{datos['tareas_completadas']}/{datos['tareas_total']}",
             f"{100 * datos['progreso']:.0f}%", "benchmark", "verde",
             extra=_barra(100 * datos['progreso'])),
        _kpi(t["presupuesto"], f"US${datos['gastado_usd']:.4f}",
             presupuesto_det, "dinero", "ambar",
             extra=_barra(gasto_pct, 'gasto')),
    ))
    cuerpo = f"""
<p><a href="/encargos">{_esc(t['volver'])}</a></p>
{_mensajes(mensaje, error)}
<div class="kpis">{kpis_html}</div>
<nav class="pestanas" role="tablist" aria-label="{_esc(t['tab_operacion'])}">
<button type="button" role="tab" data-pestana="operacion"
 aria-selected="true">{_esc(t['tab_operacion'])}</button>
<button type="button" role="tab" data-pestana="hallazgos"
 aria-selected="false">{_esc(t['hallazgos'])} ({total_hallazgos})</button>
<button type="button" role="tab" data-pestana="trafico"
 aria-selected="false">{_esc(t['tab_trafico'])}</button>
<button type="button" role="tab" data-pestana="activos"
 aria-selected="false">{_esc(t['tab_activos'])}</button>
<button type="button" role="tab" data-pestana="presupuesto"
 aria-selected="false">{_esc(t['presupuesto'])}</button>
</nav>
<div data-panel="operacion" role="tabpanel">
<div class="rejilla">
<section class="tarjeta"><h3>#{encargo.id} {_esc(encargo.nombre)}</h3>
{estado_corrida}
{contador_html}
<div class="fila-acciones">
<form method="post" action="/encargo/{encargo.id}/informe">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button class="secundario" type="submit">{_esc(t['informe'])}</button></form>
<a class="boton secundario" href="/encargo/{encargo.id}/informe.html?lang={lang}"
 target="_blank" rel="noopener">{_esc(t['informe_html_descargar'])}</a>
<a class="boton secundario" href="/encargo/{encargo.id}/sarif"
 download="optimus-{encargo.id}.sarif">{_esc(t['sarif_descargar'])}</a>
<a class="boton secundario" href="/encargo/{encargo.id}/poc"
 download="optimus-{encargo.id}-poc.sh">{_esc(t['poc_descargar'])}</a>
<form method="post" action="/encargo/{encargo.id}/reanudar">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button class="secundario" type="submit">{_esc(t['reanudar'])}</button></form>
<form method="post" action="/encargo/{encargo.id}/detener">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button class="peligro" type="submit">{_esc(t['detener'])}</button></form>
</div></section>
<section class="tarjeta" id="tarjeta-sandbox" data-sandbox
 data-txt-listo="{_esc(t['sandbox_listo'])}"
 data-txt-no="{_esc(t['sandbox_no_preparado'])}"
 data-txt-prep="{_esc(t['sandbox_preparando'])}"
 data-txt-nodocker="{_esc(t['sandbox_sin_docker'])}"
 data-txt-error="{_esc(t['sandbox_error'])}">
<h3>{_esc(t['sandbox_titulo'])}
<span class="insignia est-neutro" data-sandbox-chip>…</span></h3>
<p class="suave">{_esc(t['sandbox_ayuda'])}</p>
<form method="post" action="/sandbox/preparar">
<input type="hidden" name="csrf" value="{app.csrf()}">
<button type="submit" class="secundario" data-sandbox-btn>
{_icono('rayo')} {_esc(t['sandbox_preparar_btn'])}</button></form></section>
<section class="tarjeta"><h3>{_esc(t['corrida'])}</h3>
<form method="post" action="/encargo/{encargo.id}/corrida">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div class="fila-form">
<div><label>Modo</label><select name="modo">
<option value="simulacion">{_esc(t['simulacion'])}</option>
<option value="real">{_esc(t['real'])}</option></select></div>
<div><label>{_esc(t['lbl_iteraciones'])}</label>
<input name="iteraciones" type="number" min="1" max="10" value="{(encargo.configuracion or {}).get('iteraciones', 3)}"></div>
<div><label>{_esc(t['lbl_concurrencia'])}</label>
<input name="concurrencia" type="number" min="1" max="8" value="{(encargo.configuracion or {}).get('concurrencia', 2)}"></div>
</div>
<div class="fila-acciones" style="justify-content:space-between">
<label><input type="checkbox" name="distribuidor" value="1" checked
 style="width:auto;margin:0 .4rem 0 0;vertical-align:middle"> {_esc(t['lbl_distribuidor'])}</label>
<button class="exito" type="submit">{_icono('rayo')} {_esc(t['lanzar'])}</button>
</div></form></section>
</div>
<section class="tarjeta"><h3>{_esc(t['actividad_vivo'])}
<span class="chip" id="vivo-estado">{_esc(t['conexion_vivo'])}</span></h3>
<div class="feed-scroll"><ul class="feed" id="actividad-vivo"
 data-encargo="{encargo.id}" data-ultimo="{ultimo_evento}"
 data-conectado="{_esc(t['conexion_vivo'])}"
 data-reconectando="{_esc(t['conexion_pausa'])}">{eventos_html}</ul></div>
</section>
<div class="rejilla ancha">
<section class="tarjeta"><h3>{_esc(t['objetivos'])}</h3>
<div class="tabla-envoltura"><table>
<tr><th>{_esc(t['lbl_objetivo'])}</th><th>{_esc(t['tipo'])}</th><th>{_esc(t['lbl_puertos'])}</th>
<th>{_esc(t['estado'])}</th></tr>{objetivos_html}</table></div></section>
<section class="tarjeta"><h3>{_esc(t['tareas'])}</h3>
<div class="tabla-envoltura feed-scroll"><table>
<tr><th>#</th><th>{_esc(t['lbl_fase'])}</th><th>{_esc(t['lbl_tarea'])}</th><th>{_esc(t['estado'])}</th></tr>
{tareas_html}</table></div></section>
</div>
<section class="tarjeta"><h3>{_esc(t['denegaciones'])}
({total_denegaciones})</h3><ul class="feed">{denegaciones_html}</ul></section>
<section class="tarjeta"><div class="cab"><h3>{_esc(t['aprobaciones'])}</h3>
<a href="/aprobaciones?encargo={encargo.id}">{_esc(t['ver_todo'])}</a></div>
<div class="tabla-envoltura"><table>
<tr><th>#</th><th>{_esc(t['encargo'])}</th><th>{_esc(t['accion'])}</th>
<th>{_esc(t['destino'])}</th><th>{_esc(t['descripcion'])}</th>
<th>{_esc(t['estado'])}</th><th>{_esc(t['expira'])}</th>
<th>{_esc(t['motivo'])}</th><th></th></tr>
{''.join(_fila_aprobacion(app, lang, a, encargo.nombre) for a in app.aprobaciones(encargo.id)[:10]) or f'<tr><td class="suave" colspan="9">{_esc(t["sin_aprobaciones"])}</td></tr>'}
</table></div></section>
{_formulario_solicitar_aprobacion(app, lang, encargo.id)}
</div>
<div data-panel="hallazgos" role="tabpanel" hidden>
<section class="tarjeta"><h3>{_esc(t['hallazgos'])} ({total_hallazgos})</h3>
{hallazgos_html or _vacio(t["sin_datos"], lang)}
{f'<p><a href="/hallazgos?encargo={encargo_id}">{_esc(t["ver_todo"])} ({total_hallazgos})</a></p>' if total_hallazgos > len(hallazgos) else ''}
</section>
{comparar_html}</div>
<div data-panel="trafico" role="tabpanel" hidden>
<section class="tarjeta"><h3>{_esc(t['tr_intercambios'])}</h3>
<p class="suave">{_esc(t['trafico_ayuda'])}</p>
{intercambios_html}
</section>
<section class="tarjeta"><h3>{_esc(t['hash_evidencia'])}</h3>
{trafico_html or f'<p class="suave">{_esc(t["sin_trafico"])}</p>'}
</section></div>
<div data-panel="activos" role="tabpanel" hidden>
{f'<section class="tarjeta"><h3>{_esc(t["descripcion"])}</h3><p>{_esc(encargo.descripcion)}</p></section>' if encargo.descripcion else ''}
{grafo_html}
</div>
<div data-panel="presupuesto" role="tabpanel" hidden>
<section class="tarjeta"><h3>{_esc(t['presupuesto'])}</h3>
<p>US${datos['gastado_usd']:.4f} · {presupuesto_det}</p>
{_barra(gasto_pct, 'gasto')}
<form method="post" action="/encargo/{encargo.id}/presupuesto">
<input type="hidden" name="csrf" value="{app.csrf()}">
<div class="fila-form"><div><label>{_esc(t['fijar'])}</label>
<input name="tope" type="number" step="0.01" min="0.01" required
 placeholder="0.50"></div>
<div style="flex:0"><button type="submit">{_esc(t['fijar'])}</button></div></div></form>
</section></div>"""
    return _pagina(app, lang, f"#{encargo.id} {encargo.nombre}", cuerpo,
                   activa="/encargos")


# ------------------------------------------------------- JavaScript propio

# Feed de actividad en vivo: consulta /api/actividad (misma sesión,
# solo lectura) y pinta con textContent, nunca innerHTML.
_JS_SANDBOX = r"""
(function () {
  var card = document.querySelector('[data-sandbox]');
  if (!card || !window.fetch) return;
  var chip = card.querySelector('[data-sandbox-chip]');
  var btn = card.querySelector('[data-sandbox-btn]');
  var etiquetas = {listo: card.getAttribute('data-txt-listo') || 'listo',
    no_preparado: card.getAttribute('data-txt-no') || 'no preparado',
    preparando: card.getAttribute('data-txt-prep') || 'preparando…',
    sin_docker: card.getAttribute('data-txt-nodocker') || 'sin Docker',
    error: card.getAttribute('data-txt-error') || 'error'};
  function pinta(est) {
    var fase = est.fase || 'error';
    chip.textContent = etiquetas[fase] || fase;
    chip.className = 'insignia ' + (est.listo ? 'sev-baja'
      : fase === 'preparando' ? 'est-neutro' : 'sev-alta');
    if (btn) btn.disabled = (fase === 'preparando' || est.listo);
  }
  function sondea() {
    fetch('/api/sandbox', {headers: {'Accept': 'application/json'}})
      .then(function (r) { return r.json(); })
      .then(function (est) {
        pinta(est);
        if (est.fase === 'preparando') setTimeout(sondea, 3000);
      }).catch(function () {});
  }
  sondea();
})();
"""

_JS_CONTADOR = r"""
(function () {
  var cc = document.getElementById('corrida-contador');
  if (!cc || !window.fetch) return;
  var textos = {};
  var bloque = cc.querySelector('[data-cc-textos]');
  try { textos = JSON.parse(bloque.textContent); } catch (e) {}
  var reloj = cc.querySelector('[data-cc-reloj]');
  var chip = cc.querySelector('[data-cc-estado]');
  var act = cc.querySelector('[data-cc-act]');
  var encargo = cc.dataset.encargo;
  var base = parseFloat(cc.dataset.transcurrido);
  var limite = parseFloat(cc.dataset.limite);
  var enCurso = cc.dataset.encurso === '1';
  function reloj_ms() {
    return (window.performance && performance.now)
      ? performance.now() : Date.now();
  }
  var t0 = reloj_ms();
  function dos(n) {
    n = Math.max(0, Math.floor(n));
    var h = Math.floor(n / 3600), m = Math.floor((n % 3600) / 60), s = n % 60;
    var mm = ('0' + m).slice(-2), ss = ('0' + s).slice(-2);
    return n >= 3600 ? (h + ':' + mm + ':' + ss) : (mm + ':' + ss);
  }
  function pintarReloj() {
    if (isNaN(base)) { if (reloj) reloj.textContent = '—'; return; }
    var trans = base + (enCurso ? (reloj_ms() - t0) / 1000 : 0);
    var txt = dos(trans);
    if (!isNaN(limite) && limite > 0) {
      txt += ' / ' + dos(limite) + ' · ' + (textos.quedan || '') + ' '
        + dos(Math.max(0, limite - trans));
    } else {
      txt += ' · ' + (textos.sin_limite || '');
    }
    if (reloj) reloj.textContent = txt;
  }
  function aplicar(d) {
    base = (d.transcurrido_s == null) ? NaN : d.transcurrido_s;
    limite = (d.limite_s == null) ? NaN : d.limite_s;
    enCurso = !!d.en_curso;
    t0 = reloj_ms();
    cc.dataset.estado = d.estado;
    cc.className = 'corrida-contador estado-' + d.estado;
    if (chip) {
      var etiqueta = (textos.estados && textos.estados[d.estado]) || d.estado;
      chip.lastChild.textContent = etiqueta;
    }
    if (act) {
      if (d.ultimo_hace_s == null) act.textContent = '';
      else if (d.sin_actividad)
        act.textContent = (textos.sin_actividad || '') + ' '
          + Math.floor(d.ultimo_hace_s) + 's';
      else
        act.textContent = (textos.ultima || '') + ' '
          + Math.floor(d.ultimo_hace_s) + 's';
      act.classList.toggle('alerta', !!d.sin_actividad);
    }
    pintarReloj();
  }
  function consultar() {
    if (document.hidden) return;
    fetch('/api/corrida?encargo=' + encodeURIComponent(encargo),
          {credentials: 'same-origin', headers: {'Accept': 'application/json'}})
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(aplicar).catch(function () {});
  }
  pintarReloj();
  setInterval(pintarReloj, 1000);
  consultar();
  setInterval(consultar, 5000);
})();
"""

# W11: filtra y muestra los intercambios HTTP (datos ya redactados en un
# JSON embebido). Construye el DOM con textContent, nunca innerHTML.
_JS_TRAFICO = r"""
(function () {
  var fuente = document.querySelector('[data-intercambios]');
  var lista = document.querySelector('[data-tr-lista]');
  var detalle = document.querySelector('[data-tr-detalle]');
  if (!fuente || !lista || !detalle) return;
  var datos, T;
  try {
    datos = JSON.parse(fuente.textContent);
    T = JSON.parse(document.querySelector(
      '[data-intercambios-textos]').textContent);
  } catch (e) { return; }
  var fMet = document.querySelector('[data-tr-metodo]');
  var fEst = document.querySelector('[data-tr-estado]');
  var fHost = document.querySelector('[data-tr-host]');
  var fTxt = document.querySelector('[data-tr-texto]');
  var seleccionado = null;
  function claseEstado(c) {
    if (!c) return 'e-na';
    return 'e-' + Math.floor(c / 100) + 'xx';
  }
  function coincide(x) {
    if (fMet && fMet.value && x.metodo !== fMet.value) return false;
    if (fEst && fEst.value) {
      var v = fEst.value.trim().toLowerCase();
      var c = String(x.estado || '');
      if (/^\d$/.test(v)) { if (c.charAt(0) !== v) return false; }
      else if (/^\dxx$/.test(v)) { if (c.charAt(0) !== v.charAt(0)) return false; }
      else if (c !== v) return false;
    }
    if (fHost && fHost.value &&
        (x.host || '').toLowerCase().indexOf(
          fHost.value.toLowerCase()) < 0) return false;
    if (fTxt && fTxt.value) {
      var q = fTxt.value.toLowerCase();
      var heno = ((x.url || '') + ' ' + (x.req_cuerpo || '') + ' ' +
                  (x.resp_cuerpo || '')).toLowerCase();
      if (heno.indexOf(q) < 0) return false;
    }
    return true;
  }
  function crear(tag, clase, texto) {
    var el = document.createElement(tag);
    if (clase) el.className = clase;
    if (texto != null) el.textContent = texto;
    return el;
  }
  function curlDe(x) {
    var p = ['curl', '-i', '-X', x.metodo];
    var cabs = (x.req_cabeceras || '').split('\n');
    for (var i = 0; i < cabs.length; i++) {
      if (cabs[i].trim()) { p.push('-H'); p.push("'" + cabs[i].trim() + "'"); }
    }
    if (x.req_cuerpo) { p.push('--data'); p.push("'" + x.req_cuerpo + "'"); }
    p.push("'" + x.url + "'");
    return p.join(' ');
  }
  function columna(titulo, lineas, cabeceras, cuerpo) {
    var col = crear('div', 'tr-col');
    col.appendChild(crear('h4', null, titulo));
    if (lineas) col.appendChild(crear('p', 'tr-linea', lineas));
    if (cabeceras) {
      col.appendChild(crear('h5', null, T.tr_cabeceras));
      col.appendChild(crear('pre', null, cabeceras));
    }
    col.appendChild(crear('h5', null, T.tr_cuerpo));
    col.appendChild(crear('pre', null, cuerpo || '—'));
    return col;
  }
  function seleccionar(x) {
    seleccionado = x.id;
    while (detalle.firstChild) detalle.removeChild(detalle.firstChild);
    var cols = crear('div', 'tr-cols');
    cols.appendChild(columna(T.tr_peticion, x.metodo + ' ' + x.url,
      x.req_cabeceras, x.req_cuerpo));
    cols.appendChild(columna(T.tr_respuesta,
      (x.estado != null ? 'HTTP ' + x.estado : '—'),
      x.resp_cabeceras, x.resp_cuerpo));
    detalle.appendChild(cols);
    var acc = crear('div', 'tr-acc');
    var btn = crear('button', 'sec', T.tr_copiar_curl);
    btn.type = 'button';
    btn.addEventListener('click', function () {
      var txt = curlDe(x);
      var ok = function () { btn.textContent = T.tr_copiado;
        setTimeout(function () { btn.textContent = T.tr_copiar_curl; }, 1500); };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(ok, ok);
      } else { ok(); }
    });
    acc.appendChild(btn);
    acc.appendChild(crear('span', 'suave', T.tr_curl_nota));
    if (x.hallazgo_id) {
      var a = document.createElement('a');
      a.href = '#h-' + x.hallazgo_id;
      a.textContent = T.ver_hallazgo + ' #' + x.hallazgo_id;
      a.addEventListener('click', function () {
        var tab = document.querySelector('[data-pestana="hallazgos"]');
        if (tab) tab.click();
      });
      acc.appendChild(a);
    }
    detalle.appendChild(acc);
    pintarLista();
  }
  function pintarLista() {
    while (lista.firstChild) lista.removeChild(lista.firstChild);
    var visibles = datos.filter(coincide);
    for (var i = 0; i < visibles.length; i++) {
      (function (x) {
        var li = crear('li', 'tr-item' +
          (x.id === seleccionado ? ' sel' : ''));
        li.setAttribute('role', 'option');
        li.tabIndex = 0;
        li.appendChild(crear('span', 'tr-met m-' + x.metodo, x.metodo));
        li.appendChild(crear('span', 'tr-cod ' + claseEstado(x.estado),
          x.estado != null ? String(x.estado) : '—'));
        var u = crear('span', 'tr-url', x.url);
        li.appendChild(u);
        var meta = crear('span', 'tr-meta',
          x.herramienta +
          (x.duracion_ms != null ? ' · ' + x.duracion_ms + ' ms' : '') +
          (x.tam_bytes != null ? ' · ' + x.tam_bytes + ' B' : '') +
          (x.simulado ? ' · ' + T.tr_simulado : ''));
        li.appendChild(meta);
        li.addEventListener('click', function () { seleccionar(x); });
        li.addEventListener('keydown', function (ev) {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault(); seleccionar(x);
          }
        });
        lista.appendChild(li);
      })(visibles[i]);
    }
  }
  [fMet, fEst, fHost, fTxt].forEach(function (el) {
    if (el) el.addEventListener('input', pintarLista);
  });
  // Desde un hallazgo: abre la pestaña Tráfico y selecciona el intercambio.
  document.querySelectorAll('[data-ir-intercambio]').forEach(function (b) {
    b.addEventListener('click', function () {
      var id = parseInt(b.getAttribute('data-ir-intercambio'), 10);
      var x = datos.filter(function (d) { return d.id === id; })[0];
      if (!x) return;
      var tab = document.querySelector('[data-pestana="trafico"]');
      if (tab) tab.click();
      seleccionar(x);
      detalle.scrollIntoView({ block: 'nearest' });
    });
  });
  pintarLista();
})();
"""

_JS_TOKENS = r"""
(function () {
  var caja = document.getElementById('tok-resumen');
  if (!caja || !window.fetch) return;
  var es = (document.documentElement.lang || 'es').slice(0, 2) !== 'en';
  function miles(n) {
    try { return Number(n || 0).toLocaleString(es ? 'es' : 'en'); }
    catch (x) { return String(n || 0); }
  }
  function usd(n) { return 'US$' + Number(n || 0).toFixed(4); }
  function set(clave, texto) {
    var el = caja.querySelector('[data-tok="' + clave + '"]');
    if (el) el.textContent = texto;
  }
  function chipModelo(nivel, modelo) {
    var td = document.createElement('td');
    var chip = document.createElement('span');
    chip.className = 'chip-modelo m-' + (['eco', 'pro', 'local'].indexOf(nivel) >= 0 ? nivel : 'eco');
    chip.textContent = nivel;
    var nom = document.createElement('span');
    nom.className = 'tok-mod-nombre';
    nom.textContent = modelo;
    td.appendChild(chip); td.appendChild(nom);
    return td;
  }
  function celNum(txt) {
    var td = document.createElement('td');
    td.className = 'num';
    td.textContent = txt;
    return td;
  }
  function pintarModelos(filas) {
    var cuerpo = caja.querySelector('[data-tok-modelos]');
    if (!cuerpo) return;
    cuerpo.textContent = '';
    if (!filas || !filas.length) return;
    filas.forEach(function (m) {
      var sub = (m.tokens_entrada || 0) + (m.tokens_cache || 0) + (m.tokens_salida || 0);
      var tr = document.createElement('tr');
      tr.appendChild(chipModelo(m.nivel, m.modelo));
      tr.appendChild(celNum(miles(m.llamadas)));
      tr.appendChild(celNum(miles(sub)));
      tr.appendChild(celNum(usd(m.gastado_usd)));
      cuerpo.appendChild(tr);
    });
  }
  function aplicar(k) {
    if (!k) return;
    set('total', miles(k.tokens_total));
    set('entrada', miles(k.tokens_entrada));
    set('cache', miles(k.tokens_cache));
    set('salida', miles(k.tokens_salida));
    set('llamadas', miles(k.llamadas_llm));
    set('costo', usd(k.gasto_usd));
    pintarModelos(k.por_modelo);
  }
  function consultar() {
    if (document.hidden) return;
    fetch('/api/estado', {credentials: 'same-origin', headers: {'Accept': 'application/json'}})
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { aplicar(d.kpis); })
      .catch(function () {});
  }
  var visible = true;
  if (window.IntersectionObserver) {
    new IntersectionObserver(function (e) { visible = e[0].isIntersecting; }).observe(caja);
  }
  setInterval(function () { if (visible) consultar(); }, 10000);
})();
"""


_JS_FEED = r"""
(function () {
  var lista = document.getElementById('feed-vivo');
  if (!lista || !window.fetch) return;
  var ind = document.getElementById('vivo-ind');
  var ultimo = parseInt(lista.dataset.ultimo || '0', 10);
  var maximo = parseInt(lista.dataset.max || '14', 10);
  var completo = lista.dataset.completo === '1';
  var tipos = {denegacion: 1, hallazgo: 1, corrida: 1, accion: 1};
  function estado(ok) {
    if (!ind) return;
    ind.classList.toggle('pausa', !ok);
    ind.lastChild.textContent = ok ? lista.dataset.vivo : lista.dataset.pausa;
  }
  function item(e) {
    var li = document.createElement('li');
    li.className = 'nuevo' + (tipos[e.tipo] ? ' ' + e.tipo : '');
    var cuando = document.createElement('span');
    cuando.className = 'cuando';
    cuando.textContent = String(e.creado || '').slice(0, 16).replace('T', ' ');
    var cuerpo = document.createElement('span');
    var tipo = document.createElement('span');
    tipo.className = 'tipo';
    tipo.textContent = e.tipo;
    var enlace = document.createElement('a');
    enlace.href = '/encargo/' + encodeURIComponent(e.encargo_id);
    enlace.textContent = '#' + e.encargo_id + (completo ? ' ' + e.encargo_nombre : '');
    cuerpo.appendChild(tipo);
    cuerpo.appendChild(document.createTextNode(' · '));
    cuerpo.appendChild(enlace);
    if (completo) cuerpo.appendChild(document.createElement('br'));
    cuerpo.appendChild(document.createTextNode(' ' + (completo ? e.detalle : String(e.detalle).slice(0, 180))));
    li.appendChild(cuando);
    li.appendChild(cuerpo);
    return li;
  }
  function consultar() {
    if (document.hidden) return;
    fetch('/api/actividad?desde=' + ultimo, {credentials: 'same-origin', headers: {'Accept': 'application/json'}})
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) {
        estado(true);
        (d.eventos || []).forEach(function (e) {
          var vacio = lista.querySelector('.vacio');
          if (vacio) vacio.remove();
          lista.insertBefore(item(e), lista.firstChild);
          ultimo = Math.max(ultimo, e.id);
        });
        while (lista.children.length > maximo) lista.removeChild(lista.lastChild);
      })
      .catch(function () { estado(false); });
  }
  var visible = true;
  if (window.IntersectionObserver) {
    new IntersectionObserver(function (entradas) {
      visible = entradas[0].isIntersecting;
    }).observe(lista);
  }
  setInterval(function () { if (visible) consultar(); }, 8000);
  document.addEventListener('visibilitychange', consultar);
})();
"""





# Fase W1: Ctrl+K, toasts, pestañas y SSE con reanudación.
# Todo con textContent; el token viaja en cookie HttpOnly o cabecera,
# nunca en la URL.
# W6: microinteracciones globales (sin innerHTML ni recursos externos).
_JS_W6 = r"""
(function () {
  document.querySelectorAll('select[data-idioma]').forEach(function (s) {
    s.addEventListener('change', function () { s.form.submit(); });
  });
  document.querySelectorAll('[data-abrir-paleta]').forEach(function (b) {
    b.addEventListener('click', function () {
      document.dispatchEvent(new KeyboardEvent('keydown', {key: 'k', ctrlKey: true}));
    });
  });
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (!f || f.method !== 'post' || e.defaultPrevented) return;
    var b = e.submitter || f.querySelector('button[type="submit"],button:not([type])');
    if (b) { b.classList.add('cargando'); b.setAttribute('aria-busy', 'true'); }
  });
  function abrirHash() {
    if (!/^#h-\d+$/.test(location.hash)) return;
    var d = document.querySelector(location.hash);
    if (d && d.tagName === 'DETAILS') { d.open = true; }
  }
  window.addEventListener('hashchange', abrirHash);
  abrirHash();
  window.addEventListener('pageshow', function () {
    document.querySelectorAll('.cargando').forEach(function (b) {
      b.classList.remove('cargando'); b.removeAttribute('aria-busy');
    });
  });
})();
"""

_JS_W1 = r"""
(function () {
  function toast(texto, clase) {
    var caja = document.getElementById('toasts');
    if (!caja || !texto) return;
    var d = document.createElement('div');
    d.className = 'toast ' + (clase || '');
    d.textContent = texto;
    caja.appendChild(d);
    setTimeout(function () { d.remove(); }, 6000);
  }
  window.optimusToast = toast;
  document.querySelectorAll('[data-toast]').forEach(function (el) {
    toast(el.textContent, el.dataset.toast);
  });

  // Pestañas del detalle de encargo (hash #h-<id> abre Hallazgos).
  var botones = document.querySelectorAll('[data-pestana]');
  function activar(nombre) {
    botones.forEach(function (b) {
      b.setAttribute('aria-selected', b.dataset.pestana === nombre ? 'true' : 'false');
    });
    document.querySelectorAll('[data-panel]').forEach(function (panel) {
      panel.hidden = panel.dataset.panel !== nombre;
    });
  }
  if (botones.length) {
    botones.forEach(function (b) {
      b.addEventListener('click', function () { activar(b.dataset.pestana); });
    });
    activar(/^#h-/.test(location.hash) ? 'hallazgos' : 'operacion');
    if (/^#h-/.test(location.hash)) {
      var destino = document.querySelector(location.hash);
      if (destino) { destino.open = true; destino.scrollIntoView(); }
    }
  }

  // Buscador global Ctrl+K contra /api/buscar (misma sesión).
  var fondo = document.getElementById('paleta-fondo');
  var entrada = document.getElementById('paleta-entrada');
  var resultados = document.getElementById('paleta-resultados');
  var activo = 0, temporizador = null;
  function pintar(items) {
    resultados.textContent = '';
    if (!items.length) {
      var vacio = document.createElement('div');
      vacio.className = 'resultado suave';
      vacio.textContent = resultados.dataset.vacio || '—';
      resultados.appendChild(vacio);
      return;
    }
    items.forEach(function (item, i) {
      var a = document.createElement('a');
      a.className = 'resultado' + (i === activo ? ' activo' : '');
      a.href = item.href;
      var titulo = document.createElement('strong');
      titulo.textContent = item.titulo;
      var detalle = document.createElement('span');
      detalle.className = 'suave';
      detalle.textContent = ' · ' + item.tipo + ' · ' + item.detalle;
      a.appendChild(titulo); a.appendChild(detalle);
      resultados.appendChild(a);
    });
  }
  function buscar() {
    resultados.innerHTML = '<div class="esqueleto" style="margin:1rem"></div>';
    fetch('/api/buscar?q=' + encodeURIComponent(entrada.value),
          {credentials: 'same-origin', headers: {'Accept': 'application/json'}})
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { activo = 0; pintar(d.resultados || []); })
      .catch(function () { pintar([]); });
  }
  function abrirPaleta() {
    if (!fondo) return;
    fondo.hidden = false; fondo.classList.add('abierta');
    entrada.value = ''; entrada.focus(); buscar();
  }
  function cerrarPaleta() {
    if (!fondo) return;
    fondo.classList.remove('abierta'); fondo.hidden = true;
  }
  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault(); abrirPaleta();
    } else if (e.key === 'Escape') {
      cerrarPaleta();
    } else if (fondo && !fondo.hidden && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      e.preventDefault();
      var enlaces = resultados.querySelectorAll('a.resultado');
      if (!enlaces.length) return;
      activo = (activo + (e.key === 'ArrowDown' ? 1 : -1) + enlaces.length) % enlaces.length;
      enlaces.forEach(function (a, i) { a.classList.toggle('activo', i === activo); });
    } else if (fondo && !fondo.hidden && e.key === 'Enter') {
      var elegido = resultados.querySelectorAll('a.resultado')[activo];
      if (elegido) { e.preventDefault(); location.href = elegido.href; }
    }
  });
  if (entrada) entrada.addEventListener('input', function () {
    clearTimeout(temporizador); temporizador = setTimeout(buscar, 180);
  });
  if (fondo) fondo.addEventListener('click', function (e) {
    if (e.target === fondo) cerrarPaleta();
  });

  // SSE de actividad del encargo: fetch con Last-Event-ID al reconectar.
  var vivo = document.getElementById('actividad-vivo');
  if (!vivo || !window.fetch || !window.ReadableStream) return;
  var ultimo = parseInt(vivo.dataset.ultimo || '0', 10);
  var estado = document.getElementById('vivo-estado');
  function marcar(ok) {
    if (!estado) return;
    estado.textContent = ok ? vivo.dataset.conectado : vivo.dataset.reconectando;
  }
  function pintarEvento(e) {
    var vacio = vivo.querySelector('.vacio');
    if (vacio) vacio.remove();
    var li = document.createElement('li');
    li.className = 'nuevo ' + e.tipo;
    var cuando = document.createElement('span');
    cuando.className = 'cuando';
    cuando.textContent = String(e.creado || '').slice(0, 16).replace('T', ' ');
    var cuerpo = document.createElement('span');
    var tipo = document.createElement('span');
    tipo.className = 'tipo'; tipo.textContent = e.tipo;
    cuerpo.appendChild(tipo);
    cuerpo.appendChild(document.createTextNode(' — ' + e.detalle));
    li.appendChild(cuando); li.appendChild(cuerpo);
    vivo.insertBefore(li, vivo.firstChild);
    while (vivo.children.length > 40) vivo.removeChild(vivo.lastChild);
    if (e.tipo === 'hallazgo' || e.tipo === 'denegacion' || e.tipo === 'corrida') {
      toast(e.tipo + ': ' + e.detalle, e.tipo === 'denegacion' ? 'error' : 'ok');
    }
  }
  function conectar() {
    var cabeceras = {'Accept': 'text/event-stream'};
    if (ultimo > 0) cabeceras['Last-Event-ID'] = String(ultimo);
    fetch('/api/eventos?encargo=' + encodeURIComponent(vivo.dataset.encargo),
          {credentials: 'same-origin', headers: cabeceras})
      .then(function (r) {
        if (!r.ok || !r.body) throw new Error(r.status);
        marcar(true);
        var lector = r.body.getReader();
        var decodificador = new TextDecoder();
        var resto = '';
        function leer() {
          return lector.read().then(function (trozo) {
            if (trozo.done) throw new Error('fin');
            resto += decodificador.decode(trozo.value, {stream: true});
            var bloques = resto.split('\n\n');
            resto = bloques.pop();
            bloques.forEach(function (bloque) {
              var datos = '';
              bloque.split('\n').forEach(function (linea) {
                if (linea.indexOf('id:') === 0) ultimo = parseInt(linea.slice(3), 10) || ultimo;
                if (linea.indexOf('data:') === 0) datos += linea.slice(5).trim();
              });
              if (datos) { try { pintarEvento(JSON.parse(datos)); } catch (err) {} }
            });
            return leer();
          });
        }
        return leer();
      })
      .catch(function () { marcar(false); setTimeout(conectar, 3000); });
  }
  conectar();
})();
"""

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
        cabeceras = dict(cabeceras or {})
        if (len(cuerpo) > 1024 and "gzip" in
                (self.headers.get("Accept-Encoding") or "")
                and tipo.split(";")[0] in (
                    "text/html", "application/json", "text/markdown",
                    "image/svg+xml")):
            cuerpo = gzip.compress(cuerpo, compresslevel=3)
            cabeceras["Content-Encoding"] = "gzip"
            cabeceras["Vary"] = "Accept-Encoding"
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
        for clave, valor in cabeceras.items():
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
        tipo = self.headers.get("Content-Type", "")
        if tipo.split(";", 1)[0].strip() == "multipart/form-data":
            # W29: subida de archivos (JSON del agente / CSV airodump).
            return _parsear_multipart(crudo, tipo)
        datos = parse_qs(crudo.decode("utf-8", "replace"),
                         keep_blank_values=True)
        return {clave: valores[0] for clave, valores in datos.items()}

    def _empresa_desde_cookie(self) -> None:
        galletas = SimpleCookie(self.headers.get("Cookie", ""))
        if "optimus_empresa" in galletas:
            try:
                self.app.fijar_empresa(
                    int(galletas["optimus_empresa"].value))
            except (ValueError, KeyError):
                pass  # archivada/borrada: queda la activa del servidor

    @staticmethod
    def _cookie_empresa(empresa_id: int) -> dict:
        return {"Set-Cookie":
                f"optimus_empresa={empresa_id}; Path=/; "
                "HttpOnly; SameSite=Strict"}

    def _exigir_csrf(self, formulario: dict) -> bool:
        # Con cabecera de token no hay CSRF posible; con cookie, sí.
        if self.app.token_valido(self.headers.get("X-Optimus-Token")):
            return True
        return self.app.csrf_valido(formulario.get("csrf"))


    def _sse_eventos(self, encargo_id: int | None, desde: int) -> None:
        """SSE W1: cursor Last-Event-ID, heartbeat, sin secretos.

        Autenticación ya exigida (cookie HttpOnly o cabecera de token);
        el token nunca viaja en la URL. Solo lectura.
        """
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        cursor = desde
        ultimo_latido = time.monotonic()
        try:
            self.wfile.write(b"retry: 3000\n\n")
            self.wfile.flush()
            while True:
                eventos = self.app.eventos_desde(encargo_id, cursor)
                for evento in eventos:
                    cursor = evento["id"]
                    datos = json.dumps(evento, ensure_ascii=False)
                    self.wfile.write(
                        f"id: {cursor}\nevent: {evento['tipo']}\n"
                        f"data: {datos}\n\n".encode("utf-8"))
                if eventos:
                    self.wfile.flush()
                    ultimo_latido = time.monotonic()
                elif time.monotonic() - ultimo_latido >= self.app.sse_latido_s:
                    self.wfile.write(b": latido\n\n")
                    self.wfile.flush()
                    ultimo_latido = time.monotonic()
                time.sleep(self.app.sse_sondeo_s)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        except Exception:
            return  # cliente cerrado o estado detenido al apagar

    def do_GET(self) -> None:  # noqa: N802 (nombre de la stdlib)
        url = urlparse(self.path)
        consulta = parse_qs(url.query)
        lang = self._idioma(consulta)
        _IDIOMA_ACTUAL.set(lang)
        ruta = url.path.rstrip("/") or "/"
        cabeceras = {}
        if (consulta.get("lang") or [None])[0] in _TEXTOS:
            cabeceras["Set-Cookie"] = (
                f"optimus_lang={lang}; Path=/; SameSite=Strict")
        if ruta in ("/assets/logo.svg", "/assets/banner.svg"):
            self._responder(HTTPStatus.OK, _activo(Path(ruta).name),
                            "image/svg+xml", cabeceras)
            return
        if ruta == "/favicon.ico":
            # El navegador pide /favicon.ico por su cuenta; servimos el
            # logo SVG (sin token) para no dejar un 404 en la consola.
            cab_ico = dict(cabeceras)
            cab_ico["Cache-Control"] = "public, max-age=86400"
            self._responder(HTTPStatus.OK, _activo("logo.svg"),
                            "image/svg+xml", cab_ico)
            return
        if not self._autenticado():
            self._responder(HTTPStatus.UNAUTHORIZED,
                            _login(self.app, lang), cabeceras=cabeceras)
            return
        self._empresa_desde_cookie()
        mensaje = (consulta.get("mensaje") or [""])[0]
        error = (consulta.get("error") or [""])[0]
        try:
            if ruta == "/":
                cuerpo = _resumen(self.app, lang, mensaje, error)
            elif ruta == "/encargos":
                cuerpo = _encargos(self.app, lang, mensaje, error,
                                   consulta)
            elif ruta == "/aprobaciones":
                cuerpo = _aprobaciones(self.app, lang, consulta,
                                       mensaje, error)
            elif ruta == "/hallazgos":
                cuerpo = _hallazgos(self.app, lang, consulta)
            elif ruta == "/programaciones":
                cuerpo = _programaciones(self.app, lang, mensaje, error)
            elif ruta == "/alertas":
                cuerpo = _alertas(self.app, lang, mensaje, error)
            elif ruta == "/activos":
                cuerpo = _activos(self.app, lang, consulta)
            elif ruta == "/benchmark":
                cuerpo = _benchmark(self.app, lang)
            elif ruta == "/modelos":
                cuerpo = _modelos(self.app, lang, mensaje, error)
            elif ruta == "/cve":
                cuerpo = _cve_kev(self.app, lang, consulta)
            elif ruta == "/cumplimiento":
                cuerpo = _cumplimiento(self.app, lang, consulta)
            elif ruta == "/evidencia":
                cuerpo = _evidencia(self.app, lang)
            elif ruta == "/wifi":
                cuerpo = _wifi(self.app, lang, mensaje, error)
            elif ruta == "/host":
                cuerpo = _host(self.app, lang)
            elif ruta == "/red-ad":
                cuerpo = _red_ad(self.app, lang)
            elif ruta == "/ajustes":
                cuerpo = _ajustes(self.app, lang, mensaje, error)
            elif ruta == "/api/estado":
                datos = {
                    "version": __version__,
                    "empresa": vars(self.app.empresa_activa()),
                    "kpis": self.app.kpis(),
                    "encargos": self.app.resumenes_encargos(),
                    "hallazgos": [{
                        "id": d["hallazgo"].id,
                        "encargo_id": d["encargo_id"],
                        "titulo": d["hallazgo"].titulo,
                        "severidad": d["hallazgo"].severidad,
                        "clase": d["clase"],
                        "cwe": d["hallazgo"].cwe,
                        "prioridad": d["defensa"]["prioridad"]["nivel"],
                    } for d in self.app.hallazgos_todos(limite=100)],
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
            elif ruta == "/api/grafo":
                encargo_id = int((consulta.get("encargo") or ["0"])[0])
                self.app.encargo_de_empresa(encargo_id)  # 404
                grafo = self.app.grafo_encargo(encargo_id)
                datos = {"encargo_id": encargo_id,
                         "total_nodos": grafo["total_nodos"],
                         "total_aristas": grafo["total_aristas"],
                         "trabajando": self.app.trabajando_ahora(
                             encargo_id)}
                self._responder(
                    HTTPStatus.OK, json.dumps(datos).encode("utf-8"),
                    "application/json; charset=utf-8", cabeceras)
                return
            elif ruta == "/api/corrida":
                # Contador en vivo: solo lectura, misma autenticación.
                encargo_id = int((consulta.get("encargo") or ["0"])[0])
                datos = self.app.estado_corrida(encargo_id)
                self._responder(
                    HTTPStatus.OK,
                    json.dumps(datos, ensure_ascii=False,
                               default=str).encode("utf-8"),
                    "application/json; charset=utf-8", cabeceras)
                return
            elif ruta == "/api/sandbox":
                # W30: estado del sandbox para el panel (solo lectura).
                datos = self.app.sandbox_disponible()
                self._responder(
                    HTTPStatus.OK,
                    json.dumps(datos, ensure_ascii=False).encode("utf-8"),
                    "application/json; charset=utf-8", cabeceras)
                return
            elif ruta == "/api/actividad":
                # Feed en vivo: solo lectura, misma autenticación.
                desde = int((consulta.get("desde") or ["0"])[0] or 0)
                eventos = self.app.eventos_desde(None, desde, limite=100)
                datos = {"eventos": [{
                    "id": d["id"], "tipo": d["tipo"],
                    "detalle": d["detalle"], "creado": d["creado"],
                    "encargo_id": d["encargo_id"],
                    "encargo_nombre": d["encargo_nombre"],
                } for d in eventos]}
                self._responder(
                    HTTPStatus.OK,
                    json.dumps(datos, ensure_ascii=False,
                               default=str).encode("utf-8"),
                    "application/json; charset=utf-8", cabeceras)
                return
            elif ruta == "/api/buscar":
                datos = {"resultados": self.app.buscar_global(
                    (consulta.get("q") or [""])[0])}
                self._responder(
                    HTTPStatus.OK,
                    json.dumps(datos, ensure_ascii=False).encode("utf-8"),
                    "application/json; charset=utf-8", cabeceras)
                return
            elif ruta == "/api/eventos":
                encargo_txt = (consulta.get("encargo") or [""])[0]
                encargo_id = int(encargo_txt) if encargo_txt else None
                if encargo_id is not None:
                    self.app.encargo_de_empresa(encargo_id)  # 404
                cursor_txt = (self.headers.get("Last-Event-ID")
                              or (consulta.get("desde") or ["0"])[0] or "0")
                self._sse_eventos(encargo_id, max(0, int(cursor_txt)))
                return
            elif (ruta.startswith("/encargo/") and ruta.endswith("/sarif")):
                # W16: descarga SARIF 2.1.0 del encargo (aislado por empresa).
                encargo_id = int(ruta.split("/")[2])
                self.app.encargo_de_empresa(encargo_id)  # 404 si no es suyo
                from .sarif import sarif_json
                datos = sarif_json(self.app.estado, encargo_id).encode("utf-8")
                cab = dict(cabeceras)
                cab["Content-Disposition"] = (
                    f'attachment; filename="optimus-{encargo_id}.sarif"')
                self._responder(HTTPStatus.OK, datos,
                                "application/json; charset=utf-8", cab)
                return
            elif (ruta.startswith("/encargo/") and ruta.endswith("/poc")):
                # W19: PoC reproducible (bash) de los hallazgos del
                # encargo, aislado por empresa.
                encargo_id = int(ruta.split("/")[2])
                self.app.encargo_de_empresa(encargo_id)  # 404 si no es suyo
                from .poc import generar_poc
                hallazgos = self.app.estado.listar_hallazgos(encargo_id)
                texto = "\n".join(generar_poc(h) for h in hallazgos) \
                    or "#!/usr/bin/env bash\n# sin hallazgos\n"
                cab = dict(cabeceras)
                cab["Content-Disposition"] = (
                    f'attachment; filename="optimus-{encargo_id}-poc.sh"')
                self._responder(HTTPStatus.OK, texto.encode("utf-8"),
                                "text/x-shellscript; charset=utf-8", cab)
                return
            elif (ruta.startswith("/encargo/")
                  and ruta.endswith("/informe.html")):
                # W21: informe HTML autónomo e imprimible, aislado por
                # empresa.
                encargo_id = int(ruta.split("/")[2])
                self.app.encargo_de_empresa(encargo_id)  # 404 si no es suyo
                html_doc = Reporte(self.app.orquestador).generar_informe_html(
                    encargo_id, lang)
                cab = dict(cabeceras)
                cab["Content-Disposition"] = (
                    f'inline; filename="optimus-{encargo_id}-informe.html"')
                self._responder(HTTPStatus.OK, html_doc.encode("utf-8"),
                                "text/html; charset=utf-8", cab)
                return
            elif ruta.startswith("/encargo/"):
                encargo_id = int(ruta.split("/")[2])
                cuerpo = _detalle(self.app, lang, encargo_id,
                                  mensaje, error, consulta)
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
        _IDIOMA_ACTUAL.set(lang)
        try:
            formulario = self._formulario()
        except ValueError as exc:
            self._responder(HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                            str(exc).encode(),
                            "text/plain; charset=utf-8")
            return
        if ruta == "/login":
            origen = self.client_address[0] if self.client_address else "?"
            espera = self.app.login_espera(origen)
            if espera > 0:
                self._responder(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    _login(self.app, lang,
                           _TEXTOS[lang]["login_bloqueado"].format(
                               seg=int(espera))),
                    cabeceras={"Retry-After": str(int(espera))})
                return
            if self.app.token_valido(formulario.get("token")):
                self.app.limpiar_login(origen)
                self._redirigir("/", {
                    "Set-Cookie": self.app.cookie_sesion()})
            else:
                self.app.registrar_login_fallido(origen)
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
            referencia = urlparse(self.headers.get("Referer") or "")
            volver = referencia.path or "/ajustes"
            if (not volver.startswith("/") or volver.startswith("//")
                    or "\\" in volver
                    or any(ord(c) < 32 for c in volver)):
                volver = "/ajustes"
            elif referencia.query:
                volver = f"{volver}?{referencia.query}"
            self._responder(HTTPStatus.FORBIDDEN,
                            _error_csrf(lang, volver))
            return
        if ruta == "/salir":
            # W28: cierra la sesión del navegador borrando la cookie.
            self._redirigir("/login", {
                "Set-Cookie": "optimus_token=; Path=/; HttpOnly; "
                              "SameSite=Strict; Max-Age=0"})
            return
        if ruta == "/sandbox/preparar":
            # W30: construye/enciende el sandbox desde el panel.
            self.app.preparar_sandbox()
            destino = urlparse(self.headers.get("Referer") or "/").path or "/"
            if not destino.startswith("/") or destino.startswith("//"):
                destino = "/"
            self._redirigir(destino)
            return
        self._empresa_desde_cookie()
        try:
            if ruta.startswith("/empresas"):
                try:
                    if ruta == "/empresas/activar":
                        empresa = self.app.fijar_empresa(
                            int(formulario["empresa_id"]))
                        destino = self.headers.get("Referer") or "/"
                        destino = urlparse(destino).path or "/"
                        if not destino.startswith("/") or \
                                destino.startswith("//"):
                            destino = "/"
                        self._redirigir(
                            destino, self._cookie_empresa(empresa.id))
                    elif ruta == "/empresas/crear":
                        empresa = self.app.estado.crear_empresa(
                            formulario.get("nombre", ""))
                        self.app.fijar_empresa(empresa.id)
                        self._redirigir(
                            "/ajustes?" + urlencode({"mensaje":
                                f"{_TEXTOS[lang]['empresa']}: "
                                f"{empresa.nombre}"}),
                            self._cookie_empresa(empresa.id))
                    elif ruta == "/empresas/reset-global":
                        resultado = self.app.reset_seguro(
                            empresa_id=None,
                            confirmacion=formulario.get(
                                "confirmacion", ""))
                        self._redirigir(
                            "/ajustes?" + urlencode({"mensaje":
                                f"{_TEXTOS[lang]['panel_cero']} "
                                f"{_TEXTOS[lang]['respaldo_en']} "
                                f"{resultado['respaldo']['directorio']}"}),
                            self._cookie_empresa(1))
                    else:
                        partes_emp = ruta.split("/")
                        if len(partes_emp) != 4:
                            raise KeyError(ruta)
                        empresa_id = int(partes_emp[2])
                        accion_emp = partes_emp[3]
                        if accion_emp == "renombrar":
                            empresa = self.app.estado.renombrar_empresa(
                                empresa_id,
                                formulario.get("nombre", ""))
                            mensaje_emp = empresa.nombre
                        elif accion_emp == "archivar":
                            empresa = self.app.estado.archivar_empresa(
                                empresa_id,
                                formulario.get("archivada") == "1")
                            if empresa.archivada and \
                                    self.app.empresa_activa_id == empresa.id:
                                self.app.empresa_activa_id = (
                                    self.app.estado
                                    .empresa_activa_defecto().id)
                            mensaje_emp = empresa.nombre
                        elif accion_emp == "reset":
                            resultado = self.app.reset_seguro(
                                empresa_id=empresa_id,
                                confirmacion=formulario.get(
                                    "confirmacion", ""))
                            mensaje_emp = (
                                f"{_TEXTOS[lang]['panel_cero']} "
                                f"{_TEXTOS[lang]['respaldo_en']} "
                                f"{resultado['respaldo']['directorio']}")
                        else:
                            raise KeyError(ruta)
                        self._redirigir(
                            "/ajustes?" + urlencode(
                                {"mensaje": mensaje_emp}),
                            self._cookie_empresa(
                                self.app.empresa_activa().id))
                except KeyError:
                    self._responder(HTTPStatus.NOT_FOUND, b"404",
                                    "text/plain; charset=utf-8")
                except (ValueError, OSError) as exc:
                    self._redirigir("/ajustes?" + urlencode(
                        {"error": _redactar(str(exc), 300)}))
                return
            if ruta == "/encargos":
                presupuesto = formulario.get("presupuesto", "").strip()
                encargo_id = self.app.crear_encargo(
                    formulario.get("contrato", ""),
                    float(presupuesto) if presupuesto else None,
                    formulario.get("descripcion", ""), formulario)
                self._redirigir(f"/encargo/{encargo_id}")
                return
            if ruta.startswith("/programaciones"):
                try:
                    if ruta == "/programaciones/crear":
                        self.app.crear_programacion(
                            formulario.get("encargo_id", ""),
                            formulario.get("cadencia", "diaria"),
                            formulario.get("horas", "24"),
                            formulario.get("simular") == "1")
                        self._redirigir("/programaciones?" + urlencode(
                            {"mensaje": _TEXTOS[lang]["prog_creada"]}))
                        return
                    partes_pr = ruta.split("/")
                    if len(partes_pr) == 4 and partes_pr[3] == "eliminar":
                        self.app.eliminar_programacion(partes_pr[2])
                        self._redirigir("/programaciones?" + urlencode(
                            {"mensaje": _TEXTOS[lang]["prog_eliminada"]}))
                        return
                    if len(partes_pr) == 4 and partes_pr[3] == "alternar":
                        self.app.alternar_programacion(partes_pr[2])
                        self._redirigir("/programaciones")
                        return
                    raise KeyError(ruta)
                except KeyError:
                    self._responder(HTTPStatus.NOT_FOUND, b"404",
                                    "text/plain; charset=utf-8")
                    return
                except (ValueError, OSError) as exc:
                    self._redirigir("/programaciones?" + urlencode(
                        {"error": _redactar(str(exc), 300)}))
                    return
            if ruta.startswith("/alertas"):
                try:
                    if ruta == "/alertas/leidas":
                        self.app.marcar_alertas_leidas()
                        self._redirigir("/alertas")
                        return
                    partes_al = ruta.split("/")
                    if len(partes_al) == 4 and partes_al[3] == "leida":
                        self.app.marcar_alerta(partes_al[2])
                        self._redirigir("/alertas")
                        return
                    raise KeyError(ruta)
                except KeyError:
                    self._responder(HTTPStatus.NOT_FOUND, b"404",
                                    "text/plain; charset=utf-8")
                    return
            if ruta == "/wifi/importar":
                encargo_txt = (formulario.get("encargo_id") or "").strip()
                json_texto = formulario.get("agente_json", "")
                csv_texto = formulario.get("captura_csv", "")
                if not encargo_txt:
                    self._redirigir("/wifi?" + urlencode(
                        {"error": _TEXTOS[lang]["wifi_importar_sin_encargo"]}))
                    return
                if not json_texto.strip() and not csv_texto.strip():
                    self._redirigir("/wifi?" + urlencode(
                        {"error": _TEXTOS[lang]["wifi_importar_nada"]}))
                    return
                try:
                    resumen = self.app.importar_captura_wifi(
                        int(encargo_txt), json_texto=json_texto,
                        csv_texto=csv_texto)
                except KeyError:
                    self._responder(HTTPStatus.NOT_FOUND, b"404",
                                    "text/plain; charset=utf-8")
                    return
                except (ValueError, ContratoInvalido) as exc:
                    # Esquema/contrato/JSON inválidos: mensaje redactado.
                    self._redirigir("/wifi?" + urlencode(
                        {"error": _redactar(str(exc), 300)}))
                    return
                partes = [_TEXTOS[lang]["wifi_importar_ok"].format(
                    hallazgos=resumen["registrados"])]
                if resumen["denegados"]:
                    partes.append(
                        _TEXTOS[lang]["wifi_importar_denegado"].format(
                            n=resumen["denegados"]))
                self._redirigir("/wifi?" + urlencode(
                    {"mensaje": " ".join(partes)}))
                return
            if ruta == "/ajustes/webhook":
                try:
                    self.app.guardar_webhook(formulario.get("webhook", ""))
                except ValueError as exc:
                    self._redirigir("/ajustes?" + urlencode(
                        {"error": _redactar(str(exc), 300)}))
                    return
                self._redirigir("/ajustes?" + urlencode(
                    {"mensaje": _TEXTOS[lang]["webhook_guardado"]}))
                return
            if ruta == "/plantillas":
                try:
                    plantilla = self.app.guardar_plantilla(formulario)
                except Exception as exc:
                    self._redirigir("/encargos?" + urlencode(
                        {"error": _redactar(str(exc), 300)}))
                    return
                self._redirigir("/encargos?" + urlencode(
                    {"mensaje": f"{_TEXTOS[lang]['plantilla_guardada']}"
                                f": {plantilla.nombre}"}))
                return
            partes_ej = ruta.split("/")
            if len(partes_ej) == 4 and partes_ej[1] == "plantillas" \
                    and partes_ej[2] == "ejemplo":
                try:
                    plantilla = self.app.guardar_plantilla_ejemplo(
                        partes_ej[3], lang)
                except (ValueError, KeyError):
                    self._responder(HTTPStatus.NOT_FOUND, b"404",
                                    "text/plain; charset=utf-8")
                    return
                self._redirigir("/encargos?plantilla="
                                + str(plantilla.id) + "#nuevo")
                return
            partes_pla = ruta.split("/")
            if len(partes_pla) == 4 and partes_pla[1] == "plantillas" \
                    and partes_pla[3] == "eliminar":
                if formulario.get("confirmar") != "1":
                    self._responder(HTTPStatus.BAD_REQUEST, b"400",
                                    "text/plain; charset=utf-8")
                    return
                try:
                    self.app.eliminar_plantilla(int(partes_pla[2]))
                except (ValueError, KeyError):
                    self._responder(HTTPStatus.NOT_FOUND, b"404",
                                    "text/plain; charset=utf-8")
                    return
                self._redirigir("/encargos?" + urlencode(
                    {"mensaje": _TEXTOS[lang]["plantilla_eliminada"]}))
                return
            if ruta in ("/modelos/perfil", "/modelos/cadena",
                        "/modelos/probar"):
                try:
                    if ruta == "/modelos/perfil":
                        nivel = self.app.guardar_perfil(formulario)
                        mensaje = f"Perfil {nivel} guardado en memoria."
                    elif ruta == "/modelos/cadena":
                        nivel = self.app.guardar_cadena(formulario)
                        mensaje = f"Cadena de {nivel} guardada."
                    else:
                        nivel = (formulario.get("nivel") or "").strip()
                        resultado = self.app.probar_perfil(nivel)
                        mensaje = (
                            f"{_TEXTOS[lang]['resultado_prueba']}: "
                            f"{resultado['nivel']}/{resultado['modelo']} "
                            f"· {resultado['texto']} · "
                            f"US${resultado['costo_usd']:.6f}")
                except (ValueError, ErrorModelo) as exc:
                    # Sin la clave en el mensaje: errores ya redactados.
                    self._redirigir("/modelos?" + urlencode(
                        {"error": _redactar(str(exc), 300)}))
                    return
                self._redirigir("/modelos?" + urlencode(
                    {"mensaje": mensaje}))
                return
            partes_aprob = ruta.split("/")  # ['', 'aprobaciones', id, x]
            if len(partes_aprob) == 4 and partes_aprob[1] == "aprobaciones" \
                    and partes_aprob[3] in ("aprobar", "denegar"):
                previa = self.app.estado.obtener_aprobacion(
                    int(partes_aprob[2]))
                self.app.encargo_de_empresa(previa.encargo_id)
                aprobacion = self.app.orquestador.resolver_aprobacion(
                    int(partes_aprob[2]),
                    aprobar=partes_aprob[3] == "aprobar",
                    motivo=formulario.get("motivo", ""))
                destino = formulario.get("volver") or "/aprobaciones"
                if not destino.startswith("/") or destino.startswith("//"):
                    destino = "/aprobaciones"
                separador = "&" if "?" in destino else "?"
                self._redirigir(
                    f"{destino}{separador}mensaje="
                    f"Aprobación%20{aprobacion.id}%20{aprobacion.estado}")
                return
            partes_rt = ruta.split("/")  # ['', 'hallazgo', id, 'retest']
            if len(partes_rt) == 4 and partes_rt[1] == "hallazgo" \
                    and partes_rt[3] == "retest":
                resultado = self.app.retest_hallazgo(int(partes_rt[2]))
                res = resultado.get("resultado")
                if resultado.get("ok") and res == "corregido":
                    mensaje = _TEXTOS[lang]["retest_corregido"]
                elif resultado.get("ok") and res == "sigue_abierto":
                    mensaje = _TEXTOS[lang]["retest_sigue"]
                elif resultado.get("motivo") == "requiere_sonda":
                    mensaje = _TEXTOS[lang]["retest_requiere_sonda"]
                elif resultado.get("motivo") == "estado_no_apto":
                    mensaje = _TEXTOS[lang]["retest_estado_no_apto"]
                else:
                    mensaje = (_TEXTOS[lang]["retest_denegada"]
                               + (resultado.get("detalle") or ""))
                destino = formulario.get("volver") \
                    or f"/encargo/{resultado['encargo_id']}"
                if not destino.startswith("/") or destino.startswith("//"):
                    destino = f"/encargo/{resultado['encargo_id']}"
                separador = "&" if "?" in destino else "?"
                self._redirigir(
                    f"{destino}{separador}"
                    + urlencode({"mensaje": mensaje})
                    + f"#h-{partes_rt[2]}")
                return
            partes_hal = ruta.split("/")  # ['', 'hallazgo', id, 'aprobar']
            if len(partes_hal) == 4 and partes_hal[1] == "hallazgo" \
                    and partes_hal[3] == "aprobar":
                resultado = self.app.aprobar_prueba_hallazgo(
                    int(partes_hal[2]))
                if resultado.get("ok"):
                    mensaje = _TEXTOS[lang]["aprobar_prueba_lanzada"]
                elif resultado.get("motivo") == "no_confirmado":
                    mensaje = _TEXTOS[lang]["aprobar_prueba_no_confirmado"]
                else:
                    mensaje = (_TEXTOS[lang]["aprobar_prueba_denegada"]
                               + (resultado.get("detalle") or ""))
                destino = formulario.get("volver") \
                    or f"/encargo/{resultado['encargo_id']}"
                if not destino.startswith("/") or destino.startswith("//"):
                    destino = f"/encargo/{resultado['encargo_id']}"
                separador = "&" if "?" in destino else "?"
                self._redirigir(
                    f"{destino}{separador}"
                    + urlencode({"mensaje": mensaje})
                    + f"#h-{partes_hal[2]}")
                return
            partes = ruta.split("/")  # ['', 'encargo', id, accion]
            if len(partes) == 4 and partes[1] == "encargo":
                encargo_id = int(partes[2])
                self.app.encargo_de_empresa(encargo_id)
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
                elif accion == "aprobaciones":
                    puerto_txt = (formulario.get("puerto") or "").strip()
                    aprobacion = self.app.orquestador.solicitar_aprobacion(
                        encargo_id,
                        (formulario.get("host") or "").strip(),
                        (formulario.get("accion") or "").strip(),
                        puerto=int(puerto_txt) if puerto_txt else None,
                        descripcion=formulario.get("descripcion", ""),
                        ttl_minutos=max(1, min(1440, int(
                            formulario.get("ttl_minutos") or 30))))
                    self._redirigir(
                        f"/encargo/{encargo_id}?" + urlencode({
                            "mensaje": f"Aprobación {aprobacion.id} "
                                       f"{aprobacion.estado}"}))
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
