"""Internationalization helpers for the Optimus Prime CLI.

Spanish is the default language. English is available with ``--lang en`` or
the ``OPTIMUS_LANG`` environment variable. Command names and code stay in
English-compatible form; user-facing descriptions are translated.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

DEFAULT_LANGUAGE = "es"
SUPPORTED_LANGUAGES = ("es", "en")
ENVIRONMENT_VARIABLE = "OPTIMUS_LANG"

_MESSAGES: dict[str, dict[str, str]] = {
    "es": {
        "cli_description": (
            "Optimus Prime — solo uso autorizado. "
            "Fase 11: análisis estático móvil y escritorio autorizado, sobre panel web profesional, cobertura de clases, grafo, defensa, detectores, distribuidor, plantillas, API, WiFi, host, contrato, evidencia, sandbox, modelos, benchmark y MCP."
        ),
        "language_help": "idioma de los mensajes: es (defecto) o en",
        "validate_help": "valida un contrato de alcance JSON",
        "contract_file_help": "ruta del contrato JSON",
        "record_help": "añade un evento a la evidencia",
        "evidence_file_help": "ruta del registro JSONL",
        "event_type_help": "tipo de evento (por defecto: nota)",
        "event_detail_help": "descripción del evento",
        "verify_help": "verifica la cadena SHA-256",
        "file_not_found": "Error: no existe el archivo {archivo}",
        "contract_invalid": "Contrato NO válido:",
        "contract_valid": "Contrato válido: {nombre}",
        "authorization": "  Autorización: {referencia} (otorgada por {otorgada_por}, {fecha})",
        "targets": "  Objetivos: {cantidad}",
        "ports": " puertos {puertos}",
        "window": "  Ventana: {inicio} → {fin}",
        "allowed_actions": "  Acciones permitidas: {acciones}",
        "forbidden_actions": "  Acciones prohibidas: {acciones}",
        "none": "(ninguna)",
        "rate_limit": "  Límite: {limite} peticiones/segundo",
        "currently_valid": "  Vigente ahora: {valor}",
        "yes": "sí",
        "no": "no",
        "event_recorded": "Evento registrado. Hash: {hash}",
        "evidence_valid": (
            "Evidencia íntegra: la cadena SHA-256 de {archivo} "
            "verifica sin errores."
        ),
        "evidence_invalid": "Evidencia NO íntegra:",
        "sandbox_help": "sandbox Kali: estado, encender o apagar (simulación salvo --ejecutar)",
        "sandbox_action_help": "acción: estado | encender | apagar",
        "execute_help": "ejecuta de verdad (sin esto solo imprime el comando)",
        "sandbox_simulation": "[simulación] {comando}",
        "egress_help": "genera la allowlist de egress desde el contrato",
        "egress_format_help": "formato de reglas: iptables (defecto) o nftables",

        "engagement_help": "encargos: crear, estado o plan",
        "engagement_create_help": "crea un encargo desde un contrato válido y genera el plan",
        "engagement_status_help": "resumen del encargo",
        "engagement_plan_help": "plan de tareas por fases",
        "task_help": "tareas del encargo",
        "task_list_help": "lista las tareas del encargo",
        "finding_help": "hallazgos del encargo",
        "finding_list_help": "lista los hallazgos por severidad",
        "report_help": "informe del encargo",
        "report_generate_help": "genera informe.md desde el estado y la evidencia",
        "db_help": "ruta de la base de estado SQLite (defecto: estado.db)",
        "engagement_id_help": "id del encargo",
        "report_output_help": "ruta del informe (defecto: informe.md)",
        "engagement_created": "Encargo {id} creado: {nombre} ({tareas} tareas en el plan)",
        "engagement_not_found": "Error: encargo no existe: {id}",
        "engagement_summary": "Encargo {id}: {nombre} — estado {estado}",
        "summary_targets": "  Objetivos: {cantidad}",
        "summary_tasks": "  Tareas: {detalle}",
        "summary_findings": "  Hallazgos: {detalle}",
        "summary_denials": "  Denegaciones de la puerta: {cantidad}",
        "plan_header": "Plan del encargo {id} (recon → web → reporte):",
        "task_line": "  [{id}] {fase}/{especialista} {titulo} — {estado}",
        "finding_line": "  [{severidad}] {titulo} ({destino}){cwe} — {estado}",
        "no_tasks": "  (sin tareas)",
        "no_findings": "  (sin hallazgos registrados)",
        "report_written": "Informe generado: {ruta}",
        "model_help": "modelos por niveles: listar o probar",
        "model_list_help": "lista perfiles eco/pro/local y precios de referencia",
        "model_test_help": "prueba una llamada mínima al nivel (requiere clave en el entorno)",
        "model_level_help": "nivel: eco | pro | local",
        "model_line": "  {nivel}: {modelo} ({base}) entrada US${entrada}/M caché US${cache}/M salida US${salida}/M",
        "model_test_ok": "Modelo {nivel}/{modelo} responde: {texto} (costo estimado US${costo})",
        "model_error": "Error de modelo: {error}",
        "budget_help": "presupuesto del encargo: ver o fijar el tope de gasto",
        "budget_show_help": "muestra tope, gasto estimado y llamadas",
        "budget_set_help": "fija el tope duro de gasto en USD",
        "budget_amount_help": "tope en USD, p. ej. 0.50",
        "budget_none": "Encargo {id}: sin tope de gasto fijado (gasto estimado US${gastado}, {llamadas} llamadas)",
        "budget_line": "Encargo {id}: tope US${tope} gastado US${gastado} restante US${restante} ({llamadas} llamadas, {entrada} tokens entrada, {salida} salida)",
        "budget_set": "Encargo {id}: tope de gasto fijado en US${tope}",
        "benchmark_help": "benchmark honesto: puntuar o comparar corridas",
        "benchmark_score_help": "puntúa un resultado (informe ARTEX, calidad JSON u Optimus JSON)",
        "benchmark_compare_help": "compara dos o tres corridas A/B/C",
        "benchmark_file_help": "archivo de resultados (.md o .json)",
        "benchmark_files_help": "archivos de resultados a comparar",
        "benchmark_manifest_help": "manifiesto de clases (defecto: benchmark/manifiesto-juice-shop.json)",
        "benchmark_name_help": "nombre de la corrida",
        "benchmark_names_help": "nombres separados por coma, en orden",
        "benchmark_cost_help": "costo total en USD si no viene en el archivo",
        "benchmark_duration_help": "duración en minutos si no viene en el archivo",
        "benchmark_error": "Error de benchmark: {error}",
        "mcp_help": "servidor MCP por stdio para Claude Code o Codex CLI",
        "run_help": "corrida completa del encargo: plan, puerta, sandbox, informe",
        "run_execute_help": "ejecuta la corrida (simulación segura salvo --ejecutar)",
        "run_simulation_help": "simulación: no llama al modelo ni toca el sandbox (defecto)",
        "run_real_help": "corrida real: modelo propone y se ejecuta en el sandbox",
        "run_container_help": "contenedor sandbox (defecto: optimus-sandbox)",
        "run_json_help": "ruta del JSON propio para benchmark",
        "run_done": "Corrida {modo} del encargo {id}: {hallazgos} hallazgos, costo US${costo}, informe {informe}, JSON {json}",
        "run_mode_simulation": "en simulación",
        "run_mode_real": "real en sandbox",
        "run_partial": " (parcial por tope de gasto)",
        "run_error": "Error de corrida: {error}",
        "run_iterations_help": "iteraciones por tarea (defecto: 3, máximo 10)",
        "run_max_actions_help": "tope de acciones totales de la corrida (defecto: 120)",
        "run_dispatcher_help": "distribuidor de agentes por función/técnica con plantillas, API y encadenado (Fase 6.1)",
        "run_concurrency_help": "concurrencia del distribuidor (defecto: 3, máximo 8)",
        "templates_help": "plantillas propias de comprobación",
        "templates_list_help": "lista las plantillas con clase, severidad e indicador",
        "template_line": "  {clave} [{severidad}] {nombre} ({clase}, {cwe}): {indicador}",
        "wifi_help": "WiFi autorizado: analizar captura de la red propia/contratada",
        "wifi_analyze_help": "analiza un CSV de airodump-ng filtrando solo el SSID/BSSID del contrato",
        "wifi_csv_help": "ruta del CSV de airodump-ng",
        "wifi_ssid_help": "SSID de la red propia/contratada",
        "wifi_bssid_help": "BSSID de la red propia/contratada",
        "wifi_summary": "APs propios: {propios}; ajenos no auditados: {ajenos}; clientes asociados: {clientes}; hallazgos: {hallazgos}",
        "wifi_finding_line": "  [{severidad}] {titulo} — {evidencia}",
        "host_help": "máquina/PC autorizada: analizar nmap, importar agente local o recolectar la propia",
        "host_analyze_help": "analiza una salida nmap (texto/XML) de la máquina del contrato",
        "host_import_help": "importa el JSON del agente local de solo lectura",
        "host_agent_help": "recolecta el inventario de solo lectura de ESTA máquina en JSON",
        "host_file_help": "ruta del archivo de salida nmap o JSON del agente",
        "host_target_help": "IP/host de la máquina del contrato",
        "host_output_help": "ruta del JSON del agente (defecto: optimus-host.json)",
        "host_summary": "Host {host}: {servicios} servicios, {hallazgos} hallazgos",
        "host_written": "Agente local escrito: {ruta} (solo lectura, propia máquina)",
        "host_error": "Error host: {error}",
        "web_help": "panel web local solo en 127.0.0.1 con token en consola (túnel SSH en el VPS)",
        "graph_help": "grafo de activos del encargo: ver o exportar JSON",
        "graph_show_help": "muestra nodos y aristas del grafo",
        "graph_export_help": "exporta el grafo a JSON",
        "graph_output_help": "ruta del JSON del grafo (defecto: grafo.json)",
        "graph_written": "Grafo exportado: {ruta} ({nodos} nodos, {aristas} aristas)",
        "web_port_help": "puerto local del panel (defecto: 8790)",
        "mobile_help": "móvil autorizado: análisis estático de APK/AAB/IPA propio o contratado, sin ejecutar",
        "mobile_analyze_help": "analiza el paquete móvil como ZIP seguro, sin extraer a disco",
        "desktop_help": "escritorio autorizado: análisis estático PE/ELF/Mach-O propio o contratado, sin ejecutar",
        "desktop_analyze_help": "analiza cabeceras, protecciones, imports y cadenas del binario",
        "app_file_help": "ruta del archivo propio o contratado",
        "app_json_help": "ruta opcional para guardar el JSON completo",
        "app_report_help": "ruta opcional para guardar el informe Markdown",
        "app_summary": "{tipo} {archivo}: formato {formato}, {hallazgos} hallazgos, {endpoints} endpoints, {secretos} secretos redactados",
        "app_written": "Escrito: {ruta}",
        "app_error": "Error de aplicación: {error}",
    },
    "en": {
        "cli_description": (
            "Optimus Prime — authorized use only. "
            "Phase 11: authorized static mobile and desktop analysis, on top of the professional web panel, class coverage, asset graph, defense, detectors, dispatcher, templates, API, WiFi, host, contract, evidence, sandbox, models, benchmark, and MCP."
        ),
        "language_help": "message language: es (default) or en",
        "validate_help": "validate a JSON scope contract",
        "contract_file_help": "path to the JSON contract",
        "record_help": "add an event to the evidence log",
        "evidence_file_help": "path to the JSONL log",
        "event_type_help": "event type (default: nota)",
        "event_detail_help": "event description",
        "verify_help": "verify the SHA-256 chain",
        "file_not_found": "Error: file does not exist: {archivo}",
        "contract_invalid": "Contract is NOT valid:",
        "contract_valid": "Valid contract: {nombre}",
        "authorization": "  Authorization: {referencia} (granted by {otorgada_por}, {fecha})",
        "targets": "  Targets: {cantidad}",
        "ports": " ports {puertos}",
        "window": "  Window: {inicio} → {fin}",
        "allowed_actions": "  Allowed actions: {acciones}",
        "forbidden_actions": "  Forbidden actions: {acciones}",
        "none": "(none)",
        "rate_limit": "  Limit: {limite} requests/second",
        "currently_valid": "  Currently valid: {valor}",
        "yes": "yes",
        "no": "no",
        "event_recorded": "Event recorded. Hash: {hash}",
        "evidence_valid": (
            "Evidence intact: the SHA-256 chain in {archivo} "
            "verifies without errors."
        ),
        "evidence_invalid": "Evidence is NOT intact:",
        "sandbox_help": "Kali sandbox: status, start or stop (dry-run unless --ejecutar)",
        "sandbox_action_help": "action: estado | encender | apagar",
        "execute_help": "actually run it (otherwise only prints the command)",
        "sandbox_simulation": "[dry-run] {comando}",
        "egress_help": "generate the egress allowlist from the contract",
        "egress_format_help": "rules format: iptables (default) or nftables",

        "engagement_help": "engagements: create, status or plan",
        "engagement_create_help": "create an engagement from a valid contract and generate the plan",
        "engagement_status_help": "engagement summary",
        "engagement_plan_help": "task plan by phase",
        "task_help": "engagement tasks",
        "task_list_help": "list the engagement tasks",
        "finding_help": "engagement findings",
        "finding_list_help": "list findings by severity",
        "report_help": "engagement report",
        "report_generate_help": "generate informe.md from state and evidence",
        "db_help": "path to the SQLite state database (default: estado.db)",
        "engagement_id_help": "engagement id",
        "report_output_help": "report path (default: informe.md)",
        "engagement_created": "Engagement {id} created: {nombre} ({tareas} tasks in the plan)",
        "engagement_not_found": "Error: engagement does not exist: {id}",
        "engagement_summary": "Engagement {id}: {nombre} — status {estado}",
        "summary_targets": "  Targets: {cantidad}",
        "summary_tasks": "  Tasks: {detalle}",
        "summary_findings": "  Findings: {detalle}",
        "summary_denials": "  Gate denials: {cantidad}",
        "plan_header": "Plan for engagement {id} (recon → web → report):",
        "task_line": "  [{id}] {fase}/{especialista} {titulo} — {estado}",
        "finding_line": "  [{severidad}] {titulo} ({destino}){cwe} — {estado}",
        "no_tasks": "  (no tasks)",
        "no_findings": "  (no findings recorded)",
        "report_written": "Report generated: {ruta}",
        "model_help": "tiered models: list or test",
        "model_list_help": "list eco/pro/local profiles and reference prices",
        "model_test_help": "run a minimal call to the tier (key required in environment)",
        "model_level_help": "tier: eco | pro | local",
        "model_line": "  {nivel}: {modelo} ({base}) input US${entrada}/M cache US${cache}/M output US${salida}/M",
        "model_test_ok": "Model {nivel}/{modelo} replies: {texto} (estimated cost US${costo})",
        "model_error": "Model error: {error}",
        "budget_help": "engagement budget: show or set the spend cap",
        "budget_show_help": "show cap, estimated spend, and calls",
        "budget_set_help": "set the hard spend cap in USD",
        "budget_amount_help": "cap in USD, e.g. 0.50",
        "budget_none": "Engagement {id}: no spend cap set (estimated spend US${gastado}, {llamadas} calls)",
        "budget_line": "Engagement {id}: cap US${tope} spent US${gastado} remaining US${restante} ({llamadas} calls, {entrada} input tokens, {salida} output)",
        "budget_set": "Engagement {id}: spend cap set to US${tope}",
        "benchmark_help": "honest benchmark: score or compare runs",
        "benchmark_score_help": "score one result (ARTEX report, quality JSON, or Optimus JSON)",
        "benchmark_compare_help": "compare two or three A/B/C runs",
        "benchmark_file_help": "results file (.md or .json)",
        "benchmark_files_help": "results files to compare",
        "benchmark_manifest_help": "class manifest (default: benchmark/manifiesto-juice-shop.json)",
        "benchmark_name_help": "run name",
        "benchmark_names_help": "comma-separated names, in order",
        "benchmark_cost_help": "total cost in USD if not in the file",
        "benchmark_duration_help": "duration in minutes if not in the file",
        "benchmark_error": "Benchmark error: {error}",
        "mcp_help": "MCP server over stdio for Claude Code or Codex CLI",
        "run_help": "full engagement run: plan, gate, sandbox, report",
        "run_execute_help": "execute the run (safe simulation unless --ejecutar)",
        "run_simulation_help": "simulation: no model call, sandbox untouched (default)",
        "run_real_help": "real run: model proposes and actions execute in the sandbox",
        "run_container_help": "sandbox container (default: optimus-sandbox)",
        "run_json_help": "path of the Optimus JSON for the benchmark",
        "run_done": "Run {modo} for engagement {id}: {hallazgos} findings, cost US${costo}, report {informe}, JSON {json}",
        "run_mode_simulation": "in simulation",
        "run_mode_real": "real in sandbox",
        "run_partial": " (partial: spend cap reached)",
        "run_error": "Run error: {error}",
        "run_iterations_help": "iterations per task (default: 3, max 10)",
        "run_max_actions_help": "cap on total run actions (default: 120)",
        "run_dispatcher_help": "agent dispatcher by function/technique with templates, API, and chaining (Phase 6.1)",
        "run_concurrency_help": "dispatcher concurrency (default: 3, max 8)",
        "templates_help": "built-in check templates",
        "templates_list_help": "list templates with class, severity, and indicator",
        "template_line": "  {clave} [{severidad}] {nombre} ({clase}, {cwe}): {indicador}",
        "wifi_help": "authorized WiFi: analyze a capture of your own/contracted network",
        "wifi_analyze_help": "analyze an airodump-ng CSV filtering only the contracted SSID/BSSID",
        "wifi_csv_help": "path to the airodump-ng CSV",
        "wifi_ssid_help": "SSID of your own/contracted network",
        "wifi_bssid_help": "BSSID of your own/contracted network",
        "wifi_summary": "Own APs: {propios}; foreign not audited: {ajenos}; associated clients: {clientes}; findings: {hallazgos}",
        "wifi_finding_line": "  [{severidad}] {titulo} — {evidencia}",
        "host_help": "authorized machine/PC: analyze nmap, import local agent, or collect this machine",
        "host_analyze_help": "analyze nmap output (text/XML) of the contracted machine",
        "host_import_help": "import the read-only local agent JSON",
        "host_agent_help": "collect the read-only inventory of THIS machine as JSON",
        "host_file_help": "path to the nmap output file or agent JSON",
        "host_target_help": "IP/host of the contracted machine",
        "host_output_help": "agent JSON path (default: optimus-host.json)",
        "host_summary": "Host {host}: {servicios} services, {hallazgos} findings",
        "host_written": "Local agent written: {ruta} (read-only, own machine)",
        "host_error": "Host error: {error}",
        "web_help": "local web panel on 127.0.0.1 only, token in console (SSH tunnel on the VPS)",
        "graph_help": "engagement asset graph: show or export JSON",
        "graph_show_help": "show graph nodes and edges",
        "graph_export_help": "export the graph to JSON",
        "graph_output_help": "graph JSON path (default: grafo.json)",
        "graph_written": "Graph exported: {ruta} ({nodos} nodes, {aristas} edges)",
        "web_port_help": "local panel port (default: 8790)",
        "mobile_help": "authorized mobile: static analysis of an owned/contracted APK/AAB/IPA, never executed",
        "mobile_analyze_help": "analyze the mobile package as a safe ZIP, without extracting to disk",
        "desktop_help": "authorized desktop: static PE/ELF/Mach-O analysis of an owned/contracted binary, never executed",
        "desktop_analyze_help": "analyze binary headers, protections, imports, and strings",
        "app_file_help": "path to the owned or contracted file",
        "app_json_help": "optional path for the full JSON output",
        "app_report_help": "optional path for the Markdown report",
        "app_summary": "{tipo} {archivo}: format {formato}, {hallazgos} findings, {endpoints} endpoints, {secretos} redacted secrets",
        "app_written": "Written: {ruta}",
        "app_error": "Application error: {error}",
    },
}


def normalize_language(value: str | None) -> str:
    """Return a supported language code, falling back to Spanish.

    Regional variants such as ``en-US`` and ``es-DO`` map to ``en`` and
    ``es``. Unknown values deliberately fall back to the default instead of
    making environment configuration break the CLI.
    """

    if not value:
        return DEFAULT_LANGUAGE
    code = value.strip().lower().replace("_", "-").split("-", 1)[0]
    return code if code in SUPPORTED_LANGUAGES else DEFAULT_LANGUAGE


def resolve_language(
    explicit: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Resolve CLI language: explicit option, environment, then Spanish."""

    if explicit:
        return normalize_language(explicit)
    env = os.environ if environ is None else environ
    return normalize_language(env.get(ENVIRONMENT_VARIABLE))


def translate(language: str, key: str, **values: object) -> str:
    """Translate ``key`` with Spanish and then key-name fallbacks."""

    lang = normalize_language(language)
    template = _MESSAGES.get(lang, {}).get(key)
    if template is None:
        template = _MESSAGES[DEFAULT_LANGUAGE].get(key, key)
    return template.format(**values)


# Short alias used by the CLI.
t = translate
