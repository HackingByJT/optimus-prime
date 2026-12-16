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
            "Fase 1: contrato, evidencia y sandbox Kali con egress solo al contrato."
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
    },
    "en": {
        "cli_description": (
            "Optimus Prime — authorized use only. "
            "Phase 1: contract, evidence, and Kali sandbox with contract-only egress."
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
