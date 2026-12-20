"""Informe de cumplimiento (W26): mapea hallazgos a controles de marcos.

Relaciona cada hallazgo —por su CWE— con controles de cuatro marcos de uso
común: SOC 2 (Trust Services Criteria), ISO/IEC 27001:2022 (Anexo A),
PCI DSS v4.0 y la HIPAA Security Rule (45 CFR Part 164). No hay dependencias
ni recursos externos: el catálogo va embebido.

La correspondencia es **orientativa**: ayuda a un cliente a ubicar un
hallazgo técnico dentro de su marco, no sustituye el criterio de un auditor.
Los identificadores de control son públicos (de los propios marcos); no se
copia texto propietario de las normas, solo etiquetas cortas descriptivas.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "MARCOS", "ESTADOS_BRECHA", "controles_de", "resumen_cumplimiento",
    "nombre_marco",
]

# (clave, nombre visible). La clave es estable para API/CLI/panel.
MARCOS = (
    ("soc2", "SOC 2"),
    ("iso27001", "ISO/IEC 27001:2022"),
    ("pci", "PCI DSS v4.0"),
    ("hipaa", "HIPAA Security Rule"),
)
_NOMBRES = dict(MARCOS)

# Hallazgos que cuentan como brecha de cumplimiento (siguen abiertos).
ESTADOS_BRECHA = ("abierto", "confirmado")

# Catálogo de controles: clave de marco -> {id de control: etiqueta corta}.
# Etiquetas propias y descriptivas; los identificadores son de cada norma.
_CONTROLES: dict[str, dict[str, str]] = {
    "soc2": {
        "CC6.1": "Acceso lógico restringido",
        "CC6.3": "Autorización por roles/privilegios",
        "CC6.6": "Protección del perímetro",
        "CC6.7": "Protección de datos en tránsito",
        "CC6.8": "Prevención de software/cambios no autorizados",
        "CC7.1": "Detección de vulnerabilidades",
        "CC7.2": "Monitoreo de eventos de seguridad",
    },
    "iso27001": {
        "A.5.17": "Información de autenticación",
        "A.8.2": "Derechos de acceso privilegiado",
        "A.8.3": "Restricción de acceso a la información",
        "A.8.5": "Autenticación segura",
        "A.8.8": "Gestión de vulnerabilidades técnicas",
        "A.8.9": "Gestión de la configuración",
        "A.8.15": "Registro (logging)",
        "A.8.24": "Uso de criptografía",
        "A.8.26": "Requisitos de seguridad de aplicaciones",
        "A.8.28": "Codificación segura",
    },
    "pci": {
        "2.2": "Configuración segura de sistemas",
        "3.5": "Protección de datos almacenados",
        "4.2.1": "Criptografía fuerte en tránsito",
        "6.2.4": "Prácticas de codificación segura",
        "6.3.1": "Vulnerabilidades identificadas y clasificadas",
        "6.3.3": "Componentes con parches de seguridad",
        "7.2": "Acceso según necesidad de conocer",
        "8.3": "Autenticación fuerte de usuarios",
        "10.2": "Registro de accesos y eventos",
    },
    "hipaa": {
        "164.308(a)(1)": "Gestión de seguridad / análisis de riesgo",
        "164.312(a)(1)": "Control de acceso",
        "164.312(b)": "Controles de auditoría",
        "164.312(c)(1)": "Integridad de la información",
        "164.312(d)": "Autenticación de persona o entidad",
        "164.312(e)(1)": "Seguridad en la transmisión",
    },
}

# Grupos de controles reutilizables (por familia de debilidad).
_INYECCION = {"soc2": ("CC6.8", "CC7.1"), "iso27001": ("A.8.28", "A.8.26"),
              "pci": ("6.2.4", "6.3.1"), "hipaa": ("164.312(c)(1)",)}
_AUTENTICACION = {"soc2": ("CC6.1",), "iso27001": ("A.8.5",),
                  "pci": ("8.3",), "hipaa": ("164.312(d)",)}
_AUTORIZACION = {"soc2": ("CC6.1", "CC6.3"),
                 "iso27001": ("A.8.2", "A.8.3"),
                 "pci": ("7.2",), "hipaa": ("164.312(a)(1)",)}
_TRANSITO = {"soc2": ("CC6.7",), "iso27001": ("A.8.24",),
             "pci": ("4.2.1",), "hipaa": ("164.312(e)(1)",)}
_CRIPTO = {"soc2": ("CC6.1",), "iso27001": ("A.8.24",),
           "pci": ("4.2.1",), "hipaa": ("164.312(e)(1)",)}
_ALMACEN = {"soc2": ("CC6.7",), "iso27001": ("A.8.24",),
            "pci": ("3.5",), "hipaa": ("164.312(a)(1)",)}
_SECRETOS = {"soc2": ("CC6.1",), "iso27001": ("A.5.17",),
             "pci": ("8.3",), "hipaa": ("164.312(d)",)}
_CONFIG = {"soc2": ("CC6.8",), "iso27001": ("A.8.9",),
           "pci": ("2.2",), "hipaa": ("164.312(a)(1)",)}
_PERIMETRO = {"soc2": ("CC6.6",), "iso27001": ("A.8.26",),
              "pci": ("6.2.4",), "hipaa": ("164.312(a)(1)",)}
_EXPOSICION = {"soc2": ("CC6.1",), "iso27001": ("A.8.3",),
               "pci": ("3.5",), "hipaa": ("164.312(a)(1)",)}
_COMPONENTES = {"soc2": ("CC7.1",), "iso27001": ("A.8.8",),
                "pci": ("6.3.3",), "hipaa": ("164.308(a)(1)",)}
_REGISTRO = {"soc2": ("CC6.1", "CC7.2"), "iso27001": ("A.8.15",),
             "pci": ("10.2",), "hipaa": ("164.312(b)",)}
_CODIGO = {"soc2": ("CC6.8", "CC7.1"), "iso27001": ("A.8.28",),
           "pci": ("6.2.4",), "hipaa": ("164.312(c)(1)",)}

# CWE -> grupo de controles.
_CWE_CONTROLES: dict[str, dict] = {
    # Inyección
    "CWE-79": _INYECCION, "CWE-89": _INYECCION, "CWE-943": _INYECCION,
    "CWE-78": _INYECCION, "CWE-77": _INYECCION, "CWE-90": _INYECCION,
    "CWE-611": _INYECCION, "CWE-94": _INYECCION, "CWE-915": _PERIMETRO,
    # Autenticación / sesión
    "CWE-287": _AUTENTICACION, "CWE-306": _AUTENTICACION,
    "CWE-307": _AUTENTICACION, "CWE-347": _AUTENTICACION,
    "CWE-384": _AUTENTICACION, "CWE-613": _AUTENTICACION,
    "CWE-614": _AUTENTICACION, "CWE-1004": _AUTENTICACION,
    "CWE-1188": _CONFIG,
    # Autorización
    "CWE-862": _AUTORIZACION, "CWE-863": _AUTORIZACION,
    "CWE-639": _AUTORIZACION, "CWE-285": _AUTORIZACION,
    "CWE-269": _AUTORIZACION, "CWE-250": _AUTORIZACION,
    "CWE-749": _AUTORIZACION, "CWE-926": _AUTORIZACION,
    "CWE-925": _AUTORIZACION,
    # Transmisión / criptografía / MITM
    "CWE-319": _TRANSITO, "CWE-300": _TRANSITO, "CWE-295": _TRANSITO,
    "CWE-939": _TRANSITO, "CWE-327": _CRIPTO, "CWE-326": _CRIPTO,
    "CWE-916": _CRIPTO, "CWE-759": _CRIPTO, "CWE-261": _CRIPTO,
    "CWE-311": _ALMACEN, "CWE-312": _ALMACEN, "CWE-313": _ALMACEN,
    # Secretos / credenciales
    "CWE-798": _SECRETOS, "CWE-259": _SECRETOS, "CWE-258": _SECRETOS,
    "CWE-262": _SECRETOS, "CWE-522": _SECRETOS,
    # Exposición de información / logging
    "CWE-200": _EXPOSICION, "CWE-201": _EXPOSICION, "CWE-209": _EXPOSICION,
    "CWE-532": _REGISTRO, "CWE-525": _EXPOSICION, "CWE-548": _EXPOSICION,
    # Configuración / headers / cache / clickjacking
    "CWE-693": _CONFIG, "CWE-1021": _CONFIG, "CWE-16": _CONFIG,
    "CWE-489": _CONFIG, "CWE-942": _PERIMETRO,
    # Perímetro / SSRF / redirect / upload
    "CWE-918": _PERIMETRO, "CWE-601": _CODIGO, "CWE-434": _CODIGO,
    # Memoria / código inseguro
    "CWE-119": _CODIGO, "CWE-787": _CODIGO, "CWE-125": _CODIGO,
    "CWE-676": _CODIGO,
    # Componentes vulnerables
    "CWE-1104": _COMPONENTES, "CWE-1035": _COMPONENTES,
    "CWE-937": _COMPONENTES,
}

# Fallback cuando el CWE no está mapeado o falta: gestión de vulnerabilidades
# y codificación segura, que aplican a cualquier hallazgo técnico.
_FALLBACK = {"soc2": ("CC7.1",), "iso27001": ("A.8.8",),
             "pci": ("6.3.1",), "hipaa": ("164.308(a)(1)",)}

_ORDEN_SEV = {"critica": 4, "alta": 3, "media": 2, "baja": 1,
              "informativa": 0}


def nombre_marco(clave: str) -> str:
    return _NOMBRES.get(clave, clave)


def controles_de(cwe: str | None) -> dict[str, list[tuple[str, str]]]:
    """Devuelve, por marco, la lista de (id, etiqueta) para un CWE.

    Si el CWE no está mapeado o es ``None``, usa un conjunto de respaldo de
    gestión de vulnerabilidades/codificación segura.
    """
    clave = (cwe or "").strip().upper()
    grupo = _CWE_CONTROLES.get(clave, _FALLBACK)
    salida: dict[str, list[tuple[str, str]]] = {}
    for marco, _ in MARCOS:
        ids = grupo.get(marco, ())
        salida[marco] = [(cid, _CONTROLES[marco].get(cid, cid))
                         for cid in ids]
    return salida


def resumen_cumplimiento(estado: Any, encargo_id: int) -> dict:
    """Agrega las brechas de cumplimiento del encargo por marco y control.

    Solo cuenta hallazgos abiertos/confirmados (brechas vigentes). Para cada
    marco devuelve los controles implicados con sus hallazgos y la severidad
    más alta, y un total de controles tocados.
    """
    hallazgos = [h for h in estado.listar_hallazgos(encargo_id)
                 if h.estado in ESTADOS_BRECHA]
    marcos: dict[str, dict] = {
        m: {"nombre": n, "controles": {}} for m, n in MARCOS}
    for h in hallazgos:
        mapa = controles_de(h.cwe)
        for marco, _ in MARCOS:
            for cid, etiqueta in mapa[marco]:
                ctrl = marcos[marco]["controles"].setdefault(
                    cid, {"id": cid, "etiqueta": etiqueta,
                          "hallazgos": [], "severidad_max": "informativa"})
                ctrl["hallazgos"].append({
                    "id": h.id, "titulo": h.titulo,
                    "severidad": h.severidad, "cwe": h.cwe})
                if _ORDEN_SEV.get(h.severidad, 0) > _ORDEN_SEV.get(
                        ctrl["severidad_max"], 0):
                    ctrl["severidad_max"] = h.severidad
    resumen = {"encargo_id": encargo_id, "total_hallazgos": len(hallazgos),
               "marcos": {}}
    for marco, _ in MARCOS:
        controles = sorted(
            marcos[marco]["controles"].values(),
            key=lambda c: (-_ORDEN_SEV.get(c["severidad_max"], 0), c["id"]))
        resumen["marcos"][marco] = {
            "nombre": marcos[marco]["nombre"],
            "controles": controles,
            "total_controles": len(controles),
        }
    return resumen
