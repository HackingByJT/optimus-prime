"""Guardarraíl de placeholders de las plantillas ejemplo (W10).

Las plantillas ejemplo nacen con valores seguros que no apuntan a
nada real (``ejemplo.invalid``, IP de laboratorio, BSSID local).
Crear el encargo y simular con ellos es válido y queda marcado,
pero una corrida REAL con placeholders sin sustituir solo puede
abortar (DNS que no resuelve, egress inaplicable) o, peor, tocar
una IP de laboratorio que no es el objetivo contratado. Por eso
la corrida real se bloquea antes de gastar modelo, con el mensaje
exacto de qué sustituir.

Si el objetivo de laboratorio es real y autorizado (p. ej. el
segmento AD ``10.77.10.0/28`` con ``lab.optimus.invalid``), el
operador lo confirma expresamente en el contrato con
``"placeholders_confirmados": true`` y el guardarraíl se levanta.
"""

from __future__ import annotations

from .contrato import ContratoAlcance

# Valores exactos de las plantillas ejemplo W10.
_IPS_EJEMPLO = {"10.77.20.10", "10.77.10.10"}
_CIDR_EJEMPLO = {"10.77.10.0/28"}
_BSSID_EJEMPLO = "02:00:00:00:00:01"
# Marcadores de autorización de ejemplo en los seis idiomas del panel.
_MARCADORES_AUTORIZACION = (
    "EJEMPLO:", "EXAMPLE:", "EXEMPLO:", "EXEMPLE:", "BEISPIEL:",
    "示例",
)


def placeholders_confirmados(contrato: ContratoAlcance) -> bool:
    """Confirmación expresa del operador en el contrato."""
    return (contrato.datos_crudos or {}).get(
        "placeholders_confirmados") is True


def detectar_placeholders(contrato: ContratoAlcance) -> list[dict]:
    """Placeholders sin sustituir: [{valor, sustituir_por}, ...]."""
    encontrados: list[dict] = []
    vistos: set[str] = set()

    def _anadir(valor: str, sustituir_por: str) -> None:
        if valor not in vistos:
            vistos.add(valor)
            encontrados.append(
                {"valor": valor, "sustituir_por": sustituir_por})

    for objetivo in contrato.objetivos:
        valor = objetivo.valor
        bajo = valor.lower()
        if objetivo.tipo == "dominio" and bajo.endswith(".invalid"):
            _anadir(valor, "tu dominio autorizado real "
                           "(un .invalid nunca resuelve)")
        elif objetivo.tipo == "ip" and valor in _IPS_EJEMPLO:
            _anadir(valor, "la IP real autorizada de la máquina/red")
        elif objetivo.tipo == "cidr" and valor in _CIDR_EJEMPLO:
            _anadir(valor, "el segmento real autorizado")
        elif objetivo.tipo == "wifi":
            if ("ejemplo" in bajo or "example" in bajo
                    or bajo.endswith(".invalid")):
                _anadir(valor, "el SSID real de tu red autorizada")
            if (objetivo.bssid or "").upper() == _BSSID_EJEMPLO:
                _anadir(_BSSID_EJEMPLO,
                        "el BSSID real de tu punto de acceso")
        elif objetivo.tipo == "movil":
            if "ejemplo" in bajo or "example" in bajo:
                _anadir(valor, "el paquete/bundle real de la app "
                               "autorizada")
            backend = (objetivo.backend_host or "")
            bbajo = backend.lower()
            if (bbajo.endswith(".invalid") or backend in _IPS_EJEMPLO
                    or "ejemplo" in bbajo or "example" in bbajo):
                _anadir(backend, "el host real del backend autorizado")
            sha = (objetivo.binario_sha256 or "")
            if sha and len(set(sha)) <= 1:
                _anadir(sha, "el hash SHA-256 real del binario autorizado")
    for campo, texto in (
            ("autorizacion.referencia",
             contrato.autorizacion_referencia),
            ("autorizacion.otorgada_por",
             contrato.autorizacion_otorgada_por)):
        if any(m in texto.upper() or m in texto
               for m in _MARCADORES_AUTORIZACION):
            _anadir(campo, "la autorización escrita real "
                           "(referencia y quién la otorga)")
    return encontrados


def placeholders_sin_confirmar(
        contrato: ContratoAlcance) -> list[dict]:
    """Placeholders que bloquean la corrida real (sin confirmación)."""
    if placeholders_confirmados(contrato):
        return []
    return detectar_placeholders(contrato)


def mensaje_placeholders(placeholders: list[dict]) -> str:
    """Mensaje claro: qué hay de ejemplo y qué sustituir."""
    detalle = "; ".join(
        f"{p['valor']} → sustitúyelo por {p['sustituir_por']}"
        for p in placeholders)
    return (
        "corrida real bloqueada: el contrato aún tiene datos de "
        f"ejemplo sin sustituir ({detalle}). Edita el contrato del "
        "encargo con los datos reales autorizados y vuelve a "
        "lanzar; la simulación sí está permitida y queda marcada. "
        "Si esos valores son tu laboratorio real autorizado, "
        "confírmalos en el contrato con "
        "\"placeholders_confirmados\": true. Sin gasto y con las "
        "tareas pendientes.")
