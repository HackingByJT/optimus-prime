"""Modelos por niveles con presupuesto duro (Fase 3).

Perfiles: ``eco`` (DeepSeek Flash, trabajo diario), ``pro`` (DeepSeek
V4 Pro, planificación/reporte) y ``local`` (Ollama qwen3:4b, respaldo
gratis). Cliente OpenAI-compatible con ``urllib`` de la biblioteca
estándar, sin dependencias nuevas.

La clave DeepSeek se lee SOLO de la variable de entorno
``DEEPSEEK_API_KEY``: nunca se guarda en código, estado ni registros.
El transporte es inyectable para pruebas sin red.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

# Precios de referencia por millón de tokens (USD), verificados el
# 2026-12-16 contra la página de precios de DeepSeek. Editables por
# perfil; el costo calculado es una estimación para el tope, no una
# factura.
FECHA_PRECIOS = "2026-12-16"

# Contexto acotado por defecto: la corrida ARTEX de referencia quemó
# 43M tokens arrastrando historial. Aquí cada llamada lleva como
# máximo estos caracteres de entrada salvo configuración expresa.
MAX_CARACTERES_DEFECTO = 24000
MAX_TOKENS_SALIDA_DEFECTO = 2048


class ErrorModelo(Exception):
    """Fallo de configuración o de llamada al modelo (sin clave dentro)."""


class PresupuestoAgotado(ErrorModelo):
    """El tope de gasto del encargo se alcanzó; no se llama más."""


@dataclass(frozen=True)
class PerfilModelo:
    nivel: str
    modelo: str
    base_url: str
    precio_entrada: float  # USD por millón, sin caché
    precio_cache: float    # USD por millón, acierto de caché
    precio_salida: float   # USD por millón
    requiere_clave: bool = True
    variable_clave: str = "DEEPSEEK_API_KEY"
    timeout_s: float = 120.0
    max_caracteres: int = MAX_CARACTERES_DEFECTO
    max_tokens_salida: int = MAX_TOKENS_SALIDA_DEFECTO

    def costo(self, tokens_entrada: int, tokens_cache: int,
              tokens_salida: int) -> float:
        sin_cache = max(tokens_entrada - tokens_cache, 0)
        return (sin_cache * self.precio_entrada
                + tokens_cache * self.precio_cache
                + tokens_salida * self.precio_salida) / 1_000_000


PERFILES: dict[str, PerfilModelo] = {
    "eco": PerfilModelo(
        nivel="eco", modelo="deepseek-flash",
        base_url="https://api.deepseek.com",
        precio_entrada=0.30, precio_cache=0.006, precio_salida=1.20,
    ),
    "pro": PerfilModelo(
        nivel="pro", modelo="deepseek-v4-pro",
        base_url="https://api.deepseek.com",
        precio_entrada=1.32, precio_cache=0.044, precio_salida=3.96,
    ),
    "local": PerfilModelo(
        nivel="local", modelo="qwen3:4b",
        base_url="http://127.0.0.1:11434/v1",
        precio_entrada=0.0, precio_cache=0.0, precio_salida=0.0,
        requiere_clave=False, timeout_s=300.0,
    ),
}

# Enrutado por fase: trabajo diario en eco; planificación y reporte en
# pro si el presupuesto lo permite (ver degradar()).
NIVEL_POR_FASE = {
    "recon": "eco", "web": "eco",
    "planificacion": "pro", "reporte": "pro",
}


def degradar(nivel: str, fraccion_gastada: float) -> str:
    """Degrada el nivel al acercarse al tope.

    Con >=80% gastado, pro baja a eco. Con >=95%, todo baja a local
    (gratis) para cerrar el encargo sin gastar. El corte duro al 100%
    lo aplica el presupuesto, no esta función.
    """
    if fraccion_gastada >= 0.95:
        return "local"
    if fraccion_gastada >= 0.80 and nivel == "pro":
        return "eco"
    return nivel


def acotar_contexto(texto: str, max_caracteres: int) -> str:
    """Recorta el contexto de entrada a un máximo de caracteres.

    Conserva el principio (instrucciones/alcance) y el final (lo más
    reciente) y marca el recorte, para no arrastrar historial entero.
    """
    if max_caracteres <= 0 or len(texto) <= max_caracteres:
        return texto
    marca = "\n[... contexto recortado por límite de entrada ...]\n"
    disponible = max_caracteres - len(marca)
    if disponible <= 0:
        return texto[:max_caracteres]
    cabeza = disponible // 3
    cola = disponible - cabeza
    return texto[:cabeza] + marca + texto[-cola:]


@dataclass
class RespuestaModelo:
    texto: str
    nivel: str
    modelo: str
    tokens_entrada: int = 0
    tokens_cache: int = 0
    tokens_salida: int = 0
    costo_usd: float = 0.0


# Transporte: (url, cabeceras, cuerpo_json, timeout) -> dict de respuesta.
Transporte = Callable[[str, dict, dict, float], dict]


def _transporte_urllib(url: str, cabeceras: dict, cuerpo: dict,
                       timeout: float) -> dict:
    peticion = urllib.request.Request(
        url,
        data=json.dumps(cuerpo).encode("utf-8"),
        headers={"Content-Type": "application/json", **cabeceras},
        method="POST",
    )
    try:
        with urllib.request.urlopen(peticion, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # Sin cuerpo de error en el mensaje: podría traer datos sensibles.
        raise ErrorModelo(f"HTTP {exc.code} del proveedor de modelos") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ErrorModelo(f"sin conexión con el proveedor: {exc.reason if hasattr(exc, 'reason') else exc}") from None


@dataclass
class ClienteModelo:
    """Cliente OpenAI-compatible con reintentos acotados.

    Fase W2: perfiles administrables en memoria del proceso (eco/pro/
    local editables y personalizados OpenAI-compatibles) con cadena de
    respaldo por nivel. Las claves viven SOLO en memoria de este objeto
    o en la variable de entorno del perfil: nunca se persisten en
    SQLite, registros ni HTML, y nunca se muestran.
    """

    transporte: Transporte = _transporte_urllib
    reintentos: int = 2
    espera_s: float = 1.0
    entorno: dict = field(default_factory=lambda: dict(os.environ))
    perfiles: dict = field(default_factory=lambda: dict(PERFILES))
    cadenas: dict = field(default_factory=dict)
    _claves_memoria: dict = field(default_factory=dict, repr=False)

    # -- perfiles administrables (W2) -------------------------------------

    def registrar_perfil(self, perfil: PerfilModelo,
                         clave: str | None = None) -> PerfilModelo:
        """Crea/edita un perfil en memoria; la clave no se persiste."""
        self.perfiles[perfil.nivel] = perfil
        if clave:
            self._claves_memoria[perfil.nivel] = clave.strip()
        return perfil

    def olvidar_clave(self, nivel: str) -> None:
        self._claves_memoria.pop(nivel, None)

    def clave_presente(self, perfil: PerfilModelo) -> bool:
        if not perfil.requiere_clave:
            return True
        return bool(self._claves_memoria.get(perfil.nivel)
                    or self.entorno.get(perfil.variable_clave, "").strip())

    def fijar_cadena(self, nivel: str, respaldo: list[str]) -> list[str]:
        """Cadena de respaldo: si ``nivel`` falla, se prueba en orden."""
        if nivel not in self.perfiles:
            raise ErrorModelo(f"nivel desconocido: {nivel}")
        cadena = []
        for otro in respaldo:
            otro = otro.strip()
            if not otro or otro == nivel or otro in cadena:
                continue
            if otro not in self.perfiles:
                raise ErrorModelo(
                    f"nivel de respaldo desconocido: {otro} "
                    f"(válidos: {', '.join(self.perfiles)})")
            cadena.append(otro)
        self.cadenas[nivel] = cadena
        return cadena

    def cadena_de(self, nivel: str) -> list[str]:
        return list(self.cadenas.get(nivel, []))

    def clave_de(self, perfil: PerfilModelo) -> str | None:
        if not perfil.requiere_clave:
            return None
        clave = (self._claves_memoria.get(perfil.nivel)
                 or self.entorno.get(perfil.variable_clave, "")).strip()
        if not clave:
            raise ErrorModelo(
                f"falta la clave del perfil {perfil.nivel}: expórtala "
                f"en {perfil.variable_clave} o cárgala en memoria desde "
                "el panel; nunca la pegues en el chat ni en el código"
            )
        return clave

    def completar(self, nivel: str, mensajes: list[dict],
                  max_caracteres: int | None = None) -> RespuestaModelo:
        """Completa con el nivel pedido y su cadena de respaldo (W2)."""
        if nivel not in self.perfiles:
            raise ErrorModelo(f"nivel desconocido: {nivel} "
                              f"(válidos: {', '.join(self.perfiles)})")
        ultimo_error: ErrorModelo | None = None
        for intento_nivel in [nivel, *self.cadena_de(nivel)]:
            try:
                return self._completar_perfil(
                    self.perfiles[intento_nivel], mensajes,
                    max_caracteres)
            except ErrorModelo as exc:
                ultimo_error = exc
        raise ultimo_error or ErrorModelo("fallo del modelo")

    def _completar_perfil(self, perfil: PerfilModelo,
                          mensajes: list[dict],
                          max_caracteres: int | None = None
                          ) -> RespuestaModelo:
        nivel = perfil.nivel
        limite = perfil.max_caracteres if max_caracteres is None \
            else max_caracteres
        mensajes = [
            {**m, "content": acotar_contexto(str(m.get("content", "")), limite)}
            for m in mensajes
        ]
        cabeceras = {}
        clave = self.clave_de(perfil)
        if clave:
            cabeceras["Authorization"] = f"Bearer {clave}"
        cuerpo = {
            "model": perfil.modelo,
            "messages": mensajes,
            "max_tokens": perfil.max_tokens_salida,
            "stream": False,
        }
        url = perfil.base_url.rstrip("/") + "/chat/completions"
        ultimo_error: ErrorModelo | None = None
        for intento in range(self.reintentos + 1):
            try:
                datos = self.transporte(url, cabeceras, cuerpo,
                                        perfil.timeout_s)
                break
            except ErrorModelo as exc:
                ultimo_error = exc
                # Clasificación reintentable/fatal (patrón del estudio
                # de Decepticon, diseño propio): 408/425/429 y 5xx y
                # fallos de conexión se reintentan; un 4xx de política
                # o clave no se arregla reintentando y quema saldo.
                codigo = re.search(r"HTTP (\d{3})", str(exc))
                fatal = bool(codigo) and int(codigo.group(1)) < 500 \
                    and int(codigo.group(1)) not in (408, 425, 429)
                if fatal:
                    raise
                if intento < self.reintentos and self.espera_s > 0:
                    time.sleep(self.espera_s * (intento + 1))
        else:
            raise ultimo_error or ErrorModelo("fallo del modelo")
        try:
            texto = datos["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ErrorModelo("respuesta del proveedor sin contenido") from None
        uso = datos.get("usage") or {}
        entrada = int(uso.get("prompt_tokens") or 0)
        cache = int(uso.get("prompt_cache_hit_tokens")
                    or (uso.get("prompt_tokens_details") or {})
                    .get("cached_tokens") or 0)
        salida = int(uso.get("completion_tokens") or 0)
        return RespuestaModelo(
            texto=texto, nivel=nivel, modelo=perfil.modelo,
            tokens_entrada=entrada, tokens_cache=cache,
            tokens_salida=salida,
            costo_usd=perfil.costo(entrada, cache, salida),
        )


@dataclass
class Presupuesto:
    """Tope duro de gasto por encargo, en USD estimados."""

    tope_usd: float
    gastado_usd: float = 0.0
    llamadas: int = 0
    tokens_entrada: int = 0
    tokens_cache: int = 0
    tokens_salida: int = 0

    @property
    def fraccion(self) -> float:
        if self.tope_usd <= 0:
            return 1.0
        return self.gastado_usd / self.tope_usd

    @property
    def agotado(self) -> bool:
        return self.gastado_usd >= self.tope_usd

    def autorizar_llamada(self) -> None:
        if self.agotado:
            raise PresupuestoAgotado(
                f"tope de gasto alcanzado: US${self.gastado_usd:.4f} "
                f"de US${self.tope_usd:.2f}; no se hacen más llamadas"
            )

    def registrar(self, respuesta: RespuestaModelo) -> None:
        self.gastado_usd += respuesta.costo_usd
        self.llamadas += 1
        self.tokens_entrada += respuesta.tokens_entrada
        self.tokens_cache += respuesta.tokens_cache
        self.tokens_salida += respuesta.tokens_salida

    def resumen(self) -> dict:
        return {
            "tope_usd": self.tope_usd,
            "gastado_usd": round(self.gastado_usd, 6),
            "restante_usd": round(max(self.tope_usd - self.gastado_usd, 0), 6),
            "fraccion": round(self.fraccion, 4),
            "llamadas": self.llamadas,
            "tokens_entrada": self.tokens_entrada,
            "tokens_cache": self.tokens_cache,
            "tokens_salida": self.tokens_salida,
        }
