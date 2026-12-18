"""Egress solo al contrato: allowlist derivada del contrato de alcance.

Genera reglas (datos) y scripts iptables/nftables en modo simulación,
y `aplicar_egress_sandbox` las aplica y verifica SOLO dentro del
namespace de red del contenedor sandbox (argv fijos de Docker, script
por stdin, sin shell libre). La corrida real lo hace automáticamente
antes de gastar modelo; el script manual
sandbox/aplicar-egress-sandbox.sh --aplicar sigue disponible.
Aplicar el script generado en el host engancharía la cadena a OUTPUT
del servidor y limitaría la salida de todo el VPS: no hacerlo.
"""

from __future__ import annotations

import ipaddress
import os
import time
from pathlib import Path
from collections.abc import Callable
from dataclasses import dataclass

from .contrato import ContratoAlcance

Resolver = Callable[[str], list[str]]


@dataclass(frozen=True)
class ReglaEgress:
    destino: str          # IP o CIDR
    puertos: tuple[int, ...]  # vacío = todos los puertos del destino
    comentario: str = ""


@dataclass(frozen=True)
class PlanEgress:
    reglas: tuple[ReglaEgress, ...]
    dominios_sin_resolver: tuple[str, ...] = ()
    necesita_dns: bool = False


def generar_plan(contrato: ContratoAlcance, resolver: Resolver | None = None) -> PlanEgress:
    """Convierte los objetivos del contrato en una allowlist de egress."""
    reglas: list[ReglaEgress] = []
    sin_resolver: list[str] = []
    for obj in contrato.objetivos:
        if obj.tipo in ("ip", "cidr"):
            destino = obj.valor
            if obj.tipo == "cidr":
                destino = str(ipaddress.ip_network(obj.valor, strict=False))
            reglas.append(ReglaEgress(destino, obj.puertos, f"{obj.tipo} del contrato"))
        elif obj.tipo == "dominio":
            ips = resolver(obj.valor) if resolver else []
            if not ips:
                sin_resolver.append(obj.valor)
                continue
            for ip in ips:
                ipaddress.ip_address(ip)  # valida; lanza si el resolver miente
                reglas.append(ReglaEgress(ip, obj.puertos, f"dominio {obj.valor}"))
    # Deduplica conservando orden.
    unicas = tuple(dict.fromkeys(reglas))
    return PlanEgress(unicas, tuple(sin_resolver), necesita_dns=bool(sin_resolver))


def _familia(destino: str) -> int:
    return ipaddress.ip_network(destino, strict=False).version


def render_iptables(plan: PlanEgress, cadena: str = "OPTIMUS-EGRESS") -> str:
    """Script iptables+ip6tables idempotente. Dry-run por defecto.

    IPv4 va a iptables e IPv6 a ip6tables (un dominio con A+AAAA
    antes pasaba la AAAA a iptables v4 y abortaba). Ambas familias
    quedan con allowlist + DROP final: sin reglas v6, ip6tables
    bloquea todo IPv6; si el contenedor no tiene stack IPv6
    (/proc/net/if_inet6 ausente) no hay fuga posible y se avisa,
    pero con destinos v6 en el contrato ip6tables es obligatorio.
    """
    reglas_v6 = [r for r in plan.reglas if _familia(r.destino) == 6]
    lineas = [
        "#!/usr/bin/env bash",
        "# Generado por Optimus Prime desde el contrato de alcance.",
        "# Sin --aplicar solo imprime las reglas (simulación).",
        "# APLICAR SOLO dentro del contenedor sandbox (su OUTPUT).",
        "# En el host limitaría la salida de TODO el servidor.",
        "set -euo pipefail",
        'APLICAR=0; [ "${1:-}" = "--aplicar" ] && APLICAR=1',
        'run() { if [ "$APLICAR" = 1 ]; then "$@"; else echo "[simulación] $*"; fi; }',
    ]
    for binario, version in (("iptables", 4), ("ip6tables", 6)):
        reglas = [r for r in plan.reglas if _familia(r.destino) == version]
        cuerpo = [
            f"run {binario} -F {cadena}",
            f"run {binario} -A {cadena} -o lo -j ACCEPT",
            f"run {binario} -A {cadena} -m conntrack "
            "--ctstate ESTABLISHED,RELATED -j ACCEPT",
        ]
        if plan.necesita_dns:
            cuerpo.append(
                f"run {binario} -A {cadena} -p udp --dport 53 -j ACCEPT "
                "# DNS para resolver dominios del contrato")
            cuerpo.append(
                f"run {binario} -A {cadena} -p tcp --dport 53 -j ACCEPT")
        for r in reglas:
            if r.puertos:
                puertos = ",".join(str(p) for p in r.puertos)
                for proto in ("tcp", "udp"):
                    cuerpo.append(
                        f"run {binario} -A {cadena} -d {r.destino} "
                        f"-p {proto} -m multiport --dports {puertos} "
                        f"-j ACCEPT # {r.comentario}")
            else:
                cuerpo.append(
                    f"run {binario} -A {cadena} -d {r.destino} "
                    f"-j ACCEPT # {r.comentario}")
        cuerpo += [
            f"run {binario} -A {cadena} -j DROP",
            f"run {binario} -C OUTPUT -j {cadena} 2>/dev/null || "
            f"run {binario} -A OUTPUT -j {cadena}",
        ]
        if version == 4:
            lineas.append(f"run {binario} -N {cadena} 2>/dev/null || true")
            lineas += cuerpo
        else:
            # ip6tables puede no existir si el contenedor no tiene
            # stack IPv6: sin stack no hay salida v6 que filtrar.
            lineas.append(
                f"if run {binario} -N {cadena} 2>/dev/null || "
                f"run {binario} -S {cadena} >/dev/null 2>&1; then")
            lineas += ["  " + c for c in cuerpo]
            lineas.append("else")
            if reglas_v6:
                lineas.append(
                    '  echo "ERROR: el contrato tiene destinos IPv6 '
                    'pero ip6tables no responde en el sandbox" >&2')
                lineas.append("  exit 1")
            else:
                lineas.append(
                    "  if [ -e /proc/net/if_inet6 ]; then")
                lineas.append(
                    '    echo "ERROR: hay stack IPv6 pero ip6tables '
                    'no responde; egress no seguro" >&2')
                lineas.append("    exit 1")
                lineas.append("  fi")
                lineas.append(
                    '  echo "Aviso: sin stack IPv6 en el sandbox; '
                    'nada que bloquear en v6."')
            lineas.append("fi")
    for d in plan.dominios_sin_resolver:
        lineas.append(f"# AVISO: dominio sin resolver al generar: {d} "
                      "(resuélvelo y regenera antes de aplicar)")
    lineas.append(
        'echo "Egress: solo destinos del contrato; todo lo demás, denegado."')
    return "\n".join(lineas) + "\n"


def render_nftables(plan: PlanEgress) -> str:
    lineas = [
        "# Generado por Optimus Prime desde el contrato de alcance.",
        "table inet optimus {",
        "  chain egress {",
        "    type filter hook output priority 0; policy drop;",
        "    oifname \"lo\" accept",
        "    ct state established,related accept",
    ]
    if plan.necesita_dns:
        lineas.append("    udp dport 53 accept")
        lineas.append("    tcp dport 53 accept")
    for r in plan.reglas:
        familia = "ip6" if ":" in r.destino else "ip"
        if r.puertos:
            puertos = ", ".join(str(p) for p in r.puertos)
            lineas.append(f"    {familia} daddr {r.destino} tcp dport {{ {puertos} }} accept")
            lineas.append(f"    {familia} daddr {r.destino} udp dport {{ {puertos} }} accept")
        else:
            lineas.append(f"    {familia} daddr {r.destino} accept")
    for d in plan.dominios_sin_resolver:
        lineas.append(f"    # AVISO: dominio sin resolver al generar: {d}")
    lineas += ["  }", "}"]
    return "\n".join(lineas) + "\n"


class EgressError(RuntimeError):
    """El egress del contrato no se pudo aplicar/verificar en el sandbox."""


def _resolver_sistema(dominio: str) -> list[str]:
    import socket
    try:
        return sorted({info[4][0] for info in
                       socket.getaddrinfo(dominio, None)})
    except OSError:
        return []


def _ruta_compose_sandbox() -> Path | None:
    candidatos = []
    if os.environ.get("OPTIMUS_DIR"):
        candidatos.append(Path(os.environ["OPTIMUS_DIR"]))
    candidatos += [Path.cwd(), *Path.cwd().parents,
                   Path(__file__).resolve().parent.parent]
    for base in candidatos:
        ruta = base / "docker-compose.sandbox.yml"
        if ruta.is_file():
            return ruta
    return None


def asegurar_sandbox(contenedor: str = "optimus-sandbox", proceso=None,
                     compose: str | Path | None = None,
                     intentos: int = 60, dormir=time.sleep) -> dict:
    """Levanta el sandbox si está detenido y espera a que responda.

    Argv fijos de Docker/Compose, sin shell libre. Salud = contenedor
    Running, healthcheck no unhealthy (si existe) y `docker exec
    --user operador <contenedor> true` OK, para cubrir entrypoints
    que aún copian secretos/bajan privilegios. Lanza EgressError si
    no arranca: quien llama aborta antes de gastar modelo.
    """
    if proceso is None:
        from .ejecutor_sandbox import _proceso_docker
        proceso = _proceso_docker

    def correr(argv, timeout=30.0):
        try:
            return proceso(argv, timeout, stdin=None)
        except TypeError:
            return proceso(argv, timeout)

    def estado():
        codigo, salida = correr(
            ["docker", "inspect", "-f",
             "{{.State.Running}} {{if .State.Health}}"
             "{{.State.Health.Status}}{{else}}sin-healthcheck{{end}}",
             contenedor])
        partes = salida.strip().split()
        return codigo, (partes[0] == "true" if partes else False), \
            (partes[1] if len(partes) > 1 else ""), salida

    codigo, corriendo, salud, salida = estado()
    arrancado = False
    if not corriendo:
        ruta = Path(compose) if compose else _ruta_compose_sandbox()
        if ruta is None:
            raise EgressError(
                f"el contenedor {contenedor} no está corriendo y no "
                "encuentro docker-compose.sandbox.yml para levantarlo")
        codigo, salida = correr(
            ["docker", "compose", "-f", str(ruta), "up", "-d",
             "sandbox"], timeout=900.0)
        if codigo != 0:
            raise EgressError(
                f"no pude levantar el sandbox {contenedor} "
                f"(código {codigo}): {salida.strip()[-300:]}")
        arrancado = True
    ultimo = ""
    for intento in range(max(1, intentos)):
        codigo, corriendo, salud, salida = estado()
        ultimo = salida.strip()
        if corriendo and salud != "unhealthy":
            codigo_exec, salida_exec = correr(
                ["docker", "exec", "--user", "operador", contenedor,
                 "true"])
            if codigo_exec == 0:
                return {"contenedor": contenedor, "corriendo": True,
                        "salud": salud or "sin-healthcheck",
                        "arrancado_automaticamente": arrancado}
            ultimo = salida_exec.strip()
        if intento + 1 < intentos:
            dormir(1.0)
    raise EgressError(
        f"el sandbox {contenedor} no quedó sano a tiempo "
        f"({ultimo[:200] or 'sin respuesta de Docker'})")


def aplicar_egress_sandbox(contrato: ContratoAlcance,
                           contenedor: str = "optimus-sandbox",
                           proceso=None,
                           resolver: Resolver | None = None) -> dict:
    """Aplica y verifica la allowlist del contrato dentro del sandbox.

    Sin shell libre: argv fijos de Docker; el script iptables generado
    desde el contrato (destinos y puertos ya validados) viaja por
    stdin a `bash -s` dentro del contenedor, como root solo para
    iptables en su namespace de red. El host nunca se toca.

    Lanza EgressError si el contenedor no corre, un dominio del
    contrato no resuelve, aplicar falla o la verificación (cadena
    enganchada a OUTPUT con DROP final y cada destino presente) no
    confirma. Quien llama debe abortar antes de gastar modelo.
    """
    if proceso is None:
        from .ejecutor_sandbox import _proceso_docker
        proceso = _proceso_docker
    plan = generar_plan(contrato, resolver or _resolver_sistema)
    if plan.dominios_sin_resolver:
        raise EgressError(
            "dominios del contrato sin resolver, egress no aplicable: "
            + ", ".join(plan.dominios_sin_resolver))
    if not plan.reglas:
        raise EgressError("el contrato no produce destinos de egress")

    def correr(argv, stdin=None):
        try:
            return proceso(argv, 30.0, stdin=stdin)
        except TypeError:
            return proceso(argv, 30.0)

    sandbox = asegurar_sandbox(contenedor, proceso=proceso)
    script = render_iptables(plan)
    codigo, salida = correr(
        ["docker", "exec", "-i", "-u", "root", contenedor,
         "bash", "-s", "--", "--aplicar"], stdin=script)
    if codigo != 0:
        raise EgressError(
            f"aplicar egress en {contenedor} falló (código {codigo}): "
            f"{salida.strip()[:300]}")
    familias = {}
    for binario, version in (("iptables", 4), ("ip6tables", 6)):
        reglas_fam = [r for r in plan.reglas
                      if _familia(r.destino) == version]
        codigo, salida = correr(
            ["docker", "exec", "-u", "root", contenedor,
             binario, "-C", "OUTPUT", "-j", "OPTIMUS-EGRESS"])
        if codigo != 0 and version == 6 and not reglas_fam:
            # Sin destinos v6: vale si tampoco hay stack IPv6.
            codigo_stack, _ = correr(
                ["docker", "exec", contenedor,
                 "test", "-e", "/proc/net/if_inet6"])
            if codigo_stack != 0:
                familias["ipv6"] = "sin-stack"
                continue
        if codigo != 0:
            raise EgressError(
                f"verificación de egress falló: la cadena "
                f"OPTIMUS-EGRESS no quedó enganchada a OUTPUT "
                f"({binario}) del sandbox")
        codigo, salida = correr(
            ["docker", "exec", "-u", "root", contenedor,
             binario, "-S", "OPTIMUS-EGRESS"])
        if codigo != 0 or "-j DROP" not in salida:
            raise EgressError(
                f"verificación de egress falló: sin DROP final en "
                f"la cadena OPTIMUS-EGRESS ({binario}) "
                f"({salida.strip()[:200]})")
        presentes = set()
        tokens = salida.replace(",", " ").split()
        for i, tok in enumerate(tokens[:-1]):
            if tok == "-d":
                try:
                    presentes.add(str(ipaddress.ip_network(
                        tokens[i + 1], strict=False)))
                except ValueError:
                    pass
        faltan = [r.destino for r in reglas_fam
                  if str(ipaddress.ip_network(r.destino, strict=False))
                  not in presentes]
        if faltan:
            raise EgressError(
                "verificación de egress falló: destinos del "
                f"contrato ausentes en la cadena ({binario}): "
                f"{', '.join(faltan)}")
        familias[f"ipv{version}"] = "aplicado"
    return {"estado": "aplicado", "contenedor": contenedor,
            "sandbox": sandbox,
            "reglas": len(plan.reglas),
            "destinos": [r.destino for r in plan.reglas],
            "familias": familias,
            "verificado": True}
