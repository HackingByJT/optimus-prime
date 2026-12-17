"""Egress solo al contrato: allowlist derivada del contrato de alcance.

Genera reglas (datos) y scripts iptables/nftables en modo simulación.
Nada aquí aplica reglas: aplicar es un paso explícito del operador
con sandbox/aplicar-egress-sandbox.sh --aplicar, que las aplica SOLO
dentro del namespace de red del contenedor sandbox. Aplicar el script
generado en el host engancharía la cadena a OUTPUT del servidor y
limitaría la salida de todo el VPS: no hacerlo.
"""

from __future__ import annotations

import ipaddress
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


def render_iptables(plan: PlanEgress, cadena: str = "OPTIMUS-EGRESS") -> str:
    """Script iptables idempotente. Por defecto solo imprime (dry-run)."""
    lineas = [
        "#!/usr/bin/env bash",
        "# Generado por Optimus Prime desde el contrato de alcance.",
        "# Sin --aplicar solo imprime las reglas (simulación).",
        "# APLICAR SOLO dentro del contenedor sandbox (su OUTPUT).",
        "# En el host limitaría la salida de TODO el servidor.",
        "set -euo pipefail",
        'APLICAR=0; [ "${1:-}" = "--aplicar" ] && APLICAR=1',
        'run() { if [ "$APLICAR" = 1 ]; then "$@"; else echo "[simulación] $*"; fi; }',
        f"run iptables -N {cadena} 2>/dev/null || true",
        f"run iptables -F {cadena}",
        f"run iptables -A {cadena} -o lo -j ACCEPT",
        f"run iptables -A {cadena} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ]
    if plan.necesita_dns:
        lineas.append(
            f"run iptables -A {cadena} -p udp --dport 53 -j ACCEPT "
            "# DNS para resolver dominios del contrato"
        )
        lineas.append(f"run iptables -A {cadena} -p tcp --dport 53 -j ACCEPT")
    for r in plan.reglas:
        if r.puertos:
            puertos = ",".join(str(p) for p in r.puertos)
            lineas.append(
                f"run iptables -A {cadena} -d {r.destino} -p tcp "
                f"-m multiport --dports {puertos} -j ACCEPT # {r.comentario}"
            )
            lineas.append(
                f"run iptables -A {cadena} -d {r.destino} -p udp "
                f"-m multiport --dports {puertos} -j ACCEPT # {r.comentario}"
            )
        else:
            lineas.append(
                f"run iptables -A {cadena} -d {r.destino} -j ACCEPT # {r.comentario}"
            )
    for d in plan.dominios_sin_resolver:
        lineas.append(f"# AVISO: dominio sin resolver al generar: {d} "
                      "(resuélvelo y regenera antes de aplicar)")
    lineas += [
        f"run iptables -A {cadena} -j DROP",
        f"run iptables -C OUTPUT -j {cadena} 2>/dev/null || "
        f"run iptables -A OUTPUT -j {cadena}",
        'echo "Egress: solo destinos del contrato; todo lo demás, denegado."',
    ]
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
