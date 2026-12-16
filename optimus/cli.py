"""CLI de Optimus Prime (Fase 0: fundación segura, sin capacidad ofensiva)."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .contrato import ContratoInvalido, cargar_contrato
from .evidencia import registrar, verificar


def _cmd_validar_contrato(args: argparse.Namespace) -> int:
    try:
        contrato = cargar_contrato(args.archivo)
    except FileNotFoundError:
        print(f"Error: no existe el archivo {args.archivo}", file=sys.stderr)
        return 2
    except ContratoInvalido as exc:
        print("Contrato NO válido:", file=sys.stderr)
        for error in exc.errores:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"Contrato válido: {contrato.nombre}")
    print(f"  Autorización: {contrato.autorizacion_referencia} "
          f"(otorgada por {contrato.autorizacion_otorgada_por}, {contrato.autorizacion_fecha})")
    print(f"  Objetivos: {len(contrato.objetivos)}")
    for objetivo in contrato.objetivos:
        puertos = f" puertos {list(objetivo.puertos)}" if objetivo.puertos else ""
        print(f"    - {objetivo.tipo} {objetivo.valor}{puertos}")
    print(f"  Ventana: {contrato.ventana_inicio.isoformat()} → {contrato.ventana_fin.isoformat()}")
    print(f"  Acciones permitidas: {', '.join(sorted(contrato.acciones_permitidas))}")
    print(f"  Acciones prohibidas: {', '.join(sorted(contrato.acciones_prohibidas)) or '(ninguna)'}")
    print(f"  Límite: {contrato.max_peticiones_por_segundo} peticiones/segundo")
    print(f"  Vigente ahora: {'sí' if contrato.vigente() else 'no'}")
    return 0


def _cmd_registrar_evidencia(args: argparse.Namespace) -> int:
    registro = registrar(args.archivo, tipo=args.tipo, detalle=args.detalle)
    print(f"Evento registrado. Hash: {registro['hash']}")
    return 0


def _cmd_verificar_evidencia(args: argparse.Namespace) -> int:
    ok, errores = verificar(args.archivo)
    if ok:
        print(f"Evidencia íntegra: la cadena SHA-256 de {args.archivo} verifica sin errores.")
        return 0
    print("Evidencia NO íntegra:", file=sys.stderr)
    for error in errores:
        print(f"  - {error}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="optimus",
        description="Optimus Prime — solo uso autorizado. "
                    "Fase 0: contrato de alcance, puerta de seguridad y evidencia.",
    )
    parser.add_argument("--version", action="version", version=f"optimus {__version__}")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_validar = sub.add_parser("validar-contrato", help="valida un contrato de alcance JSON")
    p_validar.add_argument("archivo", help="ruta del contrato JSON")
    p_validar.set_defaults(func=_cmd_validar_contrato)

    p_registrar = sub.add_parser("registrar-evidencia", help="añade un evento a la evidencia")
    p_registrar.add_argument("archivo", help="ruta del registro JSONL")
    p_registrar.add_argument("--tipo", default="nota", help="tipo de evento (por defecto: nota)")
    p_registrar.add_argument("--detalle", required=True, help="descripción del evento")
    p_registrar.set_defaults(func=_cmd_registrar_evidencia)

    p_verificar = sub.add_parser("verificar-evidencia", help="verifica la cadena SHA-256")
    p_verificar.add_argument("archivo", help="ruta del registro JSONL")
    p_verificar.set_defaults(func=_cmd_verificar_evidencia)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
