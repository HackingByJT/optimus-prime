"""CLI de Optimus Prime (Fase 0: fundación segura, sin capacidad ofensiva)."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .contrato import ContratoInvalido, cargar_contrato
from .evidencia import registrar, verificar
from .i18n import SUPPORTED_LANGUAGES, resolve_language, t


def _language_from_argv(argv: list[str]) -> str | None:
    """Find --lang before argparse so help text uses the chosen language."""

    found: str | None = None
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--lang" and index + 1 < len(argv):
            found = argv[index + 1]
            index += 2
            continue
        if arg.startswith("--lang="):
            found = arg.split("=", 1)[1]
        index += 1
    return found


def _cmd_validar_contrato(args: argparse.Namespace) -> int:
    lang = args.lang
    try:
        contrato = cargar_contrato(args.archivo)
    except FileNotFoundError:
        print(t(lang, "file_not_found", archivo=args.archivo), file=sys.stderr)
        return 2
    except ContratoInvalido as exc:
        print(t(lang, "contract_invalid"), file=sys.stderr)
        for error in exc.errores:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(t(lang, "contract_valid", nombre=contrato.nombre))
    print(
        t(
            lang,
            "authorization",
            referencia=contrato.autorizacion_referencia,
            otorgada_por=contrato.autorizacion_otorgada_por,
            fecha=contrato.autorizacion_fecha,
        )
    )
    print(t(lang, "targets", cantidad=len(contrato.objetivos)))
    for objetivo in contrato.objetivos:
        puertos = (
            t(lang, "ports", puertos=list(objetivo.puertos))
            if objetivo.puertos
            else ""
        )
        print(f"    - {objetivo.tipo} {objetivo.valor}{puertos}")
    print(
        t(
            lang,
            "window",
            inicio=contrato.ventana_inicio.isoformat(),
            fin=contrato.ventana_fin.isoformat(),
        )
    )
    print(
        t(
            lang,
            "allowed_actions",
            acciones=", ".join(sorted(contrato.acciones_permitidas)),
        )
    )
    print(
        t(
            lang,
            "forbidden_actions",
            acciones=", ".join(sorted(contrato.acciones_prohibidas))
            or t(lang, "none"),
        )
    )
    print(t(lang, "rate_limit", limite=contrato.max_peticiones_por_segundo))
    print(
        t(
            lang,
            "currently_valid",
            valor=t(lang, "yes" if contrato.vigente() else "no"),
        )
    )
    return 0


def _cmd_registrar_evidencia(args: argparse.Namespace) -> int:
    registro = registrar(args.archivo, tipo=args.tipo, detalle=args.detalle)
    print(t(args.lang, "event_recorded", hash=registro["hash"]))
    return 0


def _cmd_verificar_evidencia(args: argparse.Namespace) -> int:
    ok, errores = verificar(args.archivo)
    if ok:
        print(t(args.lang, "evidence_valid", archivo=args.archivo))
        return 0
    print(t(args.lang, "evidence_invalid"), file=sys.stderr)
    for error in errores:
        print(f"  - {error}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    lang = resolve_language(_language_from_argv(argv))

    language_parent = argparse.ArgumentParser(add_help=False)
    language_parent.add_argument(
        "--lang",
        choices=SUPPORTED_LANGUAGES,
        default=argparse.SUPPRESS,
        help=t(lang, "language_help"),
    )

    parser = argparse.ArgumentParser(
        prog="optimus",
        parents=[language_parent],
        description=t(lang, "cli_description"),
    )
    parser.add_argument("--version", action="version", version=f"optimus {__version__}")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_validar = sub.add_parser(
        "validar-contrato",
        aliases=["validate-contract"],
        parents=[language_parent],
        help=t(lang, "validate_help"),
    )
    p_validar.add_argument("archivo", help=t(lang, "contract_file_help"))
    p_validar.set_defaults(func=_cmd_validar_contrato)

    p_registrar = sub.add_parser(
        "registrar-evidencia",
        aliases=["record-evidence"],
        parents=[language_parent],
        help=t(lang, "record_help"),
    )
    p_registrar.add_argument("archivo", help=t(lang, "evidence_file_help"))
    p_registrar.add_argument(
        "--tipo",
        "--type",
        dest="tipo",
        default="nota",
        help=t(lang, "event_type_help"),
    )
    p_registrar.add_argument(
        "--detalle",
        "--detail",
        dest="detalle",
        required=True,
        help=t(lang, "event_detail_help"),
    )
    p_registrar.set_defaults(func=_cmd_registrar_evidencia)

    p_verificar = sub.add_parser(
        "verificar-evidencia",
        aliases=["verify-evidence"],
        parents=[language_parent],
        help=t(lang, "verify_help"),
    )
    p_verificar.add_argument("archivo", help=t(lang, "evidence_file_help"))
    p_verificar.set_defaults(func=_cmd_verificar_evidencia)

    args = parser.parse_args(argv)
    # --lang may appear before or after the subcommand; environment and the
    # Spanish default are handled by resolve_language().
    args.lang = resolve_language(getattr(args, "lang", None))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
