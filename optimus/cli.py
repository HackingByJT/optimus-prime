"""CLI de Optimus Prime (Fase S1: diagnóstico de estabilidad)."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__
from .contrato import ContratoInvalido, cargar_contrato
from .egress import (EgressError, aplicar_egress_sandbox, generar_plan,
                     render_iptables, render_nftables)
from .especialistas import Reporte
from .estado import Estado
from .grafo import sincronizar_grafo, vista_grafo
from .evidencia import filtrar_encargos, registrar, verificar
from .i18n import SUPPORTED_LANGUAGES, resolve_language, t
from .benchmark import (MANIFIESTO_DEFECTO, cargar_manifiesto,
                        cargar_resultado, comparar, puntuar,
                        tabla_puntuacion)
from .modelos import PERFILES, ClienteModelo, ErrorModelo
from .corrida import Corrida
from .ejecutor_sandbox import CONTENEDOR_DEFECTO, EjecutorSandbox
from .mcp_server import ServidorMCP
from .orquestador import Orquestador
from .plantillas import listar_plantillas
from .web import PUERTO_DEFECTO, servir_web
from .wifi import EspecialistaWiFi
from .agente_local import (ErrorAgenteLocal, importar as importar_agente_local,
                           recolectar as recolectar_agente_local,
                           registrar as registrar_agente_local)
from .host import analizar_nmap, importar_agente, recolectar_local
from .aplicaciones import (ErrorAplicacion, analizar_escritorio,
                           analizar_movil, informe_markdown)
from .diagnostico import ejecutar_diagnostico
from .diagnostico import informe_markdown as informe_diagnostico
from .post_explotacion import (ErrorPostExplotacion,
                               benchmark_sintetico,
                               informe_markdown as informe_post,
                               plan_post_explotacion, registrar_plan)
from .red_ad import (ErrorRedAD, acciones_red_interna,
                     analizar_importado, informe_markdown as informe_red,
                     registrar_resultado)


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


_SANDBOX_COMANDOS = {
    "estado": ["docker", "compose", "-f", "docker-compose.sandbox.yml", "ps"],
    "encender": ["docker", "compose", "-f", "docker-compose.sandbox.yml",
                 "up", "-d", "--build"],
    "apagar": ["docker", "compose", "-f", "docker-compose.sandbox.yml", "down"],
}


def _cmd_sandbox(args: argparse.Namespace) -> int:
    comando = _SANDBOX_COMANDOS[args.accion]
    if not args.ejecutar:
        print(t(args.lang, "sandbox_simulation", comando=" ".join(comando)))
        return 0
    return subprocess.run(comando).returncode


def _cmd_egress(args: argparse.Namespace) -> int:
    try:
        contrato = cargar_contrato(args.archivo)
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.archivo), file=sys.stderr)
        return 2
    except ContratoInvalido as exc:
        print(t(args.lang, "contract_invalid"), file=sys.stderr)
        for error in exc.errores:
            print(f"  - {error}", file=sys.stderr)
        return 1
    if args.aplicar:
        try:
            resultado = aplicar_egress_sandbox(
                contrato, contenedor=args.contenedor)
        except EgressError as exc:
            print(t(args.lang, "egress_error", error=exc),
                  file=sys.stderr)
            return 1
        print(t(args.lang, "egress_applied",
                contenedor=resultado["contenedor"],
                reglas=resultado["reglas"]))
        return 0
    plan = generar_plan(contrato)
    print(render_nftables(plan) if args.formato == "nftables"
          else render_iptables(plan), end="")
    return 0


def _abrir_orquestador(args: argparse.Namespace) -> tuple[Estado, Orquestador]:
    estado = Estado(args.db)
    return estado, Orquestador(estado, args.evidencia)


def _cmd_encargo_crear(args: argparse.Namespace) -> int:
    try:
        contrato = cargar_contrato(args.archivo)
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.archivo),
              file=sys.stderr)
        return 2
    except ContratoInvalido as exc:
        print(t(args.lang, "contract_invalid"), file=sys.stderr)
        for error in exc.errores:
            print(f"  - {error}", file=sys.stderr)
        return 1
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        empresa_id = None
        if getattr(args, "empresa", None):
            try:
                empresa_id = int(args.empresa)
            except ValueError:
                empresa_id = estado.empresa_por_nombre(args.empresa).id
        encargo_id = orquestador.crear_encargo(
            contrato, empresa_id=empresa_id)
        tareas = estado.listar_tareas(encargo_id)
    print(t(args.lang, "engagement_created", id=encargo_id,
            nombre=contrato.nombre, tareas=len(tareas)))
    return 0


def _cmd_encargo_estado(args: argparse.Namespace) -> int:
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            resumen = estado.resumen(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
    print(t(args.lang, "engagement_summary", id=args.encargo_id,
            nombre=resumen["encargo"], estado=resumen["estado"]))
    print(t(args.lang, "summary_targets", cantidad=resumen["objetivos"]))
    detalle_tareas = ", ".join(
        f"{nombre} {cantidad}"
        for nombre, cantidad in resumen["tareas"].items() if cantidad
    ) or t(args.lang, "none")
    print(t(args.lang, "summary_tasks", detalle=detalle_tareas))
    detalle_hallazgos = ", ".join(
        f"{nombre} {cantidad}"
        for nombre, cantidad in resumen["hallazgos"].items() if cantidad
    ) or t(args.lang, "none")
    print(t(args.lang, "summary_findings", detalle=detalle_hallazgos))
    print(t(args.lang, "summary_denials", cantidad=resumen["denegaciones"]))
    return 0


def _cmd_encargo_plan(args: argparse.Namespace) -> int:
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        try:
            tareas = orquestador.generar_plan(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
    print(t(args.lang, "plan_header", id=args.encargo_id))
    if not tareas:
        print(t(args.lang, "no_tasks"))
    for tarea in tareas:
        print(t(args.lang, "task_line", id=tarea.id, fase=tarea.fase,
                especialista=tarea.especialista, titulo=tarea.titulo,
                estado=tarea.estado))
    return 0


def _cmd_tarea_listar(args: argparse.Namespace) -> int:
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            estado.obtener_encargo(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        tareas = estado.listar_tareas(args.encargo_id)
    if not tareas:
        print(t(args.lang, "no_tasks"))
    for tarea in tareas:
        print(t(args.lang, "task_line", id=tarea.id, fase=tarea.fase,
                especialista=tarea.especialista, titulo=tarea.titulo,
                estado=tarea.estado))
    return 0


def _cmd_hallazgo_listar(args: argparse.Namespace) -> int:
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            estado.obtener_encargo(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        hallazgos = estado.listar_hallazgos(args.encargo_id)
    if not hallazgos:
        print(t(args.lang, "no_findings"))
    for hallazgo in hallazgos:
        destino = hallazgo.host or "—"
        if hallazgo.puerto:
            destino += f":{hallazgo.puerto}"
        print(t(args.lang, "finding_line", severidad=hallazgo.severidad,
                titulo=hallazgo.titulo, destino=destino,
                cwe=f" ({hallazgo.cwe})" if hallazgo.cwe else "",
                estado=hallazgo.estado))
    return 0


def _cmd_informe_generar(args: argparse.Namespace) -> int:
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        try:
            formato = getattr(args, "formato", "md")
            if formato == "auto":
                formato = "html" if str(args.salida).lower().endswith(
                    (".html", ".htm")) else "md"
            destino = Reporte(orquestador).guardar_informe(
                args.encargo_id, args.salida, formato, args.lang
            )
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
    print(t(args.lang, "report_written", ruta=destino))
    return 0


def _cmd_sarif(args: argparse.Namespace) -> int:
    from .sarif import sarif_json
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            contenido = sarif_json(estado, args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
    if args.salida and args.salida != "-":
        from pathlib import Path
        Path(args.salida).write_text(contenido + "\n", encoding="utf-8")
        print(t(args.lang, "sarif_written", ruta=args.salida))
    else:
        print(contenido)
    return 0


def _cmd_poc(args: argparse.Namespace) -> int:
    from .poc import generar_poc
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            estado.obtener_encargo(args.encargo_id)
            hallazgos = estado.listar_hallazgos(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        if args.hallazgo is not None:
            hallazgos = [h for h in hallazgos if h.id == args.hallazgo]
            if not hallazgos:
                print(t(args.lang, "poc_not_found", id=args.hallazgo),
                      file=sys.stderr)
                return 1
    bloques = [generar_poc(h) for h in hallazgos]
    contenido = "\n".join(bloques)
    if args.salida and args.salida != "-":
        from pathlib import Path
        Path(args.salida).write_text(contenido, encoding="utf-8")
        print(t(args.lang, "poc_written", ruta=args.salida))
    else:
        print(contenido)
    return 0


def _cmd_comparar(args: argparse.Namespace) -> int:
    from .comparar import comparar_corridas, corridas_de
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            estado.obtener_encargo(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        corridas = corridas_de(estado, args.encargo_id)
        if len(corridas) < 2:
            print(t(args.lang, "compare_need_two"), file=sys.stderr)
            return 1
        corrida_a = args.corrida_a
        corrida_b = args.corrida_b
        if corrida_a is None or corrida_b is None:
            # Por defecto, las dos corridas más recientes (A anterior, B
            # la última).
            corrida_a = corridas[-2]["id"]
            corrida_b = corridas[-1]["id"]
        try:
            diff = comparar_corridas(
                estado, args.encargo_id, corrida_a, corrida_b)
        except KeyError:
            print(t(args.lang, "compare_run_not_found"), file=sys.stderr)
            return 1
    r = diff["resumen"]
    print(t(args.lang, "compare_header",
            a=diff["a"]["id"], b=diff["b"]["id"]))
    print(t(args.lang, "compare_counts",
            nuevos=r["nuevos"], corregidos=r["corregidos"],
            abiertos=r["aun_abiertos"]))
    for clave, grupo in (("compare_new", diff["nuevos"]),
                         ("compare_fixed", diff["corregidos"]),
                         ("compare_still_open", diff["aun_abiertos"])):
        if grupo:
            print(t(args.lang, clave))
            for h in grupo:
                destino = h.get("host") or "—"
                if h.get("puerto"):
                    destino += f":{h['puerto']}"
                print(f"  [{h['severidad']}] {h['titulo']} ({destino})")
    return 0


def _cmd_cumplimiento(args: argparse.Namespace) -> int:
    from .cumplimiento import resumen_cumplimiento
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            estado.obtener_encargo(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        resumen = resumen_cumplimiento(estado, args.encargo_id)
    print(t(args.lang, "compliance_header",
            total=resumen["total_hallazgos"]))
    for clave, marco in resumen["marcos"].items():
        if args.marco and args.marco != clave:
            continue
        print(f"\n== {marco['nombre']} "
              f"({marco['total_controles']}) ==")
        for c in marco["controles"]:
            print(f"  [{c['severidad_max']}] {c['id']} — {c['etiqueta']}"
                  f" · {len(c['hallazgos'])}")
    return 0


def _cmd_cve(args: argparse.Namespace) -> int:
    from .cve_kev import correlacionar_encargo
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            estado.obtener_encargo(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        intel = correlacionar_encargo(estado, args.encargo_id)
    print(t(args.lang, "cve_header",
            total=intel["total"], kev=intel["kev"],
            corte=intel["fecha_corte"]))
    for c in intel["coincidencias"]:
        if args.solo_kev and not c["kev"]:
            continue
        destino = c["host"] + (f":{c['puerto']}" if c["puerto"] else "")
        marca = "KEV" if c["kev"] else "   "
        banner = c["version"] or c["servicio"] or "—"
        print(f"  [{marca}] {c['id']} ({c['severidad']}) "
              f"{banner} @ {destino}")
    return 0


def _cmd_grafo_ver(args: argparse.Namespace) -> int:
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            grafo = sincronizar_grafo(estado, args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
    print(vista_grafo(grafo))
    return 0


def _cmd_grafo_exportar(args: argparse.Namespace) -> int:
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            grafo = sincronizar_grafo(estado, args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
    destino = Path(args.salida)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(json.dumps(grafo, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(t(args.lang, "graph_written", ruta=destino,
            nodos=grafo["total_nodos"], aristas=grafo["total_aristas"]))
    return 0


def _cmd_modelo_listar(args: argparse.Namespace) -> int:
    for perfil in PERFILES.values():
        print(t(args.lang, "model_line", nivel=perfil.nivel,
                modelo=perfil.modelo, base=perfil.base_url,
                entrada=perfil.precio_entrada, cache=perfil.precio_cache,
                salida=perfil.precio_salida))
    return 0


def _cmd_modelo_probar(args: argparse.Namespace) -> int:
    try:
        respuesta = ClienteModelo().completar(args.nivel, [
            {"role": "user", "content": "Responde solo: ok"}])
    except ErrorModelo as exc:
        print(t(args.lang, "model_error", error=exc), file=sys.stderr)
        return 1
    print(t(args.lang, "model_test_ok", nivel=respuesta.nivel,
            modelo=respuesta.modelo, texto=respuesta.texto.strip()[:80],
            costo=f"{respuesta.costo_usd:.6f}"))
    return 0


def _cmd_presupuesto_ver(args: argparse.Namespace) -> int:
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        try:
            presupuesto = orquestador.presupuesto_de(args.encargo_id)
            uso = estado.uso_llm(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
    if presupuesto is None:
        print(t(args.lang, "budget_none", id=args.encargo_id,
                gastado=f"{uso['gastado_usd']:.4f}",
                llamadas=uso["llamadas"]))
    else:
        r = presupuesto.resumen()
        print(t(args.lang, "budget_line", id=args.encargo_id,
                tope=f"{r['tope_usd']:.2f}",
                gastado=f"{r['gastado_usd']:.4f}",
                restante=f"{r['restante_usd']:.4f}",
                llamadas=r["llamadas"], entrada=r["tokens_entrada"],
                salida=r["tokens_salida"]))
    return 0


def _cmd_presupuesto_fijar(args: argparse.Namespace) -> int:
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        try:
            orquestador.fijar_presupuesto(args.encargo_id, args.tope)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        except ValueError as exc:
            print(t(args.lang, "model_error", error=exc), file=sys.stderr)
            return 1
    print(t(args.lang, "budget_set", id=args.encargo_id,
            tope=f"{args.tope:.2f}"))
    return 0


def _cargar_puntuacion(args, ruta, nombre=None):
    manifiesto = cargar_manifiesto(args.manifiesto)
    resultado = cargar_resultado(ruta, nombre=nombre,
                                 costo_usd=getattr(args, "costo", None),
                                 duracion_min=getattr(args, "duracion", None))
    return puntuar(resultado, manifiesto)


def _cmd_benchmark_puntuar(args: argparse.Namespace) -> int:
    try:
        puntuacion = _cargar_puntuacion(args, args.archivo, args.nombre)
    except FileNotFoundError as exc:
        print(t(args.lang, "file_not_found", archivo=exc.filename),
              file=sys.stderr)
        return 2
    except (ValueError, KeyError) as exc:
        print(t(args.lang, "benchmark_error", error=exc), file=sys.stderr)
        return 1
    print(tabla_puntuacion(puntuacion))
    return 0


def _cmd_benchmark_comparar(args: argparse.Namespace) -> int:
    nombres = ([n.strip() for n in args.nombres.split(",")]
               if args.nombres else [])
    try:
        manifiesto = cargar_manifiesto(args.manifiesto)
        puntuaciones = []
        for i, ruta in enumerate(args.archivos):
            nombre = nombres[i] if i < len(nombres) else None
            resultado = cargar_resultado(ruta, nombre=nombre)
            puntuaciones.append(puntuar(resultado, manifiesto))
    except FileNotFoundError as exc:
        print(t(args.lang, "file_not_found", archivo=exc.filename),
              file=sys.stderr)
        return 2
    except (ValueError, KeyError) as exc:
        print(t(args.lang, "benchmark_error", error=exc), file=sys.stderr)
        return 1
    print(comparar(puntuaciones))
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        ServidorMCP(estado, orquestador).servir()
    return 0


def _cmd_corrida_ejecutar(args: argparse.Namespace) -> int:
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        ejecutor = EjecutorSandbox(orquestador, contenedor=args.contenedor)
        try:
            resumen = Corrida(orquestador, ejecutor).ejecutar(
                args.encargo_id, simulacion=not args.ejecutar,
                ruta_informe=args.salida, ruta_json=args.json,
                iteraciones=args.iteraciones,
                max_acciones_total=args.max_acciones,
                distribuidor=args.distribuidor,
                concurrencia=args.concurrencia)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        except ValueError as exc:
            print(t(args.lang, "run_error", error=exc), file=sys.stderr)
            return 1
    if resumen.get("egress"):
        print(t(args.lang, "run_egress",
                contenedor=resumen["egress"]["contenedor"],
                reglas=resumen["egress"]["reglas"]))
    modo = t(args.lang, "run_mode_real" if args.ejecutar
             else "run_mode_simulation")
    print(t(args.lang, "run_done", modo=modo, id=args.encargo_id,
            hallazgos=resumen["hallazgos"],
            costo=f"{resumen['costo_usd']:.4f}",
            informe=resumen["informe"], json=resumen["json"])
          + (t(args.lang, "run_partial") if resumen["parcial"] else ""))
    return 0


def _cmd_plantillas_listar(args: argparse.Namespace) -> int:
    for plantilla in listar_plantillas():
        print(t(args.lang, "template_line", clave=plantilla.clave,
                severidad=plantilla.severidad, nombre=plantilla.nombre,
                clase=plantilla.clase, cwe=plantilla.cwe,
                indicador=plantilla.indicador))
    return 0


def _empresa_id_opt(estado: Estado, args: argparse.Namespace):
    val = getattr(args, "empresa", None)
    if not val:
        return None
    try:
        return int(val)
    except ValueError:
        return estado.empresa_por_nombre(val).id


def _cmd_programar_crear(args: argparse.Namespace) -> int:
    from .programacion import proxima_ejecucion
    estado, _ = _abrir_orquestador(args)
    with estado:
        try:
            enc = estado.obtener_encargo(args.encargo_id)
        except KeyError:
            print(t(args.lang, "engagement_not_found", id=args.encargo_id),
                  file=sys.stderr)
            return 1
        empresa_id = enc.empresa_id or 1
        proxima = proxima_ejecucion(args.cadencia, args.horas)
        try:
            prog = estado.crear_programacion(
                empresa_id, args.encargo_id, args.cadencia, args.horas,
                proxima, simulacion=args.simular)
        except ValueError as exc:
            print(t(args.lang, "schedule_error", error=exc), file=sys.stderr)
            return 1
    print(t(args.lang, "schedule_created", id=prog.id,
            encargo=prog.encargo_id, cadencia=prog.cadencia,
            proxima=prog.proxima))
    return 0


def _cmd_programar_listar(args: argparse.Namespace) -> int:
    estado, _ = _abrir_orquestador(args)
    with estado:
        empresa_id = _empresa_id_opt(estado, args)
        progs = estado.listar_programaciones(empresa_id)
    if not progs:
        print(t(args.lang, "schedule_empty"))
        return 0
    for p in progs:
        estado_txt = t(args.lang,
                       "schedule_active" if p.activa else "schedule_paused")
        print(t(args.lang, "schedule_line", id=p.id, encargo=p.encargo_id,
                cadencia=p.cadencia, proxima=p.proxima or "—",
                estado=estado_txt))
    return 0


def _cmd_programar_correr(args: argparse.Namespace) -> int:
    from .programacion import correr_vencidas
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        empresa_id = _empresa_id_opt(estado, args)

        def lanzar(prog) -> None:
            ejecutor = EjecutorSandbox(orquestador, contenedor=args.contenedor)
            Corrida(orquestador, ejecutor).ejecutar(
                prog.encargo_id,
                simulacion=bool(prog.simulacion) or not args.ejecutar)

        resultados = correr_vencidas(estado, lanzar, empresa_id, alertar=True)
    if not resultados:
        print(t(args.lang, "schedule_none_due"))
        return 0
    for r in resultados:
        estado_txt = t(args.lang,
                       "schedule_run_ok" if r["ok"] else "schedule_run_fail")
        print(t(args.lang, "schedule_ran", id=r["programacion_id"],
                encargo=r["encargo_id"], estado=estado_txt,
                alertas=r["alertas"], proxima=r["proxima"]))
    return 0


def _cmd_programar_eliminar(args: argparse.Namespace) -> int:
    estado, _ = _abrir_orquestador(args)
    with estado:
        estado.eliminar_programacion(args.programacion_id)
    print(t(args.lang, "schedule_deleted", id=args.programacion_id))
    return 0


def _cmd_alertas_listar(args: argparse.Namespace) -> int:
    estado, _ = _abrir_orquestador(args)
    with estado:
        empresa_id = _empresa_id_opt(estado, args)
        avisos = estado.listar_alertas(
            empresa_id, solo_no_leidas=args.no_leidas)
    if not avisos:
        print(t(args.lang, "alerts_empty"))
        return 0
    for a in avisos:
        marca = "•" if not a.leida else " "
        print(f"{marca} [{a.severidad}] #{a.id} {a.titulo}")
        if a.detalle:
            print(f"    {a.detalle}")
    return 0


def _cmd_web(args: argparse.Namespace) -> int:
    estado, orquestador = _abrir_orquestador(args)
    with estado:
        return servir_web(estado, orquestador, puerto=args.puerto,
                          contenedor=args.contenedor)


def _cmd_wifi_analizar(args: argparse.Namespace) -> int:
    try:
        with open(args.archivo, encoding="utf-8", errors="replace") as f:
            texto = f.read()
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.archivo),
              file=sys.stderr)
        return 2
    objetivo = {"valor": args.ssid, "bssid": args.bssid}
    resultado = EspecialistaWiFi().analizar(texto, [objetivo])
    print(t(args.lang, "wifi_summary",
            propios=len(resultado["aps_propios"]),
            ajenos=resultado["aps_ajenos_no_auditados"],
            clientes=len(resultado["clientes_asociados"]),
            hallazgos=len(resultado["hallazgos"])))
    for hallazgo in resultado["hallazgos"]:
        print(t(args.lang, "wifi_finding_line",
                severidad=hallazgo["severidad"],
                titulo=hallazgo["titulo"],
                evidencia=hallazgo["evidencia"]))
    return 0


def _cmd_agente_recolectar(args: argparse.Namespace) -> int:
    try:
        contrato = cargar_contrato(args.contrato)
        datos = recolectar_agente_local(
            contrato, lan=not args.sin_lan, wifi=not args.sin_wifi)
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.contrato),
              file=sys.stderr)
        return 2
    except (ContratoInvalido, ErrorAgenteLocal) as exc:
        print(t(args.lang, "agente_error", error=exc), file=sys.stderr)
        return 1
    Path(args.salida).write_text(
        json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
    print(t(args.lang, "agente_resumen", hosts=datos["resumen"]["hosts"],
            aps=datos["resumen"]["aps_propios"],
            hallazgos=datos["resumen"]["hallazgos"], ruta=args.salida))
    for hallazgo in datos["hallazgos"]:
        print(t(args.lang, "wifi_finding_line",
                severidad=hallazgo["severidad"],
                titulo=hallazgo["titulo"],
                evidencia=hallazgo["evidencia"]))
    return 0


def _cmd_agente_importar(args: argparse.Namespace) -> int:
    try:
        datos = json.loads(Path(args.archivo).read_text(encoding="utf-8"))
        contrato = cargar_contrato(args.contrato) if args.contrato else None
        datos = importar_agente_local(datos, contrato)
    except FileNotFoundError as exc:
        print(t(args.lang, "file_not_found", archivo=exc.filename),
              file=sys.stderr)
        return 2
    except (json.JSONDecodeError, ContratoInvalido,
            ErrorAgenteLocal) as exc:
        print(t(args.lang, "agente_error", error=exc), file=sys.stderr)
        return 1
    print(t(args.lang, "agente_resumen",
            hosts=len(datos.get("hosts", [])),
            aps=len(datos.get("aps_propios", [])),
            hallazgos=len(datos["hallazgos"]), ruta=args.archivo))
    if args.encargo_id is not None:
        with Estado(args.db) as estado:
            try:
                registro = registrar_agente_local(
                    estado, args.encargo_id, datos)
            except KeyError:
                print(t(args.lang, "engagement_not_found",
                        id=args.encargo_id), file=sys.stderr)
                return 1
        print(t(args.lang, "agente_registrado", id=args.encargo_id,
                hallazgos=registro["hallazgos_registrados"]))
    return 0


def _imprimir_host(args, resultado) -> int:
    print(t(args.lang, "host_summary", host=resultado["host"],
            servicios=len(resultado["servicios"]),
            hallazgos=len(resultado["hallazgos"])))
    for hallazgo in resultado["hallazgos"]:
        print(t(args.lang, "wifi_finding_line",
                severidad=hallazgo["severidad"],
                titulo=hallazgo["titulo"],
                evidencia=hallazgo["evidencia"]))
    return 0


def _cmd_host_analizar(args: argparse.Namespace) -> int:
    try:
        texto = Path(args.archivo).read_text(
            encoding="utf-8", errors="replace")
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.archivo),
              file=sys.stderr)
        return 2
    return _imprimir_host(args, analizar_nmap(texto, args.objetivo))


def _cmd_host_importar(args: argparse.Namespace) -> int:
    try:
        datos = json.loads(Path(args.archivo).read_text(
            encoding="utf-8"))
        resultado = importar_agente(datos)
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.archivo),
              file=sys.stderr)
        return 2
    except (json.JSONDecodeError, ValueError) as exc:
        print(t(args.lang, "host_error", error=exc), file=sys.stderr)
        return 1
    return _imprimir_host(args, resultado)


def _cmd_host_agente(args: argparse.Namespace) -> int:
    datos = recolectar_local()
    Path(args.salida).write_text(
        json.dumps(datos, ensure_ascii=False, indent=2),
        encoding="utf-8")
    print(t(args.lang, "host_written", ruta=args.salida))
    return _imprimir_host(args, importar_agente(datos))


def _cmd_aplicacion(args: argparse.Namespace, analizador) -> int:
    try:
        resultado = analizador(args.archivo)
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.archivo),
              file=sys.stderr)
        return 2
    except (ErrorAplicacion, OSError) as exc:
        print(t(args.lang, "app_error", error=exc), file=sys.stderr)
        return 1
    print(t(args.lang, "app_summary", tipo=resultado["tipo"],
            archivo=resultado["archivo"],
            formato=resultado.get("formato", "sin datos"),
            hallazgos=len(resultado["hallazgos"]),
            endpoints=len(resultado["endpoints"]),
            secretos=len(resultado["secretos_redactados"])))
    for hallazgo in resultado["hallazgos"]:
        print(t(args.lang, "wifi_finding_line",
                severidad=hallazgo["severidad"],
                titulo=hallazgo["titulo"],
                evidencia=hallazgo["evidencia"]))
    if args.json:
        Path(args.json).write_text(
            json.dumps(resultado, ensure_ascii=False, indent=2),
            encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.json))
    if args.informe:
        Path(args.informe).write_text(
            informe_markdown(resultado), encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.informe))
    return 0


def _cmd_movil(args: argparse.Namespace) -> int:
    return _cmd_aplicacion(args, analizar_movil)


def _cmd_escritorio(args: argparse.Namespace) -> int:
    return _cmd_aplicacion(args, analizar_escritorio)

def _cmd_red_plan(args: argparse.Namespace) -> int:
    try:
        contrato = cargar_contrato(args.contrato)
        plan = acciones_red_interna(contrato, max_hosts=args.max_hosts)
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.contrato),
              file=sys.stderr)
        return 2
    except (ContratoInvalido, ErrorRedAD) as exc:
        print(t(args.lang, "red_error", error=exc), file=sys.stderr)
        return 1
    print(t(args.lang, "red_plan_summary",
            hosts=len(plan["hosts"]), acciones=len(plan["acciones"]),
            truncado=t(args.lang, "red_truncated")
            if plan["truncado"] else ""))
    for argv in plan["acciones"]:
        print("  " + " ".join(argv))
    if args.json:
        Path(args.json).write_text(
            json.dumps(plan, ensure_ascii=False, indent=2),
            encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.json))
    return 0


def _cmd_red_analizar(args: argparse.Namespace) -> int:
    try:
        texto = Path(args.archivo).read_text(
            encoding="utf-8", errors="replace")
        resultado = analizar_importado(
            texto, formato=args.formato, host=args.objetivo,
            anonimo=args.anonimo,
            bind_simple_sin_tls=args.bind_simple)
    except FileNotFoundError:
        print(t(args.lang, "file_not_found", archivo=args.archivo),
              file=sys.stderr)
        return 2
    except ErrorRedAD as exc:
        print(t(args.lang, "red_error", error=exc), file=sys.stderr)
        return 1
    grafo = resultado.get("grafo", {})
    print(t(args.lang, "red_summary", fuente=resultado.get("fuente"),
            hallazgos=len(resultado.get("hallazgos", [])),
            nodos=len(grafo.get("nodos", [])),
            aristas=len(grafo.get("aristas", [])),
            rutas=len(resultado.get("rutas_da", []))))
    for ruta in resultado.get("rutas_da", [])[:10]:
        print(t(args.lang, "red_route_line", saltos=ruta["saltos"],
                texto=ruta["texto"]))
    for hallazgo in resultado.get("hallazgos", []):
        print(t(args.lang, "wifi_finding_line",
                severidad=hallazgo["severidad"],
                titulo=hallazgo["titulo"],
                evidencia=hallazgo["evidencia"]))
    if args.encargo_id is not None:
        with Estado(args.db) as estado:
            try:
                registro = registrar_resultado(
                    estado, args.encargo_id, resultado)
            except KeyError:
                print(t(args.lang, "engagement_not_found",
                        id=args.encargo_id), file=sys.stderr)
                return 1
        print(t(args.lang, "red_registered", id=args.encargo_id,
                hallazgos=registro["hallazgos_registrados"],
                nodos=registro["nodos_registrados"],
                aristas=registro["aristas_registradas"]))
    if args.json:
        Path(args.json).write_text(
            json.dumps(resultado, ensure_ascii=False, indent=2),
            encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.json))
    if args.informe:
        Path(args.informe).write_text(
            informe_red(resultado), encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.informe))
    return 0


def _cmd_post(args: argparse.Namespace) -> int:
    try:
        contrato = cargar_contrato(args.contrato)
        if args.subcomando in ("benchmark",):
            resultado = benchmark_sintetico(contrato)
            print(json.dumps(resultado, ensure_ascii=False, indent=2))
            return 0 if not resultado["faltantes"] else 1
        datos = json.loads(Path(args.archivo).read_text(
            encoding="utf-8", errors="replace"))
        if isinstance(datos, list):
            datos = {"hallazgos": datos}
        plan = plan_post_explotacion(contrato, datos)
    except FileNotFoundError as exc:
        print(t(args.lang, "file_not_found", archivo=exc.filename),
              file=sys.stderr)
        return 2
    except (ContratoInvalido, ErrorPostExplotacion, ValueError) as exc:
        print(t(args.lang, "post_error", error=exc), file=sys.stderr)
        return 1
    print(t(args.lang, "post_summary", cadenas=len(plan["cadenas"]),
            rutas=len(plan["rutas"]), hash=plan["evidencia_sha256"][:16]))
    for cadena in plan["cadenas"]:
        print(f"  [{cadena['severidad']}] {cadena['titulo']}")
    if args.encargo_id is not None:
        with Estado(args.db) as estado:
            try:
                registrar_plan(estado, args.encargo_id, plan)
            except KeyError:
                print(t(args.lang, "engagement_not_found",
                        id=args.encargo_id), file=sys.stderr)
                return 1
    if args.json:
        Path(args.json).write_text(json.dumps(
            plan, ensure_ascii=False, indent=2), encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.json))
    if args.informe:
        Path(args.informe).write_text(informe_post(plan),
                                      encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.informe))
    return 0


def _cmd_empresas(args: argparse.Namespace) -> int:
    lang = args.lang
    estado = Estado(args.db)
    try:
        with estado:
            if args.subcomando in ("listar", "list"):
                for empresa in estado.listar_empresas():
                    print(t(lang, "empresa_linea", id=empresa.id,
                            nombre=empresa.nombre,
                            archivada=(t(lang, "empresa_archivada")
                                       if empresa.archivada else ""),
                            encargos=len(estado.listar_encargos(
                                empresa.id))))
                return 0
            if args.subcomando in ("crear", "create"):
                empresa = estado.crear_empresa(args.nombre)
                print(t(lang, "empresa_creada", id=empresa.id,
                        nombre=empresa.nombre))
                return 0
            if args.subcomando in ("renombrar", "rename"):
                empresa = estado.renombrar_empresa(
                    args.empresa_id, args.nombre)
                print(t(lang, "empresa_renombrada", id=empresa.id,
                        nombre=empresa.nombre))
                return 0
            if args.subcomando in ("archivar", "archive"):
                empresa = estado.archivar_empresa(
                    args.empresa_id, not args.desarchivar)
                print(t(lang, "empresa_archivada_ok", id=empresa.id,
                        nombre=empresa.nombre,
                        archivada=empresa.archivada))
                return 0
            # reset seguro: confirmación + respaldo verificable primero
            if args.global_:
                if (args.confirmacion or "").strip() != "RESET":
                    raise ValueError("escribe RESET / type RESET")
                empresa_id, alcance = None, "global"
                ids = [e.id for e in estado.listar_encargos()]
            else:
                if args.empresa_id is None:
                    raise ValueError("indica empresa_id o --global")
                empresa = estado.obtener_empresa(args.empresa_id)
                if (args.confirmacion or "").strip() != empresa.nombre:
                    raise ValueError(
                        "escribe el nombre exacto / type the exact name")
                empresa_id, alcance = empresa.id, empresa.nombre
                ids = [e.id for e in
                       estado.listar_encargos(empresa_id)]
            directorio = (Path(args.respaldo) if args.respaldo else
                          Path(args.db).resolve().parent / "respaldos")
            respaldo = estado.crear_respaldo(directorio, empresa_id)
            ruta_ev = Path(args.evidencia)
            if ruta_ev.exists():
                copia = Path(respaldo["manifiesto"]).with_suffix(
                    ".evidencia.jsonl")
                shutil.copyfile(ruta_ev, copia)
                if hashlib.sha256(ruta_ev.read_bytes()).hexdigest() != \
                        hashlib.sha256(copia.read_bytes()).hexdigest():
                    raise OSError("copia de evidencia no verificable")
            resultado = (estado.reset_global() if empresa_id is None
                         else estado.reset_empresa(empresa_id))
            if ruta_ev.exists() and ids:
                filtrado = filtrar_encargos(ruta_ev, set(ids))
                estado.actualizar_hashes_evidencia(
                    filtrado["mapa_hashes"])
            print(t(lang, "empresa_reset_ok", alcance=alcance,
                    encargos=resultado["encargos_borrados"],
                    respaldo=respaldo["directorio"]))
            return 0
    except (KeyError, ValueError, OSError) as exc:
        print(t(lang, "empresa_error", error=exc), file=sys.stderr)
        return 1


def _cmd_diagnostico(args: argparse.Namespace) -> int:
    resultado = ejecutar_diagnostico(
        rapido=args.rapido, db_existente=args.db,
        evidencia_existente=args.evidencia)
    for comprobacion in resultado["comprobaciones"]:
        marca = "OK  " if comprobacion["ok"] else "FALLO"
        print(f"[{marca}] {comprobacion['nombre']} "
              f"({comprobacion['ms']:.1f} ms)")
        if comprobacion["detalle"]:
            print(f"       {comprobacion['detalle']}")
    clave = "diagnostico_ok" if resultado["ok"] else "diagnostico_fallo"
    print(t(args.lang, clave,
            cantidad=len(resultado["comprobaciones"]),
            version=resultado["version"]))
    if args.json:
        Path(args.json).write_text(
            json.dumps(resultado, ensure_ascii=False, indent=2),
            encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.json))
    if args.informe:
        Path(args.informe).write_text(
            informe_diagnostico(resultado), encoding="utf-8")
        print(t(args.lang, "app_written", ruta=args.informe))
    return 0 if resultado["ok"] else 1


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

    p_sandbox = sub.add_parser(
        "sandbox", parents=[language_parent], help=t(lang, "sandbox_help"))
    p_sandbox.add_argument("accion", choices=sorted(_SANDBOX_COMANDOS),
                           help=t(lang, "sandbox_action_help"))
    p_sandbox.add_argument("--ejecutar", "--execute", action="store_true",
                           dest="ejecutar", help=t(lang, "execute_help"))
    p_sandbox.set_defaults(func=_cmd_sandbox)

    p_egress = sub.add_parser(
        "egress", parents=[language_parent], help=t(lang, "egress_help"))
    p_egress.add_argument("archivo", help=t(lang, "contract_file_help"))
    p_egress.add_argument("--aplicar", "--apply", dest="aplicar",
                          action="store_true",
                          help=t(lang, "egress_apply_help"))
    p_egress.add_argument("--contenedor", "--container",
                          dest="contenedor",
                          default="optimus-sandbox")
    p_egress.add_argument("--formato", "--format", dest="formato",
                          choices=["iptables", "nftables"], default="iptables",
                          help=t(lang, "egress_format_help"))
    p_egress.set_defaults(func=_cmd_egress)

    def _opciones_estado(p: argparse.ArgumentParser) -> None:
        p.add_argument("--db", default="estado.db",
                       help=t(lang, "db_help"))
        p.add_argument("--evidencia", "--evidence", dest="evidencia",
                       default="evidencia.jsonl",
                       help=t(lang, "evidence_file_help"))

    p_encargo = sub.add_parser(
        "encargo", aliases=["engagement"], parents=[language_parent],
        help=t(lang, "engagement_help"))
    sub_encargo = p_encargo.add_subparsers(dest="subcomando", required=True)
    p_crear = sub_encargo.add_parser(
        "crear", aliases=["create"], parents=[language_parent],
        help=t(lang, "engagement_create_help"))
    p_crear.add_argument("archivo", help=t(lang, "contract_file_help"))
    p_crear.add_argument("--empresa", "--company", dest="empresa",
                         help=t(lang, "empresa_opcion_help"))
    _opciones_estado(p_crear)
    p_crear.set_defaults(func=_cmd_encargo_crear)
    p_estado = sub_encargo.add_parser(
        "estado", aliases=["status"], parents=[language_parent],
        help=t(lang, "engagement_status_help"))
    p_estado.add_argument("encargo_id", type=int,
                          help=t(lang, "engagement_id_help"))
    _opciones_estado(p_estado)
    p_estado.set_defaults(func=_cmd_encargo_estado)
    p_plan = sub_encargo.add_parser(
        "plan", parents=[language_parent],
        help=t(lang, "engagement_plan_help"))
    p_plan.add_argument("encargo_id", type=int,
                        help=t(lang, "engagement_id_help"))
    _opciones_estado(p_plan)
    p_plan.set_defaults(func=_cmd_encargo_plan)

    p_tarea = sub.add_parser(
        "tarea", aliases=["task"], parents=[language_parent],
        help=t(lang, "task_help"))
    sub_tarea = p_tarea.add_subparsers(dest="subcomando", required=True)
    p_tarea_listar = sub_tarea.add_parser(
        "listar", aliases=["list"], parents=[language_parent],
        help=t(lang, "task_list_help"))
    p_tarea_listar.add_argument("encargo_id", type=int,
                                help=t(lang, "engagement_id_help"))
    _opciones_estado(p_tarea_listar)
    p_tarea_listar.set_defaults(func=_cmd_tarea_listar)

    p_hallazgo = sub.add_parser(
        "hallazgo", aliases=["finding"], parents=[language_parent],
        help=t(lang, "finding_help"))
    sub_hallazgo = p_hallazgo.add_subparsers(dest="subcomando", required=True)
    p_hallazgo_listar = sub_hallazgo.add_parser(
        "listar", aliases=["list"], parents=[language_parent],
        help=t(lang, "finding_list_help"))
    p_hallazgo_listar.add_argument("encargo_id", type=int,
                                   help=t(lang, "engagement_id_help"))
    _opciones_estado(p_hallazgo_listar)
    p_hallazgo_listar.set_defaults(func=_cmd_hallazgo_listar)

    p_informe = sub.add_parser(
        "informe", aliases=["report"], parents=[language_parent],
        help=t(lang, "report_help"))
    sub_informe = p_informe.add_subparsers(dest="subcomando", required=True)
    p_informe_generar = sub_informe.add_parser(
        "generar", aliases=["generate"], parents=[language_parent],
        help=t(lang, "report_generate_help"))
    p_informe_generar.add_argument("encargo_id", type=int,
                                   help=t(lang, "engagement_id_help"))
    p_informe_generar.add_argument(
        "--salida", "--output", dest="salida", default="informe.md",
        help=t(lang, "report_output_help"))
    p_informe_generar.add_argument(
        "--formato", "--format", dest="formato",
        choices=("auto", "md", "html"), default="auto",
        help=t(lang, "report_format_help"))
    _opciones_estado(p_informe_generar)
    p_informe_generar.set_defaults(func=_cmd_informe_generar)

    p_sarif = sub.add_parser(
        "sarif", parents=[language_parent], help=t(lang, "sarif_help"))
    p_sarif.add_argument("encargo_id", type=int,
                         help=t(lang, "engagement_id_help"))
    p_sarif.add_argument(
        "--salida", "--output", dest="salida", default="-",
        help=t(lang, "sarif_output_help"))
    _opciones_estado(p_sarif)
    p_sarif.set_defaults(func=_cmd_sarif)

    p_comparar = sub.add_parser(
        "comparar", aliases=["compare"], parents=[language_parent],
        help=t(lang, "compare_help"))
    p_comparar.add_argument("encargo_id", type=int,
                            help=t(lang, "engagement_id_help"))
    p_comparar.add_argument("--a", dest="corrida_a", type=int, default=None,
                            help=t(lang, "compare_a_help"))
    p_comparar.add_argument("--b", dest="corrida_b", type=int, default=None,
                            help=t(lang, "compare_b_help"))
    _opciones_estado(p_comparar)
    p_comparar.set_defaults(func=_cmd_comparar)

    p_cumpl = sub.add_parser(
        "cumplimiento", aliases=["compliance"], parents=[language_parent],
        help=t(lang, "compliance_help"))
    p_cumpl.add_argument("encargo_id", type=int,
                         help=t(lang, "engagement_id_help"))
    p_cumpl.add_argument(
        "--marco", "--framework", dest="marco", default=None,
        choices=["soc2", "iso27001", "pci", "hipaa"],
        help=t(lang, "compliance_framework_help"))
    _opciones_estado(p_cumpl)
    p_cumpl.set_defaults(func=_cmd_cumplimiento)

    p_cve = sub.add_parser(
        "cve", aliases=["cve-kev"], parents=[language_parent],
        help=t(lang, "cve_help"))
    p_cve.add_argument("encargo_id", type=int,
                       help=t(lang, "engagement_id_help"))
    p_cve.add_argument("--solo-kev", "--kev-only", dest="solo_kev",
                       action="store_true", help=t(lang, "cve_kev_only_help"))
    _opciones_estado(p_cve)
    p_cve.set_defaults(func=_cmd_cve)

    p_poc = sub.add_parser(
        "poc", parents=[language_parent], help=t(lang, "poc_help"))
    p_poc.add_argument("encargo_id", type=int,
                       help=t(lang, "engagement_id_help"))
    p_poc.add_argument("--hallazgo", type=int, default=None,
                       help=t(lang, "poc_finding_help"))
    p_poc.add_argument(
        "--salida", "--output", dest="salida", default="-",
        help=t(lang, "poc_output_help"))
    _opciones_estado(p_poc)
    p_poc.set_defaults(func=_cmd_poc)

    p_grafo = sub.add_parser(
        "grafo", aliases=["graph"], parents=[language_parent],
        help=t(lang, "graph_help"))
    sub_grafo = p_grafo.add_subparsers(dest="subcomando", required=True)
    p_grafo_ver = sub_grafo.add_parser(
        "ver", aliases=["show"], parents=[language_parent],
        help=t(lang, "graph_show_help"))
    p_grafo_ver.add_argument("encargo_id", type=int,
                             help=t(lang, "engagement_id_help"))
    _opciones_estado(p_grafo_ver)
    p_grafo_ver.set_defaults(func=_cmd_grafo_ver)
    p_grafo_exportar = sub_grafo.add_parser(
        "exportar", aliases=["export"], parents=[language_parent],
        help=t(lang, "graph_export_help"))
    p_grafo_exportar.add_argument("encargo_id", type=int,
                                  help=t(lang, "engagement_id_help"))
    p_grafo_exportar.add_argument(
        "--salida", "--output", dest="salida", default="grafo.json",
        help=t(lang, "graph_output_help"))
    _opciones_estado(p_grafo_exportar)
    p_grafo_exportar.set_defaults(func=_cmd_grafo_exportar)

    p_modelo = sub.add_parser(
        "modelo", aliases=["model"], parents=[language_parent],
        help=t(lang, "model_help"))
    sub_modelo = p_modelo.add_subparsers(dest="subcomando", required=True)
    p_modelo_listar = sub_modelo.add_parser(
        "listar", aliases=["list"], parents=[language_parent],
        help=t(lang, "model_list_help"))
    p_modelo_listar.set_defaults(func=_cmd_modelo_listar)
    p_modelo_probar = sub_modelo.add_parser(
        "probar", aliases=["test"], parents=[language_parent],
        help=t(lang, "model_test_help"))
    p_modelo_probar.add_argument("nivel", choices=sorted(PERFILES),
                                 help=t(lang, "model_level_help"))
    p_modelo_probar.set_defaults(func=_cmd_modelo_probar)

    p_presupuesto = sub.add_parser(
        "presupuesto", aliases=["budget"], parents=[language_parent],
        help=t(lang, "budget_help"))
    sub_presupuesto = p_presupuesto.add_subparsers(
        dest="subcomando", required=True)
    p_presupuesto_ver = sub_presupuesto.add_parser(
        "ver", aliases=["show"], parents=[language_parent],
        help=t(lang, "budget_show_help"))
    p_presupuesto_ver.add_argument("encargo_id", type=int,
                                   help=t(lang, "engagement_id_help"))
    _opciones_estado(p_presupuesto_ver)
    p_presupuesto_ver.set_defaults(func=_cmd_presupuesto_ver)
    p_presupuesto_fijar = sub_presupuesto.add_parser(
        "fijar", aliases=["set"], parents=[language_parent],
        help=t(lang, "budget_set_help"))
    p_presupuesto_fijar.add_argument("encargo_id", type=int,
                                     help=t(lang, "engagement_id_help"))
    p_presupuesto_fijar.add_argument("tope", type=float,
                                     help=t(lang, "budget_amount_help"))
    _opciones_estado(p_presupuesto_fijar)
    p_presupuesto_fijar.set_defaults(func=_cmd_presupuesto_fijar)

    p_benchmark = sub.add_parser(
        "benchmark", parents=[language_parent],
        help=t(lang, "benchmark_help"))
    sub_benchmark = p_benchmark.add_subparsers(
        dest="subcomando", required=True)
    p_bench_puntuar = sub_benchmark.add_parser(
        "puntuar", aliases=["score"], parents=[language_parent],
        help=t(lang, "benchmark_score_help"))
    p_bench_puntuar.add_argument("archivo",
                                 help=t(lang, "benchmark_file_help"))
    p_bench_puntuar.add_argument(
        "--manifiesto", "--manifest", dest="manifiesto",
        default=MANIFIESTO_DEFECTO, help=t(lang, "benchmark_manifest_help"))
    p_bench_puntuar.add_argument("--nombre", "--name", dest="nombre",
                                 help=t(lang, "benchmark_name_help"))
    p_bench_puntuar.add_argument("--costo", "--cost", dest="costo",
                                 type=float, help=t(lang, "benchmark_cost_help"))
    p_bench_puntuar.add_argument(
        "--duracion", "--duration", dest="duracion", type=float,
        help=t(lang, "benchmark_duration_help"))
    p_bench_puntuar.set_defaults(func=_cmd_benchmark_puntuar)
    p_bench_comparar = sub_benchmark.add_parser(
        "comparar", aliases=["compare"], parents=[language_parent],
        help=t(lang, "benchmark_compare_help"))
    p_bench_comparar.add_argument("archivos", nargs="+",
                                  help=t(lang, "benchmark_files_help"))
    p_bench_comparar.add_argument(
        "--manifiesto", "--manifest", dest="manifiesto",
        default=MANIFIESTO_DEFECTO, help=t(lang, "benchmark_manifest_help"))
    p_bench_comparar.add_argument(
        "--nombres", "--names", dest="nombres",
        help=t(lang, "benchmark_names_help"))
    p_bench_comparar.set_defaults(func=_cmd_benchmark_comparar)


    p_mcp = sub.add_parser(
        "mcp", parents=[language_parent], help=t(lang, "mcp_help"))
    _opciones_estado(p_mcp)
    p_mcp.set_defaults(func=_cmd_mcp)

    p_corrida = sub.add_parser(
        "corrida", aliases=["run"], parents=[language_parent],
        help=t(lang, "run_help"))
    sub_corrida = p_corrida.add_subparsers(
        dest="subcomando", required=True)
    p_corrida_ejecutar = sub_corrida.add_parser(
        "ejecutar", aliases=["execute"], parents=[language_parent],
        help=t(lang, "run_execute_help"))
    p_corrida_ejecutar.add_argument("encargo_id", type=int,
                                    help=t(lang, "engagement_id_help"))
    modo = p_corrida_ejecutar.add_mutually_exclusive_group()
    modo.add_argument("--simulacion", "--simulation", dest="simulacion",
                      action="store_true",
                      help=t(lang, "run_simulation_help"))
    modo.add_argument("--ejecutar", "--execute", dest="ejecutar",
                      action="store_true", help=t(lang, "run_real_help"))
    p_corrida_ejecutar.add_argument(
        "--contenedor", "--container", dest="contenedor",
        default=CONTENEDOR_DEFECTO, help=t(lang, "run_container_help"))
    p_corrida_ejecutar.add_argument(
        "--salida", "--output", dest="salida", default="informe.md",
        help=t(lang, "report_output_help"))
    p_corrida_ejecutar.add_argument(
        "--json", dest="json", default="optimus-resultado.json",
        help=t(lang, "run_json_help"))
    p_corrida_ejecutar.add_argument(
        "--iteraciones", "--iterations", dest="iteraciones",
        type=int, default=3, help=t(lang, "run_iterations_help"))
    p_corrida_ejecutar.add_argument(
        "--max-acciones", "--max-actions", dest="max_acciones",
        type=int, default=120, help=t(lang, "run_max_actions_help"))
    p_corrida_ejecutar.add_argument(
        "--distribuidor", "--dispatcher", dest="distribuidor",
        action="store_true", help=t(lang, "run_dispatcher_help"))
    p_corrida_ejecutar.add_argument(
        "--concurrencia", "--concurrency", dest="concurrencia",
        type=int, default=3, help=t(lang, "run_concurrency_help"))
    _opciones_estado(p_corrida_ejecutar)
    p_corrida_ejecutar.set_defaults(func=_cmd_corrida_ejecutar)

    # W25: pentest continuo (programaciones) y alertas.
    p_programar = sub.add_parser(
        "programar", aliases=["schedule"], parents=[language_parent],
        help=t(lang, "schedule_help"))
    sub_programar = p_programar.add_subparsers(
        dest="subcomando", required=True)

    p_prog_crear = sub_programar.add_parser(
        "crear", aliases=["create"], parents=[language_parent],
        help=t(lang, "schedule_create_help"))
    p_prog_crear.add_argument("encargo_id", type=int,
                              help=t(lang, "engagement_id_help"))
    p_prog_crear.add_argument(
        "--cadencia", "--cadence", dest="cadencia", default="diaria",
        choices=["diaria", "semanal", "horas"],
        help=t(lang, "schedule_cadence_help"))
    p_prog_crear.add_argument(
        "--horas", "--hours", dest="horas", type=int, default=24,
        help=t(lang, "schedule_hours_help"))
    p_prog_crear.add_argument(
        "--simular", "--simulate", dest="simular", action="store_true",
        help=t(lang, "schedule_simulate_help"))
    _opciones_estado(p_prog_crear)
    p_prog_crear.set_defaults(func=_cmd_programar_crear)

    p_prog_listar = sub_programar.add_parser(
        "listar", aliases=["list"], parents=[language_parent],
        help=t(lang, "schedule_list_help"))
    p_prog_listar.add_argument("--empresa", "--company", dest="empresa",
                               default=None, help=t(lang, "company_opt_help"))
    _opciones_estado(p_prog_listar)
    p_prog_listar.set_defaults(func=_cmd_programar_listar)

    p_prog_correr = sub_programar.add_parser(
        "correr", aliases=["run"], parents=[language_parent],
        help=t(lang, "schedule_run_help"))
    p_prog_correr.add_argument("--empresa", "--company", dest="empresa",
                               default=None, help=t(lang, "company_opt_help"))
    p_prog_correr.add_argument(
        "--ejecutar", "--execute", dest="ejecutar", action="store_true",
        help=t(lang, "schedule_execute_help"))
    p_prog_correr.add_argument(
        "--contenedor", "--container", dest="contenedor",
        default=CONTENEDOR_DEFECTO, help=t(lang, "run_container_help"))
    _opciones_estado(p_prog_correr)
    p_prog_correr.set_defaults(func=_cmd_programar_correr)

    p_prog_eliminar = sub_programar.add_parser(
        "eliminar", aliases=["delete"], parents=[language_parent],
        help=t(lang, "schedule_delete_help"))
    p_prog_eliminar.add_argument("programacion_id", type=int,
                                 help=t(lang, "schedule_id_help"))
    _opciones_estado(p_prog_eliminar)
    p_prog_eliminar.set_defaults(func=_cmd_programar_eliminar)

    p_alertas = sub.add_parser(
        "alertas", aliases=["alerts"], parents=[language_parent],
        help=t(lang, "alerts_help"))
    sub_alertas = p_alertas.add_subparsers(dest="subcomando", required=True)
    p_alertas_listar = sub_alertas.add_parser(
        "listar", aliases=["list"], parents=[language_parent],
        help=t(lang, "alerts_list_help"))
    p_alertas_listar.add_argument(
        "--empresa", "--company", dest="empresa", default=None,
        help=t(lang, "company_opt_help"))
    p_alertas_listar.add_argument(
        "--no-leidas", "--unread", dest="no_leidas", action="store_true",
        help=t(lang, "alerts_unread_help"))
    _opciones_estado(p_alertas_listar)
    p_alertas_listar.set_defaults(func=_cmd_alertas_listar)

    p_plantillas = sub.add_parser(
        "plantillas", aliases=["templates"], parents=[language_parent],
        help=t(lang, "templates_help"))
    sub_plantillas = p_plantillas.add_subparsers(
        dest="subcomando", required=True)
    p_plantillas_listar = sub_plantillas.add_parser(
        "listar", aliases=["list"], parents=[language_parent],
        help=t(lang, "templates_list_help"))
    p_plantillas_listar.set_defaults(func=_cmd_plantillas_listar)

    p_web = sub.add_parser(
        "web", parents=[language_parent], help=t(lang, "web_help"))
    p_web.add_argument("--puerto", "--port", dest="puerto", type=int,
                       default=PUERTO_DEFECTO, help=t(lang, "web_port_help"))
    p_web.add_argument("--contenedor", "--container", dest="contenedor",
                       default=CONTENEDOR_DEFECTO,
                       help=t(lang, "run_container_help"))
    _opciones_estado(p_web)
    p_web.set_defaults(func=_cmd_web)

    p_wifi = sub.add_parser(
        "wifi", parents=[language_parent], help=t(lang, "wifi_help"))
    sub_wifi = p_wifi.add_subparsers(dest="subcomando", required=True)
    p_wifi_analizar = sub_wifi.add_parser(
        "analizar-csv", aliases=["analyze-csv"], parents=[language_parent],
        help=t(lang, "wifi_analyze_help"))
    p_wifi_analizar.add_argument("archivo", help=t(lang, "wifi_csv_help"))
    p_wifi_analizar.add_argument("--ssid", required=True,
                                 help=t(lang, "wifi_ssid_help"))
    p_wifi_analizar.add_argument("--bssid", help=t(lang, "wifi_bssid_help"))
    p_wifi_analizar.set_defaults(func=_cmd_wifi_analizar)

    p_agente = sub.add_parser(
        "agente", aliases=["agent"], parents=[language_parent],
        help=t(lang, "agente_help"))
    sub_agente = p_agente.add_subparsers(dest="subcomando", required=True)
    p_agente_rec = sub_agente.add_parser(
        "recolectar", aliases=["collect"], parents=[language_parent],
        help=t(lang, "agente_recolectar_help"))
    p_agente_rec.add_argument("contrato",
                              help=t(lang, "agente_contrato_help"))
    p_agente_rec.add_argument(
        "--salida", "--output", dest="salida",
        default="optimus-agente-local.json",
        help=t(lang, "agente_salida_help"))
    p_agente_rec.add_argument("--sin-lan", dest="sin_lan",
                              action="store_true",
                              help=t(lang, "agente_sin_lan_help"))
    p_agente_rec.add_argument("--sin-wifi", dest="sin_wifi",
                              action="store_true",
                              help=t(lang, "agente_sin_wifi_help"))
    p_agente_rec.set_defaults(func=_cmd_agente_recolectar)
    p_agente_imp = sub_agente.add_parser(
        "importar", aliases=["import"], parents=[language_parent],
        help=t(lang, "agente_importar_help"))
    p_agente_imp.add_argument("archivo", help=t(lang, "agente_archivo_help"))
    p_agente_imp.add_argument("--contrato", "--contract", dest="contrato",
                              help=t(lang, "agente_contrato_help"))
    p_agente_imp.add_argument("--encargo", "--engagement",
                              dest="encargo_id", type=int,
                              help=t(lang, "agente_encargo_help"))
    _opciones_estado(p_agente_imp)
    p_agente_imp.set_defaults(func=_cmd_agente_importar)

    p_host = sub.add_parser(
        "host", parents=[language_parent], help=t(lang, "host_help"))
    sub_host = p_host.add_subparsers(dest="subcomando", required=True)
    p_host_analizar = sub_host.add_parser(
        "analizar", aliases=["analyze"], parents=[language_parent],
        help=t(lang, "host_analyze_help"))
    p_host_analizar.add_argument("archivo",
                                 help=t(lang, "host_file_help"))
    p_host_analizar.add_argument("--objetivo", "--target",
                                 dest="objetivo", required=True,
                                 help=t(lang, "host_target_help"))
    p_host_analizar.set_defaults(func=_cmd_host_analizar)
    p_host_importar = sub_host.add_parser(
        "importar", aliases=["import"], parents=[language_parent],
        help=t(lang, "host_import_help"))
    p_host_importar.add_argument("archivo",
                                 help=t(lang, "host_file_help"))
    p_host_importar.set_defaults(func=_cmd_host_importar)
    p_host_agente = sub_host.add_parser(
        "agente-local", aliases=["local-agent"],
        parents=[language_parent], help=t(lang, "host_agent_help"))
    p_host_agente.add_argument(
        "--salida", "--output", dest="salida",
        default="optimus-host.json", help=t(lang, "host_output_help"))
    p_host_agente.set_defaults(func=_cmd_host_agente)

    for nombre, alias, ayuda, subayuda, funcion in (
            ("movil", "mobile", "mobile_help", "mobile_analyze_help",
             _cmd_movil),
            ("escritorio", "desktop", "desktop_help",
             "desktop_analyze_help", _cmd_escritorio)):
        p_app = sub.add_parser(nombre, aliases=[alias],
                               parents=[language_parent],
                               help=t(lang, ayuda))
        sub_app = p_app.add_subparsers(dest="subcomando", required=True)
        p_analizar = sub_app.add_parser(
            "analizar", aliases=["analyze"], parents=[language_parent],
            help=t(lang, subayuda))
        p_analizar.add_argument("archivo", help=t(lang, "app_file_help"))
        p_analizar.add_argument("--json", dest="json",
                                help=t(lang, "app_json_help"))
        p_analizar.add_argument("--informe", "--report", dest="informe",
                                help=t(lang, "app_report_help"))
        p_analizar.set_defaults(func=funcion)

    p_red = sub.add_parser(
        "red", aliases=["network", "ad"], parents=[language_parent],
        help=t(lang, "red_help"))
    sub_red = p_red.add_subparsers(dest="subcomando", required=True)
    p_red_plan = sub_red.add_parser(
        "plan", parents=[language_parent],
        help=t(lang, "red_plan_help"))
    p_red_plan.add_argument("contrato",
                            help=t(lang, "red_contract_help"))
    p_red_plan.add_argument("--max-hosts", dest="max_hosts", type=int,
                            default=256,
                            help=t(lang, "red_max_hosts_help"))
    p_red_plan.add_argument("--json", dest="json",
                            help=t(lang, "app_json_help"))
    p_red_plan.set_defaults(func=_cmd_red_plan)
    p_red_analizar = sub_red.add_parser(
        "analizar", aliases=["analyze", "importar", "import"],
        parents=[language_parent], help=t(lang, "red_analyze_help"))
    p_red_analizar.add_argument("archivo",
                                help=t(lang, "red_file_help"))
    p_red_analizar.add_argument(
        "--formato", "--format", dest="formato", default="auto",
        choices=("auto", "bloodhound", "ldap", "nmap"),
        help=t(lang, "red_format_help"))
    p_red_analizar.add_argument("--objetivo", "--target",
                                dest="objetivo",
                                help=t(lang, "red_target_help"))
    p_red_analizar.add_argument("--anonimo", "--anonymous",
                                dest="anonimo", action="store_true",
                                help=t(lang, "red_anonymous_help"))
    p_red_analizar.add_argument(
        "--bind-simple-sin-tls", "--simple-bind-no-tls",
        dest="bind_simple", action="store_true",
        help=t(lang, "red_simple_bind_help"))
    p_red_analizar.add_argument("--encargo", "--engagement",
                                dest="encargo_id", type=int,
                                help=t(lang, "red_engagement_help"))
    _opciones_estado(p_red_analizar)
    p_red_analizar.add_argument("--json", dest="json",
                                help=t(lang, "app_json_help"))
    p_red_analizar.add_argument("--informe", "--report",
                                dest="informe",
                                help=t(lang, "app_report_help"))
    p_red_analizar.set_defaults(func=_cmd_red_analizar)

    p_post = sub.add_parser(
        "post-explotacion", aliases=["post-exploitation", "postexplotacion"],
        parents=[language_parent], help=t(lang, "post_help"))
    sub_post = p_post.add_subparsers(dest="subcomando", required=True)
    p_post_plan = sub_post.add_parser(
        "plan", parents=[language_parent], help=t(lang, "post_plan_help"))
    p_post_plan.add_argument("contrato", help=t(lang, "red_contract_help"))
    p_post_plan.add_argument("archivo", help=t(lang, "red_file_help"))
    p_post_plan.add_argument("--encargo", "--engagement",
                             dest="encargo_id", type=int,
                             help=t(lang, "red_engagement_help"))
    _opciones_estado(p_post_plan)
    p_post_plan.add_argument("--json", dest="json",
                             help=t(lang, "app_json_help"))
    p_post_plan.add_argument("--informe", "--report", dest="informe",
                             help=t(lang, "app_report_help"))
    p_post_plan.set_defaults(func=_cmd_post)
    p_post_bench = sub_post.add_parser(
        "benchmark", parents=[language_parent],
        help=t(lang, "post_bench_help"))
    p_post_bench.add_argument("contrato", help=t(lang, "red_contract_help"))
    p_post_bench.set_defaults(func=_cmd_post, archivo=None,
                              encargo_id=None, json=None, informe=None)

    p_empresas = sub.add_parser(
        "empresas", aliases=["companies"], parents=[language_parent],
        help=t(lang, "empresas_help"))
    sub_empresas = p_empresas.add_subparsers(dest="subcomando",
                                            required=True)
    for nombre, alias, ayuda in (
            ("listar", "list", "empresas_listar_help"),
            ("crear", "create", "empresas_crear_help"),
            ("renombrar", "rename", "empresas_renombrar_help"),
            ("archivar", "archive", "empresas_archivar_help"),
            ("reset", "reset", "empresas_reset_help")):
        p_emp = sub_empresas.add_parser(
            nombre, aliases=[alias] if alias != nombre else [],
            parents=[language_parent], help=t(lang, ayuda))
        if nombre in ("crear", "renombrar"):
            if nombre == "renombrar":
                p_emp.add_argument("empresa_id", type=int,
                                   help=t(lang, "empresa_id_help"))
            p_emp.add_argument("nombre",
                               help=t(lang, "empresa_nombre_help"))
        if nombre == "archivar":
            p_emp.add_argument("empresa_id", type=int,
                               help=t(lang, "empresa_id_help"))
            p_emp.add_argument("--desarchivar", "--unarchive",
                               dest="desarchivar", action="store_true",
                               help=t(lang, "empresa_desarchivar_help"))
        if nombre == "reset":
            p_emp.add_argument("empresa_id", type=int, nargs="?",
                               help=t(lang, "empresa_id_help"))
            p_emp.add_argument("--global", dest="global_",
                               action="store_true",
                               help=t(lang, "empresa_global_help"))
            p_emp.add_argument("--confirmacion", "--confirmation",
                               dest="confirmacion", required=True,
                               help=t(lang,
                                      "empresa_confirmacion_help"))
            p_emp.add_argument("--respaldo", "--backup", dest="respaldo",
                               help=t(lang, "empresa_respaldo_help"))
        _opciones_estado(p_emp)
        p_emp.set_defaults(func=_cmd_empresas)

    p_diagnostico = sub.add_parser(
        "diagnostico", aliases=["diagnostic"],
        parents=[language_parent], help=t(lang, "diagnostico_help"))
    p_diagnostico.add_argument(
        "--rapido", "--quick", dest="rapido", action="store_true",
        help=t(lang, "diagnostico_rapido_help"))
    p_diagnostico.add_argument(
        "--json", dest="json", help=t(lang, "diagnostico_json_help"))
    p_diagnostico.add_argument(
        "--informe", "--report", dest="informe",
        help=t(lang, "diagnostico_informe_help"))
    p_diagnostico.add_argument(
        "--db", dest="db", default=None,
        help=t(lang, "diagnostico_db_help"))
    p_diagnostico.add_argument(
        "--evidencia", "--evidence", dest="evidencia", default=None,
        help=t(lang, "diagnostico_evidencia_help"))
    p_diagnostico.set_defaults(func=_cmd_diagnostico)

    args = parser.parse_args(argv)
    # --lang may appear before or after the subcommand; environment and the
    # Spanish default are handled by resolve_language().
    args.lang = resolve_language(getattr(args, "lang", None))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
