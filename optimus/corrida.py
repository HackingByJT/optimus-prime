"""Corrida completa del encargo (Fases 5, 6, 6.1 y 6.2).

plan → acciones propuestas por el modelo → puerta → ejecución en el
sandbox → hallazgos → informe + JSON propio para el benchmark.

Modo simulación (defecto seguro): no llama al modelo ni toca el
sandbox; propone las acciones base de cada tarea, las pasa por la
puerta y genera informe/JSON honestos (sin hallazgos inventados).
Modo ejecutar (explícito): el modelo propone argv de la lista blanca,
cada uno pasa por la puerta y se ejecuta dentro del contenedor; un
segundo paso del modelo analiza las salidas y propone hallazgos, que
también pasan por la puerta antes de registrarse. El tope duro de
gasto corta la corrida sin gastar de más.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from .ataque import clave_canonica_hallazgo, forma_de_ataque
from .cadena import (accion_captcha, accion_crear_resena_lab,
                     accion_listar_resenas_lab, accion_login,
                     accion_registro, accion_whoami,
                     acciones_autenticadas, acciones_autorizacion,
                     acciones_nosql_operador, acciones_sin_sesion,
                     extraer_captcha, extraer_id_resena_lab,
                     extraer_id_usuario, extraer_token)
from .especialistas import _base_url
from .evidencia import redactar, redactar_argv
from .defensa import paquete_defensa
from .detectores import detectar_lote, diagnostico_sondas
from .descubrimiento_web import (extraer_superficie,
    hallazgos_superficie, normalizar, sondas_superficie)
from .grafo import sincronizar_grafo
from .distribuidor import Distribuidor, Trabajo, acciones_seguimiento
from .egress import EgressError, aplicar_egress_sandbox
from .placeholders import (mensaje_placeholders,
                           placeholders_sin_confirmar)
from .ejecutor_sandbox import (EjecutorSandbox, TIMEOUT_NAVEGADOR,
                               _proceso_docker)
from .especialistas import (ESPECIALISTAS_API, ESPECIALISTAS_OWASP,
                            Reporte, Web, acciones_recon_base)
from .modelos import PresupuestoAgotado
from .navegador import (argv_navegador, hallazgos_navegador,
                        parsear_resultado, resumen_cobertura)
from . import movil_dinamico

MAX_ACCIONES_POR_TAREA = 6
ITERACIONES_DEFECTO = 3
MAX_ACCIONES_TOTAL_DEFECTO = 120

_SISTEMA_ACCIONES = (
    "Eres un especialista de red team en un encargo autorizado. Propón "
    "acciones SOLO contra los objetivos del alcance, como argv sin "
    "shell de la lista blanca: curl (-s -i -I -k --max-time -X -H -d "
    "-b --json -o /dev/null), nmap (-sV -sT -Pn -n -p PUERTO -oX - "
    "--script de la lista segura), dig (+short), nc (-z -w), whatweb "
    "(-a 1..3), nikto (-h URL -maxtime 90s), sqlmap (-u URL --batch "
    "--level 1..3 --risk 1..2 --technique BEUS, sin --dump ni "
    "--os-shell) y gobuster (dir -u URL -w "
    "/usr/share/optimus/wordlist.txt). Nada de shell, metacaracteres, "
    "exfiltración ni DoS. También: hydra acotado con listas de "
    "laboratorio y ritmo del contrato, ffuf con -rate acotado, "
    "testssl.sh de lectura y plantillas propias. No repitas acciones "
    "ya ejecutadas del "
    "contexto. Máximo {maximo} acciones nuevas. Responde SOLO JSON: "
    '{{"acciones": [{{"argv": ["curl", "-s", "-i", "--max-time", "10", '
    '"http://10.77.0.1:3000/"], "descripcion": "..."}}], "notas": "..."}}'
)

_SISTEMA_HALLAZGOS = (
    "Analiza las salidas de herramientas de un laboratorio autorizado "
    "y propón SOLO hallazgos respaldados por esas salidas, sin "
    "inventar. Responde SOLO JSON: "
    '{"hallazgos": [{"titulo": "...", "severidad": '
    '"critica|alta|media|baja|informativa", "cwe": "CWE-79", '
    '"descripcion": "...", "evidencia": "extracto de la salida"}]}. '
    "Si no hay evidencia suficiente, lista vacía."
)


def _acciones_base(tarea) -> list[list[str]]:
    """Acciones deterministas de simulación según la fase (Fase 6)."""
    if tarea.fase == "recon":
        return acciones_recon_base(tarea.host, tarea.puerto)
    if tarea.fase == "web":
        acciones: list[list[str]] = []
        for especialista in ESPECIALISTAS_OWASP.values():
            acciones += especialista.acciones_base(
                tarea.host, tarea.puerto)
        for especialista in ESPECIALISTAS_API.values():
            acciones += especialista.acciones_base(
                tarea.host, tarea.puerto)
        return acciones
    return []


def _resumen_salida(salida: str, limite: int = 1000) -> str:
    """Cabeza+cola acotadas: el resultado útil suele ir al final.

    Patrón aplicado del estudio de Decepticon (salida acotada con
    vista cabeza/cola): truncar solo por la cabeza perdía el
    «is vulnerable» de sqlmap o el «valid password» de hydra.
    """
    texto = str(salida or "")
    if len(texto) <= limite:
        return texto
    cabeza = limite // 2
    return (texto[:cabeza] + "\n...[salida acotada]...\n"
            + texto[-(limite - cabeza):])


def _parsear_json(texto: str) -> dict:
    """JSON del modelo con coerción defensiva (diseño propio).

    Los modelos envuelven el JSON en ```json, texto previo o lo
    devuelven como cadena: se extrae el primer objeto y se coercionan
    valores «null»/cadena-JSON en acciones/hallazgos. Si no parsea,
    dict vacío: nunca se inventa una acción ni un hallazgo.
    """
    if not isinstance(texto, str):
        return {}
    limpio = texto.strip()
    limpio = re.sub(r"^```(?:json)?\s*|\s*```$", "", limpio)
    candidatos = [limpio]
    inicio, fin = limpio.find("{"), limpio.rfind("}")
    if 0 <= inicio < fin:
        candidatos.append(limpio[inicio:fin + 1])
    for candidato in candidatos:
        try:
            datos = json.loads(candidato)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(datos, str):
            try:
                datos = json.loads(datos)
            except json.JSONDecodeError:
                continue
        if isinstance(datos, dict):
            for clave in ("acciones", "hallazgos"):
                valor = datos.get(clave)
                if isinstance(valor, str):
                    if valor.strip().lower() in ("", "null", "none"):
                        datos[clave] = []
                    else:
                        try:
                            datos[clave] = json.loads(valor)
                        except json.JSONDecodeError:
                            datos[clave] = []
            return datos
    return {}


class Corrida:
    def __init__(self, orquestador, ejecutor: EjecutorSandbox,
                 aplicador_egress=None) -> None:
        self.orquestador = orquestador
        self.estado = orquestador.estado
        self.ejecutor = ejecutor
        # Egress automático en corrida real: con el proceso Docker
        # real (web y CLI en producción) se aplica y verifica la
        # allowlist del contrato en el sandbox antes de gastar
        # modelo. Quien inyecta un proceso falso (pruebas) controla
        # el entorno e inyecta también su aplicador si lo quiere.
        if aplicador_egress is None and \
                getattr(ejecutor, "proceso", None) is _proceso_docker:
            contenedor = ejecutor.contenedor
            aplicador_egress = lambda contrato: aplicar_egress_sandbox(
                contrato, contenedor=contenedor)
        self.aplicador_egress = aplicador_egress
        self._diagnostico_cadena: dict = {}
        self._cobertura_web: dict = {}
        self._cobertura_movil: dict = {}

    # -- pasos ------------------------------------------------------------

    def _proponer_con_modelo(self, encargo_id: int, tarea,
                             contexto: dict,
                             prompt_especialista: str = "") -> list[dict]:
        sistema = _SISTEMA_ACCIONES.format(
            maximo=MAX_ACCIONES_POR_TAREA)
        if prompt_especialista:
            sistema += " " + prompt_especialista
        respuesta = self.orquestador.llamar_modelo(
            encargo_id, tarea.fase, [
                {"role": "system", "content": sistema},
                {"role": "user", "content": json.dumps(
                    contexto, ensure_ascii=False)},
            ])
        propuesta = _parsear_json(respuesta.texto)
        acciones = propuesta.get("acciones", [])
        if not isinstance(acciones, list):
            return []
        return [a for a in acciones[:MAX_ACCIONES_POR_TAREA]
                if isinstance(a, dict) and isinstance(a.get("argv"), list)]

    def _analizar_hallazgos(self, encargo_id: int, tarea,
                            resultados: list[dict]) -> int:
        ejecutadas = [r for r in resultados
                      if r["estado"] == "ejecutado"]
        if not ejecutadas:
            return 0
        respuesta = self.orquestador.llamar_modelo(
            encargo_id, tarea.fase, [
                {"role": "system", "content": _SISTEMA_HALLAZGOS},
                {"role": "user", "content": json.dumps(
                    {"objetivo": tarea.host, "puerto": tarea.puerto,
                     "salidas": [
                         {"argv": redactar_argv(r["argv"]),
                          "codigo": r["codigo"],
                          "salida": redactar(_resumen_salida(
                              r["salida"], 4000))}
                         for r in ejecutadas]},
                    ensure_ascii=False)},
            ])
        web = Web(self.orquestador)
        titulos_previos = {
            clave_canonica_hallazgo(h.titulo, h.host, h.puerto)
            for h in self.estado.listar_hallazgos(encargo_id)}
        registrados = 0
        for datos in _parsear_json(respuesta.texto).get("hallazgos", []):
            if not isinstance(datos, dict) or not datos.get("titulo"):
                continue
            if clave_canonica_hallazgo(str(datos["titulo"]),
                                       tarea.host,
                                       tarea.puerto) in titulos_previos:
                continue  # ya registrado en una iteración anterior
            try:
                hallazgo = web.registrar_hallazgo(
                    encargo_id, str(datos["titulo"]),
                    str(datos.get("severidad", "informativa")),
                    tarea.host, puerto=tarea.puerto,
                    descripcion=str(datos.get("descripcion", "")),
                    evidencia=str(datos.get("evidencia", "")),
                    cwe=datos.get("cwe"), tarea_id=tarea.id)
            except ValueError:
                continue  # severidad/CWE inválidos: no se registra
            if hallazgo is not None:
                registrados += 1
                titulos_previos.add(clave_canonica_hallazgo(
                    hallazgo.titulo, hallazgo.host, hallazgo.puerto))
        return registrados

    def _registrar_detectores(self, encargo_id: int, tarea,
                              resultados: list[dict]) -> int:
        """Fase 6.2: hallazgos deterministas desde las salidas.

        Se ejecuta tras cada lote, antes del análisis del modelo:
        aunque el modelo devuelva cero, la evidencia ya registrada
        por patrón queda como hallazgo. Deduplicado por
        título+objetivo contra lo ya registrado.
        """
        detectados = detectar_lote(resultados, tarea.host,
                                   tarea.puerto)
        if not detectados:
            return 0
        web = Web(self.orquestador)
        previos = {clave_canonica_hallazgo(h.titulo, h.host, h.puerto)
                   for h in self.estado.listar_hallazgos(encargo_id)}
        registrados = 0
        for datos in detectados:
            clave = clave_canonica_hallazgo(
                datos["titulo"], datos["host"], datos["puerto"])
            if clave in previos:
                continue
            forma = datos["forma_ataque"]
            descripcion = (
                datos["descripcion"]
                + f" [Detector determinista; clase benchmark: "
                  f"{datos['clase']}. Cómo se ataca: "
                  + " ".join(forma["como_se_ataca"])
                  + f" Comando: {forma['comando']} "
                  + f"Confirma: {forma['confirmacion']} "
                  + "Cómo se corrige: "
                  + " ".join(forma["como_se_corrige"]) + "]")
            hallazgo = web.registrar_hallazgo(
                encargo_id, datos["titulo"], datos["severidad"],
                tarea.host, puerto=tarea.puerto,
                descripcion=descripcion,
                evidencia=datos["evidencia"], cwe=datos["cwe"],
                tarea_id=tarea.id)
            if hallazgo is not None:
                registrados += 1
                previos.add(clave)
                # W17: los detectores diferenciales (BOLA/BFLA)
                # traen prueba objetiva → VERIFICADO por el oráculo.
                ver = datos.get("verificacion")
                if ver:
                    self.estado.marcar_verificado(
                        hallazgo.id, ver["metodo"],
                        ver.get("detalle", ""))
        if registrados:
            self.orquestador.registrar_evento(
                encargo_id, "detectores",
                f"Detectores deterministas: {registrados} hallazgos "
                f"desde salidas de la tarea {tarea.id}",
                {"tarea": tarea.id, "hallazgos": registrados})
        return registrados



    def _descubrimiento_generico(self, encargo_id, tarea, simulacion,
                                  presupuesto, ejecutadas):
        """Crawl real mismo host + sondas según superficie hallada."""
        if tarea.fase != "web":
            return [], 0
        contrato = self.orquestador.contrato_de(encargo_id)
        config = self.estado.obtener_encargo(encargo_id).configuracion or {}
        intenso = (config.get("intensidad") == "intenso"
                   and "explotacion" in contrato.acciones_permitidas)
        base = _base_url(tarea.host, tarea.puerto)
        semillas = [base + "/", base + "/robots.txt",
                    base + "/sitemap.xml", base + "/openapi.json"]
        cola = list(semillas); visitadas=[]; formularios=[]; resultados=[]
        es_juice = tarea.host in ("10.77.0.1", "localhost", "127.0.0.1")
        limite = 60 if intenso else 16
        while cola and len(visitadas) < limite and presupuesto[0] > 0:
            url = cola.pop(0)
            if url in visitadas or tuple(["curl","-s","-i","--max-time","10",url]) in ejecutadas:
                continue
            argv = ["curl","-s","-i","--max-time","10",url]
            ejecutadas.add(tuple(argv)); presupuesto[0] -= 1
            r = self.ejecutor.ejecutar(encargo_id, argv, accion=tarea.accion,
                                       tarea_id=tarea.id, simulacion=simulacion)
            r["especialista"]="descubrimiento-web"; r["iteracion"]=1
            resultados.append(r); visitadas.append(url)
            if simulacion or r.get("estado") != "ejecutado":
                continue
            superficie = extraer_superficie(str(r.get("salida") or ""), url)
            es_juice = es_juice or superficie["es_juice"]
            formularios += superficie["formularios"]
            for enlace in superficie["enlaces"]:
                if enlace not in visitadas and enlace not in cola:
                    cola.append(enlace)
        # Fase 16: navegador headless en el sandbox (DOM renderizado
        # + DOM XSS confirmado). Solo real, solo si el contrato
        # permite explotación; la puerta y el egress ya están
        # aplicados. Sin Chromium degrada y sigue con curl.
        navegador = {"estado": "simulacion" if simulacion
                     else "sin_explotacion_en_contrato",
                     "disponible": False, "paginas": 0, "sondas": 0,
                     "confirmadas": 0}
        hallazgos_nav: list[dict] = []
        urls_renderizadas: list[str] = []
        if not simulacion and "explotacion" in \
                contrato.acciones_permitidas and presupuesto[0] > 0:
            argv_nav = argv_navegador(
                base + "/", contrato.max_peticiones_por_segundo,
                intenso=intenso)
            if tuple(argv_nav) not in ejecutadas:
                ejecutadas.add(tuple(argv_nav))
                # El crawl headless es una sola acción de sandbox: gasta
                # una unidad de presupuesto como las demás, para que
                # acciones_totales siga igualando las acciones ejecutadas.
                presupuesto[0] -= 1
                r = self.ejecutor.ejecutar(
                    encargo_id, argv_nav, accion="explotacion",
                    tarea_id=tarea.id, simulacion=False,
                    timeout=TIMEOUT_NAVEGADOR)
                r["especialista"] = "navegador-headless"
                r["iteracion"] = 1
                resultados.append(r)
                datos_nav = parsear_resultado(
                    str(r.get("salida") or "")) \
                    if r.get("estado") == "ejecutado" else {}
                navegador = resumen_cobertura(
                    datos_nav, estado=str(r.get("estado") or ""))
                hallazgos_nav = hallazgos_navegador(
                    datos_nav, tarea.host, tarea.puerto)
                for pagina in datos_nav.get("paginas") or []:
                    for enlace in [pagina.get("url")] + \
                            list(pagina.get("enlaces") or []):
                        if enlace and enlace not in urls_renderizadas:
                            urls_renderizadas.append(enlace)
                for form in datos_nav.get("formularios") or []:
                    if form not in formularios:
                        formularios.append(form)
                self.orquestador.registrar_evento(
                    encargo_id, "navegador_headless",
                    "Navegador headless: "
                    f"{navegador.get('paginas')} páginas renderizadas, "
                    f"{navegador.get('sondas')} sondas DOM, "
                    f"{navegador.get('confirmadas')} confirmadas"
                    + (f" ({navegador.get('motivo')})"
                       if navegador.get("motivo") else ""),
                    navegador)
        sondas = [] if simulacion else sondas_superficie(
            visitadas + urls_renderizadas, formularios,
            intenso=intenso,
            ritmo=contrato.max_peticiones_por_segundo)
        for argv in sondas:
            if presupuesto[0] <= 0 or tuple(argv) in ejecutadas:
                continue
            ejecutadas.add(tuple(argv)); presupuesto[0] -= 1
            r = self.ejecutor.ejecutar(encargo_id, argv, accion=tarea.accion,
                                       tarea_id=tarea.id, simulacion=simulacion)
            r["especialista"]="sondas-superficie"; r["iteracion"]=1
            resultados.append(r)
        hallazgos = 0
        if not simulacion and resultados:
            # Detectores genéricos + existentes sobre salidas reales.
            previos = {clave_canonica_hallazgo(h.titulo, h.host, h.puerto)
                       for h in self.estado.listar_hallazgos(encargo_id)}
            web = Web(self.orquestador)
            for d in hallazgos_superficie(resultados, tarea.host, tarea.puerto):
                clave = clave_canonica_hallazgo(
                    d["titulo"], tarea.host, tarea.puerto)
                if clave in previos:
                    continue
                if web.registrar_hallazgo(encargo_id, d["titulo"], d["severidad"],
                        tarea.host, puerto=tarea.puerto, descripcion=d["descripcion"],
                        evidencia=d["evidencia"], cwe=d["cwe"], tarea_id=tarea.id):
                    hallazgos += 1
                    previos.add(clave)
            for d in hallazgos_nav:
                clave = clave_canonica_hallazgo(
                    d["titulo"], tarea.host, tarea.puerto)
                if clave in previos:
                    continue
                registrado = web.registrar_hallazgo(
                        encargo_id, d["titulo"], d["severidad"],
                        tarea.host, puerto=tarea.puerto,
                        descripcion=d["descripcion"],
                        evidencia=d["evidencia"], cwe=d["cwe"],
                        tarea_id=tarea.id)
                if registrado:
                    hallazgos += 1
                    previos.add(clave)
                    # W15: el DOM XSS trae prueba objetiva (marcador) →
                    # se marca VERIFICADO por el oráculo correspondiente.
                    ver = d.get("verificacion")
                    if ver:
                        self.estado.marcar_verificado(
                            registrado.id, ver["metodo"],
                            ver.get("detalle", ""))
            hallazgos += self._registrar_detectores(encargo_id, tarea, resultados)
        self._cobertura_web = {
            "modo": "simulacion" if simulacion else "real",
            "intensidad": "intenso" if intenso else "suave",
            "ritmo_contrato": contrato.max_peticiones_por_segundo,
            "urls_descubiertas": len(set(visitadas+cola)),
            "urls_visitadas": len(visitadas),
            "formularios": len(formularios),
            "parametros": sum(url.count("=") for url in visitadas),
            "sondas_superficie": len(sondas),
            "navegador": navegador,
            "acciones_ejecutadas": sum(r.get("estado")=="ejecutado" for r in resultados),
            "acciones_simuladas": sum(r.get("estado")=="simulado" for r in resultados),
            "juice_shop_detectado": bool(es_juice),
            "post_explotacion_permitida": "post_explotacion" in contrato.acciones_permitidas,
            "dos": "prohibido siempre; el ritmo lo fija el contrato",
            "aviso_intensidad": (
                "La corrida fue en intensidad suave aunque el "
                "contrato permite explotación"
                + (" y post-explotación" if
                   "post_explotacion" in contrato.acciones_permitidas
                   else "")
                + f" a {contrato.max_peticiones_por_segundo}/s: "
                "elige intensidad Intenso para el perfil completo."
                if not intenso and not simulacion
                and "explotacion" in contrato.acciones_permitidas
                else None),
        }
        self.orquestador.registrar_evento(encargo_id, "cobertura_web",
            f"Descubrimiento web {self._cobertura_web['modo']}: "
            f"{len(visitadas)} URLs, {len(formularios)} formularios, "
            f"{len(sondas)} sondas de superficie",
            self._cobertura_web)
        return resultados, hallazgos

    def _cadena_fase10(self, encargo_id: int, tarea, simulacion: bool,
                       presupuesto_acciones: list[int],
                       ejecutadas: set) -> tuple[list[dict], int]:
        """Fase 10: cadena de las 4 clases que faltaban.

        Registro de usuario de laboratorio propio -> login -> captcha
        de la propia API -> XSS almacenado (reseña/feedback) y SSRF
        autenticado al loopback; sin sesión, NoSQL en track-order
        con control, open redirect a marcador .invalid y JS para
        DOM XSS. El token vive solo en memoria de este método
        (argv/salida se redactan antes de persistir o ir al modelo).
        Solo contra el objetivo del contrato, por la misma puerta y
        lista blanca; detectores deterministas, sin análisis del
        modelo sobre estas salidas (no se le envía el token).
        """
        if tarea.fase != "web":
            return [], 0
        if not simulacion and not self._cobertura_web.get("juice_shop_detectado"):
            self._diagnostico_cadena = {"simulacion": simulacion,
                "omitida": "sin huella Juice Shop; sondas genéricas de superficie aplicadas"}
            return [], 0
        base = _base_url(tarea.host, tarea.puerto)
        resultados: list[dict] = []

        def _correr(argv: list[str]) -> dict | None:
            clave = tuple(argv)
            if clave in ejecutadas or presupuesto_acciones[0] <= 0:
                return None
            ejecutadas.add(clave)
            presupuesto_acciones[0] -= 1
            resultado = self.ejecutor.ejecutar(
                encargo_id, argv, accion=tarea.accion,
                tarea_id=tarea.id, simulacion=simulacion)
            resultado["especialista"] = "cadena-fase10"
            resultado["iteracion"] = 1
            resultados.append(resultado)
            return resultado

        # Fase 10.4: diagnóstico por paso (solo estados/conteos, sin
        # cuerpos ni tokens) y reintentos acotados. La corrida 14 no
        # resolvió la reseña propia y el diagnóstico no decía si
        # falló registro, login, captcha, whoami o el listado.
        pasos: dict[str, dict] = {}
        marcador_unico = f"optimus-corrida-{encargo_id}-{tarea.id}"

        def _http_de(resultado) -> int | None:
            m = re.search(r"HTTP/\S+\s+(\d{3})",
                          str((resultado or {}).get("salida", "")
                              or ""))
            return int(m.group(1)) if m else None

        def _paso(nombre, resultado, ok):
            pasos[nombre] = {
                "ejecutado": resultado is not None,
                "http": _http_de(resultado),
                "ok": bool(ok),
                "estado_ejecucion": (resultado or {}).get("estado"),
            }

        registro = _correr(accion_registro(base))
        _paso("registro", registro, registro is not None)
        login = _correr(accion_login(base))
        token = None
        if not simulacion and login is not None:
            token = extraer_token(login.get("salida", ""))
        intentos_login = 1
        while not simulacion and not token and intentos_login < 3:
            # Reintento acotado: argv idéntico se deduplicaría, así
            # que se libera la clave solo para reintentar el login.
            login = _correr(accion_login(base, intentos_login))
            intentos_login += 1
            if login is not None:
                token = extraer_token(login.get("salida", ""))
        _paso("login", login, bool(token))
        pasos["login"]["intentos"] = intentos_login
        captcha_res = _correr(accion_captcha(base))
        captcha = None
        if not simulacion and captcha_res is not None:
            captcha = extraer_captcha(captcha_res.get("salida", ""))
        intentos_captcha = 1
        while not simulacion and captcha is None \
                and intentos_captcha < 3:
            captcha_res = _correr(
                accion_captcha(base, intentos_captcha))
            intentos_captcha += 1
            if captcha_res is not None:
                captcha = extraer_captcha(
                    captcha_res.get("salida", ""))
        _paso("captcha", captcha_res, captcha is not None)
        pasos["captcha"]["intentos"] = intentos_captcha
        for argv in acciones_sin_sesion(base):
            _correr(argv)
        usuario_id = None
        if not simulacion:
            if registro is not None:
                usuario_id = extraer_id_usuario(
                    registro.get("salida", ""), token)
            elif token:
                usuario_id = extraer_id_usuario("", token)
        if token and usuario_id is None and not simulacion:
            identidad = None
            for intento_whoami in range(2):
                identidad = _correr(accion_whoami(
                    base, token, intento_whoami))
                if identidad is not None:
                    usuario_id = extraer_id_usuario(
                        identidad.get("salida", ""), token)
                if usuario_id is not None:
                    break
            _paso("whoami", identidad, usuario_id is not None)
        self._diagnostico_cadena = {
            "token_presente": bool(token),
            "usuario_id_presente": usuario_id is not None,
            "captcha_presente": captcha is not None,
            "simulacion": simulacion,
            "pasos": pasos,
        }
        resena_id = None
        if token:
            # W17: vertical API — BOLA/IDOR y BFLA diferenciales con
            # la sesión de laboratorio propia (solo lectura, control
            # inexistente, cabecera X-Optimus-Probe para el detector).
            for argv in acciones_autorizacion(base, token, usuario_id):
                _correr(argv)
            for argv in acciones_autenticadas(
                    base, token, usuario_id=usuario_id,
                    captcha=captcha, marcador_unico=marcador_unico):
                _correr(argv)
            if not simulacion:
                for resultado in resultados:
                    argv = [str(a) for a in resultado.get("argv", [])]
                    if argv and "/rest/products/1/reviews" in argv[-1] \
                            and "-X" not in argv:
                        resena_id = extraer_id_resena_lab(
                            str(resultado.get("salida", "") or ""),
                            marcador_unico)
                        if resena_id:
                            break
                # Reintentos acotados del listado (argv con intento
                # distinto) y recreación de la reseña si el primer
                # listado no la trajo.
                intento = 1
                while resena_id is None and intento <= 2:
                    if intento == 2:
                        _correr(accion_crear_resena_lab(
                            base, token, 1, f"{marcador_unico}-r2"))
                    listado = _correr(accion_listar_resenas_lab(
                        base, token, 1, intento))
                    if listado is not None:
                        resena_id = extraer_id_resena_lab(
                            str(listado.get("salida", "") or ""),
                            marcador_unico)
                    intento += 1
                _paso("resena_lab", listado if intento > 1 else None,
                      resena_id is not None)
            if resena_id:
                for argv in acciones_nosql_operador(
                        base, token, resena_id):
                    _correr(argv)
        self._diagnostico_cadena["resena_lab_presente"] = bool(
            resena_id)
        self._diagnostico_cadena["pasos"] = pasos
        hallazgos = 0
        if not simulacion and resultados:
            hallazgos = self._registrar_detectores(
                encargo_id, tarea, resultados)
        return resultados, hallazgos

    def _unidades(self, tarea) -> list[tuple[str, str, list[list[str]]]]:
        """Unidades de trabajo: recon, o una por clase OWASP en web."""
        if tarea.fase == "recon":
            return [("recon", "Reconocimiento e inventario",
                     acciones_recon_base(tarea.host, tarea.puerto))]
        if tarea.fase == "web":
            if self._cobertura_web.get("modo")=="real" and not self._cobertura_web.get("juice_shop_detectado"):
                return []
            ritmo = self.orquestador.contrato_de(
                tarea.encargo_id).max_peticiones_por_segundo
            unidades = [(e.clave, e.prompt,
                         e.acciones_base(tarea.host, tarea.puerto,
                                         ritmo)
                         if e.clave == "autenticacion-jwt"
                         else e.acciones_base(tarea.host,
                                              tarea.puerto))
                        for e in ESPECIALISTAS_OWASP.values()]
            for e in ESPECIALISTAS_API.values():
                acciones = (e.acciones_base(tarea.host, tarea.puerto,
                                            ritmo)
                            if e.clave == "api-rest"
                            else e.acciones_base(tarea.host, tarea.puerto))
                unidades.append((e.clave, e.prompt, acciones))
            return unidades
        return []

    def _fase_movil(self, encargo_id: int, tarea, simulacion: bool,
                    presupuesto_acciones: list[int] | None = None) -> dict:
        """Análisis dinámico móvil (Fase W13) de un objetivo ``movil``.

        Instala y ejecuta la app autorizada dentro del sandbox por el
        envoltorio cerrado ``optimus-adb``, captura su tráfico hacia el
        backend autorizado (tabla W11) y confirma fallas dinámicas como
        hallazgos. La puerta valida el backend y el egress es la
        frontera; sin emulador/dispositivo degrada con mensaje claro y
        no inventa corrida. iOS solo con host/dispositivo compatible.
        """
        decision = self.orquestador.proponer_accion(
            encargo_id, tarea.host, tarea.accion, puerto=tarea.puerto)
        if not decision.permitido:
            self.estado.actualizar_tarea(
                tarea.id, estado="denegada",
                resultado={"motivo": decision.motivo})
            return {"tarea": tarea.id, "fase": "movil",
                    "estado": "denegada", "acciones": [], "hallazgos": 0,
                    "iteraciones": 0}
        contrato = self.orquestador.contrato_de(encargo_id)
        objetivo = next(
            (o for o in contrato.objetivos
             if o.tipo == "movil" and o.backend_host == tarea.host
             and o.backend_puerto == tarea.puerto), None)
        if objetivo is None:
            self.estado.actualizar_tarea(tarea.id, estado="completada",
                                         resultado={"motivo": "sin objetivo movil"})
            return {"tarea": tarea.id, "fase": "movil",
                    "estado": "sin_objetivo", "acciones": [],
                    "hallazgos": 0, "iteraciones": 0}
        self.estado.actualizar_encargo(encargo_id, estado="en_curso")
        self.estado.actualizar_tarea(tarea.id, estado="en_curso")
        self.orquestador.registrar_evento(
            encargo_id, "tarea_inicio",
            f"Tarea {tarea.id} (movil): {tarea.titulo}"
            + (" [simulación]" if simulacion else ""),
            {"tarea": tarea.id, "simulacion": simulacion})
        if presupuesto_acciones is None:
            presupuesto_acciones = [MAX_ACCIONES_TOTAL_DEFECTO]
        argv = movil_dinamico.argv_adb(
            "dinamico", objetivo.valor, objetivo.backend_host,
            objetivo.backend_puerto, objetivo.plataforma or "android",
            objetivo.binario_sha256 or "",
            contrato.max_peticiones_por_segundo)
        # Una sola acción de sandbox: gasta una unidad como las demás.
        if presupuesto_acciones[0] > 0:
            presupuesto_acciones[0] -= 1
        r = self.ejecutor.ejecutar(
            encargo_id, argv, accion="explotacion",
            tarea_id=tarea.id, simulacion=simulacion)
        r["especialista"] = "movil-dinamico"
        r["iteracion"] = 1
        datos = movil_dinamico.parsear_resultado(str(r.get("salida") or "")) \
            if r.get("estado") == "ejecutado" else {}
        cobertura = movil_dinamico.resumen_cobertura(
            datos, estado=str(r.get("estado") or ""))
        hallazgos = 0
        if not datos.get("disponible"):
            # Degradación honesta: nunca se finge una corrida dinámica.
            motivo = movil_dinamico.motivo_degradacion(
                datos, objetivo.plataforma or "android")
            self.orquestador.registrar_evento(
                encargo_id, "movil_degradado",
                "Análisis dinámico móvil no disponible: " + motivo,
                {"paquete": objetivo.valor,
                 "plataforma": objetivo.plataforma,
                 "cobertura": cobertura})
        else:
            # Tráfico app→backend como evidencia (W11), ya redactado.
            for x in movil_dinamico.intercambios(datos):
                try:
                    self.estado.registrar_intercambio(
                        encargo_id, herramienta="optimus-adb",
                        metodo=x["metodo"], url=x["url"],
                        host=x.get("host") or objetivo.backend_host,
                        puerto=x.get("puerto") or objetivo.backend_puerto,
                        esquema=x.get("esquema", "http"),
                        req_cabeceras=x["req_cabeceras"],
                        req_cuerpo=x["req_cuerpo"],
                        estado_codigo=x.get("estado_codigo"),
                        resp_cabeceras=x["resp_cabeceras"],
                        resp_cuerpo=x["resp_cuerpo"],
                        simulado=False, tarea_id=tarea.id)
                except Exception:  # la evidencia nunca tumba la corrida
                    pass
            previos = {clave_canonica_hallazgo(h.titulo, h.host, h.puerto)
                       for h in self.estado.listar_hallazgos(encargo_id)}
            web = Web(self.orquestador)
            for d in movil_dinamico.hallazgos_movil(
                    datos, objetivo.valor, objetivo.backend_host,
                    objetivo.backend_puerto):
                clave = clave_canonica_hallazgo(
                    d["titulo"], d["host"], d["puerto"])
                if clave in previos:
                    continue
                if web.registrar_hallazgo(
                        encargo_id, d["titulo"], d["severidad"], d["host"],
                        puerto=d["puerto"], descripcion=d["descripcion"],
                        evidencia=d["evidencia"], cwe=d["cwe"],
                        tarea_id=tarea.id):
                    hallazgos += 1
                    previos.add(clave)
            self.orquestador.registrar_evento(
                encargo_id, "movil_dinamico",
                "Análisis dinámico móvil: "
                f"{cobertura.get('intercambios')} intercambios, "
                f"{cobertura.get('confirmadas')} pruebas confirmadas"
                + (f" ({cobertura.get('plataforma')})"
                   if cobertura.get("plataforma") else ""),
                cobertura)
        self._cobertura_movil = cobertura
        self.estado.actualizar_tarea(
            tarea.id, estado="completada",
            resultado={"cobertura": cobertura, "hallazgos": hallazgos})
        return {"tarea": tarea.id, "fase": "movil",
                "estado": r.get("estado", "ejecutado"),
                "acciones": [r], "hallazgos": hallazgos, "iteraciones": 1,
                "cobertura": cobertura}

    def _ejecutar_tarea(self, encargo_id: int, tarea,
                        simulacion: bool, iteraciones: int = 1,
                        presupuesto_acciones: list[int] | None = None,
                        contexto_acumulado: list[dict] | None = None,
                        ejecutadas_global: set | None = None,
                        ) -> dict:
        decision = self.orquestador.proponer_accion(
            encargo_id, tarea.host, tarea.accion, puerto=tarea.puerto)
        if not decision.permitido:
            self.estado.actualizar_tarea(
                tarea.id, estado="denegada",
                resultado={"motivo": decision.motivo})
            return {"tarea": tarea.id, "fase": tarea.fase,
                    "estado": "denegada", "acciones": [],
                    "hallazgos": 0, "iteraciones": 0}
        self.estado.actualizar_encargo(encargo_id, estado="en_curso")
        self.estado.actualizar_tarea(tarea.id, estado="en_curso")
        self.orquestador.registrar_evento(
            encargo_id, "tarea_inicio",
            f"Tarea {tarea.id} ({tarea.fase}): {tarea.titulo}"
            + (" [simulación]" if simulacion else "")
            + f" — hasta {iteraciones} iteraciones",
            {"tarea": tarea.id, "simulacion": simulacion,
             "iteraciones": iteraciones})
        if presupuesto_acciones is None:
            presupuesto_acciones = [MAX_ACCIONES_TOTAL_DEFECTO]
        if contexto_acumulado is None:
            contexto_acumulado = []
        ejecutadas = ejecutadas_global if ejecutadas_global is not None \
            else set()
        resultados: list[dict] = []
        hallazgos = 0
        iteraciones_hechas = 0
        for iteracion in range(1, iteraciones + 1):
            nuevas = 0
            if iteracion == 1:
                gen, hall_gen = self._descubrimiento_generico(
                    encargo_id, tarea, simulacion, presupuesto_acciones, ejecutadas)
                resultados += gen; hallazgos += hall_gen; nuevas += len(gen)
            for clave, prompt, base in self._unidades(tarea):
                propuestas: list[dict] = []
                if iteracion == 1:
                    propuestas += [{"argv": argv} for argv in base]
                if not simulacion:
                    contexto = self.orquestador.contexto_tarea(tarea.id)
                    contexto["especialista"] = clave
                    contexto["iteracion"] = iteracion
                    contexto["contexto_acumulado"] = (
                        contexto_acumulado[-12:])
                    propuestas += self._proponer_con_modelo(
                        encargo_id, tarea, contexto,
                        prompt_especialista=prompt)
                for propuesta in propuestas:
                    argv = propuesta["argv"]
                    clave_argv = tuple(argv)
                    if clave_argv in ejecutadas:
                        continue
                    if presupuesto_acciones[0] <= 0:
                        break
                    ejecutadas.add(clave_argv)
                    presupuesto_acciones[0] -= 1
                    resultado = self.ejecutor.ejecutar(
                        encargo_id, argv, accion=tarea.accion,
                        tarea_id=tarea.id, simulacion=simulacion)
                    resultado["especialista"] = clave
                    resultado["iteracion"] = iteracion
                    resultados.append(resultado)
                    nuevas += 1
                    if resultado["estado"] == "ejecutado":
                        contexto_acumulado.append({
                            "especialista": clave,
                            "argv": redactar_argv(argv),
                            "codigo": resultado.get("codigo"),
                            "salida": redactar(_resumen_salida(
                                resultado.get("salida", ""))),
                        })
                if not simulacion:
                    de_unidad = [r for r in resultados
                                 if r.get("especialista") == clave
                                 and r.get("iteracion") == iteracion]
                    hallazgos += self._registrar_detectores(
                        encargo_id, tarea, de_unidad)
                    hallazgos += self._analizar_hallazgos(
                        encargo_id, tarea, de_unidad)
                if presupuesto_acciones[0] <= 0:
                    break
            if iteracion == 1:
                cadena, hall_cadena = self._cadena_fase10(
                    encargo_id, tarea, simulacion,
                    presupuesto_acciones, ejecutadas)
                resultados += cadena
                hallazgos += hall_cadena
                nuevas += len(cadena)
            iteraciones_hechas = iteracion
            self.orquestador.registrar_evento(
                encargo_id, "iteracion_completada",
                f"Tarea {tarea.id} iteración {iteracion}: "
                f"{nuevas} acciones nuevas, {hallazgos} hallazgos",
                {"tarea": tarea.id, "iteracion": iteracion,
                 "acciones_nuevas": nuevas})
            if nuevas == 0 or presupuesto_acciones[0] <= 0:
                break
        resumen = {
            "simulacion": simulacion,
            "iteraciones": iteraciones_hechas,
            "acciones": [
                {"argv": redactar_argv(r["argv"]),
                 "estado": r["estado"],
                 "codigo": r.get("codigo"),
                 "motivo": r.get("motivo"),
                 "especialista": r.get("especialista"),
                 "iteracion": r.get("iteracion")}
                for r in resultados],
            "hallazgos_registrados": hallazgos,
        }
        self.estado.actualizar_tarea(tarea.id, estado="completada",
                                     resultado=resumen)
        self.orquestador.registrar_evento(
            encargo_id, "tarea_completada",
            f"Tarea {tarea.id} completada: "
            f"{sum(1 for r in resultados if r['estado'] in ('ejecutado', 'simulado'))}"
            f"/{len(resultados)} acciones en "
            f"{iteraciones_hechas} iteraciones, {hallazgos} hallazgos",
            {"tarea": tarea.id})
        return {"tarea": tarea.id, "fase": tarea.fase,
                "estado": "completada", "acciones": resultados,
                "hallazgos": hallazgos,
                "iteraciones": iteraciones_hechas}

    def _ejecutar_tarea_distribuidor(self, encargo_id, tarea, simulacion,
                                     iteraciones=1,
                                     presupuesto_acciones=None,
                                     contexto_acumulado=None,
                                     ejecutadas_global=None,
                                     concurrencia=3) -> dict:
        """Corrida 6.1: distribuidor por función/técnica + encadenado."""
        decision = self.orquestador.proponer_accion(
            encargo_id, tarea.host, tarea.accion, puerto=tarea.puerto)
        if not decision.permitido:
            self.estado.actualizar_tarea(
                tarea.id, estado="denegada",
                resultado={"motivo": decision.motivo})
            return {"tarea": tarea.id, "fase": tarea.fase,
                    "estado": "denegada", "acciones": [],
                    "hallazgos": 0, "iteraciones": 0}
        self.estado.actualizar_encargo(encargo_id, estado="en_curso")
        self.estado.actualizar_tarea(tarea.id, estado="en_curso")
        if presupuesto_acciones is None:
            presupuesto_acciones = [MAX_ACCIONES_TOTAL_DEFECTO]
        if contexto_acumulado is None:
            contexto_acumulado = []
        ejecutadas = ejecutadas_global if ejecutadas_global is not None \
            else set()
        ritmo = self.orquestador.contrato_de(
            encargo_id).max_peticiones_por_segundo
        distribuidor = Distribuidor(self.orquestador, self.ejecutor,
                                    concurrencia=concurrencia)
        # Dedup global compartido con el resto de la corrida.
        distribuidor._vistos |= ejecutadas
        resultados: list[dict] = []
        hallazgos = 0
        iteraciones_hechas = 0
        for iteracion in range(1, iteraciones + 1):
            trabajos: list[Trabajo] = []
            if iteracion == 1:
                gen, hall_gen = self._descubrimiento_generico(
                    encargo_id, tarea, simulacion, presupuesto_acciones, ejecutadas)
                resultados += gen; hallazgos += hall_gen
                distribuidor._vistos |= ejecutadas
                if simulacion or self._cobertura_web.get("juice_shop_detectado"):
                    trabajos += distribuidor.trabajos_para_objetivo(
                        tarea.host, tarea.puerto, tarea_id=tarea.id,
                        fase=tarea.fase, ritmo=ritmo)
                for trabajo in trabajos:
                    trabajo.accion = tarea.accion
            if not simulacion:
                contexto = self.orquestador.contexto_tarea(tarea.id)
                contexto["iteracion"] = iteracion
                contexto["contexto_acumulado"] = contexto_acumulado[-12:]
                contexto["distribuidor"] = distribuidor.contexto.resumen()
                for propuesta in self._proponer_con_modelo(
                        encargo_id, tarea, contexto):
                    trabajos.append(Trabajo(
                        "modelo", propuesta["argv"][0]
                        if propuesta["argv"] else "modelo",
                        propuesta["argv"], accion=tarea.accion,
                        tarea_id=tarea.id, prioridad=4))
            encolados = distribuidor.encolar_muchos(trabajos)
            if encolados == 0 or presupuesto_acciones[0] <= 0:
                iteraciones_hechas = iteracion
                break
            lote = distribuidor.ejecutar(
                encargo_id, simulacion=simulacion,
                max_acciones=presupuesto_acciones[0])
            presupuesto_acciones[0] -= len(lote)
            for resultado in lote:
                resultado["especialista"] = resultado.get("funcion")
                resultado["iteracion"] = iteracion
                ejecutadas.add(tuple(resultado["argv"]))
                if resultado["estado"] == "ejecutado":
                    contexto_acumulado.append({
                        "especialista": resultado.get("funcion"),
                        "argv": redactar_argv(resultado["argv"]),
                        "codigo": resultado.get("codigo"),
                        "salida": redactar(_resumen_salida(
                            resultado.get("salida", "")))})
            resultados += lote
            iteraciones_hechas = iteracion
            if not simulacion:
                antes = {h.id for h in
                         self.estado.listar_hallazgos(encargo_id)}
                hallazgos += self._registrar_detectores(
                    encargo_id, tarea, lote)
                hallazgos += self._analizar_hallazgos(
                    encargo_id, tarea, lote)
                # Encadenado: seguimientos de los hallazgos nuevos.
                nuevos = [h for h in
                          self.estado.listar_hallazgos(encargo_id)
                          if h.id not in antes]
                seguimientos: list[Trabajo] = []
                for hallazgo in nuevos:
                    seguimientos += acciones_seguimiento(
                        {"titulo": hallazgo.titulo},
                        tarea.host, tarea.puerto)
                for trabajo in seguimientos:
                    trabajo.accion = tarea.accion
                    trabajo.tarea_id = tarea.id
                if distribuidor.encolar_muchos(seguimientos) \
                        and presupuesto_acciones[0] > 0:
                    lote2 = distribuidor.ejecutar(
                        encargo_id, simulacion=simulacion,
                        max_acciones=presupuesto_acciones[0])
                    presupuesto_acciones[0] -= len(lote2)
                    for resultado in lote2:
                        resultado["especialista"] = resultado.get("funcion")
                        resultado["iteracion"] = iteracion
                        resultado["encadenado"] = True
                        ejecutadas.add(tuple(resultado["argv"]))
                    resultados += lote2
                    hallazgos += self._registrar_detectores(
                        encargo_id, tarea, lote2)
                    hallazgos += self._analizar_hallazgos(
                        encargo_id, tarea, lote2)
            if iteracion == 1:
                cadena, hall_cadena = self._cadena_fase10(
                    encargo_id, tarea, simulacion,
                    presupuesto_acciones, ejecutadas)
                resultados += cadena
                hallazgos += hall_cadena
            if presupuesto_acciones[0] <= 0:
                break
        resumen = {
            "simulacion": simulacion, "distribuidor": True,
            "concurrencia": concurrencia,
            "iteraciones": iteraciones_hechas,
            "acciones": [
                {"argv": redactar_argv(r["argv"]),
                 "estado": r["estado"],
                 "codigo": r.get("codigo"), "motivo": r.get("motivo"),
                 "especialista": r.get("especialista"),
                 "tecnica": r.get("tecnica"),
                 "iteracion": r.get("iteracion")}
                for r in resultados],
            "hallazgos_registrados": hallazgos,
        }
        self.estado.actualizar_tarea(tarea.id, estado="completada",
                                     resultado=resumen)
        self.orquestador.registrar_evento(
            encargo_id, "tarea_completada",
            f"Tarea {tarea.id} completada vía distribuidor: "
            f"{len(resultados)} acciones, {hallazgos} hallazgos",
            {"tarea": tarea.id, "distribuidor": True})
        return {"tarea": tarea.id, "fase": tarea.fase,
                "estado": "completada", "acciones": resultados,
                "hallazgos": hallazgos,
                "iteraciones": iteraciones_hechas}


    # -- egress automático del contrato ------------------------------------

    def _aplicar_egress(self, encargo_id: int) -> dict:
        """Aplica/verifica el egress del contrato; aborta sin gasto.

        El sandbox recreado pierde las reglas iptables: sin esto una
        corrida real podía salir a internet o no alcanzar el blanco
        según el estado que dejara el operador. Si aplicar o
        verificar falla, la corrida aborta aquí, antes del modelo,
        con el estado visible en eventos y las tareas pendientes.
        """
        contrato = self.orquestador.contrato_de(encargo_id)
        try:
            resultado = self.aplicador_egress(contrato)
        except EgressError as exc:
            self.orquestador.registrar_evento(
                encargo_id, "corrida_abortada_egress",
                f"Egress del contrato no aplicado/verificado en el "
                f"sandbox: {exc}; corrida abortada antes de gastar "
                "modelo",
                {"detalle": str(exc)})
            raise ValueError(
                f"egress del contrato no aplicado/verificado en el "
                f"sandbox: {exc}; corrida abortada antes de gastar "
                "modelo, sin gasto y con las tareas pendientes") from exc
        self.orquestador.registrar_evento(
            encargo_id, "egress_aplicado",
            f"Egress del contrato aplicado y verificado en "
            f"{resultado.get('contenedor')}: "
            f"{resultado.get('reglas')} destino(s), resto denegado",
            resultado)
        return resultado

    # -- verificación previa del objetivo ----------------------------------

    def _verificar_objetivos(self, encargo_id: int, tareas) -> None:
        """Sonda nc -z por objetivo antes de gastar modelo.

        Lección del laboratorio (2026-12-16): una corrida real contra
        un blanco caído gastó minutos y saldo proponiendo acciones
        contra el vacío y cerró con 0 hallazgos. Si el puerto del
        contrato no responde desde el sandbox, la corrida aborta
        aquí, con las tareas intactas en pendiente.
        """
        vistos: set[tuple[str, int]] = set()
        for tarea in tareas:
            puerto = tarea.puerto or 80
            clave = (tarea.host, puerto)
            if clave in vistos:
                continue
            vistos.add(clave)
            sonda = self.ejecutor.ejecutar(
                encargo_id,
                ["nc", "-z", "-w", "5", tarea.host, str(puerto)],
                accion="reconocimiento", tarea_id=tarea.id)
            if sonda["estado"] == "ejecutado" \
                    and sonda.get("codigo") == 0:
                continue
            detalle = (sonda.get("motivo")
                       or f"nc -z código {sonda.get('codigo')}")
            self.orquestador.registrar_evento(
                encargo_id, "corrida_abortada_objetivo",
                f"Objetivo {tarea.host}:{puerto} no responde desde "
                f"el sandbox ({detalle}); corrida abortada antes de "
                "gastar modelo",
                {"host": tarea.host, "puerto": puerto,
                 "detalle": detalle})
            raise ValueError(
                f"el objetivo {tarea.host}:{puerto} no responde "
                f"desde el sandbox ({detalle}); corrida abortada "
                "antes de gastar modelo. Levanta el blanco o "
                "reaplica el egress y vuelve a correr: las tareas "
                "quedan pendientes, sin gasto")

    # -- corrida completa ---------------------------------------------------

    def ejecutar(self, encargo_id: int, simulacion: bool = True,
                 ruta_informe: str | Path = "informe.md",
                 ruta_json: str | Path = "optimus-resultado.json",
                 iteraciones: int = ITERACIONES_DEFECTO,
                 max_acciones_total: int = MAX_ACCIONES_TOTAL_DEFECTO,
                 distribuidor: bool = False,
                 concurrencia: int = 3,
                 ) -> dict:
        if not 1 <= iteraciones <= 10:
            raise ValueError("iteraciones entre 1 y 10")
        if not 1 <= max_acciones_total <= 1000:
            raise ValueError("max_acciones_total entre 1 y 1000")
        """Corre el plan pendiente y entrega informe + JSON benchmark."""
        inicio = time.monotonic()
        encargo = self.estado.obtener_encargo(encargo_id)
        if encargo.detenido:
            raise ValueError(
                "encargo detenido por parada global; reanúdalo antes "
                "de correr")
        placeholders = placeholders_sin_confirmar(
            self.orquestador.contrato_de(encargo_id))
        if placeholders and not simulacion:
            # Guardarraíl W10: real con datos de ejemplo solo puede
            # abortar o tocar lo que no es; se bloquea sin gasto.
            mensaje = mensaje_placeholders(placeholders)
            self.orquestador.registrar_evento(
                encargo_id, "corrida_abortada_placeholders", mensaje,
                {"placeholders_sin_sustituir": placeholders})
            raise ValueError(mensaje)
        self.orquestador.generar_plan(encargo_id)
        self.orquestador.registrar_evento(
            encargo_id, "corrida_inicio",
            "Corrida " + ("en simulación" if simulacion
                          else "real en sandbox")
            + f" del encargo {encargo_id}" + (
                " [SIMULACIÓN con datos de ejemplo sin sustituir: "
                + ", ".join(x["valor"] for x in placeholders) + "]"
                if placeholders else ""),
            {"simulacion": simulacion, "iteraciones": iteraciones,
             "max_acciones_total": max_acciones_total,
             "distribuidor": distribuidor,
             "concurrencia": concurrencia,
             "placeholders_sin_sustituir": placeholders})
        tareas = [t for t in self.estado.listar_tareas(encargo_id)
                  if t.estado in ("pendiente", "en_curso")
                  and t.fase in ("recon", "web", "movil")]
        orden = {"recon": 0, "web": 1, "movil": 2}
        tareas.sort(key=lambda t: (orden[t.fase], t.id))
        egress = None
        if not simulacion and self.aplicador_egress is not None:
            egress = self._aplicar_egress(encargo_id)
        if not simulacion:
            self._verificar_objetivos(encargo_id, tareas)
        resultados: list[dict] = []
        parcial = False
        presupuesto_acciones = [max_acciones_total]
        contexto_acumulado: list[dict] = []
        ejecutadas_global: set = set()
        for tarea in tareas:
            try:
                if tarea.fase == "movil":
                    resultados.append(self._fase_movil(
                        encargo_id, tarea, simulacion,
                        presupuesto_acciones=presupuesto_acciones))
                elif distribuidor:
                    resultados.append(self._ejecutar_tarea_distribuidor(
                        encargo_id, tarea, simulacion,
                        iteraciones=iteraciones,
                        presupuesto_acciones=presupuesto_acciones,
                        contexto_acumulado=contexto_acumulado,
                        ejecutadas_global=ejecutadas_global,
                        concurrencia=concurrencia))
                else:
                    resultados.append(self._ejecutar_tarea(
                        encargo_id, tarea, simulacion,
                        iteraciones=iteraciones,
                        presupuesto_acciones=presupuesto_acciones,
                        contexto_acumulado=contexto_acumulado,
                        ejecutadas_global=ejecutadas_global))
            except PresupuestoAgotado as exc:
                parcial = True
                self.estado.actualizar_tarea(
                    tarea.id, estado="pendiente")
                self.orquestador.registrar_evento(
                    encargo_id, "corrida_parcial",
                    f"Corrida parcial por tope de gasto: {exc}",
                    {"tarea": tarea.id})
                break
        # Fase 10.2: diagnóstico de sondas NoSQL/SSRF en informe/JSON.
        todas = [a for r in resultados for a in r.get("acciones", [])]
        # Sin huella Juice Shop el diagnóstico NoSQL/SSRF de la
        # cadena de laboratorio no aplica: no se emite (informe
        # de Pulso Deportivo, encargo 21).
        aplica_juice = simulacion or bool(
            self._cobertura_web.get("juice_shop_detectado"))
        diagnostico = diagnostico_sondas(todas) if aplica_juice else []
        if aplica_juice:
            self.orquestador.registrar_evento(
                encargo_id, "diagnostico_sondas",
                "Diagnóstico de sondas NoSQL/SSRF (Fase 10.2): "
                f"{len(diagnostico)} entradas",
                {"sondas": diagnostico,
                 "cadena": self._diagnostico_cadena})
        # Reporte: informe + JSON propio, también en simulación.
        informe = Reporte(self.orquestador).guardar_informe(
            encargo_id, ruta_informe)
        for tarea in self.estado.listar_tareas(encargo_id):
            if tarea.fase == "reporte" and tarea.estado in (
                    "pendiente", "en_curso"):
                decision = self.orquestador.proponer_accion(
                    encargo_id, tarea.host, tarea.accion,
                    puerto=tarea.puerto)
                self.estado.actualizar_tarea(
                    tarea.id,
                    estado="completada" if decision.permitido
                    else "denegada",
                    resultado={"informe": str(informe)}
                    if decision.permitido
                    else {"motivo": decision.motivo})
        duracion_min = round((time.monotonic() - inicio) / 60, 3)
        uso = self.estado.uso_llm(encargo_id)
        hallazgos = self.estado.listar_hallazgos(encargo_id)
        datos_json = {
            "nombre": "Optimus Prime",
            "encargo": encargo.nombre,
            "simulacion": simulacion,
            "egress": egress,
            "iteraciones": iteraciones,
            "distribuidor": distribuidor,
            "concurrencia": concurrencia if distribuidor else None,
            "acciones_totales": max_acciones_total
                - presupuesto_acciones[0],
            "costo_usd": uso["gastado_usd"],
            "duracion_min": duracion_min,
            "hallazgos": [
                {"titulo": h.titulo, "severidad": h.severidad,
                 "cwe": h.cwe, "host": h.host, "puerto": h.puerto,
                 "evidencia": h.evidencia,
                 "con_evidencia": bool(h.evidencia.strip()),
                 "forma_ataque": forma_de_ataque({
                     "titulo": h.titulo, "cwe": h.cwe,
                     "host": h.host, "puerto": h.puerto,
                     "evidencia": h.evidencia}),
                 "defensa": paquete_defensa({
                     "titulo": h.titulo, "severidad": h.severidad,
                     "cwe": h.cwe})}
                for h in hallazgos],
            "diagnostico_sondas": diagnostico,
            "cobertura_web": self._cobertura_web,
            "cobertura_movil": self._cobertura_movil,
            "diagnostico_cadena": self._diagnostico_cadena,
            "grafo": sincronizar_grafo(self.estado, encargo_id),
        }
        destino_json = Path(ruta_json)
        destino_json.parent.mkdir(parents=True, exist_ok=True)
        destino_json.write_text(
            json.dumps(datos_json, ensure_ascii=False, indent=2),
            encoding="utf-8")
        if not parcial:
            self.orquestador._quizas_completar(encargo_id)
        resumen = {
            "encargo_id": encargo_id,
            "simulacion": simulacion,
            "egress": egress,
            "parcial": parcial,
            "distribuidor": distribuidor,
            "iteraciones": iteraciones,
            "acciones_totales": max_acciones_total
                - presupuesto_acciones[0],
            "tareas": resultados,
            "hallazgos": len(hallazgos),
            "cobertura_web": self._cobertura_web,
            "cobertura_movil": self._cobertura_movil,
            "costo_usd": uso["gastado_usd"],
            "duracion_min": duracion_min,
            "informe": str(informe),
            "json": str(destino_json),
        }
        # W22: instantánea de hallazgos para comparar corridas después.
        from .comparar import snapshot_hallazgos
        self.orquestador.registrar_evento(
            encargo_id, "corrida_fin",
            f"Corrida {'parcial' if parcial else 'completa'}: "
            f"{len(hallazgos)} hallazgos, "
            f"US${uso['gastado_usd']:.4f}, informe en {informe}",
            {"simulacion": simulacion, "parcial": parcial,
             "hallazgos": len(hallazgos),
             "costo_usd": uso["gastado_usd"],
             "snapshot_hallazgos": snapshot_hallazgos(
                 self.estado, encargo_id)})
        # W25: avisos de pentest continuo (hallazgos nuevos, gasto 80/95%).
        try:
            from . import alertas as _alertas
            _alertas.generar_alertas_corrida(self.estado, encargo_id)
        except Exception:  # noqa: BLE001 — un aviso nunca frena la corrida
            pass
        return resumen
