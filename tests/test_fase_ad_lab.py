"""Fase AD-Lab: laboratorio Samba reproducible y benchmark."""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "lab/ad/benchmark"))
from comparar import comparar  # noqa: E402
from optimus import __version__  # noqa: E402
from optimus.contrato import cargar_contrato  # noqa: E402
from optimus.ejecutor_sandbox import validar_argv  # noqa: E402
from optimus.red_ad import acciones_red_interna  # noqa: E402


def leer(ruta):
    return (RAIZ / ruta).read_text(encoding="utf-8")


class TestADLab(unittest.TestCase):
    def test_compose_aislado_sin_puertos_y_acotado(self):
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        self.assertIn("internal: true", compose)
        self.assertIn("10.77.10.0/28", compose)
        self.assertIn("ipv4_address: 10.77.10.10", compose)
        self.assertNotIn("ports:", compose)
        self.assertNotIn("0.0.0.0", compose)
        self.assertIn("mem_limit: 1536m", compose)
        # AD-Lab.11: secreto de Compose sin uid/gid/mode (Swarm).
        self.assertIn("- optimus-ldap-password", compose)
        self.assertIn("privileged: true", compose)

    def test_subnet_contiene_dc_sandbox_y_gateway(self):
        # Regresión AD-Lab.2: 10.77.10.0/29 no contiene el DC .10 y
        # Docker rechazaba el endpoint en el VPS.
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        subnet = ipaddress.ip_network(
            re.search(r"subnet:\s*(\S+)", compose).group(1))
        gateway = ipaddress.ip_address(
            re.search(r"gateway:\s*(\S+)", compose).group(1))
        direcciones = [ipaddress.ip_address(ip) for ip in
                       re.findall(r"ipv4_address:\s*(\S+)", compose)]
        self.assertEqual(subnet, ipaddress.ip_network("10.77.10.0/28"))
        self.assertEqual(
            direcciones,
            [ipaddress.ip_address("10.77.10.10"),
             ipaddress.ip_address("10.77.10.11")])
        for direccion in [gateway, *direcciones]:
            self.assertIn(direccion, subnet)
            self.assertNotIn(direccion,
                             (subnet.network_address,
                              subnet.broadcast_address))
        self.assertEqual(len({gateway, *direcciones}), 3)

    def test_secretos_generados_e_ignorados(self):
        gitignore = leer(".gitignore")
        self.assertIn("lab/ad/.lab-secrets/", gitignore)
        self.assertIn("lab/ad/resultados/", gitignore)
        script = leer("lab/ad/scripts/generar-secretos.sh")
        self.assertIn("openssl rand", script)
        self.assertIn("chmod 600", script)
        for ruta in (RAIZ / "lab/ad").rglob("*"):
            if ruta.is_file():
                texto = ruta.read_text(encoding="utf-8", errors="ignore")
                self.assertNotIn("OPTIMUS_AD_ADMIN_PASSWORD=Lab-", texto)

    def test_semilla_completa(self):
        semilla = leer("lab/ad/scripts/semilla.sh")
        for texto in ("svc_sql", "sin_preauth", "delega_total",
                      "delega_svc", "admin_lab", "pass_no_requerida",
                      "Helpdesk Lab", "WS01", "SRV01", "spn add",
                      "delegation for-any-service", "gpo create",
                      "4194304", "Domain Admins"):
            self.assertIn(texto, semilla)
        entrada = leer("lab/ad/scripts/entrypoint.sh")
        self.assertIn("domain provision", entrada)
        self.assertIn("server min protocol = NT1", entrada)
        self.assertIn("guest ok = yes", entrada)

    def test_semilla_instrumentada_sin_sam_ldb_directo(self):
        # Regresión AD-Lab.7: en el VPS la semilla abortaba con
        # "Aborted (core dumped)" en los 5 intentos sin decir el paso.
        # Cada paso lleva etiqueta [semilla] en stderr, sin set -x ni
        # claves impresas, y el UAC se aplica por LDAP autenticado en
        # vez de modificar sam.ldb en directo con python-ldb mientras
        # Samba corre (causa probable del abort).
        semilla = leer("lab/ad/scripts/semilla.sh")
        for texto in ("[semilla]", "paso \"usuario-crear",
                      "paso \"uac-ldap", "paso \"gpo-crear",
                      "ldapmodify", "ldapsearch", "PWFILE",
                      "chmod 600", "gpo-esperar-sysvol",
                      "gpo-verificar-enlace"):
            self.assertIn(texto, semilla)
        self.assertNotIn("import ldb", semilla)
        self.assertNotIn('Ldb(url=', semilla)
        self.assertNotRegex(semilla, r"(?m)^set -x")
        # La clave de administrador va en archivo 600 (-y), no en argv.
        self.assertIn('-y "$PWFILE"', semilla)
        self.assertNotIn('-w "$OPTIMUS_AD_ADMIN_PASSWORD"', semilla)

    def test_semilla_verifica_estado_tras_cada_paso(self):
        # AD-Lab.7: nada de || true sin comprobar; OU, usuarios,
        # grupos, miembros, equipos, SPN, delegaciones, UAC y GPO se
        # verifican por LDAP/samba-tool tras crearlos.
        semilla = leer("lab/ad/scripts/semilla.sh")
        for texto in ("existe_dn", "group listmembers",
                      "computer list", "spn list",
                      "msDS-AllowedToDelegateTo", "atributo_entero",
                      "gpo getlink", "ERROR paso="):
            self.assertIn(texto, semilla)

    def test_semilla_idempotente_miembros_y_equipos(self):
        # Regresión AD-Lab.8: al reintentar sobre el dominio ya
        # sembrado a medias, addmembers respondía "Attribute member
        # already exists" y computer create WS01 "already exists"
        # era fatal (paso=equipo-crear) porque la verificación
        # buscaba "WS01" exacto y computer list devuelve "WS01$".
        # Miembro presente y equipo existente = éxito verificado.
        semilla = leer("lab/ad/scripts/semilla.sh")
        for texto in ("nombre_en_lista", "es_miembro", "existe_equipo",
                      "sAMAccountName=", "ya es miembro", "ya existe"):
            self.assertIn(texto, semilla)
        # La comprobación va antes del alta, no solo después.
        self.assertLess(semilla.index('if es_miembro "$grupo"'),
                        semilla.index("samba-tool group addmembers"))
        self.assertLess(semilla.index('if existe_equipo "$equipo"'),
                        semilla.index("samba-tool computer create"))
        # Ya no se busca el equipo exacto sin normalizar el $ final.
        self.assertNotIn('grep -qix "$equipo"', semilla)
        self.assertNotIn('grep -qix "$miembro"', semilla)

    def test_semilla_idempotente_spn_delegaciones_gpo(self):
        # AD-Lab.8: SPN, delegaciones y GPO también comprueban el
        # estado antes de crear; la GPO existente se reutiliza por
        # GUID (listall trae GUID y nombre en líneas distintas) y el
        # enlace ya hecho no se repite.
        semilla = leer("lab/ad/scripts/semilla.sh")
        for texto in ("existe_spn", "tiene_delegacion_servicio",
                      "bit_uac_activo", "guid_gpo", "gpo_enlazada",
                      "ya enlazada", "ya activa"):
            self.assertIn(texto, semilla)
        self.assertLess(semilla.index("if existe_spn; then"),
                        semilla.index("samba-tool spn add"))
        self.assertLess(semilla.index("if tiene_delegacion_servicio; then"),
                        semilla.index("samba-tool delegation add-service"))
        self.assertLess(semilla.index("guid=$(guid_gpo)"),
                        semilla.index("samba-tool gpo create"))
        self.assertLess(semilla.index("if gpo_enlazada; then"),
                        semilla.index("samba-tool gpo setlink"))

    def test_gpo_con_credenciales_admin_sin_argv(self):
        # Regresión AD-Lab.9: en el VPS, gpo create sin credenciales
        # devolvía un GUID pero setlink respondía "does not exist"
        # (GUID fantasma). Los comandos gpo van con -U administrator
        # y la clave por PASSWD_FILE (archivo 600), nunca en argv.
        semilla = leer("lab/ad/scripts/semilla.sh")
        for texto in ('PASSWD_FILE="$PWFILE" samba-tool gpo create',
                      'PASSWD_FILE="$PWFILE" samba-tool gpo setlink',
                      'PASSWD_FILE="$PWFILE" samba-tool gpo listall',
                      'PASSWD_FILE="$PWFILE" samba-tool gpo show',
                      "-U administrator"):
            self.assertIn(texto, semilla)
        self.assertNotIn("--password", semilla)
        self.assertNotIn('administrator%', semilla)
        self.assertNotIn('-U "$OPTIMUS_AD_ADMIN_PASSWORD"', semilla)

    def test_gpo_verificada_antes_de_enlazar(self):
        # AD-Lab.9: no se enlaza un GUID sin verificar en listall
        # (GUID+nombre) y show; el fantasma se diagnostica con
        # sysvolcheck, se descarta solo esa GPO y se recrea.
        semilla = leer("lab/ad/scripts/semilla.sh")
        for texto in ("gpo_verificada", "esperar_gpo_verificada",
                      "descartar_gpo_fantasma", "ntacl sysvolcheck",
                      "gpo-diagnostico", "gpo-crear verificada"):
            self.assertIn(texto, semilla)
        self.assertLess(semilla.index("esperar_gpo_verificada"),
                        semilla.index('paso "gpo-enlazar'))

    def test_dockerfile_paquetes_provision_gpo_sysvol(self):
        # Regresión AD-Lab.4: con --no-install-recommends faltaba
        # samba-ad-provision (esquema AD_DS_*.ldf) y el provision del
        # VPS fallaba. Los demás Recommends del DC que sí se usan
        # quedan nombrados; los de host no entran.
        dockerfile = leer("lab/ad/Dockerfile.samba-ad")
        self.assertIn("--no-install-recommends", dockerfile)
        instalacion = dockerfile.split("apt-get install", 1)[1]
        instalacion = instalacion.split("rm -rf", 1)[0]
        paquetes = set(re.findall(r"[a-z0-9][a-z0-9+.-]*", instalacion))
        for paquete in ("samba", "samba-ad-dc", "samba-ad-provision",
                        "samba-vfs-modules", "winbind", "krb5-user",
                        "ldb-tools", "ldap-utils", "smbclient",
                        "python3-ldb", "python3-gpg", "attr", "acl"):
            self.assertIn(paquete, paquetes)
        for paquete in ("libnss-winbind", "libpam-winbind", "bind9",
                        "logrotate"):
            self.assertNotIn(paquete, paquetes)

    def test_contrato_ad_valido_y_sin_dominio_publico(self):
        contrato = cargar_contrato(
            str(RAIZ / "examples/contrato-ad-lab.json"))
        valores = [o.valor for o in contrato.objetivos]
        self.assertIn("10.77.10.10", valores)
        self.assertIn("10.77.10.0/28", valores)
        self.assertEqual(set(contrato.acciones_permitidas),
                         {"reconocimiento", "reporte"})

    def test_scripts_sintaxis(self):
        for ruta in sorted((RAIZ / "lab/ad/scripts").glob("*.sh")):
            resultado = subprocess.run(
                ["bash", "-n", str(ruta)], capture_output=True,
                text=True)
            self.assertEqual(resultado.returncode, 0,
                             f"{ruta}: {resultado.stderr}")

    def test_benchmark_sintetico_detecta_todo(self):
        esperado = json.loads(
            leer("lab/ad/benchmark/esperado.json"))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "nmap.txt").write_text(
                "Nmap scan report for dc01 (10.77.10.10)\n"
                "53/tcp open domain\n88/tcp open kerberos-sec\n"
                "389/tcp open ldap\n445/tcp open microsoft-ds\n"
                "636/tcp open ldapssl\n3268/tcp open ldap\n"
                "| smb-security-mode: message_signing: disabled\n"
                "| smb-protocols: SMBv1 NT LM 0.12\n"
                "| ldap-rootdse: namingContexts: DC=lab\n",
                encoding="utf-8")
            (base / "directorio.ldif").write_text(
                "dn: CN=svc_sql,OU=Laboratorio,DC=lab\n"
                "objectClass: user\nsAMAccountName: svc_sql\n"
                "userAccountControl: 66048\n"
                "servicePrincipalName: MSSQLSvc/srv01:1433\n"
                "description: password=LabFake-NoUsar-123\n\n"
                "dn: CN=sin_preauth,OU=Laboratorio,DC=lab\n"
                "objectClass: user\nsAMAccountName: sin_preauth\n"
                "userAccountControl: 4194816\n\n"
                "dn: CN=delega_total,OU=Laboratorio,DC=lab\n"
                "objectClass: user\nsAMAccountName: delega_total\n"
                "userAccountControl: 524800\n\n"
                "dn: CN=delega_svc,OU=Laboratorio,DC=lab\n"
                "objectClass: user\nsAMAccountName: delega_svc\n"
                "userAccountControl: 16777472\n"
                "msDS-AllowedToDelegateTo: MSSQLSvc/srv01\n\n"
                "dn: CN=pass_no_requerida,OU=Laboratorio,DC=lab\n"
                "objectClass: user\n"
                "sAMAccountName: pass_no_requerida\n"
                "userAccountControl: 544\n\n"
                "dn: CN=admin_lab,OU=Laboratorio,DC=lab\n"
                "objectClass: user\nsAMAccountName: admin_lab\n"
                "userAccountControl: 66048\nadminCount: 1\n\n"
                "dn: CN=GPO,CN=Policies,DC=lab\n"
                "objectClass: groupPolicyContainer\n"
                "sAMAccountName: Laboratorio inseguro\n"
                "gPCFileSysPath: \\\\dc01\\sysvol\\lab\\Policies\\GPO\n",
                encoding="utf-8")
            resultado = comparar(base, esperado)
        self.assertEqual(resultado["detectados"],
                         resultado["esperados"], resultado)
        self.assertEqual(resultado["cobertura_pct"], 100.0)

    def test_nmap_sin_file_capabilities_ni_privilegios(self):
        # Regresión AD-Lab.5: en el VPS, nmap moría al exec con
        # «Operation not permitted». Kali instala /usr/lib/nmap/nmap
        # con file capabilities y el sandbox corre con
        # no-new-privileges + cap_drop: ALL, así que el kernel
        # rechaza el binario. La corrección quita las capabilities
        # en la imagen y fuerza TCP connect sin privilegios; no se
        # concede NET_RAW ni se quita no-new-privileges.
        dockerfile = leer("sandbox/Dockerfile.kali")
        self.assertIn("libcap2-bin", dockerfile)
        self.assertIn("setcap -r /usr/lib/nmap/nmap", dockerfile)
        self.assertIn('test -z "$(getcap /usr/lib/nmap/nmap)"',
                      dockerfile)
        for paquete in ("nmap", "ldap-utils", "smbclient", "dnsutils"):
            self.assertIn(paquete, dockerfile)
        compose = leer("docker-compose.sandbox.yml")
        self.assertIn("no-new-privileges:true", compose)
        self.assertIn("cap_drop:", compose)
        self.assertNotIn("NET_RAW", compose)
        corrida = leer("lab/ad/scripts/corrida.sh")
        self.assertIn("nmap --unprivileged -sT -sV", corrida)
        for herramienta in ("dig @10.77.10.10", "ldapsearch -x",
                            "smbclient -N", "smbclient"):
            self.assertIn(herramienta, corrida)
        contrato = cargar_contrato(
            str(RAIZ / "examples/contrato-ad-lab.json"))
        nmaps = [a for a in acciones_red_interna(contrato)["acciones"]
                 if a[0] == "nmap"]
        self.assertTrue(nmaps)
        for argv in nmaps:
            self.assertIn("--unprivileged", argv)
            self.assertIn("-sT", argv)
            self.assertNotIn("-sS", argv)
            validar_argv(argv)

    def test_version_y_readme_w5_ad_lab(self):
        self.assertEqual(__version__, "0.40.0")
        self.assertIn("Fase AD-Lab", leer("README.md"))
        self.assertIn("AD-Lab", leer("README.en.md"))
        self.assertIn("doce", leer("README.md").lower())




class TestADLab1Rutas(unittest.TestCase):
    def test_env_file_resuelve_desde_raiz_y_lab_ad(self):
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        self.assertIn("${OPTIMUS_AD_LAB_DIR:-lab/ad}/.lab-secrets/ad.env", compose)
        self.assertNotIn("- .lab-secrets/ad.env", compose)
        for cwd in (RAIZ, RAIZ / "lab/ad"):
            salida = subprocess.run(
                ["bash", "-c", 'source lab/ad/scripts/comun.sh 2>/dev/null || source scripts/comun.sh; printf %s "$OPTIMUS_AD_LAB_DIR/.lab-secrets/ad.env"'],
                cwd=cwd, capture_output=True, text=True)
            self.assertEqual(salida.returncode, 0, salida.stderr)
            self.assertEqual(Path(salida.stdout), RAIZ / "lab/ad/.lab-secrets/ad.env")

    def test_migracion_secretos_legado_sin_sobrescribir(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp); scripts = raiz / "lab/ad/scripts"; scripts.mkdir(parents=True)
            shutil.copy(RAIZ / "lab/ad/scripts/comun.sh", scripts)
            legado = raiz / ".lab-secrets"; legado.mkdir(); (legado / "ad.env").write_text("viejo")
            canon = raiz / "lab/ad/.lab-secrets"; canon.mkdir(parents=True); (canon / "optimus-ldap-password").write_text("actual")
            (legado / "optimus-ldap-password").write_text("legado")
            r = subprocess.run(["bash", "-c", "source lab/ad/scripts/comun.sh; optimus_ad_migrar_secretos"], cwd=raiz, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((canon / "ad.env").read_text(), "viejo")
            self.assertEqual((canon / "optimus-ldap-password").read_text(), "actual")

    def test_detener_y_corrida_sin_lab(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "docker"; fake.write_text("#!/bin/sh\nexit 1\n"); fake.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}")
            d = subprocess.run(["bash", str(RAIZ / "lab/ad/scripts/detener.sh")], cwd=RAIZ / "lab/ad", env=env, capture_output=True, text=True)
            self.assertEqual(d.returncode, 0, d.stderr); self.assertIn("ya estaba detenido", d.stdout)
            c = subprocess.run(["bash", "lab/ad/scripts/corrida.sh"], cwd=RAIZ, env=env, capture_output=True, text=True)
            self.assertNotEqual(c.returncode, 0); self.assertIn("levantar.sh", c.stderr)


FAKE_DOCKER = """#!/usr/bin/env python3
import os, sys
from pathlib import Path
estado = Path(os.environ["FAKE_STATE"])
(estado / "log").open("a").write(" ".join(sys.argv[1:]) + "\\n")
args = sys.argv[1:]
def cont(nombre): return estado / "containers" / nombre
if args[:2] == ["container", "inspect"]:
    nombre = args[-1]
    if not cont(nombre).exists(): sys.exit(1)
    fmt = args[args.index("-f") + 1] if "-f" in args else ""
    if "Networks" in fmt: print((estado / "containers" / (nombre + ".networks")).read_text())
    elif "Mounts" in fmt: print((estado / "containers" / (nombre + ".mounts")).read_text())
    else: print("{}")
elif args[:2] == ["network", "inspect"]:
    red = estado / "network"
    if not red.exists(): sys.exit(1)
    subnet, adjuntos = red.read_text().split("|", 1)
    fmt = args[args.index("-f") + 1] if "-f" in args else ""
    if "Subnet" in fmt: print(subnet)
    elif "Containers" in fmt: print(adjuntos)
    else: print("{}")
elif args[0] == "stop":
    if not cont(args[-1]).exists(): sys.exit(1)
elif args[0] == "rm":
    nombre = args[-1]
    if not cont(nombre).exists(): sys.exit(1)
    for sufijo in ("", ".networks", ".mounts"):
        f = estado / "containers" / (nombre + sufijo)
        if f.exists(): f.unlink()
elif args[:2] == ["network", "rm"]:
    red = estado / "network"
    if not red.exists(): sys.exit(1)
    if red.read_text().split("|", 1)[1].strip(): sys.exit(1)
    red.unlink()
elif args[:2] == ["volume", "inspect"]:
    sys.exit(0 if (estado / "volumes" / args[-1]).exists() else 1)
elif args[:2] == ["volume", "rm"]:
    f = estado / "volumes" / args[-1]
    if not f.exists(): sys.exit(1)
    f.unlink()
else:
    sys.exit(1)
"""


class TestADLab3Huerfanos(unittest.TestCase):
    """AD-Lab.3: sandbox huérfano desconectado tras fallo de red."""

    def _entorno(self, tmp, contenedores=None, red=None, volumenes=()):
        estado = Path(tmp) / "estado"
        (estado / "containers").mkdir(parents=True)
        (estado / "volumes").mkdir()
        (estado / "log").write_text("")
        for nombre, (redes, montajes) in (contenedores or {}).items():
            (estado / "containers" / nombre).write_text("x")
            (estado / "containers" / (nombre + ".networks")).write_text(redes)
            (estado / "containers" / (nombre + ".mounts")).write_text(montajes)
        if red is not None:
            (estado / "network").write_text(red)
        for volumen in volumenes:
            (estado / "volumes" / volumen).write_text("x")
        fake = Path(tmp) / "docker"
        fake.write_text(FAKE_DOCKER); fake.chmod(0o755)
        env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                   FAKE_STATE=str(estado))
        return estado, env

    def _correr(self, env, funcion):
        return subprocess.run(
            ["bash", "-c", f"source lab/ad/scripts/comun.sh; {funcion}"],
            cwd=RAIZ, env=env, capture_output=True, text=True)

    def test_limpiar_huerfano_desconectado_y_red_vacia(self):
        with tempfile.TemporaryDirectory() as tmp:
            estado, env = self._entorno(
                tmp,
                {"optimus-sandbox": ('{"optimus-sandbox-net":{}}',
                                     '[{"Destination":"/run/secrets/optimus-ldap-password"}]')},
                red="10.77.10.0/28|")
            r = self._correr(env, "optimus_ad_limpiar_huerfanos")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse((estado / "containers/optimus-sandbox").exists())
            self.assertFalse((estado / "network").exists())
            self.assertNotIn("volume", (estado / "log").read_text())

    def test_detener_retira_huerfano_del_lab(self):
        with tempfile.TemporaryDirectory() as tmp:
            estado, env = self._entorno(
                tmp,
                {"optimus-sandbox": ('{"optimus-sandbox-net":{}}',
                                     '[{"Destination":"/run/secrets/optimus-ldap-password"}]')})
            r = subprocess.run(["bash", "lab/ad/scripts/detener.sh"], cwd=RAIZ,
                               env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("huérfano optimus-sandbox", r.stdout)
            self.assertFalse((estado / "containers/optimus-sandbox").exists())

    def test_detener_no_toca_sandbox_ajeno(self):
        with tempfile.TemporaryDirectory() as tmp:
            estado, env = self._entorno(
                tmp,
                {"optimus-sandbox": ('{"optimus-sandbox-net":{}}',
                                     '[{"Destination":"/trabajo"}]')})
            r = subprocess.run(["bash", "lab/ad/scripts/detener.sh"], cwd=RAIZ,
                               env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("ya estaba detenido", r.stdout)
            self.assertTrue((estado / "containers/optimus-sandbox").exists())
            log = (estado / "log").read_text()
            self.assertNotIn("stop", log); self.assertNotIn("rm -f", log)

    def test_red_subred_vieja_se_retira_con_sus_contenedores(self):
        with tempfile.TemporaryDirectory() as tmp:
            estado, env = self._entorno(
                tmp,
                {"optimus-ad-dc": ('{"optimus-ad-lab-net":{}}', "[]")},
                red="10.77.10.0/29|")
            r = self._correr(env, "optimus_ad_limpiar_huerfanos")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse((estado / "containers/optimus-ad-dc").exists())
            self.assertFalse((estado / "network").exists())

    def test_red_con_ajeno_no_se_toca(self):
        with tempfile.TemporaryDirectory() as tmp:
            estado, env = self._entorno(tmp, red="10.77.10.0/29|otro-contenedor ")
            r = self._correr(env, "optimus_ad_limpiar_huerfanos")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("contenedor ajeno", r.stderr)
            self.assertTrue((estado / "network").exists())
            self.assertNotIn("network rm", (estado / "log").read_text())

    def test_reset_solo_volumenes_ad(self):
        with tempfile.TemporaryDirectory() as tmp:
            estado, env = self._entorno(
                tmp,
                {"optimus-ad-dc": ('{"optimus-ad-lab-net":{}}', "[]"),
                 "optimus-sandbox": ('{"optimus-ad-lab-net":{}}', "[]")},
                red="10.77.10.0/28|optimus-ad-dc optimus-sandbox ",
                volumenes=("optimus-ad-lab-data", "optimus-ad-lab-etc",
                           "optimus-ad-lab-share", "optimus-trabajo"))
            # El fake no vacía adjuntos al borrar contenedores: simular
            # que Docker ya los desconectó antes de quitar la red.
            r = self._correr(env, "optimus_ad_limpiar_reset")
            if r.returncode != 0:
                (estado / "network").write_text("10.77.10.0/28|")
                r = self._correr(env, "optimus_ad_limpiar_reset")
            self.assertEqual(r.returncode, 0, r.stderr)
            for volumen in ("optimus-ad-lab-data", "optimus-ad-lab-etc",
                            "optimus-ad-lab-share"):
                self.assertFalse((estado / "volumes" / volumen).exists())
            self.assertTrue((estado / "volumes/optimus-trabajo").exists())
            self.assertNotIn("optimus-trabajo", (estado / "log").read_text())

    def test_levantar_recrea_y_reset_sin_down_volumes(self):
        levantar = leer("lab/ad/scripts/levantar.sh")
        self.assertIn("optimus_ad_limpiar_huerfanos", levantar)
        self.assertIn("--force-recreate --remove-orphans", levantar)
        self.assertLess(levantar.index("optimus_ad_limpiar_huerfanos"),
                        levantar.index("optimus_ad_compose up"))
        reset = leer("lab/ad/scripts/reset.sh")
        self.assertIn("optimus_ad_limpiar_reset", reset)
        self.assertNotIn("down --volumes", reset)


FAKE_DOCKER_CAIDO = """#!/usr/bin/env python3
import sys
args = sys.argv[1:]
if args[:2] == ["container", "inspect"]:
    nombre = args[-1]
    if nombre != "optimus-ad-dc":
        sys.exit(1)
    fmt = args[args.index("-f") + 1] if "-f" in args else ""
    if "ExitCode" in fmt:
        print("status=exited running=false exit=1 oom=false "
              "error= started=x finished=y restarts=0 health=unhealthy")
    elif "Networks" in fmt:
        print("{}")
    elif "Mounts" in fmt:
        print("[]")
    elif "Running" in fmt:
        print("false")
    else:
        print("{}")
elif args[0] == "logs":
    print("ERROR: la semilla AD fallo tras 5 intentos")
    print("Admin password: Lab-0123456789abcdef0123456789abcdef!Aa1")
elif args[0] == "stats":
    print("optimus-ad-dc 0B / 0B 0.00%")
elif args[0] in ("stop", "rm"):
    pass
else:
    sys.exit(1)
"""


class TestADLab6Diagnostico(unittest.TestCase):
    """AD-Lab.6: healthy prematuro, DC que sale y logs que se perdian."""

    def _entorno_caido(self, tmp):
        fake = Path(tmp) / "docker"
        fake.write_text(FAKE_DOCKER_CAIDO); fake.chmod(0o755)
        diag = Path(tmp) / "resultados/diagnostico-ad.log"
        env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                   OPTIMUS_AD_DIAGNOSTICO=str(diag))
        return diag, env

    def test_health_exige_semilla_y_levantar_estabilidad(self):
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        self.assertIn("test -f /var/lib/samba/.optimus-ad-listo", compose)
        entrada = leer("lab/ad/scripts/entrypoint.sh")
        self.assertIn("rm -f /var/lib/samba/.optimus-ad-listo", entrada)
        self.assertIn("touch /var/lib/samba/.optimus-ad-listo", entrada)
        self.assertIn("reintento $intento/5", entrada)
        self.assertLess(entrada.index("optimus-ad-semilla"),
                        entrada.index("touch /var/lib/samba/.optimus-ad-listo"))
        levantar = leer("lab/ad/scripts/levantar.sh")
        self.assertIn("comprobando estabilidad", levantar)
        self.assertIn("salio antes de quedar sano", levantar)
        self.assertIn("optimus_ad_fallar_con_diagnostico", levantar)

    def test_corrida_dc_caido_guarda_diagnostico_redactado(self):
        with tempfile.TemporaryDirectory() as tmp:
            diag, env = self._entorno_caido(tmp)
            r = subprocess.run(["bash", "lab/ad/scripts/corrida.sh"],
                               cwd=RAIZ, env=env, capture_output=True,
                               text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("diagnostico-ad.log", r.stderr)
            self.assertIn("exit=1", r.stderr)
            self.assertIn("semilla AD fallo", r.stderr)
            self.assertTrue(diag.is_file())
            contenido = diag.read_text()
            self.assertIn("oom=false", contenido)
            self.assertNotIn("Lab-0123456789abcdef", contenido)
            self.assertNotIn("Lab-0123456789abcdef", r.stderr)
            self.assertIn("<redacted>", contenido)

    def test_detener_conserva_diagnostico_antes_de_borrar(self):
        with tempfile.TemporaryDirectory() as tmp:
            diag, env = self._entorno_caido(tmp)
            r = subprocess.run(["bash", "lab/ad/scripts/detener.sh"],
                               cwd=RAIZ, env=env, capture_output=True,
                               text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Diagnostico guardado", r.stdout)
            self.assertTrue(diag.is_file())
            contenido = diag.read_text()
            self.assertIn("antes de detener", contenido)
            self.assertIn("exit=1", contenido)
            self.assertNotIn("Lab-0123456789abcdef", contenido)

    def test_verificar_exige_running_no_solo_existencia(self):
        verificar = leer("lab/ad/scripts/verificar.sh")
        self.assertIn("State.Running", verificar)
        self.assertIn("salio durante la verificacion", verificar)
        self.assertLess(verificar.index("State.Running"),
                        verificar.index("OK: DC sano"))

if __name__ == "__main__":
    unittest.main()


class TestADLab11SecretoSandbox(unittest.TestCase):
    def test_compose_sin_uid_gid_mode_de_swarm(self):
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        for inutil in ('uid: "1000"', 'gid: "1000"', "mode: 0o400",
                       "source: optimus-", "target: optimus-"):
            self.assertNotIn(inutil, compose)
        for nombre in ("optimus-ldap-password", "optimus-smb-credentials"):
            self.assertIn(f"- {nombre}", compose)
            self.assertIn(
                f"file: ${{OPTIMUS_AD_LAB_DIR:-lab/ad}}/.lab-secrets/{nombre}",
                compose)
        self.assertIn('user: "0:0"', compose)
        self.assertIn("/run/optimus-secrets:rw,noexec,nosuid,nodev,size=64k,uid=1000,gid=1000,mode=0700", compose)
        for cap in ("SETUID", "SETGID"):
            self.assertIn(f"- {cap}", compose)
        self.assertNotIn("- CHOWN", compose)
        self.assertNotIn("- DAC_OVERRIDE", compose)

    def test_entrypoint_copia_0400_y_baja_privilegios(self):
        entry = leer("sandbox/entrypoint.sh")
        self.assertNotIn("install -o", entry)
        self.assertIn('cat "$ORIGEN/$nombre" | setpriv', entry)
        self.assertIn("umask 077", entry)
        self.assertIn('chmod 0400 "$1.tmp"', entry)
        self.assertNotIn('chmod 0700 "$DESTINO"', entry)
        self.assertNotIn('chown "$UID_USUARIO:$GID_USUARIO" "$DESTINO"', entry)
        self.assertIn("setpriv --reuid=", entry)
        self.assertIn("--clear-groups", entry)
        self.assertNotIn("--bounding-set=-all", entry)
        dockerfile = leer("sandbox/Dockerfile.kali")
        self.assertIn("useradd --uid 1000", dockerfile)
        self.assertIn("util-linux", dockerfile)
        self.assertIn("ENTRYPOINT", dockerfile)
        corrida = leer("lab/ad/scripts/corrida.sh")
        self.assertIn("-y /run/optimus-secrets/optimus-ldap-password", corrida)
        self.assertIn("-A /run/optimus-secrets/optimus-smb-credentials", corrida)
        self.assertNotIn("docker exec optimus-sandbox", corrida)
        self.assertIn("docker exec --user operador optimus-sandbox", corrida)


class TestADLab14EjecutorComoOperador(unittest.TestCase):
    def test_ejecutor_no_hereda_root_del_compose_ad(self):
        # El compose AD fija user 0:0 solo para el entrypoint; el
        # ejecutor del agente debe correr como operador o no lee los
        # secretos 0400 (root sin DAC_OVERRIDE) y correría como root.
        from optimus.ejecutor_sandbox import EjecutorSandbox
        from tests.test_fase5 import _entorno
        _, orq, encargo_id = _entorno()
        vistos = []
        ejecutor = EjecutorSandbox(
            orq, proceso=lambda argv, t: vistos.append(argv) or (0, ""))
        ejecutor.ejecutar(encargo_id, [
            "nmap", "--unprivileged", "-sT", "-Pn", "-n",
            "-p", "3000", "10.77.0.1"])
        self.assertTrue(vistos)
        self.assertEqual(vistos[0][:5], [
            "docker", "exec", "--user", "operador", "optimus-sandbox"])
        self.assertIn("user: \"0:0\"", leer("lab/ad/docker-compose.ad-lab.yml"))


class TestADLab15SinBoundingSet(unittest.TestCase):
    def test_entrypoint_no_exige_setpcap(self):
        # --bounding-set exige SETPCAP, retirado por cap_drop ALL:
        # en el VPS setpriv daba EPERM y el sandbox salía 127.
        entry = leer("sandbox/entrypoint.sh")
        comandos = [l for l in entry.splitlines()
                    if not l.lstrip().startswith("#")]
        self.assertFalse(any("--bounding-set" in l for l in comandos))
        self.assertIn("--inh-caps=-all", entry)
        self.assertIn("--ambient-caps=-all", entry)
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        self.assertNotIn("- SETPCAP", compose)


class TestADLab12TmpfsSinChmod(unittest.TestCase):
    def test_tmpfs_nace_de_operador_y_entrypoint_no_chmod_mount(self):
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        self.assertIn("uid=1000,gid=1000,mode=0700", compose)
        entry = leer("sandbox/entrypoint.sh")
        comandos=[l for l in entry.splitlines() if not l.lstrip().startswith("#")]
        # chmod solo sobre el temporal propio de operador, nunca
        # sobre la raíz del mount ni como root.
        self.assertFalse(any('chmod' in l and '$DESTINO' in l for l in comandos))
        self.assertNotIn('chown "$UID_USUARIO:$GID_USUARIO" "$DESTINO"', entry)
        # Sin FOWNER nuevo: cap_add sigue mínimo.
        self.assertNotIn("- FOWNER", compose)


class TestADLab13PipeSinDacOverride(unittest.TestCase):
    def test_root_no_toca_destino_y_pasa_por_pipe(self):
        entry = leer("sandbox/entrypoint.sh")
        comandos = "\n".join(
            l for l in entry.splitlines() if not l.lstrip().startswith("#"))
        # Root no stat/crea dentro del tmpfs 0700 de operador.
        self.assertNotIn('mkdir -p "$DESTINO"', comandos)
        self.assertNotIn('install ', comandos)
        self.assertIn('cat "$ORIGEN/$nombre" | setpriv', comandos)
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        self.assertNotIn("- DAC_OVERRIDE", compose)
        self.assertNotIn("- FOWNER", compose)
        self.assertNotIn("- CHOWN", compose)
