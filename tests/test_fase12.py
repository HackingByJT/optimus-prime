"""Fase 12: red interna/AD autorizada, fixtures sintéticos."""

import json
import tempfile
import unittest
from pathlib import Path

from optimus.contrato import validar_contrato
from optimus.ejecutor_sandbox import ArgvRechazado, validar_argv
from optimus.estado import Estado
from optimus.orquestador import Orquestador
from optimus.red_ad import (
    ErrorRedAD, acciones_ldap, acciones_red_interna, acciones_smb,
    analizar_importado, analizar_ldap, analizar_nmap_red,
    expandir_objetivos, importar_bloodhound, informe_markdown,
    registrar_resultado)


def contrato_red():
    return validar_contrato({
        "nombre": "Laboratorio AD",
        "autorizacion": {"referencia": "lab-propio",
                         "otorgada_por": "Enmanuel Adames",
                         "fecha": "2026-12-17"},
        "objetivos": [
            {"tipo": "cidr", "valor": "10.0.0.0/29",
             "puertos": [53, 88, 389, 445, 636, 3389, 5985]},
            {"tipo": "dominio", "valor": "lab.local"},
            {"tipo": "ip", "valor": "10.0.0.10"},
        ],
        "ventana": {"inicio": "2026-12-01T00:00:00-04:00",
                    "fin": "2027-12-31T23:59:59-04:00"},
        "acciones_permitidas": ["reconocimiento", "reporte"],
        "acciones_prohibidas": ["dos", "exfiltracion"],
        "limites": {"max_peticiones_por_segundo": 5},
    })


class TestPlanRed(unittest.TestCase):
    def test_expansion_cidr_acotada_y_truncado(self):
        contrato = validar_contrato({
            "nombre": "Lab", "autorizacion": {
                "referencia": "x", "otorgada_por": "y",
                "fecha": "2026-12-17"},
            "objetivos": [{"tipo": "cidr", "valor": "10.0.0.0/16"}],
            "ventana": {"inicio": "2026-12-01T00:00:00Z",
                        "fin": "2027-12-31T00:00:00Z"},
            "acciones_permitidas": ["reconocimiento"],
            "limites": {"max_peticiones_por_segundo": 5}})
        expansion = expandir_objetivos(contrato, max_hosts=8)
        self.assertEqual(len(expansion["hosts"]), 8)
        self.assertTrue(expansion["truncado"])
        with self.assertRaises(ErrorRedAD):
            expandir_objetivos(contrato, max_hosts=99999)

    def test_acciones_solo_contrato_y_validadas(self):
        plan = acciones_red_interna(contrato_red())
        self.assertFalse(plan["truncado"])
        for argv in plan["acciones"]:
            objetivo = validar_argv(argv)
            self.assertEqual(objetivo.accion, "reconocimiento")
        textos = [" ".join(a) for a in plan["acciones"]]
        self.assertTrue(any("ldap-rootdse" in t for t in textos))
        self.assertTrue(any("_ldap._tcp.dc._msdcs.lab.local" in t
                            for t in textos))
        self.assertFalse(any("10.0.0.99" in t for t in textos))

    def test_ldap_smb_sin_credenciales_en_argv(self):
        for argv in acciones_ldap("10.0.0.10", "DC=lab,DC=local",
                                  usuario="auditor@lab.local"):
            validar_argv(argv)
            self.assertNotIn("-w", argv)
        self.assertIn("/run/optimus-secrets/optimus-ldap-password",
                      acciones_ldap("10.0.0.10",
                                    usuario="auditor@lab.local")[0])
        validar_argv(acciones_smb("10.0.0.10")[0])
        validar_argv(acciones_smb("10.0.0.10", autenticado=True)[0])
        for argv in (["ldapsearch", "-x", "-H", "ldap://10.0.0.10",
                      "-w", "secreta"],
                     ["smbclient", "-U", "user%pass", "-L", "10.0.0.10"],
                     ["smbclient", "-N", "//10.0.0.10/share", "-c", "get x"],
                     ["ldapsearch", "-x", "-H", "ldap://10.0.0.10",
                      "-D", "auditor@lab.local"]):
            with self.assertRaises(ArgvRechazado):
                validar_argv(argv)


NMAP = """Nmap scan report for dc01.lab.local (10.0.0.10)
53/tcp open domain Microsoft DNS
88/tcp open kerberos-sec Microsoft Windows Kerberos
389/tcp open ldap Microsoft Windows Active Directory LDAP
445/tcp open microsoft-ds
3389/tcp open ms-wbt-server
5985/tcp open wsman
| smb-protocols:
|   dialects: NT LM 0.12, 2.02, 3.11
| smb-security-mode:
|   message_signing: enabled but not required
| ldap-rootdse:
|   namingContexts: DC=lab,DC=local
Nmap scan report for ws01.lab.local (10.0.0.20)
445/tcp open microsoft-ds
5986/tcp open wsmans
"""


class TestNmapRed(unittest.TestCase):
    def test_inventario_roles_y_detectores(self):
        r = analizar_nmap_red(NMAP)
        self.assertEqual(len(r["hosts"]), 2)
        self.assertIn("controlador de dominio probable",
                      r["hosts"][0]["roles"])
        titulos = " ".join(h["titulo"] for h in r["hallazgos"])
        for esperado in ("firma SMB no requerida", "SMBv1",
                         "LDAP en claro", "LDAP anónimo", "RDP",
                         "WinRM HTTP"):
            self.assertIn(esperado, titulos)
        for h in r["hallazgos"]:
            self.assertEqual(h["clase"], "red_ad")
            self.assertTrue(h["como_se_ataca"])
            self.assertTrue(h["defensa"]["regla_deteccion"])
        self.assertTrue(r["grafo"]["nodos"])


LDIF = """dn: CN=svc-sql,CN=Users,DC=lab,DC=local
objectClass: user
sAMAccountName: svc-sql
userAccountControl: 66048
servicePrincipalName: MSSQLSvc/db01.lab.local:1433
adminCount: 1
memberOf: CN=Domain Admins,CN=Users,DC=lab,DC=local
description: password=NoDebeSalir123

dn: CN=sin-preauth,CN=Users,DC=lab,DC=local
objectClass: user
sAMAccountName: sin-preauth
userAccountControl: 4194816

dn: CN=ws01,CN=Computers,DC=lab,DC=local
objectClass: computer
sAMAccountName: WS01$
userAccountControl: 528384
msDS-AllowedToActOnBehalfOfOtherIdentity: <descriptor>

dn: CN=Politica,CN=Policies,CN=System,DC=lab,DC=local
objectClass: groupPolicyContainer
cn: Politica
gPCFileSysPath: \\\\lab.local\\sysvol\\lab.local\\Policies\\{X}
"""


class TestLdap(unittest.TestCase):
    def test_detectores_y_redaccion(self):
        r = analizar_ldap(LDIF, host="10.0.0.10", anonimo=True,
                          bind_simple_sin_tls=True)
        titulos = " ".join(h["titulo"] for h in r["hallazgos"])
        for esperado in ("bind LDAP anónimo", "bind LDAP simple sin TLS",
                         "SPN (Kerberoast)", "sin preautenticación",
                         "delegación Kerberos no restringida", "RBCD",
                         "secreto en descripción", "GPO inventariada",
                         "cuenta privilegiada", "nunca expira"):
            self.assertIn(esperado, titulos)
        todo = json.dumps(r, ensure_ascii=False)
        self.assertNotIn("NoDebeSalir123", todo)
        self.assertIn("hash no solicitado", todo)


def bloodhound():
    return [
        {"meta": {"type": "users"}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-1001", "Properties": {
                "name": "AYUDANTE@LAB.LOCAL", "enabled": True}},
            {"ObjectIdentifier": "S-1-5-21-1-1002", "Properties": {
                "name": "SVC-SQL@LAB.LOCAL", "enabled": True,
                "hasspn": True, "admincount": True,
                "pwdneverexpires": True}},
            {"ObjectIdentifier": "S-1-5-21-1-1003", "Properties": {
                "name": "SINPREAUTH@LAB.LOCAL", "enabled": True,
                "dontreqpreauth": True}},
        ]},
        {"meta": {"type": "groups"}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-512", "Properties": {
                "name": "DOMAIN ADMINS@LAB.LOCAL", "highvalue": True},
             "Members": [{"ObjectIdentifier": "S-1-5-21-1-1002"}],
             "Aces": [{"PrincipalSID": "S-1-5-21-1-1001",
                       "RightName": "AddMember"}]},
        ]},
        {"meta": {"type": "computers"}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-1101", "Properties": {
                "name": "WS01.LAB.LOCAL", "enabled": True,
                "unconstraineddelegation": True},
             "LocalAdmins": {"Results": [
                 {"ObjectIdentifier": "S-1-5-21-1-1001"}]},
             "Sessions": {"Results": [
                 {"ComputerSID": "S-1-5-21-1-1101",
                  "UserSID": "S-1-5-21-1-1002"}]},
             "AllowedToAct": [{"ObjectIdentifier": "S-1-5-21-1-1001"}]},
        ]},
        {"meta": {"type": "gpos"}, "data": [
            {"ObjectIdentifier": "GPO-1", "Properties": {
                "name": "POLITICA@LAB.LOCAL"},
             "Aces": [{"PrincipalSID": "S-1-5-21-1-1001",
                       "RightName": "GenericWrite"}]},
        ]},
        {"meta": {"type": "domains"}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1", "Properties": {
                "name": "LAB.LOCAL", "highvalue": True},
             "Aces": [
                 {"PrincipalSID": "S-1-5-21-1-1001",
                  "RightName": "GetChanges"},
                 {"PrincipalSID": "S-1-5-21-1-1001",
                  "RightName": "GetChangesAll"}],
             "Trusts": [{"TargetDomainSid": "S-1-5-21-2",
                         "SidFilteringEnabled": False}]},
        ]},
    ]


class TestBloodHound(unittest.TestCase):
    def test_grafo_rutas_y_detectores(self):
        r = importar_bloodhound(bloodhound())
        self.assertTrue(r["rutas_da"])
        self.assertEqual(r["rutas_da"][0]["saltos"], 1)
        textos = " ".join(x["texto"] for x in r["rutas_da"])
        self.assertIn("DOMAIN ADMINS", textos)
        self.assertIn("AddMember", textos)
        titulos = " ".join(h["titulo"] for h in r["hallazgos"])
        for esperado in ("DCSync", "derecho peligroso GenericWrite",
                         "RBCD", "sin filtrado SID", "Kerberoast",
                         "sin preautenticación", "ruta corta a Domain"):
            self.assertIn(esperado, titulos)
        informe = informe_markdown(r)
        self.assertIn("Rutas a Domain Admins", informe)
        self.assertNotIn("$krb5", informe)

    def test_auto_y_errores(self):
        r = analizar_importado(json.dumps(bloodhound()))
        self.assertEqual(r["fuente"], "bloodhound")
        self.assertEqual(analizar_importado(LDIF)["fuente"], "ldap")
        self.assertEqual(analizar_importado(NMAP)["fuente"], "nmap")
        with self.assertRaises(ErrorRedAD):
            analizar_importado("{no json", formato="bloodhound")
        with self.assertRaises(ErrorRedAD):
            importar_bloodhound({"meta": {"type": "users"}, "data": []}
                                | {"nada": 1}) if False else \
                importar_bloodhound({"sin": "colecciones"})

    def test_registro_estado_sin_duplicar(self):
        with tempfile.TemporaryDirectory() as tmp:
            estado = Estado(str(Path(tmp) / "estado.db"))
            orquestador = Orquestador(
                estado, str(Path(tmp) / "evidencia.jsonl"))
            encargo_id = orquestador.crear_encargo(contrato_red())
            r = importar_bloodhound(bloodhound())
            uno = registrar_resultado(estado, encargo_id, r)
            dos = registrar_resultado(estado, encargo_id, r)
            self.assertGreater(uno["hallazgos_registrados"], 0)
            self.assertEqual(dos["hallazgos_registrados"], 0)
            tipos = {n.tipo for n in
                     estado.listar_nodos_grafo(encargo_id)}
            self.assertIn("ad_usuario", tipos)
            self.assertIn("ad_grupo", tipos)
            estado.cerrar()


class TestWebRedAD(unittest.TestCase):
    def test_seccion_red_ad(self):
        from optimus.web import AplicacionWeb, _red_ad
        with tempfile.TemporaryDirectory() as tmp:
            estado = Estado(str(Path(tmp) / "estado.db"))
            orquestador = Orquestador(
                estado, str(Path(tmp) / "evidencia.jsonl"))
            encargo_id = orquestador.crear_encargo(contrato_red())
            registrar_resultado(estado, encargo_id,
                                importar_bloodhound(bloodhound()))
            app = AplicacionWeb(estado, orquestador)
            for lang in ("es", "en"):
                html = _red_ad(app, lang).decode("utf-8")
                self.assertIn("/red-ad", html)
                self.assertIn("Domain Admins", html)
                self.assertIn("DCSync", html)
            estado.cerrar()


if __name__ == "__main__":
    unittest.main()
