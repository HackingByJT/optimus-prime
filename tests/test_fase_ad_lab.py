"""Fase AD-Lab: laboratorio Samba reproducible y benchmark."""
import json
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


def leer(ruta):
    return (RAIZ / ruta).read_text(encoding="utf-8")


class TestADLab(unittest.TestCase):
    def test_compose_aislado_sin_puertos_y_acotado(self):
        compose = leer("lab/ad/docker-compose.ad-lab.yml")
        self.assertIn("internal: true", compose)
        self.assertIn("10.77.10.0/29", compose)
        self.assertIn("ipv4_address: 10.77.10.10", compose)
        self.assertNotIn("ports:", compose)
        self.assertNotIn("0.0.0.0", compose)
        self.assertIn("mem_limit: 1536m", compose)
        self.assertIn("/run/secrets/optimus-ldap-password", compose)
        self.assertIn("privileged: true", compose)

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

    def test_contrato_ad_valido_y_sin_dominio_publico(self):
        contrato = cargar_contrato(
            str(RAIZ / "examples/contrato-ad-lab.json"))
        valores = [o.valor for o in contrato.objetivos]
        self.assertIn("10.77.10.10", valores)
        self.assertIn("10.77.10.0/29", valores)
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

    def test_version_y_readme_w5_ad_lab(self):
        self.assertEqual(__version__, "0.17.0")
        self.assertIn("Fase AD-Lab", leer("README.md"))
        self.assertIn("AD-Lab", leer("README.en.md"))
        self.assertIn("ocho", leer("README.md").lower())


if __name__ == "__main__":
    unittest.main()
