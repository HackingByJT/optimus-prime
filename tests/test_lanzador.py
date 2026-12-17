"""Lanzador de un comando: seguridad de clave, git y proceso anterior."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
ABRIR = RAIZ / "scripts" / "optimus-abrir"
INSTALAR = RAIZ / "scripts" / "instalar-optimus-abrir.sh"
TUNELES = RAIZ / "scripts" / "optimus-tuneles.ps1"


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


@unittest.skipUnless(shutil.which("git") and shutil.which("bash"),
                     "requiere git y bash")
class LanzadorVpsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.repo = base / "optimus-prime"
        (self.repo / "optimus").mkdir(parents=True)
        (self.repo / "optimus" / "__main__.py").write_text("", encoding="utf-8")
        (self.repo / "optimus" / "cli.py").write_text("", encoding="utf-8")
        _git(self.repo, "init", "-q", "-b", "project")
        _git(self.repo, "config", "user.email", "lab@example.invalid")
        _git(self.repo, "config", "user.name", "Lab")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-qm", "base")

        self.bin = base / "bin"
        self.bin.mkdir()
        self.registro = base / "python-llamado.txt"
        falso_python = self.bin / "python-falso"
        falso_python.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$*\" > \"$OPTIMUS_REGISTRO\"\n"
            "printf 'clave-presente=%s\\n' \"${DEEPSEEK_API_KEY:+si}\" >> \"$OPTIMUS_REGISTRO\"\n"
            "printf 'panel-falso-token\\n'\n",
            encoding="utf-8")
        falso_python.chmod(0o755)
        falso_ss = self.bin / "ss"
        falso_ss.write_text(
            "#!/usr/bin/env bash\n"
            "if [ -n \"${OPTIMUS_PID_FALSO:-}\" ]; then\n"
            "  printf 'LISTEN 0 5 127.0.0.1:8790 0.0.0.0:* users:((\"python3\",pid=%s,fd=3))\\n' \"$OPTIMUS_PID_FALSO\"\n"
            "fi\n",
            encoding="utf-8")
        falso_ss.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "OPTIMUS_DIR": str(self.repo),
            "OPTIMUS_PYTHON": str(falso_python),
            "OPTIMUS_REGISTRO": str(self.registro),
            "DEEPSEEK_API_KEY": "clave-de-prueba-no-real",
        }

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _correr(self, *args: str, env: dict | None = None):
        return subprocess.run(["bash", str(ABRIR), *args],
                              env=env or self.env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=20)

    def test_arranca_sin_mostrar_la_clave(self) -> None:
        r = self._correr("--sin-actualizar")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("clave-de-prueba-no-real", r.stdout + r.stderr)
        registro = self.registro.read_text(encoding="utf-8")
        self.assertIn("-m optimus web --puerto 8790", registro)
        self.assertIn("clave-presente=si", registro)
        self.assertNotIn("clave-de-prueba-no-real", registro)

    def test_cambios_locales_abortan_sin_pisar(self) -> None:
        (self.repo / "optimus" / "cli.py").write_text("# cambio local\n",
                                                      encoding="utf-8")
        r = self._correr()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cambios locales", r.stderr)
        self.assertIn("optimus/cli.py", r.stderr)
        self.assertFalse(self.registro.exists())
        self.assertEqual((self.repo / "optimus" / "cli.py").read_text(),
                         "# cambio local\n")

    def _con_origen(self) -> Path:
        """Clon con origin bare: el lanzador puede fetch/pull de verdad."""
        base = Path(self.tmp.name)
        origen = base / "origen.git"
        _git(base, "init", "-q", "--bare", "-b", "project", str(origen))
        _git(self.repo, "remote", "add", "origin", str(origen))
        _git(self.repo, "push", "-q", "origin", "project")
        clon = base / "clon"
        _git(base, "clone", "-q", "-b", "project", str(origen), str(clon))
        return clon

    def test_runtime_sin_rastrear_no_bloquea_actualizar(self) -> None:
        clon = self._con_origen()
        for nombre in ("estado.db", "estado.db-wal", "evidencia.jsonl",
                       "informe.md", "informe-16.md",
                       "optimus-resultado.json", "notas-operador.txt"):
            (clon / nombre).write_text("runtime\n", encoding="utf-8")
        env = {**self.env, "OPTIMUS_DIR": str(clon)}
        r = self._correr(env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.registro.exists())
        # Nada se borró: los datos de operación siguen ahí.
        self.assertEqual((clon / "estado.db").read_text(), "runtime\n")

    def test_sin_rastrear_que_choca_con_el_pull_bloquea_y_lista(self) -> None:
        clon = self._con_origen()
        # La actualización trae archivo-nuevo.txt…
        (self.repo / "archivo-nuevo.txt").write_text("remoto\n",
                                                     encoding="utf-8")
        _git(self.repo, "add", "archivo-nuevo.txt")
        _git(self.repo, "commit", "-qm", "nuevo")
        _git(self.repo, "push", "-q", "origin", "project")
        # …y en el VPS ya existe sin rastrear: pisarlo sería perder datos.
        (clon / "archivo-nuevo.txt").write_text("local\n", encoding="utf-8")
        env = {**self.env, "OPTIMUS_DIR": str(clon)}
        r = self._correr(env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("archivo-nuevo.txt", r.stderr)
        self.assertFalse(self.registro.exists())
        self.assertEqual((clon / "archivo-nuevo.txt").read_text(), "local\n")

    def test_proceso_ajeno_en_el_puerto_no_se_mata(self) -> None:
        ajeno = subprocess.Popen(["sleep", "30"])
        try:
            env = {**self.env, "OPTIMUS_PID_FALSO": str(ajeno.pid)}
            r = self._correr("--sin-actualizar", env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("otro proceso", r.stderr)
            self.assertIsNone(ajeno.poll(), "no debió matar el proceso ajeno")
        finally:
            ajeno.terminate()
            ajeno.wait(timeout=5)

    def test_panel_anterior_verificado_se_detiene(self) -> None:
        panel = subprocess.Popen(
            ["bash", "-c",
             'exec -a "python3 -m optimus web --puerto 8790" sleep 30'])
        try:
            time.sleep(0.2)
            env = {**self.env, "OPTIMUS_PID_FALSO": str(panel.pid)}
            r = self._correr("--sin-actualizar", env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            panel.wait(timeout=5)
            self.assertIsNotNone(panel.poll())
        finally:
            if panel.poll() is None:
                panel.kill()
                panel.wait(timeout=5)

    def test_instalador_deja_comando_enlazado(self) -> None:
        destino = Path(self.tmp.name) / "bin" / "optimus-abrir"
        scripts = self.repo / "scripts"
        scripts.mkdir()
        shutil.copy(ABRIR, scripts / "optimus-abrir")
        r = subprocess.run(
            ["bash", str(INSTALAR), str(self.repo), str(destino)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(destino.is_symlink())
        self.assertTrue(os.access(destino, os.X_OK))
        self.assertIn("optimus-abrir", r.stdout)


class LanzadorWindowsTest(unittest.TestCase):
    def test_tuneles_seguros_y_reapertura(self) -> None:
        texto = TUNELES.read_text(encoding="utf-8")
        self.assertIn("root@85.208.156.70", texto)
        self.assertIn("8787", texto)
        self.assertIn("8790", texto)
        self.assertIn("ExitOnForwardFailure=yes", texto)
        self.assertIn("ServerAliveInterval=30", texto)
        self.assertIn("while ($true)", texto)
        self.assertNotIn("StrictHostKeyChecking=no", texto)
        self.assertNotIn("password", texto.lower().replace(
            "la contraseña la pide ssh", ""))


class LanzadorSeguridadTest(unittest.TestCase):
    def test_sin_kill_ciego_ni_clave_guardada(self) -> None:
        texto = ABRIR.read_text(encoding="utf-8")
        self.assertNotIn("fuser -k", texto)
        self.assertIn("git pull --ff-only", texto)
        self.assertIn("read -r -s DEEPSEEK_API_KEY", texto)
        self.assertIn("/proc/$pid/cmdline", texto)
        self.assertNotIn("set -x", texto)


if __name__ == "__main__":
    unittest.main()
