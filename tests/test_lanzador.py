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

    def test_instalador_envuelve_sin_tocar_el_rastreado(self) -> None:
        destino = Path(self.tmp.name) / "bin" / "optimus-abrir"
        scripts = self.repo / "scripts"
        scripts.mkdir()
        origen = scripts / "optimus-abrir"
        shutil.copy(ABRIR, origen)
        origen.chmod(0o644)
        contenido = origen.read_bytes()
        r = subprocess.run(
            ["bash", str(INSTALAR), str(self.repo), str(destino)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Ni modo ni contenido del archivo rastreado cambian: eso era lo
        # que bloqueaba el git pull en el VPS.
        self.assertEqual(origen.stat().st_mode & 0o777, 0o644)
        self.assertEqual(origen.read_bytes(), contenido)
        self.assertFalse(destino.is_symlink())
        self.assertTrue(os.access(destino, os.X_OK))
        self.assertIn("exec bash", destino.read_text(encoding="utf-8"))
        self.assertIn("optimus-abrir", r.stdout)
        # El envoltorio ejecuta el lanzador del repo aunque no sea +x.
        r2 = subprocess.run([str(destino), "--sin-actualizar"],
                            env=self.env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=20)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertTrue(self.registro.exists())

    def _repo_con_lanzador_rastreado(self) -> Path:
        scripts = self.repo / "scripts"
        scripts.mkdir()
        propio = scripts / "optimus-abrir"
        propio.write_text("# lanzador viejo\n", encoding="utf-8")
        propio.chmod(0o644)
        _git(self.repo, "add", "scripts/optimus-abrir")
        _git(self.repo, "commit", "-qm", "lanzador")
        return self._con_origen()

    def test_solo_modo_propio_no_bloquea_actualizar(self) -> None:
        clon = self._repo_con_lanzador_rastreado()
        # La actualización modifica el propio lanzador…
        propio = self.repo / "scripts" / "optimus-abrir"
        propio.write_text("# lanzador nuevo\n", encoding="utf-8")
        _git(self.repo, "add", "scripts/optimus-abrir")
        _git(self.repo, "commit", "-qm", "lanzador nuevo")
        _git(self.repo, "push", "-q", "origin", "project")
        # …y en el VPS el instalador antiguo le había hecho chmod +x.
        (clon / "scripts" / "optimus-abrir").chmod(0o755)
        env = {**self.env, "OPTIMUS_DIR": str(clon)}
        r = self._correr(env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            (clon / "scripts" / "optimus-abrir").read_text(),
            "# lanzador nuevo\n")
        self.assertTrue(self.registro.exists())

    def test_contenido_propio_modificado_sigue_bloqueando(self) -> None:
        clon = self._repo_con_lanzador_rastreado()
        propio = clon / "scripts" / "optimus-abrir"
        propio.write_text("# cambio local de contenido\n", encoding="utf-8")
        propio.chmod(0o755)
        env = {**self.env, "OPTIMUS_DIR": str(clon)}
        r = self._correr(env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("scripts/optimus-abrir", r.stderr)
        self.assertFalse(self.registro.exists())
        self.assertEqual(propio.read_text(),
                         "# cambio local de contenido\n")


class LanzadorWindowsTest(unittest.TestCase):
    def test_tuneles_seguros_y_reapertura(self) -> None:
        texto = TUNELES.read_text(encoding="utf-8")
        self.assertIn("root@85.208.156.70", texto)
        self.assertIn("8787", texto)
        self.assertIn("8790", texto)
        self.assertIn("ExitOnForwardFailure=yes", texto)
        self.assertIn("ServerAliveInterval=30", texto)
        self.assertIn("ServerAliveCountMax=3", texto)
        self.assertIn("TCPKeepAlive=yes", texto)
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
