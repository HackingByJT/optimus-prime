import unittest

from optimus.sesiones import SesionesTmux, detectar_prompt


class FakeTmux:
    """Doble de tmux: registra comandos y devuelve salidas programadas."""

    def __init__(self, salidas):
        self.comandos = []
        self.salidas = list(salidas)

    def __call__(self, cmd):
        self.comandos.append(cmd)
        if cmd[1] == "capture-pane":
            return self.salidas.pop(0) if self.salidas else "operador@sandbox:~$ "
        if cmd[1] == "has-session":
            raise RuntimeError("no session")
        return ""


class TestSesiones(unittest.TestCase):
    def test_crear_enviar_leer(self):
        fake = FakeTmux(["salida\noperador@sandbox:~$ "])
        s = SesionesTmux(ejecutor=fake, dormir=lambda _: None)
        s.crear("op1")
        s.enviar("op1", "nmap -sV 10.77.0.1")
        self.assertIn("operador@sandbox", s.leer("op1"))
        self.assertEqual(fake.comandos[0][:3], ["tmux", "new-session", "-d"])
        self.assertIn("send-keys", fake.comandos[1])

    def test_esperar_prompt(self):
        fake = FakeTmux(["trabajando...", "hecho\noperador@sandbox:~$ "])
        s = SesionesTmux(ejecutor=fake, dormir=lambda _: None)
        self.assertIn("hecho", s.esperar_prompt("op1", intentos=5, pausa=0))

    def test_detectar_prompt(self):
        self.assertTrue(detectar_prompt("algo\nroot@host:~# "))
        self.assertFalse(detectar_prompt("escaneando puertos..."))
        self.assertFalse(detectar_prompt(""))


if __name__ == "__main__":
    unittest.main()
