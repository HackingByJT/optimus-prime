import unittest
from optimus.descubrimiento_web import extraer_superficie, sondas_superficie, hallazgos_superficie
class T(unittest.TestCase):
 def test_crawl_mismo_host_y_formulario(self):
  html='<a href="/buscar?q=x">b</a><a href="https://otro.invalid/x">o</a><script src="/app.js"></script><form action="/login" method="post"><input name="usuario"><input type="password" name="clave"></form><script>fetch("/api/noticias?id=3")</script>'
  s=extraer_superficie(html,"https://ejemplo.invalid/")
  self.assertTrue(any("/buscar" in u for u in s["enlaces"]))
  self.assertFalse(any("otro.invalid" in u for u in s["enlaces"]))
  self.assertEqual(len(s["formularios"]),1)
  sondas=sondas_superficie(s["enlaces"],s["formularios"],intenso=True)
  texto=" ".join(" ".join(a) for a in sondas)
  self.assertIn("sqlmap",texto); self.assertNotIn("track-order",texto)
 def test_hallazgos_cabeceras_reflexion(self):
  r=[{"estado":"ejecutado","argv":["curl","https://ejemplo.invalid/buscar?q=%3Coptimus-xss-7f3a%3E"],"salida":"HTTP/2 200\r\nset-cookie: sid=1\r\n\r\n<optimus-xss-7f3a>"}]
  # URL con marcador literal para detector
  r[0]["argv"][-1]="https://ejemplo.invalid/buscar?q=<optimus-xss-7f3a>"
  titulos=[h["titulo"] for h in hallazgos_superficie(r,"ejemplo.invalid",443)]
  self.assertTrue(any("Content-Security" in t for t in titulos))
  self.assertTrue(any("XSS" in t for t in titulos))
  self.assertTrue(any("HSTS" in t for t in titulos))
if __name__=="__main__": unittest.main()
