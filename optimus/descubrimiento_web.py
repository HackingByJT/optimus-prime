"""Descubrimiento web genérico y sondas según superficie real.

Sin rutas de laboratorio: crawl mismo host/puerto desde enlaces,
formularios, scripts y JS; sondas solo sobre parámetros/IDs hallados.
"""
from __future__ import annotations
import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

MARCADOR = "optimus-xss-7f3a"
_RE_JS = re.compile(r"""["'`](/(?:api|rest|graphql|v\d+|auth|login|search|buscar)[A-Za-z0-9._~%/-]{0,140}(?:\?[A-Za-z0-9._~%=&+-]{0,120})?)["'`]""")
_RE_SQL = re.compile(r"(sql syntax|sqlite|mysql|postgres|ora-\d+|odbc|syntax error.*sql|unterminated quoted)", re.I)

class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(); self.enlaces=[]; self.scripts=[]; self.formularios=[]; self._form=None
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if tag=="a" and a.get("href"): self.enlaces.append(a["href"])
        if tag=="script" and a.get("src"): self.scripts.append(a["src"])
        if tag=="form": self._form={"accion":a.get("action",""),"metodo":(a.get("method") or "get").lower(),"campos":[]}
        if self._form is not None and tag in ("input","select","textarea") and a.get("name"):
            self._form["campos"].append({"nombre":a["name"],"tipo":(a.get("type") or "text").lower(),"valor":a.get("value","")})
    def handle_endtag(self, tag):
        if tag=="form" and self._form is not None:
            self.formularios.append(self._form); self._form=None

def _misma(url, base):
    u,b=urlparse(url),urlparse(base)
    return u.scheme in ("http","https") and u.hostname==b.hostname and (u.port or (443 if u.scheme=="https" else 80))==(b.port or (443 if b.scheme=="https" else 80))

def normalizar(url, base):
    u=urlparse(urljoin(base,url.strip()))
    if not _misma(u.geturl(),base) or u.path.lower().endswith((".png",".jpg",".jpeg",".gif",".svg",".ico",".woff",".woff2",".pdf",".zip")):
        return None
    return urlunparse((u.scheme,u.netloc,u.path or "/", "", u.query, ""))

def extraer_superficie(html, url):
    p=_Parser()
    try: p.feed(html or "")
    except Exception: pass
    enlaces=[]
    for x in p.enlaces+p.scripts:
        n=normalizar(x,url)
        if n and n not in enlaces: enlaces.append(n)
    for ruta in _RE_JS.findall(html or ""):
        n=normalizar(ruta,url)
        if n and n not in enlaces: enlaces.append(n)
    forms=[]
    for f in p.formularios:
        destino=normalizar(f["accion"] or url,url)
        if destino: forms.append({**f,"accion":destino})
    return {"enlaces":enlaces,"formularios":forms,
            "es_juice": bool(re.search(r"juice[ -]?shop|/rest/products|track-order",html or "",re.I))}

def _curl(url,*extra): return ["curl","-s","-i","--max-time","10",*extra,url]
def _con_param(url,nombre,valor):
    u=urlparse(url); q=dict(parse_qsl(u.query,keep_blank_values=True)); q[nombre]=valor
    return urlunparse((u.scheme,u.netloc,u.path,"",urlencode(q),""))

def sondas_superficie(urls, formularios, intenso=False, ritmo=2):
    acciones=[]; vistos=set()
    def add(argv):
        if tuple(argv) not in vistos: vistos.add(tuple(argv)); acciones.append(argv)
    for url in urls:
        u=urlparse(url); params=dict(parse_qsl(u.query,keep_blank_values=True))
        for nombre in list(params)[:8]:
            add(_curl(_con_param(url,nombre,"'")))
            add(_curl(_con_param(url,nombre,f"<{MARCADOR}>")))
            if nombre.lower() in ("url","next","redirect","return","returnurl","destino","callback"):
                add(_curl(_con_param(url,nombre,"https://optimus.invalid/")))
            if intenso:
                add(["sqlmap","-u",url,"-p",nombre,"--batch","--level","2","--risk","1","--technique","BEU","--threads","1","--timeout","15","--retries","1","--banner","--disable-coloring"])
        if re.search(r"/\d+(?:/|$)",u.path):
            add(_curl(re.sub(r"/\d+(?=/|$)","/999999",url,count=1)))
            add(_curl(url,"-H","Origin: https://optimus.invalid"))
        if intenso and ("/api/" in u.path or "/rest/" in u.path or "graphql" in u.path):
            add(_curl(url,"-X","OPTIONS"))
    for f in formularios:
        campos=[c for c in f["campos"] if c["tipo"] not in ("password","hidden","submit","file","checkbox","radio")]
        for c in campos[:6]:
            datos={x["nombre"]:(x["valor"] or "optimus") for x in f["campos"] if x["tipo"] not in ("password","file")}
            for valor in ("'",f"<{MARCADOR}>"):
                datos[c["nombre"]]=valor
                if f["metodo"]=="post":
                    add(_curl(f["accion"],"-X","POST","-H","Content-Type: application/x-www-form-urlencoded","-d",urlencode(datos)))
                else:
                    add(_curl(_con_param(f["accion"],c["nombre"],valor)))
    return acciones[:(240 if intenso else 80)]

def hallazgos_superficie(resultados, host, puerto):
    """Hallazgos deterministas desde respuestas reales (no simuladas)."""
    out=[]; vistos=set()
    def add(titulo,sev,cwe,desc,ev):
        if titulo not in vistos:
            vistos.add(titulo); out.append({"titulo":titulo,"severidad":sev,"cwe":cwe,"host":host,"puerto":puerto,"descripcion":desc,"evidencia":ev[:500],"clase":"cabeceras-configuracion","forma_ataque":{"como_se_ataca":["Reproducir la petición autorizada."],"comando":"curl -s -i <url-del-contrato>","confirmacion":desc,"como_se_corrige":["Corregir la cabecera/configuración y re-probar."]}})
    for r in resultados:
        if r.get("estado")!="ejecutado": continue
        salida=str(r.get("salida") or ""); argv=[str(x) for x in r.get("argv",[])]
        url=argv[-1] if argv else ""
        cab=salida.split("\r\n\r\n",1)[0].split("\n\n",1)[0].lower()
        if re.search(r"http/\S+ 200",cab):
            if "content-security-policy:" not in cab: add("Falta Content-Security-Policy","baja","CWE-693","Respuesta 200 sin CSP.",url)
            if "x-content-type-options:" not in cab: add("Falta X-Content-Type-Options","baja","CWE-693","Respuesta 200 sin nosniff.",url)
            if puerto==443 and "strict-transport-security:" not in cab: add("Falta HSTS en HTTPS","media","CWE-319","Respuesta HTTPS sin Strict-Transport-Security.",url)
            if "x-frame-options:" not in cab and "frame-ancestors" not in cab: add("Falta protección anti-clickjacking","baja","CWE-1021","Sin X-Frame-Options ni frame-ancestors.",url)
            m=re.search(r"set-cookie: ([^;\r\n]+)([^\r\n]*)",cab)
            if m and ("httponly" not in m.group(2) or (puerto==443 and "secure" not in m.group(2)) or "samesite" not in m.group(2)):
                add("Cookie sin banderas seguras completas","media","CWE-614","Cookie sin HttpOnly/Secure/SameSite completo.",m.group(0))
            if re.search(r"server: [^\r\n]*\d+\.\d+",cab): add("Versión del servidor expuesta","informativa","CWE-200","Cabecera Server con versión.",url)
        if f"<{MARCADOR}>" in salida and MARCADOR in url:
            add("Reflexión XSS sin codificar en parámetro descubierto","alta","CWE-79","El marcador volvió sin codificar en la respuesta.",url)
        if _RE_SQL.search(salida) and "%27" in url or (_RE_SQL.search(salida) and "'" in url):
            add("Error SQL ante comilla en parámetro descubierto","alta","CWE-89","La sonda con comilla provocó error SQL.",url)
        if "location: https://optimus.invalid" in cab:
            add("Open redirect en parámetro descubierto","media","CWE-601","Redirección a host marcador externo.",url)
        if "access-control-allow-origin: https://optimus.invalid" in cab:
            add("CORS refleja origen arbitrario","media","CWE-942","CORS refleja Origin de prueba.",url)
        if re.search(r"tlsv1\.[01]\b|sslv[23]\b",salida,re.I):
            add("TLS obsoleto habilitado","media","CWE-327","testssl muestra TLS/SSL obsoleto.",url)
    return out
