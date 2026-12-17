# Fase 6.1 — Distribuidor, plantillas, API, WiFi y forma de ataque

> Solo uso autorizado: todo lo aquí descrito ocurre dentro del
> contrato de alcance firmado, contra laboratorio propio, pentest/red
> team contratado o bug bounty en alcance. Fuera del contrato, la
> puerta deniega y queda registrado.

Enmanuel pidió esta fase antes de cualquier otra: más exploits
potentes, scripts y agentes que distribuyan cada ataque o función,
capacidad de probar aplicaciones, módulo WiFi autorizado e informe
con forma de ataque por hallazgo.

## Distribuidor de agentes (`optimus/distribuidor.py`)

Agente coordinador que reparte el encargo **por función/clase**
(especialistas OWASP, API REST/GraphQL, plantillas, recon, WiFi) y
estos **a sub-agentes por técnica** (cada binario o plantilla es una
técnica). Cola de trabajos con prioridad, **concurrencia acotada**
configurable (`--concurrencia`, defecto 3, máximo 8),
**deduplicación global** por argv, **contexto compartido acotado**
(40 entradas con lock) y **parada global**. El estado SQLite y la
evidencia se escriben serializados aunque la ejecución sea paralela.
Cada acción sigue pasando por la puerta del contrato antes de
ejecutarse; fuera de alcance no se ejecuta.

```bash
python3 -m optimus corrida ejecutar <id> --ejecutar --distribuidor --concurrencia 4
```

> **Arreglo 2026-12-16 (regresión en VPS):** la primera corrida real
> con `--concurrencia 4` falló con `sqlite3.ProgrammingError`
> («SQLite objects created in a thread can only be used in that same
> thread»). La conexión de `Estado` ahora se abre con
> `check_same_thread=False` y cada método público se serializa con un
> lock reentrante; la caché de puertas del orquestador, la parada de
> la puerta y el append de evidencia (leer último hash + escribir)
> también son seguros entre hilos. Hay prueba de regresión con Estado
> en disco, concurrencia 4 y barrera que fuerza trabajos simultáneos.

## Plantillas propias (`optimus/plantillas.py`)

Doce comprobaciones originales que generan argv `curl` validados:
cabeceras de seguridad, CORS con origen reflejado, JWT `alg=none`,
confusión de algoritmo con clave pública expuesta (incluye forja
HS256 de laboratorio), IDOR/BOLA, mass assignment, open redirect,
SSRF solo a destinos del contrato, superficie de subida de archivos,
rutas sensibles, introspección GraphQL y métodos de API. Cada una
declara clase, severidad, CWE, indicador de confirmación y corrección.

```bash
python3 -m optimus plantillas listar
```

## Arsenal potente en lista blanca validada

Sin shell libre, objetivo extraído del argv y puerta antes de
ejecutar, como siempre:

| Binario | Acotación |
|---|---|
| `hydra` | Solo servicios de laboratorio (http/https-get/post-form, ssh, ftp), listas pequeñas propias de usuarios/claves, `-t` ≤ ritmo del contrato |
| `ffuf` | URL con `FUZZ`, wordlist del sandbox, `-rate` obligatorio ≤ ritmo del contrato, sin proxy ni salida a archivos |
| `testssl.sh` | Lectura: protocolos, cabeceras, vulnerabilidades conocidas; sin archivos de salida |
| `gobuster` | Modos `dir` y `vhost`, wordlists del sandbox, sin seguir redirecciones |
| `airodump-ng` / `aircrack-ng` / `wash` / `iw` / `iwconfig` | WiFi autorizado (abajo) |

Navegador headless para XSS DOM: **no** va Chromium en la imagen
(cientos de MB en un VPS de 8 GB). Queda el gancho
`optimus/navegador.py` para un agente local con navegador; hoy el XSS
se comprueba por reflexión con marcadores.

## Especialistas API REST/GraphQL

- **API REST**: descubrimiento OpenAPI en alcance (`/openapi.json`,
  `/swagger.json`, `/api-docs`, parser propio acotado a 100
  endpoints), métodos, autenticación, BOLA/IDOR por id, mass
  assignment y sondas de ritmo según el límite del contrato.
- **GraphQL**: introspección `__schema`, `__typename` y campos de
  tipos sensibles, sin volcado masivo.

## Encadenado de hallazgos

Un hallazgo confirmado alimenta acciones de seguimiento de su clase:
endpoint/API expuesto → IDOR; JWT débil → acceso admin de laboratorio
y clave pública; SQLi → sqlmap acotado de confirmación; SSRF → destino
del propio contrato; subida → listado; CORS → credenciales. Siempre
dentro del contrato, sin exfiltración ni destrucción, con
deduplicación y topes de gasto/acciones.

## WiFi de auditoría autorizada (`optimus/wifi.py`)

Solo redes **propias/contratadas declaradas en el contrato** como
objetivos `wifi` con SSID y BSSID:

```json
{"tipo": "wifi", "valor": "CasaLab", "bssid": "AA:BB:CC:DD:EE:FF"}
```

- Inventario de APs (parser CSV de airodump-ng), cifrado
  WEP/WPA/WPA2/WPA3 y TKIP con severidad, WPS activo con `wash`
  (**solo detección**), APs gemelos/rogue con el mismo SSID y BSSID
  distinto, clientes asociados si la captura lo permite y contraseña
  débil solo contra captura de la red propia con la wordlist pequeña
  (`aircrack-ng`).
- Los APs ajenos **no se auditan**: se cuentan y se descartan, salvo
  el gemelo con el SSID del contrato.
- **Sin desautenticación**: deauth es DoS y está prohibido siempre;
  `aireplay-ng` y `reaver` no están en la lista blanca y la puerta
  deniega `desautenticacion`/`deauth`/`dos` aunque el contrato los
  listara.
- **Límite honesto**: el VPS Contabo no tiene adaptador WiFi. El
  módulo corre en modo agente local en la PC/servidor de Enmanuel con
  adaptador en modo monitor; en el VPS solo valida argv, filtra por
  contrato y registra/analiza capturas importadas.

```bash
# En el agente local (adaptador monitor), captura dirigida a tu red:
airodump-ng --bssid AA:BB:CC:DD:EE:FF --essid CasaLab \
  -w /tmp/optimus-wifi --output-format csv wlan0mon
# Análisis filtrado solo a la red del contrato:
python3 -m optimus wifi analizar-csv /tmp/optimus-wifi-01.csv \
  --ssid CasaLab --bssid AA:BB:CC:DD:EE:FF
```

## Informe con forma de ataque por hallazgo

Cada hallazgo del informe y del JSON propio incluye:

- **Cómo se ataca**: pasos reproducibles dentro del laboratorio
  autorizado, comando/petición exacta con el objetivo del contrato y
  qué respuesta confirma el hallazgo.
- **Cómo se corrige**: corrección concreta de su clase.

El benchmark conserva `forma_ataque` al importar el JSON de Optimus.

## ¿Prueba aplicaciones?

- **Web: sí**, desde la Fase 5/6 (especialistas OWASP, plantillas,
  arsenal validado).
- **APIs REST/GraphQL: sí**, desde esta Fase 6.1.
- **Móvil (APK/IPA): todavía no.** Requiere emulador/dispositivo,
  jadx/apktool, Frida/objection y contratos por app; fase futura.
- **Escritorio y Active Directory: todavía no.** Requieren sandbox
  Windows/AD de laboratorio (BloodHound, impacket, etc.) y más RAM;
  fase futura tras la web localhost (Fase 7).

## Comandos en el VPS (corrida 6.1, tope US$0.50)

```bash
cd /opt/optimus-prime
git pull
docker compose -f docker-compose.sandbox.yml up -d --build > /tmp/build-optimus.log 2>&1; echo "build rc=$?"; tail -5 /tmp/build-optimus.log
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-laboratorio.json --aplicar --verificar
python3 -m optimus plantillas listar
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus presupuesto fijar <id> 0.50
python3 -m optimus corrida ejecutar <id> --ejecutar --distribuidor --concurrencia 4 --iteraciones 3
python3 -m optimus benchmark puntuar optimus-resultado.json --nombre "Optimus Prime"
```

`<id>` es el que devuelva `encargo crear`; la clave DeepSeek va solo
en `DEEPSEEK_API_KEY` de la sesión (`read -s` si se cerró la
ventana). Esperado en egress: `objetivo 200`, `internet bloqueado`.
La imagen crece por hydra/ffuf/testssl.sh/aircrack-ng/reaver/iw; el
WiFi real se prueba en el agente local, no en Contabo.

## Límites honestos

- Sin shell libre todavía; el arsenal crece por lista blanca validada,
  no quitando la puerta.
- hydra solo con listas pequeñas de laboratorio y ritmo del contrato:
  no es fuerza bruta general.
- El encadenado propone seguimientos; el modelo y la evidencia
  confirman. No se promete alcanzar el 91.2 de ARTEX en esta fase.
- WiFi sin hardware en el VPS: validación, filtrado y análisis aquí;
  captura en el agente local.
