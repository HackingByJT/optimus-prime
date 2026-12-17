# Fase 6.2 — Detectores deterministas y estudio aplicado de Decepticon

> Solo uso autorizado: laboratorio propio, pentest/red team contratado
> con autorización escrita y bug bounty en alcance. La puerta del
> contrato sigue delante de cada acción; los detectores solo leen
> salidas de acciones ya ejecutadas dentro del alcance.

## Por qué: el cuello de botella era el análisis

Datos reales en el laboratorio (Juice Shop, contrato de laboratorio):

| Corrida | Hallazgos | Índice | Costo | Duración |
|---|---|---|---|---|
| ARTEX + DeepSeek (línea base) | 33 | 91.2 | ~US$1.43 | ~1 h |
| Optimus Fase 5, primera corrida | 7 | 45.7 | US$0.0068 | 0.518 min |
| Optimus Fase 6.1, encargo 7 | 4 | 43.0 | US$0.0358 | 3.443 min, cobertura 25% |

Las acciones se ejecutaban, pero convertir salidas en hallazgos
dependía de un segundo paso del modelo que a veces devuelve cero
aunque la evidencia esté en la salida. La Fase 6.2 elimina ese punto
único de fallo: **detectores deterministas** registran el hallazgo
desde la salida, con patrón estricto, evidencia acotada, severidad,
CWE, clase de benchmark y forma de ataque/corrección. El modelo sigue
proponiendo acciones y hallazgos extra; ya no es la única vía.

## Qué detecta (`optimus/detectores.py`)

Entrada: el resultado de una acción ejecutada (`argv`, `estado`,
`codigo`, `salida`) y el objetivo del contrato. Solo analiza acciones
`ejecutado`; simuladas/denegadas no producen hallazgos. Salida limpia
= ningún hallazgo: cada detector exige su patrón en la salida
(control positivo/negativo, ver estudio abajo).

- **HTTP (curl/plantillas)**: cabeceras de seguridad ausentes (CSP,
  X-Content-Type-Options, X-Frame-Options, HSTS en HTTPS), HTTP sin
  redirección a HTTPS, cookie sin HttpOnly/SameSite/Secure, versión
  en cabecera `Server`, CORS con origen reflejado (alta si además
  permite credenciales), rutas sensibles con 200 y contenido propio
  (`/ftp`, `/metrics`, `/api-docs`, `/.git/HEAD|config`, `/.env`,
  backups `.zip/.sql/.bak…`, configuración admin, clave pública
  JWT/JWKS), listado de directorio, hashes/secretos en la respuesta
  (bcrypt, `totpSecret`, `deluxeToken`, clave privada), traza de
  error del servidor, JWT `alg=none`/forjado aceptado, error SQL
  visible, bypass SQL en login, inyección NoSQL de operadores
  (`$ne/$gt`), credenciales por defecto aceptadas, XSS reflejado sin
  codificar (el marcador vuelve tal cual; codificado no dispara),
  open redirect al destino pedido, métodos peligrosos en `OPTIONS`,
  usuarios/recursos legibles sin sesión (IDOR), mass assignment
  `role=admin`, introspección GraphQL, SSRF que descargó la URL del
  contrato y superficie de subida accesible.
  - Anti-invención: `/api-docs` que devuelve el HTML genérico de la
    SPA no cuenta; hace falta contenido Swagger/OpenAPI.
- **sqlmap**: punto de inyección confirmado / DBMS identificado
  (sin volcado, como siempre).
- **hydra** (solo laboratorio): credencial válida encontrada; la
  evidencia **redacta la contraseña**.
- **nikto**: cabeceras ausentes, listado, archivo sensible, TRACE,
  banner de versión y CVE citados.
- **gobuster/ffuf**: rutas sensibles con estado 200 (texto o JSON).
- **nmap**: servicios de riesgo abiertos (FTP/Telnet en claro, SMB,
  RDP, Redis, MongoDB, Elasticsearch, VNC), TLS débil y CVE citados.
- **whatweb**: versión de tecnología identificada y CVE citados.
- **testssl.sh**: SSLv2/v3, TLS 1.0/1.1, RC4, 3DES, certificado
  caducado/autofirmado.
- **CVE conocidos**: cualquier `CVE-AAAA-NNNN` que la salida de la
  herramienta traiga, con severidad por CVSS si la línea lo trae.

Cada hallazgo lleva título en español (clasificable por el benchmark),
severidad, CWE, clase del manifiesto, descripción, evidencia
(extracto acotado centrado en el patrón) y «Cómo se ataca» /
«Cómo se corrige» vía `optimus/ataque.py`.

## Integración en la corrida

- Tras **cada lote** de acciones (unidad OWASP/API en la ruta normal;
  lote y lote encadenado en la ruta con distribuidor), los detectores
  analizan las salidas y registran hallazgos **antes** del análisis
  del modelo. Así el encadenado de la Fase 6.1 también se alimenta de
  hallazgos deterministas, no solo de los del modelo.
- Deduplicación por **título + objetivo** contra lo ya registrado en
  el encargo; el paso del modelo ya deduplicaba por título, así que
  no hay dobles registros entre vías.
- El registro pasa por la misma puerta (`Web.registrar_hallazgo`):
  un hallazgo fuera de alcance no se guarda y la denegación queda en
  la evidencia. Evento `detectores` en estado + evidencia SHA-256.
- Acciones base ampliadas para alimentar detectores: `/api-docs`,
  `/.env`, `/backup.zip`, login NoSQL `$ne`, listado de usuarios,
  CORS y `OPTIONS` en control de acceso, `testssl.sh` en recon solo
  si el puerto es 443, y rutas sensibles de plantilla con
  `/.git/config`, `/backup.zip`, `/config.json`.
  - El validador de argv ahora permite `$` **solo dentro del cuerpo**
    de una petición (`curl -d/--json`): es dato, no shell, y sin
    shell libre nunca se interpreta. `$(...)`, backticks, `; & | < >`
    y saltos de línea se siguen rechazando también en el cuerpo.

## Estudio aplicado de Decepticon (qué se tomó y de dónde)

Enmanuel preguntó si, teniendo el fork
[HackingByJT/Decepticon](https://github.com/HackingByJT/Decepticon)
(de BitterSecurity/Decepticon, **Apache-2.0**), no era más fácil ver
su interior y evitar problemas. Sí: se estudió el clon de evaluación
de solo lectura y se aplicaron **patrones de arquitectura como diseño
propio, sin copiar código tal cual**. Ningún componente se reutilizó
literalmente; por tanto no hay avisos de licencia de terceros que
conservar en el código. Atribución: los patrones siguientes se
inspiran en Decepticon (Apache-2.0, © sus autores).

| Patrón en Decepticon | Dónde se vio | Fallo nuestro que resuelve | Aplicación propia en Optimus |
|---|---|---|---|
| Salida de herramienta acotada con vista cabeza/cola y derrame a disco | `middleware/output_bounds.py` | Truncar solo por la cabeza perdía el resultado al final de la salida (`is vulnerable` de sqlmap, `valid password` de hydra) al pasar contexto al modelo | `_resumen_salida()` cabeza+cola en `corrida.py` para contexto acumulado y análisis; evidencia de detector centrada en el patrón |
| Ingeniería de contexto: coerción de nulos/JSON-cadena, recuperación ante errores del modelo sin estrellarse | `middleware/context_engineering.py` | El modelo envuelve el JSON en ```json, texto previo o cadena; `_parsear_json` devolvía vacío y se perdían acciones/hallazgos | `_parsear_json()` robusto: extrae el primer objeto, coerciona `"null"`/JSON-cadena en `acciones`/`hallazgos`; si no parsea, vacío sin inventar |
| Estado fuera de la memoria del agente: OPPLAN persistido e inyectado en cada llamada | `middleware/opplan.py`, `tools/opplan.py` | Contexto que se degrada entre iteraciones/agentes | Ya teníamos estado SQLite + `contexto_tarea()` releído en cada iteración (hallazgos previos incluidos); los detectores registran en ese mismo estado, así el siguiente lote/modelo ya los ve |
| Escritores concurrentes con merge definido / un solo escritor para canales acumulativos | `middleware/state_reducers.py` | El distribuidor ejecuta en paralelo; registrar hallazgos desde hilos ya nos explotó (SQLite entre hilos, Fase 6.1) | Ejecución paralela, **registro serializado** en el hilo de la corrida tras cada lote, con deduplicación título+objetivo como merge |
| Verificador de hallazgos con control positivo y negativo | `agents/standard/finding_verifier.py` + prompt `finding_verifier.md` | Hallazgos del modelo sin contraste: o cero o inventados | Cada detector es el control positivo (patrón en la salida) y las pruebas incluyen el control negativo (salida limpia no dispara) |
| Clasificación de errores del proveedor: reintentable (408/425/429, 5xx, transporte) vs fatal (4xx de política/clave) | `llm/factory.py` | Reintentar un 400 de política quema saldo y tiempo; no reintentar un 503 pierde la corrida | `ClienteModelo` reintenta solo transitorios con espera creciente; un 4xx fatal corta al primer intento |
| Especialistas con prompt propio por dominio y herramientas acotadas por rol | `agents/standard/*.py`, `agents/prompts/standard/*.md` | Un solo prompt genérico propone acciones flojas | Ya aplicado en Fases 6/6.1 (especialistas OWASP/API con prompt y acciones base); la 6.2 añade que el hallazgo ya no depende de que el especialista «vea» la salida |

Lo que **no** se tomó: su pila (LangGraph/LiteLLM/Neo4j, ~10 GB de
RAM de núcleo) no cabe en el VPS de 8 GB junto al blanco, su shell
libre en sandbox choca con nuestra lista blanca validada, y su
telemetría opt-in no aporta al laboratorio. El fork queda como rival
de benchmark A/B/C, como estaba previsto.

## Límites honestos

- Los detectores confirman lo que la salida muestra; no sustituyen la
  explotación encadenada profunda de ARTEX (OAuth, JWT confusión con
  forja, 2FA…). Suben el suelo de cada corrida, no prometen el 91.2.
- Algunas clases del manifiesto siguen dependiendo del modelo o del
  encadenado (criptografía débil fina, límites de ritmo, NoSQL más
  allá del login).
- Un 200 en ruta sensible exige contenido propio; blancos que
  devuelven 200 genérico para todo pueden dar falsos positivos en
  `/ftp`/`/metrics` si el cuerpo no es el de la ruta. El benchmark
  cuenta evidencia, no verdad absoluta: revisar el informe.
- La corrida real 6.2 aún no se ha medido en el VPS; el índice lo
  dirá el benchmark, sin inflar.

## Comandos para el VPS (corrida 6.2, concurrencia 2)

Con Juice Shop levantado y egress verificado (`objetivo 200`,
`internet bloqueado`), sin reconstruir el sandbox (la 6.2 es Python):

```bash
cd /opt/optimus-prime
git pull
python3 -m optimus encargo crear examples/contrato-laboratorio.json
```

Con el número que devuelva `encargo crear` —sustituye el 8—:

```bash
python3 -m optimus presupuesto fijar 8 0.50
python3 -m optimus corrida ejecutar 8 --ejecutar --distribuidor --concurrencia 2 --iteraciones 3
python3 -m optimus benchmark puntuar optimus-resultado.json --nombre "Optimus Prime"
python3 -m optimus hallazgo listar 8
```

Comparación honesta: 45.7 (Fase 5) → 43.0 (6.1) → 6.2 contra el
91.2 de ARTEX.
