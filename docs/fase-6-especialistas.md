# Fase 6 — Especialistas OWASP, arsenal ampliado e iteraciones

> Solo uso autorizado. Todo lo descrito ocurre dentro del contrato de
> alcance firmado, contra el blanco del laboratorio, con la puerta de
> seguridad delante de cada acción.

## Por qué

La primera corrida real de Optimus Prime contra Juice Shop dio índice
**45.7** (7 hallazgos, cobertura 33.3 %, US$0.0068, 0.518 min) frente
al **91.2** de ARTEX + DeepSeek (33 hallazgos, ~US$1.43). La brecha no
era el modelo: era la lista blanca corta (curl/nmap/dig/nc), máximo 6
acciones por tarea y una sola pasada. La Fase 6 ataca esas tres causas
sin quitar la puerta ni el tope de gasto.

## Arsenal ampliado (lista blanca estricta)

Cada binario valida su argv token a token, extrae el objetivo y pasa
por la puerta **antes** de ejecutar. Sin shell libre, sin
metacaracteres, sin exfiltración ni DoS: las flags que lo permitirían
quedan fuera de la lista.

| Binario | Permitido | Fuera |
|---|---|---|
| `curl` | métodos GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS, cabeceras, cookies, cuerpo acotado (4 KB), `--json`, `-D -` | `-L` (redirect fuera de alcance), subida de archivos, `-o` salvo `/dev/null` |
| `nmap` | `-sV/-sT/-sS/-Pn/-n/-p/-oX -/--max-rate` y `--script` solo de la lista cerrada segura (`banner`, `http-title`, `http-headers`, `http-methods`, `http-robots.txt`, `http-security-headers`, `http-server-header`, `ssl-cert`) | categorías `vuln`/`exploit`/`brute`, `--script-args`, salida a archivos, listas `-iL` |
| `whatweb` | `-a 1..3`, log solo a stdout | agresividad 4, logs a archivo |
| `nikto` | `-h`, `-p`, `-Tuning`, `-maxtime`, `-timeout`, `-nointeractive`, formato txt/json | `-followredirects`, salida a archivo |
| `sqlmap` | `-u`, `--batch`, `--level 1..3`, `--risk 1..2`, `--technique BEUS`, `--threads 1..4`, `--banner/--current-user/--current-db/--is-dba/--dbs/--tables/--columns/--schema`, cuerpo/cookie acotados | `--dump*`, `--os-shell`, `--file-read/write`, `--sql-shell`, `--passwords`, `--proxy`, técnica `T/Q` |
| `gobuster` | modo `dir`, wordlist solo del sandbox (`/usr/share/optimus/wordlist.txt` pequeña propia o la de dirb), hilos 1..10 | otros modos, wordlists arbitrarias, `-r` |
| `dig`, `nc` | como en Fase 5 (`+short`, `nc -z`) | transferencia de zona, escucha |

La imagen Kali añade `whatweb`, `nikto`, `sqlmap`, `gobuster` y `dirb`
de los repositorios de Kali, más la wordlist pequeña propia en
`sandbox/wordlist.txt`. La imagen crece; sigue sin Metasploit ni
herramientas pesadas.

## Especialistas por clase OWASP

Seis especialistas con prompt propio y acciones base deterministas
contra el objetivo del contrato:

1. **Inyección** (CWE-89): comillas en búsqueda, sqlmap acotado,
   bypass de login clásico.
2. **XSS** (CWE-79): marcador único codificado en búsqueda y
   cabeceras de seguridad.
3. **Autenticación/JWT** (CWE-287): credencial por defecto de
   laboratorio, JWT `alg=none`, clave pública expuesta.
4. **Control de acceso/IDOR** (CWE-862): usuarios, cestas y
   direcciones por id, detalles de autenticación sin sesión.
5. **Exposición de datos** (CWE-200): robots, `.git`, `/ftp`,
   métricas, gobuster con la wordlist pequeña, whatweb.
6. **SSRF/subida** (CWE-918): importación de URL solo hacia el propio
   blanco, redirect y superficie de subida. Nunca a terceros.

Recon también se amplía: nmap con scripts seguros, whatweb, nikto y
cabeceras.

## Iteraciones y contexto acumulado

```bash
python3 -m optimus corrida ejecutar <id> --ejecutar \
  --iteraciones 3 --max-acciones 120
```

- `--iteraciones` (defecto **3**, máximo 10): cada tarea repite el
  ciclo proponer → puerta → ejecutar → analizar. En la iteración 1
  van las acciones base de cada especialista más las del modelo; en
  las siguientes, solo acciones nuevas del modelo.
- **Contexto acumulado**: las salidas previas (resumen acotado) y los
  hallazgos ya registrados viajan a la siguiente iteración y a la
  siguiente tarea; el modelo no repite lo ya ejecutado (deduplicación
  global de argv) ni re-registra hallazgos con el mismo título.
- `--max-acciones` (defecto **120**): tope duro de acciones totales de
  la corrida, además del tope duro de gasto en USD por encargo. Al
  alcanzar cualquiera, la corrida para y queda registrado; sin
  acciones nuevas, la tarea termina antes de agotar iteraciones.
- Simulación segura por defecto: acciones base de recon + las seis
  clases, sin modelo ni sandbox, sin hallazgos inventados.

## Segunda corrida en el VPS

La imagen del sandbox cambia (herramientas nuevas), así que hay que
reconstruirla y reaplicar el egress:

```bash
cd /opt/optimus-prime
git pull
docker compose -f docker-compose.sandbox.yml up -d --build > /tmp/build-optimus.log 2>&1; echo "build rc=$?"; tail -5 /tmp/build-optimus.log
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-laboratorio.json --aplicar --verificar
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus presupuesto fijar <id> 0.50
python3 -m optimus corrida ejecutar <id> --ejecutar --iteraciones 3
python3 -m optimus benchmark puntuar optimus-resultado.json --nombre "Optimus Prime"
```

`<id>` es el número que devuelva `encargo crear`. La clave DeepSeek va
solo en `DEEPSEEK_API_KEY` de la sesión SSH (`read -s`), nunca en el
chat. Esperado en la verificación de egress: `objetivo 200`,
`internet bloqueado`.

## Límites honestos

- Sin shell libre todavía: el arsenal crece por lista blanca validada,
  no quitando la puerta. Herramientas de explotación dedicadas y
  post-explotación de laboratorio quedan para fases posteriores.
- Las acciones base conocen rutas comunes de Juice Shop y genéricas;
  en un blanco distinto el modelo debe adaptarlas en las iteraciones.
- sqlmap confirma inyección y metadatos (`--banner`, `--dbs`…); el
  volcado de datos está prohibido por diseño, igual que en el contrato.
- Más iteraciones = más llamadas al modelo. El tope de gasto manda: a
  US$0.50 la corrida puede quedar parcial, y eso se registra.
- El índice 45.7 → ? lo dirá el benchmark con la segunda corrida; no
  se promete alcanzar el 91.2 de ARTEX en esta fase.
