# Fase 1 — Sandbox Kali

> English summary: Phase 1 adds a minimal Kali sandbox (2 GB RAM cap,
> non-root, no published ports), contract-derived egress allowlist
> generation (iptables/nftables, dry-run by default), and persistent
> tmux sessions for interactive tools. Deploy on the Contabo VPS only
> after the ARTEX lab target answers; apply egress rules explicitly.

## Qué trae

- `sandbox/Dockerfile.kali`: Kali mínima con nmap, curl, dnsutils,
  netcat, tmux, python3, git, iproute2, ping, iptables/nftables.
  Usuario `operador` sin privilegios. Metasploit, BloodHound, Sliver
  y Ghidra quedan como perfiles opcionales bajo demanda (peso y RAM),
  no en la imagen base.
- `docker-compose.sandbox.yml`: servicio `sandbox`, límite 2 GB de
  RAM y 2 CPU (VPS de 8 GB: ARTEX + un blanco + sandbox, de uno en
  uno lo pesado), red operativa `optimus-sandbox-net`, volumen de
  trabajo por encargo, `restart: "no"`, sin puertos publicados.
- `optimus/egress.py`: desde el contrato de alcance genera la
  allowlist de salida (IP/CIDR/dominio + puertos) y scripts
  iptables/nftables. Todo lo que no está en el contrato: DROP.
  Los dominios se resuelven al generar; sin resolver, el script avisa
  y permite DNS para resolverlos.
- `sandbox/aplicar-egress-sandbox.sh`: aplica la allowlist **solo
  dentro del namespace de red del contenedor** `optimus-sandbox`
  (genera reglas desde el contrato, `docker cp` + `docker exec -u
  root`). Simulación por defecto; aplicar exige `--aplicar` explícito.
  El contenedor lleva `cap_add: NET_ADMIN` (con `cap_drop: ALL` y
  `no-new-privileges`) solo para poder crear su cadena iptables.
- `sandbox/aplicar-egress.sh`: **no usar en el host**. Aplicar ahí
  engancharía la cadena a `OUTPUT` del servidor y limitaría la salida
  de todo el VPS (SSH, ARTEX, DNS). Queda como simulación y, si se
  insiste en aplicar, exige confirmación explícita de ámbito.
- `optimus/sesiones.py`: sesiones tmux persistentes (crear, enviar,
  leer, esperar prompt) para herramientas interactivas.

## CLI

```bash
python -m optimus sandbox encender            # simulación: imprime el comando
python -m optimus sandbox encender --ejecutar # de verdad (en el VPS)
python3 -m optimus egress examples/contrato-laboratorio.json > reglas.sh
bash sandbox/aplicar-egress-sandbox.sh        # simulación, no toca Docker
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-laboratorio.json --aplicar --verificar
```

## Despliegue en Contabo (verificado en el VPS real, 2026-12-16)

Flujo real ya comprobado en el Contabo de Enmanuel: ARTEX sano
(`{"ok":true}`), repo clonado en `/opt/optimus-prime`, construcción
del sandbox con `build rc=0`, contenedor `optimus-sandbox` arriba
junto a ARTEX y Juice Shop, y desde dentro del sandbox el blanco
respondió `juice-shop 200`. También respondió `internet 200`, porque
las reglas de egress todavía no se habían aplicado: ese es el paso
que cierra esta fase, y se hace **dentro del contenedor**, nunca en
el host.

Comandos exactos en el VPS (`root@artex-lab`):

```bash
cd /opt/optimus-prime
git pull
# Recrear el contenedor para que tome cap_add NET_ADMIN:
docker compose -f docker-compose.sandbox.yml up -d --force-recreate
docker ps --format '{{.Names}} {{.Status}}'
# Aplicar egress solo dentro del sandbox y verificar:
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-laboratorio.json --aplicar --verificar
```

Verificación manual equivalente, desde dentro del sandbox:

```bash
docker exec optimus-sandbox sh -c 'curl -s -o /dev/null -w "juice-shop %{http_code}\n" --max-time 5 http://10.77.0.1:3000/ ; curl -s -o /dev/null -w "internet %{http_code}\n" --max-time 5 https://example.com || echo "internet bloqueado"'
```

Esperado tras aplicar: `juice-shop 200` e `internet bloqueado`. El
host y ARTEX no se tocan: la cadena `OPTIMUS-EGRESS` vive en el
`OUTPUT` del namespace del contenedor y muere con él; al recrear el
contenedor hay que reaplicar (el script es idempotente).

## Seguridad

Solo alcance contratado: el sandbox no tiene salida libre, no publica
puertos, no corre como root y su red es separada de ARTEX y de la
gestión. La potencia dentro del contrato es completa; fuera, DROP.
