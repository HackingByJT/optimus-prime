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
- `sandbox/aplicar-egress.sh`: simulación por defecto; aplicar exige
  root y `--aplicar` explícito.
- `optimus/sesiones.py`: sesiones tmux persistentes (crear, enviar,
  leer, esperar prompt) para herramientas interactivas.

## CLI

```bash
python -m optimus sandbox encender            # simulación: imprime el comando
python -m optimus sandbox encender --ejecutar # de verdad (en el VPS)
python -m optimus egress examples/contrato-laboratorio.json > reglas.sh
bash sandbox/aplicar-egress.sh reglas.sh      # simulación
```

## Despliegue en Contabo (cuando Juice Shop responda)

1. Confirmar ARTEX sano y Juice Shop en `127.0.0.1:3000` y
   `10.77.0.1:3000` (arreglo de la red interna del laboratorio).
2. Clonar este repo en el VPS y construir el sandbox:
   `docker compose -f docker-compose.sandbox.yml up -d --build`
   (primera construcción de Kali: varios minutos y ~1-2 GB de imagen).
3. Generar reglas desde el contrato del encargo y aplicarlas en el
   host o en el contenedor con `NET_ADMIN` (descomentado en compose
   solo para ese momento).
4. Verificar: desde el sandbox, el blanco del contrato responde y
   cualquier otro destino no. Registrar la verificación en evidencia.

## Seguridad

Solo alcance contratado: el sandbox no tiene salida libre, no publica
puertos, no corre como root y su red es separada de ARTEX y de la
gestión. La potencia dentro del contrato es completa; fuera, DROP.
