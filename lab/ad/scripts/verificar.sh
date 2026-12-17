#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
if ! docker container inspect optimus-ad-dc >/dev/null 2>&1; then
  echo "FALLA: AD Lab no está levantado; ejecuta: bash lab/ad/scripts/levantar.sh" >&2; exit 1
fi
puertos=$(docker port optimus-ad-dc 2>/dev/null || true)
if [ -n "$puertos" ]; then echo "FALLA: DC publica puertos: $puertos" >&2; exit 1; fi
interna=$(docker network inspect optimus-ad-lab-net -f '{{.Internal}}')
[ "$interna" = true ] || { echo "FALLA: red AD no es interna" >&2; exit 1; }
docker exec optimus-ad-dc samba-tool domain info 127.0.0.1 >/dev/null
docker exec optimus-sandbox sh -c 'nc -z -w 5 10.77.10.10 389 && nc -z -w 5 10.77.10.10 445 && nc -z -w 5 10.77.10.10 88'
if docker exec optimus-sandbox sh -c 'nc -z -w 3 1.1.1.1 443' 2>/dev/null; then
  echo "FALLA: sandbox alcanza internet; reaplica egress" >&2; exit 1
fi
echo "OK: DC sano, sin puertos públicos, red interna y sandbox sin internet."
docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}' optimus-ad-dc optimus-sandbox
