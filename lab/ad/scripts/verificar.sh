#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
# AD-Lab.6: un contenedor presente pero salido no es «levantado»; el
# stats 0B/0B del VPS era justo eso. Se exige Running y se guarda el
# diagnóstico con exit/OOM/logs si no lo está.
for contenedor in optimus-ad-dc optimus-sandbox; do
  if [ "$(docker container inspect -f '{{.State.Running}}' "$contenedor" 2>/dev/null || echo false)" != true ]; then
    optimus_ad_fallar_con_diagnostico \
      "$contenedor no esta en ejecucion ($(optimus_ad_estado_contenedor "$contenedor")); ejecuta: bash lab/ad/scripts/levantar.sh"
    exit 1
  fi
done
puertos=$(docker port optimus-ad-dc 2>/dev/null || true)
if [ -n "$puertos" ]; then echo "FALLA: DC publica puertos: $puertos" >&2; exit 1; fi
interna=$(docker network inspect optimus-ad-lab-net -f '{{.Internal}}')
[ "$interna" = true ] || { echo "FALLA: red AD no es interna" >&2; exit 1; }
docker exec optimus-ad-dc samba-tool domain info 127.0.0.1 >/dev/null
docker exec --user operador optimus-sandbox sh -c 'nc -z -w 5 10.77.10.10 389 && nc -z -w 5 10.77.10.10 445 && nc -z -w 5 10.77.10.10 88'
if docker exec --user operador optimus-sandbox sh -c 'nc -z -w 3 1.1.1.1 443' 2>/dev/null; then
  echo "FALLA: sandbox alcanza internet; reaplica egress" >&2; exit 1
fi
# Rechequeo final: nada de OK si el DC salio durante la verificacion.
if ! optimus_ad_dc_vivo; then
  optimus_ad_fallar_con_diagnostico \
    "optimus-ad-dc salio durante la verificacion ($(optimus_ad_estado_contenedor optimus-ad-dc))"
  exit 1
fi
echo "OK: DC sano, sin puertos públicos, red interna y sandbox sin internet."
docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}' optimus-ad-dc optimus-sandbox
