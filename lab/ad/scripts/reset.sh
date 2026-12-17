#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
if [ "${1:-}" != "--confirmar" ]; then
  echo "Reset borra volúmenes AD y rota secretos. Repite: bash lab/ad/scripts/reset.sh --confirmar" >&2
  exit 2
fi
optimus_ad_migrar_secretos
if docker container inspect optimus-ad-dc >/dev/null 2>&1 || docker network inspect optimus-ad-lab-net >/dev/null 2>&1; then
  optimus_ad_compose down --volumes --remove-orphans
else
  echo "AD Lab no estaba levantado; reset continúa sin red que borrar."
fi
bash lab/ad/scripts/generar-secretos.sh --forzar
bash lab/ad/scripts/levantar.sh
