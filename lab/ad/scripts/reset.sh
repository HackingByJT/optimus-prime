#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
if [ "${1:-}" != "--confirmar" ]; then
  echo "Reset borra volúmenes AD y rota secretos. Repite: bash lab/ad/scripts/reset.sh --confirmar" >&2
  exit 2
fi
optimus_ad_migrar_secretos
# Limpieza acotada y tolerante a huérfanos: contenedores del lab, su
# red y solo los volúmenes AD (nunca optimus-trabajo).
optimus_ad_limpiar_reset
bash lab/ad/scripts/generar-secretos.sh --forzar
bash lab/ad/scripts/levantar.sh
