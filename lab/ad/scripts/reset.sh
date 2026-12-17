#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
if [ "${1:-}" != "--confirmar" ]; then
  echo "Reset borra volúmenes AD y rota secretos. Repite: bash lab/ad/scripts/reset.sh --confirmar" >&2
  exit 2
fi
docker compose -f docker-compose.sandbox.yml -f lab/ad/docker-compose.ad-lab.yml down --volumes --remove-orphans
bash lab/ad/scripts/generar-secretos.sh --forzar
bash lab/ad/scripts/levantar.sh
