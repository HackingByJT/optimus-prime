#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
bash lab/ad/scripts/generar-secretos.sh
docker compose -f docker-compose.sandbox.yml -f lab/ad/docker-compose.ad-lab.yml up -d --build ad-dc sandbox
echo "Esperando Samba AD DC (primera vez puede tardar varios minutos)..."
for i in $(seq 1 90); do
  estado=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}sin-health{{end}}' optimus-ad-dc 2>/dev/null || echo ausente)
  [ "$estado" = healthy ] && break
  if [ "$i" = 90 ]; then docker logs --tail=120 optimus-ad-dc >&2; exit 1; fi
  sleep 5
done
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-ad-lab.json --aplicar
bash lab/ad/scripts/verificar.sh
