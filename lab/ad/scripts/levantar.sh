#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
bash lab/ad/scripts/generar-secretos.sh
[ -f "$OPTIMUS_AD_LAB_DIR/.lab-secrets/ad.env" ] || { echo "FALLA: no existe lab/ad/.lab-secrets/ad.env" >&2; exit 1; }
# AD-Lab.3: un intento anterior pudo dejar contenedores huérfanos
# desconectados de la red AD; se retiran solo esos (sin volúmenes ni
# secretos) y Compose recrea limpio.
optimus_ad_limpiar_huerfanos
optimus_ad_compose up -d --build --force-recreate --remove-orphans ad-dc sandbox
echo "Esperando Samba AD DC (primera vez puede tardar varios minutos)..."
for i in $(seq 1 90); do
  estado=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}sin-health{{end}}' optimus-ad-dc 2>/dev/null || echo ausente)
  [ "$estado" = healthy ] && break
  if [ "$i" = 90 ]; then docker logs --tail=120 optimus-ad-dc >&2; exit 1; fi
  sleep 5
done
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-ad-lab.json --aplicar
bash lab/ad/scripts/verificar.sh
