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
# AD-Lab.6: healthy ya exige semilla terminada (marcador en el
# healthcheck). Si el DC sale antes, se falla al momento con el
# diagnóstico guardado, sin esperar el timeout completo.
for i in $(seq 1 90); do
  if ! optimus_ad_dc_vivo; then
    optimus_ad_fallar_con_diagnostico \
      "optimus-ad-dc salio antes de quedar sano ($(optimus_ad_estado_contenedor optimus-ad-dc))"
    exit 1
  fi
  estado=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}sin-health{{end}}' optimus-ad-dc 2>/dev/null || echo ausente)
  [ "$estado" = healthy ] && break
  if [ "$i" = 90 ]; then
    optimus_ad_fallar_con_diagnostico \
      "optimus-ad-dc no quedo healthy tras 450 s (estado: $estado)"
    exit 1
  fi
  sleep 5
done
# Estabilidad real: healthy un instante no basta; el DC debe seguir
# vivo y sano durante la ventana completa antes de darlo por listo.
echo "DC healthy; comprobando estabilidad..."
for i in 1 2 3 4 5; do
  sleep 3
  estado=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}sin-health{{end}}' optimus-ad-dc 2>/dev/null || echo ausente)
  if ! optimus_ad_dc_vivo || [ "$estado" != healthy ]; then
    optimus_ad_fallar_con_diagnostico \
      "optimus-ad-dc no se mantuvo estable tras healthy ($(optimus_ad_estado_contenedor optimus-ad-dc))"
    exit 1
  fi
done
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-ad-lab.json --aplicar || {
  optimus_ad_fallar_con_diagnostico "no se pudo aplicar el egress del sandbox"
  exit 1
}
bash lab/ad/scripts/verificar.sh
if ! optimus_ad_dc_vivo; then
  optimus_ad_fallar_con_diagnostico \
    "optimus-ad-dc salio tras verificar ($(optimus_ad_estado_contenedor optimus-ad-dc))"
  exit 1
fi
echo "AD Lab listo y estable: DC sano, semilla completa y sandbox sin internet."
