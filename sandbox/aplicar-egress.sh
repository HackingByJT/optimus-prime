#!/usr/bin/env bash
# ADVERTENCIA: este script aplica las reglas donde se ejecute. En el HOST
# la cadena se engancha a OUTPUT del servidor y limita la salida de TODO
# el VPS (SSH, ARTEX, DNS, actualizaciones). La vía recomendada es
# aplicarlas solo dentro del sandbox:
#   bash sandbox/aplicar-egress-sandbox.sh contrato.json --aplicar
#
# Uso (solo simulación, o dentro de un contenedor con NET_ADMIN):
#   bash sandbox/aplicar-egress.sh reglas.sh            # simulación
#   bash sandbox/aplicar-egress.sh reglas.sh --aplicar  # exige confirmación
# Donde reglas.sh sale de: python3 -m optimus egress contrato.json > reglas.sh
set -euo pipefail
REGLAS="${1:?falta el archivo de reglas generado}"
MODO="${2:-}"
if [ ! -f "$REGLAS" ]; then echo "No existe: $REGLAS" >&2; exit 1; fi
if [ "$MODO" = "--aplicar" ]; then
  if [ "${OPTIMUS_EGRESS_CONFIRMO_AMBITO:-}" != "1" ]; then
    echo "ALTO: aplicar aquí limita la salida de ESTE namespace de red." >&2
    echo "Si estás en el host, limitarías todo el servidor. Usa mejor:" >&2
    echo "  bash sandbox/aplicar-egress-sandbox.sh contrato.json --aplicar" >&2
    echo "Solo si estás dentro del sandbox (o aceptas el ámbito), repite con:" >&2
    echo "  OPTIMUS_EGRESS_CONFIRMO_AMBITO=1 bash sandbox/aplicar-egress.sh $REGLAS --aplicar" >&2
    exit 1
  fi
  if [ "$(id -u)" -ne 0 ]; then echo "Aplicar exige root en este namespace." >&2; exit 1; fi
  echo "Aplicando egress solo-al-contrato en este namespace..."
  bash "$REGLAS" --aplicar
else
  echo "Simulación (nada se aplica). Para el sandbox: bash sandbox/aplicar-egress-sandbox.sh contrato.json --aplicar"
  bash "$REGLAS"
fi
