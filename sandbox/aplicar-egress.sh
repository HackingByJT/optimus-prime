#!/usr/bin/env bash
# Aplica (o simula) la allowlist de egress generada desde el contrato.
# Uso:
#   bash sandbox/aplicar-egress.sh reglas.sh            # simulación
#   sudo bash sandbox/aplicar-egress.sh reglas.sh --aplicar
# Donde reglas.sh sale de: python -m optimus egress contrato.json > reglas.sh
set -euo pipefail
REGLAS="${1:?falta el archivo de reglas generado}"
MODO="${2:-}"
if [ ! -f "$REGLAS" ]; then echo "No existe: $REGLAS" >&2; exit 1; fi
if [ "$MODO" = "--aplicar" ]; then
  if [ "$(id -u)" -ne 0 ]; then echo "Aplicar exige root: sudo bash $0 $REGLAS --aplicar" >&2; exit 1; fi
  echo "Aplicando egress solo-al-contrato..."
  bash "$REGLAS" --aplicar
else
  echo "Simulación (nada se aplica). Para aplicar: sudo bash $0 $REGLAS --aplicar"
  bash "$REGLAS"
fi
