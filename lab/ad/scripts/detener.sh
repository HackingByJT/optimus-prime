#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
# Idempotente y acotado: para DC/sandbox del laboratorio, retira
# huérfanos desconectados y la red vacía. Conserva volúmenes/secretos
# y nunca toca un sandbox ajeno al AD (p. ej. el de Juice Shop).
optimus_ad_detener_limpio
