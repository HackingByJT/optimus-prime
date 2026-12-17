#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
if docker container inspect optimus-ad-dc >/dev/null 2>&1; then
  docker stop optimus-ad-dc >/dev/null
  echo "AD Lab detenido; volúmenes y secretos locales conservados."
else
  echo "AD Lab ya estaba detenido; no hay contenedor ni red que detener."
fi
