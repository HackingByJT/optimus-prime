#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
docker compose -f docker-compose.sandbox.yml -f lab/ad/docker-compose.ad-lab.yml stop ad-dc
echo "AD Lab detenido; volúmenes y secretos locales conservados."
