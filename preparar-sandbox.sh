#!/usr/bin/env bash
# Optimus Prime — prepara el sandbox de ejecución (una sola vez).
# Construye y enciende el contenedor Docker que usa el MODO REAL.
# El egress hacia el objetivo del contrato se aplica solo en cada
# corrida real; aquí no hace falta tocar nada más.
#
# Uso:   bash preparar-sandbox.sh
# Requisito: Docker instalado y en marcha.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker no está instalado o no está en el PATH." >&2
  echo "Instálalo (Docker Desktop en Windows/Mac, docker en Linux) y reintenta." >&2
  exit 1
fi

echo ">> Construyendo y encendiendo el sandbox (puede tardar unos minutos)..."
docker compose -f docker-compose.sandbox.yml up -d --build

echo ">> Estado del sandbox:"
docker compose -f docker-compose.sandbox.yml ps

echo
echo "Listo. Ahora en el panel: detalle del encargo -> Modo: Real -> Lanzar."
echo "O por CLI:  optimus corrida ejecutar <id> --ejecutar"
