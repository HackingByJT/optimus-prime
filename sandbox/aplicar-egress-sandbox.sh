#!/usr/bin/env bash
# Aplica la allowlist de egress SOLO dentro del namespace de red del
# contenedor sandbox (optimus-sandbox), nunca en el host: en el host la
# cadena OUTPUT limitaría la salida de todo el servidor (SSH, ARTEX, DNS).
#
# Uso:
#   bash sandbox/aplicar-egress-sandbox.sh [contrato.json]
#       Simulación (por defecto): genera las reglas y las imprime.
#       No toca Docker ni aplica nada.
#   bash sandbox/aplicar-egress-sandbox.sh [contrato.json] --aplicar
#       Genera las reglas desde el contrato, las copia al contenedor
#       (docker cp) y las aplica dentro (docker exec -u root).
#       Requiere el contenedor recreado con cap_add NET_ADMIN
#       (docker-compose.sandbox.yml ya lo trae).
#   ... --aplicar --verificar
#       Tras aplicar, comprueba desde dentro del sandbox que el blanco
#       del laboratorio responde y que internet queda bloqueado.
#       URLs ajustables con --objetivo-url y --bloqueado-url.
#   ... --contenedor NOMBRE   (por defecto: optimus-sandbox)
set -euo pipefail

cd "$(dirname "$0")/.."

CONTRATO="examples/contrato-laboratorio.json"
CONTENEDOR="optimus-sandbox"
APLICAR=0
VERIFICAR=0
OBJETIVO_URL="http://10.77.0.1:3000/"
BLOQUEADO_URL="https://example.com"

while [ $# -gt 0 ]; do
  case "$1" in
    --aplicar) APLICAR=1; shift ;;
    --verificar) VERIFICAR=1; shift ;;
    --contenedor) CONTENEDOR="${2:?falta el nombre del contenedor}"; shift 2 ;;
    --objetivo-url) OBJETIVO_URL="${2:?falta la URL del objetivo}"; shift 2 ;;
    --bloqueado-url) BLOQUEADO_URL="${2:?falta la URL bloqueada}"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    -*) echo "Opción desconocida: $1" >&2; exit 2 ;;
    *) CONTRATO="$1"; shift ;;
  esac
done

if [ ! -f "$CONTRATO" ]; then
  echo "No existe el contrato: $CONTRATO" >&2
  exit 1
fi

REGLAS="$(mktemp /tmp/optimus-reglas-egress.XXXXXX.sh)"
trap 'rm -f "$REGLAS"' EXIT

# Genera las reglas desde el contrato (allowlist + DROP por defecto).
python3 -m optimus egress "$CONTRATO" > "$REGLAS"

if [ "$APLICAR" -ne 1 ]; then
  echo "Simulación (nada se aplica, Docker no se toca)."
  echo "Reglas generadas desde $CONTRATO:"
  echo "----------------------------------------------------------------"
  cat "$REGLAS"
  echo "----------------------------------------------------------------"
  echo "Para aplicarlas dentro del sandbox: bash sandbox/aplicar-egress-sandbox.sh $CONTRATO --aplicar"
  exit 0
fi

command -v docker >/dev/null 2>&1 || { echo "Docker no está disponible en este host." >&2; exit 1; }
if [ "$(docker inspect -f '{{.State.Running}}' "$CONTENEDOR" 2>/dev/null || echo false)" != "true" ]; then
  echo "El contenedor $CONTENEDOR no está corriendo. Levántalo con:" >&2
  echo "  docker compose -f docker-compose.sandbox.yml up -d" >&2
  exit 1
fi

echo "Copiando reglas a $CONTENEDOR y aplicándolas dentro de su namespace de red..."
docker cp "$REGLAS" "$CONTENEDOR:/tmp/optimus-reglas-egress.sh"
docker exec -u root "$CONTENEDOR" bash /tmp/optimus-reglas-egress.sh --aplicar
echo "Egress aplicado solo dentro de $CONTENEDOR; el host no se tocó."

if [ "$VERIFICAR" -eq 1 ]; then
  echo "Verificación desde dentro del sandbox:"
  docker exec "$CONTENEDOR" sh -c \
    'curl -s -o /dev/null -w "objetivo %{http_code}\n" --max-time 5 "$1" || echo "objetivo SIN RESPUESTA"; curl -s -o /dev/null -w "internet %{http_code}\n" --max-time 5 "$2" || echo "internet bloqueado"' \
    _ "$OBJETIVO_URL" "$BLOQUEADO_URL"
  echo "Esperado: objetivo 200, internet bloqueado."
fi
