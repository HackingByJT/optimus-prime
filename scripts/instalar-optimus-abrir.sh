#!/usr/bin/env bash
# Instalación única en el VPS: deja el comando `optimus-abrir` disponible.
# Instala un envoltorio ejecutable FUERA del repo que llama con bash al
# script rastreado: no se hace chmod sobre ningún archivo del repo (ese
# cambio de modo bloqueaba el git pull) y cada actualización futura del
# script se usa sola, sin reinstalar.
set -eu
umask 077

DIR="${1:-${OPTIMUS_DIR:-/opt/optimus-prime}}"
DESTINO="${2:-/usr/local/bin/optimus-abrir}"

[ -d "$DIR" ] && DIR="$(cd -- "$DIR" && pwd -P)"
ORIGEN="$DIR/scripts/optimus-abrir"

[ -f "$ORIGEN" ] || {
  printf 'Error: no encuentro %s\n' "$ORIGEN" >&2
  printf 'Uso: bash scripts/instalar-optimus-abrir.sh [/opt/optimus-prime]\n' >&2
  exit 1
}
mkdir -p -- "$(dirname -- "$DESTINO")"
TEMPORAL="$(mktemp "$(dirname -- "$DESTINO")/.optimus-abrir.XXXXXX")"
trap 'rm -f -- "$TEMPORAL"' EXIT
{
  printf '#!/usr/bin/env bash\n'
  printf '# Envoltorio instalado por Optimus Prime; el lanzador real vive en el repo.\n'
  printf 'exec bash %q "$@"\n' "$ORIGEN"
} > "$TEMPORAL"
chmod 755 -- "$TEMPORAL"
mv -f -- "$TEMPORAL" "$DESTINO"
trap - EXIT
printf 'Listo. Desde hoy, en el VPS solo escribes:\n\n  optimus-abrir\n\n'
printf 'Comando instalado en %s (envoltorio hacia %s)\n' "$DESTINO" "$ORIGEN"
