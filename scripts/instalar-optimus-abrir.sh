#!/usr/bin/env bash
# Instalación única en el VPS: deja el comando `optimus-abrir` disponible.
# Crea un enlace al script del repo, así cada git pull lo mantiene al día.
set -eu
umask 077

DIR="${1:-${OPTIMUS_DIR:-/opt/optimus-prime}}"
DESTINO="${2:-/usr/local/bin/optimus-abrir}"
ORIGEN="$DIR/scripts/optimus-abrir"

[ -f "$ORIGEN" ] || {
  printf 'Error: no encuentro %s\n' "$ORIGEN" >&2
  printf 'Uso: bash scripts/instalar-optimus-abrir.sh [/opt/optimus-prime]\n' >&2
  exit 1
}
mkdir -p -- "$(dirname -- "$DESTINO")"
chmod +x -- "$ORIGEN"
ln -sfn -- "$ORIGEN" "$DESTINO"
printf 'Listo. Desde hoy, en el VPS solo escribes:\n\n  optimus-abrir\n\n'
printf 'Comando instalado en %s -> %s\n' "$DESTINO" "$ORIGEN"
