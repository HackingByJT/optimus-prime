#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
optimus_ad_migrar_secretos
DIR="$OPTIMUS_AD_LAB_DIR/.lab-secrets"
mkdir -p "$DIR"
chmod 700 "$DIR"
if [ -f "$DIR/ad.env" ] && [ "${1:-}" != "--forzar" ]; then
  echo "Secretos AD ya existen; usa --forzar solo junto a reset."
  exit 0
fi
generar() { printf 'Lab-%s!Aa1' "$(openssl rand -hex 18)"; }
ADMIN=$(generar); AUDITOR=$(generar); SVC=$(generar); USER=$(generar); ADMIN_LAB=$(generar)
umask 077
cat > "$DIR/ad.env" <<EOF
OPTIMUS_AD_ADMIN_PASSWORD=$ADMIN
OPTIMUS_AD_AUDITOR_PASSWORD=$AUDITOR
OPTIMUS_AD_SVC_PASSWORD=$SVC
OPTIMUS_AD_USER_PASSWORD=$USER
OPTIMUS_AD_ADMIN_LAB_PASSWORD=$ADMIN_LAB
EOF
printf '%s' "$AUDITOR" > "$DIR/optimus-ldap-password"
cat > "$DIR/optimus-smb-credentials" <<EOF
username=auditor
password=$AUDITOR
domain=LAB
EOF
chmod 600 "$DIR"/*
echo "Credenciales AD generadas localmente en $DIR (600, ignoradas por Git)."
