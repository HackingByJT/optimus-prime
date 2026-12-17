#!/usr/bin/env bash
# Rutas absolutas del AD-Lab: los scripts funcionan desde cualquier cwd y
# Compose no depende de desde dónde se invoque.
OPTIMUS_AD_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPTIMUS_AD_LAB_DIR="$(cd "$OPTIMUS_AD_SCRIPT_DIR/.." && pwd)"
OPTIMUS_AD_REPO_DIR="$(cd "$OPTIMUS_AD_LAB_DIR/../.." && pwd)"
export OPTIMUS_AD_LAB_DIR OPTIMUS_AD_REPO_DIR
cd "$OPTIMUS_AD_REPO_DIR"

optimus_ad_compose() {
  docker compose --project-directory "$OPTIMUS_AD_REPO_DIR" \
    -f "$OPTIMUS_AD_REPO_DIR/docker-compose.sandbox.yml" \
    -f "$OPTIMUS_AD_LAB_DIR/docker-compose.ad-lab.yml" "$@"
}

optimus_ad_migrar_secretos() {
  local canonico="$OPTIMUS_AD_LAB_DIR/.lab-secrets"
  local legado="$OPTIMUS_AD_REPO_DIR/.lab-secrets"
  mkdir -p "$canonico"
  chmod 700 "$canonico"
  if [ -d "$legado" ] && [ "$legado" != "$canonico" ]; then
    local nombre
    for nombre in ad.env optimus-ldap-password optimus-smb-credentials; do
      if [ -f "$legado/$nombre" ] && [ ! -e "$canonico/$nombre" ]; then
        mv "$legado/$nombre" "$canonico/$nombre"
        echo "Secretos AD migrados a lab/ad/.lab-secrets/$nombre"
      fi
    done
    rmdir "$legado" 2>/dev/null || true
  fi
  chmod 600 "$canonico"/* 2>/dev/null || true
}
