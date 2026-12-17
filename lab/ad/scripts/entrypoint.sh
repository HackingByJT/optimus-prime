#!/bin/sh
set -eu

REALM=${OPTIMUS_AD_REALM:-lab.optimus.invalid}
REALM_UPPER=$(printf '%s' "$REALM" | tr '[:lower:]' '[:upper:]')
DOMAIN=${OPTIMUS_AD_DOMAIN:-LAB}
DC_IP=${OPTIMUS_AD_DC_IP:-10.77.10.10}
: "${OPTIMUS_AD_ADMIN_PASSWORD:?falta OPTIMUS_AD_ADMIN_PASSWORD en .lab-secrets/ad.env}"

mkdir -p /var/lib/samba/private /etc/samba /srv/optimus-ad-lab
printf '%s dc01.%s dc01\n127.0.0.1 localhost\n' "$DC_IP" "$REALM" > /etc/hosts
printf 'nameserver 127.0.0.1\nsearch %s\n' "$REALM" > /etc/resolv.conf || true

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --realm="$REALM_UPPER" \
    --domain="$DOMAIN" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="$OPTIMUS_AD_ADMIN_PASSWORD" \
    --host-ip="$DC_IP" \
    --option="interfaces=lo eth0" \
    --option="bind interfaces only=yes"
fi

cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

# Configuraciones débiles CONTROLADAS del laboratorio. El marcador hace
# idempotente el arranque; reset borra los volúmenes y regenera todo.
if ! grep -q 'OPTIMUS-AD-LAB-WEAK' /etc/samba/smb.conf; then
  cat >> /etc/samba/smb.conf <<'EOF'

# OPTIMUS-AD-LAB-WEAK: solo laboratorio aislado, nunca producción.
[global]
    server min protocol = NT1
    server signing = disabled
    map to guest = Bad User
    restrict anonymous = 0
    ldap server require strong auth = no
    allow dns updates = nonsecure

[publico-lab]
    path = /srv/optimus-ad-lab
    browseable = yes
    read only = no
    guest ok = yes
    force user = nobody
EOF
fi
printf 'Archivo ficticio del laboratorio AD de Optimus Prime.\n' \
  > /srv/optimus-ad-lab/leeme-lab.txt
chmod 0777 /srv/optimus-ad-lab /srv/optimus-ad-lab/leeme-lab.txt

samba --foreground --no-process-group &
SAMBA_PID=$!
trap 'kill "$SAMBA_PID" 2>/dev/null || true' INT TERM

i=0
until samba-tool domain info 127.0.0.1 >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -gt 60 ]; then
    echo "Samba AD no respondió tras 120 s" >&2
    exit 1
  fi
  sleep 2
done

if [ ! -f /var/lib/samba/.optimus-ad-semilla-ok ]; then
  /usr/local/bin/optimus-ad-semilla
  touch /var/lib/samba/.optimus-ad-semilla-ok
fi

echo "Optimus AD Lab listo: dc01.$REALM ($DC_IP), red interna sin puertos públicos"
wait "$SAMBA_PID"
