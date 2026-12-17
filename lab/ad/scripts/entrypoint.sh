#!/bin/sh
set -eu

REALM=${OPTIMUS_AD_REALM:-lab.optimus.invalid}
REALM_UPPER=$(printf '%s' "$REALM" | tr '[:lower:]' '[:upper:]')
DOMAIN=${OPTIMUS_AD_DOMAIN:-LAB}
DC_IP=${OPTIMUS_AD_DC_IP:-10.77.10.10}
: "${OPTIMUS_AD_ADMIN_PASSWORD:?falta OPTIMUS_AD_ADMIN_PASSWORD en .lab-secrets/ad.env}"

mkdir -p /var/lib/samba/private /etc/samba /srv/optimus-ad-lab
# AD-Lab.6: el healthcheck exige este marcador, que solo se crea tras
# terminar la semilla. Sin el, Docker daba healthy con LDAP arriba
# mientras la semilla aun corria; si la semilla fallaba, el entrypoint
# salia, mataba Samba y el DC desaparecia tras el OK de verificar.
rm -f /var/lib/samba/.optimus-ad-listo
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
  if ! kill -0 "$SAMBA_PID" 2>/dev/null; then
    codigo=0; wait "$SAMBA_PID" || codigo=$?
    echo "ERROR: Samba AD termino antes de responder (codigo $codigo)" >&2
    exit 1
  fi
  i=$((i + 1))
  if [ "$i" -gt 60 ]; then
    echo "Samba AD no respondio tras 120 s" >&2
    exit 1
  fi
  sleep 2
done

# Semilla idempotente con reintentos: domain info puede responder antes
# de que SMB/SYSVOL/GPO esten listos y un paso transitorio no debe
# tumbar el DC. Si tras los reintentos sigue fallando, se sale con
# error claro y levantar/corrida guardan el diagnostico con los logs.
if [ ! -f /var/lib/samba/.optimus-ad-semilla-ok ]; then
  intento=1
  until /usr/local/bin/optimus-ad-semilla; do
    if [ "$intento" -ge 5 ]; then
      echo "ERROR: la semilla AD fallo tras $intento intentos; revisa lab/ad/resultados/diagnostico-ad.log" >&2
      exit 1
    fi
    intento=$((intento + 1))
    echo "Semilla AD incompleta; reintento $intento/5 en 5 s..." >&2
    sleep 5
  done
  touch /var/lib/samba/.optimus-ad-semilla-ok
fi

touch /var/lib/samba/.optimus-ad-listo
echo "Optimus AD Lab listo: dc01.$REALM ($DC_IP), red interna sin puertos públicos"
codigo=0
wait "$SAMBA_PID" || codigo=$?
echo "Samba AD termino (codigo $codigo)" >&2
exit "$codigo"
