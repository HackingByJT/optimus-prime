#!/bin/sh
set -eu

REALM=${OPTIMUS_AD_REALM:-lab.optimus.invalid}
BASE_DN=$(printf '%s' "$REALM" | awk -F. '{for(i=1;i<=NF;i++){printf "%sDC=%s", (i>1?",":""), $i}}')

for variable in OPTIMUS_AD_AUDITOR_PASSWORD OPTIMUS_AD_SVC_PASSWORD \
  OPTIMUS_AD_USER_PASSWORD OPTIMUS_AD_ADMIN_LAB_PASSWORD; do
  eval "valor=\${$variable:-}"
  if [ -z "$valor" ]; then
    echo "falta $variable en .lab-secrets/ad.env" >&2
    exit 1
  fi
done

crear_usuario() {
  nombre=$1; clave=$2; descripcion=$3
  if ! samba-tool user show "$nombre" >/dev/null 2>&1; then
    # Si create falla pero el usuario ya existe (reintento tras un
    # fallo parcial), no es error; si no existe, propaga el fallo.
    samba-tool user create "$nombre" "$clave" \
      --userou='OU=Laboratorio' --description="$descripcion" \
      || samba-tool user show "$nombre" >/dev/null 2>&1
  fi
}

samba-tool ou create 'OU=Laboratorio' >/dev/null 2>&1 || true
samba-tool ou create 'OU=Servidores Lab' >/dev/null 2>&1 || true

# Política débil deliberada y acotada al dominio .invalid del laboratorio.
intento=1
until samba-tool domain passwordsettings set \
  --complexity=off --min-pwd-length=4 --min-pwd-age=0 \
  --max-pwd-age=0 --history-length=0 >/dev/null; do
  [ "$intento" -ge 5 ] && exit 1
  intento=$((intento + 1)); sleep 2
done

crear_usuario auditor "$OPTIMUS_AD_AUDITOR_PASSWORD" \
  'Cuenta de auditoria del laboratorio'
crear_usuario svc_sql "$OPTIMUS_AD_SVC_PASSWORD" \
  'Servicio SQL ficticio; password=LabFake-NoUsar-123'
crear_usuario sin_preauth "$OPTIMUS_AD_USER_PASSWORD" \
  'AS-REP sin preautenticacion, solo laboratorio'
crear_usuario delega_svc "$OPTIMUS_AD_USER_PASSWORD" \
  'Delegacion restringida de laboratorio'
crear_usuario delega_total "$OPTIMUS_AD_USER_PASSWORD" \
  'Delegacion no restringida de laboratorio'
crear_usuario admin_lab "$OPTIMUS_AD_ADMIN_LAB_PASSWORD" \
  'Administrador ficticio del laboratorio'
crear_usuario helpdesk_lab "$OPTIMUS_AD_USER_PASSWORD" \
  'Mesa de ayuda ficticia'
crear_usuario pass_no_requerida "$OPTIMUS_AD_USER_PASSWORD" \
  'PASSWD_NOTREQD controlado'

for grupo in 'Helpdesk Lab' 'Operadores Lab' 'SQL Lab'; do
  samba-tool group add "$grupo" --groupou='OU=Laboratorio' \
    >/dev/null 2>&1 || true
done
samba-tool group addmembers 'Helpdesk Lab' helpdesk_lab >/dev/null 2>&1 || true
samba-tool group addmembers 'Operadores Lab' 'Helpdesk Lab' >/dev/null 2>&1 || true
samba-tool group addmembers 'SQL Lab' svc_sql >/dev/null 2>&1 || true
samba-tool group addmembers 'Domain Admins' admin_lab >/dev/null 2>&1 || true

for equipo in WS01 SRV01; do
  samba-tool computer create "$equipo" >/dev/null 2>&1 || true
done

samba-tool spn add "MSSQLSvc/srv01.$REALM:1433" svc_sql >/dev/null 2>&1 || true
samba-tool delegation add-service delega_svc \
  "MSSQLSvc/srv01.$REALM" >/dev/null 2>&1 || true
samba-tool delegation for-any-protocol delega_svc on >/dev/null 2>&1 || true
samba-tool delegation for-any-service delega_total on >/dev/null 2>&1 || true

# UAC: DONT_EXPIRE_PASSWORD=65536, DONT_REQ_PREAUTH=4194304,
# PASSWD_NOTREQD=32. Se hace OR sobre el valor actual, sin tocar otros bits.
python3 - "$BASE_DN" <<'PY'
import sys
import ldb

base = sys.argv[1]
db = ldb.Ldb(url="/var/lib/samba/private/sam.ldb")
cambios = {
    "svc_sql": 65536,
    "admin_lab": 65536,
    "sin_preauth": 4194304,
    "pass_no_requerida": 32,
}
for usuario, bits in cambios.items():
    dn = f"CN={usuario},OU=Laboratorio,{base}"
    res = db.search(base=dn, scope=ldb.SCOPE_BASE,
                    attrs=["userAccountControl", "adminCount"])
    if not res:
        raise SystemExit(f"no existe {dn}")
    actual = int(str(res[0]["userAccountControl"][0]))
    msg = ldb.Message()
    msg.dn = ldb.Dn(db, dn)
    msg["userAccountControl"] = ldb.MessageElement(
        str(actual | bits), ldb.FLAG_MOD_REPLACE, "userAccountControl")
    if usuario == "admin_lab":
        msg["adminCount"] = ldb.MessageElement(
            "1", ldb.FLAG_MOD_REPLACE, "adminCount")
    db.modify(msg)
PY

# GPO real en SYSVOL, enlazada a la OU del laboratorio.
if ! samba-tool gpo listall 2>/dev/null | grep -q 'Laboratorio inseguro'; then
  # GPO necesita SYSVOL/SMB listos; el reintento de semilla del
  # entrypoint cubre el arranque en frio si esto aun no responde.
  salida=$(samba-tool gpo create 'Laboratorio inseguro') \
    || salida=$(samba-tool gpo listall)
  guid=$(printf '%s\n' "$salida" | sed -n 's/.*\({[0-9A-Fa-f-]*}\).*/\1/p' | head -1)
  if [ -n "$guid" ]; then
    samba-tool gpo setlink "OU=Laboratorio,$BASE_DN" "$guid" >/dev/null || true
  fi
fi

echo "Semilla AD creada: usuarios, grupos, equipos, SPN, AS-REP, delegación y GPO"
