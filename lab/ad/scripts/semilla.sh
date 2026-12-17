#!/bin/sh
set -eu

# AD-Lab.7: cada paso lleva etiqueta en stderr. En el VPS la semilla
# abortaba con "Aborted (core dumped)" en los 5 intentos sin decir en
# que comando. Nunca se usa set -x ni se imprimen claves: las etiquetas
# nombran el paso y el objeto, y stderr de cada comando queda visible
# para que diagnostico-ad.log conserve la causa exacta.
paso() { echo "[semilla] $*" >&2; }

REALM=${OPTIMUS_AD_REALM:-lab.optimus.invalid}
BASE_DN=$(printf '%s' "$REALM" | awk -F. '{for(i=1;i<=NF;i++){printf "%sDC=%s", (i>1?",":""), $i}}')
LDAP_URL=${OPTIMUS_AD_LDAP_URL:-ldap://127.0.0.1}
ADMIN_UPN="administrator@$REALM"

for variable in OPTIMUS_AD_ADMIN_PASSWORD OPTIMUS_AD_AUDITOR_PASSWORD \
  OPTIMUS_AD_SVC_PASSWORD OPTIMUS_AD_USER_PASSWORD \
  OPTIMUS_AD_ADMIN_LAB_PASSWORD; do
  eval "valor=\${$variable:-}"
  if [ -z "$valor" ]; then
    echo "[semilla] ERROR falta $variable en .lab-secrets/ad.env" >&2
    exit 1
  fi
done

# Clave de administrador solo en archivo temporal 600 para ldapsearch/
# ldapmodify (-y), nunca en argv ni en los logs.
PWFILE=$(mktemp /tmp/optimus-ad-admin.XXXXXX)
chmod 600 "$PWFILE"
printf '%s' "$OPTIMUS_AD_ADMIN_PASSWORD" > "$PWFILE"
trap 'rm -f "$PWFILE"' EXIT INT TERM

ldap_buscar() {
  ldapsearch -x -LLL -H "$LDAP_URL" -D "$ADMIN_UPN" -y "$PWFILE" "$@"
}

ldap_modificar() {
  ldapmodify -x -H "$LDAP_URL" -D "$ADMIN_UPN" -y "$PWFILE"
}

# LDAP puede tardar tras domain info; espera acotada con etiqueta.
paso "esperar-ldap"
intento=1
until ldap_buscar -s base -b "$BASE_DN" dn >/dev/null; do
  if [ "$intento" -ge 15 ]; then
    echo "[semilla] ERROR paso=esperar-ldap: LDAP no respondio" >&2
    exit 1
  fi
  intento=$((intento + 1)); sleep 2
done

existe_dn() {
  ldap_buscar -s base -b "$1" dn 2>/dev/null | grep -q '^dn:'
}

crear_ou() {
  nombre=$1
  paso "ou-crear $nombre"
  if existe_dn "OU=$nombre,$BASE_DN"; then
    paso "ou-crear $nombre (ya existe)"
    return 0
  fi
  samba-tool ou create "OU=$nombre" || true
  if ! existe_dn "OU=$nombre,$BASE_DN"; then
    echo "[semilla] ERROR paso=ou-crear objeto=$nombre" >&2
    return 1
  fi
}

crear_usuario() {
  nombre=$1; clave=$2; descripcion=$3
  paso "usuario-crear $nombre"
  if samba-tool user show "$nombre" >/dev/null 2>&1; then
    paso "usuario-crear $nombre (ya existe)"
    return 0
  fi
  # stderr visible a proposito: si samba-tool aborta, la etiqueta
  # anterior nombra el usuario exacto. La clave va solo en argv del
  # proceso hijo, nunca se imprime.
  samba-tool user create "$nombre" "$clave" \
    --userou='OU=Laboratorio' --description="$descripcion" || true
  if ! samba-tool user show "$nombre" >/dev/null 2>&1; then
    echo "[semilla] ERROR paso=usuario-crear objeto=$nombre" >&2
    return 1
  fi
}

crear_grupo() {
  grupo=$1
  paso "grupo-crear $grupo"
  if samba-tool group show "$grupo" >/dev/null 2>&1; then
    paso "grupo-crear $grupo (ya existe)"
    return 0
  fi
  samba-tool group add "$grupo" --groupou='OU=Laboratorio' || true
  if ! samba-tool group show "$grupo" >/dev/null 2>&1; then
    echo "[semilla] ERROR paso=grupo-crear objeto=$grupo" >&2
    return 1
  fi
}

anadir_miembro() {
  grupo=$1; miembro=$2
  paso "grupo-miembro $grupo += $miembro"
  samba-tool group addmembers "$grupo" "$miembro" >/dev/null || true
  if ! samba-tool group listmembers "$grupo" 2>/dev/null \
      | grep -qix "$miembro"; then
    echo "[semilla] ERROR paso=grupo-miembro objeto=$grupo/$miembro" >&2
    return 1
  fi
}

crear_equipo() {
  equipo=$1
  paso "equipo-crear $equipo"
  if samba-tool computer list 2>/dev/null | grep -qix "$equipo"; then
    paso "equipo-crear $equipo (ya existe)"
    return 0
  fi
  samba-tool computer create "$equipo" || true
  if ! samba-tool computer list 2>/dev/null | grep -qix "$equipo"; then
    echo "[semilla] ERROR paso=equipo-crear objeto=$equipo" >&2
    return 1
  fi
}

# Valor actual de un atributo entero via LDAP autenticado.
atributo_entero() {
  dn=$1; atributo=$2
  ldap_buscar -s base -b "$dn" "$atributo" 2>/dev/null \
    | awk -v a="$atributo:" '$1 == a {print $2; exit}'
}

crear_ou 'Laboratorio'
crear_ou 'Servidores Lab'

# Política débil deliberada y acotada al dominio .invalid del laboratorio.
paso "passwordsettings"
intento=1
until samba-tool domain passwordsettings set \
  --complexity=off --min-pwd-length=4 --min-pwd-age=0 \
  --max-pwd-age=0 --history-length=0; do
  if [ "$intento" -ge 5 ]; then
    echo "[semilla] ERROR paso=passwordsettings" >&2
    exit 1
  fi
  intento=$((intento + 1)); sleep 2
done

crear_usuario auditor "$OPTIMUS_AD_AUDITOR_PASSWORD" \
  'Cuenta de auditoria del laboratorio'
crear_usuario svc_sql "$OPTIMUS_AD_SVC_PASSWORD" \
  'Servicio SQL ficticio; password=LabSql2026!'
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

crear_grupo 'Helpdesk Lab'
crear_grupo 'Operadores Lab'
crear_grupo 'SQL Lab'
anadir_miembro 'Helpdesk Lab' helpdesk_lab
anadir_miembro 'Operadores Lab' 'Helpdesk Lab'
anadir_miembro 'SQL Lab' svc_sql
anadir_miembro 'Domain Admins' admin_lab

crear_equipo WS01
crear_equipo SRV01

paso "spn-add svc_sql"
samba-tool spn add "MSSQLSvc/srv01.$REALM:1433" svc_sql || true
if ! samba-tool spn list svc_sql 2>/dev/null \
    | grep -qi "MSSQLSvc/srv01.$REALM:1433"; then
  echo "[semilla] ERROR paso=spn-add objeto=svc_sql" >&2
  exit 1
fi

# Delegaciones: se ejecutan con etiqueta y se verifica el estado por
# LDAP (bits de userAccountControl / msDS-AllowedToDelegateTo), en vez
# de tragar el error con || true sin comprobar nada.
paso "delegacion-servicio delega_svc"
samba-tool delegation add-service delega_svc \
  "MSSQLSvc/srv01.$REALM" || true
if ! ldap_buscar -s base -b "CN=delega_svc,OU=Laboratorio,$BASE_DN" \
    msDS-AllowedToDelegateTo 2>/dev/null \
    | grep -qi "MSSQLSvc/srv01.$REALM"; then
  echo "[semilla] ERROR paso=delegacion-servicio objeto=delega_svc" >&2
  exit 1
fi

paso "delegacion-protocolo delega_svc"
samba-tool delegation for-any-protocol delega_svc on || true
uac=$(atributo_entero "CN=delega_svc,OU=Laboratorio,$BASE_DN" \
  userAccountControl)
if [ -z "$uac" ] || [ $((uac & 16777216)) -eq 0 ]; then
  echo "[semilla] ERROR paso=delegacion-protocolo objeto=delega_svc" >&2
  exit 1
fi

paso "delegacion-total delega_total"
samba-tool delegation for-any-service delega_total on || true
uac=$(atributo_entero "CN=delega_total,OU=Laboratorio,$BASE_DN" \
  userAccountControl)
if [ -z "$uac" ] || [ $((uac & 524288)) -eq 0 ]; then
  echo "[semilla] ERROR paso=delegacion-total objeto=delega_total" >&2
  exit 1
fi

# UAC por LDAP autenticado, NO modificando sam.ldb en directo con
# python-ldb mientras Samba corre: ese acceso directo es la causa
# probable del "Aborted (core dumped)" de AD-Lab.6 (bloqueo/modulos
# LDB contra el proceso vivo). Se lee el valor actual, se hace OR de
# los bits y se escribe con ldapmodify; luego se relee y se verifica.
# DONT_EXPIRE_PASSWORD=65536, DONT_REQ_PREAUTH=4194304,
# PASSWD_NOTREQD=32.
aplicar_uac() {
  usuario=$1; bits=$2
  dn="CN=$usuario,OU=Laboratorio,$BASE_DN"
  paso "uac-ldap $usuario bits=$bits"
  actual=$(atributo_entero "$dn" userAccountControl)
  if [ -z "$actual" ]; then
    echo "[semilla] ERROR paso=uac-ldap objeto=$usuario sin UAC" >&2
    return 1
  fi
  nuevo=$((actual | bits))
  if [ "$usuario" = "admin_lab" ]; then
    ldap_modificar <<EOF
dn: $dn
changetype: modify
replace: userAccountControl
userAccountControl: $nuevo
-
replace: adminCount
adminCount: 1
EOF
  else
    ldap_modificar <<EOF
dn: $dn
changetype: modify
replace: userAccountControl
userAccountControl: $nuevo
EOF
  fi
  releido=$(atributo_entero "$dn" userAccountControl)
  if [ -z "$releido" ] || [ $((releido & bits)) -ne "$bits" ]; then
    echo "[semilla] ERROR paso=uac-ldap objeto=$usuario no verificado" >&2
    return 1
  fi
}

aplicar_uac svc_sql 65536
aplicar_uac admin_lab 65536
aplicar_uac sin_preauth 4194304
aplicar_uac pass_no_requerida 32

# GPO real en SYSVOL, enlazada a la OU del laboratorio. SYSVOL/SMB
# puede tardar mas que LDAP: espera acotada a que gpo listall
# responda, creacion con reintentos y verificacion del enlace.
paso "gpo-esperar-sysvol"
intento=1
until samba-tool gpo listall >/dev/null; do
  if [ "$intento" -ge 10 ]; then
    echo "[semilla] ERROR paso=gpo-esperar-sysvol" >&2
    exit 1
  fi
  intento=$((intento + 1)); sleep 3
done

guid=$(samba-tool gpo listall 2>/dev/null \
  | awk '/Laboratorio inseguro/{print; exit}' \
  | sed -n 's/.*\({[0-9A-Fa-f-]*}\).*/\1/p')
if [ -z "$guid" ]; then
  # listall puede no traer el GUID en la misma linea del nombre; se
  # crea y se captura el GUID de la salida, con reintentos acotados.
  intento=1
  while [ -z "$guid" ]; do
    paso "gpo-crear intento=$intento"
    salida=$(samba-tool gpo create 'Laboratorio inseguro' 2>&1) || true
    guid=$(printf '%s\n' "$salida" \
      | sed -n 's/.*\({[0-9A-Fa-f-]*}\).*/\1/p' | head -1)
    if [ -z "$guid" ]; then
      echo "[semilla] gpo-crear sin GUID; salida: $salida" >&2
      if [ "$intento" -ge 5 ]; then
        echo "[semilla] ERROR paso=gpo-crear" >&2
        exit 1
      fi
      intento=$((intento + 1)); sleep 3
      # Puede haberse creado pese al error: releer antes de repetir.
      if samba-tool gpo listall 2>/dev/null \
          | grep -q 'Laboratorio inseguro'; then
        salida=$(samba-tool gpo listall 2>/dev/null)
        guid=$(printf '%s\n' "$salida" \
          | sed -n 's/.*\({[0-9A-Fa-f-]*}\).*/\1/p' | head -1)
      fi
    fi
  done
fi

paso "gpo-enlazar $guid"
intento=1
until samba-tool gpo setlink "OU=Laboratorio,$BASE_DN" "$guid"; do
  if [ "$intento" -ge 5 ]; then
    echo "[semilla] ERROR paso=gpo-enlazar objeto=$guid" >&2
    exit 1
  fi
  intento=$((intento + 1)); sleep 3
done
if ! samba-tool gpo getlink "OU=Laboratorio,$BASE_DN" 2>/dev/null \
    | grep -qi "$guid"; then
  echo "[semilla] ERROR paso=gpo-verificar-enlace objeto=$guid" >&2
  exit 1
fi

paso "completa"
echo "Semilla AD creada: usuarios, grupos, equipos, SPN, AS-REP, delegación y GPO"
