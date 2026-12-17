#!/bin/sh
set -eu

# AD-Lab.8: idempotencia real al reintentar sobre un dominio ya
# sembrado a medias. Miembro ya presente y equipo ya existente son
# exito verificado, no error: en el VPS addmembers respondia
# "Attribute member already exists" y computer create WS01
# "already exists" era fatal porque la verificacion buscaba "WS01"
# exacto y computer list devuelve "WS01$".
#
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

# listmembers/computer list pueden devolver el nombre pelado, con $
# final (WS01$) o como DN (CN=WS01,CN=Computers,...). Se normaliza
# cada linea antes de comparar, sin distinguir mayusculas.
nombre_en_lista() {
  buscado=$1
  awk -v m="$buscado" '
    BEGIN { m = tolower(m); sub(/\$$/, "", m) }
    {
      linea = $0
      sub(/\r$/, "", linea)
      if (linea ~ /^CN=/) { sub(/^CN=/, "", linea); sub(/,.*/, "", linea) }
      sub(/\$$/, "", linea)
      if (tolower(linea) == m) encontrado = 1
    }
    END { exit !encontrado }'
}

es_miembro() {
  samba-tool group listmembers "$1" 2>/dev/null | nombre_en_lista "$2"
}

anadir_miembro() {
  grupo=$1; miembro=$2
  paso "grupo-miembro $grupo += $miembro"
  if es_miembro "$grupo" "$miembro"; then
    paso "grupo-miembro $grupo += $miembro (ya es miembro)"
    return 0
  fi
  samba-tool group addmembers "$grupo" "$miembro" >/dev/null || true
  if ! es_miembro "$grupo" "$miembro"; then
    echo "[semilla] ERROR paso=grupo-miembro objeto=$grupo/$miembro" >&2
    return 1
  fi
}

existe_equipo() {
  equipo=$1
  if ldap_buscar -b "$BASE_DN" "(sAMAccountName=$equipo\$)" dn \
      2>/dev/null | grep -q '^dn:'; then
    return 0
  fi
  samba-tool computer list 2>/dev/null | nombre_en_lista "$equipo"
}

crear_equipo() {
  equipo=$1
  paso "equipo-crear $equipo"
  if existe_equipo "$equipo"; then
    paso "equipo-crear $equipo (ya existe)"
    return 0
  fi
  samba-tool computer create "$equipo" || true
  if ! existe_equipo "$equipo"; then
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

existe_spn() {
  samba-tool spn list svc_sql 2>/dev/null \
    | grep -qiF "MSSQLSvc/srv01.$REALM:1433"
}

paso "spn-add svc_sql"
if existe_spn; then
  paso "spn-add svc_sql (ya existe)"
else
  samba-tool spn add "MSSQLSvc/srv01.$REALM:1433" svc_sql || true
  if ! existe_spn; then
    echo "[semilla] ERROR paso=spn-add objeto=svc_sql" >&2
    exit 1
  fi
fi

# Delegaciones: se ejecutan con etiqueta y se verifica el estado por
# LDAP (bits de userAccountControl / msDS-AllowedToDelegateTo), en vez
# de tragar el error con || true sin comprobar nada.
tiene_delegacion_servicio() {
  ldap_buscar -s base -b "CN=delega_svc,OU=Laboratorio,$BASE_DN" \
    msDS-AllowedToDelegateTo 2>/dev/null \
    | grep -qiF "MSSQLSvc/srv01.$REALM"
}

# Bit UAC ya activo = delegacion ya aplicada en un intento anterior.
bit_uac_activo() {
  usuario=$1; bit=$2
  uac=$(atributo_entero "CN=$usuario,OU=Laboratorio,$BASE_DN" \
    userAccountControl)
  [ -n "$uac" ] && [ $((uac & bit)) -ne 0 ]
}

paso "delegacion-servicio delega_svc"
if tiene_delegacion_servicio; then
  paso "delegacion-servicio delega_svc (ya existe)"
else
  samba-tool delegation add-service delega_svc \
    "MSSQLSvc/srv01.$REALM" || true
  if ! tiene_delegacion_servicio; then
    echo "[semilla] ERROR paso=delegacion-servicio objeto=delega_svc" >&2
    exit 1
  fi
fi

paso "delegacion-protocolo delega_svc"
if bit_uac_activo delega_svc 16777216; then
  paso "delegacion-protocolo delega_svc (ya activa)"
else
  samba-tool delegation for-any-protocol delega_svc on || true
  if ! bit_uac_activo delega_svc 16777216; then
    echo "[semilla] ERROR paso=delegacion-protocolo objeto=delega_svc" >&2
    exit 1
  fi
fi

paso "delegacion-total delega_total"
if bit_uac_activo delega_total 524288; then
  paso "delegacion-total delega_total (ya activa)"
else
  samba-tool delegation for-any-service delega_total on || true
  if ! bit_uac_activo delega_total 524288; then
    echo "[semilla] ERROR paso=delegacion-total objeto=delega_total" >&2
    exit 1
  fi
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

# GPO real en SYSVOL, enlazada a la OU del laboratorio.
#
# AD-Lab.9: en el VPS, `gpo create` sin credenciales devolvía un
# GUID pero `gpo setlink` respondía "GPO '{GUID}' does not exist"
# en los 5 intentos: un GUID fantasma, sin objeto enlazable. Los
# comandos gpo necesitan credenciales de administrador (crean el
# objeto AD y copian la plantilla a SYSVOL por SMB); sin -U usan
# acceso local/anónimo y el resultado no queda consistente. La
# clave va por PASSWD_FILE (archivo temporal 600 ya creado para
# LDAP), nunca en argv ni en los logs.
#
# Además ya no se enlaza un GUID sin verificar: tras crear se exige
# que el GUID aparezca en `gpo listall` junto al nombre y que
# `gpo show` responda. Si es fantasma, se diagnostica SYSVOL
# (ntacl sysvolcheck + listado de Policies), se borra solo esa GPO
# de laboratorio incompleta y se recrea con credenciales.
SYSVOL_POLICIES=${OPTIMUS_AD_SYSVOL_POLICIES:-/var/lib/samba/sysvol/$REALM/Policies}

paso "gpo-esperar-sysvol"
intento=1
until PASSWD_FILE="$PWFILE" samba-tool gpo listall \
    -U administrator >/dev/null; do
  if [ "$intento" -ge 10 ]; then
    echo "[semilla] ERROR paso=gpo-esperar-sysvol" >&2
    exit 1
  fi
  intento=$((intento + 1)); sleep 3
done

# listall imprime bloques: "GPO : {guid}" y luego
# "display name : Laboratorio inseguro" en otra linea. Se recuerda
# el ultimo GUID visto y se devuelve al llegar al nombre buscado;
# asi una GPO ya creada en un intento anterior se reutiliza en vez
# de crear otra.
guid_gpo() {
  PASSWD_FILE="$PWFILE" samba-tool gpo listall -U administrator \
    2>/dev/null | awk '
    /\{[0-9A-Fa-f-]+\}/ {
      guid = $0
      sub(/.*\{/, "{", guid)
      sub(/\}.*/, "}", guid)
    }
    /Laboratorio inseguro/ { print guid; exit }'
}

# GPO real y enlazable: el GUID de listall (con el nombre del
# laboratorio) coincide y `gpo show` responde sin error.
gpo_verificada() {
  [ -n "$1" ] || return 1
  [ "$(guid_gpo)" = "$1" ] || return 1
  PASSWD_FILE="$PWFILE" samba-tool gpo show "$1" \
    -U administrator >/dev/null 2>&1
}

# Espera acotada a que la GPO creada aparezca verificada; SYSVOL y
# LDAP pueden tardar unos segundos en verse entre si.
esperar_gpo_verificada() {
  intento=1
  until gpo_verificada "$1"; do
    [ "$intento" -ge 10 ] && return 1
    intento=$((intento + 1)); sleep 2
  done
}

# Diagnostico y limpieza de una GPO fantasma/incompleta del
# laboratorio: deja la causa en el log y borra solo ese GUID
# (objeto AD con gpo del y carpeta SYSVOL si quedo huerfana), para
# recrearla limpia. Nunca toca otras GPO.
descartar_gpo_fantasma() {
  fantasma=$1
  paso "gpo-diagnostico $fantasma (no verificada en listall/show)"
  samba-tool ntacl sysvolcheck >&2 || true
  ls -la "$SYSVOL_POLICIES" >&2 || true
  paso "gpo-descartar $fantasma"
  PASSWD_FILE="$PWFILE" samba-tool gpo del "$fantasma" \
    -U administrator >&2 || true
  case "$fantasma" in
    \{[0-9A-Fa-f-]*\})
      if [ -d "$SYSVOL_POLICIES/$fantasma" ] \
          && [ "$(guid_gpo)" != "$fantasma" ]; then
        rm -rf "$SYSVOL_POLICIES/$fantasma"
      fi
      ;;
  esac
}

guid=$(guid_gpo)
if [ -n "$guid" ] && esperar_gpo_verificada "$guid"; then
  paso "gpo-crear (ya existe) $guid"
else
  if [ -n "$guid" ]; then
    descartar_gpo_fantasma "$guid"
    guid=""
  fi
  intento=1
  while [ -z "$guid" ]; do
    paso "gpo-crear intento=$intento"
    salida=$(PASSWD_FILE="$PWFILE" samba-tool gpo create \
      'Laboratorio inseguro' -U administrator 2>&1) || true
    echo "[semilla] gpo-crear salida: $salida" >&2
    candidato=$(printf '%s\n' "$salida" \
      | sed -n 's/.*\({[0-9A-Fa-f-]*}\).*/\1/p' | head -1)
    if [ -n "$candidato" ] \
        && esperar_gpo_verificada "$candidato"; then
      guid=$candidato
      paso "gpo-crear verificada $guid"
    else
      # Sin GUID o GUID fantasma: no se enlaza nada sin verificar.
      # Puede haberse creado con otro GUID pese al error: releer.
      existente=$(guid_gpo)
      if [ -n "$existente" ] \
          && esperar_gpo_verificada "$existente"; then
        guid=$existente
        paso "gpo-crear verificada $guid (releida de listall)"
      elif [ "$intento" -ge 3 ]; then
        echo "[semilla] ERROR paso=gpo-crear sin GPO verificada" >&2
        exit 1
      else
        [ -n "$candidato" ] && descartar_gpo_fantasma "$candidato"
        intento=$((intento + 1)); sleep 3
      fi
    fi
  done
fi

gpo_enlazada() {
  PASSWD_FILE="$PWFILE" samba-tool gpo getlink \
    "OU=Laboratorio,$BASE_DN" -U administrator 2>/dev/null \
    | grep -qiF "$guid"
}

paso "gpo-enlazar $guid"
if gpo_enlazada; then
  paso "gpo-enlazar $guid (ya enlazada)"
else
  intento=1
  until PASSWD_FILE="$PWFILE" samba-tool gpo setlink \
      "OU=Laboratorio,$BASE_DN" "$guid" -U administrator; do
    if gpo_enlazada; then
      break
    fi
    if [ "$intento" -ge 5 ]; then
      echo "[semilla] ERROR paso=gpo-enlazar objeto=$guid" >&2
      exit 1
    fi
    intento=$((intento + 1)); sleep 3
  done
fi
if ! gpo_enlazada; then
  echo "[semilla] ERROR paso=gpo-verificar-enlace objeto=$guid" >&2
  exit 1
fi

paso "completa"
echo "Semilla AD creada: usuarios, grupos, equipos, SPN, AS-REP, delegación y GPO"
