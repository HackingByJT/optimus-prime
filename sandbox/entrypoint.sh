#!/bin/sh
# Optimus Prime — entrypoint del sandbox.
# AD-Lab.13/15: los secretos llegan a /run/secrets como 600 de root
# (Compose fuera de Swarm ignora uid/gid/mode) y el tmpfs destino
# nace 0700 de operador. Con cap_drop ALL root no tiene
# DAC_OVERRIDE: no puede ni entrar al tmpfs de operador, así que
# install/chmod/chown sobre el destino dan Permission denied.
# Diseño: root lee la fuente (es suya) y pasa el contenido por un
# pipe a un proceso ya bajado a operador (setpriv), que crea el
# destino 0400 con umask 077 dentro de su tmpfs. Sin capabilities
# nuevas, sin abrir permisos y sin secretos en argv.
set -eu

ORIGEN="${OPTIMUS_SECRETS_ORIGEN:-/run/secrets}"
DESTINO="${OPTIMUS_SECRETS_DESTINO:-/run/optimus-secrets}"
USUARIO="${OPTIMUS_SANDBOX_USUARIO:-operador}"

if [ "$(id -u)" = "0" ] && id "$USUARIO" >/dev/null 2>&1; then
    UID_USUARIO="$(id -u "$USUARIO")"
    GID_USUARIO="$(id -g "$USUARIO")"
    for nombre in optimus-ldap-password optimus-smb-credentials; do
        if [ -f "$ORIGEN/$nombre" ]; then
            # El destino solo lo toca operador: root ni stat ni crea
            # nada dentro del tmpfs 0700 ajeno. Escritura atómica
            # vía temporal del propio operador y mv en el mismo dir.
            cat "$ORIGEN/$nombre" | setpriv \
                --reuid="$UID_USUARIO" --regid="$GID_USUARIO" --clear-groups \
                --inh-caps=-all --ambient-caps=-all \
                /bin/sh -c 'umask 077; cat > "$1.tmp" && chmod 0400 "$1.tmp" && mv -f "$1.tmp" "$1"' \
                sh "$DESTINO/$nombre"
        fi
    done
    # Baja a operador sin capabilities heredadas ni ambientales.
    # AD-Lab.15: sin --bounding-set: aplicarlo exige SETPCAP, que
    # cap_drop ALL retira (EPERM, sandbox exit 127 en el VPS). No
    # hace falta: al bajar a operador las efectivas quedan en 0 y
    # no-new-privileges impide recuperarlas vía setuid/file caps.
    exec setpriv --reuid="$UID_USUARIO" --regid="$GID_USUARIO" --clear-groups \
        --inh-caps=-all --ambient-caps=-all "$@"
fi

exec "$@"
