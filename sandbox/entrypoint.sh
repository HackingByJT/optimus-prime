#!/bin/sh
# Optimus Prime — entrypoint del sandbox.
# AD-Lab.11: Docker Compose fuera de Swarm ignora uid/gid/mode de los
# secretos, así que llegan a /run/secrets como 600 de root y operador
# no podía leerlos. Cuando el laboratorio AD arranca el sandbox como
# root, este entrypoint copia solo los secretos del laboratorio a un
# tmpfs 0400 de operador y baja privilegios antes de ejecutar el
# comando. Sin secretos (sandbox normal) no hace nada especial.
set -eu

ORIGEN="${OPTIMUS_SECRETS_ORIGEN:-/run/secrets}"
DESTINO="${OPTIMUS_SECRETS_DESTINO:-/run/optimus-secrets}"
USUARIO="${OPTIMUS_SANDBOX_USUARIO:-operador}"

if [ "$(id -u)" = "0" ] && id "$USUARIO" >/dev/null 2>&1; then
    UID_USUARIO="$(id -u "$USUARIO")"
    GID_USUARIO="$(id -g "$USUARIO")"
    mkdir -p "$DESTINO"
    chown "$UID_USUARIO:$GID_USUARIO" "$DESTINO"
    chmod 0700 "$DESTINO"
    for nombre in optimus-ldap-password optimus-smb-credentials; do
        if [ -f "$ORIGEN/$nombre" ]; then
            install -o "$UID_USUARIO" -g "$GID_USUARIO" -m 0400 \
                "$ORIGEN/$nombre" "$DESTINO/$nombre"
        fi
    done
    # Baja a operador sin capabilities heredadas ni ambientales.
    exec setpriv --reuid="$UID_USUARIO" --regid="$GID_USUARIO" --clear-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all "$@"
fi

exec "$@"
