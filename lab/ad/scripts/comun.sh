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

# AD-Lab.3: limpieza acotada de huérfanos. Un fallo anterior podía dejar
# optimus-sandbox creado sin conectar a optimus-ad-lab-net; Compose luego
# fallaba con "not connected to network" y detener.sh ni lo veía. Solo se
# tocan estos dos contenedores, esta red y (en reset confirmado) estos
# tres volúmenes AD. Nunca se borran secretos aquí ni el volumen de
# trabajo del sandbox (optimus-trabajo).
OPTIMUS_AD_RED="optimus-ad-lab-net"
OPTIMUS_AD_SUBRED="10.77.10.0/28"

optimus_ad_contenedor_existe() {
  docker container inspect "$1" >/dev/null 2>&1
}

optimus_ad_contenedor_conectado() {
  local redes
  redes="$(docker container inspect \
    -f '{{json .NetworkSettings.Networks}}' "$1" 2>/dev/null)" || return 1
  case "$redes" in
    *"\"$OPTIMUS_AD_RED\""*) return 0 ;;
    *) return 1 ;;
  esac
}

# El sandbox también sirve fuera del AD (Juice Shop): solo es "del
# laboratorio" si lleva montados los secretos AD o está en la red AD.
# Así detener.sh nunca mata un sandbox ajeno al laboratorio.
optimus_ad_sandbox_es_del_lab() {
  optimus_ad_contenedor_existe optimus-sandbox || return 1
  if optimus_ad_contenedor_conectado optimus-sandbox; then
    return 0
  fi
  local montajes
  montajes="$(docker container inspect \
    -f '{{json .Mounts}}' optimus-sandbox 2>/dev/null)" || return 1
  case "$montajes" in
    *optimus-ldap-password*) return 0 ;;
    *) return 1 ;;
  esac
}

optimus_ad_red_existe() {
  docker network inspect "$OPTIMUS_AD_RED" >/dev/null 2>&1
}

optimus_ad_red_subred() {
  docker network inspect \
    -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' \
    "$OPTIMUS_AD_RED" 2>/dev/null
}

optimus_ad_red_adjuntos() {
  docker network inspect \
    -f '{{range .Containers}}{{.Name}} {{end}}' \
    "$OPTIMUS_AD_RED" 2>/dev/null
}

# Quita la red solo si está vacía o si sus únicos adjuntos son los del
# laboratorio (ya retirados por el llamador en ese caso). Si hay un
# contenedor ajeno, no se toca nada y se devuelve error claro.
optimus_ad_quitar_red() {
  optimus_ad_red_existe || return 0
  local adjuntos nombre
  adjuntos="$(optimus_ad_red_adjuntos)"
  for nombre in $adjuntos; do
    case "$nombre" in
      optimus-ad-dc|optimus-sandbox) ;;
      *)
        echo "FALLA: la red $OPTIMUS_AD_RED tiene un contenedor ajeno ($nombre); no se toca." >&2
        return 1
        ;;
    esac
  done
  if [ -n "$adjuntos" ]; then
    # Adjuntos del laboratorio aún presentes: la red está en uso legítimo.
    return 0
  fi
  docker network rm "$OPTIMUS_AD_RED" >/dev/null
  echo "Red huérfana $OPTIMUS_AD_RED eliminada."
}

# Limpieza previa a levantar: retira solo contenedores del laboratorio
# que existan pero no estén conectados a la red AD (o cuya red tenga una
# subred vieja, p. ej. el /29 de AD-Lab.2), y la red si quedó huérfana.
# No borra volúmenes ni secretos.
optimus_ad_limpiar_huerfanos() {
  local subred="" red_mala=0 nombre
  if optimus_ad_red_existe; then
    subred="$(optimus_ad_red_subred)"
    [ "$subred" = "$OPTIMUS_AD_SUBRED" ] || red_mala=1
  fi
  for nombre in optimus-ad-dc optimus-sandbox; do
    if optimus_ad_contenedor_existe "$nombre"; then
      if [ "$red_mala" = 1 ] || ! optimus_ad_red_existe \
          || ! optimus_ad_contenedor_conectado "$nombre"; then
        docker rm -f "$nombre" >/dev/null
        echo "Contenedor huérfano $nombre eliminado (volúmenes y secretos conservados)."
      fi
    fi
  done
  if optimus_ad_red_existe; then
    if [ "$red_mala" = 1 ]; then
      # Subred vieja: tras retirar los del laboratorio debe quedar vacía;
      # si un ajeno la usa, quitar_red falla sin tocarlo.
      optimus_ad_quitar_red
      if optimus_ad_red_existe; then
        echo "FALLA: la red $OPTIMUS_AD_RED sigue con subred $subred; revísala a mano." >&2
        return 1
      fi
    else
      optimus_ad_quitar_red
    fi
  fi
}

# Detener: para el DC si existe, retira un sandbox/DC huérfano
# desconectado y la red si quedó vacía. Conserva volúmenes y secretos.
# Devuelve 0 siempre que el laboratorio quede detenido; imprime qué hizo.
optimus_ad_detener_limpio() {
  local hizo=0 nombre
  # AD-Lab.6: guardar estado/logs antes de parar o retirar nada.
  if optimus_ad_contenedor_existe optimus-ad-dc \
      || optimus_ad_sandbox_es_del_lab; then
    optimus_ad_capturar_diagnostico "antes de detener"
  fi
  if optimus_ad_contenedor_existe optimus-ad-dc; then
    docker stop optimus-ad-dc >/dev/null 2>&1 || true
    hizo=1
  fi
  if optimus_ad_sandbox_es_del_lab; then
    docker stop optimus-sandbox >/dev/null 2>&1 || true
    hizo=1
  fi
  for nombre in optimus-ad-dc optimus-sandbox; do
    if optimus_ad_contenedor_existe "$nombre" \
        && ! optimus_ad_contenedor_conectado "$nombre"; then
      if [ "$nombre" = optimus-sandbox ] \
          && ! optimus_ad_sandbox_es_del_lab; then
        continue
      fi
      docker rm -f "$nombre" >/dev/null
      echo "Contenedor huérfano $nombre eliminado."
      hizo=1
    fi
  done
  if optimus_ad_red_existe; then
    if optimus_ad_quitar_red; then
      optimus_ad_red_existe || hizo=1
    fi
  fi
  if [ "$hizo" = 1 ]; then
    echo "AD Lab detenido; volúmenes y secretos locales conservados."
  else
    echo "AD Lab ya estaba detenido; no hay contenedor ni red que detener."
  fi
}

# Reset confirmado: retira contenedores, red y SOLO los volúmenes AD.
# No usa `compose down --volumes`, que también borraría optimus-trabajo.
optimus_ad_limpiar_reset() {
  local nombre volumen
  if optimus_ad_contenedor_existe optimus-ad-dc \
      || optimus_ad_contenedor_existe optimus-sandbox; then
    optimus_ad_capturar_diagnostico "antes de reset"
  fi
  for nombre in optimus-ad-dc optimus-sandbox; do
    if optimus_ad_contenedor_existe "$nombre"; then
      docker rm -f "$nombre" >/dev/null
      echo "Contenedor $nombre eliminado (reset)."
    fi
  done
  optimus_ad_quitar_red
  if optimus_ad_red_existe; then
    echo "FALLA: la red $OPTIMUS_AD_RED no se pudo eliminar en el reset." >&2
    return 1
  fi
  for volumen in optimus-ad-lab-data optimus-ad-lab-etc optimus-ad-lab-share; do
    if docker volume inspect "$volumen" >/dev/null 2>&1; then
      docker volume rm "$volumen" >/dev/null
      echo "Volumen AD $volumen eliminado (reset)."
    fi
  done
}

# AD-Lab.6: diagnostico persistente. En el VPS el DC llego a dar
# healthy/OK y salir segundos despues (semilla aun corriendo tras el
# healthcheck); detener borraba el contenedor y se perdian los logs.
# Ahora estado/exit/OOM/logs quedan redactados en
# lab/ad/resultados/diagnostico-ad.log antes de detener o al fallar.
OPTIMUS_AD_DIAGNOSTICO="${OPTIMUS_AD_DIAGNOSTICO:-$OPTIMUS_AD_LAB_DIR/resultados/diagnostico-ad.log}"

optimus_ad_redactar() {
  # Ojo: nada de heredoc aqui; stdin es el texto a redactar.
  python3 -c '
import re, sys
from pathlib import Path
secretos = []
base = Path(sys.argv[1])
for nombre in ("ad.env", "optimus-ldap-password",
               "optimus-smb-credentials"):
    ruta = base / nombre
    if ruta.is_file():
        for linea in ruta.read_text(errors="ignore").splitlines():
            valor = linea.split("=", 1)[-1].strip()
            if len(valor) >= 4:
                secretos.append(valor)
texto = sys.stdin.read()
for secreto in sorted(set(secretos), key=len, reverse=True):
    texto = texto.replace(secreto, "<redacted>")
texto = re.sub(r"(?i)(password|passwd|adminpass|clave)(\s*[:=]\s*)\S+",
               r"\1\2<redacted>", texto)
texto = re.sub(r"Lab-[0-9a-f]{16,}!Aa1", "<redacted>", texto)
sys.stdout.write(texto)
' "$OPTIMUS_AD_LAB_DIR/.lab-secrets"
}

optimus_ad_estado_contenedor() {
  docker container inspect -f \
    'status={{.State.Status}} running={{.State.Running}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}} started={{.State.StartedAt}} finished={{.State.FinishedAt}} restarts={{.RestartCount}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}sin-health{{end}}' \
    "$1" 2>/dev/null || echo "ausente"
}

optimus_ad_capturar_diagnostico() {
  local motivo="${1:-sin motivo}" temporal nombre
  mkdir -p "$(dirname "$OPTIMUS_AD_DIAGNOSTICO")"
  temporal="$(mktemp)"
  {
    echo "=== Diagnostico AD-Lab $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
    echo "motivo: $motivo"
    for nombre in optimus-ad-dc optimus-sandbox; do
      echo "--- $nombre ---"
      if optimus_ad_contenedor_existe "$nombre"; then
        optimus_ad_estado_contenedor "$nombre"
        docker stats --no-stream \
          --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}' \
          "$nombre" 2>&1 || true
        echo "logs (ultimas 200 lineas):"
        docker logs --tail=200 "$nombre" 2>&1 || true
      else
        echo "ausente"
      fi
    done
    echo "--- red $OPTIMUS_AD_RED ---"
    if optimus_ad_red_existe; then
      echo "subred=$(optimus_ad_red_subred) adjuntos=$(optimus_ad_red_adjuntos)"
    else
      echo "ausente"
    fi
  } > "$temporal"
  optimus_ad_redactar < "$temporal" > "$OPTIMUS_AD_DIAGNOSTICO"
  rm -f "$temporal"
  chmod 600 "$OPTIMUS_AD_DIAGNOSTICO" 2>/dev/null || true
  echo "Diagnostico guardado en lab/ad/resultados/diagnostico-ad.log"
}

# Captura y muestra la cola del diagnostico; devuelve 1 para el llamador.
optimus_ad_fallar_con_diagnostico() {
  OPTIMUS_AD_DIAG_HECHO=1
  echo "FALLA: $1" >&2
  optimus_ad_capturar_diagnostico "$1" >&2
  echo "--- cola de diagnostico-ad.log ---" >&2
  tail -n 60 "$OPTIMUS_AD_DIAGNOSTICO" >&2 || true
  return 1
}

optimus_ad_dc_vivo() {
  [ "$(docker container inspect -f '{{.State.Running}}' \
      optimus-ad-dc 2>/dev/null || echo false)" = true ]
}
