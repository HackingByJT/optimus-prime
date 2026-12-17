# Fase L1.2 — Lanzador de un comando

Sobre `5a8aaeb` (pulido visual W3 de Claude Code, intacto). Se acabó pegar
cuatro comandos en el VPS y otro en PowerShell cada vez: un comando por lado.

## Instalación única

### 1. En el VPS (una sola vez)

```bash
cd /opt/optimus-prime
git pull
bash scripts/instalar-optimus-abrir.sh
```

Eso deja el comando `optimus-abrir` en `/usr/local/bin`: un envoltorio
ejecutable fuera del repositorio que llama con `bash` al script rastreado.
El instalador no hace `chmod` sobre ningún archivo del repo —ese cambio de
modo bloqueaba el `git pull` en el VPS— y cada actualización futura del
lanzador se usa sola, sin reinstalar. Si una instalación antigua dejó el
script rastreado con otro modo, el lanzador lo normaliza cuando el
contenido es idéntico; un cambio de contenido sigue bloqueando.

### 2. En tu PC Windows (una sola vez)

Descarga `scripts/optimus-tuneles.ps1` del repositorio y guárdalo donde
quieras, por ejemplo en tu carpeta de usuario. Si PowerShell bloquea
scripts locales, permite solo los tuyos una vez:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Uso diario

### En el VPS

```bash
optimus-abrir
```

Hace todo esto, en orden:

1. Entra en `/opt/optimus-prime` (configurable con `--dir` o `OPTIMUS_DIR`).
2. Si hay cambios locales en archivos **rastreados**, se detiene sin
   pisar nada y los lista. Los datos de operación del VPS
   (`estado.db`, `evidencia.jsonl`, `informe*.md`,
   `optimus-resultado.json`) viven sin rastrear y **no bloquean**;
   un archivo sin rastrear solo bloquea si la actualización trae esa
   misma ruta y podría pisarlo, y también se lista.
3. Actualiza con `git pull --ff-only origin project`: si no puede avanzar
   limpio, avisa y el panel anterior queda intacto.
4. Detiene solo el panel anterior del puerto 8790, y únicamente si el
   proceso demuestra ser Optimus (`-m optimus web` en su línea de
   comandos). Si otro servicio usa el puerto, no lo toca y lo dice.
5. Pide tu clave DeepSeek **sin mostrarla** si no está en el entorno.
   Nunca la guarda en disco ni la imprime.
6. Arranca el panel en `127.0.0.1:8790` y muestra el token nuevo.
   No le tomes foto a esa pantalla. `Ctrl+C` detiene el panel.

Opciones: `optimus-abrir --sin-actualizar`, `--puerto 8790`,
`--dir /ruta/al/repo`, `--ayuda`. Variables: `OPTIMUS_DIR`, `OPTIMUS_RAMA`,
`OPTIMUS_PUERTO`, `OPTIMUS_PYTHON`.

### En tu PC

```powershell
.\optimus-tuneles.ps1
```

Abre los dos túneles a la vez y deja la ventana abierta:

- ARTEX: <http://localhost:8787>
- Optimus Prime: <http://localhost:8790>

Si la conexión se cae, se reabre sola cada 5 segundos; `Ctrl+C` la cierra
de verdad. El túnel lleva keepalive (`ServerAliveInterval=30`,
`ServerAliveCountMax=3`, `TCPKeepAlive=yes`, `ExitOnForwardFailure=yes`):
un latido SSH cada 30 segundos para que el NAT de un hotspot móvil no
mate la conexión sin tráfico a los pocos minutos, y si el reenvío de
puertos falla, `ssh` sale y el script lo reintenta en vez de quedarse
colgado sin túnel. La contraseña la pide `ssh` directamente: el script no la
recibe, no la guarda y no la muestra. Configurable:
`.\optimus-tuneles.ps1 -Servidor root@85.208.156.70 -PuertoArtex 8787 -PuertoOptimus 8790`,
y `-SinReintento` si no quieres reapertura automática.

## Seguridad

- El panel sigue escuchando solo en `127.0.0.1`; el acceso es por túnel SSH.
- Nada de matar procesos a ciegas por puerto: se verifica el proceso antes
  de detenerlo, y un servicio ajeno se respeta.
- La clave DeepSeek vive solo en el entorno del proceso del panel.
- `git pull` es `--ff-only`; con cambios en archivos rastreados no se
  ejecuta. El runtime de operación está en `.gitignore` y nunca se
  borra al actualizar.
