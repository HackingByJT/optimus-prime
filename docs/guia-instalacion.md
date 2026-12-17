# Guía de instalación limpia para terceros — Optimus Prime

> **Uso autorizado solamente.** Optimus Prime es una herramienta ofensiva
> de red team profesional. Úsela únicamente contra sistemas propios o con
> autorización explícita y por escrito del propietario (contrato firmado,
> laboratorio propio aislado o bug bounty dentro del alcance publicado).
> Sin un contrato de alcance válido, Optimus no opera.

Cada persona que instala Optimus usa **su propio equipo y su propia clave
API**. Nada de lo que haga consume el saldo ni los servidores de otra
persona: la clave nunca está en el repositorio, solo vive en la memoria
del proceso cuando usted la introduce.

## 1. Requisitos

- **Python 3.11 o superior** (`python3 --version`).
- **Git** (`git --version`).
- **Docker** con Compose v2 (`docker --version`, `docker compose version`),
  solo si va a ejecutar el sandbox Kali y los laboratorios. El panel y la
  CLI funcionan sin Docker en modo simulación.
- Unos **4 GB de RAM libres** recomendados si levanta el sandbox (límite
  de 2 GB) junto a un blanco de laboratorio.
- Linux recomendado. En Windows, use WSL2 con Docker Desktop; en macOS,
  Docker Desktop. El panel escucha solo en `127.0.0.1` en todos los casos.

## 2. Clonar e instalar

```bash
git clone https://github.com/HackingByJT/optimus-prime.git
cd optimus-prime
git checkout project
python3 -m venv .venv
source .venv/bin/activate        # Linux/macOS/WSL; en PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
optimus --version
```

Sin dependencias externas de Python: solo biblioteca estándar.

## 3. Verificar la instalación (sin gastar nada)

```bash
optimus diagnostico
```

Corre una auditoría E2E con datos sintéticos (CLI, panel, corrida
simulada, evidencia, persistencia) sin red y sin tocar su estado. Debe
terminar **10/10**. Si algo falla ahí, no siga: revise el informe que
imprime antes de configurar claves o Docker.

## 4. Su propia clave API (o modelo local gratis)

Optimus usa por defecto DeepSeek (niveles `eco` y `pro`). Cree **su**
clave en la plataforma de DeepSeek, cargue saldo prepago pequeño y ponga
un límite de gasto. La clave se entrega solo por variable de entorno,
nunca se escribe en archivos del repo:

```bash
read -s DEEPSEEK_API_KEY && export DEEPSEEK_API_KEY; echo  # pegue su clave; no se muestra
optimus modelo listar
optimus modelo probar eco
```

Alternativa gratuita: **Ollama local** (perfil `local`,
`http://127.0.0.1:11434/v1`). Sin clave y sin gasto, con menor potencia.

Reglas de oro:

- Nunca comparta su clave, ni la pegue en chats, fotos o issues.
- Cada encargo tiene **tope duro de gasto**; fíjelo antes de correr.
- Si una clave se expone, rótela de inmediato en el proveedor.

## 5. Sandbox Kali (ejecución real)

```bash
docker compose -f docker-compose.sandbox.yml up -d --build
docker ps --format '{{.Names}} {{.Status}}'
```

El sandbox corre sin root, sin puertos publicados y con egress cerrado:
solo sale hacia los objetivos de su contrato. Aplique la allowlist
**dentro del contenedor** (nunca en el host) desde su contrato:

```bash
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-laboratorio.json --aplicar --verificar
```

Al recrear el contenedor hay que reaplicar el egress (es idempotente).

## 6. Panel web local

```bash
optimus web
```

Abra `http://127.0.0.1:8790` e introduzca el token que la consola
muestra al arrancar. El panel nunca escucha fuera de localhost. Si
Optimus corre en un VPS, entre por túnel SSH desde su PC:

```bash
ssh -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o TCPKeepAlive=yes -o ExitOnForwardFailure=yes -L 8790:127.0.0.1:8790 usuario@su-servidor
```

y abra el mismo `http://127.0.0.1:8790` en su navegador. Las opciones
`ServerAlive*`/`TCPKeepAlive` mandan un latido cada 30 segundos para que
el NAT de un hotspot móvil no mate el túnel sin tráfico; en Windows,
`scripts/optimus-tuneles.ps1` ya las lleva y reabre solo si se cae. No
publique el puerto 8790 a internet.

## 7. Primer encargo: contrato antes que todo

1. Copie `examples/contrato-laboratorio.json` y adáptelo: objetivos,
   ventana temporal, acciones permitidas/prohibidas, ritmo máximo y la
   referencia de su autorización escrita.
2. Valídelo:

   ```bash
   optimus validar-contrato mi-contrato.json
   optimus encargo crear mi-contrato.json
   optimus presupuesto fijar <id-del-encargo> 0.50
   ```

3. Primera corrida en **simulación segura** (defecto), con el id que
   devolvió `encargo crear`:

   ```bash
   optimus corrida ejecutar <id-del-encargo>
   ```

   Solo cuando el plan y el contrato estén correctos, ejecute de verdad
   añadiendo `--ejecutar`, dentro del alcance contratado.

Laboratorio AD opcional (Samba AD aislado, sin puertos públicos):

```bash
bash lab/ad/scripts/levantar.sh
bash lab/ad/scripts/corrida.sh
cat lab/ad/resultados/benchmark.json
bash lab/ad/scripts/detener.sh
```

## 8. Actualizar

```bash
git pull
pip install -e .
optimus diagnostico
```

## 9. Qué no compartir nunca

- Su clave API, el token del panel ni accesos SSH.
- `estado.db`, registros de evidencia de clientes y `lab/ad/.lab-secrets/`.
- Contratos e informes de clientes: son datos del encargo, no del repo.

## 10. Problemas frecuentes

- **`optimus: command not found`** — active el entorno virtual
  (`source .venv/bin/activate`) o use `python3 -m optimus`.
- **Docker: permiso denegado** — su usuario debe poder usar Docker
  (grupo `docker` en Linux o Docker Desktop en marcha).
- **Puerto 8790 ocupado** — arranque con otro puerto:
  `optimus web --puerto 8890` y ajuste el túnel SSH.
- **El modelo no responde** — compruebe que `DEEPSEEK_API_KEY` está en
  el entorno de esa terminal y que su cuenta tiene saldo; o use el
  perfil local de Ollama.
- **El sandbox no alcanza el objetivo** — reaplique el egress tras
  recrear el contenedor y confirme que el objetivo está en el contrato;
  fuera del contrato, la salida está bloqueada por diseño.
- **Idioma** — español por defecto; inglés con `--lang en` u
  `OPTIMUS_LANG=en`. Más idiomas (incluido chino simplificado) están en
  el roadmap.
