# Fase 5 — MCP propio y ejecución real en el sandbox

> Solo uso autorizado. Sin contrato de alcance válido, Optimus Prime
> no opera; cada acción pasa por la puerta antes de ejecutarse.

La Fase 5 cierra el circuito: Optimus ya puede hacer su primera
corrida real contra el laboratorio y ser operado desde Claude Code o
Codex CLI por MCP, sin que ninguna de las dos vías afloje la
autorización.

## Ejecutor sandbox (`optimus/ejecutor_sandbox.py`)

Sin shell libre. Lista blanca de binarios con flags acotados:

| Binario | Permitido | No permitido |
|---|---|---|
| `curl` | `-s -i -I -k --max-time -X -H -d -o /dev/null -w`, una URL http/https | subida de archivos, credenciales en URL, `-o` a archivo |
| `nmap` | `-sV -sT -sS -Pn -n -p PUERTOS -oX - --max-rate` | `--script`, salida a archivos, listas `-iL` |
| `dig` | `+short`, tipo de registro, `@servidor` en alcance | `+trace` y opciones fuera de lista |
| `nc` | solo `-z -w` (comprobar puerto) | shell, escucha, envío de datos |

Reglas:

- argv validado token a token: metacaracteres de shell (`; & | \` $ < >`,
  `$(...)`), rutas a binarios y flags fuera de lista se rechazan sin
  ejecutar nada.
- El objetivo se extrae del propio argv (URL, host, servidor DNS) y
  pasa por la puerta del contrato **antes** de lanzar el proceso.
  Fuera de alcance, ventana o acción prohibida: denegado y registrado.
- Ejecución vía `docker exec optimus-sandbox ...`, con timeout y
  salida truncada; argv, código y salida quedan en estado + evidencia
  SHA-256.
- El egress del contenedor (Fase 1) sigue siendo la segunda muralla:
  aunque algo se escapara de la lista blanca, el sandbox solo alcanza
  los destinos del contrato.

## Corrida completa (`optimus/corrida.py`)

```bash
# Simulación segura (defecto): no llama al modelo ni toca el sandbox
python3 -m optimus corrida ejecutar 1

# Corrida real explícita: modelo propone, puerta filtra, sandbox ejecuta
python3 -m optimus corrida ejecutar 1 --ejecutar
```

Flujo: plan recon → web → reporte; en cada tarea el modelo propone
argv de la lista blanca (máximo 6), cada uno pasa por la puerta y se
ejecuta en el contenedor; un segundo paso del modelo analiza las
salidas y propone hallazgos, que también pasan por la puerta antes de
registrarse. Al final: `informe.md` en español y
`optimus-resultado.json` listo para `benchmark puntuar`.

- El tope duro de gasto corta la corrida: queda parcial, registrado,
  y las tareas no ejecutadas vuelven a pendiente.
- En simulación no se inventan hallazgos: el JSON sale con
  `"simulacion": true` y lista vacía.
- Alias en inglés: `python3 -m optimus run execute 1 --execute`.

## Servidor MCP (`optimus/mcp_server.py`)

MCP por stdio con JSON-RPC 2.0, sin dependencias:

```bash
python3 -m optimus mcp --db estado.db --evidencia evidencia.jsonl
```

Herramientas: `encargo_crear` (exige contrato válido; inválido =
error y no se crea nada), `encargo_estado`, `encargo_detener`
(parada global), `accion_proponer` (puerta sin ejecutar),
`presupuesto_ver`, `presupuesto_fijar`, `tarea_listar`,
`hallazgo_listar`, `informe_generar`, `benchmark_puntuar`.

Configuración para Claude Code (`.mcp.json` en tu proyecto, sin
claves dentro; la clave DeepSeek va en el entorno de tu sesión):

```json
{
  "mcpServers": {
    "optimus-prime": {
      "command": "python3",
      "args": ["-m", "optimus", "mcp",
               "--db", "/opt/optimus-prime/estado.db",
               "--evidencia", "/opt/optimus-prime/evidencia.jsonl"],
      "cwd": "/opt/optimus-prime"
    }
  }
}
```

Configuración para Codex CLI (`~/.codex/config.toml`):

```toml
[mcp_servers.optimus-prime]
command = "python3"
args = ["-m", "optimus", "mcp",
        "--db", "/opt/optimus-prime/estado.db",
        "--evidencia", "/opt/optimus-prime/evidencia.jsonl"]
cwd = "/opt/optimus-prime"
```

Operar por MCP no ahorra el consumo interno: el planificador y los
especialistas siguen usando DeepSeek con su tope. Lo que MCP da es
control desde tu CLI con suscripción, con la misma puerta.

## Primera corrida real en el VPS (Juice Shop, tope US$0.50)

Con la clave ya exportada en tu sesión SSH y el sandbox encendido
(reaplica el egress si recreaste el contenedor):

```bash
cd /opt/optimus-prime
git pull
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-laboratorio.json --aplicar --verificar
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus presupuesto fijar <id> 0.50
python3 -m optimus corrida ejecutar <id> --ejecutar
python3 -m optimus benchmark puntuar optimus-resultado.json --nombre "Optimus Prime"
```

`<id>` es el que devuelva `encargo crear`. La puntuación se compara
contra la línea base ARTEX (índice 91.2) con
`benchmark comparar` cuando tengas ambos archivos en el VPS.

## Límites honestos

- La lista blanca es deliberadamente corta: sin shell, sin scripts de
  nmap, sin herramientas de explotación dedicadas todavía. Potencia
  completa dentro del contrato no significa argv libre: significa que
  la frontera es el alcance, y las herramientas se amplían por fases
  con validación, no quitando la puerta.
- Los hallazgos los propone el modelo desde las salidas; pueden
  faltar clases que ARTEX sí encontró. El benchmark lo dirá con
  números, sin inflar.
- Una llamada individual puede pasarse del tope por su propio costo;
  el corte actúa antes de la siguiente.
- El MCP es local por stdio: quien puede lanzarlo ya tiene acceso al
  host. No expone red ni claves.
