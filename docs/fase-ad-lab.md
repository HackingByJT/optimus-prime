# Fase AD-Lab — Active Directory real reproducible

Sobre `e575c3f` (W5: ocho grafos + login robot). Versión **0.17.5**.
Cierra también el cosmético W5 en README/versión.

## Qué es

Un Samba AD DC real (LDAP, Kerberos, DNS, SMB, SYSVOL/GPO) para medir
la Fase 12 contra un dominio de verdad, no fixtures. Está pensado para
el Contabo de 4 vCPU/8 GB junto a ARTEX y Juice Shop, de uno en uno:
DC máximo 1,5 GB/2 CPU y sandbox 2 GB/2 CPU.

- Dominio ficticio `lab.optimus.invalid`, DC `dc01` en `10.77.10.10`.
- Red Docker `optimus-ad-lab-net`, `10.77.10.0/28`, **`internal: true`**,
  gateway `10.77.10.1`, DC `10.77.10.10` y sandbox `10.77.10.11`
  (AD-Lab.2: el /29 anterior terminaba en `.7` y Docker rechazaba el DC).
- **Sin puertos publicados** en el host ni en `0.0.0.0`; solo el
  sandbox entra a esa red y su egress se limita al contrato AD.
- Credenciales generadas localmente con OpenSSL en
  `lab/ad/.lab-secrets/` (permisos 600, ignoradas por Git). No hay
  contraseñas reutilizables en el repo. La descripción de `svc_sql`
  contiene un secreto ficticio `LabFake-...`, no una clave real.
- Samba necesita `privileged: true` para xattrs de seguridad de
  SYSVOL/ACL. Por eso el laboratorio se detiene al terminar y nunca se
  expone: es una excepción acotada, no una plantilla de producción.

## Semilla controlada

Usuarios `auditor`, `svc_sql`, `sin_preauth`, `delega_svc`,
`delega_total`, `admin_lab`, `helpdesk_lab` y `pass_no_requerida`;
grupos Helpdesk/Operadores/SQL Lab (con anidamiento) y `admin_lab` en
Domain Admins; equipos `WS01`/`SRV01`; OU Laboratorio; GPO real
«Laboratorio inseguro» enlazada; SPN MSSQL en `svc_sql`; AS-REP sin
preautenticación; delegación restringida + transición de protocolo y
no restringida; contraseña que nunca expira; `PASSWD_NOTREQD`;
secreto ficticio en descripción; política de contraseñas débil;
SMBv1, firma SMB desactivada, LDAP simple/anónimo permitido y share
invitado `publico-lab`. Todo dentro del dominio `.invalid`.

## Uso en el VPS

```bash
cd /opt/optimus-prime
git pull
bash lab/ad/scripts/levantar.sh
bash lab/ad/scripts/corrida.sh
cat lab/ad/resultados/benchmark.json
bash lab/ad/scripts/detener.sh
```

La primera vez construye Samba y aprovisiona el dominio: puede tardar
varios minutos. `levantar.sh` genera secretos si faltan, levanta DC +
sandbox, espera healthcheck, aplica egress del contrato AD dentro del
sandbox y verifica: DC sano, cero puertos publicados, red interna y
sandbox sin internet.

Reset completo (borra volúmenes AD y rota secretos):

```bash
bash lab/ad/scripts/reset.sh --confirmar
bash lab/ad/scripts/corrida.sh
```

Si el sandbox se recrea, reaplicar egress antes de correr:

```bash
bash sandbox/aplicar-egress-sandbox.sh examples/contrato-ad-lab.json --aplicar
bash lab/ad/scripts/verificar.sh
```

Para volver al blanco Juice Shop, reaplicar su contrato de egress como
siempre; el AD Lab no toca ARTEX ni publica nada.

## Corrida y benchmark

`corrida.sh` ejecuta desde `optimus-sandbox`: plan Fase 12, `nmap`
con scripts seguros, DNS SRV, rootDSE anónimo, `ldapsearch`
autenticado con secreto en tmpfs `/run/optimus-secrets/...` (nunca argv) y
`smbclient -L` anónimo/autenticado. Guarda salidas en
`lab/ad/resultados/` (ignorado por Git) y compara contra
`lab/ad/benchmark/esperado.json`: 15 hallazgos esperados de nmap/LDIF
(DC, firma SMB, SMBv1, LDAP anónimo, bind simple, SPN, AS-REP,
delegaciones, expiración, PASSWD_NOTREQD, privilegiada, secreto en
descripción y GPO). El resultado dice detectados/esperados, cobertura
y qué falta; no maquilla un fallo de Samba como éxito.

Registrar en el panel (opcional, tras crear encargo con el contrato):

```bash
python3 -m optimus encargo crear examples/contrato-ad-lab.json
python3 -m optimus red analizar lab/ad/resultados/directorio.ldif \
  --objetivo 10.77.10.10 --bind-simple --encargo <id> \
  --json lab/ad/resultados/red-ad.json \
  --informe lab/ad/resultados/red-ad.md
optimus-abrir  # Red interna / AD y Activos/Grafo
```

## Límites honestos

- No se ejecutó en el VPS de Enmanuel desde Sasha: la primera corrida
  real la hace él con los comandos anteriores y el benchmark dirá la
  cobertura verdadera. Las pruebas locales validan compose/scripts/
  contrato/benchmark con salidas sintéticas y la suite completa.
- Samba AD no es Windows Server: faltan AD CS/ESC, LAPS moderno,
  gMSA real, trusts y algunas ACEs finas de BloodHound. Para eso se
  sigue importando BloodHound de un laboratorio Windows autorizado.
- RBCD con descriptor binario no se siembra en Samba; el detector ya
  existe para LDIF/BloodHound. Tampoco hay relay/coerción/DCSync:
  Fase 12 detecta y documenta rutas, no explota el dominio.


## AD-Lab.1 — rutas de secretos

Los scripts resuelven rutas absolutas desde su propia ubicación y funcionan desde la raíz o `lab/ad`. Los secretos canónicos viven en `lab/ad/.lab-secrets/`; si existían en `.lab-secrets/` en la raíz se migran sin sobrescribir. Detener es idempotente aunque no existan contenedor ni red, y la corrida falla indicando `levantar.sh` si el laboratorio no está levantado.

## AD-Lab.3 — huérfanos tras fallo de red

Un intento anterior podía dejar `optimus-sandbox` creado pero sin
conectar a `optimus-ad-lab-net`; el siguiente `levantar.sh` fallaba con
«not connected to network» y `detener.sh` decía que no había nada.
Ahora levantar hace limpieza previa acotada y recrea con
`--force-recreate --remove-orphans`; detener para el laboratorio,
retira huérfanos desconectados y la red vacía sin tocar un sandbox
ajeno al AD (sin secretos AD montados ni conexión a la red del lab);
reset confirmado retira contenedores, red y solo los volúmenes AD.
Fuera del reset no se borran volúmenes ni secretos, y nunca se toca
`optimus-trabajo`. Si la red tuviera un contenedor ajeno, no se toca
y el script falla con mensaje claro.

## AD-Lab.4 — paquete de aprovisionamiento Samba

En el VPS el provision falló: Debian separa el esquema AD
(`AD_DS_*.ldf`) en `samba-ad-provision`, que solo es un *Recommends* de
`samba-ad-dc`, y el Dockerfile instala con `--no-install-recommends`.
Ahora se nombran explícitamente los recomendados que el DC sí usa:
`samba-ad-provision` (esquema/provision), `samba-vfs-modules` (VFS de
SYSVOL/GPO), `attr`/`acl` (xattrs y ACL POSIX de SYSVOL) y
`python3-gpg` (subcomandos AD de `samba-tool`). Quedan fuera
`libnss/libpam-winbind` (login/NSS del host), `bind9` (se usa el DNS
interno de Samba) y `logrotate`, innecesarios en el contenedor.

## AD-Lab.5 — nmap sin file capabilities en el sandbox

Con el DC ya sano y el egress aplicado, la corrida del VPS falló al
ejecutar nmap: `/usr/bin/nmap: 8: exec: /usr/lib/nmap/nmap: Operation
not permitted`. Causa: Kali/Debian instala el binario real con *file
capabilities* (`cap_net_raw`/`cap_net_admin`/`cap_net_bind_service`),
y el sandbox corre como `operador` con `no-new-privileges:true` y
`cap_drop: ALL` (solo `NET_ADMIN` para aplicar el egress dentro de su
namespace). Con las capabilities del archivo fuera del *bounding set*,
el kernel rechaza el `exec` con EPERM; no es seccomp ni falta de
`NET_RAW` para el escaneo en sí.

Corrección segura, sin privilegios amplios: `sandbox/Dockerfile.kali`
instala `libcap2-bin`, retira las capabilities con
`setcap -r /usr/lib/nmap/nmap` y verifica en build que `getcap` queda
vacío. La corrida AD y el plan Fase 12 (y las sondas de host) fuerzan
`nmap --unprivileged -sT` —TCP connect autorizado, suficiente para
`-sV` y los scripts NSE seguros— y el validador del sandbox acepta
`--unprivileged`. Se mantienen `no-new-privileges`, `cap_drop: ALL` y
sin `NET_RAW`. `dig`, `ldapsearch` y `smbclient` no llevan file
capabilities ni necesitan privilegios; quedan como estaban, con
credenciales solo en secretos montados.

## AD-Lab.6 — healthy prematuro y diagnóstico persistente

En el VPS el DC llegó a dar healthy y «OK: DC sano» (con stats
`0B / 0B`, señal de contenedor ya salido) y la corrida siguiente dijo
que no estaba levantado; al detener se borraba el contenedor y se
perdían los logs. Causa: el healthcheck solo exigía LDAP/domain info,
que responden mientras la semilla aún corre; si un paso de la semilla
fallaba (p. ej. GPO/SYSVOL aún no listos), el entrypoint salía por
`set -e`, mataba Samba y el DC desaparecía segundos después del OK.

Corrección: el healthcheck exige el marcador
`/var/lib/samba/.optimus-ad-listo`, creado solo tras terminar la
semilla (y borrado en cada arranque); la semilla se reintenta hasta 5
veces con pasos idempotentes ante fallos parciales; `levantar.sh`
falla al momento si el DC sale antes de healthy y exige una ventana
de estabilidad vivo+sano antes de aplicar egress y verificar;
`verificar.sh` exige `Running` (no solo existencia) y rechequea antes
del OK. Además, estado/exit/OOM/logs quedan redactados en
`lab/ad/resultados/diagnostico-ad.log`: se captura al fallar
levantar/verificar/corrida y antes de detener/reset, y la corrida
imprime la cola con la causa en vez de un «no está levantado» pelado.

## AD-Lab.7 — semilla instrumentada y UAC por LDAP

En el VPS la semilla abortó con `Aborted (core dumped)` en los 5
intentos sin decir en qué comando: varios pasos tragaban stderr con
`>/dev/null 2>&1 || true` y ninguno llevaba etiqueta.

- Cada paso de `semilla.sh` anuncia `[semilla] <paso> <objeto>` en
  stderr y los errores nombran `paso=` y `objeto=`, sin `set -x` y sin
  imprimir claves (la de administrador va en archivo temporal 600
  para `ldapsearch`/`ldapmodify -y`, nunca en argv).
- El `userAccountControl` ya no se modifica abriendo
  `/var/lib/samba/private/sam.ldb` en directo con python-ldb mientras
  Samba corre —causa probable del abort por bloqueo/módulos LDB
  contra el proceso vivo—: se lee y se escribe por LDAP autenticado
  (`ldapsearch`/`ldapmodify` contra `ldap://127.0.0.1`) y se relee
  para verificar los bits.
- OU, usuarios, grupos, miembros, equipos, SPN y delegaciones se
  verifican tras crearlos (LDAP o `samba-tool`), en vez de `|| true`
  sin comprobar.
- La GPO espera a que SYSVOL responda (`gpo listall`, reintentos
  acotados), crea con reintentos y verifica el enlace con
  `gpo getlink`.

## AD-Lab.8 — semilla idempotente al reintentar

Con el dominio ya sembrado a medias por los intentos anteriores, la
semilla de AD-Lab.7 avanzó (OU, usuarios y grupos «ya existe») pero
`group addmembers` respondía `Attribute member already exists` y
`computer create WS01` fallaba con `already exists` como error fatal
(`paso=equipo-crear`): la verificación buscaba `WS01` exacto y
`samba-tool computer list` devuelve `WS01$`.

- Miembro ya presente = éxito verificado: `es_miembro` comprueba
  `group listmembers` antes de `addmembers`, normalizando cada línea
  (nombre pelado, `$` final o DN `CN=...`, sin distinguir
  mayúsculas).
- Equipo ya existente = éxito verificado: `existe_equipo` busca por
  LDAP `(sAMAccountName=WS01$)` y por `computer list` normalizado,
  antes y después de `computer create` (WS01 y SRV01).
- SPN y delegaciones comprueban el estado antes de crear
  (`spn list`, `msDS-AllowedToDelegateTo`, bits UAC); si ya están,
  se anuncian como «ya existe»/«ya activa» y no se repiten.
- La GPO existente se reutiliza: `guid_gpo` recuerda el último GUID
  de `gpo listall` y lo devuelve al llegar a «Laboratorio inseguro»
  (GUID y nombre van en líneas distintas), y el enlace ya hecho se
  detecta con `gpo getlink` antes de `gpo setlink`.

## AD-Lab.9 — GPO con credenciales y GUID verificado

La semilla ya completaba hasta UAC, pero `gpo create` devolvía un
GUID y `gpo setlink` respondía `GPO '{GUID}' does not exist` en los
5 intentos: un GUID fantasma. Los comandos `gpo` necesitan
credenciales de administrador (crean el objeto AD y copian la
plantilla a SYSVOL por SMB); sin `-U` el resultado no queda
consistente ni enlazable.

- Todos los comandos `gpo` (listall/create/show/getlink/setlink/del)
  van con `-U administrator` y la clave por `PASSWD_FILE` (el
  archivo temporal 600 ya usado para LDAP), nunca en argv ni logs.
- Tras crear, la GPO se verifica antes de enlazar: el GUID debe
  aparecer en `gpo listall` junto a «Laboratorio inseguro» y
  `gpo show` debe responder, con espera acotada.
- Si el GUID es fantasma o la GPO existente no verifica, se deja
  diagnóstico en el log (`ntacl sysvolcheck` + listado de
  `Policies`), se descarta solo esa GPO de laboratorio incompleta
  (objeto AD y carpeta SYSVOL huérfana de ese GUID) y se recrea.

## AD-Lab.10 — Secreto LDAP legible por el sandbox

Con el DC sano, la semilla completa y la GPO enlazada, la corrida
fallaba en `ldapsearch`: `/run/secrets/optimus-ldap-password:
Permission denied`. El secreto se montaba como bind mount tal cual:
en el host es 600 del usuario que lo generó (root en el VPS) y el
sandbox corre como `operador`, así que no podía leerlo. El de SMB
tenía el mismo problema, tapado por el `|| true`.

- Ambos secretos van ahora como secretos de Compose con
  `uid/gid 1000` y `mode 0o400`: llegan a `/run/secrets/...` como
  solo lectura de `operador`, sin abrirlos a otros usuarios, sin
  tocar el 600 del host y sin viajar en argv.
- `operador` tiene uid fijo 1000 en `sandbox/Dockerfile.kali`, para
  que el dueño del secreto no dependa del orden de creación.

## AD-Lab.11 — Compose ignora uid/gid/mode fuera de Swarm

En el VPS, Compose avisó que `uid`, `gid` y `mode` de los secretos
no se soportan fuera de Swarm y los ignoró: el secreto siguió 600 de
root y `ldapsearch` recibió «Permission denied». Corrección de raíz:
sin esos campos (sin warnings), el sandbox del laboratorio arranca
como root solo para que su entrypoint copie LDAP/SMB a un tmpfs
`/run/optimus-secrets` 0400 de `operador` (directorio 0700) y baje
privilegios con `setpriv` sin capabilities. Las herramientas de la
corrida usan `docker exec --user operador`. El 600 del host no se
toca y ningún secreto viaja en argv.

## AD-Lab.12 — chmod sobre la raíz del tmpfs (EPERM)

En el VPS el DC quedó sano pero el sandbox salió con exit 1:
`chmod: changing permissions of '/run/optimus-secrets': Operation
not permitted`. Con `cap_drop: ALL` no hay `FOWNER`, y tras el
`chown` root ya no era dueño del directorio. Corrección: el tmpfs
se monta desde Compose con `uid=1000,gid=1000,mode=0700` (nace de
`operador`, 0700) y el entrypoint ya no hace chown/chmod sobre la
raíz del mount; solo copia los secretos 0400 y baja privilegios.
Sin capabilities nuevas y sin abrir los secretos a otros usuarios.

## AD-Lab.13 — root sin DAC_OVERRIDE no entra al tmpfs de operador

En el VPS el sandbox salió con exit 1: `install: cannot stat
'/run/optimus-secrets/optimus-ldap-password': Permission denied`.
Con `cap_drop: ALL` root no tiene `DAC_OVERRIDE`, así que no puede
ni entrar al tmpfs 0700 de `operador` para crear el destino.
Corrección sin capabilities nuevas: root lee la fuente 600 (es
suya) y pasa el contenido por un pipe a un proceso ya bajado a
`operador` con `setpriv`, que crea el destino 0400 con `umask 077`
(temporal + `mv` atómico en el mismo directorio). `CHOWN` ya no
hace falta y se retira; quedan solo `SETUID`/`SETGID` para bajar
privilegios. Sin secretos en argv y sin abrir permisos.

## AD-Lab.14 — el ejecutor del agente corre como operador

Auditoría tras AD-Lab.13: `corrida.sh` ya usaba `docker exec --user
operador`, pero `EjecutorSandbox` (agente desde el panel, la CLI y el
diagnóstico) ejecutaba `docker exec optimus-sandbox …` sin `--user`.
Como el compose AD fija `user: "0:0"` para el entrypoint, esas
herramientas corrían como root con SETUID/SETGID y, sin
`DAC_OVERRIDE`, `ldapsearch -y` y `smbclient -A` no podían leer los
secretos 0400 de `operador` (simulado: `Permission denied`). Ahora el
ejecutor pasa siempre `--user operador`; el egress sigue aplicándose
con `docker exec -u root` aparte.

## AD-Lab.15 — sin bounding-set en setpriv

En el VPS el sandbox salió con código 127: `setpriv: apply bounding
set: Operation not permitted`. Aplicar `--bounding-set` exige
`SETPCAP`, retirado por `cap_drop: ALL` (el `cap_add` solo trae
`SETUID`/`SETGID`). Se retira `--bounding-set=-all` de las dos
llamadas a setpriv del entrypoint; no hace falta para la seguridad:
al bajar a `operador` las capabilities efectivas quedan en 0,
`--inh-caps=-all`/`--ambient-caps=-all` siguen, y
`no-new-privileges` impide recuperarlas vía binarios setuid o file
capabilities. Simulado sin SETPCAP/DAC_OVERRIDE/FOWNER/CHOWN y con
no-new-privileges: el fallo viejo se reproduce (exit 127) y el
entrypoint nuevo crea los secretos 0400 de operador con CapEff 0.
