# Fase AD-Lab — Active Directory real reproducible

Sobre `e575c3f` (W5: ocho grafos + login robot). Versión **0.17.4**.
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
autenticado con secreto montado en `/run/secrets/...` (nunca argv) y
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
