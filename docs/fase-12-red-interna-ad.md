# Fase 12 — Red interna y Active Directory autorizados

Sobre `7398574` (L1.2, 333 pruebas). Versión **0.15.0**, **342 pruebas**.

## Alcance y frontera

Solo laboratorio propio o red interna contratada con autorización
escrita, dentro de los rangos/objetivos y la ventana del contrato.
Esta fase hace **detección, validación segura y rutas de ataque**:
no ejecuta relay NTLM, coerción, DCSync, abuso de delegación ni
explotación destructiva automática, y no solicita ni guarda hashes
Kerberos completos (la evidencia dice `[hash no solicitado]` y todo
hash/secreto que venga en un archivo importado se redacta).

Las credenciales de una cuenta de auditoría, si el contrato las
autoriza, viven solo en memoria/entorno o en un secreto montado del
sandbox (`/run/optimus-secrets/optimus-ldap-password`,
`/run/optimus-secrets/optimus-smb-credentials`). Nunca en argv, evidencia,
informes ni SQLite: el validador del sandbox rechaza
`ldapsearch -w` y `smbclient -U usuario%clave`.

## Qué trae

- **Inventario acotado al contrato** (`optimus/red_ad.py`):
  expansión IP/CIDR/dominio con tope duro de hosts (defecto 256,
  máximo 1024; un CIDR grande se trunca y se declara), un `nmap -sV`
  por host con scripts NSE seguros (`banner`, `smb-protocols`,
  `smb-security-mode`, `ldap-rootdse`, `rdp-enum-encryption`,
  `ssl-cert`) sobre DNS/Kerberos/RPC/NetBIOS/LDAP/SMB/LDAPS/GC/RDP/
  WinRM, y consultas DNS SRV de AD (`_ldap._tcp.dc._msdcs`,
  `_kerberos._tcp`, `_kpasswd._tcp`) si el contrato trae dominio y
  servidor DNS. Cada argv pasa por la puerta como cualquier acción.
- **Herramientas sandbox validadas sin shell libre**: `ldapsearch`
  de solo lectura (anónimo o `-D` + `-y` secreto montado, filtro y
  atributos revisados, `-z` acotado) y `smbclient -L` de listado
  (anónimo `-N` o `-A` secreto montado; sin `-c`, sin compartir
  rutas). La imagen Kali añade `ldap-utils` y `smbclient`
  (reconstruir el sandbox para usarlas).
- **Detectores deterministas**:
  - nmap de red (texto/XML multi-host): DC probable
    (Kerberos+LDAP/GC), firma SMB no requerida, SMBv1, LDAP en
    claro sin LDAPS, LDAP anónimo (rootDSE), RDP/WinRM expuestos,
    DNS recursivo.
  - LDIF de `ldapsearch`: bind anónimo con datos, bind simple sin
    TLS (confirmado por el operador), SPN/Kerberoast, sin
    preautenticación AS-REP, delegación no restringida / transición
    de protocolo / restringida, RBCD, contraseña que nunca expira,
    `PASSWD_NOTREQD`, cuentas privilegiadas (`adminCount`/grupos),
    posible secreto en descripción (redactado), GPO inventariada.
  - BloodHound/SharpHound JSON: lo anterior desde propiedades, más
    ACEs peligrosas (GenericAll/WriteDacl/AddMember/… sobre objetos
    privilegiados, GPO, OU y dominio), derechos DCSync
    (GetChanges+GetChangesAll), RBCD (`AllowedToAct`), confianza
    sin filtrado SID, sesiones/admin local/RDP/DCOM/PSRemote como
    aristas del grafo.
- **Grafo AD y rutas a Domain Admins**: nodos
  usuario/grupo/equipo/GPO/OU/dominio/contenedor/CA y aristas
  MemberOf, AdminTo, CanRDP, ExecuteDCOM, CanPSRemote, HasSession,
  ACEs, AllowedToDelegate/AllowedToAct, GpLink, TrustedBy. BFS
  inverso calcula la ruta más corta de cada nodo a Domain Admins
  (SID `-512`/`-519` o nombre), máximo 25, y las rutas cortas
  (≤3 saltos) se registran como hallazgo con el camino completo.
  Con `--encargo`, hallazgos y grafo quedan en SQLite y se ven en
  Activos/Grafo (cinco diseños) sin duplicar al reimportar.
- **Forma de ataque/corrección/defensa** por hallazgo (clase
  `red_ad`): validación segura reproducible, corrección (firma
  SMB/LDAP, LDAPS, tiering, gMSA, delegación mínima, retirar ACEs)
  y regla de detección estilo Sigma con EventIDs de DC
  (4625/4768/4769/4771/4662/5136/2889).
- **CLI bilingüe y web**: `red plan/analizar` (alias `network`,
  `ad`; `--lang en` igual) y sección **Red interna / AD**
  (`/red-ad`) en el panel con KPI, severidad y detalle de hallazgos,
  reutilizando el diseño W3 sin tocar seguridad ni velocidad.

## Uso en laboratorio

```bash
cd /opt/optimus-prime && git pull
# Contrato de ejemplo (ajusta rango/dominio a tu laboratorio AD):
python3 -m optimus red plan examples/contrato-red-ad-laboratorio.json
python3 -m optimus encargo crear examples/contrato-red-ad-laboratorio.json
# Importar datos ya recolectados en el laboratorio autorizado:
python3 -m optimus red analizar bloodhound.json --encargo 1 \
  --json red-ad.json --informe red-ad.md
python3 -m optimus red analizar ldap.ldif --objetivo 10.0.0.10 --anonimo
python3 -m optimus red analizar nmap-red.txt
optimus-abrir   # panel → Red interna / AD y Activos/Grafo
```

Para las herramientas nuevas en el sandbox hay que reconstruir la
imagen una vez (`docker compose -f docker-compose.sandbox.yml up -d
--build`) y reaplicar el egress del contrato si se recrea el
contenedor, como siempre.

## Límites honestos

- No hay laboratorio AD real en el VPS (8 GB compartidos con ARTEX):
  la fase se verificó con fixtures sintéticos nmap/LDIF/BloodHound.
  La primera corrida contra un DC de laboratorio queda por medir.
- SharpHound/BloodHound se importan, no se ejecutan: la recolección
  la hace el operador en la red contratada con su cuenta de
  auditoría. Se acepta JSON combinado o por colección
  (`meta.type`/`data`); ZIP de SharpHound aún no.
- El descriptor binario de RBCD y las ACEs dentro de
  `nTSecurityDescriptor` en LDIF no se parsean: se detecta la
  presencia; el detalle fino viene de BloodHound.
- Sin relay/coerción/DCSync/abuso de delegación automáticos por
  diseño de esta fase: se documenta la ruta y el eslabón a cortar.
  AD CS (plantillas/CA) solo entra como nodo si viene en BloodHound;
  detectores ESC quedan para una fase posterior.
