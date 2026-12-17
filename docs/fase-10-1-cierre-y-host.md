# Fase 10.1 — Cierre NoSQL/SSRF y auditoría de máquina/PC

> ⚠️ Solo objetivos propios o con autorización escrita, dentro del
> contrato de alcance. Sin explotación de terceros, sin movimiento
> lateral no contratado y sin credenciales ajenas.

La corrida Fase 10 midió índice **83.5** (30 hallazgos, cobertura
83.3 %, US$0.0368); faltaban NoSQL y SSRF. Diagnóstico y arreglo:

- **NoSQL**: la inyección en track-order devuelve todos los pedidos
  y la salida del ejecutor se trunca a 8 000 caracteres; el JSON
  truncado no parseaba y el conteo era `None`, así que el
  diferencial nunca disparaba. Ahora el conteo tolera truncado
  (marcadores `orderId`/`_id`) y hay variante de payload sin
  espacios. Evidencia redactada a conteos, sin volcar pedidos.
- **SSRF**: el control inexistente en una SPA devuelve `index.html`
  (200, sin error) y `robots.txt` puede caer en el mismo fallback,
  sin marcador. Ahora el orden es control → leer imagen → descarga
  interna de la versión de la API → leer imagen, y el detector
  compara la imagen guardada antes/después. Solo loopback del
  propio blanco, nunca terceros ni metadata cloud.

## Módulo host: analizar una PC/máquina

Sí: scripts y comprobaciones para esa función, con la misma
frontera del contrato.

1. **Remota autorizada** (máquina del contrato): inventario nmap
   con versiones y scripts NSE seguros de la lista cerrada
   (`banner`, `smb-protocols`, `smb-security-mode`, `ssh-hostkey`,
   `ssh-auth-methods`, `rdp-enum-encryption`, `ssl-cert`).
   Detectores: SMBv1, firma SMB no requerida (relay), SSH/RDP/
   WinRM/SMB expuestos, Telnet/FTP en claro, VNC, bases de datos
   expuestas, versiones antiguas conocidas, acceso anónimo y CVE
   citados por la herramienta. Cada hallazgo con forma de ataque,
   corrección y defensa.
2. **Agente local de solo lectura** (propia máquina): SO, firewall,
   cifrado de disco, antivirus, parches, administradores y puertos
   en escucha, con comandos fijos sin shell; emite JSON
   `optimus-host/1` importable. Lo que no se sabe sin privilegios
   queda «sin datos», no se inventa.

La explotación de una máquina, si el contrato la permite, va por la
lista blanca del sandbox como cualquier acción; el módulo host
detecta y documenta, no hace movimiento lateral por su cuenta.

## Comandos

```bash
cd /opt/optimus-prime
git pull
curl -s -o /dev/null -w "host %{http_code}\n" http://10.77.0.1:3000/
python3 -m optimus encargo crear examples/contrato-laboratorio.json
python3 -m optimus presupuesto fijar <id> 0.50
python3 -m optimus corrida ejecutar <id> --ejecutar --distribuidor --concurrencia 2 --iteraciones 3
python3 -m optimus benchmark puntuar optimus-resultado.json --nombre "Optimus Prime"
```

Auditoría host de laboratorio:

```bash
# Remota autorizada: guardar la salida nmap de la máquina del contrato
python3 -m optimus host analizar nmap.txt --objetivo 10.77.0.1
# Propia máquina: agente local de solo lectura e importación
python3 -m optimus host agente-local
python3 -m optimus host importar optimus-host.json
```

La web gana la sección **Máquina / PC** con los hallazgos host.

## Límites honestos

- El cierre NoSQL/SSRF aún no está medido en corrida real: lo dirá
  el benchmark contra el 91.2, sin prometer el 100 %.
- El agente local no lee todo sin privilegios (parches en Linux,
  administradores) y no cambia nada: es inventario de solo lectura.
- Versiones antiguas = aviso de parcheo; la explotabilidad real
  exige confirmación dentro del encargo contratado.
