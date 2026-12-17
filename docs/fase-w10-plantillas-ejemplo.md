# Fase W10 — Plantillas ejemplo integradas

El paso 1 del asistente de nuevo encargo muestra siempre cuatro
plantillas ejemplo, además de las guardadas por la empresa activa:

| Ejemplo | Objetivo placeholder | Ritmo | Tope |
|---|---|---|---|
| Website | `ejemplo.invalid` (80/443) | 2/s | US$0.50 |
| PC / máquina | `10.77.20.10` (SSH/SMB/RDP/WinRM…) | 2/s | US$0.50 |
| WiFi | `RED-EJEMPLO.invalid` + BSSID `02:00:00:00:00:01` | 1/s | US$0.25 |
| Redes internas / AD | `10.77.10.0/28` + DC `10.77.10.10` + `lab.optimus.invalid` | 5/s | US$1.00 |

Aplicar una (`/encargos?ejemplo=website|pc|wifi|red-ad#nuevo`)
rellena nombre, categoría, descripción, meta, configuración
(modelo eco, concurrencia, iteraciones, tiempo límite, modo y
cobertura) y genera un contrato JSON **válido y editable**: esquema
actual (`autorizacion`, `objetivos[{tipo,valor,puertos}]`, `ventana`,
`acciones_permitidas/prohibidas`, `limites.max_peticiones_por_segundo`),
ventana vigente por 30 días y acciones/límites conservadores (sin
DoS, fuerza bruta, exfiltración ni destrucción; WiFi además sin
desautenticación).

Los objetivos son placeholders seguros (`.invalid` no resuelve, IP
de laboratorio, BSSID localmente administrado). Antes de crear el
encargo hay que sustituir objetivo, autorización y ventana por los
reales del trabajo autorizado; el ejemplo no autoriza tocar nada.

«Guardar en mi empresa» (`POST /plantillas/ejemplo/<clave>`, con
CSRF de sesión por cookie) copia el ejemplo a las plantillas de la
empresa activa, con el mismo aislamiento entre empresas de W8;
guardar de nuevo actualiza por nombre. También se puede guardar
desde Revisión como cualquier plantilla.

Textos en los seis idiomas del panel (es, en, zh-CN, pt-BR, fr, de),
incluidos nombre, descripción y meta de cada ejemplo.
Implementación: `optimus/plantillas_ejemplo.py`; pruebas en
`tests/test_plantillas_ejemplo.py`. Versión 0.20.0, 456 pruebas.
