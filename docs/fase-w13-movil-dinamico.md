# Fase W13 — Análisis dinámico móvil autorizado

La Fase 11 cubre el análisis **estático** de binarios móviles (APK/AAB/IPA).
La Fase W13 añade una corrida **dinámica** de Android: instalar, arrancar y
observar la app en un dispositivo o emulador alcanzable por `adb`, siempre
dentro del contrato y de su egress, y enlazar el tráfico y los hallazgos a la
evidencia ya existente.

Todo es biblioteca estándar de Python. El panel sigue escuchando solo en
`127.0.0.1`, con token, cookie `HttpOnly`/`SameSite=Strict`, CSRF en todo POST,
CSP y `X-Frame-Options: DENY`. No se añaden puertos publicados.

## Contrato: objetivo `movil`

`TIPOS_OBJETIVO` incorpora `movil`. Un objetivo móvil exige:

| Campo | Regla |
|-------|-------|
| `valor` | identificador del paquete/bundle (p. ej. `com.empresa.app`), validado por expresión regular de segmentos. |
| `plataforma` | `android` o `ios`. |
| `binario_sha256` | 64 hexadecimales; hash del binario autorizado. |
| `backend` | `{host, puerto}` del backend autorizado. `host` es IP o dominio; `puerto` 1–65535. |

Sin contrato vigente **no se instala ni se ejecuta nada**. La cobertura del
objetivo (`cubre`) autoriza el **backend** (IP exacta o sufijo de dominio, más
el puerto), de modo que la puerta del sandbox y el egress validan el tráfico
dinámico contra el host/puerto del backend, no contra el nombre del paquete.
Los campos móviles solo se aceptan en un objetivo `movil`; en cualquier otro
tipo el contrato se rechaza.

## Envoltorio cerrado `optimus-adb`

Igual que `optimus-navegador` (Fase 16), la corrida nunca invoca `adb`
directamente. Usa el binario `optimus-adb` de la lista blanca del ejecutor, con
`argv` cerrado y validado:

```
optimus-adb --fase {disponible|dinamico} --paquete <pkg> --plataforma {android|ios}
            --backend-host <host> --backend-puerto <puerto> --ritmo <n>
            [--binario-sha256 <64hex>]
```

- El extractor del ejecutor (`_objetivo_adb`) valida fase, plataforma, paquete,
  hash, ritmo (1–20) y devuelve `(_validar_host(backend_host),
  _validar_puerto(backend_puerto))`; cualquier flag libre, fase desconocida,
  paquete mal formado, puerto fuera de rango o metacarácter en el host hace que
  la puerta rechace la acción.
- El ritmo del contrato se aplica a `optimus-adb` como al resto de binarios con
  `--ritmo`.
- La acción asociada es `explotacion`.

El envoltorio real (`sandbox/optimus_adb.py`) es autónomo: redacta secretos con
sus propios patrones, comprueba `adb`, el dispositivo y el hash del binario
instalado, y corre las sondas (`logcat`, `dumpsys`, `run-as`, cleartext real
hacia el backend). Nunca emite el valor de un secreto: solo el **tipo** de
material detectado.

## Pruebas dinámicas

| Clave | Severidad | CWE |
|-------|-----------|-----|
| `almacenamiento_inseguro` | alta | CWE-312 |
| `logs_con_secretos` | alta | CWE-532 |
| `cleartext_real` | alta | CWE-319 |
| `pinning_ausente` | media | CWE-295 |
| `componentes_exportados_invocables` | alta | CWE-926 |
| `deep_links_inseguros` | media | CWE-939 |
| `webview_insegura` | alta | CWE-749 |

Cada prueba positiva genera un hallazgo «Móvil dinámico: …» con descripción y
evidencia redactadas. El tráfico capturado hacia el backend se registra en la
tabla `intercambios_http` (W11) con `herramienta = "optimus-adb"`, sujeto a la
misma redacción, retención y aislamiento por empresa; el informe cita cada
intercambio.

## Degradación honesta

Si no hay `adb`, no hay dispositivo/emulador conectado, el hash no coincide o la
plataforma es iOS, el envoltorio responde con
`{"disponible": false, "motivo": "…"}` y código de salida 3. La corrida registra
el evento `movil_degradado`, **no inventa hallazgos ni tráfico** y continúa con
el resto del plan (incluido el análisis estático de la Fase 11). Nunca se finge
una corrida dinámica.

## iOS

El objetivo `movil` acepta `plataforma: ios` en el contrato, pero la corrida
dinámica de iOS requiere un host/dispositivo compatible que este entorno no
provee. De momento iOS degrada igual que la ausencia de dispositivo; el hueco
queda documentado aquí y no se promete en el panel.

## Panel

La plantilla de ejemplo **«App móvil Android»** (`plantillas_ejemplo.py`, clave
`movil`) existe en los seis idiomas (es, en, zh-CN, pt-BR, fr, de) con objetivo
`movil`, acciones permitidas de reconocimiento/explotación/reporte y prohibidas
DoS/fuerza bruta/exfiltración/destrucción/persistencia/salir del alcance. Sus
valores (`com.ejemplo.app`, `backend.ejemplo.invalid`, hash de relleno) los marca
el guardarraíl de placeholders: una corrida real se bloquea sin gasto hasta
sustituirlos por los datos autorizados o confirmarlos con
`"placeholders_confirmados": true`.

El contador en vivo (Fase W10), los hallazgos con evidencia y «Aprobar siguiente
prueba» funcionan igual que en web.

## Límites

Solo apps y backends autorizados en el contrato; nada contra terceros sin
autorización verificable. DoS, exfiltración y destrucción siguen prohibidos. Sin
puertos publicados nuevos; panel solo en `127.0.0.1`.
