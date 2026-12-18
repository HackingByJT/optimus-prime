# Guía de validación — todo lo publicado desde v0.24.0 (v0.28.1)

Validación de punta a punta en tu PC/VPS. Solo laboratorio y ejemplos
propios; nada contra terceros. Para cada punto tienes el **comando
exacto**, **qué debes ver** y **qué foto mandar si falla**.

Antes de empezar:

```bash
cd /opt/optimus-prime        # o la ruta donde tengas el repo
git pull
python -m pytest -q          # debe decir 546 passed
python -m optimus diagnostico   # debe decir 10 comprobaciones en verde
```

Arranca el panel (escucha solo en 127.0.0.1) y copia el token de la consola:

```bash
python -m optimus web --puerto 8790
```

Abre `http://127.0.0.1:8790/` y pega el token. Todo lo demás es en el
navegador, en esa misma PC.

---

## 1. Contador de corrida en vivo
1. Crea un encargo (Encargos → Nuevo encargo, aplica una plantilla ejemplo).
2. Fija un tiempo límite corto en Configuración (p. ej. 1 minuto) y lanza
   una **simulación**.
3. Abre el detalle del encargo.

**Qué debes ver:** junto a «en_curso», un contador `mm:ss / mm:ss` con
«quedan mm:ss» que avanza **cada segundo sin recargar**, el estado real
(trabajando / esperando modelo / detenido / terminado) y, si pasan 60 s
sin eventos, el aviso «sin actividad hace X». Al llegar al tiempo límite,
parada automática y, en Evidencia, un registro `parada_tiempo`.

**Si falla, manda foto de:** el detalle del encargo con el contador y de
la pestaña Evidencia.

## 2. Plantillas ejemplo potentes
En Encargos verás las tarjetas: Website intenso, API, Red interna/AD,
WiFi/LAN, PC y **App móvil Android**. Para cada una: Aplicar → el asistente
salta al paso 2 ya relleno → Revisar → Crear → lanzar **simulación**.

**Qué debes ver:** se crea y simula **sin error**, en las seis. En «App
móvil Android», el paso 3 Contrato **ya no** muestra «tipo no válido»
(bug corregido en v0.28.1).

**Si falla, manda foto de:** el paso donde aparezca el error, con el
mensaje completo.

## 3. Aprobar siguiente prueba desde un hallazgo
En un encargo con hallazgos confirmados, abre Hallazgos y usa «Aprobar
siguiente prueba» en uno.

**Qué debes ver:** se crea una aprobación **de un solo uso**, arranca la
cadena de post-explotación de laboratorio con el contador en vivo del
punto 1 y el botón de parada visible. Una prueba **fuera de contrato o
prohibida** no se puede aprobar (nace denegada). Cada paso queda en la
evidencia.

**Si falla, manda foto de:** el hallazgo con el botón y del detalle tras
aprobar.

## 4. Tráfico HTTP como evidencia
Abre Evidencia (Tráfico / Evidencia) de un encargo corrido.

**Qué debes ver:** la lista de intercambios (método, URL, estado), filtro
por método/estado/host/texto, detalle petición/respuesta lado a lado y
«copiar como curl». Cada hallazgo enlaza a su intercambio. **Ningún
secreto en claro**: donde iba `Authorization`/`Cookie`/token debe decir
`[REDACTADO]`.

**Si falla, manda foto de:** el detalle de un intercambio (sobre todo si
ves algún token o contraseña sin `[REDACTADO]`).

## 5. Grafos con movimiento (Activos / Grafo)
Abre Activos. En el selector de diseños prueba los doce, con foco en los
cuatro nuevos: **Matriz, Circuito, Radar, Telaraña viva**.

**Qué debes ver:** el cambio de diseño es inmediato y animado, sin recargar
y sin trabar la página; los nodos y aristas se ven claros; el botón de
**pausa** detiene la animación. Con el sistema en «reducir movimiento»
(accesibilidad), no hay animación pero todo se ve. Usa un encargo con grafo
grande (Red interna/AD).

**Si falla, manda foto de:** el diseño que se vea mal y, si puedes, abre la
consola del navegador (F12 → Console) y manda foto de los errores en rojo.

## 6. Tokens usados en Resumen
Abre Resumen con la empresa activa.

**Qué debes ver:** la tarjeta **Tokens usados** con entrada/caché/salida y
total, costo estimado, desglose por modelo (eco/pro/local) y por encargo
con barra contra su tope, y avisos al 80% y 95% del tope. Mientras corre
un encargo, se actualiza en vivo (SSE). No aparece nada de otras empresas.

**Si falla, manda foto de:** la tarjeta Tokens del Resumen.

## 7. Navegador headless (requiere Chromium en el sandbox)
Con el sandbox Docker levantado y Chromium en la imagen, corre un encargo
Website intenso **real** (no simulación) sobre tu laboratorio web.

**Qué debes ver:** crawl del DOM renderizado por JavaScript/flujos SPA y, si
el laboratorio es vulnerable, DOM XSS confirmado con el marcador inocuo
`data-optimus-dom`. **Sin Chromium**, degrada con un mensaje claro y sigue
con curl: nunca finge la corrida.

**Si falla, manda foto de:** el detalle del encargo y la salida de consola
del sandbox.

## 8. Móvil dinámico (requiere emulador/dispositivo Android por adb)
Aplica «App móvil Android», pon el paquete, el hash del binario y el backend
**autorizados en el contrato**, y corre.

**Qué debes ver:** con `adb` y dispositivo/emulador alcanzable, instala,
arranca, captura el tráfico al backend (aparece en Tráfico) y levanta
hallazgos (almacenamiento, logs, cleartext, pinning, componentes, deep
links, WebView). **Sin adb/dispositivo**, degrada con mensaje claro
(`movil_degradado`) y sigue con el análisis estático; nunca finge. iOS, de
momento, degrada igual.

**Si falla, manda foto de:** el detalle del encargo con el estado de la
fase móvil.

## 9. Agente local WiFi/LAN
En la PC dentro de la red autorizada, corre el agente local
(`scripts/optimus-agente-local.ps1` en Windows) e importa su JSON al
encargo.

**Qué debes ver:** la importación entra al encargo/panel/informe **sin
duplicar** y **sin salir del CIDR/IP del contrato**.

**Si falla, manda foto de:** el resultado de la importación y del detalle
del encargo.

---

## Qué quedó validado aquí vs. pendiente de hardware real

Validado automáticamente (suite 546 en verde, diagnóstico 10/10) y en
navegador real contra un laboratorio demo sembrado:

- Contador y estados de corrida, parada por tiempo en evidencia (pruebas
  Fase W10).
- Las seis plantillas ejemplo se crean y simulan sin error (incluida la
  móvil); el asistente acepta `tipo movil` (Fase W13.1).
- Aprobar siguiente prueba: un solo uso, revalidada, lo prohibido nace
  denegado, CSRF y aislamiento por empresa (Fase W10).
- Tráfico HTTP: persistido, **secretos redactados**, filtros, enlace
  hallazgo↔intercambio y curl (Fase W11); confirmado en navegador que no
  se filtra el `Authorization: Bearer`.
- Los **doce** diseños de grafo activan, dibujan nodos, pausan y respetan
  «reducir movimiento», **sin errores de JavaScript** (Matriz, Circuito,
  Radar, Telaraña viva incluidos).
- Tarjeta Tokens en Resumen con valores por modelo/encargo.
- Degradación honesta de navegador headless y de móvil dinámico cuando no
  hay Chromium/adb.
- Agente local WiFi/LAN: exportación e importación sin duplicar ni salir
  del contrato (Fase 15).

Pendiente de **hardware/servicios reales** (no disponibles en el entorno de
desarrollo en la nube; valídalo tú con los puntos 7, 8 y 9):

- Crawl headless **real** con Chromium dentro del sandbox Docker.
- Corrida dinámica Android **real** con emulador/dispositivo por `adb`.
- Agente local sobre una **WiFi/LAN real** autorizada.
