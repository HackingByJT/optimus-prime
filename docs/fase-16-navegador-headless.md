# Fase 16 — Navegador headless en el sandbox

Chromium corre **dentro de `optimus-sandbox`**, nunca en el host ni
contra terceros. La corrida real lo lanza sola tras el crawl curl,
solo si el contrato permite `explotacion`; en simulación no toca el
objetivo.

## Qué hace

- **Crawl del DOM renderizado**: ejecuta el JavaScript de la página y
  recoge enlaces (incluidas rutas SPA `#/...`), formularios y scripts
  ya renderizados, solo del mismo host/puerto del contrato. Esos
  enlaces/formularios alimentan también las sondas de superficie.
- **DOM XSS confirmado**: sondas sobre parámetros query existentes y
  comunes, fragmento (`#`, `#/`) y formularios GET de búsqueda/texto.
  El marcador es inocuo: si se ejecuta, solo escribe
  `data-optimus-dom="<marcador>"` en el propio `<html>`. La reflexión
  escapada **no** cuenta; hace falta el atributo en el DOM
  renderizado por Chromium.
- **Evidencia**: argv, salida JSON acotada, cobertura y hallazgo
  quedan en estado + cadena SHA-256 como cualquier acción; el
  informe muestra páginas renderizadas, sondas y confirmadas.

## Fronteras

- Argv cerrado `optimus-navegador --url <contrato> --ritmo N
  --max-paginas N --max-sondas N --espera-ms N`, validado token a
  token; el payload lo genera el envoltorio dentro del sandbox, el
  modelo no puede proponer flags de Chromium.
- La puerta valida host/puerto/acción antes de lanzar; el ritmo
  nunca supera `max_peticiones_por_segundo` del contrato.
- El egress del sandbox (allowlist del contrato) sigue siendo la
  frontera de red: subrecursos de terceros quedan bloqueados por
  iptables/ip6tables.
- Sin formularios POST, sin contraseñas, sin enlaces de
  logout/borrado, sin robo de sesión, sin exfiltración y sin DoS.
- Perfil de Chromium temporal por visita, usuario `operador`,
  contenedor sin privilegios ni puertos publicados, `/dev/shm`
  acotado a 256 MB.

Límites: suave 8 páginas / 16 sondas; intenso 20 páginas / 40
sondas (solo con intensidad Intenso y explotación en el contrato).

## Degradación si falta Chromium

Si la imagen del sandbox es vieja y no trae Chromium, el envoltorio
devuelve `disponible: false` (`sin_chromium`), el informe lo dice y
la corrida sigue con las sondas curl. Para activarlo, reconstruye el
sandbox actualizando como siempre:

```bash
optimus-abrir
```

El lanzador actualiza el repo y reconstruye/levanta el sandbox; la
primera vez la imagen tarda más porque descarga Chromium. Después,
lanza la corrida real desde el panel con intensidad **Intenso** para
el perfil completo de navegador.

## Verificación manual en el sandbox

```bash
docker exec --user operador optimus-sandbox chromium --version
docker exec --user operador optimus-sandbox optimus-navegador \
  --url http://10.77.0.1:3000/ --ritmo 2 --max-paginas 2 \
  --max-sondas 4
```

Solo contra objetivos del contrato vigente y con el egress aplicado
(la corrida lo aplica sola; a mano, primero la allowlist del
contrato).
