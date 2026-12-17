# Fase 13 — Post-explotación de laboratorio

Demuestra el impacto tras entrar, sin dañar: convierte hallazgos
AD/web confirmados en **cadenas de impacto** deterministas con
prueba segura y limpieza por cadena.

## Benchmark AD-Lab real ✅

Corrida del operador en su VPS el 2026-12-17 con AD-Lab.15
(v0.18.5): **15/15 hallazgos (100%)**, DC sano, egress solo al
contrato, sandbox sin internet, `EXIT:0`. Registrado en
`optimus/post_explotacion.py` (`RESULTADO_AD_LAB`).

## Puerta dura

- Contrato vigente con `post_explotacion` en
  `acciones_permitidas` y `exfiltracion` + `destruccion_datos`
  en `acciones_prohibidas`; si falta algo, deniega.
- Hallazgos con host fuera del contrato quedan en
  `fuera_de_alcance`, nunca en una cadena.
- Prohibido siempre: exfiltración, destrucción, DoS,
  persistencia real y salir del alcance. Sin relay/coerción/
  DCSync reales ni hashes/credenciales completos.

## Cadenas

AD: AS-REP roasting, Kerberoasting, delegación, SMB sin firma
(relay), SMBv1, LDAP anónimo/en claro, secreto en descripción,
cuenta privilegiada, GPO, política de claves débil.
Web: SQLi, XSS, SSRF, IDOR/BOLA, sesión/JWT, subida/RCE.
Cada cadena: entrada → prueba segura (marcador `.invalid`,
lectura de identidad/alcance, canario reversible) → limpieza.
Rutas de escalada desde `rutas_da` y cadenas compuestas
(LDAP→Kerberos→lateral; SMB→relay→GPO→equipos) se dibujan sin
ejecutar la escalada real. Evidencia con SHA-256 canónico.

## Uso

El contrato AD de ejemplo sigue solo reconocimiento: para esta
fase el operador añade `post_explotacion` a su copia autorizada.

```bash
python3 -m optimus post-explotacion plan contrato.json hallazgos.json \
  --json plan.json --informe plan.md
python3 -m optimus post-explotacion benchmark contrato.json
```

`--encargo <id>` registra el resumen y los nodos de cadena en el
encargo. El panel web no se tocó en esta fase (lo lleva Claude
Code); la CLI es la superficie de la Fase 13.

Benchmark sintético: 16/16 cadenas. Versión 0.19.0.
