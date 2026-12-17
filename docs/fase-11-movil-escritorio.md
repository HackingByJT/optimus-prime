# Fase 11 — Móvil y escritorio (análisis estático autorizado)

> Solo aplicaciones propias o contratadas. Optimus Prime **no ejecuta**
> el APK/AAB/IPA ni el binario de escritorio, no extrae entradas a
> disco y no toca la red en esta fase. Todo es biblioteca estándar.

## Benchmark previo registrado

La corrida 16 de la Fase 10.5 contra Juice Shop midió **índice 93.4**
(41 hallazgos, cobertura 100 %, evidencia 41/41, US$0.0386 en
2.877 minutos), superando la línea base ARTEX de 91.2. La Fase 11 no
cambia esa medición: añade superficie móvil/escritorio.

## Móvil: APK/AAB/IPA

```bash
python3 -m optimus movil analizar <archivo-propio.apk> \
  --json movil.json --informe movil.md
python3 -m optimus --lang en mobile analyze <archivo-propio.ipa> \
  --json mobile.json --report mobile.md
```

- ZIP leído en memoria con límites anti zip-bomb: tamaño de archivo,
  número de entradas, total descomprimido, tamaño por entrada y ratio
  de compresión. Rutas absolutas, con unidad o con `..` se rechazan;
  nada se extrae a disco.
- Inventario completo con SHA-256 por entrada, librerías nativas
  (`.so`/`.dylib`), certificados y presencia de firmas.
- Android: manifiesto texto XML (paquete, permisos y peligrosos,
  componentes exportados/intent-filter, deep links, `debuggable`,
  `allowBackup`, `usesCleartextTraffic`) y
  `network_security_config.xml`. Si el manifiesto es AXML binario,
  solo se afirman permisos/deep links presentes como cadenas; los
  atributos no legibles quedan **«sin datos»**, no se inventan.
- iOS: `Info.plist` con `plistlib` (bundle id, versión, ATS
  `NSAllowsArbitraryLoads`/excepciones, URL schemes), entitlements
  (`get-task-allow`, claves), perfil de aprovisionamiento y
  `_CodeSignature`.
- Endpoints HTTP/HTTPS y secretos incrustados detectados por patrón,
  **siempre redactados** (tipo, ubicación y huella SHA-256 corta;
  nunca el valor, tampoco en la muestra de cadenas).

## Escritorio: PE/ELF/Mach-O

```bash
python3 -m optimus escritorio analizar <binario-propio> \
  --json escritorio.json --informe escritorio.md
python3 -m optimus --lang en desktop analyze <binario-propio>
```

- Cabeceras parseadas con `struct`, sin ejecutar: arquitectura,
  secciones (ejecutable/escribible/legible), imports acotados y
  cadenas acotadas y redactadas.
- PE Windows: ASLR (`DYNAMIC_BASE`), DEP (`NX_COMPAT`), Guard CF,
  Force Integrity, No SEH, firma Authenticode presente, imports por
  DLL y funciones peligrosas.
- ELF Linux: PIE (`ET_DYN`), NX (`PT_GNU_STACK`), RELRO
  parcial/completo (`PT_GNU_RELRO` + `BIND_NOW`), canary
  (`__stack_chk_fail`), símbolos dinámicos.
- Mach-O macOS (incluido universal): PIE, pila ejecutable, firma
  (`LC_CODE_SIGNATURE`), cifrado (`cryptid`), librerías, símbolos y
  canary.
- Hallazgos deterministas con severidad, CWE, forma de ataque,
  corrección y paquete de defensa, igual que el resto de fases.

## Límites honestos

- Análisis **estático**: no hay emulador, dispositivo, depurador ni
  ejecución dinámica en esta fase; un hallazgo es un patrón presente
  en el paquete/binario, y su explotabilidad se confirma solo en
  laboratorio si el contrato lo permite.
- No se descompila DEX ni código nativo, no se verifica la validez
  criptográfica de firmas (solo presencia) y la firma Android v2/v3
  no se comprueba: la ausencia de firma v1 visible se reporta como
  tal, sin afirmar «sin firmar».
- AXML binario y recursos compilados: solo cadenas; lo no legible es
  «sin datos».
- Cadenas escaneadas acotadas (8 MiB por entrada/binario, 64 MiB por
  paquete): un secreto fuera de ese rango no se detecta.
- AD/red interna, post-explotación y C2 siguen fuera de esta fase.

## Pruebas

290 pruebas automatizadas en verde (279 previas + 11 nuevas en
`tests/test_fase11.py`): APK/IPA sintéticos, manifiesto binario
«sin datos», traversal y zip-bomb rechazados, límite de entradas,
PE/ELF/Mach-O sintéticos, secretos redactados y CLI bilingüe con
JSON e informe Markdown.
