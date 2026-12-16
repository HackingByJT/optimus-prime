# Reglas de enfrentamiento (RoE)

Estas reglas son obligatorias para cualquier operación con Optimus Prime. No son recomendaciones: la puerta de seguridad las impone por código a partir del contrato de alcance.

## 1. Autorización previa y por escrito

- Ninguna operación arranca sin autorización explícita y por escrito del propietario del sistema objetivo, o sin un programa de bug bounty cuyo alcance publicado cubra el objetivo.
- La autorización debe identificar: sistemas incluidos, ventana temporal, tipos de prueba permitidos y contacto de emergencia.
- La referencia de esa autorización (contrato, correo, ticket, URL del programa) queda registrada en el contrato de alcance.

## 2. Alcance cerrado

- Solo se toca lo que el contrato lista: IPs, rangos CIDR o dominios concretos, y puertos si se acotan.
- Todo lo demás está prohibido por defecto, aunque parezca relacionado o «del mismo dueño».
- Ampliar el alcance exige un contrato nuevo; un agente nunca lo amplía por su cuenta.

## 3. Ventana temporal

- Las acciones solo se autorizan dentro de la ventana de inicio y fin del contrato.
- Fuera de ventana, la puerta deniega todo, incluida la «última comprobación rápida».

## 4. Acciones prohibidas siempre

Salvo que el contrato las autorice de forma expresa y específica (y la ley lo permita), quedan prohibidas:

- Denegación de servicio (DoS/DDoS) y pruebas de carga destructivas.
- Exfiltración de datos personales o de terceros; la evidencia se limita a lo mínimo necesario para demostrar el hallazgo.
- Destrucción, cifrado o alteración de datos del objetivo.
- Persistencia fuera de laboratorio y cualquier C2 fuera de entornos propios aislados.
- Ingeniería social contra personas no incluidas expresamente en el alcance.
- Salir del laboratorio o del alcance por pivote, redirección o dependencia externa.

## 5. Límites de ritmo y ruido

- El contrato fija el máximo de peticiones por segundo; la puerta y el sandbox lo imponen.
- Perfil de ruido conservador por defecto; el modo agresivo solo con autorización expresa.

## 6. Parada inmediata

- El operador puede detener la operación en cualquier momento (parada global).
- Si aparece un activo, dato o comportamiento fuera de lo previsto (p. ej. datos personales de terceros), se detiene esa línea, se registra en la evidencia y se consulta al propietario antes de seguir.

## 7. Evidencia y reporte

- Todo queda en el registro de evidencia con cadena SHA-256: acciones permitidas, denegadas, hallazgos y decisiones del operador.
- El reporte final incluye alcance, ventana, hallazgos con evidencia verificable, y recomendaciones de detección y endurecimiento.
- Los datos recolectados se conservan solo el tiempo acordado y se eliminan de forma segura al cerrar el trabajo.

## 8. Responsabilidad

El operador es responsable legal y éticamente de cada operación. Optimus Prime impone el contrato, pero no sustituye el juicio ni la autorización humana.

## Contrato de alcance (JSON obligatorio)

Formato validado por `python -m optimus validar-contrato <archivo>`:

```json
{
  "nombre": "Laboratorio local Juice Shop",
  "autorizacion": {
    "referencia": "Laboratorio propio en VPS privado",
    "otorgada_por": "Enmanuel Adames",
    "fecha": "2026-12-16"
  },
  "objetivos": [
    { "tipo": "ip", "valor": "10.77.0.1", "puertos": [3000] }
  ],
  "ventana": {
    "inicio": "2026-12-16T00:00:00-04:00",
    "fin": "2027-01-15T23:59:59-04:00"
  },
  "acciones_permitidas": ["reconocimiento", "explotacion", "post_explotacion", "reporte"],
  "acciones_prohibidas": ["dos", "exfiltracion", "destruccion_datos", "salir_del_alcance"],
  "limites": { "max_peticiones_por_segundo": 5 }
}
```

Reglas de validación:

- `nombre`, `autorizacion.referencia`, `autorizacion.otorgada_por` y `autorizacion.fecha` son obligatorios.
- `objetivos` no puede estar vacío; cada objetivo es `ip`, `cidr` o `dominio` con valor válido, y `puertos` opcional (1–65535).
- `ventana.inicio` debe ser anterior a `ventana.fin`, en formato ISO 8601 con zona horaria.
- `acciones_permitidas` no puede estar vacío y ninguna acción puede estar a la vez permitida y prohibida.
- `limites.max_peticiones_por_segundo` debe ser un entero positivo.
