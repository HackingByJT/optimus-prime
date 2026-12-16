# Flujo de un encargo profesional con Optimus Prime

Optimus Prime es una herramienta de **red team profesional contratado**: una empresa contrata a un operador para probar su ciberseguridad, y el operador la usa contra los sistemas del cliente, dentro de lo firmado. No es una herramienta para atacarse a uno mismo ni para tocar sistemas de terceros sin autorización.

## El flujo completo

1. **Contrato comercial y autorización escrita.** Antes de tocar nada: contrato firmado con el cliente y autorización expresa por escrito para probar los sistemas acordados. Sin ese papel, no hay encargo.
2. **Contrato de alcance en JSON.** Lo firmado se traduce a un contrato de alcance legible por máquina (ver [`reglas-de-enfrentamiento.md`](reglas-de-enfrentamiento.md)): objetivos exactos (IP, CIDR, dominios), ventana temporal, acciones permitidas y prohibidas, límite de ritmo y referencia de la autorización. Optimus Prime valida ese contrato por código; sin contrato válido y vigente, no opera.
3. **Ventana de ejecución.** Las pruebas corren solo dentro de la ventana acordada con el cliente, con punto de contacto y procedimiento de parada de emergencia definidos.
4. **Ejecución a potencia completa.** Dentro del alcance contratado no hay frenos artificiales de capacidad: reconocimiento, explotación, post-explotación, movimiento lateral y C2 de laboratorio, con las herramientas reales. La puerta de seguridad solo impone una cosa: nada fuera del contrato.
5. **Evidencia íntegra.** Cada acción y hallazgo queda en el registro append-only con cadena SHA-256, verificable offline. Eso protege al cliente y al operador: qué se hizo, cuándo y contra qué objetivo autorizado.
6. **Informe al cliente.** Hallazgos con severidad, evidencia, impacto y recomendación de endurecimiento, en español claro. La evidencia íntegra respalda cada afirmación del informe.
7. **Limpieza y cierre.** Retiro de implantes, cuentas y artefactos de prueba, entrega de evidencia según lo pactado y cierre formal del encargo.

## Cómo se complementa con ARTEX

| | ARTEX (fork de Enmanuel) | Optimus Prime |
|---|---|---|
| Terreno | Aplicaciones web | Red interna, Active Directory, C2 |
| Cadena | Recon web → explotación web → hallazgos | Recon → explotación → post-explotación → movimiento lateral |
| Autorización | Contrato de alcance obligatorio | Contrato de alcance obligatorio |
| Evidencia | Paquete con cadena SHA-256 | Registro con cadena SHA-256 |

En un encargo típico: ARTEX prueba la superficie web del cliente y Optimus Prime prueba hasta dónde llega un atacante que ya entró a la red interna. Mismo contrato de alcance, misma disciplina de evidencia, dos terrenos distintos.
