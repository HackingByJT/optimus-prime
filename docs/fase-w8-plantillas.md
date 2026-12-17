# Fase W8: plantillas guardadas de encargo

En el panel, sección **Encargos**:

- El formulario de nuevo encargo incluye **descripción**,
  concurrencia, iteraciones y modelo, además del contrato JSON y
  el tope USD.
- **Guardar plantilla** guarda nombre, descripción, contrato,
  tope, concurrencia, iteraciones y modelo en la empresa activa
  (tabla `plantillas_encargo` en SQLite; mismo nombre en la misma
  empresa actualiza la plantilla).
- **Aplicar** rellena el formulario con la plantilla; el contrato
  se sigue validando al crear el encargo o al guardar.
- **Eliminar** pide confirmación y exige CSRF, como el resto del
  panel. Las plantillas de otra empresa no se listan ni se pueden
  aplicar o borrar desde la empresa activa.
- La descripción del encargo creado se ve en su tarjeta y en su
  detalle. El reset por empresa también borra sus plantillas.

Textos en español, inglés, chino simplificado, portugués, francés
y alemán, con paridad de claves.

Formulario profesional de nuevo encargo: selector de plantilla y
enlace Gestionar, nombre, categoría, descripción, objetivo/meta,
contrato JSON o archivo, tope, modelo, concurrencia e iteraciones,
y configuración avanzada plegable (tiempo límite con parada
automática de la corrida, modo equilibrado/meta/cobertura,
cobertura de activos y cuenta de prueba opcional). La
configuración se persiste en el encargo y en la plantilla
(`configuracion_json`) y la descripción/objetivo alimentan la
primera tarea de planificación. La contraseña de la cuenta de
prueba solo vive en memoria de la sesión del panel: nunca en
SQLite, plantillas ni evidencia; usuario y rol sí se guardan.
