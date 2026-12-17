# Grafo de activos: diseños intercambiables

En **Activos / Grafo** (y en el detalle de cada encargo) el grafo tiene un
selector arriba del lienzo con cinco diseños. El cambio es inmediato, sin
recargar la página, y los nodos se desplazan con una transición suave a
su nueva posición.

| Diseño | Qué muestra |
| --- | --- |
| **Flujo** | Columnas de izquierda a derecha: objetivo → servicio → endpoints → hallazgos → credenciales. Es el diseño que dibuja el servidor. |
| **Radial** | El objetivo al centro y anillos por servicio, endpoints y hallazgos, con guías punteadas. |
| **Red viva** | Nodos que flotan con física suave, líneas curvas y pulsos de flujo. |
| **Árbol** | Jerarquía vertical. Doble clic en un nodo pliega o despliega su rama; doble clic en un grupo de endpoints lo expande. |
| **Constelación** | Fondo estelar, nodos que brillan según su severidad y conexiones luminosas. |

El diseño elegido se recuerda durante la sesión del panel (`sessionStorage`
del navegador, clave `op-grafo-diseno`).

## Animación

- Pulso en hallazgos críticos, brillo al pasar el cursor y, al hacer clic,
  el **camino completo** iluminado: todo lo que llega al nodo desde el
  objetivo y todo lo que sale de él, con partículas recorriendo esas aristas.
- Mientras el encargo trabaja, pulsos y partículas recorren todas las
  aristas.
- **Pausar / Reanudar animaciones** detiene todo el movimiento. Si el sistema
  pide menos movimiento (`prefers-reduced-motion`), el grafo arranca en pausa
  y los cambios de diseño son instantáneos.

## Etiquetas y zoom

El texto mantiene un tamaño legible en pantalla: al acercar el zoom las
etiquetas se muestran completas; al alejar se acortan y, muy lejos, solo
quedan las de objetivo, servicio y grupos.

## Datos en vivo

Cuando el grafo crece, se actualiza en el mismo lugar sin perder el diseño,
el zoom, los filtros ni el nodo seleccionado. Los nodos nuevos aparecen con
un fundido junto a su vecino.

## Rendimiento

Fluido con unos 100 nodos y 150 aristas. A partir de 220 nodos visibles se
desactivan las partículas de fondo y la flotación continua; el camino
seleccionado sigue animado.

Todo es JavaScript y SVG propios dentro de `optimus/web.py`: sin
dependencias ni recursos externos, con la misma CSP, token, cookie
HttpOnly SameSite=Strict, CSRF y escucha solo en 127.0.0.1.
