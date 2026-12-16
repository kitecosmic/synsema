# v0.6.74 · Listas homogéneas

Comparación local frente a ad571f4, Windows x86-64 GNU, opt-level 1,
sin LTO ni incremental. Se usó el mismo equipo para ambos CLI, con JIT.
Medianas de siete pares alternados por caso. Pendiente de medir con PGO.

## Representación

Los vectores compactos guardan enteros y flotantes en 8 bytes por elemento
y booleanos en 1 byte. Un SynValue general ocupa 24 bytes en este equipo.
Estas cifras excluyen capacidad libre, cabeceras y otras asignaciones.
El primer resultado de apply determina el tipo de vector que se reserva.
Un valor de otro tipo exige materializar los elementos generales.

## Un millón de elementos

La [prueba](fixtures/compact_lists.syn) mide get del último elemento, count,
count_missing y un slice de ocho elementos juntos. El recorrido final de
100 000 posiciones verifica el resultado y da tiempo al muestreo de memoria.
El pico RSS corresponde al proceso completo. La referencia y la candidata
coincidieron en los 84 resultados.

| Tipo | Lecturas 0.6.73 (ms) | Lecturas 0.6.74 (ms) | Pico 0.6.73 (MiB) | Pico 0.6.74 (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Enteros | 10.197 | 0.019 | 44.56 | 21.62 |
| Booleanos | 4.134 | 0.017 | 44.43 | 22.29 |
| Flotantes | 9.630 | 0.014 | 60.78 | 30.18 |

Para estas filas, sustituir la escritura de "mixed" por lastValue. Para los
booleanos y flotantes usar respectivamente `apply((x) => x % 2 == 0, range(0, 1000000))`
y `apply((x) => x + 0.5, range(0, 1000000))` como argumento de bench.
Los tiempos cortos incluyen la resolución del reloj y el despacho de llamadas.

Con la escritura de texto, la conversión de un millón de elementos costó
5.96 ms en enteros, 5.98 ms en booleanos y 5.30 ms en flotantes. El pico
residente alcanzó 44.63, 45.24 y 52.63 MiB respectivamente. En 0.6.73 la
lista ya estaba expandida al llegar a esa escritura.

En una serie independiente de siete pares, construir el range de enteros
pasó de 1.674 a 1.694 ms. Construir los booleanos con apply pasó de 46.724
a 43.385 ms, y los flotantes de 46.665 a 43.847 ms. Estos dos últimos tiempos
incluyen el rango de entrada y la ejecución de la función por elemento.

Las pruebas locales del núcleo y la biblioteca estándar sumaron 1 654 casos
aprobados y tres omitidos. Se comprobó la misma salida de cinco casos de
alias, límites, escritura mixta e iteración con JIT y VM, con y sin etiquetas.
