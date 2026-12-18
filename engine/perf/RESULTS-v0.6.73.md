# v0.6.73 · Claves enteras en mapas

Comparación local contra 0.6.72 en Windows x86-64 GNU, opt-level 1,
sin LTO ni compilación incremental. Pendiente de validar con PGO.

## Comparación directa de ad571f4 con 0.6.72

El [perf-guard de ad571f4](https://github.com/kitecosmic/synsema/actions/runs/49903288243/job/153796281606)
pasó con el límite original de 0.300 %. Frente al ancla fija, d_prop4 con JIT
quedó en +0.002 % (47 001 036 instrucciones) y s_words con JIT en −6.185 %.
En b9151fc, d_prop4 había registrado 47 354 829 instrucciones (+0.754 %).

Medianas de 21 pares alternados con integer_maps.syn, tras separar el retorno
de la lectura de propiedades fijas del acceso mutable por posición.

| Fase (ms) | JIT 0.6.72 | JIT ad571f4 | VM 0.6.72 | VM ad571f4 |
| --- | ---: | ---: | ---: | ---: |
| Conteo | 25.895 | 22.058 | 53.651 | 48.855 |
| Lectura | 30.283 | 20.383 | 28.431 | 18.441 |
| Actualización anidada | 94.254 | 47.067 | 90.941 | 43.668 |

La suma y el hash coincidieron en las 84 ejecuciones. En cinco corridas de
BPE el entrenamiento pasó de 4.417 a 4.336 s con JIT y de 4.427 a 4.320 s
en VM. La referencia Python tardó 1.594 s. El efecto en BPE queda pendiente
de confirmación en el perfil de distribución.

En 13 pares con map_lifecycle.syn frente a b9151fc la inserción de 32 768
claves pasó de 9.811 a 8.770 ms con JIT y de 10.642 a 9.149 ms en VM.

## Cuarta iteración · Inserción con una búsqueda

Experimento aislado en Windows con rustc -O, IndexMap, KeyHasher y SynValue.
Se compararon claves Key de 16 bytes con i64 de 8 bytes. El valor ocupó 24 bytes.
Medianas de 11 series de lecturas seguidas de reemplazo. La prueba de enumeración
materializa un vector de Key y la de JSON serializa sólo las claves.

| Claves | Lectura y reemplazo, texto / entero | Enumerar, texto / entero | JSON, texto / entero |
| ---: | ---: | ---: | ---: |
| 512 | 66 / 41 ns | 0.95 / 10.12 µs | 4.37 / 14.20 µs |
| 32 768 | 93 / 63 ns | 105 / 690 µs | 487 / 1 248 µs |

Reconstruir la tabla textual copiando los valores y agregando "01" costó 40 µs
y 2.91 ms respectivamente, incluida la liberación. Esta estrategia de conversión
es cara para BPE, que recorre items en cada ronda. Se mantiene una sola tabla.

El cambio en SynMap comparte la inserción de cadenas prestadas y textos de Synsema.
Al faltar una clave, conserva el hash y la entrada vacante obtenida en la consulta.
El hash corresponde al texto exacto que se guarda por el contrato Borrow<str>.

Contra b9151fc, 13 pares con [map_lifecycle.syn](fixtures/map_lifecycle.syn) (ejecutar con `-- 32768`),
32 768 entradas. Medianas en ms antes del ajuste del retorno de propiedades fijas.

| Fase | JIT base | JIT candidata | VM base | VM candidata |
| --- | ---: | ---: | ---: | ---: |
| Inserción | 9.447 | 8.662 | 10.563 | 9.034 |
| items | 7.424 | 7.267 | 7.495 | 7.257 |
| JSON | 6.511 | 6.804 | 6.454 | 6.715 |
| Actualización mixta | 18.516 | 18.610 | 18.334 | 18.538 |

Coincidieron el tamaño final y el hash de las 52 ejecuciones. Dos series de 21
pares con integer_maps.syn dieron un coste adicional de 1.2–2.8 % para el conteo
JIT con 512 claves recurrentes. BPE en cinco corridas pasó de 4.116 a 4.095 s
con JIT y de 4.147 a 4.110 s en VM. Son diferencias pequeñas.

## Tercera iteración · Índices enteros hasta el mapa

La VM reconocía índices de texto en sus instrucciones de acceso a mapas.
Para un entero, incluso una actualización anidada simple recorría el camino
general del intérprete. El JIT convertía el índice antes de entregarlo al mapa.
Ahora ambos pasan el entero a MapObj para consultar, modificar o asignar.
La tabla mantiene claves de texto y el mapa decide cómo resolver un entero.
Los módulos y las vistas protegidas siguen la ruta general en las escrituras.

Comparación directa con 8c029ab, 21 pares alternados, mismo perfil local.
Medianas de 102 400 operaciones por fase con integer_maps.syn.

| Fase | JIT 8c029ab | JIT actual | VM 8c029ab | VM actual |
| --- | ---: | ---: | ---: | ---: |
| Conteo (ms) | 21.837 | 20.700 | 49.384 | 46.932 |
| Lectura (ms) | 21.166 | 19.333 | 19.518 | 17.793 |
| Actualización anidada (ms) | 75.080 | 43.788 | 72.682 | 41.415 |
| Pico residente (MiB) | 14.777 | 14.773 | 11.125 | 11.070 |

Las 84 ejecuciones coincidieron en suma y hash. Se contrastaron también los
nueve tamaños con 0.6.72 en los cuatro modos. El siguiente experimento debe
comparar el coste de guardar índices numéricos con el de materializar texto
al enumerar, serializar o mezclar claves. Las pruebas de una tabla aislada
no incluyen esos costes.

## Segunda iteración · Acceso por posición validada

En diccionarios, la escritura por caché buscaba una clave y después repetía
la búsqueda para obtener una referencia mutable. Ahora la consulta devuelve
la posición y el valor. La escritura usa esa posición durante el mismo préstamo
exclusivo. La copia al escribir conserva el orden. Al cambiar de operación se
vuelve a comprobar la clave, ya que un borrado puede desplazar posiciones.
El nivel nativo y el intérprete usan itoa para los índices enteros.

Se mantienen las claves decimales en una única tabla ordenada. El cambio elimina
una búsqueda dentro de la escritura. La lectura de get y la escritura siguen
siendo operaciones independientes, con evaluación de la expresión entre ambas.

Medianas de 21 pares alternados con integer_maps.syn, 102 400 operaciones por fase.

| Fase (ms) | JIT 0.6.72 | JIT candidata | VM 0.6.72 | VM candidata |
| --- | ---: | ---: | ---: | ---: |
| Conteo con get | 24.667 | 21.620 | 49.701 | 48.613 |
| Lectura por índice | 29.808 | 20.984 | 28.193 | 19.548 |
| Actualización anidada | 89.982 | 74.598 | 89.179 | 72.784 |
| Pico residente (MiB) | 14.840 | 14.777 | 11.152 | 11.129 |

Con 512 claves precargadas y 204 800 iteraciones por fase, la escritura JIT
pasó de 32.36 a 26.57 ms y el conteo de 44.76 a 38.40 ms. Ambos mejoraron
en los 15 pares. La lectura get pasó de 12.94 a 12.60 ms.

Se verificaron copias, claves mixtas, borrado, reinserción y serialización
en nueve tamaños, incluidos los cambios de representación. Las ocho salidas
coincidieron entre versiones, JIT y VM, con y sin etiquetas.

En cinco corridas de libraries.py --case bpe con los parámetros por defecto,
el entrenamiento pasó de 4.248 a 4.137 s con JIT y de 4.263 a 4.124 s en VM.
Python tardó 1.544 s. El efecto observado en el programa completo es menor
que en el conteo aislado.

## Primera iteración · Intérprete

La lectura por índice y la escritura anidada prestan el texto de la clave
o formatean el entero en la pila con itoa. Se conserva la tabla ordenada
con claves de texto. El nivel nativo tiene su propia conversión de enteros.

Medianas en ms de 21 pares alternados por modo con [integer_maps.syn](fixtures/integer_maps.syn).
Cada fase realiza 102 400 operaciones con claves de −256 a 255.

| Fase | JIT anterior | JIT actual | VM anterior | VM actual |
| --- | ---: | ---: | ---: | ---: |
| Conteo con get | 24.693 | 25.432 | 49.509 | 47.280 |
| Lectura por índice | 29.824 | 21.036 | 28.167 | 19.452 |
| Actualización anidada | 91.215 | 75.791 | 88.590 | 73.459 |
| Pico residente (MiB) | 14.848 | 14.824 | 11.137 | 11.152 |

Los 84 resultados coincidieron en suma y hash. La prueba de claves mixtas,
borrado y reinserción dio la misma serialización con y sin etiquetas en ambos modos.

Con libraries.py --case bpe --repeat 5 y los parámetros por defecto, el entrenamiento
pasó de 4.404 a 4.256 s con JIT y de 4.410 a 4.478 s en VM. Python tardó 1.607 s.
El conteo JIT y BPE en VM requieren seguimiento. Estas mediciones todavía no
demuestran una mejora general de los conteos.
