# v0.6.74 · Listas homogéneas

## Balance del guard de instrucciones

Se comparan 41 programas en JIT, VM e intérprete de referencia (123 filas). El límite por fila usa el ancla fija del proyecto. Los cambios entre versiones se calculan con los totales de instrucciones de los mismos programas en [0.6.73](https://github.com/kitecosmic/synsema/actions/runs/49903288243/job/153796281606). Un porcentaje negativo indica menos instrucciones.

| Modo | 4f26d66 | 3323b54 | a457f0f | 4d3278e | Mediana final | Fuera del límite final |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| jit | +0.782 % | +0.232 % | +0.139 % | -3.639 % | -0.012 % | 0 |
| vm | +0.127 % | +0.082 % | -0.005 % | -1.185 % | -0.001 % | 0 |
| ref | -0.356 % | -0.379 % | -2.459 % | -2.869 % | -2.566 % | 0 |
| total | -0.153 % | -0.223 % | -1.680 % | -2.536 % | -0.080 % | 0 |

Las cuatro primeras columnas suman instrucciones y dan más peso a los programas largos. La mediana da el mismo peso a cada fila. Ninguna de estas cifras predice por sí sola el tiempo de una aplicación.

El recuento de filas fuera de límite pasó de 22 a 10, luego a 5 y finalmente a 0.
El ancla y las excepciones se mantuvieron intactas. Frente a 0.6.73, 52 de 123
filas redujeron las instrucciones en más de 0.3 %, 68 quedaron dentro de ±0.3 %
y 3 crecieron más. Las tres son JIT: j_map_get (+1.407 %), j_map_key_int
(+0.804 %) y s_words (+0.340 %). Frente al ancla siguen en −10.235 %,
−27.776 % y −5.866 %, respectivamente.

La plantilla tiene mucho peso. Al excluir t_template en los tres modos, las
instrucciones frente a 0.6.73 bajan 0.176 % en JIT, 0.006 % en VM y 2.482 %
en referencia, para una reducción total de 1.744 %. No corresponde atribuir
todo el ahorro del corpus a las listas compactas.

### Qué se corrigió

- El JIT comprueba los límites del elemento una sola vez y sólo consulta la
  caché de claves cuando el objeto es un mapa. Esto beneficia a d_idx4,
  j_fusionar_many y s_matrix_list.
- El camino habitual de append agrega al vector actual. Elegir el tipo o
  convertir una lista mixta se resuelve por separado. La copia recorre cada
  vector concreto directamente.
- Los rangos con paso unitario usan el límite superior para garantizar que
  la suma no desborde. Los demás pasos conservan la suma comprobada.
- La aritmética de dos números se resuelve antes de probar las operaciones de
  contenedores. Las plantillas reutilizan el texto acumulado y el formateador
  de enteros. Los operadores de arrays evitan una llamada para obtener su símbolo.

### Filas que superaron el límite en alguna revisión

Las primeras cuatro columnas de cifras se miden contra el ancla. La última muestra el cambio final frente a 0.6.73.

| Programa y modo | [4f26d66](https://github.com/kitecosmic/synsema/actions/runs/49914149760/job/153835182616) | [3323b54](https://github.com/kitecosmic/synsema/actions/runs/49931823902/job/153897112154) | [a457f0f](https://github.com/kitecosmic/synsema/actions/runs/49933365989/job/153902637174) | [4d3278e](https://github.com/kitecosmic/synsema/actions/runs/49934691364/job/153907212723) | Frente a 0.6.73 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `d_idx4/jit` | +6.278 % | +0.009 % | +0.019 % | -4.164 % | -4.159 % |
| `j_fusionar_many/jit` | +3.796 % | +2.088 % | -0.004 % | -2.275 % | -2.274 % |
| `s_matrix_list/jit` | +3.599 % | +0.461 % | +0.393 % | -1.526 % | -1.497 % |
| `s_each_list/jit` | +1.379 % | -0.423 % | -1.223 % | -1.220 % | -1.222 % |
| `s_records/vm` | +1.361 % | +0.032 % | +0.001 % | -0.000 % | -0.034 % |
| `s_records/jit` | +1.277 % | -0.290 % | -0.331 % | -0.332 % | -0.376 % |
| `s_text_join/jit` | +1.203 % | -0.207 % | +0.084 % | +0.207 % | +0.206 % |
| `s_text_join/vm` | +1.202 % | -0.207 % | +0.084 % | +0.207 % | +0.206 % |
| `j_list_while/jit` | +1.009 % | -1.015 % | -1.023 % | -2.244 % | -1.038 % |
| `s_spectral/jit` | +0.994 % | +0.299 % | +0.275 % | -0.166 % | -0.174 % |
| `j_list_param/jit` | +0.992 % | -0.993 % | -1.002 % | -2.203 % | -1.027 % |
| `c_each_empty/ref` | +0.811 % | -0.811 % | -0.809 % | -0.811 % | -0.812 % |
| `s_text_join/ref` | +0.784 % | -0.135 % | +0.055 % | +0.135 % | +0.135 % |
| `loop_each/ref` | +0.710 % | +0.161 % | -4.619 % | -4.619 % | -4.620 % |
| `p_pkg_loop/ref` | +0.607 % | +0.205 % | -6.098 % | -6.098 % | -6.098 % |
| `s_records/ref` | +0.550 % | +0.092 % | -2.135 % | -2.135 % | -2.097 % |
| `j_task_enter/ref` | +0.455 % | -0.058 % | -4.547 % | -4.547 % | -4.556 % |
| `s_words/ref` | +0.407 % | +0.170 % | -1.622 % | -1.592 % | -1.706 % |
| `c_each_empty/vm` | +0.390 % | +0.388 % | -0.580 % | -0.584 % | -0.589 % |
| `s_csv/jit` | +0.372 % | -0.018 % | +0.064 % | +0.098 % | +0.085 % |
| `s_nbody_chico/jit` | +0.362 % | +0.216 % | +0.183 % | +0.103 % | +0.143 % |
| `s_csv/vm` | +0.314 % | +0.065 % | +0.142 % | +0.173 % | +0.161 % |
| `s_each_list/vm` | +0.281 % | +0.306 % | +0.026 % | +0.025 % | +0.024 % |
| `s_sort/vm` | +0.139 % | +0.437 % | -0.095 % | -0.107 % | -0.122 % |
| `s_sort/jit` | +0.099 % | +0.376 % | -0.017 % | -0.013 % | -0.031 % |
| `t_template/jit` | +0.013 % | +0.328 % | +0.341 % | -27.850 % | -28.047 % |
| `t_template/vm` | +0.013 % | +0.328 % | +0.341 % | -27.903 % | -28.100 % |
| `loop/ref` | +0.000 % | +0.333 % | -6.196 % | -6.224 % | -6.224 % |
| `o_plus/ref` | +0.000 % | +0.311 % | -7.868 % | -7.883 % | -7.884 % |
| `s_arrays_small/jit` | -0.011 % | +0.033 % | +0.313 % | +0.022 % | +0.043 % |
| `s_arrays_small/vm` | -0.011 % | +0.033 % | +0.311 % | +0.022 % | +0.043 % |

## Mediciones locales de desarrollo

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

Los programas usan 1 024 elementos por defecto para que la prueba de carga
con etiquetas ejercite las mismas operaciones. Para reproducir las mediciones
de enteros desde la raíz del repositorio se indica el tamaño por argumento.

```sh
synsema run engine/perf/fixtures/compact_lists.syn -- 1000000
synsema run engine/perf/fixtures/list_operations.syn -- 200000
```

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

## Operaciones sobre 200 000 elementos

La [prueba de operaciones](fixtures/list_operations.syn) mide dos fases. La primera
invierte, inserta, concatena y aplana. La segunda busca el primer elemento por
index_of e in y ordena la lista invertida. El pico incluye la serialización
para el hash, fuera del intervalo de las dos fases. Medianas de siete pares
alternados. Para flotantes y booleanos se usaron las mismas funciones de apply
que en la prueba anterior sobre el rango de 200 000 elementos.

| Tipo | Construcción, ms (anterior → actual) | Búsqueda y orden, ms | Pico RSS, MiB |
| --- | ---: | ---: | ---: |
| Enteros | 19.570 → 3.418 | 6.518 → 0.532 | 82.68 → 49.63 |
| Booleanos | 16.774 → 0.566 | 13.503 → 0.628 | 89.70 → 41.72 |
| Flotantes | 17.158 → 2.816 | 6.471 → 0.625 | 94.46 → 66.37 |

Coincidieron los hashes en las 42 ejecuciones. La segunda fase recibe una
lista que ahora conserva el almacenamiento compacto al invertirla. El resultado
mide el efecto conjunto de las operaciones, no la velocidad de sort por separado.
