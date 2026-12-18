# v0.6.70 · Diagnóstico de librerías

16 de diciembre de 2026. Windows 11, Ryzen 5 4600H, 12 hilos lógicos, Python 3.12.2 y Node v24.14.0.
[Método y comandos de reproducción](LIBRARIES.md). Se distinguen la referencia instalada y los
dos ejecutables de diagnóstico local. No comparar velocidades entre perfiles de compilación.

## Comparación con el binario instalado v0.6.69

BPE con 100 000 caracteres del changelog fijado, vocabulario 512 y cinco procesos por modo.
Se excluyen arranque, lectura de entrada y serialización de las fusiones. Cada ejecución
produjo exactamente las 256 fusiones de Python, en orden. Se usó la librería sin relojes de fase.
La columna MAD mide la desviación absoluta mediana entre corridas.

| Implementación | Mediana | MAD |
| --- | ---: | ---: |
| Synsema con JIT | 2.729 s | 0.005 s |
| Synsema con --jitless | 2.740 s | 0.004 s |
| Python | 1.629 s | 0.029 s |
| Node | 0.266 s | 0.003 s |

La diferencia entre modos de Synsema es pequeña. Este BPE tardó 1.68 veces lo que tardó Python
y 10.24 veces lo que tardó Node. No extrapolar la relación a otras librerías o frameworks.

Con el corpus original de 13 077 bytes, el paso de bigramas con JIT dio 2.738 ms de mediana
y 0.020 ms de MAD. Con --jitless dio 2.956 ms y 0.223 ms de MAD. Se validaron 24 hashes de
matrices completas entre ambos modos en una ejecución separada. La referencia incluye el
tokenizador en el proceso y lo excluye del tiempo por paso.

## Qué ocurre dentro del motor

Se usó opt-level 1, sin LTO ni compilación incremental, con y sin perf-diagnostics.
Ambos binarios se identifican como builds de desarrollo. El costo de diagnóstico
se evalúa con los mismos datos y flags. En BPE de 10 000 caracteres y vocabulario 320,
el tiempo interno mediano pasó de 314 a 405 ms con JIT, aproximadamente 29 % más.
En entrenamiento sintético la mediana bajó de 9.85 a 8.98 ms. La variabilidad del control
y los cambios de código generado impiden atribuir esa diferencia al costo de los contadores.
Usar el binario normal para comparar rendimiento.

En el BPE pequeño instrumentado, las medianas de tiempo exclusivo acumulado por proceso
fueron 342 ms en VM, 54 ms en builtins, 9 ms en preparación y compilación, y 0.1 ms en
bucles nativos. La cuenta de entradas a mitad de bucle por sí sola oculta la poca duración
de esas entradas. Con el corpus completo, una corrida de diagnóstico anterior encontró
seis planes de bucle sin vuelta nativa completa y rechazos de tasks en LoadGlobal y MakeList.

La prueba sintética de 200 pasos produjo los mismos 24 hashes entre ambas compilaciones y modos.
En cada proceso con JIT se midieron 402 conversiones completas a f64 y 102 402 vectores de
reducción. Se materializaron 419 561 472 bytes por cada una de las dos rutas. Al excluir
las dos sumas finales de validación quedan exactamente 400 MiB por ruta en 200 pasos.
Son **4 MiB de temporales escritos por paso** entre max y sum, sin sumar sus lecturas.
El proceso solicitó unos 1 693 millones de bytes en total al asignador Rust, incluyendo
realocaciones. Estas cifras acumuladas no describen el pico de memoria residente.

El registro de sum y max en interpreter.rs lleva a stats::builtin y stats::reduce_array.
En ese recorrido, numbers_f64 materializa la entrada y map_axis recoge cada fila en Vec<f64>.
La primera intervención de v0.6.71 debe probar una lectura directa por fila conservando
el orden de acumulación f64, NaN, vacíos, índices de eje negativos y el tipo de salida.
Comparar con la referencia y comprobar que desaparezcan ambas copias en la ruta optimizada.

## Etiquetas, paquetes y tamaño de arrays

Mismo BPE corto con el build local sin diagnóstico, cinco corridas por combinación con JIT.
Los datos son públicos. El paquete se carga desde una caché temporal verificada por hash.

| Módulo | Normal | Con --labels |
| --- | ---: | ---: |
| Archivo local | 0.290 s | 1.799 s |
| Paquete | 0.295 s | 1.798 s |

Priorizar el análisis del camino con etiquetas antes de ampliar el JIT. Hay que preservar las garantías
y medir de nuevo con el perfil de producción. El barrido de 11 tamaños registró 523 ns para sumar
cuatro elementos, 25.9 µs para 65 536 y 1.164 ms para 1 048 576. El control de asignación de
referencias no permite separar por sí solo el costo del despacho y de la reserva de memoria.

## Servicio y procesos cortos

El proceso mínimo print(1) tardó 19.2 ms en el build normal local y 17.6 ms en el instalado.
Los máximos residentes observados tuvieron medianas de 6.78 y 4.08 MiB respectivamente.
El muestreo puede perder el final de procesos breves y los perfiles son distintos. Estas cifras
no demuestran una regresión respecto a versiones antiguas.

Prueba de servicio autenticado en loopback con el build normal local. Una serie con 30 s por nivel
y 15 s finales en reposo. El cliente y el servidor comparten máquina.

| Clientes | Solicitudes válidas | Solicitudes/s | p99 |
| ---: | ---: | ---: | ---: |
| 1 | 65 713 | 2 190 | 0.97 ms |
| 4 | 157 731 | 5 255 | 1.50 ms |
| 8 | 157 357 | 5 245 | 3.70 ms |

Cero errores en 380 801 solicitudes. La memoria privada pasó de 29 MiB al iniciar a
361.69 MiB en reposo. La cifra se mantuvo durante los 15 s de observación. Repetir con varias
ráfagas, control de trabajadores y una ventana de reposo mayor para separar retención del
asignador, cachés y crecimiento sostenido. No hay evidencia suficiente para afirmar una fuga.

En una prueba independiente del hub de Lampson se usaron dos trabajadores, un tick cada 15 s,
peticiones cada 5 s y una instancia de control durante 10 minutos. El entorno temporal no tenía
credenciales ni workspaces activos. Tras excluir los primeros 30 s, cada proceso respondió
114 de 114 peticiones. El hub pasó de 37.94 a 38.07 MiB privados con pendiente de 0.013 MiB/min.
El control pasó de 32.79 a 32.91 MiB con pendiente de 0.008 MiB/min. No se reprodujo la
pendiente histórica de 0.5 MiB/min en este escenario. La aplicación externa no se distribuye
con el repositorio y esta prueba no forma parte de campaign.py.
