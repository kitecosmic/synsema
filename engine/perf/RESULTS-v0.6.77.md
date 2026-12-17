# v0.6.77 · Fusión de expresiones

## Cierre de desarrollo · 04372b2

El [CI de .77](https://github.com/kitecosmic/synsema/actions/runs/50111315244)
pasó las pruebas del motor, WASM, macOS y las 123 mediciones del guard.
La auditoría de dependencias falló y sigue pendiente. No se publicó una release.

Frente al registro de .76 hubo 45 reducciones mayores al 0,3 % y ningún
aumento por encima de ese margen. El mayor aumento fue 0,05002 %. El entorno
coincidió. No se modificaron el ancla ni las excepciones. Estas mediciones
cubren el corpus del guard. Para atribuir el efecto de la fusión se usan
las pruebas de matrices y los contadores de la sección de softmax.

El [historial de .77](history/0.6.77.json) reproduce los 123 totales del
artefacto. Mantenerlo como referencia relativa de .78. Sigue la vida útil
de buffers, con atención a memoria pico, alias y retención tras ráfagas.

## Base comprobada · 17/12/2026

El [guard de .76](https://github.com/kitecosmic/synsema/actions/runs/50095943148)
midió el motor b28e6f1. Sus [123 totales](history/0.6.76.json) reproducen
exactamente el artefacto. El [CI de confirmación](https://github.com/kitecosmic/synsema/actions/runs/50102451419)
eligió .76 para la comparación relativa de las 123 filas. El máximo cambio
absoluto entre ambos runs fue 0,091 % redondeado hacia arriba. El límite
acumulado sigue en baseline.json.

## Gradiente · e61b38d

La VM reconoce `(P - OH) / N` tras la primera ejecución genérica de ambas
operaciones. Exige matrices f32 del mismo tamaño en orden C, un entero
positivo y consumo inmediato del registro intermedio. Se admite la carga
del nombre del divisor. Se consulta su valor en cada vuelta. El cálculo
redondea la resta a f32 antes de dividir. El evaluador con etiquetas,
el broadcasting y las diferencias guardadas mantienen la ruta general.

Entrenamiento de 200 pasos, semilla 11, matrices de 256 × 512. Los 24 hashes
de logits, P, dlogits, dW, dX, dE, W y E en los pasos 0, 99 y 199 coinciden
entre versiones, con JIT y sin JIT. También coincidieron con etiquetas y
descomponiendo la expresión en dos sentencias en la candidata.

| Mediana de seis procesos sin diagnósticos | .76 | .77 |
|---|---:|---:|
| dlogits con JIT (ms) | 0,22523 | 0,18292 |
| dlogits sin JIT (ms) | 0,22724 | 0,18432 |
| Paso completo con JIT (ms) | 3,16596 | 3,16633 |
| Paso completo sin JIT (ms) | 3,13985 | 3,19407 |

La fase se aceleró un 18,8 % con JIT. La mediana del paso completo se
mantuvo con JIT y aumentó 1,73 % sin JIT. Falta demostrar una mejora global.
En tres procesos por modo con diagnósticos, las 1600 operaciones generales
pasaron a 1202 generales y 199 fusionadas. Se evitan 199 recorridos y 199
temporales de 524288 bytes, 99,5 MiB acumulados. Las solicitudes al asignador
bajaron de 853986521 a 749620573 bytes en la mediana con JIT. El ahorro
acumulado no mide la reducción de memoria pico.

### Reproducción

Se guardaron [muestras y hashes de .76](history/training/0.6.76.json) y
[del primer candidato](history/training/0.6.77-e61b38d.json). El subdirectorio
queda fuera de la selección del guard. Windows GNU, Rust 1.99.1, perfil
release con opt-level 1 y LTO desactivado. Ejecutar desde la raíz con
dos binarios del mismo perfil. Repetir con perf-diagnostics y tres pares.

~~~powershell
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --check-matrices --repeat 6 --output "$env:TEMP/training.json"
~~~

## Gradiente y softmax · 04372b2

El medidor genera una copia temporal con `exp(logits - mx)` y un solo
intervalo para el centrado y la exponencial. Ambos binarios reciben esa
misma copia. El programa original sigue midiendo cada etapa con now().
En ese programa el consumidor no es inmediato y sólo se fusiona el gradiente.

La VM exige dos matrices f32 contiguas de formas [N, V] y [N, 1], una
llamada posicional inmediata y la identidad del builtin del motor. El control
de profundidad, las marcas de paquete, la auditoría y las etiquetas conservan
la ruta general cuando corresponda. El cálculo redondea la resta antes de
exp. En x86-64 V3 se reutilizan los bloques de cuatro de exp cuando el ancho
es múltiplo de cuatro y se supera el umbral SIMD. El resto usa exp en f64
redondeado a f32. Los reemplazos registrados por el host se siguen llamando.

| Mediana por paso (ms) | .76 JIT | .77 JIT | .76 VM | .77 VM |
|---|---:|---:|---:|---:|
| Centrado y exp | 0,46164 | 0,41176 | 0,46608 | 0,41555 |
| Softmax completo | 0,82752 | 0,78173 | 0,83332 | 0,78951 |
| Gradiente dlogits | 0,21390 | 0,17895 | 0,21289 | 0,18159 |
| Paso completo | 3,12932 | 3,07638 | 3,13041 | 3,11057 |

Seis procesos por combinación sin diagnósticos. La mediana del paso bajó
1,69 % con JIT y 0,63 % sin JIT. El alcance de la medición es este entrenamiento
local de 200 pasos. En tres procesos por combinación con diagnósticos, cada
fusión se activó 199 veces. Se evitaron 398 temporales y sus recorridos,
199 MiB acumulados. Las solicitudes al asignador con JIT pasaron de 853747003
a 645019079 bytes. La mediana del pico de memoria privada muestreado sin
diagnósticos pasó de 34521088 a 33904640 bytes.

Los 24 hashes y los pesos finales coincidieron con .76. Se repitió la
comprobación de matrices con etiquetas (cero fusiones) y con la medición
original por fases. Pasaron 395 pruebas del núcleo con tres omitidas, además
de 20 pruebas del medidor y el guard. [Muestras por corrida](history/training/inline-softmax-04372b2.json).

~~~powershell
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --inline-softmax --check-matrices --repeat 6 --output "$env:TEMP/softmax.json"
~~~
