# v0.6.77 · Fusión de expresiones en desarrollo

## Base comprobada · 17/12/2026

El [guard de .76](https://github.com/kitecosmic/synsema/actions/runs/50095943148)
midió el motor b28e6f1. Sus [123 totales](history/0.6.76.json) reproducen
exactamente el artefacto. El [CI de confirmación](https://github.com/kitecosmic/synsema/actions/runs/50102451419)
eligió .76 para la comparación relativa de las 123 filas. El máximo cambio
absoluto entre ambos runs fue 0,091 % redondeado hacia arriba. El límite
acumulado sigue en baseline.json. No registrar .77 hasta validar su guard.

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

### Pendientes

Medir softmax en una expresión de biblioteca sin llamadas intermedias al
reloj. El fixture actual mide cada etapa con now() y obliga a materializar
los resultados entre mediciones. Conservar esos controles, el orden de los
errores, la cancelación, los alias y el contrato numérico de exp. Ejecutar
el guard completo al final de .77.
