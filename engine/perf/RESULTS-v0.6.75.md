# v0.6.75 · Regiones calientes del JIT

## Cierre de desarrollo · 2c0a038

El [perf guard final](https://github.com/kitecosmic/synsema/actions/runs/50045722477)
pasó las 123 mediciones sin excepciones. En local pasaron las 22 pruebas
nativas, incluidas las de alias, reentrada, errores y rangos agotados.

Windows GNU, optimización 1 sin LTO ni diagnósticos. Medianas por fase de
tres pares alternados frente a .74. Las seis secuencias de fusiones coincidieron.

| BPE, 100000 caracteres y 512 tokens | .74 | .75 |
|---|---:|---:|
| Entrenamiento (s) | 4,1193 | 3,8918 |
| Conteo (s) | 2,4970 | 2,2971 |
| Selección (s) | 0,2120 | 0,1763 |
| Fusión (s) | 1,3877 | 1,3944 |
| Pico privado muestreado (MiB) | 48,24 | 52,23 |

En el caso de append con una tarea, la mediana de 4000 elementos pasó de
216,53 a 3,69 ms y la de 8000 de 910,83 a 5,10 ms. Son resultados locales
de esta carga específica. La comparación PGO posterior en este documento
corresponde a un candidato anterior.

En una prueba intermedia con cinco entrenamientos por proceso, las diez
secuencias de fusiones coincidieron. Los máximos privados aproximados de .75
por vuelta fueron 43,01, 53,35, 46,46, 42,52 y 43,71 MiB, estimados por
muestreo cada 20 ms. El pico no creció de forma sostenida en esta prueba.
Se conserva como costo a revisar. Los resultados siguientes son el historial
de experimentos que condujeron al cierre.

## Propiedad de los temporales

Una llamada a la VM al evaluar el segundo argumento de `append` puede materializar
el primero en un registro. El JIT conservaba esa referencia al pedir exclusividad
para escribir y copiaba el prefijo acumulado. Ahora usa la procedencia calculada por
el compilador para consumir sólo el temporal propio tras comprobar la identidad de
la lista. El elemento ya tiene dueño. Si contiene la lista anterior, la copia sigue
siendo necesaria. Si falla una guarda, los argumentos siguen disponibles para la VM.

Ejecutar `synsema run engine/perf/fixtures/append_task.syn` desde la raíz. Para la
serie pequeña cambiar 8000 y 7999 por 4000 y 3999. Verificar longitud y último valor.
Medianas de tres corridas alternadas en Windows GNU, release local con optimización
1, sin LTO ni instrumentación. Tiempos internos en ms, incluida la compilación JIT.

| Elementos | .74 | Candidato |
|---:|---:|---:|
| 4000 | 208,47 | 3,71 |
| 8000 | 908,70 | 5,20 |

## BPE

Una división con espacio después de `//` delegaba la expresión al intérprete para
poder sugerir la sintaxis de comentarios si faltaba el identificador. Esto afectaba
al frame entero. Se evita sólo si el resolver garantiza la definición del divisor.
La política de reentrada espacia los intentos tras salidas previstas de poco trabajo
y vuelve a la frecuencia normal tras una ejecución larga. Reutiliza el código.

`python engine/perf/libraries.py --bin RUTA --case bpe --bpe-phases --chars 100000 --vocab 512 --repeat 3`.
Comparación local alternada con el mismo generador y el mismo perfil anterior.
Las seis secuencias de fusiones coincidieron. Medianas independientes por fase.

| Métrica | .74 | Candidato |
|---|---:|---:|
| Entrenamiento (s) | 4,1424 | 4,0803 |
| Conteo (s) | 2,5068 | 2,4088 |
| Selección (s) | 0,2110 | 0,1785 |
| Fusión (s) | 1,3999 | 1,4688 |
| Pico privado muestreado (MiB) | 48,26 | 52,24 |

Con diagnósticos, la primera implementación registró 750269 entradas a bucles
nativos durante el entrenamiento. Al espaciar reentradas quedaron 3027, sin salidas
inesperadas. La compilación de bucles y tareas pasó de unos 7 ms en .74 a 24 ms.
Los diagnósticos agregan trabajo por llamada. Se miden aparte.

La diferencia total de 1,5 % no demuestra una aceleración estable de BPE. Queda
aislar el costo de las llamadas a la VM en fusión y el aumento de memoria privada,
medir el código generado y validar el guard antes de cerrar la versión.

## Revisión del 17/12

El [primer CI](https://github.com/kitecosmic/synsema/actions/runs/49962336240)
detectó tres regresiones de instrucciones respecto del ancla. La espera progresiva
aplicada a todos los bucles postergaba la siguiente entrada aunque un nuevo iterador
tuviera trabajo suficiente. En `a608248` se limitó a los bucles sin ventana de
iteración. El [perf guard](https://github.com/kitecosmic/synsema/actions/runs/50033763995)
pasó sin tocar el ancla ni las excepciones.

| Caso del primer guard | Exceso frente al ancla | Con a608248 |
|---|---:|---|
| j_task_enter | 49,400 % | Dentro del límite |
| s_matrix_list | 81,305 % | Dentro del límite |
| s_nbody_chico | 25,485 % | Dentro del límite |

Windows PGO, runs 49935948394 (.74) y 49962276279 (candidato anterior al
ajuste de each), tres pares alternados, corpus de 100000 caracteres y 512 tokens.
Medianas de entrenamiento 2,890 y 2,918 s. Fusión 1,140 y 1,202 s. Memoria
privada muestreada 48,00 y 51,97 MiB. Sin JIT, una pasada dio 41,45 y 41,43
MiB. Con etiquetas, una pasada por versión concurrente con la compilación local
dio 41,0 y 45,5 s. Repetir en reposo antes de comparar versiones. El costo
absoluto con etiquetas merece una investigación en la VM.

En el perfil GNU sin diagnósticos, tres pares alternados con a608248 dieron
5,023 s en .74 y 4,766 s en .75. La fusión quedó en 1,699 y 1,693 s y la memoria
en 48,21 y 52,23 MiB. Las fusiones coincidieron. Con diagnósticos se midieron
749546 entradas y cero salidas inesperadas. Las ocho unidades generaron 45867
bytes incluyendo los adaptadores de entrada. El contador suma tamaños de código
finalizado. No mide páginas reservadas ni memoria temporal del compilador.
El aumento de memoria privada requiere atribución adicional.

### Rangos agotados

Antes de compilar o entrar a un bucle de rango, se comprueba si su siguiente
entero existe y está dentro del límite. La VM conserva el manejo del fin del
iterador. En dos pares instrumentados la cuenta pasó de 749546 a 637395
entradas. Se evitaron 112151 cruces sin trabajo, con cero salidas inesperadas,
las mismas fusiones y 45867 bytes de código. Las medianas fueron 5,300 y 5,241 s.
No hay evidencia suficiente para afirmar una mejora estable en tiempo.
Pasaron las 22 pruebas nativas. Repetir el guard y medir el candidato final sin
instrumentación. La auditoría sigue separada del trabajo de motor.

### Memoria en Windows y estado del CI

El [guard de a151e28](https://github.com/kitecosmic/synsema/actions/runs/50036390275)
pasó. Se canceló la release de prueba de ese commit para evitar solapar trabajos.
No hay medición PGO de ese cambio.

Sondeo local de BPE con VirtualQueryEx, agrupando MEM_COMMIT de tipo MEM_PRIVATE
por AllocationBase al observar un nuevo máximo de memoria privada del proceso.
En .74 y a608248, respectivamente, el bloque mayor sumó 47296 y 51392 KiB.
La diferencia de 4096 KiB se repitió con MIMALLOC_EAGER_COMMIT=0. Las regiones
ejecutables fuera de las imágenes sumaron 12 y 56 KiB. Esto ubica el aumento
en un bloque privado grande. No determina cuántos bytes siguen vivos ni qué
asignación lo hace crecer. Para aislarlo, medir bytes vivos y máximo por fase
con el asignador de diagnóstico antes de tocar la política de memoria.
La sonda opcional MIMALLOC_SHOW_STATS=1 terminó con 0xC0000005 en ambos
binarios locales. Las ejecuciones sin esa opción finalizaron con código cero.

### Solicitudes al asignador y memoria viva

La CLI con perf-diagnostics registra live_bytes al emitir el informe y
peak_live_bytes desde el inicio. Miden tamaños solicitados al asignador global
de Rust. Una reasignación exitosa reemplaza el tamaño anterior. Quedan fuera
las reservas internas del asignador y las asignaciones directas del sistema.

En BPE (100000 caracteres, 512 tokens), el contexto de cada entrada nativa
reutiliza la capacidad para los argumentos de llamadas externas y los libera
al volver. La primera salida nativa usa espacio en el propio búfer y éste
crece si hay frames anidados. El orden de las fusiones coincidió.

| Métrica instrumentada | a151e28 con contadores | Con reutilización |
|---|---:|---:|
| Solicitudes, incluidas reasignaciones | 7607237 | 6108321 |
| MiB solicitados acumulados | 1203,467 | 1076,125 |
| MiB vivos máximos | 4,071 | 4,071 |
| MiB vivos al informar | 0,459 | 0,459 |

En el mismo binario instrumentado sin JIT, el máximo vivo fue 3,004 MiB.
La diferencia no permite imputar los 4 MiB privados íntegros a objetos vivos.
Revisar la memoria temporal del compilador y la retención del asignador por
fase. Evitar inferir una fuga o una reducción del pico a partir del tráfico.
Pasaron las 22 pruebas nativas y las 10 de test_libraries.py.

Control sin instrumentar (GNU local, tres pares alternados, medianas). Frente
a .74, el candidato completo pasó de 4,140 a 3,908 s en entrenamiento, de
2,505 a 2,335 s en conteo y de 1,395 a 1,388 s en fusión. Las seis secuencias
de fusiones coincidieron. El pico privado pasó de 48,24 a 52,26 MiB.
El control incluye todos los cambios de .75. El control final del guard figura arriba.

## Comparación entre versiones de desarrollo

Los artefactos de CI de .69 a .75 están resumidos en history/ con el run,
commit, entorno y total de instrucciones por fila. La última medición es el
[guard de 2c0a038](https://github.com/kitecosmic/synsema/actions/runs/50045722477). Cada transición comprende
123 mediciones con la misma imagen, Rust y Valgrind. Este corpus no cubre
todas las operaciones de las bibliotecas.

| Salto | Reducciones mayores al 0,3 % | Aumentos mayores al 0,3 % |
|---|---:|---:|
| .69 a .70 | 0 | 0 |
| .70 a .71 | 0 | 0 |
| .71 a .72 | 0 | 0 |
| .72 a .73 | 13 | 0 |
| .73 a .74 | 52 | 3 |
| .74 a .75 | 4 | 0 |

Las 123 filas finales respetan el presupuesto fijo sin excepciones. Frente
a .74, 119 quedaron dentro de ±0,3 %. El mayor aumento fue a_name64 con JIT
(+0,126 %). Las cuatro reducciones que superan el umbral son JIT.

| Programa | Cambio de instrucciones desde .74 |
|---|---:|
| s_spectral | −42,595 % |
| s_nbody_chico | −30,926 % |
| j_fusionar_many | −0,612 % |
| j_task_enter | −0,320 % |

También se comprobó el mejor registro anterior de cada fila. Sólo tres están
más de 0,3 % por encima de ese mínimo. Las tres ya se revisaron en .74.
El perfil atribuye parte del aumento a synsema_jit_get. Se conserva el
diseño de listas compactas por sus resultados de memoria. No se ha aislado
una relación causal exclusiva con la representación de listas.

| JIT | .74 frente a .73 | .75 frente a .73 | .75 frente a .69 |
|---|---:|---:|---:|
| j_map_get | +1,407 % | +1,309 % | −10,270 % |
| j_map_key_int | +0,804 % | +0,724 % | −27,905 % |
| s_words | +0,340 % | +0,331 % | −5,885 % |

j_fusionar_many subió de 205308012 a 207319116 instrucciones en a151e28.
El código prestado pagaba el costo de pasar la ubicación de un temporal.
El [primer intento](https://github.com/kitecosmic/synsema/actions/runs/50042403249)
separó las rutas pero generó una llamada adicional. El [segundo](https://github.com/kitecosmic/synsema/actions/runs/50044174686)
declaró el adaptador de temporales sólo en las unidades que lo necesitan.
Quedaba una llamada por inserción a append_push. Integrar la función en
los adaptadores recuperó el costo. La decisión de consumir el temporal
sigue sujeta a la procedencia del registro y a comprobar la identidad de la lista.

El CI sigue bloqueando por el ancla fija. El resumen adicional muestra
aumentos sobre el mismo porcentaje frente al último registro y señala cambios
de entorno. El campo previous.delta_pct de perf.json conserva también las
mejoras y los cambios pequeños. Al cerrar cada versión, tras validar el
artefacto del commit correspondiente, ejecutar desde la raíz:

```text
python engine/perf/guard.py --record-version X.Y.Z RUN_ID ruta/perf.json
```

Incluir el JSON nuevo en el historial de Git. El comando rechaza totales
incompletos y evita sobrescribir versiones ya registradas. No requiere una
release ni cambia baseline.json o approved.json.

## Inicio de .76 en una sesión nueva

Partir de la punta de feat/v0675-hot-regions, que incluye el historial de .69
a .75. Las ramas de desarrollo aún no se integraron en main. Revisar el estado
final del CI 50045722477 (test y macos-desktop seguían en curso al cierre).
El guard pasó y audit falló. No repetir .75 salvo un fallo nuevo del motor.

Objetivo .76: usar la representación intermedia existente para demostrar una
optimización adicional sobre una biblioteca real. Elegir una operación medida,
seguir su tipo desde vm_native.rs y native_tier.rs hasta lower.rs, comprobar
guardas y salida a VM y comparar resultados, tiempo, build_ns y code_bytes.
Conservar la semántica de alias y etiquetas. Revisar primero la VM si las
etiquetas bloquean la ruta. Evitar nuevas primitivas de lenguaje innecesarias.

El guard usa el último registro numérico de history/ para el informe relativo.
Mantener 0.6.75.json hasta validar .76. El ancla fija continúa como límite.
Al cerrar .76 registrar su perf.json como se indica arriba. Los specs locales
son specs/plan-de-versiones.md y specs/rendimiento-librerias.md. En .77 sigue
fusión de expresiones, en .78 buffers y los 4 MiB privados adicionales de BPE,
en .79 paralelismo adaptativo y en .80 validación integral.

Filtrar salidas, evitar compilaciones innecesarias, CI al final y agrupar
releases de prueba cada dos o tres versiones salvo necesidad concreta de PGO.
Evitar solapar CI y release.

## Pendientes posteriores

Repetir el perfil con etiquetas en reposo y atribuir la memoria del asignador
por fase. Conservar el seguimiento de los tres costos de .74. La auditoría y
MySQL se revisarán al final del trabajo del motor. Las versiones .76 a .80
siguen el plan local de specs/plan-de-versiones.md.
