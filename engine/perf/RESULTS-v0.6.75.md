# v0.6.75 · Regiones calientes del JIT (en desarrollo)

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
El control incluye todos los cambios de .75. Falta el guard de la reutilización.

## Registro de la primera entrega y referencias para continuar

Rama `feat/v0675-hot-regions`, motor `c3f88b3`, base .74 `dbcbdc3`
(motor `4d3278e`). Candidato experimental sin etiqueta ni cambio de versión.
Pasaron las 21 pruebas de `synsema-jit --test native -- --test-threads=1`.
No dar por aprobados el CI completo, perf guard ni los binarios PGO de .75.

1. Revisar `gh run list --branch feat/v0675-hot-regions --limit 5` y los trabajos fallidos.
   Descargar y verificar el artefacto Windows de release.yml. La referencia PGO .74
   es el run 49935948394 y la de .73 es 49915219342. Hay copias en
   `%TEMP%/syn-pgo-74/<run>/synsema-windows-x86_64.exe`. Los datos locales
   `specs/pgo-*74.json` corresponden a .73 frente a .74. No mezclar perfiles.
2. Repetir BPE alternando PGO de .74 y .75, con VM y JIT, con y sin etiquetas.
   Comprobar fusiones completas, memoria privada, RSS, costo de compilar y bytes
   de código. Repetir append_task. Revisar stdout bajo dominios de paquetes.
3. Aislar la fusión. El piloto de 10000 caracteres y vocabulario 320 pasó de
   30025 entradas a 876 al eliminar la fase de fusión en una copia temporal.
   Es una pista, cambia el trabajo de las rondas siguientes. Medir por sitio
   el costo de LoopHost::exec, vm_exec_one y la materialización de argumentos.
   La tarea fusionar contiene MakeList. Distinguir rechazos estáticos de las
   salidas reales (loop_deopt). Revisar la rentabilidad de regiones con llamadas
   externas antes de ampliar cobertura. Mantener la carga original como control.
4. Revisar vm.rs (floor_div_hint), vm_native.rs (LoopState y vm_loop_hot),
   lower.rs (procedencia y AppendPush), abi.rs y lib.rs (contrato del temporal).
   Probar cambio de raíz durante la llamada, fallos y reanudación sin repetir
   efectos, alternancia de bucles cortos y largos y alias. Mantener la ruta
   genérica. Sin excepciones al guard ni cambios específicos para BPE.
5. Sólo al cerrar, actualizar DEV_VERSION, CHANGELOG y plan. El plan local está
   en specs/plan-de-versiones.md y el diseño en specs/rendimiento-librerias.md.
   Siguen .76 IR tipada, .77 fusión de expresiones, .78 vida útil de buffers,
   .79 paralelismo adaptativo y .80 validación integral. MySQL y auditoría de
   dependencias al final. Evitar nuevas funciones si basta una task o librería.

Recursos locales opcionales en %TEMP% (pueden desaparecer). syn0674-normal.exe
y engine/target/release/synsema.exe son el par GNU normal. syn0675-diag-before.exe,
syn0675-first.exe y syn0675-second.exe son base, primera corrección y reentrada
progresiva con perf-diagnostics. specs/bpe75diag.json y specs/bpe75after.json
son base y primera corrección instrumentadas. Compilar sólo cuando haga falta,
sin duplicar target. Filtrar las salidas y dejar logs en %TEMP%.
