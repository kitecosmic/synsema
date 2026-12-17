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

## Retomar el 17/12 cerca de las 02:00 de Argentina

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
