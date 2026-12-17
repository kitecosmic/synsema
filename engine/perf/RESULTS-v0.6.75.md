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
