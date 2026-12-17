# Rendimiento de librerías

Herramientas internas, sin cambios en la sintaxis ni en la salida del CLI normal.
Ejecutar desde la raíz con Python 3.12, regex y psutil. La prueba rápida no necesita Cargo.

En entrenamiento, `--inline-softmax` mide `exp(logits - mx)` dentro de un
solo intervalo `center_exp` en ambos binarios. Se genera una copia temporal.
Sin la opción se conservan los dos intervalos originales `centrar` y `exp`.
Usar `--check-matrices` para comparar los 24 hashes antes de medir tiempos.

```powershell
python -m unittest discover -s engine/perf
$base = (Get-Command synsema).Source
python engine/perf/libraries.py --bin $base --chars 1500 --vocab 265 --repeat 1 --output "$env:TEMP/smoke.json"
python engine/perf/libraries.py --bin $base --output "$env:TEMP/base.json"
```

La última orden hace cinco corridas en procesos nuevos, alternando el orden JIT y VM.
Usar `--candidate ruta/al/binario` para intercalar dos ejecutables con idénticas opciones de compilación.
El JSON conserva cada muestra, la mediana y la desviación absoluta mediana (MAD).
No ejecutar compilaciones ni otras cargas simultáneas durante una comparación.
Los resultados del proceso completo incluyen arranque y salida. Los tiempos internos usan now().

## Qué se compara

- **BPE** usa los primeros 100 000 caracteres del changelog fijado en el commit de v0.6.69.
  En un clon superficial sin ese objeto, pasar `--corpus archivo`. Se normaliza CRLF y se registra el hash.
  Ejecuta la librería en una carpeta temporal y contrasta el orden de todas las fusiones con Python.
  `--case bpe --bpe-phases` agrega relojes en una copia temporal para separar preparación, conteo,
  selección y fusión. Comparar la suma de conteo y selección con count_and_select en Python.
  Las mediciones internas excluyen serialización. El comparador histórico bpe_compare.py mide el proceso completo.
- **Entrenamiento** usa vocabulario 512, N 256, D 16, semilla 11 y 200 pasos con relojes por sección.
  Por defecto genera 6443 ids deterministas. Para reproducir el caso del informe pasar
  `--case training --training-corpus ruta/al/corpus.txt` con el corpus de 13 077 bytes.
  La preparación del tokenizador queda fuera de step_ms y dentro de process_s y los contadores del proceso.
  Las sumas finales de ambas matrices deben coincidir en todas las configuraciones.
  Es una comprobación de regresión parcial. No demuestra igualdad elemento a elemento.
- **Memoria** se observa desde el padre con psutil en intervalos aproximados de 5 ms.
  peak_rss_bytes usa el máximo de trabajo reportado por Windows o RSS muestreado en otros sistemas.
  sampled_private_bytes es el máximo muestreado de memoria privada donde está disponible.
  Una muestra ausente queda en null. Los procesos muy breves pueden escapar al muestreo.

## Diagnóstico opcional

Compilar solo si se necesitan contadores internos. Desde la raíz del repositorio:

```powershell
cargo build --manifest-path engine/Cargo.toml --locked --release -p synsema-cli --features perf-diagnostics
$env:SYNSEMA_PERF_BIN = (Resolve-Path engine/target/release/synsema.exe).Path
python -m unittest discover -s engine/perf
python engine/perf/libraries.py --bin $env:SYNSEMA_PERF_BIN --repeat 1 --bpe-phases --output "$env:TEMP/diag.json"
```

Esta variante instrumenta el asignador global y escribe una línea JSON con prefijo SYNSEMA_PERF
en stderr al salir normalmente de main. No distribuirla como binario de producción. Las mediciones
de velocidad se toman con un binario sin la feature. El runner acepta ambos y deja diagnostics
en null si la línea falta. No se guardan corpus, claves ni valores de usuario en el informe.

| Campo | Interpretación |
| --- | --- |
| requests, requested_bytes, reallocs | Solicitudes exitosas del asignador Rust hasta el reporte. Cada realloc suma el tamaño nuevo completo. No miden memoria viva ni asignaciones externas. |
| task_attempts, loop_attempts, rejected, backend_rejected | Intentos de construir unidades y fallos. Los rechazos del backend son un subconjunto de los rechazos totales. |
| build_ns | Suma del tiempo de construcción y compilación, incluidos intentos fallidos. No es tiempo exclusivo de Cranelift. |
| units, entries, deopts | Unidades compiladas, entradas nativas y salidas por desoptimización según los contadores del motor. |
| osr, foreign, osr_guard_misses | Entradas nativas a mitad de bucle, subconjunto con llamadas externas y guardas de entrada fallidas. |
| sites.task_reject.* | Instrucción que interrumpió la traducción de una task. Hay rechazos previos a la traducción. |
| sites.loop_exit_site.* | Sitios de posible salida detectados al traducir bucles. No cuentan ejecuciones de la salida. |

Las claves sites.backend indican etapas de rechazo. plan.no_backedge indica que el bucle
no logra completar una vuelta en nativo. plan.inner_dead identifica un bucle interior
que no puede completar una vuelta. plan.kinds indica un fallo de inferencia.
Son detalles del contador plan y no se suman al total de rechazos. No todas las rutas
de rechazo tienen detalle.

Los totales son del proceso. No inferir de las entradas un porcentaje de tiempo en código nativo.
El bloque regions separa tiempo de pared por hilo en ámbitos anidados. Cada ámbito
descuenta el tiempo de los hijos instrumentados. VM incluye las operaciones sin reloj propio.
TREE mide bloques del intérprete, BUILTIN el despacho y HOST la devolución de control desde
un bucle al intérprete. NATIVE_TASK y NATIVE_LOOP miden entradas al código generado.
COMPILE incluye la preparación de unidades. MATMUL, MAP, ARRAY_OP, REDUCE y WIDEN miden
rutas de cálculo concretas. Los relojes introducen sobrecosto. La suma no equivale al tiempo
del proceso si hay varios hilos, trabajo sin instrumentar o inicialización. No hay trazas por usuario.

copies.materialized_bytes cuenta los bytes de salida de las conversiones f32 a f64 de
NdArray::numbers_f64. source_bytes cuenta bytes de entrada. reduction_vector_bytes cuenta
los elementos copiados a vectores f64 por stats::reduce_array, incluso con entrada f64.
reduction_vectors cuenta vectores lógicos con datos. Estos contadores cubren dos rutas,
no todas las copias del programa. El barrido de arrays verifica los resultados y mide
asignación de ceros, suma, reducción f32 y f64, y un control de asignación de referencias.

## Comparar exp en v0.6.72

Usar ejecutables normales con las mismas opciones. La comparación alterna el orden,
valida los hashes de todos los resultados serializados y repite la comprobación sin JIT
y con etiquetas. El núcleo tiene además una prueba exhaustiva opcional en x86-64 con
las instrucciones que requiere pulp V3. Solo ejecutarla en hardware compatible.

```powershell
python engine/perf/exp_compare.py --base "$env:TEMP/syn0671-normal.exe" --candidate engine/target/release/synsema.exe --output "$env:TEMP/exp.json"
cargo test --manifest-path engine/Cargo.toml --release -p synsema-core --lib exp_f32::tests -- --include-ignored
```

El intervalo [-80, 80] mantiene exp(x) normal en f32. El test largo contrasta con la
exp escalar f64 todos los patrones f32 en ese intervalo con magnitud de al menos 2^-26.
Por debajo de ese umbral exp(x) redondea a 1 en f32. El resto del dominio usa la ruta
escalar. Para evaluar el efecto en el entrenamiento repetir la orden de libraries.py de
la sección siguiente con la base de v0.6.71.

## Comparar las reducciones de v0.6.71

Guardar una copia del binario normal de v0.6.70 antes de cambiar de rama. Compilar ambos
perfiles de la candidata con las mismas opciones de optimización que la referencia.

```powershell
python engine/perf/reductions.py --base "$env:TEMP/syn0670-normal.exe" --candidate engine/target/release/synsema.exe --diagnostic "$env:TEMP/syn0671-diag.exe" --output "$env:TEMP/reductions.json"
python engine/perf/libraries.py --bin "$env:TEMP/syn0670-normal.exe" --candidate engine/target/release/synsema.exe --case training --check-matrices --output "$env:TEMP/training.json"
```

La primera orden valida los resultados impresos contra la VM de referencia, los errores y
los valores de cada fila de un array aleatorio de 256 × 512. Alterna el orden de los
binarios normales y verifica aparte que la variante de diagnóstico ya no observe copias
en las dos rutas instrumentadas. La segunda compara el paso completo y los 24 hashes.
En esta rama la campaña exige cero copias en el caso sintético. Para reproducir los
contadores históricos de v0.6.70 usar el código de esa versión.

## Campaña reproducible

Se necesitan Node.js, el ejecutable de referencia v0.6.69 y dos builds con el mismo perfil.
Guardar el diagnóstico antes de compilar el normal. Si ya existen, ejecutar solo las pruebas
y la campaña. El ejemplo usa un perfil de validación reducido para ahorrar disco y tiempo.
Para publicar velocidades usar el perfil de producción y documentar el hardware y los hilos.

```powershell
$env:CARGO_PROFILE_RELEASE_LTO = "false"
$env:CARGO_PROFILE_RELEASE_OPT_LEVEL = "1"
$env:CARGO_INCREMENTAL = "0"
cargo build --manifest-path engine/Cargo.toml --release --locked -p synsema-cli --features perf-diagnostics -j 4
$env:SYNSEMA_PERF_BIN = "$env:TEMP/syn0670-diag.exe"
Copy-Item engine/target/release/synsema.exe $env:SYNSEMA_PERF_BIN
cargo build --manifest-path engine/Cargo.toml --release --locked -p synsema-cli -j 4
python -m unittest discover -s engine/perf
python engine/perf/campaign.py --normal engine/target/release/synsema.exe --diagnostic $env:SYNSEMA_PERF_BIN --reference (Get-Command synsema).Source --out "$env:TEMP/syn0670-results"
```

Con --training-corpus se puede usar el corpus original en la serie de referencia.
La campaña compara el costo de instrumentar sobre ids sintéticos y BPE de 10 000 caracteres,
vocabulario 320. Para la serie de referencia usa 100 000 caracteres y vocabulario 512.
--node verifica todas las fusiones. --check-matrices compara hashes SHA-256 de la serialización
JSON de logits, probabilidades, dlogits, dW, dX, dE, W y E en los pasos 1, 100 y 200.
Se ejecuta fuera de las muestras de velocidad. Es una prueba diferencial entre modos y builds,
sin oráculo matemático independiente. --package crea y verifica un paquete fijado por hash
en una caché temporal sin descargarlo. --labels activa el modo de etiquetas con datos públicos.

service_load.py inicia un proceso nuevo con bind explícito a 127.0.0.1 en un puerto efímero.
Comprueba el rechazo sin token y el contenido de cada respuesta autorizada. Ejecuta tres etapas
de 30 s con 1, 4 y 8 clientes, seguidas de 15 s de reposo. Registra latencias de solicitudes
exitosas, errores, CPU acumulada y memoria. Es una prueba de carga cerrada desde la misma máquina.
El cliente Python puede limitar el caudal. No extrapolar la pendiente de memoria a una fuga.
La campaña sale con error ante discrepancias de resultados, errores HTTP o contadores incoherentes.

## Memoria privada y ráfagas

En Windows, comparar con el mismo número de trabajadores. Cada ráfaga usa
1, 4 y 8 clientes en secuencia sobre el mismo servidor. El JSON guarda el
reposo entre ráfagas en `between` y el último en `idle`. Sin `--workers` se
hereda la configuración del host.

```powershell
python engine/perf/service_load.py --bin $candidate --workers 8 --bursts 2 --seconds 5 --idle 20 --output "$env:TEMP/service.json"
```

Con `perf-diagnostics`, `requests` incluye las reasignaciones exitosas.
En una muestra sin escrituras concurrentes, `requested_bytes` menos
`realloc_old_bytes` y `dealloc_bytes` da `live_bytes`. Los contadores
describen tamaños pedidos por Rust, sin redondeos ni las páginas que el
asignador conserva. No interpretar la memoria privada comprometida como
RSS ni sumar los picos de distintas muestras.
