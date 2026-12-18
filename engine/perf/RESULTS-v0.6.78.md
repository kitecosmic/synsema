# v0.6.78 · Vida útil de buffers

## Cierre en desarrollo · f0422a6

[CI 50162337882](https://github.com/kitecosmic/synsema/actions/runs/50162337882)
terminó con 11 trabajos correctos y un fallo en la auditoría de dependencias.
Pasaron las pruebas generales, macOS, Windows, WASM y el guard. La auditoría
y la revisión de MySQL quedan para el cierre conjunto.

Se recalcularon las diferencias de las 123 filas contra ambas referencias.
Frente al ancla, 113 reducciones mayores del 0,3 % y ningún aumento por
encima de ese margen. Máximo aumento 0,135555 % en s_text_join|ref.
previous.version fue 0.6.77 y previous.environment_changes fue una lista
vacía. Coincidieron los 123 valores de previous.delta_pct. Ningún cambio
superó ±0,3 % frente a .77. Máximo aumento 0,056722 % en j_while_and|ref.
El guard no mide la política específica de Windows. Los controles de
Windows están documentados más abajo.

Después de validar CI se ejecutó desde la raíz
`python engine/perf/guard.py --record-version 0.6.78 50162337882 ruta/perf.json`.
El [registro](history/0.6.78.json) reproduce exactamente los 123 totales
del artefacto. Se conservaron los presupuestos, el ancla y las excepciones.
El cierre solo agrega documentación, historial y normalización de finales
de línea. Sigue .79, paralelismo adaptativo.

## Punto de partida

Rama desde ab9c12a. La [release de prueba](https://github.com/kitecosmic/synsema/actions/runs/50120859656)
terminó correctamente para esa revisión. No se generó otra. Este estudio
compara builds locales equivalentes, sin extrapolar tiempos a PGO.
El guard eligió 0.6.77 entre los nueve registros de .69 a .77. Al alimentar
sus propios 123 totales al comparador hubo 123 pares y cero diferencias.

## Atribución y decisión

En dos procesos cortos, el barrido de regiones de Windows con VirtualQueryEx
(MEM_COMMIT, MEM_PRIVATE y PAGE_READWRITE) encontró, entre otras, regiones
de 31,6875 y 4 MiB en ambas versiones con JIT y otra de 10,5 MiB en .74 y
14,5 MiB en .77. Las muestras privadas sumaban 48,21 y 52,26 MiB.
En VM apareció una región de 8 MiB junto a la de 31,6875 MiB.
El mapa explica la diferencia de compromiso en esa reproducción. No identifica
por sí solo qué objeto la provocó. El tamaño de las regiones cambia entre
procesos. Las cifras de la tabla posterior corresponden a otras ejecuciones.

Se probó primero el mismo binario .77 con opciones del host. Cada celda es
memoria privada en MiB tras una secuencia de 1, 4 y 8 clientes durante 3 s
cada uno y 5 s de reposo. Una corrida por configuración.

| Trabajadores | Predeterminado | MIMALLOC_PURGE_DELAY=100 | MIMALLOC_PAGE_COMMIT_ON_DEMAND=1 |
|---:|---:|---:|---:|
|2|71,9|61,6|33,4|
|8|189,9|183,2|60,4|

En mimalloc v3 de libmimalloc-sys 0.1.49, el valor inicial 0 compromete
toda la página al adquirirla. Con 1 se compromete por partes al extenderla.
Las páginas pequeñas siguen comprometiéndose completas. Una página que
sigue en uso puede tener capacidad libre aunque no haya bloques que purgar.
Esto permite que el coste crezca con los trabajadores sin que haya una
fuga demostrada. El compromiso es una garantía de respaldo de Windows,
no una medida de memoria física ocupada.

El CLI de Windows aplica mi_option_set_default al entrar en main. Las
asignaciones anteriores pueden conservar el comportamiento inicial. El
adaptador C usa el encabezado del asignador enlazado para evitar depender
de un número de opción. Se respeta la configuración explícita del host.
Para volver a la política anterior, iniciar el proceso con
MIMALLOC_PAGE_COMMIT_ON_DEMAND=0. Se mantienen el asignador, el plazo
de purga, la cantidad de trabajadores y los límites del motor.

En arrays.rs, slice del primer eje, extracción de fila y transposición
materializan con to_owned. Una vista pequeña de esas rutas no prolonga
la vida del respaldo original. El broadcast de la operación se consume
localmente. Se dejaron intactas las fusiones y la comprobación de
propiedad de temporales. No se añadió un pool ni se cambió la capacidad
visible de los buffers. Tampoco se modificó el código de generación JIT.

## Reproducción

Desde la raíz, en PowerShell. Guardar cada binario antes del siguiente build.
La base normal es syn77softnormal.exe y la de diagnóstico syn77c.exe.
Se reutilizaron las copias locales de .77. Para reproducir .78 usar e36be97.

```powershell
$env:CARGO_PROFILE_RELEASE_LTO="false"
$env:CARGO_PROFILE_RELEASE_OPT_LEVEL="1"
$env:CARGO_INCREMENTAL="0"
cargo build --manifest-path engine/Cargo.toml --release --locked -p synsema-cli -j 4
cargo build --manifest-path engine/Cargo.toml --release --locked -p synsema-cli --features perf-diagnostics -j 4
$t=$env:TEMP
$base="$t/syn77softnormal.exe"
$candidate="$t/syn78.exe"
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --check-matrices --repeat 4 --output "$t/train78.json"
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --inline-softmax --check-matrices --repeat 4 --output "$t/soft78.json"
python engine/perf/libraries.py --bin $base --candidate $candidate --case bpe --bpe-phases --chars 100000 --vocab 512 --repeat 3 --output "$t/bpe78.json"
python engine/perf/libraries.py --bin $base --candidate $candidate --case bpe --bpe-phases --labels --repeat 1 --output "$t/label78.json"
foreach ($w in 2,8,16) {
    foreach ($bin in $base,$candidate) {
        python engine/perf/service_load.py --bin $bin --workers $w --bursts 2 --seconds 5 --idle 20 --output "$bin-$w.json"
    }
}
```

Para diagnósticos repetir las dos variantes de entrenamiento y BPE sin
etiquetas con los binarios instrumentados y --repeat 1. Excluir esos tiempos.
La compilación normal inicial usó --offline y actualizó solo las dos
dependencias directas del CLI en Cargo.lock, ya presentes en el grafo.

## Procesos cortos

Medianas normales. Tiempo por paso en ms para entrenamiento, segundos para
BPE. Memoria privada máxima muestreada y pico de RSS en MiB. En cada celda
se muestran .77 y .78 en ese orden. El muestreo consulta el proceso cada
5 ms aproximadamente y puede perder picos breves. El hub y su control
vivían en procesos independientes y recibían una consulta cada 5 s.

| Variante | n por binario | Tiempo | Privada | RSS |
|---|---:|---:|---:|---:|
| Entrenamiento JIT |4|3,110 / 3,101|32,32 / 19,49|23,20 / 34,20|
| Entrenamiento VM |4|3,118 / 3,085|32,96 / 20,14|23,36 / 34,62|
| Softmax inline JIT |4|2,986 / 2,986|32,33 / 18,75|22,69 / 33,65|
| Softmax inline VM |4|2,988 / 2,992|32,95 / 19,43|22,94 / 34,07|
| BPE JIT |3|3,947 / 4,041|38,50 / 14,06|25,76 / 36,14|
| BPE VM |3|4,231 / 4,186|41,72 / 13,15|21,70 / 33,23|
| BPE etiquetas JIT |1|46,773 / 46,438|37,75 / 12,57|21,09 / 32,61|
| BPE etiquetas VM |1|46,738 / 46,477|37,72 / 12,53|21,10 / 32,60|

Se investigaron los dos resultados adversos con .78 y el ajuste del host
en 0 y 1, por proceso. En seis repeticiones alternadas sin instrumentar,
BPE JIT dio 3,913 y 3,946 s (+0,84 %). Las medianas de conteo fueron
2,325 y 2,339 s, las de fusión 1,384 y 1,395 s. Los intervalos de las
muestras se solapan y cinco de los seis pares favorecen a 0. En VM dio
4,205 y 4,197 s. Se acepta el posible coste JIT por la reducción de privada
de 38,54 a 14,07 MiB. En esas seis corridas el RSS JIT fue 22,55 MiB en
ambas configuraciones y en VM 18,43 MiB en ambas.

En una pasada adicional se clasificaron las páginas residentes con
QueryWorkingSet en el máximo observado, según el bit Shared. En BPE JIT
había 9,33 MiB privados y 13,13 compartibles con ambos ajustes. Para
entrenamiento JIT hubo 9,67 y 9,60 privados y 10,09 compartibles en ambos.
En el hub original se observaron 12,81 y 25,16 MiB compartibles entre
ejecutables. La diferencia inicial de RSS no se reprodujo al variar solo la
opción. No se atribuye una reducción de RSS al cambio.

## Datos del asignador

Una corrida instrumentada por binario y modo. Las solicitudes acumuladas,
el máximo vivo y el saldo al informar coincidieron entre versiones a la
precisión mostrada. Los bytes son los layouts de Rust convertidos a MiB.
El saldo se toma antes del fin del proceso. En .78 se verificó en las seis
filas la identidad entre solicitado, reemplazado, liberado y vivo.

| Caso | Solicitado | Máximo vivo | Vivo al informar | Reasignaciones | Liberaciones .78 |
|---|---:|---:|---:|---:|---:|
| Entrenamiento JIT |714,894|9,672|0,037|4365|96037|
| Entrenamiento VM |714,813|9,668|0,036|4358|95938|
| Inline JIT |615,138|9,158|0,037|4361|94729|
| Inline VM |615,059|9,155|0,036|4354|94630|
| BPE JIT |1076,062|4,064|0,459|689440|5417284|
| BPE VM |366,077|3,004|0,459|685449|2090616|

Los 24 hashes y los pesos finales se cotejaron con inline-softmax-04372b2.json.
Se conserva el ahorro de .77. El gradiente ya está fusionado en ambas variantes.

Para aproximar los costes por fase se restaron los totales de procesos que
se detienen en límites contiguos del paso 21 o la fusión 21. Se ejecuta el
mismo prefijo y se cambia la constante de corte. Los controles y el cierre
pueden alterar la compilación y los conteos pequeños, incluso producir
deltas negativos. No son tiempos de malloc ni mediciones exactas por sitio.

```powershell
python engine/perf/allocation_phases.py --bin "$t/syn78d.exe" --output "$t/prefix78.json"
```

En JIT la estimación en KiB solicitados para logits, softmax inline,
one-hot, gradiente y actualización fue 512, 1029, 654, 512 y 128.
Softmax dio 0 reasignaciones y 41 liberaciones de diferencia. El gradiente
dio 0 y 6. En BPE el conteo, selección y fusión dieron 1196, 493 y 198 KiB,
11, 1578 y 81 reasignaciones y 4507, 4740 y 104 liberaciones. El conteo
en VM dio 239 KiB. Esto señala trabajo futuro en conteo JIT sin justificar
retirar las optimizaciones de .75.

## Hub y ráfagas por separado

Lampson externo, copias temporales de hub.syn y lib sin credenciales ni
workspaces, HOME aislado, bind local, puertos efímeros, dos trabajadores,
tick cada 15 s y GET /api/auth/me cada 5 s durante 10 minutos. Control con
la misma ruta y respuesta fija. Los cuatro procesos devolvieron 120/120
respuestas HTTP 200 cada uno. Descartando 30 s, los primeros y últimos
valores privados de las 114 muestras restantes fueron 55,33 y 55,46 MiB
para .77, 35,39 y 33,63 para .78. Controles de 26,79 a 26,96 y de 16,74 a
16,88 MiB. No hay evidencia de crecimiento continuo en esta ventana.

La carga HTTP usó el fixture autenticado de service_load.py, en procesos
distintos del hub. Dos ráfagas por servidor sin reiniciar. 851858 solicitudes
válidas y cero errores de carga. Cada reposo duró 20 s. Se comprobó el
rechazo de autenticación antes de cargar. Orden de binarios invertido con
ocho trabajadores. Tasas medias de ambas ráfagas y peor p99 de las seis
fases por proceso. Las tasas son locales con cliente y servidor en el mismo
equipo.

| Trabajadores | Versión | Privada tras cada reposo (MiB) | Solicitudes/s con 1, 4 y 8 clientes | p99 máximo (ms) |
|---:|---|---:|---:|---:|
|2|.77|70,0 / 73,1|2994 / 5954 / 5492|3,96|
|2|.78|33,6 / 33,6|2915 / 5906 / 5636|3,91|
|8|.77|185,9 / 194,6|2582 / 5706 / 5745|3,70|
|8|.78|58,1 / 57,8|2450 / 5947 / 5859|3,45|
|16|.77|384,4 / 354,3|2464 / 5739 / 5881|3,51|
|16|.78|96,4 / 94,5|2444 / 5876 / 5582|3,76|

Se reprodujo el orden de magnitud de los 361,69 MiB antiguos con 16
trabajadores explícitos. No se supone que la ejecución histórica tuviera
16. La segunda ráfaga no produjo un incremento proporcional al número
de solicitudes. Queda memoria comprometida por trabajador en reposo.

## Controles de rendimiento y decisión

Con .78 y política 0/1/1/0 en procesos nuevos, 5 s por concurrencia,
la media con un cliente cayó de 2670 a 2175 solicitudes/s con 8 trabajadores
y de 2629 a 2311 con 16. Con 8 clientes pasó de 5404 a 5433 y de 5408 a
5685 respectivamente. Los peores p99 pasaron de 4,04 a 3,88 y de 3,96 a
3,63 ms. Cero errores.

Se aisló un cliente con ocho trabajadores en ocho procesos .78 en orden
1/0/0/1/0/1/1/0. Se utilizó service_load.phase con 3 s de calentamiento y
dos ventanas de 7 s por proceso. Medianas de las ocho ventanas por política,
sin errores, del valor 0 al 1.

| Solicitudes/s | p99 (ms) | CPU del servidor por solicitud (ms, estimación) |
|---:|---:|---:|
|2509 → 2399|0,785 → 0,815|0,269 → 0,276|

La pérdida observada con poca concurrencia se redujo al 4,4 % y no se
descarta un coste real. La CPU se estima con la primera y última muestra
de cada ventana y el total de solicitudes. El cliente local comparte CPU.
Se eligió la política 1 por el ahorro de 70 % de privada en reposo con ocho
trabajadores, manteniendo la opción 0 para instalaciones sensibles a esa
latencia. Repetir el control de un cliente en .79. No se afirma una mejora
general de rendimiento.

En dos repeticiones adicionales de entrenamiento sin los hubs, RSS JIT
20,30 y 20,38 MiB, tiempo 3,111 y 3,141 ms. El signo de las diferencias
pequeñas de tiempo varía. La memoria privada volvió a pasar de 32,32 a
19,51 MiB.

[Muestras por corrida, metadatos de binarios, hashes y diagnósticos](history/training/0.6.78.json).
En service los pares de memoria son privada y RSS en bytes. En prefixes
las filas están en orden de corte de allocation_phases.py. La reproducción
del script mostró diferencias de hasta 1052 bytes solicitados en los
prefijos de entrenamiento y 4 en BPE. Las comparaciones de matrices y pesos
son exactas. Suite local con SYNSEMA_PERF_BIN apuntando al diagnóstico y
python -m unittest discover -s engine/perf, 20 pruebas aprobadas.
