# v0.6.79 · Paralelismo adaptativo

## Cierre de desarrollo · c539c8a

El [perf guard](https://github.com/kitecosmic/synsema/actions/runs/50189614434)
pasó. El [registro](history/0.6.79.json) reproduce los 123 totales exactos.
Se recalcularon los 123 deltas contra .78, sin cambios de entorno ni
variaciones mayores al 0,3 %. Máximo aumento 0,053884 % en j_map_set|jit.
Frente al ancla hubo 113 reducciones mayores al 0,3 % y ningún aumento
sobre ese margen. Máximo aumento 0,134970 % en s_text_join|ref.

Al registrar el guard seguían en curso test y macos-desktop. Verificar
su desenlace en .80. La auditoría falló y queda para el cierre conjunto
con la revisión de MySQL.

## Decisión y límites

Base d4f20ea, Windows GNU release opt-level 1, LTO desactivado, 12 hilos
lógicos. Se reutilizó syn78.exe. Las cuatro revisiones fueron acumulativas.

* 96708c8. El llamador ejecuta el último mosaico de matmul o el último
  bloque de un lote. Se conservan las particiones y se crea un hilo menos.
* 2438290. En Windows, cuando el reparto daría dos participantes, exigir
  cuatro unidades de trabajo antes de dividir. La unidad sigue siendo
  2^24 productos para f32 y 2^22 para f64. Con dos hilos el candidato
  anterior tardaba 0,721 ms en 324³ f32 frente a 0,624 con uno. Para
  384³ fueron 1,137 y 1,037. Con tres o más participantes se conserva el
  umbral previo. Los topes siguen siendo máximos.
* 79aa824. Al adquirir un permiso, un trabajador de Windows observa si ya
  hay otro permiso ocupado. En ese caso se prioriza el paralelismo entre
  peticiones para productos de hasta ocho unidades, solo con garantía
  bit a bit y sin SYNSEMA_THREADS explícito. La señal es local al hilo,
  se restaura incluso tras panic y no se propaga a otros hilos. Es una
  instantánea de entrada. No predice el coste de los demás handlers.

* 3c2ba19. Cuando el tope del proceso es uno, el trabajador omite el
  ajuste por petición. También se omite si no hay otro permiso ocupado.

Se mantienen el límite de CPU, la espera, cancelación, autenticación,
etiquetas, el orden de acumulación y los recibos. No hay pool nuevo ni
reparto adicional en WASM. No se extrapolan los umbrales de Windows a
otros sistemas. Las decisiones del servidor no se aplican a hosts sin
la promesa numérica.

## Reproducción desde la raíz

```powershell
$env:CARGO_PROFILE_RELEASE_LTO="false"
$env:CARGO_PROFILE_RELEASE_OPT_LEVEL="1"
$env:CARGO_INCREMENTAL="0"
cargo build --manifest-path engine/Cargo.toml --release --locked -p synsema-cli -j 4
$t=$env:TEMP
$base="$t/syn78.exe"
$candidate="$t/syn79c.exe"
Copy-Item engine/target/release/synsema.exe $candidate
python engine/perf/parallelism.py --bin $base --candidate $candidate --repeat 6 --output $t/m79c.json
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --check-matrices --repeat 4 --output $t/plain79c.json
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --inline-softmax --check-matrices --repeat 4 --output $t/train79c.json
foreach ($w in 2,4,6,8) {
    $i=0
    foreach ($bin in $base,$candidate,$candidate,$base) {
        python engine/perf/service_load.py --bin $bin --workers $w --matmul --seconds 4 --idle 3 --output "$t/h79c-$w-$i.json"
        $i++
    }
}
```

Los comandos anteriores reproducen el tercer candidato. Para la revisión
final sustituir syn79c.exe por syn79d.exe y usar el orden 8, 4, 2, 6.
Los datos finales corresponden a m79d, h79d, train79d y plain79d.

[Muestras y hashes](history/training/0.6.79.json). m79, m79b y m79c indican
los tres candidatos en orden. Las claves de ms son tipo/lote/lado/tope/binario.
En service, http79, h79b y h79c siguen el mismo orden. Los índices 0 y 3
son .78 y 1 y 2 el candidato. Las filas serial usan SYNSEMA_THREADS=1.
Tiempos normales sin perf-diagnostics. Una multiplicación de calentamiento,
seis procesos por variante alternando orden, comprobación de la suma fuera
del cronómetro. La comparación exacta de bits usa las pruebas Rust.

## Productos aislados

Mediana del tercer candidato en ms y cambio contra .78, seis pares por celda.

| Tipo y lado | Tope 2 | Tope 12 |
|---|---:|---:|
| f32 324 | 0,615 (−15,9 %) | 0,614 (−19,7 %) |
| f32 384 | 0,984 (−13,5 %) | 0,903 (−1,2 %) |
| f32 512 | 2,225 (−5,5 %) | 1,374 (−8,5 %) |
| f32 768 | 5,996 (−1,5 %) | 3,840 (+7,0 %) |
| f32 lote 8 de 192 | 1,193 (−6,2 %) | 1,146 (+1,8 %) |
| f64 208 | 0,358 (−19,4 %) | 0,352 (−23,6 %) |

Con el tercer candidato se repitieron 16 pares alternados con parallelism.product en cuatro casos
adversos. En 768 f32 con 12 hilos se midieron 3,638 y 3,572 ms. Con cuatro
hilos, 384 f32 pasó de 0,877 a 0,841. Dos costes persistieron en menor grado,
el lote de ocho matrices f32 de 192 pasó de 1,101 a 1,141 ms y 512 f64
de 2,756 a 2,800. Mantenerlos como controles en .80. El ahorro de crear
un hilo no garantiza mejor latencia para todas las particiones.

Tercer candidato. Entrenamiento de 200 pasos, cuatro corridas por variante, mediana ms/paso.
JIT normal 3,033 a 3,056 y VM 3,029 a 3,040. Inline JIT 2,972 a 2,999 y VM
2,946 a 2,953. Los productos de esta carga ya eran secuenciales. No se
observó mejora. Los 24 hashes y pesos finales coinciden exactamente con .78.

## Servicio autenticado

El cliente varía n entre 1 y 128 y comprueba filas y suma del producto
(384+n)×384 por 384×384. Se verifica el rechazo sin credencial. La sonda
inicial con cuatro trabajadores pasó de 871 a 1112 solicitudes/s con ocho
clientes al forzar un hilo, pero con un cliente cayó de 415 a 352.
Esto motivó la señal de carga. El cliente comparte máquina con el servidor.

Tercer candidato, 158602 solicitudes válidas y cero errores. Promedios de
dos procesos por versión. p99 es la media de los percentiles de ocho
clientes, no un percentil global. Privada tras tres segundos de reposo en MiB.

| Trabajadores | 1 cliente req/s | 4 clientes req/s | 8 clientes req/s | p99 ms | Privada |
|---:|---:|---:|---:|---:|---:|
|2|411 → 417|767 → 1054|692 → 1062|16,89 → 11,10|57 → 42|
|4|408 → 408|837 → 1149|811 → 1371|13,32 → 9,14|109 → 57|
|6|362 → 363|910 → 1136|908 → 1256|11,99 → 9,88|108 → 69|
|8|341 → 346|1200 → 1137|1274 → 1199|9,12 → 9,68|87 → 87|

## Candidato final 3c2ba19

Mismo protocolo de productos aislados. Con tope de 12, la mediana f32
de 324³ bajó 19,5 %, la de 512³ bajó 4,7 % y la de 768³ bajó 2,9 %.
Para 208³ f64 bajó 22,1 %. Con cuatro hilos el lote f32 de ocho matrices
de 192 subió 4,2 % y 512³ f32 subió 7,2 %. Los cambios de signo entre
campañas aconsejan conservar las muestras por tamaño y tope en .80.

Entrenamiento normal JIT 3,030 a 3,091 ms y VM 3,056 a 3,062. Inline JIT
2,944 a 2,972 y VM 3,003 a 2,973. Los 24 hashes y pesos coincidieron.
Las pruebas locales de matkernel (2) y v0657_matmul (11) pasaron. También
pasó la sonda autenticada con --labels --matmul --workers 4 --seconds 2
--idle 1. La suite Python sin binario instrumentado omitió seis de veinte.

Servicio final, 160599 solicitudes válidas y cero errores. Mismas unidades
y protocolo que la tabla anterior.

| Trabajadores | 1 cliente req/s | 4 clientes req/s | 8 clientes req/s | p99 ms | Privada |
|---:|---:|---:|---:|---:|---:|
|2|412 → 410|789 → 1142|817 → 1076|12,59 → 10,42|61 → 42|
|4|409 → 411|811 → 1137|852 → 1320|12,82 → 9,63|111 → 56|
|6|374 → 368|889 → 1215|922 → 1276|12,01 → 9,73|105 → 69|
|8|347 → 342|1152 → 1178|1236 → 1184|9,46 → 9,80|87 → 86|

Con ocho trabajadores ya hay un hilo por petición. Se repitió el control
en orden inverso (control79 para el tercer candidato, control79d para el
final, índices 0 y 3 candidato, 1 y 2 base). Con 5 s por fase el tercero
dio 1118 frente a 1248 solicitudes/s con ocho clientes. Con 8 s por fase
y 1 s de reposo el final dio 1242 frente a 1194, p99 9,49 frente a 9,97 ms.
Con cuatro clientes aún quedó por debajo, 1125 frente a 1157. Con uno
ambos dieron 346. No se atribuye una ganancia estable con ocho trabajadores.
La mejora más clara aparece con dos a seis trabajadores y varios clientes.
