# v0.6.80 · Validación integral del motor

## Cierre en desarrollo · 2a6697d

El [CI 50194470439](https://github.com/kitecosmic/synsema/actions/runs/50194470439)
aprobó los 12 trabajos, incluidos auditoría, pruebas generales, macOS,
WASM y bases de datos. El log de databases confirmó diez pruebas contra
MySQL real, sin fallos. Quedan avisos de mantenimiento, sin exclusiones
nuevas en la auditoría.

Se recalcularon las 123 diferencias contra el ancla y las 123 de
previous.delta_pct. previous.version fue 0.6.79 y previous.environment_changes
estuvo vacío. Frente a .79 ningún cambio superó ±0,3 %. El incremento
máximo fue 0,041706 % en s_nbody_chico|jit. Frente al ancla hubo 113
reducciones superiores al 0,3 % y ningún aumento sobre ese margen.
Máximo aumento 0,135511 % en s_text_join|ref. Sin cambios de presupuestos.

Tras el CI se ejecutó desde la raíz
`python engine/perf/guard.py --record-version 0.6.80 50194470439 ruta/perf.json`.
Los [123 totales registrados](history/0.6.80.json) reproducen exactamente
el artefacto. Se cierra la serie en desarrollo, sin publicar ni integrar.

## Alcance

La base inmediata es ec2a4a4. El CI de .79 terminó con todos los trabajos
correctos salvo auditoría, incluidos test, macOS y las diez pruebas contra
MySQL. El binario de .80 se compiló con el lock del motor de c5c7baf.
8850e26 dejó el workspace independiente de invitados idéntico al de .79.
No se generó una release ni se integraron ramas en main.

El guard seleccionó .79 entre los registros de desarrollo. Al comparar
los 123 totales de .79 consigo mismos hubo 123 pares y cero cambios.

## Dependencias

El log de cargo audit de .79 señaló cinco vulnerabilidades. Se actualizaron
ark-crypto-primitives 0.6.0 → 0.6.1, p521 0.14.0 → 0.14.1 y serde_json
1.0.150 → 1.0.157 junto a ecdsa y elliptic-curve. Una segunda pasada
actualizó parquet, rustix, tokio, crypto-bigint y pin-project-lite para
resolver avisos de código inseguro y versiones retiradas. Sin exclusiones.
La auditoría local del motor no informó vulnerabilidades. Quedan avisos
de falta de mantenimiento de chrono, chrono-tz, derivative, paste,
rustls-pemfile, rustybuzz y ttf-parser. Evaluar sustituciones por separado.
No se modificaron las capacidades ni se retiraron integraciones.

## Reproducción

Windows GNU, 12 hilos lógicos. Binarios normales locales de .70 y .79
reutilizados. Las mediciones no representan el perfil PGO de distribución.
En PowerShell desde la raíz, con Node y las dependencias Python de perf.

```powershell
cargo audit --file engine/Cargo.lock
$env:CARGO_PROFILE_RELEASE_LTO="false"
$env:CARGO_PROFILE_RELEASE_OPT_LEVEL="1"
$env:CARGO_INCREMENTAL="0"
$t=$env:TEMP
$base="$t/syn79d.exe"
$candidate="$t/syn80f.exe"
cargo build --locked --manifest-path engine/Cargo.toml --release -p synsema-cli -j 4
Copy-Item engine/target/release/synsema.exe $candidate
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --check-matrices --repeat 6 --output $t/train-80.json
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --inline-softmax --check-matrices --repeat 6 --output $t/inline-80.json
python engine/perf/libraries.py --bin $base --candidate $candidate --case training --labels --check-matrices --repeat 2 --output $t/label-80.json
python engine/perf/libraries.py --bin $base --candidate $candidate --case bpe --bpe-phases --node --repeat 4 --output $t/bpe-80.json
python engine/perf/libraries.py --bin $t/syn0670-normal.exe --candidate $candidate --case all --check-matrices --repeat 2 --output $t/long-80.json
python engine/perf/parallelism.py --bin $base --candidate $candidate --repeat 6 --output $t/m80.json
foreach ($w in 8,4) {
    $i=0
    foreach ($bin in $base,$candidate,$candidate,$base) {
        python engine/perf/service_load.py --bin $bin --workers $w --matmul --seconds 6 --idle 5 --output "$t/h80-$w-$i.json"
        $i++
    }
}
cargo build --locked --manifest-path engine/Cargo.toml --release -p synsema-cli --features perf-diagnostics -j 4
$env:SYNSEMA_PERF_BIN=(Resolve-Path engine/target/release/synsema.exe).Path
python -m unittest discover -s engine/perf
python engine/perf/libraries.py --bin $env:SYNSEMA_PERF_BIN --case all --check-matrices --inline-softmax --bpe-phases --repeat 1 --output $t/diag-80.json
```

## Medianas locales

[Muestras por proceso, hashes, configuración y diagnósticos](history/training/0.6.80.json).
Los índices HTTP 0 y 3 son .79, 1 y 2 son .80. Las claves de productos
indican tipo, lote, lado, tope y binario. Se excluyeron los tiempos de diag.

| Carga | n por variante | .79 JIT | .80 JIT | .79 VM | .80 VM |
|---|---:|---:|---:|---:|---:|
| Paso f32, ms |6|3,047|3,041|3,067|3,052|
| Paso inline, ms |6|2,950|2,967|2,997|2,979|
| Paso con etiquetas, ms |2|3,131|3,106|3,096|3,100|
| BPE por fases, s |4|3,909|3,890|4,137|4,042|

Pico privado mediano del entrenamiento normal JIT 19,49 MiB en ambas
versiones. Pico RSS 19,85 y 19,92 MiB. BPE con 100000 caracteres y
vocabulario 512 dio 1,550 s en Python y 0,262 s en Node. El conteo y
fusión BPE siguen siendo una prioridad clara. No hay paridad con esos
tiempos. Los controles de fusiones se ejecutaron en cada corrida.

En el par independiente .70 → .80, dos corridas por variante, el paso JIT
pasó de 7,899 a 3,044 ms (−61,5 %) y VM de 7,945 a 3,049. BPE sin sondas
de fase pasó de 4,142 a 3,842 s JIT y de 4,176 a 4,087 en VM. La muestra
larga tiene menos repeticiones. Los 24 hashes de matrices y los pesos
finales se compararon exactamente con la referencia de .78.

## Servicio con producto matricial autenticado

Media de dos procesos por versión, secuencia de 1, 4 y 8 clientes.
p99 medio para ocho clientes en ms. Privada tras 5 s de reposo en MiB.

| Trabajadores | 1 cliente req/s | 4 clientes req/s | 8 clientes req/s | p99 | Privada |
|---:|---:|---:|---:|---:|---:|
|4|422 → 439|1121 → 1141|1109 → 1082|11,37 → 11,60|58 → 58|
|8|355 → 345|1134 → 1203|1124 → 1137|10,62 → 10,53|86 → 87|

Con cuatro trabajadores y ocho clientes la tasa bajó 2,4 % y el p99
subió 0,23 ms. Con ocho trabajadores cambió el signo. Las dos muestras
por versión y la CPU compartida con el cliente limitan la atribución.

Las 127369 solicitudes de carga pasaron sin errores. Se conserva el ajuste
de .79 con los controles de colas y de latencia individual.

## Controles adicionales

campaign.startup dio 19,18 y 20,37 ms en 12 procesos por versión.
Al repetir con 60 procesos alternados, 19,58 y 19,49 ms. El aumento
inicial no se reprodujo. En cuatro productos con aumentos iniciales
se repitieron 16 pares alternados mediante parallelism.product.

| Operación | Tope | Mediana .79 → .80 en ms |
|---|---:|---:|
| f32 768 |4|3,850 → 3,751|
| f32 768 |12|3,550 → 3,569|
| f32 512 |4|1,521 → 1,428|
| f64 512 |4|2,774 → 2,726|

Con 12 hilos queda una diferencia de 0,54 % en 768. Conservar este
tamaño en pruebas futuras. Las 20 pruebas Python pasaron con el binario
instrumentado. Se verificó el saldo entre solicitado, reemplazado,
liberado y vivo. JIT inline solicitó 615,138 MiB acumulados con 9,158
MiB vivos máximos. BPE dio 1076,062 y 4,064 respectivamente. Coinciden
con .78 a esta precisión. Las prioridades siguientes son BPE, el control
HTTP con baja concurrencia y sustituir dependencias sin mantenimiento.
