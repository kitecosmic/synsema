# v0.6.76 · IR tipada · primer experimento local

17/12/2026, base 026a5e2. Sigue abierta la demostración en una biblioteca completa.
El CI 50045722477 de .75 terminó test y macos-desktop con éxito. Falló audit.

## Módulo entero con potencia de dos positiva constante

vm_native.rs traduce IntArith y conserva el literal mediante nopnd y nconst.
native_tier.rs lo representa como NArith::Mod y NOpnd::Const(NConst::Int).
En lower.rs el resto con piso equivale a x & (d - 1) para esos divisores,
incluso con x negativo. Para Kind::Int se omite la salida previa. Para un
dividendo dinámico int_opnd comprueba la etiqueta y sale antes de la cuenta.
Los demás divisores conservan la ruta general. No cambia la propiedad de valores.

Con --labels, interpreter.rs deriva al evaluador de referencia antes de la VM.
integer_maps registró cero unidades con etiquetas. No se amplió cobertura.
En la prueba mod_big, el cambio a Big en la vuelta 45000 dio 5103000 en
modo normal, --jitless y --labels. Pasaron 24 pruebas de native en serie.

## Comparación

Windows GNU, cargo build --release -p synsema-cli --features perf-diagnostics
desde engine con CARGO_PROFILE_RELEASE_OPT_LEVEL=1 y CARGO_PROFILE_RELEASE_LTO=false.
Ejecutar cada fuente con synsema run en procesos separados, orden ABBA tres veces.
A es la base y B la candidata. Medianas con diagnósticos. Para map se suman
count, read y nested de fixtures/integer_maps.syn. Las demás fuentes siguen abajo.
Resultados y hashes coincidieron entre variantes.

| Caso | ms A / B | build_ns A / B | code_bytes A / B |
|---|---:|---:|---:|
| mod | 50,544 / 37,096 | 1772600 / 1600300 | 913 / 881 |
| map | 87,525 / 85,445 | 7095800 / 6658500 | 9422 / 9446 |
| vela | 72,957 / 72,992 | 2733950 / 2945700 | 3287 / 3287 |
| bytes | 8,973 / 9,099 | 2078550 / 2057250 | 1394 / 1274 |

La mejora clara se limita al cálculo aislado. En mapas aumentó el código
en 24 bytes y hubo 66 salidas en ambas variantes. En Vela se rechazó la
task u16_le de packages/guests/vela/tools/embed.syn. La extracción del byte
bajo por lote redujo código sin acelerar la carga. Vela queda en pausa. Para cerrar .76 elegir otra biblioteca activa y validar
sin diagnósticos. El rechazo de u16_le queda como dato histórico. Mantener
history/0.6.75.json hasta validar el guard.

## Muestras en orden por variante

Cada par indica microsegundos de ejecución y build_ns.

### mod

A → 50389/1756000, 50304/1782700, 50591/1762500, 50496/1829700, 50850/1744100, 51635/2309600

B → 37056/1571600, 37027/1600700, 37559/1649000, 37403/1886600, 37004/1582100, 37136/1599900

~~~syn
task residues(n)
    let start be now()
    let total be 0
    each i in range(0, n)
        set total to total + (i - 10000000) % 256
    give {"time": now() - start, "total": total}
print(json_encode(residues(20000000)))
~~~

### map

A → 87059/6790000, 86443/6922100, 86285/7141800, 89096/7049800, 87991/7142700, 90879/8289600

B → 85890/6421500, 84711/6605300, 85812/6987500, 84272/6423200, 85077/6711700, 85944/6885800

### vela

A → 72928/2982900, 72986/2635700, 77067/2851100, 72059/2583600, 72999/2757600, 72188/2710300

B → 72597/3054500, 74900/3125000, 72649/2611600, 73648/3058100, 73335/2836900, 71824/2754700

~~~syn
task u16_le(n)
    give bytes([n % 256, floor(n / 256) % 256])

task bench(n)
    let start be now()
    let total be 0
    each i in range(0, n)
        let b be u16_le(i)
        set total to total + b[0] + b[1]
    give {"time": now() - start, "total": total}
print(json_encode(bench(65536)))
~~~

### bytes

A → 8874/2006400, 8843/2043000, 10071/2114100, 8868/2015700, 9073/2154200, 9176/2214500

B → 9379/2154600, 8976/1944100, 8996/1900500, 8946/2011800, 9203/2102700, 9559/2595500

~~~syn
task low_bytes(n)
    let start be now()
    let out be []
    each i in range(0, n)
        set out to append(out, i % 256)
    give {"time": now() - start, "total": length(out), "hash": text(sha256(bytes(out)))}
print(json_encode(low_bytes(262144)))
~~~
