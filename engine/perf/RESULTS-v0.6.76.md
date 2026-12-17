# v0.6.76 · IR tipada · resultados locales

17/12/2026, base 026a5e2. La validación del guard de instrucciones queda pendiente.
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
bajo por lote redujo código sin acelerar la carga. Vela queda en pausa. La segunda prueba usa BPE. El rechazo de u16_le queda como dato histórico. Mantener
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

## Índices enteros en el tokenizador BPE

En `fusionar` y `entrenar`, la biblioteca lee `ids[i]` e `ids[i + 1]`.
vm_native.rs conserva el operando en NIns::GetIndex de native_tier.rs.
Cuando lower.rs prueba Kind::Int, la llamada pasa cuatro palabras en lugar
de seis. El adaptador repone TAG_INT y un puntero nulo. La comprobación de
procedencia sigue cubriendo el objeto. Se conserva SiteIc::index, con sus
límites, índices negativos y salida antes de consumir operandos al recibir
MISS. El tipo de la colección sigue siendo dinámico. Una prueba cambia una
lista por un mapa durante el bucle y comprueba el alias original y la salida.

Mismo perfil GNU de arriba. Sin diagnósticos se reutilizó el binario local
de .75 frente a la candidata con ambas optimizaciones. Con diagnósticos
se comparó c9c0738 contra la candidata para aislar el cambio de índices.
En cada ejecución se usó un proceso nuevo. Para reproducir, alternar binarios
con `python engine/perf/libraries.py --bin RUTA --case bpe --bpe-phases --chars 100000 --vocab 512 --repeat 1`.
La medición local usó libraries.prepare y el tiempo interno de entrenar.
Las 22 secuencias coincidieron, incluidas las de --jitless y --labels.

| Mediana | Base | Candidata |
|---|---:|---:|
| Entrenamiento sin diagnósticos (s) | 3,93636 | 3,90323 |
| Conteo (s) | 2,31803 | 2,30827 |
| Selección (s) | 0,17784 | 0,18203 |
| Fusión (s) | 1,41400 | 1,38699 |
| build_ns con diagnósticos | 24564750 | 25522250 |
| code_bytes | 45869 | 45572 |
| Entradas OSR / salidas | 637395 / 0 | 637395 / 0 |

Se ahorraron 297 bytes en las cuatro comparaciones. La mediana de compilación
subió 0,96 ms con dispersión alta. El 0,84 % menos de tiempo total queda
dentro de la variación observada. No se demostró una aceleración sostenida.
Una ejecución sin JIT tardó 4,129 s. Con etiquetas, la ruta de referencia
tardó 46,499 s, de los cuales 39,344 s fueron conteo. Esa muestra aislada
no permite comparar versiones. Revisar la VM antes de ampliar cobertura.

Pasaron 35 pruebas de synsema-jit en serie (cuatro extendidas ignoradas)
y las 16 de test_guard y test_libraries con SYNSEMA_PERF_BIN. Falta el
guard de instrucciones de CI. Se conserva el historial hasta validarlo.

### Muestras BPE en orden de ejecución

normalA y normalB son base y candidata sin diagnósticos. b y c son base y
candidata con diagnósticos. SHA-256 de json.dumps(merges) en Python:
167a503497f1ab2efc4c59fd08300668baba7f0624826a32f7b8cb766afc7a90.

~~~csv
variante,total_s,conteo_s,seleccion_s,fusion_s,build_ns,code_bytes
b,4.63245,2.62453,0.19877,1.76831,32323900,45869
c,4.70779,2.64792,0.201,1.7991,50696200,45572
c,4.56284,2.59935,0.19466,1.74469,24716500,45572
b,4.66085,2.65132,0.20121,1.78384,24337100,45869
normalA,4.0241,2.33177,0.17793,1.46036,,
normalB,4.03147,2.37837,0.18796,1.41995,,
normalB,3.90059,2.30474,0.18176,1.38862,,
normalA,3.93643,2.30385,0.17559,1.43478,,
normalA,3.94472,2.31163,0.17612,1.43512,,
normalB,3.86009,2.2807,0.18144,1.37613,,
normalB-jitless,4.12869,2.48085,0.21086,1.41315,,
normalB,3.92227,2.3118,0.18239,1.40589,,
normalA,3.93628,2.3452,0.1783,1.39059,,
normalA,3.91883,2.32354,0.17893,1.39322,,
normalB,3.87114,2.29082,0.18165,1.37693,,
normalB,3.90586,2.31623,0.1823,1.38536,,
normalA,3.89191,2.31252,0.17774,1.37983,,
c,4.56599,2.5902,0.19809,1.75369,24102500,45572
b,4.6654,2.65233,0.20284,1.78541,24792400,45869
b,4.71335,2.68378,0.20641,1.7991,23612000,45869
c,4.64043,2.63824,0.19987,1.77715,26328000,45572
normalB-labels,46.499,39.34386,0.46297,6.25373,,
~~~
