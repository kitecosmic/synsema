# v0.6.76 · IR tipada · resultados locales

## Cierre en desarrollo · b28e6f1

17/12/2026, base 026a5e2. El [guard final](https://github.com/kitecosmic/synsema/actions/runs/50095943148)
pasó las 123 mediciones con el ancla intacta y sin excepciones. El registro
[0.6.76.json](history/0.6.76.json) conserva los totales. Mismo entorno que .75.
Frente a .75 hubo 26 reducciones mayores al 0,3 % y ningún aumento superior
a ese margen. El máximo aumento fue 0,2644 %. En JIT, a_name64 bajó 20,14 %,
d_idx4 14,24 %, j_fusionar_many 8,10 % y s_csv 8,65 %. CSV también bajó
8,04 % en VM y 5,16 % en referencia. Son instrucciones. El tiempo total de
BPE subió 2,20 % en la última serie local. Ver las muestras al final.

La auditoría de dependencias falló y queda en el seguimiento del motor.
Este cierre local no implica una release. En .77 sigue la fusión de expresiones
en gradiente y softmax. Conservar el registro de .76 hasta validar .77.

## Punto de partida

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

## Primer candidato de índices enteros en BPE · 02ae8bc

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
y las 16 de test_guard y test_libraries con SYNSEMA_PERF_BIN. El guard de este candidato falló en seis filas.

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

## Correcciones del guard

- [02ae8bc](https://github.com/kitecosmic/synsema/actions/runs/50058346365)
  excedió seis límites. Además, d_idx4 y j_fusionar_many retrocedieron
  frente a .75 aun dentro del límite fijo. El adaptador llamaba al genérico.
- [abc15d4](https://github.com/kitecosmic/synsema/actions/runs/50092047106)
  usa tres argumentos y llama directamente a SiteIc::index. Un índice entero
  no lleva clave de texto. La lista conserva los índices negativos y el mapa
  vuelve a la VM. Sólo se declara el adaptador si la IR prueba un índice entero.
  Quedaron o_eq y dos casos CSV sobre el límite.
- [a5e57e4](https://github.com/kitecosmic/synsema/actions/runs/50093953814)
  declara los grupos de funciones auxiliares según su uso y reutiliza sus
  identificadores por módulo. CSV resuelve los tipos al leer la cabecera y
  mantiene la conversión en orden de filas. Pasaron 122 de 123. a_name64
  quedó en +0,379 % contra el ancla, con mayor costo de consolidación del
  asignador. No se cambió el umbral.
- b28e6f1 integra la devolución de un literal en llamadas sin argumentos
  cuando la IR comienza con StepsCancel y Give de constante. Mantiene la
  guarda de profundidad, comprueba la cancelación antes de sumar pasos y
  conserva la ventana de registros. En a_name64 el código local bajó de
  1346 a 950 bytes. Una prueba compara resultados y pasos con la referencia.

## BPE tras las correcciones · b28e6f1

Mismo generador y perfil. Las 20 secuencias coincidieron con el hash anterior.
Seis pares sin diagnósticos frente a .75, tres con diagnósticos frente a
c9c0738. Las medianas de entrenamiento fueron 5,01228 y 5,12276 s (+2,20 %).
Los tiempos variaron de 4,128 a 5,142 s en la base y de 4,691 a 5,748 s
en la candidata. En a5e57e4 ya se había medido +1,45 % en otra serie.
No se acredita una mejora de tiempo total de BPE. Repetir en reposo.
El código generado bajó de 45869 a 45765 bytes. La mediana de build_ns
subió de 27028000 a 32984000. En ambas variantes hubo 637395 entradas
OSR y cero salidas. Una corrida sin JIT tardó 4,924 s y otra con etiquetas
55,652 s. La VM con etiquetas sigue pendiente.

Pasaron 36 pruebas de synsema-jit (cuatro extendidas omitidas), ocho de
CSV y 16 de test_guard y test_libraries con el binario de diagnóstico.
normalA y normalF identifican la base y candidata sin diagnósticos.
b y f corresponden a la base y candidata con diagnósticos.

~~~csv
variante,total_s,conteo_s,seleccion_s,fusion_s,build_ns,code_bytes
f,5.15702,2.90561,0.22297,1.9679,49188500,45765
b,5.04727,2.87552,0.21681,1.92222,33520900,45869
b,5.1734,2.93688,0.2246,1.98663,24712600,45869
f,6.28153,3.33815,0.44236,2.47292,28931400,45765
f,6.76892,3.92107,0.30804,2.50929,32984000,45765
b,5.11414,2.91378,0.22265,1.94391,27028000,45869
normalF,5.74804,3.45002,0.26453,1.9749,,
normalA,4.25403,2.50628,0.19768,1.5261,,
normalA,4.12762,2.44013,0.18855,1.47397,,
normalF,4.81194,2.88346,0.2153,1.686,,
normalF,4.69105,2.79023,0.219,1.653,,
normalA,5.04224,2.96809,0.23687,1.8061,,
normalA,5.06876,2.96314,0.2341,1.84053,,
normalF,5.15875,3.05043,0.24101,1.83969,,
normalF,5.16917,3.06999,0.23858,1.83125,,
normalA,4.98232,2.93521,0.2317,1.78832,,
normalA,5.14227,3.03512,0.23766,1.83971,,
normalF,5.08676,3.02542,0.23074,1.80086,,
normalF-jitless,4.92353,2.98639,0.24363,1.66544,,
normalF-labels,55.65245,47.3859,0.548,7.1433,,
~~~
