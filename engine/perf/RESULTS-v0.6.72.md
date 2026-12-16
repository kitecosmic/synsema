# v0.6.72 · Exponencial de arrays f32

Medición local del 16 de diciembre de 2026 frente a [v0.6.71](https://github.com/kitecosmic/synsema/commit/8bae3e2c4220031f036e4c6c2543c0cb10cdcabe).
Windows 11, Ryzen 5 4600H, opt-level 1, sin LTO ni incremental para ambos CLI.
[Comandos](LIBRARIES.md). Estos resultados cuantifican el cambio en ese perfil.
La referencia publicada v0.6.69 ya daba 4.58 ns por elemento en una sonda preliminar
de 131 072 elementos. No extrapolar la aceleración local al binario de distribución.

## Decisión

En x86-64 con las capacidades de pulp V3, los arrays f32 contiguos en orden C de al menos
64 elementos se calculan en bloques de cuatro con AVX2 y FMA. Se reduce el argumento
por potencias de dos y se evalúa el polinomio en f64. Si algún valor del bloque está fuera
de [-80, 80], no es finito o cae cerca de un punto medio de redondeo a f32, se usa exp
escalar en f64 para ese bloque. Los elementos de cola también siguen la ruta escalar.
No se cambiaron los resultados f64, los escalares, las máscaras ni las formas no contiguas.
No se agrega API pública ni una nueva dependencia.

## Nueve corridas alternadas

Medianas en ns por elemento. Las filas de 131 072 elementos usan la forma 256 × 512.

| Elementos | f32 base | f32 candidata | f64 base | f64 candidata |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 105.545 | 103.888 | 104.612 | 104.111 |
| 63 | 39.072 | 38.911 | 38.984 | 38.771 |
| 64 | 39.603 | 7.059 | 39.354 | 38.818 |
| 67 | 39.046 | 8.528 | 39.375 | 38.492 |
| 512 | 35.921 | 3.354 | 35.271 | 35.006 |
| 4 096 | 34.782 | 2.789 | 34.470 | 34.719 |
| 131 072 | 34.968 | 2.798 | 34.436 | 34.534 |

Los hashes de la serialización de todos los resultados coincidieron también con etiquetas y
con JIT desactivado. La primera implementación penalizaba los arrays pequeños. Se retiró
el segundo despacho de tipos y se comprueba la longitud antes de consultar layout y CPU.

## Entrenamiento y controles

Cinco corridas de 200 pasos sobre el corpus original de 13 077 bytes. El paso con JIT pasó
de 7.314 ms (MAD 0.027) a 3.062 ms (MAD 0.013). La fase exp pasó de 4.607 a 0.372 ms.
Con --jitless el paso pasó de 7.252 a 3.038 ms. Los 24 hashes de matrices coincidieron
en los cuatro modos. El pico residente mediano observado con JIT subió de 29.47 a
30.46 MiB. Verificar en builds de distribución antes de atribuirlo al cambio.

Las 548 pruebas de integración del núcleo pasaron. El núcleo SIMD se compiló además
por separado con opt-level 3. En esta CPU y biblioteca matemática coincidieron bit a bit
541 065 218 entradas f32, ambos signos desde 2^-26 hasta 80, extremos incluidos.
También se comprobaron colas, infinitos, NaN y límites de la reducción de argumento.
Otras CPU y sistemas operativos quedan para la validación multiplataforma.
