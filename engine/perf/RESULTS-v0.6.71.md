# v0.6.71 · Reducciones f32

Comparación local del 16 de diciembre de 2026 contra v0.6.70 (d50dd84). Windows 11,
Ryzen 5 4600H, perfil release con opt-level 1, sin LTO ni incremental. Los dos
ejecutables normales usan las mismas opciones. Se alternó el orden entre versiones.
[Método y comandos](LIBRARIES.md). Las cifras absolutas no representan la build publicada.

| Mediana de cinco corridas | v0.6.70 | v0.6.71 |
| --- | ---: | ---: |
| sum por fila, 256 × 512 | 0.4021 ms | 0.0957 ms |
| max por fila, 256 × 512 | 0.3855 ms | 0.1136 ms |
| Paso completo con JIT | 7.960 ms | 7.268 ms |
| Paso completo con --jitless | 8.001 ms | 7.237 ms |
| Pico residente observado del proceso con JIT | 32.77 MiB | 29.48 MiB |

Cada corrida aislada usa 400 repeticiones por operación sobre el mismo array aleatorio.
El paso completo usa el corpus original de 13 077 bytes, semilla 11 y 200 pasos.
La desviación absoluta mediana del paso con JIT fue 0.016 y 0.031 ms respectivamente.
La preparación del tokenizador se excluye de la duración por paso, pero cuenta en el pico.
La mediana de exp se mantuvo cerca de 4.6 ms por paso en este perfil. Medirla en el perfil
de producción antes de decidir una implementación vectorizada.

## Memoria y precisión

En tres procesos de diagnóstico con JIT e ids sintéticos, la mediana de solicitudes exitosas
al asignador bajó de 204 309 a 101 105 y el volumen acumulado de 1 693 273 908 a 853 331 764 bytes.
Las 402 conversiones completas y los 102 402 vectores de reducción desaparecieron del caso medido.
Las cifras incluyen dos sumas finales de validación. El ahorro de temporales en el bucle es
4 MiB por paso. No equivale a ese mismo ahorro de memoria residente.

Las sumas recorren los datos en orden lógico y acumulan en f64. El resultado vacío se fija en +0.0.
El máximo propaga NaN. Se compararon 158 salidas contra la VM anterior en tres modos, cuatro casos
de error y los valores de las 256 filas de cada operación. Los 24 hashes de matrices de entrenamiento
coincidieron con y sin JIT en ambas versiones. Pasaron los 547 casos del binario de integración
it de synsema-core y las 14 pruebas del arnés de rendimiento.
