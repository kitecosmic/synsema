# v0.6.73 · Claves enteras en mapas

Primera comparación local contra 0.6.72 en Windows x86-64 GNU, opt-level 1,
sin LTO ni compilación incremental. Pendiente de validar con PGO.

La lectura por índice y la escritura anidada prestan el texto de la clave
o formatean el entero en la pila con itoa. Se conserva la tabla ordenada
con claves de texto. El nivel nativo tiene su propia conversión de enteros.

Medianas en ms de 21 pares alternados por modo con [integer_maps.syn](fixtures/integer_maps.syn).
Cada fase realiza 102 400 operaciones con claves de −256 a 255.

| Fase | JIT anterior | JIT actual | VM anterior | VM actual |
| --- | ---: | ---: | ---: | ---: |
| Conteo con get | 24.693 | 25.432 | 49.509 | 47.280 |
| Lectura por índice | 29.824 | 21.036 | 28.167 | 19.452 |
| Actualización anidada | 91.215 | 75.791 | 88.590 | 73.459 |
| Pico residente (MiB) | 14.848 | 14.824 | 11.137 | 11.152 |

Los 84 resultados coincidieron en suma y hash. La prueba de claves mixtas,
borrado y reinserción dio la misma serialización con y sin etiquetas en ambos modos.

Con libraries.py --case bpe --repeat 5 y los parámetros por defecto, el entrenamiento
pasó de 4.404 a 4.256 s con JIT y de 4.410 a 4.478 s en VM. Python tardó 1.607 s.
El conteo JIT y BPE en VM requieren seguimiento. Estas mediciones todavía no
demuestran una mejora general de los conteos.
