//! Dónde hay `unsafe` en el motor (spec §F4.2): el nivel nativo lo tiene sólo en
//! `synsema-jit/src/abi.rs`, el texto sólo en `synsema-text/src/lib.rs` (F4.6b), core sólo en
//! `frozen.rs` (R2) y la escritura en el lugar de `arrays.rs` (v0.6.55), y cualquier `unsafe` nuevo en otro archivo rompe este test (para agregarlo hay que sumarlo
//! acá, a la vista del que revisa).

use std::path::{Path, PathBuf};

/// Los archivos que pueden tener `unsafe`, y por qué.
const ALLOWED: &[&str] = &[
    // El texto (F4.6b): en línea hasta 15 B, cuenta no atómica, capacidad y `realloc`. Revisado
    // con Miri (64 y 32 bits, little y big endian) y un fuzz contra `String`.
    "engine/crates/synsema-text/src/lib.rs",
    // Los objetos del montón (R1 de specs/modelo-memoria-regiones.md): cabecera de 8 B, cuenta propia,
    // préstamos como RefCell, inmortales. Revisado con Miri en x86_64, i686 y s390x.
    "engine/crates/synsema-heap/src/lib.rs",
    // La región compartida (R2): el `unsafe impl Send/Sync` de `FrozenValue`, que sólo arma el
    // recorrido que congela todo lo alcanzable (la invariante depende de la forma de `SynValue`).
    "engine/crates/synsema-core/src/frozen.rs",
    // La escritura en el lugar de `set a[i]` (v0.6.55, aprobado por Joel el 2026-11-03): UNA llamada a
    // `Obj::get_mut_with_owners` con los dos dueños conocidos (el lugar y la copia de la referencia que
    // lleva el camino); sin ella cada `set` copia el array entero. La cuenta la verifica el heap; el
    // resto lo cuidan las guardas de `set_index` (religadura, envoltorio compartido, alias en el índice).
    // Miri limpio en x86_64, i686 y s390x: `arrays::tests` y el test del heap
    // (specs/compute-bench/v0655_miri_core.sh y v0655_miri_heap.sh).
    "engine/crates/synsema-core/src/arrays.rs",
    // El nivel nativo: el contexto, la salida a la VM y la llamada al código generado.
    "engine/crates/synsema-jit/src/abi.rs",
    // Handles del sistema (descriptores heredados, consola de Windows, Job Objects, ioctl de Nitro).
    "engine/crates/synsema-cli/src/main.rs",
    "engine/crates/synsema-cli/src/stdio.rs",
    "engine/crates/synsema-stdlib/src/proc.rs",
    "engine/crates/synsema-stdlib/src/attest.rs",
    // v0.6.58 (§3): el dueño de un `synsema.json` ya abierto (`geteuid` en Unix; `GetSecurityInfo`,
    // `OpenProcessToken`, `GetTokenInformation`, `EqualSid` e `IsValidSid` en Windows), como
    // `safe.directory` de git.
    "engine/crates/synsema-stdlib/src/project_owner.rs",
    // v0.6.46 (E8): abrir un archivo sin seguir links en Windows (`NtCreateFile` con
    // `OBJ_DONT_REPARSE`, `GetFinalPathNameByHandleW`). Linux va por rustix, sin `unsafe`.
    "engine/crates/synsema-capabilities/src/nofollow.rs",
    // v0.6.46 (E6): `--receipt fd:N` en Unix escribe el recibo sellado en un descriptor que pasó el
    // proceso padre (`File::from_raw_fd` en `ManuallyDrop`, sin cerrarlo), como `--audit fd:N` en
    // `main.rs`.
    "engine/crates/synsema-cli/src/sealed_receipt.rs",
    "engine/crates/synsema-stdlib/src/sealed.rs",
    // v0.6.53 (G1): los sockets que pasa systemd (`LISTEN_FDS`) se adoptan con `from_raw_fd`.
    "engine/crates/synsema-stdlib/src/listen.rs",
    // v0.6.52: el hijo aislado de `run(…, {"isolate": …})` — Landlock por syscalls crudas, el
    // `pre_exec` (entre `fork` y `exec`: sólo syscalls que no reservan memoria) y `kill` al grupo. Las
    // sondas de escape del test lanzan syscalls prohibidas a propósito.
    "engine/crates/synsema-isolate/src/linux.rs",
    "engine/crates/synsema-isolate/tests/escape.rs",
    // Archivos de pesos mapeados en memoria y SIMD de la inferencia local.
    "engine/crates/synsema-infer/src/backend_rust.rs",
    "engine/crates/synsema-infer/src/mapped.rs",
    // La ABI de wasm (memoria lineal compartida con el host).
    "engine/crates/synsema-wasm-web/src/lib.rs",
    "packages/guests/vela/src/lib.rs",
    // Sólo con perf-diagnostics. GlobalAlloc delega las cuatro operaciones al asignador
    // de la plataforma sin modificar punteros ni layouts. Los contadores son atómicos.
    "engine/crates/synsema-cli/src/perf_diagnostics.rs",
    // Tests: un allocator que cuenta, y un handle de prueba.
    "engine/crates/synsema-core/tests/alloc_counts.rs",
    "engine/crates/synsema-jit/tests/alloc_native.rs",
    "engine/crates/synsema-stdlib/tests/agentic_hub.rs",
    "engine/crates/synsema-runtime/tests/module_envs_freed.rs",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().expect("raíz del repo")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name();
        if p.is_dir() {
            if name != "target" && name != "node_modules" && name != ".git" {
                walk(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("tests/unsafe_allowlist.rs") {
            out.push(p);
        }
    }
}

/// `unsafe` como palabra en código (no en comentarios ni en el nombre del lint `unsafe_code`).
/// Cuántas veces aparece la palabra `unsafe` en código (fuera de comentarios de línea).
fn unsafe_count(src: &str) -> usize {
    src.lines()
        .map(|l| {
            let code = l.split("//").next().unwrap_or("");
            code.match_indices("unsafe")
                .filter(|(i, _)| {
                    let before = code[..*i].chars().next_back();
                    let after = code[i + 6..].chars().next();
                    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
                    !word(before) && !word(after)
                })
                .count()
        })
        .sum()
}

fn has_unsafe(src: &str) -> bool {
    unsafe_count(src) > 0
}

/// Archivos grandes con un `unsafe` puntual: la cuenta exacta, para que uno nuevo en el mismo archivo
/// no pase escondido detrás del permiso.
const EXACT: &[(&str, usize)] = &[
    ("engine/crates/synsema-core/src/arrays.rs", 1),
    // Un impl, cuatro firmas y cuatro llamadas al asignador.
    ("engine/crates/synsema-cli/src/perf_diagnostics.rs", 9),
];

#[test]
fn unsafe_only_where_allowed() {
    let root = repo_root();
    let mut files = Vec::new();
    walk(&root.join("engine/crates"), &mut files);
    walk(&root.join("packages/guests"), &mut files);
    let mut found = Vec::new();
    for f in &files {
        let Ok(src) = std::fs::read_to_string(f) else { continue };
        if has_unsafe(&src) {
            found.push(f.strip_prefix(&root).unwrap_or(f).display().to_string().replace('\\', "/"));
        }
    }
    let extra: Vec<&String> = found.iter().filter(|f| !ALLOWED.contains(&f.as_str())).collect();
    assert!(extra.is_empty(), "`unsafe` fuera de la lista permitida: {:?}", extra);
    assert!(found.iter().any(|f| f.ends_with("synsema-jit/src/abi.rs")), "el test no ve abi.rs: ¿cambió la ruta?");
    // Core no tiene `unsafe` salvo la región compartida (R2, aprobado por Joel el 2026-10-02):
    // `frozen.rs`, el `Send/Sync` de los valores congelados junto al recorrido que los congela; y la
    // escritura en el lugar de `arrays.rs` (v0.6.55, aprobado por Joel el 2026-11-03).
    const CORE: &[&str] = &["synsema-core/src/frozen.rs", "synsema-core/src/arrays.rs"];
    assert!(
        !found.iter().any(|f| f.contains("synsema-core/src/") && !CORE.iter().any(|c| f.ends_with(c))),
        "core tiene `unsafe` fuera de frozen.rs y arrays.rs"
    );
    for (f, n) in EXACT {
        let src = std::fs::read_to_string(root.join(f)).expect("el archivo con cuenta exacta existe");
        assert_eq!(unsafe_count(&src), *n, "{}: la cantidad de `unsafe` cambió (revisar y actualizar EXACT)", f);
    }
}
