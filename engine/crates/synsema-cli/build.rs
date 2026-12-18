//! Hace que el binario reporte la versión del **release**, no el commit de main.
//!
//! `release.yml` setea `SYNSEMA_VERSION=<tag>` (p. ej. `v0.3.2`) al compilar el
//! binario oficial; el CLI lo lee con `option_env!`. `rerun-if-env-changed` fuerza
//! recompilar el CLI cuando ese valor cambia, así un `target` cacheado entre
//! releases no reusa una versión vieja.
fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        println!("cargo:rerun-if-changed=src/windows_pages.c");
        cc::Build::new()
            .include(std::env::var_os("DEP_MIMALLOC_INCLUDE_DIR").expect("mimalloc headers"))
            .file("src/windows_pages.c")
            .compile("synsema_pages");
    }
    println!("cargo:rerun-if-env-changed=SYNSEMA_VERSION");
}
