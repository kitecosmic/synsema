//! Synsema core.
//!
//! Nació como port de `synsema/core/` de la implementación Python (el oráculo de paridad).
//! Orden de port: lexer -> tokens -> parser -> ast -> types -> interpreter.
//! Ese prototipo ya no existe: el Rust es la única implementación. Los `Port de synsema/….py` de
//! los encabezados de cada módulo nombran archivos que sólo están en la historia de git (se
//! retiraron en 77c0cda; `git show 77c0cda^:synsema/core/parser.py`). El oráculo de hoy es
//! `synsema-runtime/tests/it/reference_oracle.rs`: el camino de referencia contra los atajos.

pub mod addressable;
pub mod arrays;
pub mod ast;
pub mod ast_api;
pub mod builtin_arity;
pub mod audit_loc;
pub mod op_hold;
pub mod bundle;
pub mod bytesutil;
pub mod capscope;
pub mod clock;
pub mod codeintel;
pub mod csv;
pub mod deprecated;
pub mod flat_syntax;
mod inline_vec;
pub mod interpreter;
pub mod judge;
pub mod labels;
pub mod lexer;
// Los módulos que el cargador ya leyó (fuente + sus `use`), para `program_sha` del recibo.
pub mod loaded_modules;
#[cfg(feature = "native-tier")]
#[doc(hidden)]
pub mod native_tier;
pub mod math;
pub mod linear_regex;
#[cfg(target_arch = "x86_64")]
mod exp_f32;
pub mod matkernel;
pub mod number;
pub mod parser;
pub mod pattern_cache;
pub mod reflexes;
pub mod resolve;
pub mod rng;
pub mod modtable;
pub mod project;
pub mod run_scope;
pub mod rng_ziggurat;
pub mod stats;
pub mod synlist;
pub mod synmap;
/// R2: valores congelados que se leen desde varios hilos (specs/modelo-memoria-regiones.md).
pub mod frozen;
/// El montón propio (`Ref`/`RefMut` de listas y mapas, R1 de specs/modelo-memoria-regiones.md).
pub use synsema_heap as heap;
pub mod tabular;
/// v0.6.65: el storage físico de una tabla por columnas (`specs/v0.6.65-tablas-diseno.md`).
pub mod columns;
pub mod temporal;
pub mod route_meta;
pub mod secret;
/// v0.6.58 (M-r5-1): la pila que le queda al hilo (los de `serve` tienen 64 MB).
pub mod stack;
/// v0.6.46 (E6): el registro de la corrida para el recibo sellado.
pub mod sealed;
pub mod templates;
pub mod term_guard;
pub mod testgen;
pub mod tokens;
#[cfg(target_arch = "wasm32")]
pub mod wasm_limits;
pub mod types;
mod value_eq;
mod value_drop;
mod value_fmt;
mod value_send;
pub mod waiting;
