//! Synsema stdlib. Espeja `synsema/stdlib/`.
//! Capa 6 (http, database, cron) y capa 8 (server). templates vive en core
//! (acoplado al parser/intérprete).
//!
//! Feature `native` (default): los módulos que hablan con el SO — sockets
//! (http/server/ws/acme), threads de scheduler (cron) y drivers de base de datos
//! (database). Sin `native` (perfil wasm, `--no-default-features`) queda el
//! subconjunto PURO — el mismo lenguaje donde el entorno no otorga net/sql/serve;
//! http se reemplaza por el stub (blockchain_rpc compila entero, su red falla en
//! runtime con error claro). CI ancla este perfil contra wasm32-wasip1.

#[cfg(feature = "native")]
pub mod acme;
/// v0.6.42 — certificados administrados: cuenta reusada, uno por nombre, wildcard por DNS-01
/// con una task del programa, bajo demanda con `domain ask`.
#[cfg(feature = "native")]
pub mod acme_manager;
pub mod blockchain;
pub mod blockchain_abi;
pub mod blockchain_algorand;
pub mod blockchain_btc;
pub mod blockchain_btc_rpc;
pub mod blockchain_hd;
pub mod blockchain_rpc;
pub mod blockchain_solana;
pub mod captoken;
// CBOR + COSE_Sign1 mínimos, compartidos por `attest` (producir) y
// `attestation_verify` (consumir). Puro, sin deps.
pub mod cbor;
// `attest` — drivers de plataforma (nitro/tsm/dstack detrás de `cfg`, mock
// En todo SO) + la identidad de `serve --attested`. Compila al perfil puro.
pub mod attest;
// Driver `nitro-tpm` de `attest`: EC2 instance attestation hablando con el TPM (sin binarios
// externos). El dispositivo es Linux-only; el protocolo es puro y se prueba con un TPM simulado.
pub mod attest_nitrotpm;
// `groth16_verify` sobre BN254 (JSON de snarkjs tal cual). Puro, sin deps del SO.
pub mod zk;
// `attestation_verify` (nitro/mock con raíz pineada) y ruido determinista
// (laplace_noise/gaussian_noise). Puros, compilan al perfil wasm.
pub mod attestation;
// `attestation_verify` con `format: "sev-snp"`: reporte AMD + cadena VEK ← ASK/ASVK ← ARK con las
// raíces de AMD embebidas y pineadas. Puro, compila al perfil wasm.
pub mod attestation_snp;
// T9: `fetch`/`ws_connect` con `attested` — verificar el identity contra la clave del handshake.
pub mod attested_client;
pub mod privacy;
// V0.6.20 — archivos comprimidos: SÓLO native (extraer toca disco; en puro son stubs).
#[cfg(feature = "native")]
pub mod archive;
// v0.6.20 — criptografía genérica (ECDH/HKDF/AES-GCM, nombres WebCrypto). Pura.
pub mod crypto;
pub mod charts;
#[cfg(feature = "native")]
pub mod cron;
pub mod cronexpr;
#[cfg(feature = "native")]
pub mod database;
pub mod discovery;
pub mod hashing;
// Bits sobre enteros de 64 bits y `xor_bytes` (HB2, v0.6.44). Puro.
pub mod bits;
// v0.6.60: normalización Unicode (`nfc`, `nfd`, `nfkc`, `nfkd`). Pura.
pub mod unicode_norm;
// v0.6.60: regex con look-around y retroceso (`backtrack_*`), con tope de pasos por llamada. Pura.
pub mod backtrack;
pub mod ndarray_ops;
// v0.6.45 (B1, B2): gzip/gunzip, url_encode/url_decode.
pub mod encoding;
// v0.6.45 (B3): header(r, nombre) sin distinguir mayúsculas.
pub mod headers;
// v0.6.45 (B7): qr_matrix / qr_svg.
pub mod qr;
// v0.6.45 (B9): html_select / html_text / html_unescape.
pub mod html;
// v0.6.45 (B6): respaldo de fuente por glifo en svg_to_png/svg_to_pdf.
pub mod font_fallback;
/// Protocolo host↔intérprete (F2): capabilities que un embebedor OFRECE (http/kv/llm/log).
pub mod hostcap;
/// Lo puro del cliente HTTP, compartido por los dos transportes.
pub mod http_common;
#[cfg(feature = "native")]
pub mod http;
#[cfg(feature = "native")]
mod tls_policy;
#[cfg(not(feature = "native"))]
#[path = "http_stub.rs"]
pub mod http;
/// Si este build de la stdlib habla la red por sí mismo (`native`) o por el host (`http_stub`). Lo
/// leen los tests de `synsema-wasm` que miran el hook del host: con `cargo test --workspace` las
/// features se unifican y `native` queda prendida, así que esos tests sólo valen corridos con
/// `-p synsema-wasm` solo.
pub const NATIVE_TRANSPORT: bool = cfg!(feature = "native");
pub mod httpsig;
pub mod json;
pub mod json_exact;
pub mod mimetypes;
pub mod oidc;
/// `platform()` → `{os, arch}`, sin capability (un hecho del binario, como `args()`).
pub mod platform;
// El perfil puro como pared (stubs OS-facing compartidos por nativo `--profile pure` y wasm).
pub mod pure;
pub mod label_lists;
pub mod raster;
// v0.6.20 — parsers de texto de la plataforma. Puros.
pub mod toml_fmt;
/// v0.6.46 (F1): `tool_spec`, el catálogo de `llm_step` desde la firma.
pub mod tools;
pub mod xml;
pub mod respond;
/// Router + contrato de respuesta de `serve`, PUROS (compartidos con el handler-mode wasm).
pub mod routing;
pub mod secrets;
#[cfg(feature = "native")]
pub mod server;
/// v0.6.53 (G1): el socket donde escucha un `serve` (heredado, puerto compartido o bind común).
#[cfg(feature = "native")]
pub mod listen;
#[cfg(feature = "native")]
pub mod parquet_io;
pub mod spend;
pub mod webauth;
pub mod webauthn;
pub mod canonical;
pub mod didkey;
pub mod integrity;
pub mod receipt;
/// v0.6.46 (E6): el sobre HPKE de tamaño fijo del recibo sellado.
pub mod sealed;
/// Web Push (RFC 8030/8291/8292): `push_send` gateado por `net(host)` + `push_vapid_keys`
/// gateado por `random`. El cifrado y VAPID son puros; la red va por `http` (nativo).
pub mod webpush;
#[cfg(feature = "native")]
pub mod proc;
/// v0.6.58 (§3): ¿el `synsema.json` abierto es del usuario que corre? (lo registra el host nativo).
#[cfg(feature = "native")]
pub mod project_owner;
#[cfg(feature = "native")]
pub mod term;
#[cfg(feature = "native")]
pub mod watch;
#[cfg(feature = "native")]
pub mod ws;
/// v0.6.42 — `pipe()`: dos extremos de bytes en memoria (túneles, proxys, tests).
#[cfg(feature = "native")]
pub mod pipe;
