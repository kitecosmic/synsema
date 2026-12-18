//! Synsema CLI. Espeja `synsema/cli.py` y `__main__.py` (capa 11, en progreso).
//!
//! Subcomando de conformidad (nació como gate de paridad contra el oráculo Python, ya retirado):
//!
//!     synsema conform <archivo.syn>
//!
//! Ejecuta el programa y emite a STDOUT una sola línea JSON:
//!     {"ok": <bool>, "out": [<líneas de print>], "err": [<errores>]}
//! exit 0 siempre que pueda producir el JSON (el fallo del programa va en el JSON).
//! Exit != 0 sólo si el CLI no pudo (archivo ilegible / args inválidos), con el
//! motivo en STDERR. Nada más que el JSON va a STDOUT.

use std::process::ExitCode;

// El conform usa el motor (runtime): intérprete + modelo de seguridad cableado.
use synsema_capabilities::model::build_ceiling;
use synsema_runtime::daemon;
use synsema_runtime::engine::{
    repl, run_program_ceiled, run_program_ceiled_opts, run_program_report, run_source_ceiled, run_swarm_dump_ceiled,
    run_tests_ceiled, run_with_diagnostics_ceiled, TestReport,
};
use synsema_runtime::host::{self, Profile};
use synsema_runtime::serve::{run_serve_program_with_overrides, ServeOverrides};

// Windows: el allocator del sistema (HeapAlloc) cuesta 1,3–1,5× el de Linux en todo lo que pide
// memoria; con mimalloc la diferencia baja a 1,03–1,09× (specs/compute-rendimiento.md F1.13). Sólo
// este binario y sólo en Windows: en Linux no aporta, y wasm y las librerías no se tocan.
#[cfg(feature = "perf-diagnostics")]
mod perf_diagnostics;

#[cfg(all(windows, not(feature = "perf-diagnostics")))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod build;
mod bundle_out;
mod icns;
mod init_templates;
mod pe;
mod stdio;
mod synfide;
mod update;
mod get;
mod code;
mod sealed_receipt;

const USAGE: &str = "uso: synsema <conform [--swarm] [--flat] | serve [--secure] [--watch] [--port N] [--domain d1,d2] [--tls-auto <email> | --tls-cert <p> --tls-key <p>] [--bind addr] [--trust-proxy ip,cidr] [--health <path>] [--attested] [--auditor <auditor public key> [--receipt <ruta|fd:N>]] | run [--flat] [--explain] [--format human|json [--diagnostic]] [--provider <name>] [--attest] [--auditor <auditor public key> [--receipt <ruta|fd:N>] | --replay <recibo abierto> [--replay-any-program]] <archivo.syn | -> [-- args...] | receipt <open <recibo> --key <privada> | verify <recibo> | keygen [--hybrid] | signer-keygen --out <clave>> | test [-v] [--auditor <auditor public key> [--receipt <ruta|fd:N>]] <archivo|dir> | build <main.syn> -o <salida> [--include <p>]... [--engine-binary <ruta>] [--serve [--bind addr] ...] [--no-console] [--icon <svg|png|ico>] [--bundle [--name <n>] [--id <id>]] | check [--templates <dir>] | code <outline|symbol|refs|routes|caps|check|search|deps> [--json] | code --mcp | openapi [--out f] [--base-url URL] | tokens | ast | repl | daemon | init [dir] [--synfide | --pwa | --desktop] | get [--update <nombre>] [--accept <nombre>@<hash>]... | get --check | llm status [--json] | version | update> [--sandbox | --cap-set <list> | --deterministic] [--trusted <nombre=ruta>]... [--trusted-cap-set <list>] [--trusted-templates <nombre=dir>]... [--labels] [--jitless] [--profile native|pure] [--audit json|<ruta>|fd:N|unix:<ruta>] [--env-file <path> | --no-env-file] <archivo.syn>";

// `build_ceiling` (--sandbox/--cap-set → techo) vive en synsema-capabilities: lo comparten
// este binario y `synsema-wasm` (mismas flags, misma semántica en los dos front-ends).

/// Serializa un mapa (clave→string) como objeto JSON ordenado.
fn json_obj(pairs: Vec<(String, String)>) -> String {
    let map: std::collections::BTreeMap<String, String> = pairs.into_iter().collect();
    serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string())
}

/// Flags del HOST comunes a `run`/`test`/`conform`/`serve`/`build`: el techo
/// (`--sandbox`/`--cap-set`), el perfil (`--profile`), el audit (`--audit`), el `.env`
/// (`--env-file`/`--no-env-file`), el `--` que separa los argumentos del programa y el
/// `--filename` interno de `run -`. UN parser para todos (hasta v0.6.13 había cuatro
/// copias con tres políticas distintas de flag desconocido). Lo que no es del host queda
/// en `rest`, en orden, para que cada subcomando parsee lo suyo.
#[derive(Default, Debug, Clone)]
pub(crate) struct HostFlags {
    pub sandbox: bool,
    pub cap_set: Option<String>,
    pub profile: Option<String>,
    pub audit: Option<String>,
    /// v0.6.20 — `--deterministic`: perfil puro + techo sólo `stdout` (ni `time` ni `random`).
    pub deterministic: bool,
    /// `--labels`: etiquetas de flujo de información (`private`/`declassify`)
    /// Encendidas en todos los intérpretes del proceso. `serve --attested` las enciende solo.
    pub labels: bool,
    /// F4.2: `--jitless` (como `node --jitless`): sin el nivel nativo, todo en la VM. No apaga
    /// ningún chequeo; lo decide `main` antes de instalar el nivel (ver `jitless_requested`).
    pub jitless: bool,
    /// v0.6.46 (E3b): `--trusted nombre=ruta` (repetible), los módulos de confianza que el
    /// programa importa con `use "trusted:nombre"`, y `--trusted-cap-set`, su techo.
    pub trusted: Vec<(String, String)>,
    pub trusted_cap_set: Option<String>,
    /// v0.6.50 (D): `--trusted-templates nombre=dir` (repetible), los templates de una tool.
    pub trusted_templates: Vec<(String, String)>,
    pub filename: Option<String>,
    pub program_args: Vec<String>,
    pub rest: Vec<String>,
}

/// v0.6.50 (E-a): los avisos de un techo (`ceiling_warnings`), por stderr al arrancar.
fn warn_ceiling(c: Option<&[synsema_capabilities::model::Capability]>, flag: &str) {
    for w in synsema_capabilities::model::ceiling_warnings(c.unwrap_or_default(), flag) {
        eprintln!("{}", w);
    }
}

impl HostFlags {
    /// El techo del host (`build_ceiling`), o el error de uso ya impreso.
    fn ceiling(&self, cmd: &str) -> Result<Option<Vec<synsema_capabilities::model::Capability>>, ExitCode> {
        if self.deterministic {
            return Ok(Some(synsema_capabilities::model::build_ceiling_deterministic()));
        }
        match build_ceiling(self.sandbox, self.cap_set.as_deref()) {
            Ok(c) => {
                warn_ceiling(c.as_deref(), "--cap-set");
                Ok(c)
            }
            Err(e) => {
                eprintln!("synsema {}: {}", cmd, e);
                Err(ExitCode::from(2))
            }
        }
    }

    /// Fija el perfil del PROCESO (`--profile`), validando el nombre.
    fn apply_profile(&self, cmd: &str) -> Result<Profile, ExitCode> {
        let p = match self.profile.as_deref() {
            None if self.deterministic => Profile::Pure,
            None => Profile::Native,
            Some(name) => match Profile::parse(name) {
                Some(p) => p,
                None => {
                    eprintln!("synsema {}: --profile must be 'native' or 'pure', got '{}'", cmd, name);
                    return Err(ExitCode::from(2));
                }
            },
        };
        if self.deterministic && p != Profile::Pure {
            eprintln!("synsema {}: --deterministic runs the pure profile; drop --profile native", cmd);
            return Err(ExitCode::from(2));
        }
        host::set_profile(p);
        if self.labels {
            host::set_labels(true);
            // v0.6.47 (T1): sin techo, quien corre el binario escribió el programa y es el dueño del
            // dato: el corte de etiquetas le dice el sitio y el remedio. Con un techo el código no es
            // de confianza (el de un modelo, típicamente) y su stderr vuelve al modelo: texto fijo, y
            // el detalle sólo en el recibo sellado. Sin un flag que lo fuerce con techo.
            let ceiling = self.sandbox || self.cap_set.is_some() || self.deterministic || !self.trusted.is_empty();
            host::set_labels_detail_to_program(matches!(cmd, "run" | "test") && !ceiling);
        }
        self.apply_trusted(cmd)?;
        Ok(p)
    }

    /// v0.6.46 (E3b): lee los módulos de `--trusted` (el programa no ve la ruta) y fija su techo.
    fn apply_trusted(&self, cmd: &str) -> Result<(), ExitCode> {
        if self.trusted.is_empty() {
            if self.trusted_cap_set.is_some() || !self.trusted_templates.is_empty() {
                eprintln!("synsema {}: --trusted-cap-set and --trusted-templates go with the modules of --trusted; pass --trusted name=./file.syn too", cmd);
                return Err(ExitCode::from(2));
            }
            return Ok(());
        }
        // v0.6.50 (B): bajo `serve` cada worker reconstruye la tool colgada de SU base de confianza y la
        // envuelve con SU hook (`GlobalVal::TrustedTask`), como `run`.
        if cmd != "run" && cmd != "test" && cmd != "serve" {
            eprintln!("synsema {}: --trusted runs under `synsema run`, `synsema test` and `synsema serve`", cmd);
            return Err(ExitCode::from(2));
        }
        let mut modules: Vec<(String, String)> = Vec::new();
        for (name, path) in &self.trusted {
            if modules.iter().any(|(n, _)| n == name) {
                eprintln!("synsema {}: --trusted {}: the name is given twice", cmd, name);
                return Err(ExitCode::from(2));
            }
            match std::fs::read_to_string(path) {
                Ok(src) => modules.push((name.clone(), src)),
                Err(e) => {
                    eprintln!("synsema {}: --trusted {}: cannot read {}: {}", cmd, name, path, e);
                    return Err(ExitCode::from(2));
                }
            }
        }
        // v0.6.50 (D): los templates de cada tool se leen ahora, antes de que corra el programa.
        let mut templates: Vec<(String, Vec<(String, String)>)> = Vec::new();
        for (name, dir) in &self.trusted_templates {
            if !modules.iter().any(|(n, _)| n == name) {
                eprintln!("synsema {}: --trusted-templates {}: there is no --trusted {}=… to give them to", cmd, name, name);
                return Err(ExitCode::from(2));
            }
            if templates.iter().any(|(n, _)| n == name) {
                eprintln!("synsema {}: --trusted-templates {}: the name is given twice", cmd, name);
                return Err(ExitCode::from(2));
            }
            let files = match synsema_core::templates::read_template_dir(std::path::Path::new(dir)) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("synsema {}: --trusted-templates {}: cannot read {}: {}", cmd, name, dir, e);
                    return Err(ExitCode::from(2));
                }
            };
            templates.push((name.clone(), files));
        }
        let ceiling = match self.trusted_cap_set.as_deref() {
            None => None,
            Some(spec) => match build_ceiling(false, Some(spec)) {
                Ok(c) => {
                    warn_ceiling(c.as_deref(), "--trusted-cap-set");
                    c
                }
                Err(e) => {
                    eprintln!("synsema {}: --trusted-cap-set: {}", cmd, e.trim_start_matches("--cap-set: "));
                    return Err(ExitCode::from(2));
                }
            },
        };
        host::set_trusted(host::Trusted { modules, ceiling, templates });
        Ok(())
    }

    /// Instala el sink de audit (`--audit`), y el colector si el subcomando va a emitir
    /// un informe JSON (`run --format json`).
    fn apply_audit(&self, cmd: &str, collect: bool) -> Result<(), ExitCode> {
        // v0.6.20 — `SYNSEMA_AUDIT` (environ del proceso) enciende el sink sin flag; el flag gana.
        let dest = self.audit.clone().or_else(audit::env_dest);
        if dest.is_none() && !collect {
            return Ok(());
        }
        if let Err(e) = audit::install(dest.as_deref(), collect) {
            eprintln!("synsema {}: {}", cmd, e);
            return Err(ExitCode::from(2));
        }
        Ok(())
    }
}

/// Separa los flags del host de `args` (los que siguen al subcomando). Un valor de flag
/// nunca puede empezar con `--` (`run --cap-set --sandbox` era un error confuso).
pub(crate) fn take_host_flags(cmd: &str, args: &[String]) -> Result<HostFlags, ExitCode> {
    let mut h = HostFlags::default();
    let mut i = 0;
    let need_value = |flag: &str, v: Option<&String>| -> Result<String, ExitCode> {
        match v {
            Some(v) if !v.starts_with("--") => Ok(v.clone()),
            _ => {
                eprintln!("synsema {}: {} requires a value", cmd, flag);
                Err(ExitCode::from(2))
            }
        }
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--" => {
                h.program_args.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--no-env-file" => std::env::set_var("SYNSEMA_ENV_FILE", ""),
            "--env-file" => {
                let v = need_value("--env-file", args.get(i + 1))?;
                std::env::set_var("SYNSEMA_ENV_FILE", v);
                i += 1;
            }
            "--sandbox" => h.sandbox = true,
            "--deterministic" => h.deterministic = true,
            "--labels" => h.labels = true,
            "--trusted" => {
                let v = need_value("--trusted", args.get(i + 1))?;
                match v.split_once('=') {
                    Some((n, p)) if !n.is_empty() && !p.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') => {
                        h.trusted.push((n.to_string(), p.to_string()))
                    }
                    _ => {
                        eprintln!("synsema {}: --trusted takes name=path (a name of letters, digits, '_' or '-'), e.g. --trusted tools=./tools.syn", cmd);
                        return Err(ExitCode::from(2));
                    }
                }
                i += 1;
            }
            "--trusted-cap-set" => {
                h.trusted_cap_set = Some(need_value("--trusted-cap-set", args.get(i + 1))?);
                i += 1;
            }
            "--trusted-templates" => {
                let v = need_value("--trusted-templates", args.get(i + 1))?;
                match v.split_once('=') {
                    Some((n, p)) if !n.is_empty() && !p.is_empty() => h.trusted_templates.push((n.to_string(), p.to_string())),
                    _ => {
                        eprintln!("synsema {}: --trusted-templates takes name=dir, e.g. --trusted-templates tools=./tools-templates", cmd);
                        return Err(ExitCode::from(2));
                    }
                }
                i += 1;
            }
            "--jitless" => h.jitless = true,
            "--cap-set" => {
                h.cap_set = Some(need_value("--cap-set", args.get(i + 1))?);
                i += 1;
            }
            "--profile" => {
                h.profile = Some(need_value("--profile", args.get(i + 1))?);
                i += 1;
            }
            "--audit" => {
                h.audit = Some(need_value("--audit", args.get(i + 1))?);
                i += 1;
            }
            "--filename" => {
                h.filename = Some(need_value("--filename", args.get(i + 1))?);
                i += 1;
            }
            _ => {
                if let Some(p) = a.strip_prefix("--env-file=") {
                    std::env::set_var("SYNSEMA_ENV_FILE", p);
                } else if let Some(p) = a.strip_prefix("--cap-set=") {
                    h.cap_set = Some(p.to_string());
                } else if let Some(p) = a.strip_prefix("--profile=") {
                    h.profile = Some(p.to_string());
                } else if let Some(p) = a.strip_prefix("--audit=") {
                    h.audit = Some(p.to_string());
                } else if let Some(p) = a.strip_prefix("--filename=") {
                    h.filename = Some(p.to_string());
                } else {
                    h.rest.push(args[i].clone());
                }
            }
        }
        i += 1;
    }
    if h.sandbox && h.cap_set.is_some() {
        eprintln!("synsema {}: --sandbox and --cap-set are mutually exclusive; choose one", cmd);
        return Err(ExitCode::from(2));
    }
    if h.deterministic && (h.sandbox || h.cap_set.is_some()) {
        eprintln!(
            "synsema {}: --deterministic already fixes the ceiling (stdout only, no time/random); drop --sandbox/--cap-set",
            cmd
        );
        return Err(ExitCode::from(2));
    }
    Ok(h)
}

/// Sink de `--audit json|<ruta>|fd:N` + colector del informe `--format json`. Una línea
/// JSON por chequeo (misma forma que `syn.run().audit` en wasm, más `ts`/`context`/
/// `file`/`line`), y una línea `{"summary": …}` al terminar.
mod audit {
    /// Knobs del HOST que lee el CLI (espejo de `LLM_ENV_VARS`/`SERVE_ENV_VARS`…): el test
    /// anti-rot `env_example_in_sync_with_engine_knobs` los cruza con el `.env.example` de `init`.
    #[cfg(test)]
    pub const HOST_ENV_VARS: &[&str] = &["SYNSEMA_AUDIT", "SYNSEMA_MODULE_CACHE", "SYNSEMA_SAFE_PROJECT"];

    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    use synsema_capabilities::model::audit_sink::{self, AuditEvent};

    struct Sink {
        writer: Option<Mutex<Box<dyn Write + Send>>>,
        collect: Option<Mutex<Vec<serde_json::Value>>>,
        granted: AtomicUsize,
        denied: AtomicUsize,
        /// v0.6.54 (R2-3 de la ronda 2): las entradas que no entraron en la copia del informe.
        dropped: AtomicUsize,
        /// v0.6.54 (R3-2 de la ronda 3): los bytes de las entradas que sí entraron.
        collected_bytes: AtomicUsize,
    }

    /// v0.6.54 (R2-3 de la ronda 2): cuántas entradas del audit van en el informe de
    /// `run --format json` (unos 11 MB). Cada chequeo de permiso es una entrada, así que un programa
    /// sano que lee 100 000 veces un archivo permitido las juntaba todas en memoria y en el JSON. Lo
    /// demás se cuenta en `audit_dropped`; `--audit <ruta>` sigue escribiéndolas todas.
    pub const REPORT_AUDIT_MAX: usize = 50_000;

    /// v0.6.54 (R3-2 de la ronda 3): y cuántos bytes (la mitad de los 32 MB que lee `run_program`).
    /// Una entrada lleva su scope dos veces, y con una ruta larga pesa más de 1 KB: 50 000 eran
    /// 52 MB y el informe entero se perdía. Así sólo lo que el programa imprime puede llenarlo.
    pub const REPORT_AUDIT_MAX_BYTES: usize = 16 * 1024 * 1024;

    static SINK: OnceLock<Arc<Sink>> = OnceLock::new();

    fn event_json(ev: &AuditEvent<'_>) -> serde_json::Value {
        serde_json::json!({
            "ts": ev.ts,
            "context": ev.context,
            "capability": ev.entry.capability.to_string(),
            "granted": ev.entry.granted,
            "source": ev.entry.source,
            "reason": ev.entry.reason,
            "origin": ev.entry.origin,
            "file": ev.file,
            "line": ev.line,
        })
    }

    /// v0.6.20 — `SYNSEMA_AUDIT` del environ (misma sintaxis que `--audit`): la forma de
    /// encender el audit en un contenedor sin tocar la línea de comando.
    pub fn env_dest() -> Option<String> {
        std::env::var("SYNSEMA_AUDIT").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }
    pub fn install(dest: Option<&str>, collect: bool) -> Result<(), String> {
        let writer: Option<Box<dyn Write + Send>> = match dest {
            None => None,
            Some("json") => Some(Box::new(std::io::stderr())),
            Some(fd) if fd.starts_with("fd:") => {
                let n: i32 = fd[3..].parse().map_err(|_| format!("--audit: invalid fd '{}'", fd))?;
                #[cfg(unix)]
                {
                    use std::os::unix::io::FromRawFd;
                    if n < 3 {
                        return Err("--audit fd:N needs N >= 3 (0-2 are stdin/stdout/stderr)".to_string());
                    }
                    Some(Box::new(unsafe { std::fs::File::from_raw_fd(n) }))
                }
                #[cfg(not(unix))]
                {
                    let _ = n;
                    return Err("--audit fd:N is only available on Unix; use --audit <path> or --audit json".to_string());
                }
            }
            // v0.6.20 — `unix:<ruta>`: un socket Unix ya escuchando (el runner): streaming
            // línea a línea y backpressure del kernel, sin cola ni reintentos en el motor.
            Some(sock) if sock.starts_with("unix:") => {
                let path = &sock[5..];
                #[cfg(unix)]
                {
                    Some(Box::new(std::os::unix::net::UnixStream::connect(path).map_err(|e| {
                        format!("--audit: cannot connect to unix socket {}: {} (is the collector listening?)", path, e)
                    })?))
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    return Err("--audit unix:<path> is only available on Unix; use --audit <path> or --audit json".to_string());
                }
            }
            Some(path) => Some(Box::new(
                std::fs::File::create(path).map_err(|e| format!("--audit: cannot create {}: {}", path, e))?,
            )),
        };
        let sink = Arc::new(Sink {
            writer: writer.map(Mutex::new),
            collect: if collect { Some(Mutex::new(Vec::new())) } else { None },
            granted: AtomicUsize::new(0),
            denied: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
            collected_bytes: AtomicUsize::new(0),
        });
        if SINK.set(sink.clone()).is_err() {
            return Err("--audit: the audit sink is already installed".to_string());
        }
        let s = sink;
        audit_sink::install(Box::new(move |ev: &AuditEvent<'_>| {
            if ev.entry.granted {
                s.granted.fetch_add(1, Ordering::Relaxed);
            } else {
                s.denied.fetch_add(1, Ordering::Relaxed);
            }
            let v = event_json(ev);
            if let Some(w) = &s.writer {
                if let Ok(mut w) = w.lock() {
                    let _ = writeln!(w, "{}", v);
                    let _ = w.flush();
                }
            }
            if let Some(c) = &s.collect {
                if let Ok(mut c) = c.lock() {
                    // Bajo el lock del `Vec`: el contador de bytes no necesita más.
                    let n = v.to_string().len();
                    let used = s.collected_bytes.load(Ordering::Relaxed);
                    if c.len() < REPORT_AUDIT_MAX && used + n <= REPORT_AUDIT_MAX_BYTES {
                        s.collected_bytes.store(used + n, Ordering::Relaxed);
                        c.push(v);
                    } else {
                        s.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
        Ok(())
    }

    /// La línea final `{"summary": {"granted", "denied", "exit"}}` (si hay writer).
    pub fn summary(exit: i32) {
        if let Some(s) = SINK.get() {
            if let Some(w) = &s.writer {
                if let Ok(mut w) = w.lock() {
                    let _ = writeln!(
                        w,
                        "{}",
                        serde_json::json!({"summary": {
                            "granted": s.granted.load(Ordering::Relaxed),
                            "denied": s.denied.load(Ordering::Relaxed),
                            "exit": exit,
                        }})
                    );
                    let _ = w.flush();
                }
            }
        }
    }

    /// v0.6.54 (R2-3): las entradas que no entraron en el informe.
    pub fn dropped() -> usize {
        SINK.get().map(|s| s.dropped.load(Ordering::Relaxed)).unwrap_or(0)
    }

    /// Las entradas colectadas (para `run --format json`).
    pub fn collected() -> Vec<serde_json::Value> {
        SINK.get()
            .and_then(|s| s.collect.as_ref())
            .and_then(|c| c.lock().ok().map(|c| c.clone()))
            .unwrap_or_default()
    }
}

/// Un binario de `synsema build` en MODO PROGRAMA: todo `argv` es del programa
/// (`args()`), el techo y el perfil son los horneados, el bundle queda montado como
/// overlay de lectura. `--engine` como primer argumento devuelve el CLI del motor.
fn run_bundled(bundle: synsema_core::bundle::Bundle, program_args: Vec<String>) -> ExitCode {
    let manifest = bundle.manifest.clone();
    let profile = Profile::parse(&manifest.profile).unwrap_or(Profile::Native);
    host::set_profile(profile);
    host::set_program_args(program_args);
    // v0.6.20 — audit del binario: `SYNSEMA_AUDIT` del operador o el `--audit` horneado.
    if let Some(dest) = audit::env_dest().or_else(|| manifest.audit.clone()) {
        if let Err(e) = audit::install(Some(&dest), false) {
            eprintln!("synsema: {}", e);
            return ExitCode::from(2);
        }
    }
    let ceiling = match manifest.ceiling.as_deref() {
        None => None,
        Some("sandbox") => match build_ceiling(true, None) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("synsema: bundle corrupt (ceiling): {}", e);
                return ExitCode::from(1);
            }
        },
        Some(list) => match build_ceiling(false, Some(list)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("synsema: bundle corrupt (ceiling): {}", e);
                return ExitCode::from(1);
            }
        },
    };
    let source = match bundle.get(&manifest.main) {
        Some(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        None => {
            eprintln!("synsema: bundle corrupt (main '{}' missing)", manifest.main);
            return ExitCode::from(1);
        }
    };
    let filename = manifest.main.clone();
    if !synsema_core::bundle::mount(bundle) {
        eprintln!("synsema: bundle already mounted");
        return ExitCode::from(1);
    }
    let source = if filename.ends_with(".fsyn") { synsema_core::flat_syntax::translate_flat(&source) } else { source };
    // `synsema build --serve`: el runtime de `synsema serve` con los flags horneados. Bloquea
    // mientras el server corra (Ctrl-C = shutdown ordenado, exit 0); exit 1 si no levanta.
    if manifest.mode == synsema_core::bundle::BundleMode::Serve {
        let Some(s) = manifest.serve.clone() else {
            eprintln!("synsema: bundle corrupt (serve settings missing)");
            return ExitCode::from(1);
        };
        let mut ov = ServeOverrides {
            port: s.port,
            domains: s.domains,
            tls_auto_email: s.tls_auto,
            tls_cert: s.tls_cert,
            tls_key: s.tls_key,
            bind: Some(s.bind),
            trust_proxy: None,
            ceiling: None,
            attested: false,
            auditor: None,
            receipt: None,
            sealed_bytes: None,
        };
        // v0.6.46 (E6-h): el auditor no se hornea; el binario lo toma de `SYNSEMA_AUDITOR_KEY`, como
        // `synsema serve` (si el host lo puso, que no se ignore en silencio).
        match sealed_receipt::serve_from_flags(None, &None) {
            Ok(Some((key, size))) => {
                ov.auditor = Some(key);
                ov.sealed_bytes = Some(size);
            }
            Ok(None) => {}
            Err(code) => return code,
        }
        // Igual que `synsema serve --sandbox`: un server necesita `serve` además del techo.
        ov.ceiling = match (ceiling, manifest.ceiling.as_deref()) {
            (Some(mut c), Some("sandbox")) => {
                c.push(synsema_capabilities::model::Capability::new(synsema_capabilities::model::CapabilityType::Serve, None));
                Some(c)
            }
            (c, _) => c,
        };
        let result = run_serve_program_with_overrides(&source, &filename, s.secure, ov);
        for e in &result.errors {
            eprintln!("{}", e);
        }
        // v0.6.45 (A5): un `exit(code)` antes de escuchar decide el código, como en `run`.
        return ExitCode::from(run_exit_code(&result));
    }
    // Ronda 1 (E6-B6): un bundle en modo `run` también lee `SYNSEMA_AUDITOR_KEY` (los de `serve` ya
    // lo hacían): con auditor, el recibo sale (a stderr) antes que la salida, como `synsema run`.
    let auditor = match sealed_receipt::from_flags("run", None, None) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let result = match &auditor {
        Some(a) => {
            a.install();
            let result = run_program_ceiled_opts(&source, &filename, ceiling, false);
            if let Err(code) = emit_receipt(a, None) {
                return code;
            }
            result
        }
        None => {
            synsema_core::interpreter::LIVE_STDOUT.store(true, std::sync::atomic::Ordering::Relaxed);
            run_program_ceiled(&source, &filename, ceiling)
        }
    };
    for line in &result.output {
        println!("{}", line);
    }
    for e in &result.errors {
        eprintln!("{}", e);
    }
    ExitCode::from(run_exit_code(&result))
}

/// v0.6.42 — el código de salida de una corrida: el de `exit(code)` si el programa lo pidió,
/// si no 0 / 1 como siempre.
fn run_exit_code(result: &synsema_core::interpreter::RunResult) -> u8 {
    match result.exit_code {
        Some(c) => c as u8,
        None if result.success => 0,
        None => 1,
    }
}

/// F4.2: `--jitless` entre los flags del CLI (antes de un `--`: lo de después es del programa), o
/// `serve --attested`, que es el modo endurecido (el nivel nativo no se instala: menos superficie
/// en lo que se atestigua). Como `node --jitless`: no hay variable de entorno.
fn jitless_requested(args: &[String]) -> bool {
    let flags: Vec<&str> = args.iter().skip(1).map(String::as_str).take_while(|a| *a != "--").collect();
    let sub = flags.iter().copied().find(|a| *a != "--engine");
    flags.contains(&"--jitless") || (sub == Some("serve") && flags.contains(&"--attested"))
}

fn main() -> ExitCode {
    // Evita comprometer páginas grandes enteras por cada clase y trabajador.
    #[cfg(windows)]
    {
        unsafe extern "C" {
            fn synsema_configure_pages();
        }
        // SAFETY: sin argumentos ni punteros, al inicio antes de crear hilos.
        unsafe { synsema_configure_pages() };
    }
    // Antes del primer print: una salida sin lector nunca es un pánico (stdio.rs).
    stdio::install_broken_pipe_guard();
    #[cfg(feature = "perf-diagnostics")]
    let _report = perf_diagnostics::Report;
    // v0.6.52 (ronda 3, B1): heredado ignorado, `run` perdía el código de salida y un hijo aislado
    // se esperaba hasta el timeout.
    synsema_isolate::default_sigchld();
    // v0.6.53 (G1): los sockets de la activación por socket de systemd, antes de cualquier hilo o
    // hijo (se marcan para que ningún hijo los herede).
    synsema_stdlib::listen::adopt_inherited();
    // v0.6.58 (§3): el chequeo del dueño de `synsema.json`, para todo comando que lo lea (`code`,
    // `build`, `get`, …), no sólo los que pasan por `project_preflight`.
    synsema_stdlib::project_owner::install();
    let mut args: Vec<String> = std::env::args().collect();
    // F4: el nivel nativo para lo caliente (no cambia lo observable; ver synsema-jit), salvo con
    // `--jitless` o `serve --attested`: ahí no se crea el JIT (ni memoria ejecutable).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if !jitless_requested(&args) {
        synsema_jit::install();
    }

    // `--engine` como primer argumento: el CLI del motor, en cualquier binario (en uno
    // de `synsema build` es la ÚNICA forma de llegar al motor; en `synsema` es un
    // prefijo no-op para que los scripts sean uniformes). Sin `--engine`, un binario
    // con bundle corre su programa; uno sin bundle es el CLI de siempre.
    let engine_prefix = args.get(1).map(|a| a == "--engine").unwrap_or(false);
    if engine_prefix {
        args.remove(1);
        // Un build `--no-console` (subsistema GUI) usado como CLI: que se vea en la consola
        // del padre si la hay (cmd/PowerShell); sin consola padre no cambia nada.
        stdio::attach_parent_console();
    }
    // v0.6.45 (A6): sin consola (un build `--no-console` en modo programa), los hijos con pipes de
    // `run`/`proc_spawn`/`run_program` se crean sin ventana.
    synsema_capabilities::secure::set_child_no_window(!stdio::has_console());
    if !engine_prefix {
        match std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|p| synsema_core::bundle::detect(&p))
        {
            Ok(synsema_core::bundle::Detected::Plain) => {}
            Ok(synsema_core::bundle::Detected::Bundle(b)) => {
                return run_bundled(b, args.iter().skip(1).cloned().collect());
            }
            Err(e) => {
                eprintln!("synsema: {}", e);
                return ExitCode::from(1);
            }
        }
    }

    match args.get(1).map(String::as_str) {
        Some("conform") => cmd_conform(&args),
        Some("build") => match take_host_flags("build", &args[2..]) {
            Ok(h) => on_engine_stack(|| build::cmd_build(h)),
            Err(code) => code,
        },
        Some("serve") => cmd_serve(&args),
        Some("run") => cmd_run(&args),
        // v0.6.46 (E6): abrir/verificar un recibo sellado y crear las claves de un auditor.
        Some("receipt") => sealed_receipt::cmd_receipt(&args),
        Some("test") => cmd_test(&args),
        Some("check") => on_engine_stack(|| cmd_check(&args)),
        Some("code") => on_engine_stack(|| code::cmd_code(&args)),
        Some("openapi") => on_engine_stack(|| cmd_openapi(&args)),
        Some("tokens") => cmd_tokens(&args),
        Some("ast") => on_engine_stack(|| cmd_ast(&args)),
        // B-r8-1 (v0.6.58): el REPL corría en el hilo principal (1 MB en Windows) sin avisar su
        // pila: una recursión de 20 llamadas con un cuerpo frío lo tumbaba.
        Some("repl") => on_engine_stack(|| {
            update::notify_if_outdated();
            repl();
            ExitCode::SUCCESS
        }),
        Some("daemon") => cmd_daemon(&args),
        Some("init") => cmd_init(&args),
        Some("llm") => cmd_llm(&args),
        Some("judge") => cmd_judge(&args),
        Some("get") => on_engine_stack(|| get::cmd_get(&args[2..])),
        Some("update") => update::cmd_update(),
        // v0.6.49 (B5): `--help` era "subcomando desconocido"; ahora da el uso, a stdout y con 0.
        Some("help") | Some("--help") | Some("-h") => {
            println!("{}", USAGE);
            ExitCode::SUCCESS
        }
        Some("version") | Some("--version") | Some("-V") => {
            println!("Synsema {}", update::current_version());
            update::notify_if_outdated();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("subcomando desconocido: '{}'. Disponibles: init, conform, serve, run, test, build, check, code, openapi, tokens, ast, repl, daemon, llm, get, version, update, help", other);
            ExitCode::from(2)
        }
        None => {
            eprintln!("{}", USAGE);
            ExitCode::from(2)
        }
    }
}

/// Corre un subcomando que parsea fuera del motor (check, code, openapi, ast, build) en un hilo
/// con la pila del motor. En el hilo principal (1 MB en Windows) un programa con ~90 niveles de
/// anidamiento desbordaba la pila, y bastaba con que estuviera en la misma carpeta: `check` parsea
/// la carpeta para los avisos de capabilities (v0.6.52). `run`/`test`/`serve` ya tienen su hilo.
fn on_engine_stack<F: FnOnce() -> ExitCode + Send>(f: F) -> ExitCode {
    std::thread::scope(|s| {
        match std::thread::Builder::new()
            .stack_size(synsema_runtime::engine::INTERP_STACK_SIZE)
            .spawn_scoped(s, || {
                // v0.6.58: el guardián de recursión mira la pila real de este hilo (ver `stack.rs`).
                synsema_core::stack::enter_thread(synsema_runtime::engine::INTERP_STACK_SIZE);
                f()
            })
            .expect("no se pudo crear el hilo del motor")
            .join()
        {
            Ok(code) => code,
            Err(p) => std::panic::resume_unwind(p),
        }
    })
}

/// Escribe UN archivo del scaffold con el patrón conffiles. Devuelve `true` si lo creó.
///
/// Existir NO alcanza para decidir: hay que saber SI es tuyo. Se compara el sha256 del
/// disco contra el contenido actual y contra los históricos (`InitFile::past`) — así un
/// archivo de fábrica pero viejo recibe las novedades en vez de quedar congelado para
/// siempre, y uno con ediciones tuyas jamás se pisa.
fn scaffold_file(base: &std::path::Path, f: &init_templates::InitFile) -> Result<bool, ExitCode> {
    let path = base.join(f.name);
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            eprintln!("init: no se pudo crear {}: {}", parent.display(), e);
            return Err(ExitCode::from(1));
        }
    }
    let disk = std::fs::read(&path).ok();
    let action = match disk.as_deref() {
        None => InitAction::Write,
        Some(bytes) => {
            let h = crate::update::sha256_hex(bytes);
            if h == crate::update::sha256_hex(f.content.as_bytes()) {
                InitAction::UpToDate
            } else if f.past.contains(&h.as_str()) {
                InitAction::Refresh
            } else {
                InitAction::KeepYours
            }
        }
    };
    match action {
        InitAction::UpToDate => {
            println!("init: {} ya está al día", path.display());
            Ok(false)
        }
        InitAction::KeepYours => {
            // Patrón conffiles (apt/pacman): tu versión se conserva y la nueva
            // aterriza al lado, para que puedas ver la diferencia. Sin el `.new`
            // el usuario nunca se entera de qué se perdió.
            let new_path = base.join(format!("{}.new", f.name));
            if let Err(e) = std::fs::write(&new_path, f.content) {
                eprintln!("init: no se pudo escribir {}: {}", new_path.display(), e);
                return Err(ExitCode::from(1));
            }
            println!(
                "init: ⚠ {} tiene cambios tuyos — se conserva; la versión nueva quedó en {}",
                path.display(),
                new_path.display()
            );
            Ok(false)
        }
        InitAction::Write | InitAction::Refresh => match std::fs::write(&path, f.content) {
            Ok(()) => {
                if matches!(action, InitAction::Refresh) {
                    println!("init: {} actualizado (estaba sin ediciones tuyas)", path.display());
                    Ok(false)
                } else {
                    println!("init: {} creado", path.display());
                    Ok(true)
                }
            }
            Err(e) => {
                eprintln!("init: no se pudo escribir {}: {}", path.display(), e);
                Err(ExitCode::from(1))
            }
        },
    }
}

/// v0.6.58 (§3, I1, I2): `synsema.json` con la versión de este motor y sin módulos, **sólo si no
/// existe**. No es un `InitFile`: es del proyecto desde que se escribe (lo edita `get`), así que no
/// hay versiones de fábrica que refrescar ni un `.new` al lado. `create_new` no pisa uno que
/// apareció entre la consulta y la escritura.
fn init_project_manifest(base: &std::path::Path) -> Result<bool, ExitCode> {
    let path = base.join("synsema.json");
    let (a, b, c) = synsema_core::project::engine_version();
    let text = format!("{{\n  \"synsema\": \"{}.{}.{}\",\n  \"modules\": {{}}\n}}\n", a, b, c);
    let mut f = match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            println!("init: {} ya existe (no se toca)", path.display());
            return Ok(false);
        }
        Err(e) => {
            eprintln!("init: no se pudo escribir {}: {}", path.display(), e);
            return Err(ExitCode::from(1));
        }
    };
    if let Err(e) = std::io::Write::write_all(&mut f, text.as_bytes()) {
        eprintln!("init: no se pudo escribir {}: {}", path.display(), e);
        return Err(ExitCode::from(1));
    }
    println!("init: {} creado", path.display());
    Ok(true)
}

/// Los PNG de la PWA, DERIVADOS de `public/icon.svg` con el rasterizador del motor
/// (la misma fuente embebida que `svg_to_png`; sin herramientas externas). Regla:
/// - `icon.svg` de fábrica y los tres PNG presentes → nada que hacer;
/// - `icon.svg` editado por el usuario, o algún PNG faltante → se (re)generan los tres
///   (los PNG son derivados: "editá el svg y volvé a correr init" es el contrato);
/// - sin `icon.svg` → no se toca nada (el usuario trajo sus PNG y se dice).
fn pwa_icons(base: &std::path::Path) -> Result<String, String> {
    let mut generated: Vec<&str> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    for (src, factory_svg) in init_templates::PWA_ICON_SOURCES {
        let outputs: Vec<(&str, u32)> = init_templates::PWA_ICONS
            .iter()
            .filter(|(s, _, _)| *s == src)
            .map(|(_, out, px)| (*out, *px))
            .collect();
        let svg_path = base.join(src);
        let svg = match std::fs::read_to_string(&svg_path) {
            Ok(s) => s,
            Err(_) => {
                notes.push(format!(
                    "{} no está — no se generan {} (traé los tuyos)",
                    src,
                    outputs.iter().map(|(o, _)| o.trim_start_matches("public/")).collect::<Vec<_>>().join(", ")
                ));
                continue;
            }
        };
        let factory = svg == factory_svg;
        let all_present = outputs.iter().all(|(o, _)| base.join(o).is_file());
        if factory && all_present {
            continue;
        }
        for (out, px) in outputs {
            let png = synsema_stdlib::raster::render_svg_png(&svg, px, px)
                .map_err(|e| format!("no se pudo rasterizar {}: {}", svg_path.display(), e))?;
            std::fs::write(base.join(out), png).map_err(|e| format!("no se pudo escribir {}: {}", out, e))?;
            generated.push(out.trim_start_matches("public/"));
        }
    }
    let mut msg = if generated.is_empty() {
        "init: los PNG de los íconos ya están (SVG de fábrica)".to_string()
    } else {
        format!("init: {} generados desde los SVG de public/", generated.join(", "))
    };
    for n in notes {
        msg.push_str(&format!("\ninit: {}", n));
    }
    Ok(msg)
}

/// Qué hacer con un archivo del scaffold que YA está en disco.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum InitAction {
    /// No existe → crearlo.
    Write,
    /// Idéntico al contenido actual → nada que hacer.
    UpToDate,
    /// De fábrica pero de una versión anterior → traerle las novedades.
    Refresh,
    /// No coincide con ninguna versión conocida → es TUYO, se conserva.
    KeepYours,
}

/// `synsema init [directorio]` — scaffold de proyecto (Spec DX-2): genera `hello.syn`
/// (tour del lenguaje con test), `.env.example` (providers como pares provider+key,
/// knobs comentados) y `.gitignore`. Un archivo existente JAMÁS se pisa si tiene
/// ediciones tuyas; si sigue siendo de fábrica (aunque de una versión vieja) recibe
/// las novedades. Los templates están test-verificados contra el engine
/// (init_templates.rs).
fn cmd_init(args: &[String]) -> ExitCode {
    // `--synfide`: además del scaffold base (sin hello.syn — el starter es app.syn),
    // instala el framework Synfide VERSIONADO desde su último release (manifest +
    // sha256 por archivo; ver synfide.rs).
    // `--pwa`: scaffold EMBEBIDO de una app instalable:
    // app.syn + página + manifest + service worker + íconos generados desde icon.svg.
    // Tampoco lleva hello.syn (el starter es app.syn). No descarga nada.
    // `--desktop` (tanda escritorio): el scaffold PWA (modular: app.syn monta api.syn) MÁS la
    // entrada de escritorio desk.syn (bind 127.0.0.1, ventana de app del navegador, socket
    // por ventana, shutdown() al cerrar la última) y public/desk.js. `--pwa --desktop` es lo mismo.
    let with_synfide = args.iter().any(|a| a == "--synfide");
    let with_desktop = args.iter().any(|a| a == "--desktop");
    let with_pwa = args.iter().any(|a| a == "--pwa") || with_desktop;
    if with_synfide && with_pwa {
        eprintln!("init: --synfide y --pwa/--desktop son starters distintos (cada uno trae su app.syn); elegí uno");
        return ExitCode::from(2);
    }
    if let Some(bad) = args
        .iter()
        .skip(2)
        .find(|a| a.starts_with("--") && !matches!(a.as_str(), "--synfide" | "--pwa" | "--desktop"))
    {
        eprintln!("init: flag desconocido '{}'\nuso: synsema init [dir] [--synfide | --pwa | --desktop]", bad);
        return ExitCode::from(2);
    }
    // El directorio es el primer positional, esté antes o después de los flags
    // (`synsema init --pwa miapp` y `synsema init miapp --pwa` son lo mismo).
    let dir = args
        .iter()
        .skip(2)
        .find(|a| !a.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let base = std::path::Path::new(dir);
    if let Err(e) = std::fs::create_dir_all(base) {
        eprintln!("init: no se pudo crear '{}': {}", dir, e);
        return ExitCode::from(1);
    }
    let mut created = 0usize;
    for f in init_templates::INIT_FILES {
        if (with_synfide || with_pwa) && f.name == "hello.syn" {
            continue; // el tour lo reemplaza el app.syn del starter
        }
        match scaffold_file(base, &f) {
            Ok(true) => created += 1,
            Ok(false) => {}
            Err(code) => return code,
        }
    }
    match init_project_manifest(base) {
        Ok(true) => created += 1,
        Ok(false) => {}
        Err(code) => return code,
    }
    if with_pwa {
        for f in init_templates::PWA_FILES {
            // El resumen final de --pwa son los "próximos pasos", no un conteo.
            if let Err(code) = scaffold_file(base, &f) {
                return code;
            }
        }
        if with_desktop {
            for f in init_templates::DESKTOP_FILES {
                if let Err(code) = scaffold_file(base, &f) {
                    return code;
                }
            }
        }
        match pwa_icons(base) {
            Ok(msg) => println!("{}", msg),
            Err(e) => {
                eprintln!("init: {}", e);
                return ExitCode::from(1);
            }
        }
        let prefix = if dir == "." { String::new() } else { format!("{}/", dir.trim_end_matches(['/', '\\'])) };
        println!();
        println!("Listo. Próximos pasos:");
        println!("  synsema serve {p}app.syn                  # http://localhost:8080 — Chrome/Edge la instalan desde localhost", p = prefix);
        println!("  synsema run {p}push_keys.syn              # (opcional) par VAPID para push nativo → pegalo en {p}.env", p = prefix);
        println!("  synsema serve {p}app.syn --domain app.example.com --tls-auto you@example.com   # en el VPS: el teléfono la instala", p = prefix);
        println!("  editá {p}public/icon.svg y volvé a correr `synsema init --pwa` para regenerar los PNG", p = prefix);
        if with_desktop {
            println!("  synsema serve {p}desk.syn                 # escritorio: abre la ventana de app; cerrala y el proceso termina", p = prefix);
            println!("  synsema build {p}desk.syn -o desk --serve --no-console --icon {p}public/icon.svg   # Windows: desk.exe con tu ícono", p = prefix);
            println!("  synsema build {p}desk.syn -o desk --serve --icon {p}public/icon.svg --bundle       # macOS: desk.app · Linux: desk/ + install.sh", p = prefix);
        }
        return ExitCode::SUCCESS;
    }
    if with_synfide {
        if let Err(e) = synfide::install(base) {
            eprintln!("init: synfide no se pudo instalar: {}", e);
            eprintln!("      (nada del framework quedó escrito a medias; reintentá con red)");
            return ExitCode::from(1);
        }
        let prefix = if dir == "." { String::new() } else { format!("{}/", dir.trim_end_matches(['/', '\\'])) };
        println!();
        println!("Listo. Próximos pasos:");
        println!("  cp {p}.env.example {p}.env       # elegí tu provider LLM y pegá su key", p = prefix);
        println!("  synsema run {}app.syn        # tu primera app durable", prefix);
        println!("  synsema test {}test_synfide.syn   # el suite del framework", prefix);
        return ExitCode::from(0);
    }
    if created == 0 {
        println!("init: nada que hacer (los 3 archivos ya existían).");
    } else {
        let prefix = if dir == "." { String::new() } else { format!("{}/", dir.trim_end_matches(['/', '\\'])) };
        println!();
        println!("Listo. Próximos pasos:");
        println!("  synsema run {}hello.syn      # correlo (funciona sin LLM)", prefix);
        println!("  synsema test {}hello.syn     # corré su test", prefix);
        println!("  synsema llm status           # conectá un provider (copiá .env.example a .env)");
        println!("  synsema judge status         # el slot `judge` (System One): provider, clave presente, knobs");
    }
    ExitCode::SUCCESS
}

/// `synsema llm status [--json]` — imprime la configuración LLM RESUELTA (la que
/// `run`/`serve` van a usar de verdad), con la fuente de cada valor y el diagnóstico
/// cuando está offline. SEGURIDAD: jamás imprime valores de keys (solo presencia) —
/// el reporte viene de `llm_config_report`, cuyo tipo no puede transportar secretos.
/// No hace red. Exit: 0 = vivo, 1 = offline, 2 = uso.
fn cmd_llm(args: &[String]) -> ExitCode {
    let args: Vec<String> = match take_host_flags("llm", &args[2..]) {
        Ok(h) => std::iter::once(args[0].clone()).chain(std::iter::once(args[1].clone())).chain(h.rest).collect(),
        Err(code) => return code,
    };
    match args.get(2).map(String::as_str) {
        Some("status") => cmd_llm_status(args.iter().any(|a| a == "--json")),
        _ => {
            eprintln!("uso: synsema llm status [--json] [--env-file <path> | --no-env-file]");
            ExitCode::from(2)
        }
    }
}

/// Path efectivo del `.env` — espeja `EnvStore::load_default` (SYNSEMA_ENV_FILE >
/// `./.env` si existe > ninguno).
fn effective_env_file() -> Option<String> {
    match std::env::var("SYNSEMA_ENV_FILE") {
        Ok(p) if p.is_empty() => None,
        Ok(p) => Some(p),
        Err(_) => std::path::Path::new(".env")
            .exists()
            .then(|| std::fs::canonicalize(".env")
                .map(|p| strip_verbatim(&p))
                .unwrap_or_else(|_| ".env".to_string())),
    }
}

/// Windows: `fs::canonicalize` devuelve paths verbatim (`\\?\C:\…`) — sacá el prefijo
/// para imprimir. En otras plataformas es identidad.
/// v0.6.58 (§3, §8, P3): el proyecto de la entrada, antes de parsearla: un `synsema.json` roto o un
/// mínimo que este motor no cumple corta acá, y no con un error de sintaxis de algo más nuevo.
fn project_preflight(cmd: &str, entry: &str) -> Result<(), ExitCode> {
    synsema_stdlib::project_owner::install();
    match synsema_core::project::preflight(entry) {
        Ok(_) => Ok(()),
        Err(e) => {
            eprintln!("synsema {}: {}", cmd, e);
            Err(ExitCode::from(1))
        }
    }
}

fn strip_verbatim(p: &std::path::Path) -> String {
    let s = p.display().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

/// Todos los `synsema(.exe)` distintos que hay en el PATH, en orden (el primero gana).
/// Solo paths de archivos — nada del entorno. Para avisar el shadowing de binarios
/// (release instalada vs build de cargo) que causa "probé contra el binario viejo".
fn synsema_binaries_in_path() -> Vec<std::path::PathBuf> {
    let mut seen = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in ["synsema.exe", "synsema"] {
                let cand = dir.join(name);
                if cand.is_file() {
                    let canon = std::fs::canonicalize(&cand).unwrap_or(cand);
                    if !seen.contains(&canon) {
                        seen.push(canon);
                    }
                }
            }
        }
    }
    seen
}

/// `synsema judge status [--json]` — la configuración del slot `judge` (System One) RESUELTA,
/// con la fuente de cada valor. Nunca la clave: sólo su presencia. No hace red.
/// Exit: 0 = vivo, 1 = offline, 2 = uso.
fn cmd_judge(args: &[String]) -> ExitCode {
    let args: Vec<String> = match take_host_flags("judge", &args[2..]) {
        Ok(h) => std::iter::once(args[0].clone()).chain(std::iter::once(args[1].clone())).chain(h.rest).collect(),
        Err(code) => return code,
    };
    match args.get(2).map(String::as_str) {
        Some("status") => cmd_judge_status(args.iter().any(|a| a == "--json")),
        _ => {
            eprintln!("uso: synsema judge status [--json] [--env-file <path> | --no-env-file]");
            ExitCode::from(2)
        }
    }
}

fn cmd_judge_status(json: bool) -> ExitCode {
    use synsema_runtime::judge_provider::judge_config_report;
    use synsema_runtime::llm_providers::{KnobSource, ProviderSelection};
    use synsema_stdlib::secrets::EnvStore;

    let store = EnvStore::load_default();
    let report = judge_config_report(&store);
    if json {
        // Mismo contenido que la salida humana, y por el mismo motivo: si `llm status` es el
        // lugar donde se contesta «¿con qué corrió esto?», un agente tiene que poder contestarlo
        // también. La parte de inferencia se agrega acá y no en `to_json()` porque el reporte de
        // providers no conoce —ni tiene por qué— el motor local.
        synsema_runtime::llm_providers::install_infer_knobs(&store);
        let mut v: serde_json::Value =
            serde_json::from_str(&report.to_json()).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(obj) = v.as_object_mut() {
            obj.insert("inference".to_string(), inference_json());
        }
        println!("{}", v);
        return if report.offline.is_none() { ExitCode::SUCCESS } else { ExitCode::from(1) };
    }

    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "?".to_string());
    println!("Synsema {} — {}", update::current_version(), exe);
    match effective_env_file() {
        Some(p) => println!(".env: {}", p),
        None => println!(".env: (ninguno — solo environ del proceso y defaults)"),
    }
    println!();

    let sel = match &report.selection {
        ProviderSelection::Forced(src) => format!("(SYNSEMA_JUDGE_PROVIDER, {})", src.label()),
        ProviderSelection::Auto => "(auto, por presencia de TYPESAFE_API_KEY)".to_string(),
        ProviderSelection::None => String::new(),
    };
    if !report.provider.is_empty() {
        println!("Provider    {:<28} {}", report.provider, sel);
    }
    // Qué campos aplican depende del backend: `typesafe` habla HTTP con una clave, `laya` corre
    // local contra un checkpoint en disco, y `mock` no necesita nada. Mostrarlos todos siempre
    // hacía aparecer un `TYPESAFE_API_KEY ✗ FALTA` irrelevante y una `Base URL` a la que nadie
    // iba a llamar — ruido que hace dudar de un diagnóstico que está bien.
    let is_http = report.provider == "typesafe";
    let is_local = report.provider == "laya";

    // La clave sólo se nombra donde se usa, y cuando no hay provider (ahí explica qué falta).
    if is_http || report.provider.is_empty() {
        match report.key_present {
            Some(src) => {
                println!("Key         {:<28} ✓ presente ({})", "TYPESAFE_API_KEY", src.label())
            }
            None => println!("Key         {:<28} ✗ FALTA", "TYPESAFE_API_KEY"),
        }
    }
    if is_http {
        println!("Model       {:<28} (SYNSEMA_JUDGE_MODEL, {})", report.model.value, report.model.source.label());
        println!("Base URL    {:<28} (SYNSEMA_JUDGE_BASE_URL, {})", report.base_url.value, report.base_url.source.label());
        println!(
            "Timeout     {:<28} (SYNSEMA_JUDGE_TIMEOUT, {})",
            format!("{}s", report.timeout_secs.value),
            report.timeout_secs.source.label()
        );
    } else if is_local {
        // Sin configurar, `model` trae el default del slot (un id del vendor) que no es un
        // checkpoint: decirlo así evita que alguien lo lea como una ruta válida.
        let checkpoint = if matches!(report.model.source, KnobSource::Default) {
            "(sin configurar)".to_string()
        } else {
            report.model.value.clone()
        };
        println!("Checkpoint  {:<28} (SYNSEMA_JUDGE_MODEL, {})", checkpoint, report.model.source.label());
    }
    let budget = if report.budget.value.is_empty() {
        "(sin techo)".to_string()
    } else {
        format!("{} tokens de entrada", report.budget.value)
    };
    println!("Budget      {:<28} (SYNSEMA_JUDGE_BUDGET, {})", budget, report.budget.source.label());
    println!(
        "decide      {:<28} (SYNSEMA_JUDGE_DECIDE)",
        if report.decide_via_judge { "servido por el juez" } else { "LLM (default)" }
    );
    println!();

    match &report.offline {
        None => {
            if report.provider == "mock" {
                println!("Estado: ✅ VIVO — los bloques `judge` van al mock determinista (sin red; tests y demos).");
            } else if report.provider == "laya" {
                println!("Estado: ✅ VIVO — los bloques `judge` corren LOCAL contra el checkpoint: sin red, sin clave y sin costo por token.");
            } else {
                println!("Estado: ✅ VIVO — los bloques `judge` van a un modelo System One real.");
            }
            ExitCode::SUCCESS
        }
        Some(reason) => {
            println!("Estado: ⚠️  OFFLINE — cada respuesta de `judge` vuelve con available: false y confianza 0.");
            println!("  {}", reason);
            ExitCode::from(1)
        }
    }
}

fn cmd_llm_status(json: bool) -> ExitCode {
    use synsema_runtime::llm_providers::{
        llm_config_report, OfflineReason, ProviderSelection,
    };
    use synsema_stdlib::secrets::EnvStore;

    let store = EnvStore::load_default();
    let report = llm_config_report(&store);

    if json {
        // Mismo contenido que la salida humana, y por el mismo motivo: si `llm status` es el
        // lugar donde se contesta «¿con qué corrió esto?», un agente tiene que poder contestarlo
        // también. La parte de inferencia se agrega acá y no en `to_json()` porque el reporte de
        // providers no conoce —ni tiene por qué— el motor local.
        synsema_runtime::llm_providers::install_infer_knobs(&store);
        let mut v: serde_json::Value =
            serde_json::from_str(&report.to_json()).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(obj) = v.as_object_mut() {
            obj.insert("inference".to_string(), inference_json());
        }
        println!("{}", v);
        return if report.offline.is_none() { ExitCode::SUCCESS } else { ExitCode::from(1) };
    }

    // Cabecera: binario + versión + .env efectivo (diagnóstico de "¿QUÉ estoy corriendo?").
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "?".to_string());
    println!("Synsema {} — {}", update::current_version(), exe);
    match effective_env_file() {
        Some(p) => println!(".env: {}", p),
        None => println!(".env: (ninguno — solo environ del proceso y defaults)"),
    }
    let bins = synsema_binaries_in_path();
    if bins.len() > 1 {
        println!("⚠️  hay {} binarios `synsema` en el PATH (gana el primero):", bins.len());
        for b in &bins {
            println!("     {}", strip_verbatim(b));
        }
    }
    println!();

    let sel = match &report.selection {
        ProviderSelection::Forced(src) => format!("(SYNSEMA_LLM_PROVIDER, {})", src.label()),
        ProviderSelection::Auto => "(auto, por presencia de la key)".to_string(),
        ProviderSelection::None => String::new(),
    };
    if !report.provider.is_empty() {
        println!("Provider    {:<28} {}", report.provider, sel);
    }
    if let Some(var) = &report.key_var {
        match report.key_present {
            Some(src) => println!("Key         {:<28} ✓ presente ({})", var, src.label()),
            None => println!("Key         {:<28} ✗ FALTA", var),
        }
    }
    if !report.provider.is_empty() && report.provider != "local" && report.provider != "gguf" {
        println!("Model       {:<28} (SYNSEMA_LLM_MODEL, {})", report.model.value, report.model.source.label());
        println!("Max tokens  {:<28} ({})", report.max_tokens.value, report.max_tokens.source.label());
        let timeout_note = if report.transport.value == "streaming" {
            " — mide silencio entre bytes"
        } else {
            " — limita la llamada completa"
        };
        println!("Timeout     {:<28} ({}){}", format!("{}s", report.timeout_secs.value), report.timeout_secs.source.label(), timeout_note);
        println!("Transporte  {:<28} ({})", report.transport.value, report.transport.source.label());
        println!("Base URL    {:<28} ({})", report.base_url.value, report.base_url.source.label());
    }
    println!();

    // `llm status` no elige provider (sólo reporta), así que instala los knobs del motor a mano:
    // sin esto la lista de arquitecturas ignoraría un `SYNSEMA_INFER_ARCHDEF` puesto en el `.env`
    // y diría que corre algo distinto de lo que va a correr.
    synsema_runtime::llm_providers::install_infer_knobs(&store);
    print_local_models();
    print_architectures();

    match &report.offline {
        None => {
            println!("Estado: ✅ VIVO — reason/decide/analyze/generate/llm_step van a un modelo real.");
            ExitCode::SUCCESS
        }
        Some(reason) => {
            match reason {
                OfflineReason::KeyMissing { expected_var, misplaced } => {
                    println!("Estado: ✗ OFFLINE — falta {} (las ops devuelven placeholders).", expected_var);
                    if !misplaced.is_empty() {
                        println!("        Hay una clave bajo {} — ¿la guardaste bajo la variable equivocada?", misplaced.join(", "));
                    }
                    println!("        Fix: poné la clave en {} (en el .env o el environ).", expected_var);
                }
                OfflineReason::NoProviderNoKeys => {
                    println!("Estado: ✗ OFFLINE — sin provider ni API keys (las ops devuelven placeholders).");
                    println!("        Fix: seteá UNA de ANTHROPIC_API_KEY / OPENAI_API_KEY / MINIMAX_API_KEY /");
                    println!("        DEEPSEEK_API_KEY (el provider se auto-selecciona), o forzalo con");
                    println!("        SYNSEMA_LLM_PROVIDER. El .env del directorio actual se auto-carga.");
                }
                OfflineReason::LocalModelMissing => {
                    println!("Estado: ✗ OFFLINE — provider `local` necesita SYNSEMA_LLM_MODEL.");
                    println!("        Acepta una ruta a un .gguf, un `modelo:tag` que ya tengas en Ollama,");
                    println!("        o un `org/repo` que ya tengas en el cache de Hugging Face.");
                }
                OfflineReason::LocalFeatureMissing => {
                    println!("Estado: ✗ OFFLINE — este binario NO tiene la feature llm-local compilada.");
                    println!("        Fix: cargo install --path crates/synsema-cli --features llm-local --force");
                }
                OfflineReason::UnknownProvider { name } => {
                    println!("Estado: ✗ OFFLINE — provider desconocido '{}'.", name);
                    println!("        Válidos: anthropic, openai, minimax, deepseek, local.");
                }
            }
            ExitCode::from(1)
        }
    }
}

/// Los modelos que YA están en disco (cache de Ollama o de Hugging Face), para que
/// `llm status` pueda decir "tenés esto, usá este nombre". Es la mitad visible de la tanda I2:
/// el on-ramp sin descargas. Sin la feature no hay nada que listar.
#[cfg(feature = "llm-local")]
fn print_local_models() {
    let found = synsema_runtime::llm_local::discovered_models();
    if found.is_empty() {
        return;
    }
    println!("Modelos locales ya descargados ({}):", found.len());
    for m in found.iter().take(15) {
        // El sha viene gratis del store de Ollama (es content-addressed); en HF no, y ahí se
        // muestra sin él en vez de pagar el hash de varios GB para un diagnóstico.
        let sha = match &m.digest {
            Some(d) => format!("  sha256:{}", &d[..d.len().min(12)]),
            None => String::new(),
        };
        println!("  {:<38} {}{}", m.name, m.origin.label(), sha);
    }
    if found.len() > 15 {
        println!("  … y {} más", found.len() - 15);
    }
    println!("  Usá SYNSEMA_LLM_MODEL=<nombre> — no se descarga nada.");
    println!();
}

#[cfg(not(feature = "llm-local"))]
fn print_local_models() {}

/// Las arquitecturas que este binario sabe correr (tanda I5).
///
/// Vale imprimirlas aunque parezcan fijas, porque **no lo son**: el operador puede sumar una con
/// un archivo. La línea dice de dónde salió cada una y con qué sha, así que si alguien pisó la
/// nuestra con la suya, se ve acá y no en el resultado de una generación.
#[cfg(feature = "llm-local")]
fn print_architectures() {
    let r = synsema_runtime::llm_local::architecture_report();
    if r.lines.is_empty() && r.problems.is_empty() {
        return;
    }
    println!("Arquitecturas que corre el backend `{}` ({}):", r.backend, r.lines.len());
    for line in &r.lines {
        println!("  {}", line);
    }
    match (&r.dir, r.backend) {
        (Some(d), _) => println!("  Definiciones del operador: {}", d),
        // Con candle la lista está COMPILADA y un `.archdef` no la cambia: decir cómo sumar una
        // sin nombrar el knob que la habilita sería mandar a alguien a un archivo que se ignora.
        (None, "candle") => {
            println!("  Esta lista está compilada. El backend propio corre definiciones:");
            println!("  SYNSEMA_INFER_BACKEND=rust y SYNSEMA_INFER_ARCHDEF=<directorio>.");
        }
        (None, _) => {
            println!("  Para sumar una sin recompilar: escribí <arch>.archdef y apuntá");
            println!("  SYNSEMA_INFER_ARCHDEF a su directorio.");
        }
    }
    for p in &r.problems {
        println!("  ⚠ no cargó — {}", p);
    }
    println!();
}

#[cfg(not(feature = "llm-local"))]
fn print_architectures() {}

/// La parte de `llm status --json` que describe el motor local: qué backend corre, qué
/// arquitecturas conoce con su sha completo, qué definiciones no cargaron y qué modelos hay ya
/// en disco. Es la procedencia en campos — comparable entre corridas sin parsear una frase.
#[cfg(feature = "llm-local")]
fn inference_json() -> serde_json::Value {
    let r = synsema_runtime::llm_local::architecture_report();
    let archs: Vec<serde_json::Value> = r
        .archs
        .iter()
        .map(|a| {
            serde_json::json!({
                "name": a.name,
                "kind": a.kind,
                "steps_per_block": a.steps_per_block,
                "origin": a.origin,
                "sha256": a.sha256,
            })
        })
        .collect();
    let models: Vec<serde_json::Value> = synsema_runtime::llm_local::discovered_models()
        .iter()
        .map(|m| {
            serde_json::json!({
                "name": m.name,
                "origin": m.origin.label(),
                "digest": m.digest,
            })
        })
        .collect();
    serde_json::json!({
        "available": true,
        "backend": r.backend,
        "archdef_dir": r.dir,
        "architectures": archs,
        "problems": r.problems,
        "models_on_disk": models,
    })
}

/// Sin la feature no hay motor local: se dice, en vez de omitir la clave y que el que lee tenga
/// que distinguir «no hay» de «no se sabe».
#[cfg(not(feature = "llm-local"))]
fn inference_json() -> serde_json::Value {
    serde_json::json!({ "available": false })
}

fn cmd_conform(args: &[String]) -> ExitCode {
    // conform [--swarm] [--flat] [--sandbox | --cap-set L] [--profile P] [--audit D]
    //         [--env-file <p>|--no-env-file] <archivo.syn>
    // stdout de conform = SOLO el JSON: el eco vivo de agentes va a stderr.
    synsema_runtime::engine::AGENT_ECHO_TO_STDERR.store(true, std::sync::atomic::Ordering::Relaxed);
    let host = match take_host_flags("conform", &args[2..]) {
        Ok(h) => h,
        Err(code) => return code,
    };
    let mut swarm = false;
    let mut flat = false;
    let mut path: Option<String> = None;
    for a in &host.rest {
        match a.as_str() {
            "--swarm" => swarm = true,
            "--flat" => flat = true,
            p if !p.starts_with("--") => path = Some(p.to_string()),
            other => {
                eprintln!("synsema conform: unknown flag '{}'", other);
                return ExitCode::from(2);
            }
        }
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("{}", USAGE);
            return ExitCode::from(2);
        }
    };
    // El techo, el perfil y el audit: MISMA semántica que `run`/`test` (hasta v0.6.13
    // conform los ignoraba en silencio — el único subcomando que no sandboxeaba).
    let ceiling = match host.ceiling("conform") {
        Ok(c) => c,
        Err(code) => return code,
    };
    if let Err(code) = host.apply_profile("conform") {
        return code;
    }
    if let Err(code) = host.apply_audit("conform", false) {
        return code;
    }
    host::set_program_args(host.program_args.clone());

    // Leer el archivo UTF-8. El path se usa tal cual como nombre de fuente para que
    // el prefijo de ubicación de los errores sea reproducible contra el oráculo.
    let mut source = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("no se pudo leer '{}': {}", path, e);
            return ExitCode::from(1);
        }
    };
    // --flat (o `.fsyn`): pre-procesa sintaxis flat → estándar antes de ejecutar.
    if flat || path.ends_with(".fsyn") {
        source = synsema_core::flat_syntax::translate_flat(&source);
    }

    let ok;
    if swarm {
        // Modo swarm: tras joinear los hilos, agrega blackboard + estados de agentes.
        let dump = run_swarm_dump_ceiled(&source, &path, ceiling);
        let out = serde_json::to_string(&dump.result.output).unwrap_or_else(|_| "[]".to_string());
        let err = serde_json::to_string(&dump.result.errors).unwrap_or_else(|_| "[]".to_string());
        println!(
            "{{\"ok\": {}, \"out\": {}, \"err\": {}, \"blackboard\": {}, \"agents\": {}}}",
            dump.result.success,
            out,
            err,
            json_obj(dump.blackboard),
            json_obj(dump.agents)
        );
        ok = dump.result.success;
    } else {
        let result = run_source_ceiled(&source, &path, ceiling);
        // serde_json escapa correctamente los strings (comillas, \n, control, unicode).
        let out = serde_json::to_string(&result.output).unwrap_or_else(|_| "[]".to_string());
        let err = serde_json::to_string(&result.errors).unwrap_or_else(|_| "[]".to_string());
        println!("{{\"ok\": {}, \"out\": {}, \"err\": {}}}", result.success, out, err);
        ok = result.success;
    }
    // El exit sigue siendo 0 (el fallo del programa va en el JSON); el summary del
    // audit refleja el `ok` del programa.
    audit::summary(if ok { 0 } else { 1 });
    ExitCode::SUCCESS
}

/// serve [--secure] [deploy flags] <archivo.syn>: levanta el server y bloquea hasta kill.
/// Flags de despliegue (Pieza A) que sobreescriben el bloque `serve` (flag > archivo >
/// default): `--port N`, `--domain d1,d2`, `--tls-auto <email>`, `--tls-cert <p>
/// --tls-key <p>`, `--bind <addr>`. Imprime la línea de readiness a STDOUT.
fn cmd_serve(args: &[String]) -> ExitCode {
    let host = match take_host_flags("serve", &args[2..]) {
        Ok(h) => h,
        Err(code) => return code,
    };
    // `serve` no corre bajo el perfil puro (bindear un puerto es OS-facing): exit 2,
    // nunca en silencio.
    match host.apply_profile("serve") {
        Ok(Profile::Pure) => {
            eprintln!("synsema serve: --profile pure is not supported (a server binds a socket); run it natively");
            return ExitCode::from(2);
        }
        Ok(Profile::Native) => {}
        Err(code) => return code,
    }
    if let Err(code) = host.apply_audit("serve", false) {
        return code;
    }
    host::set_program_args(host.program_args.clone());
    let serve_sandbox = host.sandbox;
    let serve_cap_set = host.cap_set.clone();
    let args = host.rest.clone();
    let mut secure = false;
    let mut watch = false;
    let mut path: Option<String> = None;
    let mut ov = ServeOverrides::default();
    // v0.6.46 (E6-h): el recibo sellado por request (`--auditor <pública X25519>`, `--receipt <ruta|fd:N>`).
    let mut auditor_flag: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        // Toma el valor del flag siguiente, o error claro (fail-loud).
        macro_rules! next_val {
            ($flag:expr) => {{
                i += 1;
                match args.get(i) {
                    Some(v) => v.clone(),
                    None => {
                        eprintln!("synsema serve: {} requires a value", $flag);
                        return ExitCode::from(2);
                    }
                }
            }};
        }
        match args[i].as_str() {
            "--secure" => secure = true,
            "--watch" => watch = true,
            // Identidad atestada del servidor (par P-256 + documento de la
            // plataforma + `/.well-known/attestation`; TLS autofirmado con esa clave).
            "--attested" => {
                ov.attested = true;
                // Un serve atestado corre con etiquetas de flujo; la respuesta
                // HTTP y los streams son sumideros públicos (un privado ahí es `label_violation`).
                host::set_labels(true);
            }
            // Techo del host para TODO el serve (requests, cron, agentes): mismas
            // reglas que `run` (`--sandbox`/`--cap-set` los parsea `take_host_flags`).
            "--port" => {
                let v = next_val!("--port");
                match v.parse::<u16>() {
                    Ok(p) if p >= 1 => ov.port = Some(p),
                    _ => {
                        eprintln!(
                            "synsema serve: --port must be a valid port (1-65535), got '{}'",
                            v
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            "--domain" => {
                let v = next_val!("--domain");
                let ds: Vec<String> =
                    v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                if ds.is_empty() {
                    eprintln!("synsema serve: --domain requires at least one domain");
                    return ExitCode::from(2);
                }
                ov.domains = Some(ds);
            }
            "--tls-auto" => ov.tls_auto_email = Some(next_val!("--tls-auto")),
            "--tls-cert" => ov.tls_cert = Some(next_val!("--tls-cert")),
            "--tls-key" => ov.tls_key = Some(next_val!("--tls-key")),
            "--bind" => ov.bind = Some(next_val!("--bind")),
            "--auditor" => auditor_flag = Some(next_val!("--auditor")),
            "--receipt" => ov.receipt = Some(next_val!("--receipt")),
            // v0.6.42 — proxys de confianza (IPs o CIDRs separados por coma).
            "--trust-proxy" => {
                let v = next_val!("--trust-proxy");
                let ts: Vec<String> =
                    v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                if ts.is_empty() {
                    eprintln!("synsema serve: --trust-proxy requires at least one IP or CIDR");
                    return ExitCode::from(2);
                }
                ov.trust_proxy = Some(ts);
            }
            // v0.6.20 — salud opt-in del HOST (la misma variable que lee el runtime).
            "--health" => {
                let v = next_val!("--health");
                if !v.starts_with('/') || v.len() < 2 {
                    eprintln!("synsema serve: --health needs an absolute path like /healthz, got '{}'", v);
                    return ExitCode::from(2);
                }
                std::env::set_var("SYNSEMA_HEALTH_PATH", v);
            }
            p if !p.starts_with("--") => path = Some(p.to_string()),
            other => {
                eprintln!("synsema serve: unknown flag '{}'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    // Validación fail-loud de combinaciones inválidas (mutua exclusión, par cert/key).
    if let Err(e) = ov.validate() {
        eprintln!("synsema serve: {}", e);
        return ExitCode::from(2);
    }
    // `--attested` + `--watch`: el supervisor reinicia procesos y cada reinicio cambiaría la
    // clave y el documento; un cliente que pineó la identidad se quedaría hablando con otra.
    if ov.attested && watch {
        eprintln!("synsema serve: --attested and --watch are mutually exclusive (a restart would change the attested identity)");
        return ExitCode::from(2);
    }
    match sealed_receipt::serve_from_flags(auditor_flag, &ov.receipt) {
        Ok(Some((key, size))) => {
            ov.auditor = Some(key);
            ov.sealed_bytes = Some(size);
        }
        Ok(None) => {}
        Err(code) => return code,
    }
    ov.ceiling = match build_ceiling(serve_sandbox, serve_cap_set.as_deref()) {
        // `--sandbox` = [stdout, time] como en `run`; un serve necesita además `serve`
        // (si no, jamás podría bindear). `--cap-set` lo lista el operador (p. ej.
        // "stdout,time,serve=8080,net=api.example.com").
        Ok(Some(mut c)) if serve_sandbox => {
            c.push(synsema_capabilities::model::Capability::new(synsema_capabilities::model::CapabilityType::Serve, None));
            Some(c)
        }
        Ok(c) => {
            warn_ceiling(c.as_deref(), "--cap-set");
            c
        }
        Err(e) => {
            eprintln!("synsema serve: {}", e);
            return ExitCode::from(2);
        }
    };

    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("{}", USAGE);
            return ExitCode::from(2);
        }
    };

    // --watch: supervisor de dev — corre el serve en un proceso hijo y lo reinicia
    // cuando cambia cualquier `.syn` bajo el directorio del programa. Los templates
    // y estáticos YA se recargan por request (no necesitan reinicio); esto cierra el
    // único hueco del loop de dev (cambios de rutas/lógica en el .syn).
    if watch {
        return run_serve_watch(&path);
    }

    if let Err(code) = project_preflight("serve", &path) {
        return code;
    }
    let source = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("no se pudo leer '{}': {}", path, e);
            return ExitCode::from(1);
        }
    };

    // Bloquea mientras el server corra; sólo retorna si no se levantó o falló.
    let result = run_serve_program_with_overrides(&source, &path, secure, ov);
    for e in &result.errors {
        eprintln!("{}", e);
    }
    // v0.6.45 (A5): un `exit(code)` antes de escuchar decide el código, como en `run`.
    let code = run_exit_code(&result);
    audit::summary(code as i32);
    ExitCode::from(code)
}

/// run <archivo.syn> [--flat] [--explain] [--format human|json]: ejecuta el programa,
/// imprime la salida, exit≠0 si falla.
///
/// `--explain` activa el diagnóstico rico (ubicación, contexto de fuente, variables
/// visibles, sugerencias, clasificación) en caso de error. Sin la flag, el
/// comportamiento es el de siempre: la línea corta `Runtime error: ...` (apta para
/// scripting/CI). Con `--explain` el formato por defecto es humano (`format_human`); con
/// `--format json` se emite JSON estructurado (`format_agent`) para herramientas/agentes.
fn cmd_run(args: &[String]) -> ExitCode {
    let mut host = match take_host_flags("run", &args[2..]) {
        Ok(h) => h,
        Err(code) => return code,
    };
    let mut flat = false;
    let mut explain = false;
    // v0.6.54: `--diagnostic` — con `--format json`, el informe lleva `diagnostic` (el de `--explain`).
    let mut diagnostic = false;
    let mut attest = false; // --attest: modo job atestado (fuerza --deterministic)
    let mut fmt_json = false; // --format json: con --explain, diagnóstico JSON; sin él, el INFORME
    let mut path: Option<String> = None;
    let mut program_args = host.program_args.clone();
    // v0.6.46 (E6): el recibo sellado (`--auditor <pública X25519>`, `--receipt <ruta|fd:N>`).
    let mut auditor_flag: Option<String> = None;
    let mut receipt_flag: Option<String> = None;
    let mut replay_flag: Option<String> = None;
    // v0.6.49 (A7): `--replay` exige el programa del recibo; esto deja correr otro (no verifica).
    let mut replay_any_program = false;
    let rest = &host.rest;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--flat" => flat = true,
            "--replay-any-program" => replay_any_program = true,
            flag @ ("--auditor" | "--receipt" | "--replay") => match rest.get(i + 1) {
                Some(v) if sealed_receipt::is_flag_value(flag, v) => {
                    match flag {
                        "--auditor" => auditor_flag = Some(v.clone()),
                        "--receipt" => receipt_flag = Some(v.clone()),
                        _ => replay_flag = Some(v.clone()),
                    }
                    i += 1;
                }
                _ => {
                    eprintln!("synsema run: {} requires a value", flag);
                    return ExitCode::from(2);
                }
            },
            p if p.starts_with("--auditor=") => auditor_flag = Some(p["--auditor=".len()..].to_string()),
            p if p.starts_with("--receipt=") => receipt_flag = Some(p["--receipt=".len()..].to_string()),
            "--explain" => explain = true,
            "--diagnostic" => diagnostic = true,
            // Corre bajo --deterministic y cierra con una línea JSON
            // `{output_sha, steps, state_root, program_sha, input_sha, attestation}` cuyo
            // documento ata sha256(program_sha ‖ input_sha ‖ output_sha).
            "--attest" => attest = true,
            "--format=json" => fmt_json = true,
            "--format=human" => fmt_json = false,
            // `--format <valor>` con lookahead, igual que `--env-file`.
            "--format" => {
                match rest.get(i + 1).map(String::as_str) {
                    Some("json") => fmt_json = true,
                    Some("human") => fmt_json = false,
                    Some(other) => {
                        eprintln!(
                            "synsema run: --format must be 'human' or 'json', got '{}'",
                            other
                        );
                        return ExitCode::from(2);
                    }
                    None => {
                        eprintln!("synsema run: --format requires a value (human|json)");
                        return ExitCode::from(2);
                    }
                }
                i += 1; // consume el valor
            }
            // `--provider <name>`: elige el proveedor LLM por flag (gana sobre env/.env,
            // setea SYNSEMA_LLM_PROVIDER antes de cablear el LLM). Forma `=` también.
            "--provider" => match rest.get(i + 1) {
                Some(name) if !name.starts_with("--") => {
                    std::env::set_var("SYNSEMA_LLM_PROVIDER", name);
                    i += 1;
                }
                _ => {
                    eprintln!("synsema run: --provider requires a value (anthropic|openai|minimax|deepseek)");
                    return ExitCode::from(2);
                }
            },
            p if p.starts_with("--provider=") => {
                std::env::set_var("SYNSEMA_LLM_PROVIDER", p.trim_start_matches("--provider="));
            }
            // El programa: un path, o `-` (fuente por stdin). Lo que siga al programa
            // (sin `--`) también es del programa, salvo que parezca un flag.
            p if p == "-" || !p.starts_with('-') => {
                if path.is_some() {
                    program_args.push(p.to_string());
                } else {
                    path = Some(p.to_string());
                }
            }
            other => {
                // Un flag desconocido NUNCA se traga: `run --audit json p.syn` corriendo
                // sin audit (y con `json` como path) sería un agujero, no una comodidad.
                eprintln!("synsema run: unknown flag '{}'\n{}", other, USAGE);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("uso: synsema run [--flat] [--explain] [--format human|json [--diagnostic]] [--provider <name>] [--attest] [--auditor <auditor public key> [--receipt <ruta|fd:N>] | --replay <recibo abierto> [--replay-any-program]] [--sandbox | --cap-set <list> | --deterministic] [--trusted <nombre=ruta>]... [--trusted-cap-set <list>] [--trusted-templates <nombre=dir>]... [--labels] [--profile native|pure] [--audit json|<ruta>|fd:N] <archivo.syn | -> [-- args...]");
            return ExitCode::from(2);
        }
    };
    if attest {
        if explain {
            eprintln!("synsema run: --attest and --explain are mutually exclusive (the attested output is the program's, not a diagnostic)");
            return ExitCode::from(2);
        }
        if host.sandbox || host.cap_set.is_some() {
            eprintln!("synsema run: --attest runs under --deterministic (stdout only, pure profile); drop --sandbox/--cap-set");
            return ExitCode::from(2);
        }
        if host.profile.as_deref().is_some_and(|p| p != "pure") {
            eprintln!("synsema run: --attest runs the pure profile; drop --profile native");
            return ExitCode::from(2);
        }
        host.deterministic = true;
    }
    let report_mode = fmt_json && !explain;
    if diagnostic && !report_mode {
        eprintln!("synsema run: --diagnostic goes with --format json (without --explain): it adds the --explain diagnostic to the report");
        return ExitCode::from(2);
    }
    let auditor = match sealed_receipt::from_flags("run", auditor_flag, receipt_flag) {
        Ok(a) => a,
        Err(code) => return code,
    };
    if attest && auditor.as_ref().is_some_and(|a| a.has_receipt_signer()) {
        eprintln!("synsema run: an ML-DSA receipt signing key cannot be used with --attest yet");
        return ExitCode::from(2);
    }
    if auditor.is_some() && explain {
        eprintln!("synsema run: --auditor and --explain are mutually exclusive (the receipt goes before the output, and --explain prints a diagnostic)");
        return ExitCode::from(2);
    }
    if replay_any_program && replay_flag.is_none() {
        eprintln!("synsema run: --replay-any-program goes with --replay <opened receipt>");
        return ExitCode::from(2);
    }
    if replay_flag.is_some() && (auditor.is_some() || explain || report_mode || attest) {
        eprintln!("synsema run: --replay runs the program again against an opened receipt; drop --auditor/--explain/--format json/--attest");
        return ExitCode::from(2);
    }
    if let Err(code) = project_preflight("run", if path == "-" { host.filename.as_deref().unwrap_or("<stdin>") } else { &path }) {
        return code;
    }
    let (mut source, filename) = if path == "-" {
        use std::io::Read;
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            eprintln!("synsema run: could not read stdin: {}", e);
            return ExitCode::from(1);
        }
        (buf, host.filename.clone().unwrap_or_else(|| "<stdin>".to_string()))
    } else {
        match std::fs::read_to_string(&path) {
            Ok(s) => (s, path.clone()),
            Err(e) => {
                eprintln!("no se pudo leer '{}': {}", path, e);
                return ExitCode::from(1);
            }
        }
    };
    if flat || filename.ends_with(".fsyn") {
        source = synsema_core::flat_syntax::translate_flat(&source);
    }

    // Techo de capabilities del host (--sandbox/--cap-set): opt-in, defense-in-depth.
    let ceiling = match host.ceiling("run") {
        Ok(c) => c,
        Err(code) => return code,
    };
    if let Err(code) = host.apply_profile("run") {
        return code;
    }
    if let Err(code) = host.apply_audit("run", report_mode) {
        return code;
    }
    // `--attest`: la ENTRADA que se ata = los argumentos del programa unidos con \0 (y, con
    // `run -`, el fuente leído de stdin). Se fija antes de que `program_args` se mueva.
    let attest_input: Option<Vec<u8>> = attest.then(|| {
        let mut input: Vec<u8> = program_args.join("\0").into_bytes();
        if path == "-" {
            input.push(0);
            input.extend_from_slice(source.as_bytes());
        }
        input
    });
    // El driver y su plataforma se validan ANTES de ejecutar el programa (sin
    // plataforma no se corre nada, y el aviso del mock sale antes de la salida del programa).
    // Una sola selección: la misma lista va al artefacto (`config.drivers`) y a los documentos.
    let mut attest_drivers: Vec<synsema_stdlib::attest::Driver> = Vec::new();
    if attest_input.is_some() {
        match synsema_stdlib::attest::preflight() {
            Ok(ds) => {
                ds.iter().copied().for_each(synsema_stdlib::attest::warn_if_mock);
                attest_drivers = ds;
            }
            Err(e) => {
                eprintln!("synsema run --attest: {}", e);
                return ExitCode::from(1);
            }
        }
    }
    host::set_program_args(program_args);
    if let Some(a) = &auditor {
        a.install();
    }
    if let Some(path) = &replay_flag {
        if let Err(e) = sealed_receipt::install_replay(path, &source, &filename, replay_any_program) {
            eprintln!("synsema run: {}", e);
            return ExitCode::from(2);
        }
    }
    let run_pub = auditor.as_ref().map(|a| a.run_public());

    // Camino opt-in: diagnóstico rico. Reusa la API pública del runtime; el default
    // (línea corta) queda intacto más abajo para no romper scripting/CI.
    if explain {
        let run = run_with_diagnostics_ceiled(&source, &filename, ceiling);
        for line in &run.result.output {
            println!("{}", line);
        }
        // Ronda 1 (N7): `exit(code)` sale con su código, como `run` (antes, 1).
        if run.result.exit_code.is_some() {
            for e in run.result.errors.iter().filter(|e| e.starts_with("Agent error [")) {
                eprintln!("{}", e);
            }
            let code = run_exit_code(&run.result);
            audit::summary(code as i32);
            return ExitCode::from(code);
        }
        if !run.result.success {
            if let Some(diag) = run.diagnostics.first() {
                // Error del MAIN → diagnóstico rico (humano o JSON).
                if fmt_json {
                    eprintln!(
                        "{}",
                        serde_json::to_string_pretty(&diag.format_agent()).unwrap_or_default()
                    );
                } else {
                    eprintln!("{}", diag.format_human());
                }
                // Además, los errores de agente aislados (DE-014): el main pudo fallar y,
                // aparte, algún agente terminar en ERROR. Su línea corta se imprime junto
                // al diagnóstico (la "Runtime error:" del main ya la cubre el diagnóstico).
                for e in run.result.errors.iter().filter(|e| e.starts_with("Agent error [")) {
                    eprintln!("{}", e);
                }
            } else {
                // Sin diagnóstico del main: o bien sólo fallaron agentes (DE-014:
                // `Agent error [<id>]`), o un `give`/`stop` top-level (línea corta). En
                // ambos casos imprimir los errores. Nunca quedarse sin output.
                for e in &run.result.errors {
                    eprintln!("{}", e);
                }
            }
            audit::summary(1);
            return ExitCode::from(1);
        }
        audit::summary(0);
        return ExitCode::SUCCESS;
    }

    // `run --format json` (sin --explain): el INFORME con la forma de `syn.run()` de wasm
    // — `{ok, output, errors, audit, exit, llm_tokens}` — como ÚNICO contenido de stdout.
    // La salida del programa se colecta (no va en vivo). Es el transporte de
    // `run_program` y una API para cualquier runner.
    if report_mode {
        let result = run_program_report(&source, &filename, ceiling, false, diagnostic);
        let exit = run_exit_code(&result) as i32;
        let mut report = serde_json::json!({
            "ok": result.success,
            "output": result.output,
            "errors": result.errors,
            "audit": audit::collected(),
            // v0.6.54 (R2-3): las entradas del audit que no entraron (ver `REPORT_AUDIT_MAX`).
            "audit_dropped": audit::dropped(),
            "exit": exit,
            "llm_tokens": synsema_runtime::llm_providers::llm_tokens_total(),
            // v0.6.20 — pasos del intérprete (contador determinista; ver `steps()`).
            // T5 (ronda 5): `null` si la corrida tocó datos privados. El contador es lineal en
            // lo que el programa recorrió, así que después de una rama privada es el dato
            // privado con aritmética encima — y esto lo publicaba solo, sin que el programa
            // pidiera nada.
            "steps": steps_field(&result),
        });
        if diagnostic {
            report["diagnostic"] = result.diagnostic.clone().unwrap_or(serde_json::Value::Null);
        }
        // `--attest --format json`: la attestation va DENTRO del informe (sólo si el run
        // fue bien; no se atesta una salida fallida).
        if let (Some(input), true) = (&attest_input, result.success) {
            match attest_run(&source, &filename, input, &result, &attest_drivers, run_pub) {
                Ok(fields) => {
                    for (k, v) in fields.as_object().into_iter().flatten() {
                        report[k] = v.clone();
                    }
                }
                Err(e) => {
                    eprintln!("synsema run --attest: {}", e);
                    audit::summary(1);
                    return ExitCode::from(1);
                }
            }
        }
        // v0.6.46 (E6): el recibo sellado, primero en el informe.
        if let Some(a) = &auditor {
            let config_sha = report.get("config_sha").and_then(|v| v.as_str()).map(str::to_string);
            match a.receipt(config_sha) {
                Ok(r) => {
                    // Ronda 1 (E6-B2): `--receipt` también con `--format json` (se ignoraba).
                    if a.has_dest() {
                        if let Err(e) = a.emit(&r) {
                            eprintln!("synsema run: the sealed receipt could not be delivered: {}", e);
                            audit::summary(1);
                            return ExitCode::from(1);
                        }
                    }
                    let mut with = serde_json::Map::new();
                    with.insert("receipt".into(), r);
                    for (k, v) in report.as_object().into_iter().flatten() {
                        with.insert(k.clone(), v.clone());
                    }
                    report = serde_json::Value::Object(with);
                }
                Err(e) => {
                    eprintln!("synsema run: the sealed receipt could not be built: {}", e);
                    audit::summary(1);
                    return ExitCode::from(1);
                }
            }
        }
        println!("{}", report);
        audit::summary(exit);
        return ExitCode::from(exit as u8);
    }

    // `run --attest`: la salida se COLECTA (no va en vivo) para poder hashearla; se imprime
    // igual que siempre y al final UNA línea JSON con los hashes y el documento. Sin
    // plataforma de attestation → error y exit ≠ 0 (nunca una salida "atestada" sin documento).
    if let Some(input) = &attest_input {
        let result = run_program_ceiled_opts(&source, &filename, ceiling, false);
        // v0.6.46 (E6): con auditor, el documento se pide antes, para que el recibo (que lleva su
        // `config_sha`) salga antes que la salida.
        let early = match (&auditor, result.success) {
            (Some(a), true) => match attest_run(&source, &filename, input, &result, &attest_drivers, run_pub) {
                Ok(fields) => {
                    let config_sha = fields.get("config_sha").and_then(|v| v.as_str()).map(str::to_string);
                    if let Err(code) = emit_receipt(a, config_sha) {
                        return code;
                    }
                    Some(Ok(fields))
                }
                // Ronda 1 (E6-B4): sin documento la corrida igual pasó: su recibo sale (sin
                // `config_sha`) antes que la salida, como en el brazo de una corrida que falló.
                Err(e) => {
                    if let Err(code) = emit_receipt(a, None) {
                        return code;
                    }
                    Some(Err(e))
                }
            },
            (Some(a), false) => {
                if let Err(code) = emit_receipt(a, None) {
                    return code;
                }
                None
            }
            _ => None,
        };
        for line in &result.output {
            println!("{}", line);
        }
        if !result.success {
            for e in &result.errors {
                eprintln!("{}", e);
            }
            let code = run_exit_code(&result);
            audit::summary(code as i32);
            return ExitCode::from(code);
        }
        let attested = match early {
            Some(r) => r,
            None => attest_run(&source, &filename, input, &result, &attest_drivers, run_pub),
        };
        match attested {
            Ok(fields) => println!("{}", fields),
            Err(e) => {
                eprintln!("synsema run --attest: {}", e);
                audit::summary(1);
                return ExitCode::from(1);
            }
        }
        audit::summary(0);
        return ExitCode::SUCCESS;
    }

    // Camino normal: swarm real (DE-011). Los `spawn` corren en hilos aislados; un agente
    // que falla NO tumba el main ni trunca su salida. Sale ≠0 si el main falla o si algún
    // agente terminó en ERROR. El techo del host (si hay) se propaga a los agentes.
    // v0.6.46 (E6): con auditor la salida NO va en vivo (ni `print`, ni el vaciado de `flush` y
    // `read_line`): se junta y sale después del recibo.
    let result = if auditor.is_none() {
        synsema_core::interpreter::LIVE_STDOUT.store(true, std::sync::atomic::Ordering::Relaxed);
        run_program_ceiled(&source, &filename, ceiling)
    } else {
        run_program_ceiled_opts(&source, &filename, ceiling, false)
    };
    if let Some(a) = &auditor {
        if let Err(code) = emit_receipt(a, None) {
            return code;
        }
    }
    for line in &result.output {
        println!("{}", line);
    }
    for e in &result.errors {
        eprintln!("{}", e);
    }
    let mut code = run_exit_code(&result);
    if replay_flag.is_some() {
        match sealed_receipt::replay_verdict(!result.success, result.exit_code) {
            Ok(m) => eprintln!("{}", m),
            Err(m) => {
                // Si el corte ya salió como el error de la corrida, no se repite.
                if !result.errors.iter().any(|e| e.contains(&m)) {
                    eprintln!("{}", m);
                }
                // Ronda 2 (B4): una diferencia sale con 1 aunque la corrida terminara con
                // `exit(n)`; con `n` no se distinguía de un replay que coincide.
                code = 1;
            }
        }
    }
    audit::summary(code as i32);
    ExitCode::from(code)
}

/// v0.6.46 (E6): arma y entrega el recibo sellado. Sin recibo no sale la salida: es lo que el host
/// pidió al poner un auditor.
fn emit_receipt(a: &sealed_receipt::Auditor, config_sha: Option<String>) -> Result<(), ExitCode> {
    match a.receipt(config_sha).and_then(|r| a.emit(&r)) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("synsema run: the sealed receipt could not be delivered: {}", e);
            audit::summary(1);
            Err(ExitCode::from(1))
        }
    }
}

/// El campo `steps` de un informe JSON: el contador, o `null` si la corrida tocó datos privados.
///
/// T5 (ronda 5) — el contador de pasos es UN PASO POR NODO DEL AST, o sea lineal en lo que el
/// programa recorrió. Después de un bucle cuya condición dependió de un secreto, `steps` ES el
/// secreto con una multiplicación y una suma encima: `(steps() - base - 24) / 4` lo reconstruía
/// exacto. El builtin `steps()` ya sale etiquetado con lo que la corrida tocó, pero este campo no
/// pasa por el programa — lo publica el host por su cuenta, y por eso se omite acá.
fn steps_field(result: &synsema_core::interpreter::RunResult) -> serde_json::Value {
    if result.touched_private {
        return serde_json::Value::Null;
    }
    serde_json::json!(result.steps)
}

/// El cierre de `run --attest`: hashea programa, entrada y salida, pide a la
/// plataforma un documento con `report_data = sha256(program_sha ‖ input_sha ‖ output_sha ‖
/// config_sha)` y devuelve `{output_sha, steps, state_root, program_sha, input_sha, config,
/// Config_sha, attestation: {format, document (base64), driver, mock?}}`. `state_root` =
/// keccak256 de la salida (lo que un contrato compararía entre dos TEEs).
///
/// Qué se ata y qué no : `output` es la salida COLECTADA del programa — las
/// líneas de `print` **y las de `log`/`show`** (van al mismo buffer) — unida con `\n` sin `\n`
/// Final; `steps` va en el JSON como dato informativo pero NO entra en `report_data` (depende
/// del contador del intérprete, no del resultado). `config`  = `{labels, ceiling
/// (el determinista, "stdout"), tls_key: "none", engine, profile: "pure", drivers}`: el cliente sabe
/// bajo qué modo corrió el programa, no sólo cuál. Con varios drivers (`SYNSEMA_ATTEST=tsm,nitro-tpm`)
/// cada uno firma el MISMO `report_data`; `attestation` es el del primero y `attestations` los trae
/// todos. Si uno falla, no hay artefacto.
///
/// v0.6.46 (E6): con auditor, `run_pub` (la pública que firma el recibo sellado) entra al
/// `report_data` como `sha256(run_pub)` al final de lo atado, y el JSON la trae en `run_key`: el
/// documento de la plataforma responde por la clave que firmó el recibo. Sin auditor, nada cambia.
fn attest_run(source: &str, filename: &str, input: &[u8], result: &synsema_core::interpreter::RunResult, drivers: &[synsema_stdlib::attest::Driver], run_pub: Option<[u8; 32]>) -> Result<serde_json::Value, String> {
    use synsema_core::bytesutil::{b64_encode, hex_encode};
    use synsema_stdlib::attest::{attest_documents_with, current_program_sha, document_json, keccak256, program_sha, sha256, AttestConfig, AttestRequest};
    let joined = result.output.join("\n");
    let program_sha = program_sha(source, filename)?;
    // Lo que se atesta tiene que ser lo que corrió: los bytes que leyó el cargador de módulos.
    if let Some(ran) = current_program_sha() {
        if ran != program_sha {
            return Err("a module changed on disk while the program ran; refusing to attest a program_sha that is not the one that ran".to_string());
        }
    }
    let input_sha = sha256(input);
    let output_sha = sha256(joined.as_bytes());
    let state_root = keccak256(joined.as_bytes());
    let config = AttestConfig {
        labels: host::labels(),
        ceiling: Some(synsema_capabilities::model::build_ceiling_deterministic()),
        tls_key: "none",
        profile: "pure",
        drivers: drivers.iter().map(|d| d.name()).collect(),
        receipt_signer: None,
        // v0.6.58 (§13, D-15): los paquetes, atados como en el header sellado.
        modules: synsema_stdlib::attest::ran_modules(source, filename)?,
    };
    let config_sha = config.sha();
    let mut bound = Vec::with_capacity(128);
    bound.extend_from_slice(&program_sha);
    bound.extend_from_slice(&input_sha);
    bound.extend_from_slice(&output_sha);
    bound.extend_from_slice(&config_sha);
    if let Some(pk) = &run_pub {
        bound.extend_from_slice(&sha256(pk));
    }
    let report_data = sha256(&bound);
    let all = attest_documents_with(&drivers, &AttestRequest { report_data: report_data.to_vec(), nonce: None, public_key: None })?;
    let res = &all[0];
    let mut attestation = serde_json::json!({
        "format": res.format,
        "document": b64_encode(&res.document),
        "driver": res.driver,
    });
    if res.driver == "mock" {
        attestation["mock"] = serde_json::Value::Bool(true);
    }
    if let Some(aux) = &res.aux {
        attestation["aux"] = serde_json::Value::String(b64_encode(aux));
    }
    if let Some(log) = &res.event_log {
        attestation["event_log"] = serde_json::Value::String(log.clone());
    }
    if let Some(root) = &res.root {
        attestation["root"] = serde_json::Value::String(b64_encode(root));
    }
    let mut out = serde_json::json!({
        "output_sha": hex_encode(&output_sha),
        // T5 (ronda 5): `null` si la corrida tocó privados — ver `steps_field`. Acá pesa el
        // doble: el documento atestado es el artefacto cuyo propósito es que un tercero lo
        // verifique, y dos corridas con secretos distintos daban el MISMO `output_sha` con
        // `steps` distinto.
        "steps": steps_field(result),
        "state_root": hex_encode(&state_root),
        "program_sha": hex_encode(&program_sha),
        "input_sha": hex_encode(&input_sha),
        "config": config.json(),
        "config_sha": hex_encode(&config_sha),
        "attestation": attestation,
        "attestations": all.iter().map(document_json).collect::<Vec<_>>(),
    });
    if let Some(pk) = &run_pub {
        out["run_key"] = serde_json::json!(synsema_core::bytesutil::b64url_encode(pk));
    }
    Ok(out)
}

/// Test [-v] [--flat] <archivo.syn | dir>: corre los bloques `test` y reporta ✓/✗.
/// Exit 0 si todos pasan; 1 si alguno falla; 2 por error de uso/archivo ilegible.
fn cmd_test(args: &[String]) -> ExitCode {
    let host = match take_host_flags("test", &args[2..]) {
        Ok(h) => h,
        Err(code) => return code,
    };
    let mut flat = false;
    let mut verbose = false;
    // Varios archivos o directorios, como `cargo test`/`pytest`/`go test` (antes quedaba el
    // último en silencio: `synsema test a.syn b.syn` corría sólo b.syn).
    let mut paths: Vec<String> = Vec::new();
    // v0.6.49 (B11): el recibo sellado, como en `run` (un archivo: un recibo sella una corrida).
    let mut auditor_flag: Option<String> = None;
    let mut receipt_flag: Option<String> = None;
    let mut i = 0;
    while i < host.rest.len() {
        let a = &host.rest[i];
        match a.as_str() {
            "--flat" => flat = true,
            "-v" | "--verbose" => verbose = true,
            flag @ ("--auditor" | "--receipt") => match host.rest.get(i + 1) {
                Some(v) if sealed_receipt::is_flag_value(flag, v) => {
                    if flag == "--auditor" {
                        auditor_flag = Some(v.clone());
                    } else {
                        receipt_flag = Some(v.clone());
                    }
                    i += 1;
                }
                _ => {
                    eprintln!("synsema test: {} needs a value", flag);
                    return ExitCode::from(2);
                }
            },
            p if !p.starts_with('-') => paths.push(p.to_string()),
            other => {
                eprintln!("synsema test: unknown flag '{}'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    if paths.is_empty() {
        eprintln!("uso: synsema test [-v] [--flat] [--auditor <auditor public key> [--receipt <ruta|fd:N>]] [--sandbox | --cap-set <list>] [--trusted <nombre=ruta>]... [--trusted-cap-set <list>] [--trusted-templates <nombre=dir>]... [--profile native|pure] [--audit json|<ruta>|fd:N] <archivo.syn | dir>...");
        return ExitCode::from(2);
    }
    // Techo de capabilities del host (--sandbox/--cap-set): opt-in, defense-in-depth.
    let ceiling = match host.ceiling("test") {
        Ok(c) => c,
        Err(code) => return code,
    };
    if let Err(code) = host.apply_profile("test") {
        return code;
    }
    if let Err(code) = host.apply_audit("test", false) {
        return code;
    }
    host::set_program_args(host.program_args.clone());
    let mut files: Vec<String> = Vec::new();
    for path in &paths {
        let found = match collect_syn_files(path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("synsema test: cannot read '{}': {}", path, e);
                return ExitCode::from(2);
            }
        };
        if found.is_empty() {
            eprintln!("synsema test: no .syn files in '{}'", path);
            return ExitCode::from(2);
        }
        for f in found {
            if !files.contains(&f) {
                files.push(f);
            }
        }
    }
    let auditor = match sealed_receipt::from_flags("test", auditor_flag, receipt_flag) {
        Ok(a) => a,
        Err(code) => return code,
    };
    if auditor.is_some() && files.len() != 1 {
        eprintln!("synsema test: --auditor seals one run; pass one test file ({} found)", files.len());
        return ExitCode::from(2);
    }
    if let Some(a) = &auditor {
        a.install();
    }
    let multi = files.len() > 1;
    let mut total_passed = 0usize;
    let mut total_failed = 0usize;
    for file in &files {
        if project_preflight("test", file).is_err() {
            total_failed += 1;
            continue;
        }
        let mut source = match std::fs::read_to_string(file) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("no se pudo leer '{}': {}", file, e);
                total_failed += 1;
                continue;
            }
        };
        if flat || file.ends_with(".fsyn") {
            source = synsema_core::flat_syntax::translate_flat(&source);
        }
        if multi {
            println!("{}:", file);
        }
        let report = run_tests_ceiled(&source, file, ceiling.clone());
        // Con auditor, el recibo sale antes que el informe (como la salida de `run`).
        if let Some(a) = &auditor {
            if let Err(code) = emit_receipt(a, None) {
                return code;
            }
        }
        print_test_report(&report, verbose);
        total_passed += report.passed;
        total_failed += report.failed;
    }
    let total = total_passed + total_failed;
    println!("{} passed, {} failed ({} total)", total_passed, total_failed, total);
    if total_failed > 0 {
        audit::summary(1);
        ExitCode::from(1)
    } else {
        audit::summary(0);
        ExitCode::SUCCESS
    }
}

/// Imprime el reporte de un archivo: ✓/✗ por test (+ stdout de los tests sólo con `-v`).
fn print_test_report(report: &TestReport, verbose: bool) {
    if verbose {
        for line in &report.output {
            println!("  | {}", line);
        }
    }
    for o in &report.outcomes {
        if o.passed {
            println!("  \u{2713} {}", o.name); // ✓
        } else {
            let msg = o.message.as_deref().unwrap_or("failed");
            println!("  \u{2717} {}: {}", o.name, msg); // ✗
        }
    }
}

/// Recolecta archivos `.syn`: un archivo solo, o todos los `*.syn` de un dir (recursivo).
fn collect_syn_files(path: &str) -> std::io::Result<Vec<String>> {
    let p = std::path::Path::new(path);
    if p.is_file() {
        return Ok(vec![path.to_string()]);
    }
    if p.is_dir() {
        let mut out = Vec::new();
        collect_syn_dir(p, &mut out)?;
        out.sort();
        return Ok(out);
    }
    // `tests/*.test.syn` llega sin expandir desde PowerShell y cmd (no expanden globs): se
    // expande acá, en el último componente, con el mismo `fnmatch` de los scopes.
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.contains(['*', '?']) {
        // El directorio como lo escribió el usuario (`tests/`), no reescrito con `\`.
        let dir = &path[..path.len() - name.len()];
        let mut out = Vec::new();
        for entry in std::fs::read_dir(if dir.is_empty() { "." } else { dir })? {
            let entry = entry?;
            let file = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_file() && synsema_core::capscope::fnmatch(&file, name) {
                out.push(format!("{}{}", dir, file));
            }
        }
        out.sort();
        return Ok(out);
    }
    Err(std::io::Error::new(std::io::ErrorKind::NotFound, "not a file or a directory"))
}

fn collect_syn_dir(dir: &std::path::Path, out: &mut Vec<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_syn_dir(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("syn") {
            out.push(path.to_string_lossy().into_owned());
        }
    }
    Ok(())
}

/// `serve --watch`: proceso hijo `synsema serve <mismos args sin --watch>` + polling
/// de mtimes de los `.syn` bajo el directorio del programa. Cambio → kill + respawn.
/// Si el hijo muere solo (p.ej. error de arranque), se espera al PRÓXIMO cambio para
/// reintentar (nada de crash-loop girando).
fn run_serve_watch(entry: &str) -> ExitCode {
    use std::collections::HashMap;
    use std::time::{Duration, SystemTime};

    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("synsema serve --watch: could not resolve current exe: {}", e);
            return ExitCode::from(1);
        }
    };
    // argv del hijo = argv original sin `--watch` y sin el nombre del binario.
    let child_args: Vec<String> =
        std::env::args().skip(1).filter(|a| a != "--watch").collect();
    let entry_path = std::path::PathBuf::from(entry);
    let watch_root = entry_path
        .parent()
        .map(|p| p.to_path_buf())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::PathBuf::from("."));

    let snapshot = |root: &std::path::Path| -> HashMap<String, SystemTime> {
        let mut files: Vec<String> = vec![entry.to_string()];
        let _ = collect_syn_dir(root, &mut files);
        let mut map = HashMap::new();
        for f in files {
            if let Ok(meta) = std::fs::metadata(&f) {
                if let Ok(m) = meta.modified() {
                    map.insert(f, m);
                }
            }
        }
        map
    };
    let changed_file = |old: &HashMap<String, SystemTime>, new: &HashMap<String, SystemTime>| {
        for (f, m) in new {
            match old.get(f) {
                None => return Some(f.clone()),
                Some(om) if om != m => return Some(f.clone()),
                _ => {}
            }
        }
        old.keys().find(|f| !new.contains_key(*f)).cloned()
    };

    loop {
        let mut snap = snapshot(&watch_root);
        let mut child = match std::process::Command::new(&exe).args(&child_args).spawn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("synsema serve --watch: could not spawn server: {}", e);
                return ExitCode::from(1);
            }
        };
        // Vigilar: cambio de archivos → reinicio; hijo muerto → esperar un cambio.
        let reason: String;
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let now = snapshot(&watch_root);
            if let Some(f) = changed_file(&snap, &now) {
                let _ = child.kill();
                let _ = child.wait();
                reason = f;
                break;
            }
            if let Ok(Some(status)) = child.try_wait() {
                eprintln!(
                    "[watch] server exited ({}). Waiting for a file change to retry...",
                    status
                );
                loop {
                    std::thread::sleep(Duration::from_millis(500));
                    let now = snapshot(&watch_root);
                    if changed_file(&snap, &now).is_some() {
                        break;
                    }
                    snap = now;
                }
                reason = "restart after exit".to_string();
                break;
            }
            snap = now;
        }
        eprintln!("[watch] {} changed — restarting server", reason);
    }
}

/// check <archivo.syn>: parsea sin ejecutar; reporta cantidad de statements o el error.
/// Los avisos de capabilities de `check` (T1): reusa el contrato por archivo de `synsema code
/// caps` (declaradas / necesarias / faltantes, con importadores transitivos) y lo vuelca en
/// una línea por capability faltante. Las ambiente bajo `run` (`time`, `llm`, `stdout`) no
/// gritan: se auto-conceden ahí y `code caps` las marca aparte.
/// v0.6.45 (A11, decisión V1-C6) — `fetch(url, "POST", …)` posicional sale en v1. Sólo se avisa
/// cuando el segundo argumento es un literal que no es un mapa (texto o `nothing`): un segundo
/// argumento variable puede ser el mapa de opciones, y ahí no se adivina.
fn deprecated_fetch_warnings(program: &synsema_core::ast::Program, path: &str) -> Vec<String> {
    use synsema_core::ast::NodeKind as NK;
    let mut out = Vec::new();
    for stmt in &program.statements {
        synsema_core::ast_api::walk(stmt, &mut |n| {
            let NK::TaskCall { name, arguments } = &n.kind else { return };
            if !matches!(&name.kind, NK::Identifier { name } if name == "fetch") {
                return;
            }
            let Some(second) = arguments.get(1) else { return };
            if is_positional_literal(&second.value.kind) {
                out.push(format!(
                    "{}:{}: warning: fetch(url, method, headers, body, timeout) is deprecated and goes away in v1 — write fetch(url, {{\"method\": …, \"headers\": …, \"body\": …, \"timeout\": …}})",
                    path, n.location.line
                ));
            }
        });
    }
    out
}

/// v0.6.45 (B8) — los builtins HTTP con más de dos opcionales: del tercero en adelante van por
/// nombre (`http_get(url, headers, query, timeout = 10)`). Cada fila: (builtin, obligatorios,
/// nombres de todos los parámetros en orden).
const NAMED_AFTER_TWO: &[(&str, usize, &[&str])] = &[
    ("http", 2, &["method", "url", "headers", "query", "body", "timeout", "form"]),
    ("http_bytes", 2, &["method", "url", "headers", "query", "body", "timeout", "form"]),
    ("http_get", 1, &["url", "headers", "query", "timeout"]),
    ("http_post", 1, &["url", "body", "headers", "timeout", "form"]),
    ("http_put", 1, &["url", "body", "headers", "timeout", "form"]),
];

/// v0.6.46 (E1.8) — un `require secret("K")` sin `for` cuando K va en la URL, la query, el body o
/// el form de una request: en runtime es error (un secret no atado sólo va en un header), y acá se
/// avisa antes con la línea a escribir. Se sigue `secret("K")` escrito en el argumento o por una
/// variable (`let k be secret("K")`); los headers no cuentan. Aviso, no error.
fn unbound_secret_warnings(program: &synsema_core::ast::Program, path: &str) -> Vec<String> {
    use std::collections::{HashMap, HashSet};
    use synsema_core::ast::{Node, NodeKind as NK};
    fn lit(n: &Node) -> Option<&str> {
        match &n.kind {
            NK::TextLiteral { value } => Some(value.as_str()),
            _ => None,
        }
    }
    fn secret_call(n: &Node) -> Option<&str> {
        match &n.kind {
            NK::TaskCall { name, arguments } if matches!(&name.kind, NK::Identifier { name } if name == "secret") => {
                arguments.first().and_then(|a| lit(&a.value))
            }
            _ => None,
        }
    }
    let mut unbound: HashSet<String> = HashSet::new();
    let mut bound: HashSet<String> = HashSet::new();
    let mut vars: HashMap<String, String> = HashMap::new();
    for stmt in &program.statements {
        synsema_core::ast_api::walk(stmt, &mut |n| match &n.kind {
            NK::RequireStatement { capability, scope: Some(sc), bound_to } if capability == "secret" => {
                if let Some(k) = lit(sc) {
                    if bound_to.is_some() {
                        bound.insert(k.to_string());
                    } else {
                        unbound.insert(k.to_string());
                    }
                }
            }
            NK::LetBinding { name, value, .. } => {
                if let Some(k) = secret_call(value) {
                    vars.insert(name.to_string(), k.to_string());
                }
            }
            _ => {}
        });
    }
    let unbound: HashSet<String> = unbound.difference(&bound).cloned().collect();
    if unbound.is_empty() {
        return Vec::new();
    }
    // (builtin, posición y nombre de la URL, la query, el body y el form; un `Arg` con nombre
    // cuenta igual).
    const PLACES: &[(&str, &[(usize, &str)])] = &[
        ("http", &[(1, "url"), (3, "query"), (4, "body"), (6, "form")]),
        ("http_bytes", &[(1, "url"), (3, "query"), (4, "body"), (6, "form")]),
        ("http_get", &[(0, "url"), (2, "query")]),
        ("http_post", &[(0, "url"), (1, "body"), (4, "form")]),
        ("http_put", &[(0, "url"), (1, "body"), (4, "form")]),
        ("http_delete", &[(0, "url")]),
        ("fetch", &[(0, "url"), (3, "body")]),
        ("ws_connect", &[(0, "url")]),
    ];
    let mentions = |n: &Node| -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        synsema_core::ast_api::walk(n, &mut |m| {
            let k = match &m.kind {
                NK::Identifier { name } => vars.get(name.as_str()).cloned(),
                _ => secret_call(m).map(str::to_string),
            };
            if let Some(k) = k {
                if unbound.contains(&k) && !found.contains(&k) {
                    found.push(k);
                }
            }
        });
        found
    };
    // El host escrito antes del primer hueco de la URL (`https://api.x.com/v2/{k}`).
    let host_of = |n: &Node| -> Option<String> {
        let mut first: Option<String> = None;
        synsema_core::ast_api::walk(n, &mut |m| {
            if first.is_none() {
                first = lit(m).map(str::to_string);
            }
        });
        let t = first?;
        let rest = t.split_once("://")?.1;
        let host = &rest[..rest.find(['/', '?', '#'])?];
        (!host.is_empty() && !host.contains('@')).then(|| host.to_string())
    };
    let mut out = Vec::new();
    for stmt in &program.statements {
        synsema_core::ast_api::walk(stmt, &mut |n| {
            let NK::TaskCall { name, arguments } = &n.kind else { return };
            let NK::Identifier { name: callee } = &name.kind else { return };
            let Some((f, places)) = PLACES.iter().find(|(f, _)| *f == callee.as_str()) else { return };
            let positional: Vec<&Node> = arguments.iter().filter(|a| a.name.is_none()).map(|a| &a.value).collect();
            let mut hits: Vec<(&str, &Node)> = Vec::new();
            for &(i, what) in places.iter() {
                if let Some(v) = positional.get(i) {
                    hits.push((what, *v));
                }
                for a in arguments.iter().filter(|a| a.name.as_deref() == Some(what)) {
                    hits.push((what, &a.value));
                }
            }
            // `fetch(url, {"body": …, "form": …})`: las claves del mapa de opciones.
            if *f == "fetch" {
                if let Some(Node { kind: NK::MapLiteral { pairs }, .. }) = positional.get(1).copied() {
                    for (k, v) in pairs {
                        match lit(k) {
                            Some("body") => hits.push(("body", v)),
                            Some("form") => hits.push(("form", v)),
                            _ => {}
                        }
                    }
                }
            }
            let url = hits.iter().find(|(w, _)| *w == "url").map(|(_, v)| *v);
            let host = url.and_then(host_of).unwrap_or_else(|| "<the host>".to_string());
            for (what, v) in &hits {
                for k in mentions(v) {
                    out.push(format!(
                        "{}:{}: warning: secret(\"{}\") goes in the {} of {}() but is not bound to a host, and an unbound secret only goes in a header: write `require secret(\"{}\") for net(\"{}\")`",
                        path, n.location.line, k, what, f, k, host
                    ));
                }
            }
        });
    }
    out
}

fn positional_beyond_two_warnings(program: &synsema_core::ast::Program, path: &str) -> Vec<String> {
    use synsema_core::ast::NodeKind as NK;
    let mut out = Vec::new();
    for stmt in &program.statements {
        synsema_core::ast_api::walk(stmt, &mut |n| {
            let NK::TaskCall { name, arguments } = &n.kind else { return };
            let NK::Identifier { name: callee } = &name.kind else { return };
            let Some((f, req, names)) = NAMED_AFTER_TWO.iter().find(|(f, _, _)| *f == callee.as_str()) else { return };
            let positional = arguments.iter().filter(|a| a.name.is_none()).count();
            if positional > req + 2 {
                let extra: Vec<&str> = names[req + 2..positional.min(names.len())].to_vec();
                out.push(format!(
                    "{}:{}: warning: {}() takes at most two optional arguments by position; pass {} by name ({} = …) — the positional form goes away in v1",
                    path,
                    n.location.line,
                    f,
                    extra.join(", "),
                    extra[0]
                ));
            }
        });
    }
    out
}

fn is_positional_literal(k: &synsema_core::ast::NodeKind) -> bool {
    use synsema_core::ast::NodeKind as NK;
    match k {
        NK::TextLiteral { .. } => true,
        NK::Identifier { name } => name == "nothing",
        _ => false,
    }
}

/// v0.6.45 (A10) — una llamada `f(...)` a un nombre que no existe en ningún lado (`without(xs, k)`
/// sin `task without` ni builtin) pasaba `check` y fallaba recién cuando esa línea corría
/// (`Undefined variable: 'without'`). Conservador a propósito, para no dar falsos positivos: avisa
/// sólo si el nombre no es un builtin del motor (la lista sale del wiring real, no de una tabla) y no
/// aparece definido en NINGÚN lugar del archivo (task, `let`, parámetro, variable de `each`/`recover`
/// /`observe`, tipo, variante, agente, alias, grupo de rutas, parámetro de ruta, patrón) ni usado como
/// valor (un nombre que viaja como valor puede ser una lambda). Sin alcances: si está definido en otro
/// lado del archivo, no se juzga. Las llamadas `alias.f()` ya las cubre el aviso de exports.
fn undefined_call_warnings(program: &synsema_core::ast::Program, path: &str) -> Vec<String> {
    use synsema_core::ast::{Node, NodeKind as NK};
    use std::collections::HashSet;
    let mut defined: HashSet<String> = HashSet::new();
    let mut callees: HashSet<*const Node> = HashSet::new();
    let mut calls: Vec<(String, usize)> = Vec::new();
    for stmt in &program.statements {
        synsema_core::ast_api::walk(stmt, &mut |n| {
            match &n.kind {
                NK::TaskCall { name, .. } => {
                    if let NK::Identifier { name: callee } = &name.kind {
                        callees.insert(name.as_ref() as *const Node);
                        calls.push((callee.to_string(), n.location.line));
                    }
                }
                NK::TaskDefinition { name, parameters, .. } => {
                    defined.insert(name.clone());
                    defined.extend(parameters.iter().map(|p| p.name.to_string()));
                }
                NK::LambdaExpression { parameters, .. } => defined.extend(parameters.iter().map(|p| p.to_string())),
                NK::LetBinding { name, .. } => {
                    defined.insert(name.to_string());
                }
                NK::EachStatement { variable, .. } => {
                    defined.insert(variable.to_string());
                }
                NK::TryRecover { error_variable, .. } => {
                    defined.insert(error_variable.clone());
                }
                NK::ObserveStatement { variable, .. } => {
                    defined.insert(variable.clone());
                }
                NK::TypeDefinition { name, .. } | NK::AgentDefinition { name, .. } | NK::RoutesDeclaration { name, .. } => {
                    defined.insert(name.clone());
                }
                NK::EnumDefinition { name, variants } => {
                    defined.insert(name.clone());
                    defined.extend(variants.iter().map(|(v, _)| v.clone()));
                }
                NK::UseImport { alias, .. } => {
                    defined.insert(alias.clone());
                }
                NK::RouteDefinition { param_names, .. } => defined.extend(param_names.iter().cloned()),
                NK::ExpectStatement { target, .. } => {
                    defined.insert(target.clone());
                }
                NK::ListPattern { rest: Some(Some(r)), .. } => {
                    defined.insert(r.clone());
                }
                NK::MapPattern { fields } => defined.extend(fields.iter().map(|(f, _)| f.clone())),
                _ => {}
            }
        });
    }
    // Un identificador que aparece como VALOR (no como el nombre de una llamada): una variable, un
    // patrón que liga, una task pasada a `apply`. Si el nombre se usa así en algún lado, no se juzga.
    for stmt in &program.statements {
        synsema_core::ast_api::walk(stmt, &mut |n| {
            if let NK::Identifier { name } = &n.kind {
                if !callees.contains(&(n as *const Node)) {
                    defined.insert(name.to_string());
                }
            }
        });
    }
    let candidates: Vec<(String, usize)> = calls.into_iter().filter(|(name, _)| !defined.contains(name)).collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    // La lista real de builtins arma dos intérpretes: sólo si hay algo que juzgar.
    let mut builtins: HashSet<String> = synsema_runtime::engine::registered_builtin_names().into_iter().collect();
    builtins.extend(synsema_runtime::serve::registered_serve_builtin_names());
    builtins.extend(synsema_stdlib::routing::REQUEST_NAMES.iter().map(|s| s.to_string()));
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (name, line) in candidates {
        if builtins.contains(&name) || !seen.insert(name.clone()) {
            continue;
        }
        let hint = synsema_core::reflexes::name_hint(&name).map(|h| format!(" — did you mean {}?", h)).unwrap_or_default();
        out.push(format!(
            "{}:{}: warning: `{}(...)` — there is no task, variable or builtin named '{}' in this file; it fails when that line runs{}",
            path, line, name, name, hint
        ));
    }
    out
}

/// v0.6.46: los avisos del CLI para `synsema code check` y la tool `check` del MCP, los mismos que
/// imprime `synsema check`.
pub(crate) fn cli_lints(program: &synsema_core::ast::Program, path: &str) -> Vec<String> {
    let mut out = undefined_call_warnings(program, path);
    out.extend(deprecated_fetch_warnings(program, path));
    out.extend(positional_beyond_two_warnings(program, path));
    out.extend(unbound_secret_warnings(program, path));
    out.extend(tls_auto_ip_warnings(program, path));
    out
}

/// v0.6.54 (pendiente de v0.6.53): `tls auto` con dos IPs en `domain` es un error al arrancar el
/// `serve`; `check` lo avisa antes, con el mismo texto, cuando `domain` es un literal.
fn tls_auto_ip_warnings(program: &synsema_core::ast::Program, path: &str) -> Vec<String> {
    use synsema_core::ast::NodeKind as NK;
    let mut out = Vec::new();
    for stmt in &program.statements {
        synsema_core::ast_api::walk(stmt, &mut |n| {
            let NK::ServeBlock { acme: Some(acme), .. } = &n.kind else { return };
            let (true, Some(domain)) = (acme.tls_auto, acme.domain.as_deref()) else { return };
            let texts: Vec<String> = match &domain.kind {
                NK::ListLiteral { elements } => elements
                    .iter()
                    .filter_map(|e| match &e.kind {
                        NK::TextLiteral { value } => Some(value.to_string()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            if let Some(msg) = synsema_runtime::serve::more_than_one_ip(&texts) {
                out.push(format!("{}:{}: warning: {} — `serve` stops with this error when it starts", path, domain.location.line, msg));
            }
        });
    }
    out
}

fn capability_warnings(path: &str) -> Vec<String> {
    use synsema_core::codeintel::{caps, Root};
    let p = std::path::Path::new(path);
    let dir = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let Some(file_name) = p.file_name().and_then(|s| s.to_str()) else { return Vec::new() };
    let report = caps(&Root::new(dir), Some(file_name));
    let mut out = Vec::new();
    let Some(files) = report["files"].as_array() else { return out };
    for f in files {
        let rel = f["file"].as_str().unwrap_or(path);
        let Some(missing) = f["missing"].as_array() else { continue };
        for m in missing {
            if m["ambient"].as_bool().unwrap_or(false) {
                continue;
            }
            let cap = m["cap"].as_str().unwrap_or("?");
            let scope = m["scope"].as_str().map(|s| format!("(\"{}\")", s)).unwrap_or_default();
            let hint = m["hint"].as_str().unwrap_or("");
            let by: Vec<String> = m["needed_by"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|b| format!("{} (line {})", b["symbol"].as_str().unwrap_or("?"), b["line"]))
                        .collect()
                })
                .unwrap_or_default();
            out.push(format!(
                "warning: {}: {}{} is used by {} but no `require` grants it — {}. A module's needs are declared by the file that imports it.",
                rel,
                cap,
                scope,
                by.join(", "),
                hint
            ));
        }
    }
    out
}

fn cmd_check(args: &[String]) -> ExitCode {
    // v0.6.51: `--templates <dir>` valida cada `render("…")` literal contra esa carpeta, como la lee
    // una herramienta de confianza a la que el host le da `--trusted-templates nombre=<dir>`. Sin
    // él, contra el directorio de trabajo, como `render` en un programa.
    let mut path: Option<String> = None;
    let mut templates: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--templates" => match args.get(i + 1) {
                Some(d) => {
                    templates = Some(d.clone());
                    i += 1;
                }
                None => {
                    eprintln!("synsema check: --templates takes the folder of the templates, e.g. --templates ./tools-templates");
                    return ExitCode::from(2);
                }
            },
            other if path.is_none() => path = Some(other.to_string()),
            other => {
                eprintln!("synsema check: unexpected argument '{}'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(mut path) = path else {
        eprintln!("uso: synsema check [--templates <dir>] <archivo.syn>");
        return ExitCode::from(2);
    };
    if let Err(code) = project_preflight("check", &path) {
        return code;
    }
    let source = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("no se pudo leer '{}': {}", path, e);
            return ExitCode::from(1);
        }
    };
    if let Some(dir) = &templates {
        // El programa y sus módulos se resuelven desde su ruta (absoluta); los templates, desde
        // la carpeta, que pasa a ser el directorio de trabajo del chequeo.
        if let Ok(abs) = std::fs::canonicalize(&path) {
            path = strip_verbatim(&abs);
        }
        if let Err(e) = std::env::set_current_dir(dir) {
            eprintln!("synsema check: --templates {}: {}", dir, e);
            return ExitCode::from(1);
        }
    }
    use synsema_core::parser::CompileError;
    match synsema_core::parser::parse_source(&source, &path) {
        Ok(program) => {
            // v0.6.49 (B7): un builtin protegido (`declassify`, `private`…) leído como valor o
            // redefinido es un error de carga en `run` y en `code check`; `check` daba OK.
            if let Err(synsema_core::interpreter::Control::Error(re)) = synsema_core::interpreter::check_protected_names(&program) {
                match &re.location {
                    Some(l) => eprintln!("Error: {}:{}:{}: {}", l.file, l.line, l.column, re.message),
                    None => eprintln!("Error: {}", re.message),
                }
                return ExitCode::from(1);
            }
            // Chequeo estático profundo: módulos `use` (recursivo, mismas reglas que
            // el runtime) + templates `render("literal")` (existen y parsean). Un
            // import roto o un template con typo falla en `check`, no en producción.
            // v0.6.20 — los avisos (alias sombreado, ruta `/:x` que tapa URLs reservadas) van a
            // stderr después del OK; nunca cambian el exit code.
            let load = |resolved: &str, raw: &str| -> Result<synsema_core::ast::Program, String> {
                let src = std::fs::read_to_string(resolved).map_err(|_| format!("module not found: {}", raw))?;
                synsema_core::parser::parse_source(&src, resolved).map_err(|e| e.to_string())
            };
            match synsema_core::templates::check_program_static_with_warnings(&program, &path, &load) {
                Ok(((modules, templates), warnings)) => {
                    let mut extras = Vec::new();
                    if modules > 0 {
                        extras.push(format!("{} module(s)", modules));
                    }
                    if templates > 0 {
                        extras.push(format!("{} template(s)", templates));
                    }
                    if extras.is_empty() {
                        println!("OK: {} statements parsed.", program.statements.len());
                    } else {
                        println!(
                            "OK: {} statements parsed. {} validated.",
                            program.statements.len(),
                            extras.join(" + ")
                        );
                    }
                    for w in &warnings {
                        eprintln!("{}", w);
                    }
                    for w in cli_lints(&program, &path) {
                        eprintln!("{}", w);
                    }
                    // T1 (DX, §10.3 del spec de identidad): lo que el programa —o una task de un
                    // módulo que importa— necesita y ningún `require` concede, con el `require`
                    // exacto. El equivalente al "no importaste el tipo": el importador declara
                    // (un `require` top-level en un módulo es error), y acá se entera ANTES de
                    // que el runtime le diga "Capability not granted". Aviso, no error: un módulo
                    // puede exponer tasks que este programa no llama.
                    for w in capability_warnings(&path) {
                        eprintln!("{}", w);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    // Un template que no está, sin `--templates`: si el archivo es una herramienta
                    // de confianza, sus templates son los que le da el host, no los del cwd.
                    if templates.is_none() && e.contains("template validation failed") && e.contains("not found") {
                        eprintln!("  (render() reads templates from the current directory; if this file is a trusted tool, check it against the folder the host gives it: synsema check --templates <dir> {})", path);
                    }
                    ExitCode::from(1)
                }
            }
        }
        Err(CompileError::Lex(e)) => {
            eprintln!("Error: {}", e);
            ExitCode::from(1)
        }
        Err(CompileError::Parse(e)) => {
            eprintln!("Error: {}", e);
            ExitCode::from(1)
        }
    }
}

/// openapi <archivo.syn> [--out openapi.json] [--base-url URL]: el `/openapi.json` que
/// el server publicaría, SIN ejecutar el programa ni abrir el puerto (para CI/build).
/// Mismo emisor que el server; las rutas salen del AST (`route` + `mount` resueltos
/// sintácticamente). Exit 2 si el archivo no tiene `serve`.
fn cmd_openapi(args: &[String]) -> ExitCode {
    let mut path: Option<String> = None;
    let mut out: Option<String> = None;
    let mut base: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out = args.get(i).cloned();
            }
            "--base-url" => {
                i += 1;
                base = args.get(i).cloned();
            }
            other => path = Some(other.to_string()),
        }
        i += 1;
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("uso: synsema openapi <archivo.syn> [--out openapi.json] [--base-url URL]");
            return ExitCode::from(2);
        }
    };
    if let Err(code) = project_preflight("openapi", &path) {
        return code;
    }
    let source = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("no se pudo leer '{}': {}", path, e);
            return ExitCode::from(1);
        }
    };
    let program = match synsema_core::parser::parse_source(&source, &path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error: {}", e);
            return ExitCode::from(1);
        }
    };
    use synsema_core::route_meta::{api_routes_static, StaticProgram};
    let sp = match StaticProgram::load(program, &path) {
        Ok(sp) => sp,
        Err(e) => {
            eprintln!("Error: {}", e);
            return ExitCode::from(1);
        }
    };
    let (info, routes) = match api_routes_static(&sp) {
        // V0.6.20  — el documento offline publica lo mismo que el servidor:
        // las rutas `private` quedan fuera.
        Ok(Some((info, routes))) => (info, routes.into_iter().filter(|r| !r.private).collect::<Vec<_>>()),
        Ok(None) => {
            eprintln!("{}: no 'serve' block — nothing to describe", path);
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            return ExitCode::from(1);
        }
    };
    let api = synsema_stdlib::discovery::ApiInfo {
        title: synsema_stdlib::discovery::ApiInfo::title_of(info.describe_about.as_deref(), info.intent.as_deref()),
        description: info.intent.clone(),
        version: info.describe_version.clone().unwrap_or_else(|| "0.0.0".to_string()),
        base_url: base.or_else(|| info.domain.as_ref().map(|d| format!("https://{}", d))),
        has_auth: info.has_auth_handler && routes.iter().any(|r| r.requires_auth),
        describe_api: info.describe_api.clone(),
    };
    let text = synsema_stdlib::discovery::openapi_text(&api, &routes);
    match out {
        Some(f) => {
            if let Err(e) = std::fs::write(&f, text.as_bytes()) {
                eprintln!("no se pudo escribir '{}': {}", f, e);
                return ExitCode::from(1);
            }
            eprintln!("{}: {} operation(s) → {}", path, routes.len(), f);
        }
        None => println!("{}", text),
    }
    ExitCode::SUCCESS
}

/// tokens <archivo.syn>: muestra el stream de tokens (debug).
fn cmd_tokens(args: &[String]) -> ExitCode {
    let path = match args.get(2) {
        Some(p) => p.clone(),
        None => {
            eprintln!("uso: synsema tokens <archivo.syn>");
            return ExitCode::from(2);
        }
    };
    let source = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("no se pudo leer '{}': {}", path, e);
            return ExitCode::from(1);
        }
    };
    match synsema_core::lexer::Lexer::new(&source, &path).tokenize() {
        Ok(tokens) => {
            for tok in &tokens {
                println!("  {:?}", tok);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Lexer error: {}", e);
            ExitCode::from(1)
        }
    }
}

/// ast <archivo.syn>: muestra el AST parseado (debug).
fn cmd_ast(args: &[String]) -> ExitCode {
    let path = match args.get(2) {
        Some(p) => p.clone(),
        None => {
            eprintln!("uso: synsema ast <archivo.syn>");
            return ExitCode::from(2);
        }
    };
    let source = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("no se pudo leer '{}': {}", path, e);
            return ExitCode::from(1);
        }
    };
    use synsema_core::parser::CompileError;
    match synsema_core::parser::parse_source(&source, &path) {
        Ok(program) => {
            for stmt in &program.statements {
                println!("{:#?}", stmt.kind);
            }
            ExitCode::SUCCESS
        }
        Err(CompileError::Lex(e)) => {
            eprintln!("Lexer error: {}", e);
            ExitCode::from(1)
        }
        Err(CompileError::Parse(e)) => {
            eprintln!("Parse error: {}", e);
            ExitCode::from(1)
        }
    }
}

/// daemon <start|stop|status|logs|restart> [program.syn]: gestiona procesos background.
fn cmd_daemon(args: &[String]) -> ExitCode {
    let action = match args.get(2).map(String::as_str) {
        Some(a) => a,
        None => {
            eprintln!("uso: synsema daemon <start|stop|status|logs|restart> [program.syn]");
            return ExitCode::from(2);
        }
    };

    if action == "status" {
        let statuses = daemon::daemon_status();
        println!("{}", daemon::format_status_table(&statuses));
        return ExitCode::SUCCESS;
    }

    let target = match args.get(3) {
        Some(t) => t.clone(),
        None => {
            eprintln!("uso: synsema daemon {} <program.syn>", action);
            return ExitCode::from(2);
        }
    };
    let extra: Vec<String> = args.get(4..).map(|s| s.to_vec()).unwrap_or_default();

    match action {
        "start" => {
            let r = daemon::daemon_start(&target, &extra);
            println!("{}", r.message);
            if r.status == "error" {
                return ExitCode::from(1);
            }
        }
        "stop" => {
            let r = daemon::daemon_stop(&target);
            println!("{}", r.message);
        }
        "restart" => {
            let r = daemon::daemon_restart(&target, &extra);
            println!("{}", r.message);
            if r.status == "error" {
                return ExitCode::from(1);
            }
        }
        "logs" => {
            let lines = args.get(4).and_then(|s| s.parse::<usize>().ok()).unwrap_or(50);
            println!("{}", daemon::daemon_logs(&target, lines));
        }
        other => {
            eprintln!("acción de daemon desconocida: {}", other);
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod jitless_tests {
    use super::jitless_requested;

    fn args(a: &[&str]) -> Vec<String> {
        std::iter::once("synsema").chain(a.iter().copied()).map(String::from).collect()
    }

    /// F4.2: sin el nivel nativo con `--jitless` en cualquier subcomando y con `serve --attested`
    /// (el modo endurecido); un `--jitless` del programa (después de `--`) no cuenta.
    #[test]
    fn jitless_is_requested_by_the_flag_and_by_attested_serve() {
        assert!(!jitless_requested(&args(&["run", "a.syn"])));
        assert!(jitless_requested(&args(&["run", "--jitless", "a.syn"])));
        assert!(jitless_requested(&args(&["run", "a.syn", "--jitless"])));
        assert!(jitless_requested(&args(&["--engine", "test", "--jitless", "t.syn"])));
        assert!(!jitless_requested(&args(&["run", "a.syn", "--", "--jitless"])));
        assert!(jitless_requested(&args(&["serve", "--attested", "app.syn"])));
        assert!(jitless_requested(&args(&["--engine", "serve", "app.syn", "--attested"])));
        assert!(!jitless_requested(&args(&["run", "a.syn", "--attested"])));
        assert!(!jitless_requested(&args(&["serve", "app.syn", "--", "--attested"])));
    }
}
