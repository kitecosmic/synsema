//! JSON ↔ SynValue + árbol de contenido como data. Extraído de server.rs para que
//! los módulos PUROS (charts, oidc, webauth) no dependan del server nativo: este
//! módulo compila en el perfil wasm (sin `native`), server.rs no. server.rs
//! re-exporta los símbolos públicos → los callers externos no cambian.

use synsema_core::types::SynMap;
use std::rc::Rc;


use synsema_core::bytesutil::b64_encode;
use synsema_core::interpreter::{Control, Interpreter, RuntimeError};
use synsema_core::number::{py_float_str, Number};
use synsema_core::types::{
    syn_bool, syn_int, syn_list, syn_map, syn_nothing, syn_text, ServerValue, SynValue,
};

fn err(msg: impl Into<String>) -> Control {
    Control::Error(RuntimeError::new(msg.into()))
}

/// v0.6.49 (B4): el aviso de un valor redactado al serializar. Decía siempre `[serve] warning: …
/// in a serialized response/SSE body`, también bajo `synsema run` (un `evm_rpc` con la URL atada,
/// un `push_send`): el prefijo y el lugar se eligen según el proceso corra `serve` o no.
#[cold]
fn warn_redacted(what: &str, tail: &str) {
    eprintln!("{}", redacted_warning(what, tail, under_serve()));
}

/// v0.6.51 (G1): ¿la corrida de este hilo es un `serve`? De la corrida, no del proceso: un `run` en el
/// mismo proceso que un `serve` (un embebedor, los tests) no dice `[serve]`.
fn under_serve() -> bool {
    synsema_core::run_scope::current().is_some_and(|r| r.is_serve())
}

fn redacted_warning(what: &str, tail: &str, under_serve: bool) -> String {
    let (prefix, place) = if under_serve {
        ("[serve] warning", "a serialized response/SSE body")
    } else {
        ("synsema: warning", "a value serialized to JSON")
    };
    format!("{}: {} was redacted in {}{}", prefix, what, place, tail)
}

/// Un task o un generador no es un dato: `json_encode` lo escribía como texto
/// (`"builtin:rng(1)"`, con la semilla y sin el estado) sin avisar. Es un error que nombra
/// dónde está, como `canonical_json` y el `TypeError` de Python. (Los bodies de `serve`
/// siguen su propio contrato, en `syn_to_json`.)
fn reject_code(v: &SynValue, who: &str, path: &str) -> Result<(), Control> {
    reject_code_with(v, who, path, &|name| {
        format!(
            "pass the value to the request itself (in a header; in the body or the URL once it is bound: \
             `require secret(\"{}\") for net(\"host\")`) and the engine writes it at the socket, or leave it \
             out of what you encode",
            name
        )
    })
}

/// [`reject_code`] con el remedio de un secreto propio de quien llama: v0.6.49 (A4) `push_send`, cuyo
/// payload va al navegador (otro dueño) y no tiene host al que atar un secreto.
pub(crate) fn reject_code_with(
    v: &SynValue,
    who: &str,
    path: &str,
    secret_remedy: &dyn Fn(&str) -> String,
) -> Result<(), Control> {
    // Keep one path buffer and one frame per ancestor. In particular, a million
    // clean levels do not allocate a million increasingly long path strings.
    let mut path_buf = path.to_owned();
    let mut stack = vec![(v.clone(), 0usize, path_buf.len())];
    while let Some((value, index, prefix_len)) = stack.last_mut() {
        path_buf.truncate(*prefix_len);
        match value {
            SynValue::Task(_) | SynValue::Builtin(_) => return Err(err(format!(
                "{}: {} is {}, not data — JSON cannot hold code; store what it computes, or leave it out",
                who, path_buf, synsema_core::rng::code_noun(value)
            ))),
            SynValue::Secret(secret) => return Err(err(format!(
                "{}: {} is secret({}), and a secret is never written as text — {}",
                who, path_buf, secret.name(), secret_remedy(secret.name())
            ))),
            _ => {}
        }
        let next = match value {
            SynValue::List(l) => {
                let b = l.borrow();
                b.as_values().and_then(|xs| xs.get(*index)).map(|x| {
                    let suffix = format!("[{}]", *index);
                    (x.clone(), suffix)
                })
            }
            SynValue::Map(m) => m.borrow().get_index(*index).map(|(k, x)| {
                (x.clone(), format!("[{:?}]", k))
            }),
            _ => None,
        };
        *index += 1;
        if let Some((next, suffix)) = next {
            if matches!(next, SynValue::Task(_) | SynValue::Builtin(_) | SynValue::Secret(_) | SynValue::List(_) | SynValue::Map(_)) {
                path_buf.push_str(&suffix);
                stack.push((next, 0, path_buf.len()));
            }
        } else { stack.pop(); }
    }
    Ok(())
}

/// Los builtins JSON del lenguaje (puros, SIN capability — como text/bytes/decode).
/// Vivían en register_database_builtins; acá también existen en el perfil wasm.
/// Wired desde wire_common_with_state (runtime) y desde synsema-wasm.
pub fn register_json_builtins(interp: &Interpreter) {
    // json_encode(value) → text: serializa CUALQUIER valor a un string JSON. Mismo
    // mapeo que los bodies de serve, salvo los secrets: aquí son error (v0.6.46, D8);
    // bytes → base64, decimal exacto.
    interp.register_builtin(
        "json_encode",
        1,
        Rc::new(|_i, args, _loc| {
            let v = args.first().ok_or_else(|| err("json_encode: missing argument"))?;
            reject_code(v, "json_encode", "the value")?;
            Ok(syn_text(dumps_syn(v)))
        }),
    );

    // v0.6.29 (DATOS-16): JSON Lines — un valor JSON por línea (logs, datasets, exportes
    // de BigQuery/Spark). `jsonl_encode(items)` → texto con `\n` al final de cada línea;
    // `jsonl_decode(text)` → lista (las líneas vacías se saltean; un error dice la línea);
    // `jsonl_decode(text, default)` es la forma total.
    interp.register_builtin(
        "jsonl_encode",
        1,
        Rc::new(|_i, args, _loc| {
            let items = match args.first() {
                Some(SynValue::List(l)) => l.borrow().to_vec(),
                Some(other) => return Err(err(format!("jsonl_encode: expected a list, got {}", other.type_name()))),
                None => return Err(err("jsonl_encode(items)")),
            };
            let mut out = String::new();
            for (i, it) in items.iter().enumerate() {
                reject_code(it, "jsonl_encode", &format!("item {}", i))?;
                dumps_syn_into(it, &mut out);
                out.push('\n');
            }
            Ok(syn_text(out))
        }),
    );
    interp.register_builtin(
        "jsonl_decode",
        -1,
        synsema_core::interpreter::with_fallback(
            1,
            Rc::new(|i, args, _loc| {
                let allow_nan = allow_nan_kw(i, "jsonl_decode")?;
                let text: &str = match args.first() {
                    Some(SynValue::Text(t)) => t,
                    Some(other) => return Err(err(format!("jsonl_decode: expected text, got {}", other.type_name()))),
                    None => return Err(err("jsonl_decode(text)")),
                };
                // Las claves se comparten entre todas las líneas de la llamada (F4.4).
                let mut memo = crate::json_exact::Memo::default();
                let mut out = Vec::new();
                for (i, line) in text.lines().enumerate() {
                    let l = line.trim();
                    if l.is_empty() {
                        continue;
                    }
                    match crate::json_exact::parse_with(l, allow_nan, &mut memo) {
                        Ok(v) => out.push(v),
                        Err(e) => {
                            return Err(err(format!(
                                "jsonl_decode: line {}: invalid JSON: {}. To validate untrusted input without raising: jsonl_decode(text, nothing)",
                                i + 1,
                                e
                            )))
                        }
                    }
                }
                Ok(synsema_core::types::syn_list(out))
            }),
        ),
    );

    // json_for_script(value) → text: JSON seguro para incrustar en un <script> — igual que
    // json_encode pero con `<`, `>` y `&` escapados como \u00XX, así un valor que contenga
    // "</script>" no puede cerrar el tag ni inyectar HTML. Es el mismo escapado que el
    // runtime ya usa para su JSON-LD. Uso: <script>const D = { raw json_for_script(x) };</script>.
    interp.register_builtin(
        "json_for_script",
        1,
        Rc::new(|_i, args, _loc| {
            let v = args.first().ok_or_else(|| err("missing argument"))?;
            reject_code(v, "json_for_script", "the value")?;
            let json = dumps_syn(v)
                .replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('&', "\\u0026");
            Ok(syn_text(json))
        }),
    );

    // json_decode(text) → value: parsea un string JSON a un valor de Synsema (map/list/
    // number/text/bool/nothing). Error claro si el JSON es inválido.
    //
    // json_decode(text, default) → la variante TOTAL: devuelve `default` en vez de lanzar.
    // T5 (ronda 7) — bajo etiquetas un error causado por datos privados NO se atrapa (poder
    // recuperarse de un fallo es el bit), así que validar una carga no confiable —lo que un
    // enclave hace con todo lo que recibe— se quedaba sin ninguna frase que escribir: ni
    // `try/recover`, ni declarar privado el destino. Sin error no hay bit:
    // `let d be json_decode(payload, nothing)` y después `when d == nothing`.
    interp.register_builtin(
        "json_decode",
        -1,
        Rc::new(|i, args, _loc| {
            let allow_nan = allow_nan_kw(i, "json_decode")?;
            if args.is_empty() || args.len() > 2 {
                return Err(err("json_decode(text, default?) takes 1 or 2 arguments"));
            }
            // El texto se lee prestado: copiar el documento entero era un pico de memoria de más.
            let owned;
            let s: &str = match args.first() {
                Some(SynValue::Text(s)) => s,
                Some(other) => {
                    owned = other.to_string();
                    &owned
                }
                None => return Err(err("json_decode: missing argument")),
            };
            match crate::json_exact::parse_opts(s, allow_nan) {
                Ok(v) => Ok(v),
                Err(e) => match args.get(1) {
                    Some(d) => Ok(d.clone()),
                    None => Err(err(format!(
                        "json_decode: invalid JSON: {}. To validate untrusted input without raising, pass a fallback: json_decode(<text>, nothing)",
                        e
                    ))),
                },
            }
        }),
    );
}

// =========================================================
// JSON de salida (paridad byte-a-byte con `json.dumps` default de Python:
// separadores ", "/": ", ensure_ascii=True, orden de inserción)
// =========================================================

/// Árbol JSON para la salida. Controlamos el formateo nosotros (no serde) para
/// igualar exactamente a `json.dumps`.
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// Entero de precisión arbitraria: dígitos verbatim (sin comillas).
    BigInt(String),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl std::fmt::Debug for Json {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        enum Part<'a> { Value(&'a Json), Text(&'static str), Key(&'a str) }
        let mut stack = vec![Part::Value(self)];
        while let Some(part) = stack.pop() {
            match part {
                Part::Text(s) => f.write_str(s)?,
                Part::Key(s) => write!(f, "{s:?}")?,
                Part::Value(value) => match value {
                    Json::Null => f.write_str("Null")?,
                    Json::Bool(v) => write!(f, "Bool({v:?})")?,
                    Json::Int(v) => write!(f, "Int({v:?})")?,
                    Json::Float(v) => write!(f, "Float({v:?})")?,
                    Json::BigInt(v) => write!(f, "BigInt({v:?})")?,
                    Json::Str(v) => write!(f, "Str({v:?})")?,
                    Json::Array(items) => {
                        stack.push(Part::Text("])"));
                        for (i, item) in items.iter().enumerate().rev() {
                            stack.push(Part::Value(item));
                            if i > 0 { stack.push(Part::Text(", ")); }
                        }
                        stack.push(Part::Text("Array(["));
                    }
                    Json::Object(items) => {
                        stack.push(Part::Text("])"));
                        for (i, (key, value)) in items.iter().enumerate().rev() {
                            stack.push(Part::Text(")"));
                            stack.push(Part::Value(value));
                            stack.push(Part::Text(", "));
                            stack.push(Part::Key(key));
                            stack.push(Part::Text("("));
                            if i > 0 { stack.push(Part::Text(", ")); }
                        }
                        stack.push(Part::Text("Object(["));
                    }
                },
            }
        }
        Ok(())
    }
}

impl Clone for Json {
    fn clone(&self) -> Self {
        fn leaf(v: &Json) -> Option<Json> {
            Some(match v {
                Json::Null => Json::Null,
                Json::Bool(v) => Json::Bool(*v),
                Json::Int(v) => Json::Int(*v),
                Json::Float(v) => Json::Float(*v),
                Json::BigInt(v) => Json::BigInt(v.clone()),
                Json::Str(v) => Json::Str(v.clone()),
                Json::Array(_) | Json::Object(_) => return None,
            })
        }
        if let Some(v) = leaf(self) { return v; }
        let mut stack = vec![(self, Vec::new())];
        loop {
            let (value, out) = stack.last_mut().unwrap();
            let child = match value {
                Json::Array(items) => items.get(out.len()),
                Json::Object(items) => items.get(out.len()).map(|(_, v)| v),
                _ => unreachable!(),
            };
            if let Some(child) = child {
                if let Some(child) = leaf(child) { out.push(child); }
                else { stack.push((child, Vec::new())); }
            } else {
                let (value, out) = stack.pop().unwrap();
                let value = match value {
                    Json::Array(_) => Json::Array(out),
                    Json::Object(items) => Json::Object(items.iter().map(|(k, _)| k.clone()).zip(out).collect()),
                    _ => unreachable!(),
                };
                if let Some((_, out)) = stack.last_mut() { out.push(value); }
                else { return value; }
            }
        }
    }
}

enum JsonDropFrame {
    Array(std::vec::IntoIter<Json>),
    Object(std::vec::IntoIter<(String, Json)>),
}

fn take_json_children(value: &mut Json) -> Option<JsonDropFrame> {
    match value {
        Json::Array(items) if !items.is_empty() => Some(JsonDropFrame::Array(std::mem::take(items).into_iter())),
        Json::Object(items) if !items.is_empty() => Some(JsonDropFrame::Object(std::mem::take(items).into_iter())),
        _ => None,
    }
}

impl Drop for Json {
    fn drop(&mut self) {
        let Some(first) = take_json_children(self) else { return; };
        let mut stack = vec![first];
        while let Some(frame) = stack.last_mut() {
            let next = match frame {
                JsonDropFrame::Array(items) => items.next(),
                JsonDropFrame::Object(items) => items.next().map(|(_, value)| value),
            };
            match next {
                Some(mut value) => if let Some(children) = take_json_children(&mut value) { stack.push(children); },
                None => { stack.pop(); },
            }
        }
    }
}

pub fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// Escapa un string como el encoder ascii de Python json: `"` `\` controles y
/// todo lo no-ASCII (≥0x7f) → `\uXXXX` (pares subrogados para >0xFFFF).
fn json_escape_str(s: &str, out: &mut String) {
    // Lo común (claves, nombres): ASCII imprimible sin `"` ni `\` sale tal cual, de una vez.
    if s.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\') {
        out.reserve(s.len() + 2);
        out.push('"');
        out.push_str(s);
        out.push('"');
        return;
    }
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{09}' => out.push_str("\\t"),
            '\u{0a}' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\u{0d}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    let v = cp - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
                }
            }
        }
    }
    out.push('"');
}

fn dumps_into(j: &Json, out: &mut String) {
    enum Frame<'a> { Value(&'a Json), Array(&'a [Json], usize), Object(&'a [(String, Json)], usize) }
    let mut stack = vec![Frame::Value(j)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Value(Json::Null) => out.push_str("null"),
            Frame::Value(Json::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
            Frame::Value(Json::Int(i)) => push_int(*i, out),
            Frame::Value(Json::BigInt(s)) => out.push_str(s),
            Frame::Value(Json::Float(f)) => push_float(*f, out),
            Frame::Value(Json::Str(s)) => json_escape_str(s, out),
            Frame::Value(Json::Array(items)) => { out.push('['); stack.push(Frame::Array(items, 0)); }
            Frame::Value(Json::Object(items)) => { out.push('{'); stack.push(Frame::Object(items, 0)); }
            Frame::Array(items, i) => {
                if i == items.len() { out.push(']'); }
                else {
                    if i > 0 { out.push_str(", "); }
                    stack.push(Frame::Array(items, i + 1));
                    stack.push(Frame::Value(&items[i]));
                }
            }
            Frame::Object(items, i) => {
                if i == items.len() { out.push('}'); }
                else {
                    if i > 0 { out.push_str(", "); }
                    json_escape_str(&items[i].0, out);
                    out.push_str(": ");
                    stack.push(Frame::Object(items, i + 1));
                    stack.push(Frame::Value(&items[i].1));
                }
            }
        }
    }
}

/// Un entero como lo escribe `i.to_string()`, sin pedir un `String` aparte.
fn push_int(x: i64, out: &mut String) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    let mut u = x.unsigned_abs();
    loop {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if x < 0 {
        out.push('-');
    }
    // Sólo dígitos ASCII.
    out.push_str(std::str::from_utf8(&buf[i..]).unwrap_or_default());
}

fn push_float(f: f64, out: &mut String) {
    if f.is_nan() {
        out.push_str("NaN");
    } else if f.is_infinite() {
        out.push_str(if f > 0.0 { "Infinity" } else { "-Infinity" });
    } else {
        out.push_str(&py_float_str(f));
    }
}

/// Serializa como `json.dumps(obj)` (separadores con espacio, ensure_ascii).
pub fn dumps(j: &Json) -> String {
    let mut out = String::new();
    dumps_into(j, &mut out);
    out
}

/// `dumps(&syn_to_json(v))` sin armar el árbol intermedio (un `String` por clave y por texto):
/// nada, booleanos, enteros, floats, texto, listas y mapas se escriben directo; cualquier otro
/// valor pasa por `syn_to_json` sólo para ese sub-valor. Mismo recorrido y mismos bytes.
pub fn dumps_syn(v: &SynValue) -> String {
    let mut out = String::new();
    dumps_syn_into(v, &mut out);
    out
}

pub fn dumps_syn_into(v: &SynValue, out: &mut String) {
    enum Frame { Value(SynValue), List(synsema_core::types::ListRef, usize), Map(synsema_core::types::MapRef, usize) }
    let mut stack = vec![Frame::Value(v.clone())];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Value(SynValue::Nothing) => out.push_str("null"),
            Frame::Value(SynValue::Bool(b)) => out.push_str(if b { "true" } else { "false" }),
            Frame::Value(SynValue::Number(Number::Int(i))) => push_int(i, out),
            Frame::Value(SynValue::Number(Number::Float(f))) => push_float(f, out),
            Frame::Value(SynValue::Text(s)) => json_escape_str(&s, out),
            Frame::Value(SynValue::List(l)) => { out.push('['); stack.push(Frame::List(l, 0)); }
            Frame::Value(SynValue::Map(m)) => { out.push('{'); stack.push(Frame::Map(m, 0)); }
            Frame::Value(other) => dumps_into(&syn_to_json(&other), out),
            Frame::List(l, index) => {
                use synsema_core::synlist::Elem;
                let b = l.borrow();
                let Some(element) = b.elem(index) else { out.push(']'); continue; };
                if index > 0 { out.push_str(", "); }
                stack.push(Frame::List(l.clone(), index + 1));
                match element {
                    Elem::Int(x) => push_int(x, out),
                    Elem::Float(x) => push_float(x, out),
                    Elem::Bool(x) => out.push_str(if x { "true" } else { "false" }),
                    Elem::Value(value) => stack.push(Frame::Value(value.clone())),
                }
            }
            Frame::Map(m, index) => {
                let b = m.borrow();
                let Some((key, value)) = b.get_index(index) else { out.push('}'); continue; };
                if index > 0 { out.push_str(", "); }
                json_escape_str(key.as_str(), out);
                out.push_str(": ");
                let value = value.clone();
                stack.push(Frame::Map(m.clone(), index + 1));
                stack.push(Frame::Value(value));
            }
        }
    }
}

/// `array` (Batch 5) → lista JSON anidada (row-major); el caso 0-D es un número.
fn array_view_to_json<T: Copy>(a: &ndarray::ArrayViewD<T>, elem: fn(T) -> Json) -> Json {
    if a.ndim() == 0 { return elem(*a.first().unwrap()); }
    let mut stack = vec![(a.clone(), 0usize, Vec::new())];
    loop {
        if stack.last().unwrap().1 == stack.last().unwrap().0.shape()[0] {
            let (_, _, values) = stack.pop().unwrap();
            let result = Json::Array(values);
            if let Some((_, _, parent)) = stack.last_mut() { parent.push(result); }
            else { return result; }
            continue;
        }
        let child = {
            let (view, index, _) = stack.last_mut().unwrap();
            let child = view.clone().index_axis_move(ndarray::Axis(0), *index).into_dyn();
            *index += 1;
            child
        };
        if child.ndim() == 0 { stack.last_mut().unwrap().2.push(elem(*child.first().unwrap())); }
        else { stack.push((child, 0, Vec::new())); }
    }
}

/// SynValue → árbol JSON (como `syn_to_json` del oráculo).
pub fn syn_to_json(v: &SynValue) -> Json {
    fn branch(v: &SynValue) -> bool {
        matches!(v, SynValue::List(_) | SynValue::Map(_) | SynValue::Table(_)) ||
            matches!(v, SynValue::Server(s) if matches!(&**s, ServerValue::Envelope { .. } | ServerValue::WithHeaders { .. }))
    }
    fn child(v: &SynValue, i: usize) -> Option<SynValue> {
        match v {
            SynValue::List(l) => l.borrow().get(i),
            SynValue::Map(m) => m.borrow().get_index(i).map(|(_, v)| v.clone()),
            // Tabla (v0.6.65): los hijos son sus celdas, fila por fila; `rebuild` las
            // vuelve objetos por fila (mismo JSON que `to_rows`). `None` al terminar,
            // como toda rama del recorrido.
            SynValue::Table(t) => {
                let n_cols = t.n_cols().max(1);
                let total = t.n_rows() * n_cols;
                if i >= total {
                    return None;
                }
                Some(t.cell(i / n_cols, i % n_cols))
            }
            SynValue::Server(s) if i == 0 => match &**s {
                ServerValue::Envelope { value, .. } => Some(value.clone()),
                ServerValue::WithHeaders { inner, .. } => Some((**inner).clone()),
                _ => None,
            },
            _ => None,
        }
    }
    fn rebuild(v: &SynValue, mut out: Vec<Json>) -> Json {
        match v {
            SynValue::List(_) => Json::Array(out),
            SynValue::Map(m) => Json::Object(m.borrow().iter().map(|(k, _)| k.to_string()).zip(out).collect()),
            SynValue::Table(t) => {
                let n_cols = t.n_cols().max(1);
                Json::Array(
                    out.chunks(n_cols)
                        .map(|row| {
                            Json::Object(
                                t.schema().iter().map(|k| k.to_string()).zip(row.iter().cloned()).collect(),
                            )
                        })
                        .collect(),
                )
            }
            SynValue::Server(s) => match &**s {
                ServerValue::Envelope { status, .. } => obj(vec![("status", Json::Int(*status)), ("value", out.pop().unwrap())]),
                ServerValue::WithHeaders { .. } => out.pop().unwrap(),
                _ => unreachable!(),
            },
            _ => unreachable!(),
        }
    }
    if !branch(v) { return syn_to_json_leaf(v); }
    let mut stack = vec![(v.clone(), Vec::new())];
    loop {
        let (value, out) = stack.last_mut().unwrap();
        match child(value, out.len()) {
            Some(next) if branch(&next) => stack.push((next, Vec::new())),
            Some(next) => out.push(syn_to_json_leaf(&next)),
            None => {
                let (value, out) = stack.pop().unwrap();
                let value = rebuild(&value, out);
                if let Some((_, out)) = stack.last_mut() { out.push(value); }
                else { return value; }
            }
        }
    }
}

fn syn_to_json_leaf(v: &SynValue) -> Json {
    match v {
        SynValue::Nothing => Json::Null,
        // v0.6.29: fecha / instante / duración → su texto ISO 8601 (lo que lee cualquier API).
        SynValue::Time(t) => Json::Str(t.to_string()),
        SynValue::Bool(b) => Json::Bool(*b),
        SynValue::Number(Number::Int(i)) => Json::Int(*i),
        SynValue::Number(Number::Float(f)) => Json::Float(*f),
        SynValue::Number(Number::Big(b)) => Json::BigInt(b.to_string()),
        // Decimal: número JSON exacto (string verbatim, preserva escala: 1.50d → 1.50).
        // Evita el drift de convertir a float; reusa el camino "número crudo".
        SynValue::Number(n @ (Number::Decimal(_) | Number::BigDec(_))) => Json::BigInt(n.to_string()),
        SynValue::Text(s) => Json::Str(s.to_string()),
        // (Leer sin convertir: una lista sin caja sigue sin caja.)
        SynValue::List(l) => Json::Array(synsema_core::synlist::list_read(l).iter().map(syn_to_json).collect()),
        SynValue::Map(m) => {
            Json::Object(m.borrow().iter().map(|(k, v)| (k.to_string(), syn_to_json(v))).collect())
        }
        SynValue::Task(_) | SynValue::Builtin(_) => Json::Str(v.to_string()),
        // Secret en el body de una respuesta / evento SSE (#3/#7): se redacta a
        // "[redacted]" y se emite un warning al log del server (seguro pero visible;
        // no se tumba la API por un descuido). Este brazo SÓLO corre si hay un secret
        // en la respuesta → el request promedio (sin secretos) no paga nada (§8).
        SynValue::Secret(s) => {
            warn_redacted(&format!("secret({})", s.name()), "");
            Json::Str("[redacted]".to_string())
        }
        // `bytes` dentro de un body JSON → string base64 (JSON no tiene tipo binario;
        // base64 es la convención estándar e interoperable). NO-lossy.
        SynValue::Bytes(b) => Json::Str(b64_encode(b)),
        // `complex` en un body JSON → objeto `{re, im}` (JSON no tiene tipo complejo;
        // self-describing y recuperable).
        SynValue::Complex(z) => {
            obj(vec![("re", Json::Float(z.re)), ("im", Json::Float(z.im))])
        }
        // `array` en un body JSON → lista anidada (NumPy-like). Batch 5.
        // Una máscara → `true`/`false` (v0.6.55).
        SynValue::Array(a) => match &**a {
            synsema_core::types::NdArray::F64(x) => array_view_to_json(&x.view(), Json::Float),
            // v0.6.56 (diseño §3.6): el decimal más corto que vuelve al mismo `f32`.
            synsema_core::types::NdArray::F32(x) => {
                array_view_to_json(&x.view(), |v| Json::Float(synsema_core::types::f32_shortest(v)))
            }
            synsema_core::types::NdArray::Bool(x) => array_view_to_json(&x.view(), Json::Bool),
        },
        // Tabla (v0.6.65): como rama del recorrido nunca llega acá; si llega envuelta en
        // algo que no la abre, convierte como sus filas (mismo JSON, diseño §2).
        SynValue::Table(t) => syn_to_json(&synsema_core::types::syn_list(t.to_rows())),
        // `private` en un body serializado: fail-closed, como el secret. Como BUILTIN,
        // `json_encode` nunca ve un Private (el despacho etiquetado del intérprete le entrega
        // El valor sin etiquetas y envuelve el texto resultante con ellas). Llegar acá con un
        // private significa que un sumidero del host (respuesta HTTP/SSE) serializó sin pasar
        // por `labels::check_flow` + `labels::strip_deep`: se redacta y se avisa, no se filtra.
        SynValue::Private(p) => {
            // T5 (ronda 8): el aviso nombra los principales DECLARADOS, no los de ESTE valor.
            let _ = p;
            warn_redacted(&synsema_core::labels::redacted_display(), " (the sink did not check_flow/strip_deep)");
            Json::Str("[redacted]".to_string())
        }
        SynValue::Server(s) => match &**s {
            // _RAW/_ENVELOPE serializados como data (fuera del contrato) → su dict.
            ServerValue::Raw { body, content_type, status } => obj(vec![
                ("body", Json::Str(body.clone())),
                ("content_type", Json::Str(content_type.clone())),
                ("status", Json::Int(*status)),
            ]),
            // _RAWBYTES serializado como data → body en base64 (decisión §8.3.3).
            ServerValue::RawBytes { body, content_type, status } => obj(vec![
                ("bytes", Json::Str(b64_encode(body))),
                ("content_type", Json::Str(content_type.clone())),
                ("status", Json::Int(*status)),
            ]),
            ServerValue::Envelope { status, value } => {
                obj(vec![("status", Json::Int(*status)), ("value", syn_to_json(value))])
            }
            // content()/nodo → su árbol JSON estructurado.
            ServerValue::Node(_) => node_to_json(v),
            ServerValue::Content(inner) => node_to_json(inner),
            // paged() fuera del contrato → materializa todo (sin LIMIT).
            ServerValue::Paged(fetch) => match (**fetch)(None, 0) {
                Ok((rows, _)) => Json::Array(rows.iter().map(syn_to_json).collect()),
                Err(_) => Json::Null,
            },
            ServerValue::Redirect { location, status } => obj(vec![
                ("redirect", Json::Str(location.clone())),
                ("status", Json::Int(*status)),
            ]),
            // Serializado como data (fuera del contrato de respuesta): el valor
            // envuelto — los headers son metadata del transporte, no data.
            ServerValue::WithHeaders { inner, .. } => syn_to_json(inner),
        },
    }
}

/// serde_json::Value (body entrante parseado) → SynValue (como `python_to_syn`).
/// ¿Hay algún número que serde_json no pudo guardar como entero de 64 bits pero que en el
/// texto era un entero (sin punto ni exponente es imposible saberlo desde el `Value`: se
/// aproxima por "float entero de magnitud ≥ 2^63")? Entonces vale la pena re-parsear exacto.
pub fn has_wide_int(v: &serde_json::Value) -> bool {
    use serde_json::Value as V;
    let mut stack = vec![v];
    while let Some(value) = stack.pop() {
        match value {
            V::Number(n) if !n.is_i64() && !n.is_u64() && n.as_f64().is_some_and(|f| f.fract() == 0.0 && f.abs() >= 9.2e18) => return true,
            V::Array(a) => stack.extend(a.iter()),
            V::Object(o) => stack.extend(o.values()),
            _ => {},
        }
    }
    false
}

pub fn json_to_syn(v: &serde_json::Value) -> SynValue {
    use serde_json::Value as V;
    match v {
        V::Null => syn_nothing(),
        V::Bool(b) => syn_bool(*b),
        // Enteros exactos hasta u64 (un id de 64 bits sin signo no pasa por f64). Lo que el
        // programa decodifica él mismo (`json_decode`, `jsonl_decode`, el `json` de una
        // respuesta HTTP) va por `json_exact`, exacto a cualquier tamaño.
        V::Number(n) => {
            if let Some(i) = n.as_i64() {
                return syn_int(i);
            }
            if let Some(u) = n.as_u64() {
                return SynValue::Number(Number::from_bigint(num_bigint::BigInt::from(u)));
            }
            SynValue::Number(Number::Float(n.as_f64().unwrap_or(f64::NAN)))
        }
        V::String(s) => syn_text(s.as_str()),
        V::Array(a) => syn_list(a.iter().map(json_to_syn).collect()),
        V::Object(o) => {
            let mut m = SynMap::new();
            for (k, val) in o {
                m.insert(k.clone(), json_to_syn(val));
            }
            syn_map(m)
        }
    }
}

// =========================================================
// árbol de contenido semántico (vocabulario content()): accesores + su vista JSON.
// Los renderers HTML/Markdown del árbol viven en server.rs (los usa serve); estos
// accesores son puros y los comparten server, charts y el perfil wasm.
// =========================================================

pub(crate) fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

// Los usa server.rs (renderers HTML, sólo `native`) → dead_code legítimo en el perfil puro.
#[cfg_attr(not(feature = "native"), allow(dead_code))]
pub(crate) fn num_i64(v: &SynValue) -> i64 {
    match v {
        SynValue::Number(Number::Int(i)) => *i,
        SynValue::Number(Number::Float(f)) => *f as i64,
        SynValue::Number(Number::Big(b)) => b.to_string().parse().unwrap_or(0),
        _ => 0,
    }
}

pub(crate) fn is_node(v: &SynValue) -> bool {
    matches!(v, SynValue::Server(s) if matches!(&**s, ServerValue::Node(_)))
}

pub(crate) fn node_field(v: &SynValue, key: &str) -> Option<SynValue> {
    if let SynValue::Server(s) = v {
        s.get_field(key)
    } else {
        None
    }
}

pub(crate) fn node_str(v: &SynValue, key: &str) -> String {
    match node_field(v, key) {
        None | Some(SynValue::Nothing) => String::new(),
        Some(x) => x.to_string(),
    }
}

#[cfg_attr(not(feature = "native"), allow(dead_code))]
pub(crate) fn node_int(v: &SynValue, key: &str, default: i64) -> i64 {
    match node_field(v, key) {
        Some(n @ SynValue::Number(_)) => num_i64(&n),
        _ => default,
    }
}

pub(crate) fn list_field(v: &SynValue, key: &str) -> Vec<SynValue> {
    match node_field(v, key) {
        Some(SynValue::List(l)) => l.borrow().to_vec(),
        _ => Vec::new(),
    }
}

#[cfg_attr(not(feature = "native"), allow(dead_code))]
pub(crate) fn meta_get(meta: &SynValue, key: &str) -> Option<String> {
    if let SynValue::Map(m) = meta {
        m.borrow().get(key).map(|v| v.to_string())
    } else {
        None
    }
}

// -- JSON (el árbol como data) --

/// v0.6.51: lo que sólo viste la página HTML (la hoja de estilos, la clase del contenedor, el
/// `header`/`footer` del sitio) no es contenido: no va al JSON, como no va al Markdown.
const PRESENTATION_META: [&str; 4] = ["stylesheet", "class", "header", "footer"];

pub(crate) fn meta_to_json(meta: Option<&SynValue>) -> Json {
    match meta {
        Some(SynValue::Map(m)) => Json::Object(
            m.borrow()
                .iter()
                .filter(|(k, _)| !PRESENTATION_META.contains(&k.as_str()))
                .map(|(k, v)| (k.to_string(), syn_to_json(v)))
                .collect(),
        ),
        _ => Json::Object(Vec::new()),
    }
}

pub(crate) fn node_to_json(node: &SynValue) -> Json {
    struct Frame {
        node: SynValue,
        kind: String,
        children: Vec<SynValue>,
        values: Vec<Json>,
    }
    fn frame(node: &SynValue) -> Frame {
        let kind = node_str(node, "kind");
        let children = match kind.as_str() {
            "page" | "section" => list_field(node, "nodes").into_iter().filter(is_node).collect(),
            "list" | "ordered_list" => list_field(node, "items"),
            _ => Vec::new(),
        };
        Frame { node: node.clone(), kind, children, values: Vec::new() }
    }
    let mut stack = vec![frame(node)];
    loop {
        let current = stack.last_mut().unwrap();
        if current.values.len() < current.children.len() {
            let child = current.children[current.values.len()].clone();
            if is_node(&child) {
                stack.push(frame(&child));
            } else if let SynValue::Server(server) = &child {
                if let ServerValue::Content(inner) = &**server {
                    stack.push(frame(inner));
                } else {
                    current.values.push(syn_to_json(&child));
                }
            } else {
                current.values.push(syn_to_json(&child));
            }
            continue;
        }
        let Frame { node, kind, values, .. } = stack.pop().unwrap();
        let converted = node_to_json_fields(&node, kind, values);
        if let Some(parent) = stack.last_mut() { parent.values.push(converted); }
        else { return converted; }
    }
}

fn node_to_json_fields(node: &SynValue, kind: String, children: Vec<Json>) -> Json {
    match kind.as_str() {
        "page" => obj(vec![
            ("type", Json::Str("page".into())),
            ("meta", meta_to_json(node_field(node, "meta").as_ref())),
            (
                "nodes",
                Json::Array(children),
            ),
        ]),
        "list" | "ordered_list" => obj(vec![
            ("type", Json::Str(kind.clone())),
            ("items", Json::Array(children)),
        ]),
        "section" => obj(vec![
            ("type", Json::Str("section".into())),
            (
                "nodes",
                Json::Array(children),
            ),
        ]),
        // chart() (Batch 8/10): datos estructurados por kind — el agente obtiene
        // los DATOS (§3.7). Los campos por kind salen de charts::chart_data_fields
        // (match exhaustivo sobre Kind: un kind nuevo sin salida JSON no compila).
        "chart" => {
            let mut pairs: Vec<(String, Json)> = vec![
                ("type".to_string(), Json::Str("chart".into())),
                ("kind".to_string(), Json::Str(node_str(node, "chart_kind"))),
            ];
            for key in ["title", "x_label", "y_label"] {
                if let Some(val) = node_field(node, key) {
                    if !matches!(val, SynValue::Nothing) {
                        pairs.push((key.to_string(), syn_to_json(&val)));
                    }
                }
            }
            for (key, val) in crate::charts::chart_data_fields(node) {
                pairs.push((key.to_string(), syn_to_json(&val)));
            }
            Json::Object(pairs)
        }
        _ => {
            let mut pairs: Vec<(String, Json)> = vec![("type".to_string(), Json::Str(kind))];
            for key in ["level", "text", "href", "src", "alt", "lang", "html"] {
                if let Some(val) = node_field(node, key) {
                    if !matches!(val, SynValue::Nothing) {
                        pairs.push((key.to_string(), syn_to_json(&val)));
                    }
                }
            }
            Json::Object(pairs)
        }
    }
}

pub(crate) fn make_node(kind: &str, fields: Vec<(&str, SynValue)>) -> SynValue {
    let mut m: SynMap = SynMap::new();
    m.insert("kind", syn_text(kind));
    for (k, v) in fields {
        m.insert(k.to_string(), v);
    }
    SynValue::Server(synsema_core::types::Obj::new(ServerValue::Node(m.into_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use synsema_core::tokens::SourceLocation;
    use synsema_core::types::syn_text;

    #[test]
    fn high_rank_array_json_keeps_logical_order() {
        let shape = vec![1usize; 10_000];
        let array = ndarray::ArrayD::from_shape_vec(ndarray::IxDyn(&shape), vec![7.0f64]).unwrap();
        let tree = array_view_to_json(&array.view(), Json::Float);
        let out = dumps(&tree);
        assert_eq!(out.len(), 20_003);
        assert_eq!(out.as_bytes()[10_000], b'7');
    }

    #[test]
    fn deep_syn_to_json_preserves_nested_maps_and_envelopes() {
        use synsema_core::types::{syn_int, syn_list, syn_map, Obj, SynMap};
        let mut value = syn_int(7);
        for i in 0..50_000 {
            value = match i % 3 {
                0 => syn_list(vec![value]),
                1 => { let mut map = SynMap::new(); map.insert("k", value); syn_map(map) },
                _ => SynValue::Server(Obj::new(ServerValue::Envelope { status: 201, value })),
            };
        }
        let converted = syn_to_json(&value);
        assert_eq!(dumps(&converted), dumps_syn(&value));
        drop(converted);
    }

    #[test]
    fn deep_content_nodes_encode_and_release() {
        use synsema_core::types::syn_list;
        let mut node = make_node("text", vec![("text", syn_text("end"))]);
        for depth in 0..50_000 {
            let kind = if depth % 2 == 0 { "section" } else { "list" };
            let field = if depth % 2 == 0 { "nodes" } else { "items" };
            node = make_node(kind, vec![(field, syn_list(vec![node]))]);
        }
        let converted = node_to_json(&node);
        let output = dumps(&converted);
        assert!(output.contains("\"text\": \"end\""));
        assert_eq!(output.matches("\"type\"").count(), 50_001);
        let content = SynValue::Server(synsema_core::types::Obj::new(ServerValue::Content(Box::new(node))));
        assert_eq!(dumps(&syn_to_json(&content)), output);
    }

    #[test]
    fn paged_json_materializes_deep_rows() {
        use synsema_core::types::{syn_int, syn_list, Obj};
        let mut row = syn_int(3);
        for _ in 0..50_000 { row = syn_list(vec![row]); }
        let paged = SynValue::Server(Obj::new(ServerValue::Paged(std::rc::Rc::new(move |_, _| Ok((vec![row.clone()], 1))))));
        let out = dumps(&syn_to_json(&paged));
        assert_eq!(out.len(), 100_003);
        assert_eq!(out.as_bytes()[50_001], b'3');
    }

    #[test]
    fn content_items_inside_node_lists_stay_iterative() {
        use synsema_core::types::{syn_list, Obj};
        let mut item = make_node("text", vec![("text", syn_text("end"))]);
        for _ in 0..20_000 {
            let wrapped = SynValue::Server(Obj::new(ServerValue::Content(Box::new(item))));
            item = make_node("list", vec![("items", syn_list(vec![wrapped]))]);
        }
        let out = dumps(&node_to_json(&item));
        assert_eq!(out.matches("\"type\"").count(), 20_001);
        assert!(out.contains("\"text\": \"end\""));
    }

    #[test]
    fn json_debug_keeps_derived_shape_at_depth() {
        let shallow = Json::Object(vec![("a".into(), Json::Array(vec![Json::Int(1), Json::Null]))]);
        assert_eq!(format!("{shallow:?}"), "Object([(\"a\", Array([Int(1), Null]))])");
        let mut deep = Json::Null;
        for _ in 0..50_000 { deep = Json::Array(vec![deep]); }
        let rendered = format!("{deep:?}");
        assert!(rendered.starts_with("Array([Array(["));
        assert!(rendered.contains("Null"));
    }

    #[test]
    fn deep_json_tree_writes_and_releases_normally() {
        std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(|| {
            let mut tree = Json::Int(7);
            for _ in 0..100_000 { tree = Json::Array(vec![tree]); }
            let copy = tree.clone();
            let output = dumps(&copy);
            assert_eq!(output.len(), 200_001);
            assert_eq!(output.as_bytes()[100_000], b'7');
            drop(tree);
            drop(copy);
        }).unwrap().join().unwrap();
    }

    #[test]
    fn deep_encode_is_linear_and_preserves_first_rejection() {
        use synsema_core::types::{syn_int, syn_list, syn_map, SynMap};
        let mut value = syn_int(7);
        for _ in 0..100_000 { value = syn_list(vec![value]); }
        assert!(reject_code(&value, "json_encode", "the value").is_ok());
        let json = dumps_syn(&value);
        assert_eq!(json.len(), 200_001);
        assert_eq!(json.as_bytes()[0], b'[');
        assert_eq!(json.as_bytes()[100_000], b'7');
        let mut map = SynMap::new();
        map.insert("deep", value);
        map.insert("later", syn_int(8));
        let value = syn_map(map);
        assert_eq!(dumps_syn(&value).len(), 200_023);
        let task = synsema_core::interpreter::Interpreter::new();
        let p = synsema_core::parser::parse_source("task f()\n    give 1\n", "json.syn").unwrap();
        let mut task = task;
        assert!(task.execute(&p).is_ok());
        let mut code = synsema_core::interpreter::env_get(&task.global_env, "f").unwrap();
        for _ in 0..1000 { code = syn_list(vec![code]); }
        let error = reject_code(&code, "json_encode", "the value").err().unwrap();
        let Control::Error(error) = error else { panic!("expected error"); };
        assert!(error.message.contains("not data"));
    }

    /// v0.6.49 (B4): `[serve]` y "response/SSE body" sólo bajo serve; fuera de serve el aviso dice lo
    /// que pasó sin nombrar un servidor que no existe.
    #[test]
    fn b4_redaction_warning_names_serve_only_under_serve() {
        assert_eq!(
            redacted_warning("secret(K)", "", true),
            "[serve] warning: secret(K) was redacted in a serialized response/SSE body"
        );
        let w = redacted_warning("secret(K)", "", false);
        assert_eq!(w, "synsema: warning: secret(K) was redacted in a value serialized to JSON");
        assert!(!w.contains("serve") && !w.contains("SSE"), "{}", w);
    }

    /// `Control` no es Debug a propósito (transporta valores del lenguaje): desempaquetar con
    /// el mensaje del error, no con `unwrap`.
    fn ok(r: Result<SynValue, Control>) -> SynValue {
        match r {
            Ok(v) => v,
            Err(Control::Error(e)) => panic!("{}", e),
            Err(_) => panic!("control flow inesperado"),
        }
    }

    fn decode(args: &[SynValue]) -> Result<SynValue, Control> {
        let mut interp = Interpreter::new();
        register_json_builtins(&interp);
        let f = match interp.global_env.borrow().bindings.get("json_decode") {
            Some(SynValue::Builtin(bt)) => bt.func.clone(),
            _ => panic!("json_decode no registrado"),
        };
        let loc = SourceLocation { file: "<test>".into(), line: 1, column: 1, offset: 0 };
        f(&mut interp, args, &loc)
    }

    /// `dumps_syn` escribe sin el árbol intermedio: tiene que dar los mismos bytes que
    /// `dumps(&syn_to_json(v))` en todo lo que escribe directo y en lo que delega.
    #[test]
    fn v0655_a_mask_is_true_false_in_json() {
        let m = synsema_core::types::syn_mask(ndarray::ArrayD::from_shape_vec(ndarray::IxDyn(&[4]), vec![false, true, false, true]).unwrap());
        assert_eq!(dumps_syn(&m), "[false, true, false, true]");
        let f = synsema_core::types::syn_array(ndarray::ArrayD::from_shape_vec(ndarray::IxDyn(&[2]), vec![1.0, 2.5]).unwrap());
        assert_eq!(dumps_syn(&f), "[1.0, 2.5]");
    }

    #[test]
    fn compact_boolean_list_serializes_without_boxing() {
        use synsema_core::types::{syn_list_of, SynList};
        let mut flags = SynList::new();
        flags.push(SynValue::Bool(true));
        flags.push(SynValue::Bool(false));
        let value = syn_list_of(flags);
        assert_eq!(dumps_syn(&value), "[true, false]");
        assert!(matches!(value, SynValue::List(l) if !l.borrow().is_values()));
    }

    #[test]
    fn dumps_syn_matches_the_tree() {
        let texts = [
            "", "plain", "with \"quotes\"", "back\\slash", "tab\tnl\ncr\r", "\u{08}\u{0c}\u{01}\u{1f}",
            "del\u{7f}", "ñandú", "emoji 😀", "\u{2028}", "</script>",
        ];
        let mut inner = SynMap::new();
        for (i, t) in texts.iter().enumerate() {
            inner.insert(*t, syn_text(*t));
            inner.insert(format!("k{}", i), syn_int(i as i64));
        }
        let ints = [0, 1, -1, 9, 10, -10, 99, 100, 1_000_000_007, -123_456_789_012, i64::MAX, i64::MIN, i64::MIN + 1];
        let floats = [0.0, -0.0, 0.5, -2.75, 1e16, 1e-7, 3.141592653589793, 1e300, f64::NAN, f64::INFINITY, f64::NEG_INFINITY];
        let mut row = SynMap::new();
        row.insert("id", syn_int(7));
        row.insert("name", syn_text("n7"));
        row.insert("score", synsema_core::types::syn_float(3.5));
        row.insert("none", syn_nothing());
        row.insert("flag", syn_bool(true));
        row.insert("dec", SynValue::Number(Number::parse_decimal("1.50").expect("decimal")));
        row.insert("big", SynValue::Number(Number::from_bigint(num_bigint::BigInt::from(u64::MAX) * 3)));
        row.insert("bytes", synsema_core::types::syn_bytes(vec![0u8, 255, 10]));
        row.insert("inner", syn_map(inner));
        row.insert("ints", syn_list(ints.iter().map(|x| syn_int(*x)).collect()));
        row.insert("floats", syn_list(floats.iter().map(|x| synsema_core::types::syn_float(*x)).collect()));
        row.insert("unboxed", synsema_core::types::syn_list_of(synsema_core::synlist::SynList::from_ints(ints.to_vec())));
        row.insert("unboxed_floats", synsema_core::types::syn_list_of(synsema_core::synlist::SynList::from_floats(floats.to_vec())));
        row.insert("empty_list", syn_list(vec![]));
        row.insert("empty_map", syn_map(SynMap::new()));
        let v = syn_list(vec![syn_map(row), syn_text("top"), syn_int(-5), syn_nothing()]);
        assert_eq!(dumps_syn(&v), dumps(&syn_to_json(&v)));
        for t in texts {
            assert_eq!(dumps_syn(&syn_text(t)), dumps(&syn_to_json(&syn_text(t))), "{:?}", t);
        }
        for x in ints {
            assert_eq!(dumps_syn(&syn_int(x)), x.to_string());
        }
    }

    /// Auditoría ronda 7: sin una variante TOTAL no quedaba forma de validar una carga
    /// malformada bajo etiquetas — el error causado por datos privados no se atrapa, así que
    /// `try/recover` no sirve y declarar privado el destino tampoco. Con el segundo argumento
    /// no hay error, así que no hay bit, y el programa valida sin excepciones.
    #[test]
    fn json_decode_has_a_total_variant() {
        // Sin fallback: error, y el mensaje enseña la salida.
        let e = match decode(&[syn_text("{roto")]) {
            Err(Control::Error(e)) => e.into_message(),
            _ => panic!("un JSON inválido sin fallback tiene que fallar"),
        };
        assert!(e.contains("json_decode(<text>, nothing)"), "{}", e);
        // Con fallback: lo devuelve en vez de lanzar.
        let v = ok(decode(&[syn_text("{roto"), SynValue::Nothing]));
        assert!(matches!(v, SynValue::Nothing));
        let v = ok(decode(&[syn_text("{roto"), syn_text("bad")]));
        assert_eq!(v.to_string(), "bad");
        // Y un JSON válido pasa igual, con o sin fallback.
        let a = ok(decode(&[syn_text("{\"a\": 1}")])).to_string();
        let b = ok(decode(&[syn_text("{\"a\": 1}"), SynValue::Nothing])).to_string();
        assert_eq!(a, b);
        // Aridad fuera de rango: error claro.
        assert!(decode(&[]).is_err());
        assert!(decode(&[syn_text("1"), SynValue::Nothing, SynValue::Nothing]).is_err());
    }

    /// v0.6.51: todo lo que lee JSON con serde_json (estado de agentes, tool calls, jsonb, recibos)
    /// lee un decimal como lo lee `json_decode`: el f64 más cercano, también con 17 dígitos.
    #[test]
    fn serde_json_reads_a_decimal_as_the_nearest_f64() {
        let v: serde_json::Value = serde_json::from_str("[1792711237.7256045, 0.1, 2.2250738585072014e-308]").unwrap();
        let got: Vec<f64> = v.as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).collect();
        assert_eq!(got, [1792711237.7256045, 0.1, 2.2250738585072014e-308]);
        let mut x: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let f = f64::from_bits(x >> 2);
            let back: f64 = serde_json::from_str(&format!("{:?}", f)).unwrap();
            assert_eq!(back.to_bits(), f.to_bits(), "{:?}", f);
        }
    }
}

/// `allow_nan = true` de `json_decode`/`jsonl_decode`.
fn allow_nan_kw(i: &mut synsema_core::interpreter::Interpreter, who: &str) -> Result<bool, synsema_core::interpreter::Control> {
    match i.kwarg("allow_nan") {
        None | Some(SynValue::Nothing) => Ok(false),
        Some(SynValue::Bool(b)) => Ok(b),
        Some(other) => Err(err(format!("{}: allow_nan must be true or false, got {}", who, other.type_name()))),
    }
}
