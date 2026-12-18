//! Modelo de valores de Synsema.
//!
//! Port de `synsema/core/types.py`. En Python todo valor es un `SynValue` que
//! envuelve el raw + tipo + origin + capabilities + metadata. Acá `SynValue` es
//! un enum por variante de valor. list/map son **tipos de referencia mutables**
//! (`Rc<RefCell<…>>`) para replicar el aliasing de Python; los maps son ordenados
//! (`IndexMap`) porque el dict de Python preserva el orden de inserción.
//!
//! NOTA de paridad (origin/igualdad): el `SynValue.__eq__` de Python (dataclass)
//! compara también `type` (instancias distintas) y `origin`, lo que vuelve la
//! igualdad de listas/maps sensible al origen. Acá `==` se implementa por **valor**
//! (lo intuitivo). Si el corpus exige el quirk del origen, se ajusta — pendiente de
//! confirmar con el agente de testing.

pub use synsema_text::SynText;
use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use ndarray::ArrayD;
use num_complex::Complex64;

use crate::ast::{Node, Param};
use crate::interpreter::{BuiltinTask, Environment};
use crate::labels::Labelled;
use crate::number::{py_float_str, Number};
use crate::secret::{constant_time_eq, SecretInner};
use crate::tokens::SourceLocation;

/// R1.3a (specs/modelo-memoria-regiones.md): un objeto propio del montón (cabecera de 8 B, puede ser
/// inmortal), con la misma forma de uso que `Rc<RefCell<SynList>>`.
pub type ListRef = synsema_heap::Shared<SynList>;
/// R1.3c: los valores de sólo lectura (antes `Rc<T>` y `Rc<[u8]>`) son objetos propios con la misma
/// cabecera; `BytesRef` tiene puntero fino (el largo vive en el objeto).
pub use synsema_heap::{Obj, ObjSlice};
pub type BytesRef = synsema_heap::ObjSlice<u8>;
pub use crate::synlist::SynList;
use crate::synlist::list_read;
pub use crate::synmap::{Key, MapObj, MapRef, SynMap};

#[derive(Clone)]
pub enum SynValue {
    Number(Number),
    /// F4.6b: `SynText` (en línea hasta 15 B, compartido, agregar en el lugar con un solo dueño).
    Text(SynText),
    Bool(bool),
    Nothing,
    List(ListRef),
    Map(MapRef),
    Task(Rc<SynTaskValue>),
    Builtin(Rc<BuiltinTask>),
    /// Valor del servidor HTTP con `metadata` (espeja el `metadata` del SynValue
    /// Python: `_RAW`/`_ENVELOPE`/`_NODE`/`_CONTENT`/`_PAGED`). En el lenguaje se
    /// comporta como un map (type "map", property access, etc.); el tag sólo lo
    /// lee la lógica de `serve` (contrato de respuesta + negociación).
    Server(Obj<ServerValue>),
    /// Valor sensible y opaco (feature `secret`). Variante **aislada** (§8): no es
    /// un bit de taint en los otros valores — es un tag más del enum. Se redacta en
    /// toda salida (Display/JSON/blackboard/logs); el plaintext sólo se materializa
    /// en los puntos bordeados del runtime (reveal/socket/DB). Ver `secret.rs`.
    Secret(Obj<SecretInner>),
    /// Datos binarios inmutables (feature `bytes`, Batch 1). Espeja `Text`
    /// pero sin garantía de UTF-8. Constructor-only (`bytes(...)`); no hay literal.
    /// Toda operación devuelve bytes nuevos (sin mutación in-place → sin aliasing).
    Bytes(BytesRef),
    /// Número complejo (feature math, Batch 4). Variante **aislada** (como `bytes`): NO
    /// vive en el tower `Number` (Int/Big/Float/Decimal queda intacto, G1/G2). La
    /// aritmética se resuelve en `exec_binary` (promoción real→complex). Constructor-only
    /// `complex(re, im)` (sin literal `2i`). Basado en float (`Complex64`).
    Complex(Complex64),
    /// Array numérico n-dimensional (feature math, Batch 5). Variante **aislada** (como
    /// `bytes`/`complex`): NO vive en el tower `Number`. dtype `f64`, inmutable (las ops
    /// devuelven arrays nuevos). La aritmética vectorizada (elementwise + broadcasting) se
    /// resuelve en `exec_binary`; el álgebra lineal (faer) opera sobre el caso 2D.
    /// `*` es ELEMENTWISE (Hadamard); el producto matricial es `matmul`/`dot`.
    /// v0.6.55: el contenido lleva su tipo de elemento (`NdArray`: `f64` o `bool`, la máscara),
    /// detrás del mismo `Obj` para que `SynValue` no cambie de tamaño.
    Array(Obj<NdArray>),
    /// Valor etiquetado con un conjunto de principales (`private`/`declassify`).
    /// Variante **aislada** (como `secret`): se computa normalmente (el intérprete
    /// desenvuelve, opera y re-envuelve con la unión de etiquetas) pero se redacta en
    /// toda salida (`private(A,B)`) y sólo fluye a un sumidero que acepte a todos sus
    /// principales. Sólo existe en runtime con `Interpreter::set_labels(true)`; nunca
    /// envuelve a otro `Private` ni a un `Secret`, ni lleva etiqueta vacía. Ver `labels.rs`.
    Private(Obj<Labelled>),
    /// Fecha, instante con zona o duración (v0.6.29, DATOS-13): `date`, `datetime`,
    /// `duration`. Variante aislada, inmutable; la aritmética vive en `temporal::binop`.
    Time(Obj<crate::temporal::Temporal>),
    /// Tabla por columnas (v0.6.65): el storage físico vive en `columns.rs` (modelo Arrow
    /// simplificado). Variante **aislada** (como `array`): detrás de un `Obj` para que
    /// `SynValue` no cambie de tamaño. Inmutable (las transformaciones devuelven tablas
    /// nuevas); `parquet_read`/`parquet_scan` devuelven una; `table(rows)`/`to_rows(t)`
    /// convierten. `==` sólo contra otra tabla (G3), por valor.
    Table(Obj<crate::columns::ColumnTable>),
}

/// Closure de paginación lazy de `paged()`: `fetch(limit, offset) → (filas, total)`.
/// `limit = None` materializa todo. Devuelve Err con mensaje si la query falla.
pub type PagedFetch = dyn Fn(Option<i64>, i64) -> Result<(Vec<SynValue>, i64), String>;

/// Variantes de valor del servidor (cada una lleva un tag implícito por su variante).
pub enum ServerValue {
    /// `html()`/`respond()`/`render()` — body escrito verbatim. (_RAW)
    Raw { body: String, content_type: String, status: i64 },
    /// `binary()` / `give bytes(...)` — body binario crudo escrito verbatim al socket
    /// (sin negociación de contenido). Espeja `Raw` pero con body `Vec<u8>`. (Batch 1)
    RawBytes { body: Vec<u8>, content_type: String, status: i64 },
    /// `ok()`/`created()`/`not_found()`/`fail()` — status + valor interno. (_ENVELOPE)
    Envelope { status: i64, value: SynValue },
    /// Nodo de contenido (`heading`/`prose`/`list`/…): map `{kind, …}`. (_NODE)
    Node(MapRef),
    /// `content()` — árbol negociable (HTML/MD/JSON). Envuelve un nodo. (_CONTENT)
    Content(Box<SynValue>),
    /// `redirect()` — respuesta 3xx con header `Location` y sin body. (_REDIRECT)
    Redirect { location: String, status: i64 },
    /// `paged()` — paginación lazy vía SQL. (_PAGED)
    Paged(Rc<PagedFetch>),
    /// `with_header()`/`set_cookie()` — headers de respuesta custom sobre CUALQUIER
    /// valor que un handler pueda devolver (`inner`: otro ServerValue o un valor
    /// plano que se serializa a JSON). `with_header` sobre un valor ya envuelto
    /// ACUMULA sobre el mismo wrapper (no anida). El orden de inserción se preserva
    /// y los nombres repetidos son válidos (`Set-Cookie` múltiple los requiere:
    /// cada par se emite como línea propia). (Tanda web-auth, ítem A)
    WithHeaders { inner: Box<SynValue>, headers: Vec<(String, String)> },
}

impl Drop for ServerValue {
    fn drop(&mut self) {
        match self {
            Self::Envelope { value, .. } => crate::value_drop::slot(value),
            Self::Content(value) | Self::WithHeaders { inner: value, .. } => crate::value_drop::slot(value),
            // Node's map has its own iterative release; the other variants have no values.
            _ => {}
        }
    }
}

impl ServerValue {
    /// Acceso a campo (`<campo> of x`) — espeja `x.raw[campo]` del map subyacente.
    pub fn get_field(&self, key: &str) -> Option<SynValue> {
        match self {
            ServerValue::Raw { body, content_type, status } => match key {
                "body" => Some(syn_text(body.as_str())),
                "content_type" => Some(syn_text(content_type.as_str())),
                "status" => Some(syn_int(*status)),
                _ => None,
            },
            ServerValue::RawBytes { body, content_type, status } => match key {
                "body" => Some(syn_bytes(body.clone())),
                "content_type" => Some(syn_text(content_type.as_str())),
                "status" => Some(syn_int(*status)),
                _ => None,
            },
            ServerValue::Envelope { status, value } => match key {
                "status" => Some(syn_int(*status)),
                "value" => Some(value.clone()),
                _ => None,
            },
            ServerValue::Node(m) => m.borrow().get(key).cloned(),
            ServerValue::Redirect { location, status } => match key {
                "location" => Some(syn_text(location.as_str())),
                "status" => Some(syn_int(*status)),
                _ => None,
            },
            // Acceso transparente al valor envuelto (los headers son metadata del
            // transporte, no un campo del valor).
            ServerValue::WithHeaders { inner, .. } => match &**inner {
                SynValue::Server(s) => s.get_field(key),
                SynValue::Map(m) => m.borrow().get(key).cloned(),
                _ => None,
            },
            ServerValue::Content(_) | ServerValue::Paged(_) => None,
        }
    }

    /// v0.6.51: los campos que `get_field` lee, en orden (`keys(r)`, `values(r)`, `contains(r, k)`):
    /// un valor del servidor se lee como el mapa que dice ser (`type_of` da `map`).
    pub fn field_names(&self) -> Vec<String> {
        let fixed = |f: &[&str]| f.iter().map(|s| s.to_string()).collect();
        match self {
            ServerValue::Raw { .. } | ServerValue::RawBytes { .. } => fixed(&["body", "content_type", "status"]),
            ServerValue::Envelope { .. } => fixed(&["status", "value"]),
            ServerValue::Node(m) => m.borrow().keys().map(|k| k.to_string()).collect(),
            ServerValue::Redirect { .. } => fixed(&["location", "status"]),
            ServerValue::WithHeaders { inner, .. } => match &**inner {
                SynValue::Server(s) => s.field_names(),
                SynValue::Map(m) => m.borrow().keys().map(|k| k.to_string()).collect(),
                _ => Vec::new(),
            },
            ServerValue::Content(_) | ServerValue::Paged(_) => Vec::new(),
        }
    }
}

/// Un task definido por el usuario, con su entorno de cierre (closure).
pub struct SynTaskValue {
    pub name: String,
    /// Parámetros (nombre + default opcional). El default se evalúa en call time (G5).
    pub parameters: Vec<Param>,
    /// El cuerpo, compartido con el AST y con toda copia de la task (R2.5): nunca se clona.
    pub body: std::sync::Arc<[Node]>,
    pub closure_env: Rc<RefCell<Environment>>,
    pub origin: Option<SourceLocation>,
    /// (capability, scope) declaradas con `require` dentro del task.
    pub required_capabilities: Vec<(String, Option<String>)>,
    /// El cuerpo compilado para la VM (F3), si ya lo hay. Es de este hilo, como el resto del
    /// valor; quien arma un `SynTaskValue` nuevo pone `Default::default()`.
    pub code: crate::interpreter::TaskCode,
    /// v0.6.50 (ronda 5, M1): los nombres libres de la task (`task_free_names`), calculados la
    /// primera vez que cruza. Viven con el valor: una task que se define en cada llamada no deja
    /// nada atrás. Quien arma un `SynTaskValue` nuevo pone `Default::default()`, salvo la copia de
    /// una foto, que trae los de su original (ronda 6, N1: es un `Arc` para que la foto lo comparta).
    pub free_names: std::cell::OnceCell<std::sync::Arc<std::collections::HashSet<String>>>,
    /// v0.6.58 (§6.1): la **marca**, el paquete que escribió esta task o lambda (su índice en la
    /// tabla del proceso; 0 es el programa y sus módulos de archivo). Se fija al crearla con el
    /// paquete que corre, y llamarla cruza a ese paquete si no es el que corre (`cross_into`).
    /// Viaja con el valor, así que no importa por dónde llegue la función. Al final del struct:
    /// `SynValue` no crece (`Task` es un `Rc`).
    pub mark: u32,
}

impl SynValue {
    /// Nombre del tipo (para `type_of` y mensajes de error). Espeja `type.name`.
    pub fn type_name(&self) -> &'static str {
        match self {
            // `decimal` es un tipo de primera clase (vive dentro de Number, junto a
            // int/Float/Big). Abrir el sub-enum para que reporte su propio nombre, como
            // complex/bytes/array (DE-021).
            SynValue::Number(n) => if n.is_decimal() { "decimal" } else { "number" },
            SynValue::Text(_) => "text",
            SynValue::Bool(_) => "bool",
            SynValue::Nothing => "nothing",
            SynValue::List(_) => "list",
            SynValue::Map(_) => "map",
            SynValue::Task(_) | SynValue::Builtin(_) => "task",
            // type=SynMap() en el oráculo para todos los valores del servidor.
            SynValue::Server(_) => "map",
            SynValue::Secret(_) => "secret",
            SynValue::Bytes(_) => "bytes",
            SynValue::Complex(_) => "complex",
            SynValue::Array(_) => "array",
            SynValue::Table(_) => "table",
            SynValue::Time(t) => t.type_name(),
            // Sólo se ve en mensajes de error de caminos que no desenvuelven; `type_of`
            // Pasa por el despacho de builtins y reporta el tipo del valor interno.
            SynValue::Private(_) => "private",
        }
    }

    /// ¿Es un valor `secret` (tainted/opaco)? Comprobación de discriminante O(1).
    #[inline]
    pub fn is_secret(&self) -> bool {
        matches!(self, SynValue::Secret(_))
    }

    /// ¿Es un valor `private` (etiquetado, T5)? Comprobación de discriminante O(1).
    #[inline]
    pub fn is_private(&self) -> bool {
        matches!(self, SynValue::Private(_))
    }

    /// Veracidad: nothing/false/0/""/[]/{} → false; el resto → true.
    pub fn is_truthy(&self) -> bool {
        match self {
            SynValue::Nothing => false,
            SynValue::Bool(b) => *b,
            SynValue::Number(n) => !n.is_zero(),
            SynValue::Text(s) => !s.is_empty(),
            SynValue::List(l) => !l.borrow().is_empty(),
            SynValue::Map(m) => !m.borrow().is_empty(),
            SynValue::Task(_) | SynValue::Builtin(_) => true,
            SynValue::Server(_) => true,
            // Un secret con plaintext no vacío es truthy (chequeo de longitud, no
            // expone el valor).
            SynValue::Secret(s) => !s.expose_bytes().is_empty(),
            // Bytes vacío = false (como text/list vacíos).
            SynValue::Bytes(b) => !b.is_empty(),
            // complex(0,0) = false; cualquier parte no-cero = true.
            SynValue::Complex(z) => z.re != 0.0 || z.im != 0.0,
            // Array no-vacío = true (espeja list).
            SynValue::Array(a) => !a.is_empty(),
            // Tabla sin filas = false (espeja list/map vacíos); con filas, true.
            SynValue::Table(t) => t.n_rows() > 0,
            // Una fecha o un instante siempre; una duración cero es falsa (como el 0).
            SynValue::Time(t) => !matches!(&**t, crate::temporal::Temporal::Duration(d) if d.is_zero()),
            // La veracidad del valor interno (el intérprete etiqueta el flujo de control
            // que dependa de ella vía PC).
            SynValue::Private(p) => p.value.is_truthy(),
        }
    }

    /// v0.6.55 (R4): la verdad de un valor en una condición. Como `is_truthy`, pero un array
    /// (que no es verdadero ni falso) da `None`; el que pregunta arma el error.
    #[inline]
    pub fn truth(&self) -> Option<bool> {
        match self {
            SynValue::Bool(b) => Some(*b),
            SynValue::Array(_) => None,
            SynValue::Private(p) => p.value.truth(),
            other => Some(other.is_truthy()),
        }
    }

    // Only compound values carry a depth. Keep scalar/array equality in the
    // original two-argument entry, including its ndarray monomorphizations.
    fn equals_at(&self, other: &SynValue, depth: usize) -> bool {
        match (self, other) {
            (SynValue::Private(a), b) => a.value.equals_next(b, depth),
            (a, SynValue::Private(b)) => a.equals_next(&b.value, depth),
            (SynValue::List(a), SynValue::List(b)) => {
                let (a, b) = (list_read(a), list_read(b));
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.equals_next(y, depth))
            }
            (SynValue::Map(a), SynValue::Map(b)) => {
                let (a, b) = (a.borrow(), b.borrow());
                a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| v.equals_next(w, depth)))
            }
            (SynValue::Server(a), SynValue::Server(b)) => match (&**a, &**b) {
                (ServerValue::Envelope { status: sa, value: a }, ServerValue::Envelope { status: sb, value: b }) => {
                    sa == sb && a.equals_next(b, depth)
                }
                (ServerValue::Node(a), ServerValue::Node(b)) => {
                    let (a, b) = (a.borrow(), b.borrow());
                    a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| v.equals_next(w, depth)))
                }
                (ServerValue::Content(a), ServerValue::Content(b)) => a.equals_next(b, depth),
                (ServerValue::WithHeaders { inner: a, headers: ha }, ServerValue::WithHeaders { inner: b, headers: hb }) => {
                    ha == hb && a.equals_next(b, depth)
                }
                _ => self.syn_equals(other),
            },
            // Tabla por columnas (v0.6.65): por valor, con la profundidad propagada a las
            // celdas `Value` (igual que las listas). Nunca igual a otro tipo (G3).
            (SynValue::Table(a), SynValue::Table(b)) => a.equals(b, depth),
            _ => self.syn_equals(other),
        }
    }

    fn equals_next(&self, other: &SynValue, depth: usize) -> bool {
        if depth == crate::value_eq::INLINE_DEPTH {
            crate::value_eq::deep(self, other, false, &mut false)
        } else {
            self.equals_at(other, depth + 1)
        }
    }

    /// El mismo pase de profundidad para `columns.rs` (las celdas `Value` de una tabla).
    pub(crate) fn equals_next_depth(&self, other: &SynValue, depth: usize) -> bool {
        self.equals_next(other, depth)
    }

    /// Igualdad por valor (operador `==`/`!=`, `match`, `contains`).
    pub fn syn_equals(&self, other: &SynValue) -> bool {
        let depth = 0;
        match (self, other) {
            // Private: compara los valores internos (el operador `==` ya sale privado por
            // `exec_binary`; acá sólo importa que match/contains/unique vean el valor).
            (SynValue::Private(a), b) => a.value.equals_next(b, depth),
            (a, SynValue::Private(b)) => a.equals_next(&b.value, depth),
            // Secret: igualdad en **tiempo constante** (no filtra por timing, §5).
            // Comparar dos plaintexts internamente no los expone a user-space.
            (SynValue::Secret(a), SynValue::Secret(b)) => {
                constant_time_eq(a.expose_bytes(), b.expose_bytes())
            }
            (SynValue::Secret(a), SynValue::Text(b)) | (SynValue::Text(b), SynValue::Secret(a)) => {
                constant_time_eq(a.expose_bytes(), b.as_bytes())
            }
            (SynValue::Number(a), SynValue::Number(b)) => a.num_eq(b),
            (SynValue::Bool(a), SynValue::Bool(b)) => a == b,
            // Python: True == 1 (bool es subclase de int).
            (SynValue::Number(a), SynValue::Bool(b)) | (SynValue::Bool(b), SynValue::Number(a)) => {
                a.num_eq(&Number::Int(if *b { 1 } else { 0 }))
            }
            (SynValue::Text(a), SynValue::Text(b)) => a == b,
            (SynValue::Nothing, SynValue::Nothing) => true,
            (SynValue::List(a), SynValue::List(b)) => {
                let (a, b) = (list_read(a), list_read(b));
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.equals_next(y, depth))
            }
            (SynValue::Map(a), SynValue::Map(b)) => {
                let (a, b) = (a.borrow(), b.borrow());
                a.len() == b.len()
                    && a.iter()
                        .all(|(k, v)| b.get(k).is_some_and(|w| v.equals_next(w, depth)))
            }
            // Igualdad de valores del servidor (estructural). Un Server NUNCA es
            // igual a un map plano (en el oráculo difieren en metadata).
            (SynValue::Server(a), SynValue::Server(b)) => match (&**a, &**b) {
                (
                    ServerValue::Raw { body: b1, content_type: c1, status: s1 },
                    ServerValue::Raw { body: b2, content_type: c2, status: s2 },
                ) => b1 == b2 && c1 == c2 && s1 == s2,
                (
                    ServerValue::RawBytes { body: b1, content_type: c1, status: s1 },
                    ServerValue::RawBytes { body: b2, content_type: c2, status: s2 },
                ) => b1 == b2 && c1 == c2 && s1 == s2,
                (
                    ServerValue::Envelope { status: s1, value: v1 },
                    ServerValue::Envelope { status: s2, value: v2 },
                ) => s1 == s2 && v1.equals_next(v2, depth),
                (ServerValue::Node(m1), ServerValue::Node(m2)) => {
                    let (m1, m2) = (m1.borrow(), m2.borrow());
                    m1.len() == m2.len()
                        && m1.iter().all(|(k, v)| m2.get(k).is_some_and(|w| v.equals_next(w, depth)))
                }
                (ServerValue::Content(a), ServerValue::Content(b)) => a.equals_next(b, depth),
                (ServerValue::Paged(a), ServerValue::Paged(b)) => Rc::ptr_eq(a, b),
                (
                    ServerValue::Redirect { location: l1, status: s1 },
                    ServerValue::Redirect { location: l2, status: s2 },
                ) => l1 == l2 && s1 == s2,
                (
                    ServerValue::WithHeaders { inner: i1, headers: h1 },
                    ServerValue::WithHeaders { inner: i2, headers: h2 },
                ) => h1 == h2 && i1.equals_next(i2, depth),
                _ => false,
            },
            // `bytes` sólo es igual a `bytes` (byte-a-byte). Nunca igual a text ni a
            // ningún otro tipo (cae al `_ => false`): no hay igualdad cross-type (G3).
            (SynValue::Bytes(a), SynValue::Bytes(b)) => a == b,
            // Complex (Batch 4, G4): igualdad por valor; y Pythónico `complex(a,0) == a`
            // (un complejo con parte imaginaria 0 iguala al real correspondiente).
            (SynValue::Complex(a), SynValue::Complex(b)) => a == b,
            (SynValue::Complex(z), SynValue::Number(n))
            | (SynValue::Number(n), SynValue::Complex(z)) => z.im == 0.0 && z.re == n.to_f64(),
            // Array (Batch 5): misma shape Y mismos datos. Nunca igual a otro tipo.
            (SynValue::Array(a), SynValue::Array(b)) => a == b,
            // Tabla (v0.6.65): mismo esquema Y mismas celdas. Nunca igual a otro tipo (G3).
            (SynValue::Table(a), SynValue::Table(b)) => a.equals(b, depth),
            // El mismo día / el mismo INSTANTE (aunque se vea en otra zona) / la misma duración.
            (SynValue::Time(a), SynValue::Time(b)) => {
                crate::temporal::cmp(a, b) == Some(std::cmp::Ordering::Equal)
            }
            _ => false,
        }
    }
}

impl SynValue {
    /// Cómo se muestra un valor DENTRO de una lista o mapa: el texto entre comillas
    /// dobles con los escapes de JSON; todo lo demás, igual que `Display`.
    pub fn nested_repr(&self) -> String {
        match self {
            // serde_json da exactamente los escapes de JSON.
            SynValue::Text(s) => serde_json::to_string(&**s).unwrap_or_else(|_| format!("{:?}", s)),
            other => other.to_string(),
        }
    }
}

impl fmt::Display for SynValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SynValue::Nothing => write!(f, "nothing"),
            SynValue::Bool(b) => write!(f, "{}", if *b { "true" } else { "false" }),
            SynValue::Number(n) => write!(f, "{}", n),
            SynValue::Text(s) => write!(f, "{}", s),
            // Dentro de un contenedor el texto va entre comillas (v0.6.29): `["1", 1]`
            // ya no se muestra igual que `[1, 1]`. Arriba de todo, `print("x")` sigue
            // mostrando el texto tal cual.
            SynValue::List(l) => crate::value_fmt::list(l, f, 0),
            SynValue::Map(m) => crate::value_fmt::map(m, f, 0),
            // Igual bytes que el display de sus filas (`to_rows(t)`), diseño §2.
            SynValue::Table(t) => crate::value_fmt::table(t, f, 0),
            SynValue::Task(t) => {
                let names: Vec<&str> = t.parameters.iter().map(|p| &*p.name).collect();
                write!(f, "task {}({})", t.name, names.join(", "))
            }
            SynValue::Builtin(b) => write!(f, "builtin:{}", b.name),
            // str() de un valor del servidor: repr map-like de su dict subyacente.
            SynValue::Server(s) => match &**s {
                ServerValue::Raw { body, content_type, status } => write!(
                    f,
                    "{{body: {}, content_type: {}, status: {}}}",
                    body, content_type, status
                ),
                ServerValue::RawBytes { body, content_type, status } => write!(
                    f,
                    "{{body: {}, content_type: {}, status: {}}}",
                    bytes_display(body), content_type, status
                ),
                ServerValue::Envelope { status, value } => {
                    crate::value_fmt::envelope(*status, value, f, 0)
                }
                ServerValue::Node(m) => crate::value_fmt::map(m, f, 0),
                ServerValue::Content(inner) => crate::value_fmt::next(inner, f, 0, false),
                ServerValue::Paged(_) => write!(f, "{{paged}}"),
                ServerValue::Redirect { location, status } => {
                    write!(f, "{{redirect: {}, status: {}}}", location, status)
                }
                ServerValue::WithHeaders { inner, headers } => {
                    crate::value_fmt::with_headers(inner, headers, f, 0)
                }
            },
            // Redacción de fondo: `secret(NAME)`, nunca el plaintext. Esto sella por
            // sí solo print/log/error/coerción-a-texto/contexto-LLM (todo pasa por
            // display) — el plaintext no puede filtrarse por un `format!` accidental.
            SynValue::Secret(s) => write!(f, "{}", s),
            // Repr seguro y NO-lossy: `bytes(<hexlower>)`. Nunca decodifica a texto
            // (eso reintroduciría el lossy: G4). Sella print/text()/concat-con-texto.
            SynValue::Bytes(b) => write!(f, "{}", bytes_display(b)),
            // `re±imi` (estilo Python cmath): enteros sin `.0` (3+2i), fracción con
            // decimales (1.5-2i). El signo lo da la parte imaginaria.
            SynValue::Complex(z) => write!(f, "{}", complex_display(z.re, z.im)),
            SynValue::Time(t) => write!(f, "{}", t),
            // Repr anidado estilo NumPy; ACOTADO a un resumen si size > 100.
            SynValue::Array(a) => write!(f, "{}", nd_display(a)),
            // Redacción: nunca el valor (como `secret(NAME)`). Sella print/show/log/coerción-a-
            // texto fuera del despacho etiquetado. T5 (ronda 7): el texto NO lleva la etiqueta de
            // ESTE valor —variaba con cuál se había seleccionado y publicaba el dato— sino el
            // conjunto de principales que el programa declara, que es constante. Ver
            // `labels::redacted_display`.
            SynValue::Private(_) => write!(f, "{}", crate::labels::redacted_display()),
        }
    }
}

/// Repr anidado de un array estilo NumPy (`[1, 2, 3]` / `[[1, 2], [3, 4]]`). Reusa el
/// recorte de `.0` de los floats (enteros sin decimal). **Acotado**: si hay más de 100
/// elementos, muestra un resumen `array(shape=[..], N elements)` (no vuelca millones).
pub fn array_display(a: &ArrayD<f64>) -> String {
    display_with(a, |x| trim_float(*x))
}

/// v0.6.56: el `f64` cuyo decimal más corto es el decimal más corto de `x` como `f32` (`0.1f32` →
/// `0.1`, no `0.10000000149011612`). Lo usan la impresión y `json` de un array `f32` (diseño §3.6).
pub fn f32_shortest(x: f32) -> f64 {
    if !x.is_finite() {
        return x as f64;
    }
    // `{:e}` da los dígitos más cortos que vuelven al mismo `f32`; con ≤ 9 dígitos, el `f64` más
    // cercano a ese decimal tiene ese mismo decimal como su repr más corto.
    format!("{:e}", x).parse::<f64>().unwrap_or(x as f64)
}

/// El repr de un `array` de cualquier tipo de elemento: una máscara se ve `[false, true]`.
pub fn nd_display(a: &NdArray) -> String {
    match a {
        NdArray::F64(a) => array_display(a),
        NdArray::F32(a) if a.len() > 100 => {
            let shape: Vec<String> = a.shape().iter().map(|d| d.to_string()).collect();
            format!("array(shape=[{}], {} elements, f32)", shape.join(", "), a.len())
        }
        NdArray::F32(a) => display_with(a, |x| trim_float(f32_shortest(*x))),
        NdArray::Bool(a) => display_with(a, |b| if *b { "true".to_string() } else { "false".to_string() }),
    }
}

fn display_with<T>(a: &ArrayD<T>, elem: impl Fn(&T) -> String + Copy) -> String {
    if a.len() > 100 {
        let shape: Vec<String> = a.shape().iter().map(|d| d.to_string()).collect();
        return format!("array(shape=[{}], {} elements)", shape.join(", "), a.len());
    }
    crate::value_fmt::array(a, elem)
}

/// Float al estilo del lenguaje pero recortando un `.0` final (como el repr de Python
/// dentro de complejos: `3.0`→`"3"`, `1.5`→`"1.5"`, `nan`/`inf` intactos).
fn trim_float(x: f64) -> String {
    let s = py_float_str(x);
    s.strip_suffix(".0").map(|t| t.to_string()).unwrap_or(s)
}

/// Repr de un complejo: `<re><±><|im|>i` (p.ej. `3+2i`, `3-2i`, `0+1i`). El signo es el
/// de la parte imaginaria.
pub fn complex_display(re: f64, im: f64) -> String {
    let sign = if im < 0.0 { '-' } else { '+' };
    format!("{}{}{}i", trim_float(re), sign, trim_float(im.abs()))
}

/// Repr textual seguro de unos bytes para `Display`: `bytes(<hexlower>)`. Para más de
/// 32 bytes, muestra los primeros 32 en hex + `…` + ` (<n> bytes)`. **Nunca** decodifica
/// a texto (no-lossy, G4) — así `print`/`text()`/concat muestran el hex, no datos crudos.
pub fn bytes_display(b: &[u8]) -> String {
    if b.len() > 32 {
        format!("bytes({}… ({} bytes))", crate::bytesutil::hex_encode(&b[..32]), b.len())
    } else {
        format!("bytes({})", crate::bytesutil::hex_encode(b))
    }
}

impl fmt::Debug for SynValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SynValue({}: {})", self.type_name(), self)
    }
}

// -- Constructores de conveniencia --

pub fn syn_number(n: Number) -> SynValue {
    SynValue::Number(n)
}
pub fn syn_int(n: i64) -> SynValue {
    SynValue::Number(Number::Int(n))
}
pub fn syn_float(x: f64) -> SynValue {
    SynValue::Number(Number::Float(x))
}
pub fn syn_text(s: impl Into<SynText>) -> SynValue {
    SynValue::Text(s.into())
}
pub fn syn_bool(b: bool) -> SynValue {
    SynValue::Bool(b)
}
pub fn syn_nothing() -> SynValue {
    SynValue::Nothing
}
pub fn syn_list(items: Vec<SynValue>) -> SynValue {
    SynValue::List(synsema_heap::Shared::new(SynList::from(items)))
}
/// F4.8e: una lista con este cuerpo (sin caja si lo es).
pub fn syn_list_of(items: SynList) -> SynValue {
    SynValue::List(synsema_heap::Shared::new(items))
}
pub fn syn_map(m: SynMap) -> SynValue {
    SynValue::Map(m.into_ref())
}
/// Construye un `secret` opaco a partir de su nombre de origen y su plaintext.
pub fn syn_secret(name: impl Into<String>, plaintext: impl Into<String>) -> SynValue {
    SynValue::Secret(crate::types::Obj::new(SecretInner::new(name, plaintext)))
}
/// Construye un `secret` opaco de BYTES (blob binario sellado con `as_secret`).
pub fn syn_secret_bytes(name: impl Into<String>, bytes: Vec<u8>) -> SynValue {
    SynValue::Secret(crate::types::Obj::new(SecretInner::new_bytes(name, bytes)))
}
/// Construye un valor `bytes` (inmutable). Acepta `Vec<u8>`, `&[u8]`… → `BytesRef` vía `Into`.
pub fn syn_bytes(b: impl Into<BytesRef>) -> SynValue {
    SynValue::Bytes(b.into())
}
/// Construye un `complex` a partir de sus partes real e imaginaria.
pub fn syn_complex(re: f64, im: f64) -> SynValue {
    SynValue::Complex(Complex64::new(re, im))
}
/// Construye un `array` `f64` (envuelve el `ArrayD<f64>` en un `Obj`, inmutable compartido).
pub fn syn_array(a: ArrayD<f64>) -> SynValue {
    SynValue::Array(crate::types::Obj::new(NdArray::F64(a)))
}
/// v0.6.56: un array `f32`.
pub fn syn_array32(a: ArrayD<f32>) -> SynValue {
    SynValue::Array(crate::types::Obj::new(NdArray::F32(a)))
}

/// Construye una máscara (array `bool`).
pub fn syn_mask(a: ArrayD<bool>) -> SynValue {
    SynValue::Array(crate::types::Obj::new(NdArray::Bool(a)))
}

// =========================================================
// NdArray — el contenido de un `array` con su tipo de elemento (v0.6.55)
// =========================================================
//
// specs/v0.6.55-diseno.md §2 y specs/v0.6.56-diseno.md. Los nombres de `dtype` son fijos: `f64`,
// `f32` y `bool`. `numbers_f64()` da los números como `f64` (prestado si es `F64`, convertido si no):
// lo usa sólo quien calcula en `f64` y después devuelve el tipo que corresponde (diseño 0.6.56, F1:
// «`f32` entra, `f32` sale»). Se llamaba `to_f64` hasta 0.6.55; el nombre nuevo obligó a revisar
// cada sitio.

/// El contenido de un `array`: un bloque n-dimensional de un solo tipo de elemento.
#[derive(Clone, Debug)]
pub enum NdArray {
    F64(ArrayD<f64>),
    /// v0.6.56: precisión simple (4 bytes por elemento).
    F32(ArrayD<f32>),
    /// Una máscara: lo que da una comparación.
    Bool(ArrayD<bool>),
}

impl NdArray {
    /// El nombre del tipo de elemento, como lo devuelve `dtype(a)`.
    pub fn dtype(&self) -> &'static str {
        match self {
            NdArray::F64(_) => "f64",
            NdArray::F32(_) => "f32",
            NdArray::Bool(_) => "bool",
        }
    }
    pub fn shape(&self) -> &[usize] {
        match self {
            NdArray::F64(a) => a.shape(),
            NdArray::F32(a) => a.shape(),
            NdArray::Bool(a) => a.shape(),
        }
    }
    pub fn ndim(&self) -> usize {
        self.shape().len()
    }
    /// La cantidad total de elementos (como `ArrayD::len`).
    pub fn len(&self) -> usize {
        match self {
            NdArray::F64(a) => a.len(),
            NdArray::F32(a) => a.len(),
            NdArray::Bool(a) => a.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Los números del array como `f64`: prestados si es `f64`; un `f32` se ensancha (exacto) y una
    /// máscara da 0/1 (R2). Quien lo usa decide el tipo de salida (`is_f32`).
    #[inline]
    pub fn numbers_f64(&self) -> std::borrow::Cow<'_, ArrayD<f64>> {
        match self {
            NdArray::F64(a) => std::borrow::Cow::Borrowed(a),
            NdArray::F32(a) => {
                #[cfg(feature = "perf-diagnostics")]
                let _region = crate::native_tier::diagnostics::WIDEN.enter();
                #[cfg(feature = "perf-diagnostics")]
                crate::native_tier::diagnostics::widen(a.len());
                std::borrow::Cow::Owned(a.mapv(|x| x as f64))
            }
            NdArray::Bool(a) => std::borrow::Cow::Owned(a.mapv(|b| if b { 1.0 } else { 0.0 })),
        }
    }
    /// v0.6.56: si el array es `f32`.
    #[inline]
    pub fn is_f32(&self) -> bool {
        matches!(self, NdArray::F32(_))
    }
    /// El bloque `f64` si el array es `f64` (sin convertir).
    #[inline]
    pub fn as_f64(&self) -> Option<&ArrayD<f64>> {
        match self {
            NdArray::F64(a) => Some(a),
            _ => None,
        }
    }
}

/// Igualdad del valor entero (R3): mismo tipo de elemento, misma forma y mismos valores; un
/// `NaN` nunca es igual a otro (como `array_equal` de numpy).
impl PartialEq for NdArray {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (NdArray::F64(a), NdArray::F64(b)) => a == b,
            (NdArray::F32(a), NdArray::F32(b)) => a == b,
            (NdArray::Bool(a), NdArray::Bool(b)) => a == b,
            _ => false,
        }
    }
}

impl From<ArrayD<f64>> for NdArray {
    fn from(a: ArrayD<f64>) -> Self {
        NdArray::F64(a)
    }
}
impl From<ArrayD<f32>> for NdArray {
    fn from(a: ArrayD<f32>) -> Self {
        NdArray::F32(a)
    }
}
impl From<ArrayD<bool>> for NdArray {
    fn from(a: ArrayD<bool>) -> Self {
        NdArray::Bool(a)
    }
}

/// Los datos de un array en un snapshot (`SendValue::Array`), con su tipo de elemento.
#[derive(Clone, Debug, PartialEq)]
pub enum SendArray {
    F64(Vec<f64>),
    F32(Vec<f32>),
    Bool(Vec<bool>),
}

impl SendArray {
    /// Cantidad de elementos.
    pub fn len(&self) -> usize {
        match self {
            SendArray::F64(d) => d.len(),
            SendArray::F32(d) => d.len(),
            SendArray::Bool(d) => d.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Bytes que ocupan los datos (para los topes de tamaño de los sumideros).
    pub fn byte_len(&self) -> usize {
        match self {
            SendArray::F64(d) => d.len() * 8,
            SendArray::F32(d) => d.len() * 4,
            SendArray::Bool(d) => d.len(),
        }
    }
    /// Reconstruye el bloque con esa forma. Si no cuadra (no debería: el snapshot es
    /// consistente), cae a 1-D con los datos.
    pub fn to_nd(&self, shape: &[usize]) -> NdArray {
        fn build<T: Clone>(shape: &[usize], d: &[T]) -> ArrayD<T> {
            ArrayD::from_shape_vec(ndarray::IxDyn(shape), d.to_vec())
                .unwrap_or_else(|_| ArrayD::from_shape_vec(ndarray::IxDyn(&[d.len()]), d.to_vec()).unwrap())
        }
        match self {
            SendArray::F64(d) => NdArray::F64(build(shape, d)),
            SendArray::F32(d) => NdArray::F32(build(shape, d)),
            SendArray::Bool(d) => NdArray::Bool(build(shape, d)),
        }
    }
}

// =========================================================
// sendValue — representación owned, `Send`+`Sync`, para cruzar hilos
// =========================================================
//
// `SynValue` usa `Rc`/`RefCell` (no es `Send`), así que NO puede compartirse entre
// hilos. Los agentes corren en hilos reales y se comunican por el blackboard con
// paso de mensajes (modelo CSP, sin memoria mutable compartida): al `share` se hace
// una **copia/snapshot** a `SendValue`, y al `observe` se reconstruye un `SynValue`
// nuevo en el intérprete del agente. Esto da semántica de copia (no aliasing entre
// agentes), alineado con el plan.

/// Valor owned y thread-safe (snapshot de un `SynValue`).
#[derive(Debug, PartialEq)]
pub enum SendValue {
    Number(Number),
    Text(String),
    Bool(bool),
    Nothing,
    List(Vec<SendValue>),
    Map(Vec<(String, SendValue)>),
    /// Snapshot binario (feature `bytes`): cruza el blackboard como copia owned (G7).
    Bytes(Vec<u8>),
    /// Snapshot de un complejo (re, im): cruza el blackboard como copia owned (G7).
    Complex(f64, f64),
    /// Snapshot de un array (shape, datos row-major con su tipo): cruza el blackboard como copia
    /// (G7).
    Array(Vec<usize>, SendArray),
    /// T5 (auditoría ronda 3, bloqueante 3) — valor con ETIQUETA de flujo: los principales como
    /// texto owned (el `Label` del intérprete es `Rc<[Rc<str>]>` y no es `Send`) más el valor
    /// envuelto. Es la ÚNICA forma en que un privado cruza un snapshot —globales de `serve`,
    /// `cron`, agentes del swarm, items de `parallel_map`— sin perder la etiqueta: hasta la ronda
    /// 3 se degradaba al TEXTO `private(app)`, que era fail-open (la etiqueta desaparecía sin
    /// aviso) y corrupción a la vez (el programa calculaba sobre el placeholder). `from_send` la
    /// restaura con `labels::mark`, que normaliza y respeta los invariantes de la variante.
    Private(Vec<String>, Box<SendValue>),
    /// Fecha / instante / duración (v0.6.29): chrono es `Send`, cruza tal cual.
    Time(crate::temporal::Temporal),
    /// Un generador de `rng()`/`rng_spawn()` (v0.6.29): cruza su ESTADO (una copia, como un
    /// generador de numpy que se pasa a otro proceso). Del otro lado vuelve a ser un generador.
    Rng(Option<Box<crate::rng::Generator>>, String),
    /// Tabla por columnas (v0.6.65): bloques copiados de la ventana, sin offset. Es una hoja
    /// para el recorrido (`value_send`): las celdas `Value` ya vienen convertidas.
    Table { n_rows: usize, cols: Vec<(String, SendColumn)> },
}

/// Snapshot de una columna de tabla (v0.6.65): el bloque copiado y su bitmap de ventana.
#[derive(Clone, Debug, PartialEq)]
pub enum SendColumn {
    I64(Vec<i64>, Option<crate::columns::Bitmap>),
    F64(Vec<f64>, Option<crate::columns::Bitmap>),
    F32(Vec<f32>, Option<crate::columns::Bitmap>),
    Bool(Vec<bool>, Option<crate::columns::Bitmap>),
    Text(Vec<String>, Option<crate::columns::Bitmap>),
    /// Las celdas ya vienen como `SendValue` (convertidas por `to_send_at`).
    Value(Vec<SendValue>),
}

/// Snapshot de un `SynValue` a `SendValue` (deep copy). Task/Builtin no cruzan: se
/// degradan a su texto (no se comparten closures entre hilos).
pub fn to_send(v: &SynValue) -> SendValue { to_send_at(v, 0) }

pub(crate) fn to_send_at(v: &SynValue, depth: usize) -> SendValue {
    if depth == 32 { return crate::value_send::to_deep(v); }
    match v {
        SynValue::Number(n) => SendValue::Number(n.clone()),
        SynValue::Text(s) => SendValue::Text(s.to_string()),
        SynValue::Bool(b) => SendValue::Bool(*b),
        SynValue::Nothing => SendValue::Nothing,
        SynValue::List(l) => SendValue::List((0..l.borrow().len()).map(|i| to_send_at(&l.borrow().get(i).unwrap(), depth + 1)).collect()),
        SynValue::Map(m) => {
            SendValue::Map(m.borrow().iter().map(|(k, v)| (k.to_string(), to_send_at(v, depth + 1))).collect())
        }
        SynValue::Builtin(b) => match crate::rng::snapshot(b) {
            // Snapshot de GLOBALES (serve, workers): un generador de nivel superior no cruza como
            // copia que repite la secuencia; cruza como un aviso que dice qué hacer.
            Some(_) if crate::rng::stubbing_globals() => SendValue::Rng(None, b.name.clone()),
            Some(g) => SendValue::Rng(Some(Box::new(g)), b.name.clone()),
            None => SendValue::Text(v.to_string()),
        },
        SynValue::Task(_) => SendValue::Text(v.to_string()),
        // Los valores del servidor casi nunca cruzan el blackboard; se degradan a
        // un snapshot map-like (o texto para paged).
        SynValue::Server(s) => match &**s {
            ServerValue::Raw { body, content_type, status } => SendValue::Map(vec![
                ("body".to_string(), SendValue::Text(body.clone())),
                ("content_type".to_string(), SendValue::Text(content_type.clone())),
                ("status".to_string(), SendValue::Number(Number::Int(*status))),
            ]),
            ServerValue::RawBytes { body, content_type, status } => SendValue::Map(vec![
                ("body".to_string(), SendValue::Bytes(body.clone())),
                ("content_type".to_string(), SendValue::Text(content_type.clone())),
                ("status".to_string(), SendValue::Number(Number::Int(*status))),
            ]),
            ServerValue::Envelope { status, value } => SendValue::Map(vec![
                ("status".to_string(), SendValue::Number(Number::Int(*status))),
                ("value".to_string(), to_send_at(value, depth + 1)),
            ]),
            ServerValue::Node(m) => {
                SendValue::Map(m.borrow().iter().map(|(k, v)| (k.to_string(), to_send_at(v, depth + 1))).collect())
            }
            ServerValue::Content(inner) => to_send_at(inner, depth + 1),
            ServerValue::Paged(_) => SendValue::Text("{paged}".to_string()),
            // El blackboard snapshotea el valor envuelto; los headers son metadata
            // del transporte HTTP y no cruzan.
            ServerValue::WithHeaders { inner, .. } => to_send_at(inner, depth + 1),
            ServerValue::Redirect { location, status } => SendValue::Map(vec![
                ("redirect".to_string(), SendValue::Text(location.clone())),
                ("status".to_string(), SendValue::Number(Number::Int(*status))),
            ]),
        },
        // Blackboard entre agentes (#6): el secret se **redacta** al compartir. Un
        // agente comprometido no puede `share` el plaintext — del otro lado se observa
        // un texto redactado, no un secret reconstruible.
        SynValue::Secret(s) => SendValue::Text(s.to_string()),
        // Snapshot binario (copia owned, sin aliasing): G7.
        SynValue::Bytes(b) => SendValue::Bytes(b.to_vec()),
        // Snapshot del complejo (re, im): copia owned (G7).
        SynValue::Complex(z) => SendValue::Complex(z.re, z.im),
        // Snapshot del array (shape + datos row-major): copia owned (G7).
        SynValue::Array(a) => SendValue::Array(
            a.shape().to_vec(),
            match &**a {
                NdArray::F64(x) => SendArray::F64(x.iter().copied().collect()),
                NdArray::F32(x) => SendArray::F32(x.iter().copied().collect()),
                NdArray::Bool(x) => SendArray::Bool(x.iter().copied().collect()),
            },
        ),
        SynValue::Time(t) => SendValue::Time((**t).clone()),
        // T5: la etiqueta VIAJA con el valor (ronda 3, bloqueante 3). Los sumideros del host
        // (`share`/`signal`/`bus_publish`/`parallel_map`…) siguen rechazando un privado ANTES de
        // llegar acá; lo que este camino cubre es el snapshot interno del motor —globales de
        // `serve`, `cron`, agentes—, donde antes la etiqueta se perdía en silencio y el valor se
        // reemplazaba por el texto `private(app)`.
        SynValue::Private(p) => SendValue::Private(
            p.label.iter().map(|s| s.to_string()).collect(),
            Box::new(to_send_at(&p.value, depth + 1)),
        ),
        // Tabla por columnas (v0.6.65): bloques de la ventana copiados (columns.rs). Es una
        // hoja para el recorrido de `value_send`: las celdas `Value` ya cruzan convertidas.
        SynValue::Table(t) => SendValue::Table {
            n_rows: t.n_rows(),
            cols: t
                .schema()
                .iter()
                .enumerate()
                .map(|(ci, k)| (k.as_str().to_string(), t.send_column(ci, depth)))
                .collect(),
        },
    }
}

/// Reconstruye un `SynValue` (nuevo) desde un `SendValue`.
pub fn from_send(v: &SendValue) -> SynValue { from_send_at(v, 0) }

pub(crate) fn from_send_at(v: &SendValue, depth: usize) -> SynValue {
    if depth == 32 { return crate::value_send::from_deep(v); }
    match v {
        SendValue::Number(n) => SynValue::Number(n.clone()),
        SendValue::Text(s) => syn_text(s.as_str()),
        SendValue::Bool(b) => SynValue::Bool(*b),
        SendValue::Nothing => SynValue::Nothing,
        SendValue::List(items) => syn_list(items.iter().map(|v| from_send_at(v, depth + 1)).collect()),
        SendValue::Map(pairs) => {
            let mut m = SynMap::new();
            for (k, v) in pairs {
                m.insert(k.clone(), from_send_at(v, depth + 1));
            }
            syn_map(m)
        }
        SendValue::Bytes(v) => syn_bytes(v.clone()),
        SendValue::Complex(re, im) => syn_complex(*re, *im),
        // Reconstruye el array desde shape + datos, con su tipo de elemento.
        SendValue::Array(shape, data) => SynValue::Array(crate::types::Obj::new(data.to_nd(shape))),
        // T5 — restaura la etiqueta al otro lado del snapshot. `label_from` normaliza (ordena,
        // dedupea, descarta vacíos) y `mark` respeta los invariantes de la variante (nunca
        // privado de privado, nunca etiqueta vacía, nunca privado de secret).
        SendValue::Private(principals, inner) => {
            crate::labels::mark(from_send_at(inner, depth + 1), crate::labels::label_from(principals))
        }
        SendValue::Time(t) => SynValue::Time(crate::types::Obj::new(t.clone())),
        SendValue::Rng(Some(g), name) => crate::rng::restore((**g).clone(), name.clone()),
        SendValue::Rng(None, name) => crate::rng::top_level_stub(name),
        // Tabla (v0.6.65): reconstruye los bloques copiados (columns.rs `from_send`).
        SendValue::Table { n_rows, cols } => SynValue::Table(crate::types::Obj::new(
            crate::columns::ColumnTable::from_send(*n_rows, cols.clone(), depth),
        )),
    }
}

impl fmt::Display for SendValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::value_send::display(self, f)
    }
}

pub(crate) fn send_leaf_display(value: &SendValue, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match value {
            SendValue::Nothing => write!(f, "nothing"),
            // T5: se REDACTA, igual que `SynValue::Private` (un Display accidental no filtra).
            SendValue::Private(l, _) => write!(f, "private({})", l.join(",")),
            SendValue::Bool(b) => write!(f, "{}", if *b { "true" } else { "false" }),
            SendValue::Number(n) => write!(f, "{}", n),
            SendValue::Time(t) => write!(f, "{}", t),
            SendValue::Rng(_, name) => write!(f, "builtin:{}", name),
            SendValue::Text(s) => write!(f, "{}", s),
            SendValue::List(_) | SendValue::Map(_) => unreachable!("structural display uses value_send"),
            // Espeja el repr hex de `SynValue::Bytes` (mismo `bytes(<hex>)`).
            SendValue::Bytes(b) => write!(f, "{}", bytes_display(b)),
            // Mismo formato `re±imi` que `SynValue::Complex`.
            SendValue::Complex(re, im) => write!(f, "{}", complex_display(*re, *im)),
            // Reconstruye el array y reusa el repr NumPy-like.
            SendValue::Array(shape, data) => write!(f, "{}", nd_display(&data.to_nd(shape))),
            // La tabla muestra sus filas (igual que `SynValue::Table`); las celdas
            // estructurales de `Value` pasan por el display de value_send.
            SendValue::Table { n_rows, cols } => {
                f.write_str("[")?;
                for row in 0..*n_rows {
                    if row != 0 {
                        f.write_str(", ")?;
                    }
                    f.write_str("{")?;
                    for (ci, (k, col)) in cols.iter().enumerate() {
                        if ci != 0 {
                            f.write_str(", ")?;
                        }
                        write!(f, "{k}: ")?;
                        crate::value_send::display(&send_table_cell(col, row), f)?;
                    }
                    f.write_str("}")?;
                }
                f.write_str("]")
            }
        }
    }

/// La celda `row` de una columna snapshot, materializada (para el display de la tabla).
pub(crate) fn send_table_cell(col: &SendColumn, row: usize) -> SendValue {
    match col {
        SendColumn::I64(v, nulls) => match nulls.as_ref() {
            Some(b) if b.is_null(row) => SendValue::Nothing,
            _ => SendValue::Number(Number::Int(v[row])),
        },
        SendColumn::F64(v, nulls) => match nulls.as_ref() {
            Some(b) if b.is_null(row) => SendValue::Nothing,
            _ => SendValue::Number(Number::Float(v[row])),
        },
        SendColumn::F32(v, nulls) => match nulls.as_ref() {
            Some(b) if b.is_null(row) => SendValue::Nothing,
            _ => SendValue::Number(Number::Float(v[row] as f64)),
        },
        SendColumn::Bool(v, nulls) => match nulls.as_ref() {
            Some(b) if b.is_null(row) => SendValue::Nothing,
            _ => SendValue::Bool(v[row]),
        },
        SendColumn::Text(v, nulls) => match nulls.as_ref() {
            Some(b) if b.is_null(row) => SendValue::Nothing,
            _ => SendValue::Text(v[row].clone()),
        },
        SendColumn::Value(cells) => cells[row].clone(),
    }
}
