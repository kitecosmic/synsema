//! Definiciones del AST de Synsema.
//!
//! Port fiel de `synsema/core/ast_nodes.py`. En Python cada nodo es una
//! dataclass que hereda de `Node` (lleva `location`). Acá modelamos eso como
//! `Node { location, kind }` con un `NodeKind` por cada dataclass. Los hijos
//! tipados dinámicamente en Python (p.ej. `arms`, `routes`) se guardan como
//! `Vec<Node>` del `NodeKind` esperado, igual de laxo que el oráculo.

use std::sync::Arc;

use crate::tokens::{Number, SourceLocation};

/// Raíz del programa: secuencia de sentencias.
#[derive(Clone, Debug, PartialEq)]
pub struct Program {
    pub location: SourceLocation,
    pub statements: Vec<Node>,
    /// Líneas con un literal que usa un escape `\u` (nuevo en v0.6.29): `synsema check` avisa,
    /// porque antes ese texto quedaba tal cual.
    pub escape_lines: Vec<usize>,
    /// v0.6.50 (A): hay un `use` de archivo en algún lugar del programa. Sólo entonces se toma la
    /// foto del preludio de la que cuelgan los módulos (`Interpreter::snapshot_module_base`).
    pub has_file_use: bool,
}

/// Un nodo del AST. Todos llevan `location` para observabilidad.
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub location: SourceLocation,
    pub kind: NodeKind,
}

impl Node {
    pub fn new(location: SourceLocation, kind: NodeKind) -> Self {
        Self { location, kind }
    }

    /// Nombre, si este nodo es un `Identifier`.
    pub fn as_identifier(&self) -> Option<&str> {
        match &self.kind {
            NodeKind::Identifier { name } => Some(name),
            _ => None,
        }
    }
}

/// v0.6.42 — certificados automáticos (ACME) del bloque `serve`, aparte del nodo para no
/// agrandar `NodeKind` (lo mide `tests/it/type_sizes.rs`): `tls auto [<email>]`, `domain <expr>`,
/// `domain ask <task>` (emisión bajo demanda: la task aprueba cada nombre nuevo) y
/// `tls dns <task>` (reto DNS-01 publicado por el programa; lo exige un `*.` en `domain`).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct ServeAcme {
    pub tls_auto: bool,
    pub email: Option<Box<Node>>,
    pub domain: Option<Box<Node>>,
    pub domain_ask: Option<Box<Node>>,
    pub tls_dns: Option<Box<Node>>,
}

/// Parámetro de un `task`: nombre + default opcional (Batch 2). El default es un
/// `Node` (AST) que se evalúa en CALL TIME, en el `closure_env` del task (G5).
#[derive(Clone, Debug, PartialEq)]
pub struct Param {
    /// `Arc<str>` y no `String`: ligar el parámetro en cada llamada clona el `Arc` del AST en vez
    /// de copiar el nombre (F2a de specs/compute-rendimiento.md). `Arc` porque el AST cruza hilos.
    pub name: Arc<str>,
    pub default: Option<Node>,
    /// v0.6.46 (F1): `nombre: tipo`. Es metadato: lo validan sólo `call` y `call_tool`, la frontera
    /// donde los argumentos llegan como datos (de un modelo, de un JSON); una llamada normal no lo mira.
    pub ty: Option<ParamType>,
}

/// v0.6.46 (F1): el tipo declarado de un parámetro de task. Los cinco de `expect body`, con el mismo
/// nombre que da `type_name()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamType {
    Text,
    Number,
    Bool,
    List,
    Map,
}

impl ParamType {
    /// Para los mensajes de error.
    pub const ALL: &'static str = "text, number, bool, list or map";

    pub fn parse(name: &str) -> Option<ParamType> {
        Some(match name {
            "text" => ParamType::Text,
            "number" => ParamType::Number,
            "bool" => ParamType::Bool,
            "list" => ParamType::List,
            "map" => ParamType::Map,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            ParamType::Text => "text",
            ParamType::Number => "number",
            ParamType::Bool => "bool",
            ParamType::List => "list",
            ParamType::Map => "map",
        }
    }

    /// El tipo de JSON Schema: lo que ve el modelo y lo que publica `code outline`.
    pub fn json_schema(self) -> &'static str {
        match self {
            ParamType::Text => "string",
            ParamType::Number => "number",
            ParamType::Bool => "boolean",
            ParamType::List => "array",
            ParamType::Map => "object",
        }
    }

    /// ¿`v` es de este tipo? Estricto, sin conversiones: un número es `number` (decimal incluido),
    /// un secret cuenta como `text` (y sigue opaco), `nothing` no es de ninguno. Un valor etiquetado
    /// se mira por dentro.
    pub fn accepts(self, v: &crate::types::SynValue) -> bool {
        use crate::types::SynValue as V;
        matches!(
            (self, crate::labels::unwrap(v)),
            (ParamType::Text, V::Text(_) | V::Secret(_))
                | (ParamType::Number, V::Number(_))
                | (ParamType::Bool, V::Bool(_))
                | (ParamType::List, V::List(_))
                | (ParamType::Map, V::Map(_))
        )
    }
}

/// Argumento de una llamada a `task` (Batch 2): valor + nombre opcional. `name = None`
/// → posicional; `name = Some(n)` → nombrado (`f(timeout = 5)`).
#[derive(Clone, Debug, PartialEq)]
pub struct Arg {
    pub name: Option<String>,
    pub value: Node,
}

/// Una pregunta del bloque `judge`: `id: whether "…"`, `id: choose "…" between {…} [or nothing]`
/// o `id: rate "…" across […]`. `criteria` es la expresión de opciones/niveles (lista o map);
/// `escape` es el `or nothing` de `choose`.
#[derive(Clone, Debug, PartialEq)]
pub struct JudgeQuestionNode {
    pub id: String,
    pub kind: crate::judge::JudgeKind,
    pub instruction: Box<Node>,
    pub criteria: Option<Box<Node>>,
    pub escape: bool,
    pub loc: SourceLocation,
}

/// Operador interno de un hueco `{x}` de un template con backticks (v0.6.29): pega el texto
/// de cualquier valor (lista, mapa, nothing incluidos), como el f-string de Python. `+` sigue
/// siendo estricto; este operador no tiene sintaxis propia, sólo lo produce el desugar.
pub const INTERP_CONCAT: &str = "+`";

/// Operador binario. Antes era un `String` que el intérprete comparaba texto por texto en cada
/// evaluación (specs/compute-rendimiento.md F1.9). `as_str()` da exactamente el texto de siempre,
/// que es lo que ven los mensajes de error, `codeintel` y `deprecated`, y se compara con un
/// `&str` como antes (`op == "+"`). `Debug` imprime ese mismo texto entre comillas.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    FloorDiv,
    Mod,
    Pow,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    And,
    Or,
    In,
    NotIn,
    /// El hueco de un template con backticks (`INTERP_CONCAT`).
    InterpConcat,
}

impl BinOp {
    #[inline(always)]
    pub fn as_str(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::FloorDiv => "//",
            BinOp::Mod => "%",
            BinOp::Pow => "**",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::Lt => "<",
            BinOp::Gt => ">",
            BinOp::Le => "<=",
            BinOp::Ge => ">=",
            BinOp::And => "and",
            BinOp::Or => "or",
            BinOp::In => "in",
            BinOp::NotIn => "not in",
            BinOp::InterpConcat => INTERP_CONCAT,
        }
    }
}

impl std::fmt::Debug for BinOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

impl std::fmt::Display for BinOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<str> for BinOp {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for BinOp {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// Operador unario (`-` y `not`); ver `BinOp`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    Neg,
    Not,
}

impl UnOp {
    pub fn as_str(self) -> &'static str {
        match self {
            UnOp::Neg => "-",
            UnOp::Not => "not",
        }
    }
}

impl std::fmt::Debug for UnOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

impl std::fmt::Display for UnOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<str> for UnOp {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for UnOp {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum NodeKind {
    // -- Literales --
    NumberLiteral {
        value: Number,
    },
    TextLiteral {
        value: String,
    },
    BoolLiteral {
        value: bool,
    },
    NothingLiteral,
    ListLiteral {
        elements: Vec<Node>,
    },
    MapLiteral {
        pairs: Vec<(Node, Node)>,
    },

    // -- Identificadores y acceso --
    Identifier {
        name: String,
    },
    /// `name of person` o `person.name`
    PropertyAccess {
        property_name: String,
        object: Box<Node>,
        /// True si el nodo nació de la forma `a of b` (batch DX, decisión #7): NO
        /// cambia la semántica (ambas formas evalúan idéntico); sólo habilita el hint
        /// de precedencia cuando `b` es un `.`-access que falla con "Map has no key"
        /// (`user of request.role` lee como `user of (request.role)`).
        via_of: bool,
    },
    /// `list[0]` o `map["key"]`
    IndexAccess {
        object: Box<Node>,
        index: Box<Node>,
    },

    // -- Operadores --
    BinaryOp {
        left: Box<Node>,
        operator: BinOp,
        right: Box<Node>,
    },
    /// `a < b <= c` (v0.6.29): cada operando se evalúa una vez y se corta en el primer
    /// par falso, como Python. `operators.len() == operands.len() - 1`, ≥ 2.
    CompareChain {
        operands: Vec<Node>,
        operators: Vec<BinOp>,
    },
    UnaryOp {
        operator: UnOp,
        operand: Box<Node>,
    },
    PipeExpression {
        value: Box<Node>,
        transforms: Vec<Node>,
    },

    // -- Bindings y mutación --
    LetBinding {
        name: Arc<str>,
        value: Box<Node>,
        type_annotation: Option<String>,
    },
    SetMutation {
        target: Box<Node>,
        value: Box<Node>,
    },

    // -- Control de flujo --
    WhenStatement {
        condition: Box<Node>,
        body: Vec<Node>,
        otherwise: Option<Vec<Node>>,
        /// Encadenado `otherwise when ...` (es un WhenStatement).
        otherwise_when: Option<Box<Node>>,
    },
    EachStatement {
        variable: Arc<str>,
        collection: Box<Node>,
        body: Vec<Node>,
    },
    WhileStatement {
        condition: Box<Node>,
        body: Vec<Node>,
    },
    MatchStatement {
        value: Box<Node>,
        arms: Vec<Node>, // cada uno es un MatchArm
        /// Bloque `otherwise` por defecto (corre si ningún arm `is` matcheó).
        otherwise: Option<Vec<Node>>,
    },
    MatchArm {
        pattern: Box<Node>,
        /// Guard opcional `when <cond>`; se evalúa con los binders del patrón en scope.
        guard: Option<Box<Node>>,
        body: Vec<Node>,
    },
    // -- Patrones (sólo válidos en posición de patrón, dentro de un `match`) --
    /// `_` — wildcard: matchea cualquier valor, no liga.
    WildcardPattern,
    /// `[a, b]` / `[h, ...rest]` / `[...init, last]` / `[a, ...mid, z]` / `[]`.
    ListPattern {
        /// Sub-patrones antes del spread (o todos, si no hay spread).
        prefix: Vec<Node>,
        /// `Some(Some(name))` = `...name`; `Some(None)` = `...` anónimo; `None` = sin spread.
        rest: Option<Option<String>>,
        /// Sub-patrones después del spread.
        suffix: Vec<Node>,
    },
    /// `{name, age}` (subset, bindea las claves) / `{status: 200, body}` (clave con subpatrón).
    MapPattern {
        /// (clave, subpatrón?). `None` = bindea la clave a una var del mismo nombre.
        fields: Vec<(String, Option<Node>)>,
    },
    StopStatement {
        value: Option<Box<Node>>,
    },

    // -- Definición de task (función) --
    TaskDefinition {
        name: String,
        parameters: Vec<Param>,
        /// Compartido (R2.5 de specs/modelo-memoria-regiones.md): la task que define y cada copia
        /// de ella (otro worker, otro item de `parallel_map`, un agente) usan ESTE cuerpo, sin
        /// copiarlo. El código es inmutable.
        body: Arc<[Node]>,
        return_type: Option<String>,
        capabilities: Vec<String>,
        /// El cuerpo que corre si `body` tiene `require` (ver `RunBody`).
        run_body: RunBody,
    },
    TaskCall {
        name: Box<Node>, // Identifier o PropertyAccess
        arguments: Vec<Arg>,
    },
    /// Función anónima de una sola expresión: `(params) => expr`.
    /// Evalúa a un valor función (tipo "task") que captura el entorno actual.
    LambdaExpression {
        parameters: Vec<Arc<str>>,
        /// El cuerpo listo para correr como task: `[give <expresión>]`, armado una vez por el
        /// parser y compartido por cada lambda que se crea (R2.5). La expresión: `lambda_expr`.
        body: Arc<[Node]>,
    },
    GiveStatement {
        value: Option<Box<Node>>,
    },

    // -- Módulos locales (import / export) --
    /// `use "./orders.syn" as orders` — importa un módulo local como un map de
    /// sus exports (sin tipo de runtime nuevo: property-access + call ya operan).
    UseImport {
        path: String,
        alias: String,
    },
    /// `export task f(...)` / `export type T` / `export let x be ...` — corre la
    /// definición y marca su nombre como parte de la superficie pública del módulo.
    ExportDeclaration {
        declaration: Box<Node>,
    },

    // -- Definición de tipo --
    TypeDefinition {
        name: String,
        fields: Vec<(String, String)>, // (nombre, tipo)
    },
    /// `enum Order { pending, paid(amount), shipped(date, carrier) }` — tipo suma.
    /// Cada variante es (nombre, [campos de payload]); sin tipos en los campos.
    /// El valor es un map etiquetado y el tipo un map namespace (sin tipo nuevo).
    EnumDefinition {
        name: String,
        variants: Vec<(String, Vec<String>)>, // (nombre_variante, [campo, ...])
    },

    // -- Sistema de agentes --
    AgentDefinition {
        name: String,
        initial_state: Option<String>,
        capabilities: Vec<Node>,
        /// Compartido (R2.5): cada agente lanzado corre este cuerpo, sin copiarlo.
        body: Arc<[Node]>,
    },
    SpawnStatement {
        agent_name: String,
        arguments: Vec<(String, Node)>, // preserva orden de inserción
    },
    ShareStatement {
        value: Box<Node>,
        key: Box<Node>,
    },
    ObserveStatement {
        key: Box<Node>,
        variable: String,
    },
    SignalStatement {
        /// Nombre del canal — EXPRESIÓN (Batch 6): un literal `"x"` o algo dinámico como
        /// `"cancel:" + text(id)`. Se evalúa a texto en runtime.
        name: Box<Node>,
        data: Option<Box<Node>>,
    },
    WaitForStatement {
        /// Nombre del canal — EXPRESIÓN (Batch 6), igual que `SignalStatement.name`.
        signal_name: Box<Node>,
        variable: Option<String>,
        timeout: Option<Box<Node>>,
    },
    StateTransition {
        new_state: String,
    },

    // -- Capacidades y seguridad --
    RequireStatement {
        capability: String,
        scope: Option<Box<Node>>,
        /// v0.6.46 (E1): `require secret("K") for net("h1"), net("h2")` — las expresiones de los
        /// hosts a los que el secret puede ir. En una caja (8 bytes) para no pasar el tope de
        /// `NodeKind`.
        bound_to: Option<Box<Vec<Node>>>,
    },
    SandboxBlock {
        body: Vec<Node>,
        /// `sandbox under <caps>`: la expresión del techo delegado del bloque (un map de
        /// capabilities, o el map que devolvió `captoken_verify`). `None` = el `sandbox`
        /// clásico, que deniega todo.
        under: Option<Box<Node>>,
    },
    InvariantDeclaration {
        condition: Box<Node>,
        description: Option<String>,
    },
    IntentDeclaration {
        description: String,
    },

    // -- Interacción humana --
    ApproveStatement {
        message: Box<Node>,
        context: Option<Box<Node>>,
        /// `within <n><s|m|h|d>` opcional: espera máxima (en segundos) por la
        /// respuesta humana antes de denegar fail-closed. `None` = sin `within`
        /// (decide el knob/default del host).
        timeout: Option<f64>,
        /// v0.6.53 (G3): `then <task>`: el gate no bloquea; devuelve el id de la pendiente y la
        /// respuesta (o el vencimiento) llama `task(decisión, mensaje, id)`.
        then: Option<String>,
    },
    ShowStatement {
        value: Box<Node>,
        label: Option<String>,
    },
    ConfirmStatement {
        message: Box<Node>,
        /// `within` opcional (ver `ApproveStatement::timeout`).
        timeout: Option<f64>,
        /// `then <task>` opcional (ver `ApproveStatement::then`).
        then: Option<String>,
    },
    AskExpression {
        prompt: Box<Node>,
        options: Option<Box<Node>>,
        /// `within` opcional (ver `ApproveStatement::timeout`).
        timeout: Option<f64>,
        /// `then <task>` opcional (ver `ApproveStatement::then`).
        then: Option<String>,
    },

    // -- LLM / Razonamiento --
    ReasonExpression {
        subject: Option<Box<Node>>,
        context: Vec<(String, Node)>,
        body: Vec<Node>,
    },
    DecideExpression {
        options: Option<Box<Node>>,
        given: Option<Box<Node>>,
        criteria: Option<String>,
    },
    /// `judge <state>` + bloque de preguntas (System One): un `state`, N juicios calibrados,
    /// una llamada. Devuelve un map id → respuesta.
    JudgeExpression {
        state: Box<Node>,
        questions: Vec<JudgeQuestionNode>,
    },
    AnalyzeExpression {
        data: Box<Node>,
        objective: String,
    },
    GenerateExpression {
        target: String,
        given: Option<Box<Node>>,
        parameters: Vec<(String, Node)>,
    },

    // -- Observabilidad --
    TraceBlock {
        name: String,
        body: Vec<Node>,
    },
    LogStatement {
        message: Box<Node>,
        level: String,
    },
    MeasureBlock {
        name: String,
        body: Vec<Node>,
    },
    CheckpointStatement {
        name: Box<Node>,
    },

    // -- Test framework (Batch 3) --
    /// `test "<nombre>"` … — bloque de test. No-op en `synsema run` (G2); sólo corre
    /// bajo `synsema test` (ver `Interpreter::run_test_blocks`).
    TestBlock {
        name: String,
        body: Vec<Node>,
    },

    // -- Manejo de errores --
    TryRecover {
        try_body: Vec<Node>,
        error_variable: String,
        recover_body: Vec<Node>,
    },

    // -- Servidor HTTP --
    RouteDefinition {
        method: String,
        path: String,
        param_names: Vec<String>,
        requires_auth: bool,
        streaming: bool,
        /// Ruta `socket` (WebSocket entrante): el cuerpo corre con el binding `socket`
        /// (handle de la conexión, misma familia `ws_*` que un `ws_connect`).
        socket: bool,
        rate_limit: Option<Box<Node>>, // RateLimitClause
        /// `timeout <segundos>` | `timeout none` dentro de la route (override).
        timeout: Option<Box<Node>>, // TimeoutClause
        /// v0.6.20 — `private` dentro de la route (o del grupo `routes` que la contiene): la
        /// ruta se sirve pero NO se publica en `/llms.txt`, `/openapi.json`, `/sitemap.xml` ni
        /// `/docs`. Misma palabra que el `private` del serve block, menor alcance.
        private: bool,
        /// Compartido (R2.5): la task de la ruta en cada worker usa este cuerpo, sin copiarlo.
        body: Arc<[Node]>,
    },
    StreamBlock {
        body: Vec<Node>,
    },
    /// `socket` + bloque: cuerpo de una ruta WebSocket entrante.
    SocketBlock {
        body: Vec<Node>,
    },
    /// `timeout <expr>` | `timeout none` — techo de vida de un handler (serve block =
    /// default de todas las rutas; dentro de una route = override). `secs: None` = sin
    /// límite explícito (`none`).
    TimeoutClause {
        secs: Option<Box<Node>>,
    },
    /// v0.6.20 — `private` solo en la línea, dentro de una route o de un grupo `routes`.
    PrivateClause,
    /// Lote 2 — reverse proxy: `proxy to <url>` dentro de una route → forwardea.
    ProxyStatement {
        target: Box<Node>,
    },
    SendStatement {
        value: Box<Node>,
        event_name: Option<String>,
    },
    RateLimitClause {
        count: Option<Box<Node>>,
        window: String,
        unlimited: bool,
    },
    /// Grupo de rutas exportable desde un módulo: `export routes <name>` + bloque de
    /// `route ...`. Se ejecuta a un MAP plano ({_routes_meta, _route_handler_i}) cuyo
    /// handler-task cierra sobre el env del módulo — viaja por la misma maquinaria de
    /// snapshot/rebuild que cualquier map de módulo (DE-027/032/033).
    RoutesDeclaration {
        name: String,
        routes: Vec<Node>, // RouteDefinition
    },
    /// `mount <expr> [at "/prefix"]` dentro de `serve`: monta un grupo `export routes`
    /// de un módulo en la tabla de rutas (opcionalmente bajo un prefijo).
    MountClause {
        source: Box<Node>,
        prefix: Option<Box<Node>>,
    },
    StaticMount {
        directory: Box<Node>,
        prefix: Option<Box<Node>>,
        /// `cache <expr>` — política Cache-Control de los assets del mount
        /// ("1h", "7d", "immutable", "no-store", segundos crudos).
        cache: Option<Box<Node>>,
        /// `fallback <expr>` — archivo servido (200) cuando el path no existe en el
        /// mount (SPA history-fallback, estilo try_files).
        fallback: Option<Box<Node>>,
    },
    DescribeClause {
        about: Option<Box<Node>>,
        api: Option<Box<Node>>,
        /// `version: "1.2.0"` → `info.version` de `/openapi.json` (tanda discovery).
        version: Option<Box<Node>>,
    },
    ServeBlock {
        port: Box<Node>,
        auth_handler: Option<Box<Node>>,
        /// `errors with <task>` — task(status, message, request) que da forma al BODY
        /// de los errores del runtime (401/404/405/500); nothing → JSON por defecto.
        error_handler: Option<Box<Node>>,
        max_body: Option<Box<Node>>,
        max_streams: Option<Box<Node>>,
        rate_limit: Option<Box<Node>>,
        /// `timeout <segundos>` | `timeout none`: default de timeout de las rutas.
        timeout: Option<Box<Node>>, // TimeoutClause
        static_mounts: Vec<Node>, // StaticMount
        cors: Option<Box<Node>>,
        describe: Option<Box<Node>>, // DescribeClause
        private: bool,
        /// `docs off`: apaga la página `/docs` sin esconder `/openapi.json` (discovery).
        docs_off: bool,
        /// v0.6.46 (C5) `discovery off`: el serve no genera ninguna URL de discovery (`/llms.txt`,
        /// `/openapi.json`, `/sitemap.xml`, `/robots.txt`, `/docs`, las Agent Cards,
        /// `/.well-known/synsema-auth`); las atiende el programa como a cualquier otra (un edge
        /// que es sólo `proxy to`). `/.well-known/attestation` no es discovery: no cambia.
        discovery_off: bool,
        routes: Vec<Node>, // RouteDefinition
        // A2 stack web: `tls cert <expr> key <expr>` + `redirect https`.
        tls_cert: Option<Box<Node>>,
        tls_key: Option<Box<Node>>,
        redirect_https: bool,
        // A2 batch 2 — ACME/auto-HTTPS: `tls auto [<email>]` + `domain <expr>`; v0.6.42 suma
        // `domain ask <task>` y `tls dns <task>`. En un `Box` aparte: ver `ServeAcme`.
        acme: Option<Box<ServeAcme>>,
        /// v0.6.42 — `trust proxy <expr>`: IPs o CIDRs (texto o lista) de los proxys de confianza
        /// delante del servidor. Sólo de ellos se aceptan `X-Forwarded-*`; default: de nadie.
        trust_proxy: Option<Box<Node>>,
        /// `bind <expr>` — dirección en la que escucha el listener (tanda escritorio): el
        /// programa declara su exposición (`bind "127.0.0.1"` = sólo local). Precedencia:
        /// `--bind` > esta cláusula > `0.0.0.0`.
        bind: Option<Box<Node>>,
        // Lote 1 — vhost: bloques `host "..."` con su propia tabla (route/static/auth/tls).
        hosts: Vec<Node>, // HostBlock
        /// `mount <expr> [at "/prefix"]` — grupos `export routes` montados en la tabla.
        mounts: Vec<Node>, // MountClause
    },
    /// vhost: `host "dominio"` (o `*.dominio`) con su propia tabla dentro de `serve`.
    HostBlock {
        pattern: Box<Node>,
        auth_handler: Option<Box<Node>>,
        static_mounts: Vec<Node>, // StaticMount
        routes: Vec<Node>,        // RouteDefinition
        tls_cert: Option<Box<Node>>,
        tls_key: Option<Box<Node>>,
    },
    ExpectStatement {
        target: String,
        shape: Vec<(String, String)>, // (campo, tipo)
    },
}

/// Un cuerpo de task, lambda, agente o ruta listo para compartir (R2.5): se arma UNA vez, al
/// parsear, y después se comparte sin copiarse (antes se copiaba en cada definición, en cada worker
/// y en cada item de `parallel_map`). Las listas de adentro ya vienen sin capacidad de sobra (el
/// parser las ajusta al armarlas: `parse_block`, `tight`), así que acá no se copia nada: compactar
/// copiando el árbol entero duplicaba lo que se reserva al parsear y subía el pico del proceso.
pub fn seal_body(body: Vec<Node>) -> Arc<[Node]> {
    body.into()
}

/// v0.6.50 (ronda 5, M1): el cuerpo de una task con `require` sin los `require`, armado una sola
/// vez por definición. Antes se copiaba en cada ejecución de la definición: una task local con
/// `require` definida en cada llamada copiaba su cuerpo entero cada vez. Quien muta `body` en el
/// lugar (los walkers de `ast_api`) llama a `reset`. No cuenta para `==` ni para `Debug`.
#[derive(Clone, Default)]
pub struct RunBody(std::sync::OnceLock<Arc<[Node]>>);

impl RunBody {
    pub fn get(&self, body: &[Node]) -> Arc<[Node]> {
        self.0
            .get_or_init(|| {
                body.iter().filter(|s| !matches!(s.kind, NodeKind::RequireStatement { .. })).cloned().collect::<Vec<_>>().into()
            })
            .clone()
    }

    pub fn reset(&mut self) {
        self.0.take();
    }
}

impl PartialEq for RunBody {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl std::fmt::Debug for RunBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunBody")
    }
}

/// La expresión de una lambda: su cuerpo es `[give <expresión>]` (ver `NodeKind::LambdaExpression`).
pub fn lambda_expr(body: &[Node]) -> &Node {
    match body.first().map(|n| &n.kind) {
        Some(NodeKind::GiveStatement { value: Some(e) }) => e,
        _ => unreachable!("el cuerpo de una lambda es [give <expresión>]"),
    }
}
