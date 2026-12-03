# Synsema HTTP Server — `serve`

A native HTTP server with **zero dependencies**. Define routes in Synsema and the
runtime enforces a consistent response contract, pagination, auth and input
validation for you. It runs on an async Rust stack (`tokio`/`hyper`/`rustls`) as a
single static binary.

> Start a server with **`synsema serve program.syn`**, not `synsema run`. `run`
> executes a program once and a `serve on` block errors with *"serve is only
> available through the Synsema engine runtime"*. `serve` wires up that runtime
> (HTTP, crons, agents) and keeps the process alive.

> **This file is long (~1100 lines) — jump to the `## ` section you need instead of reading it all:**
> Capability · Basic shape · Mounted routes (`mount`) · The request (incl. `form of request`) ·
> Shared mutable state (`state_*`) · Response contract · Custom error pages (`errors with`) ·
> Serving web pages (HTML, static files with cache/fallback, CORS) ·
> Web for agents (SSR, negotiation & discoverability) ·
> Pagination · Streaming responses (SSE) · Rate limiting · Auth (incoming) · Agent identity ·
> Input validation · Request body limits · Performance and memory of a server · Isolation · Full example ·
> Production web stack (TLS / auto-HTTPS / vhosts / reverse proxy / HTTP-2) · Template composition

## Capability

Serving on a port requires the `serve` capability, scoped to that exact port:

```synsema
require serve(8080)
```

Without it, `serve on 8080` fails with a clear error:
`serve on 8080 is not permitted: missing capability serve(8080). Add `require serve(8080)``.
The scope is the port — `require serve(8080)` does **not** allow `serve on 9090`.

### Choosing a port

- **Public HTTPS → `443`** (with `tls auto`). This is the standard HTTPS port; clients
  reach `https://your-domain` with no `:port` suffix.
- **Public HTTP → `80`** — used only to serve the ACME challenge and **301-redirect to
  HTTPS**. Don't serve real traffic in clear text on `:80`.
- On Linux, ports **< 1024** (80/443) need privileges: run via a service manager, or grant
  the binary `setcap 'cap_net_bind_service=+ep'`.
- **Do not expose a public server on a common dev port** (`8080`, `3000`, `5000`, `8000`).
  Scanners sweep those first. They're fine for local/dev; for anything internet-facing use
  `443`. If you genuinely need a non-standard port (an internal service behind a firewall),
  it works — just open that exact port in the firewall and `require serve(<that port>)`;
  clients must include `:port` in the URL.

## Basic shape

```synsema
require serve(8080)

serve on 8080
    auth with check_token            -- optional
    route "GET /products"
        give all_products()
    route "POST /products" requires auth
        expect body {name: text, price: number}
        let b be json of request
        give created(b)
```

- `serve on PORT` opens a server block. It starts a background, threaded server
  and returns immediately. The CLI keeps the process alive while servers run.
- `route "METHOD /path"` defines a handler. The body is ordinary Synsema.
- Named path params use `:name` → `route "GET /products/:id"`.
- A trailing **catch-all** `*name` captures the rest of the path (variable depth)
  → `route "GET /files/*path"` matches `/files/a/b/c` with `params.path == "a/b/c"`.
  It must be the last segment and needs at least one segment to capture.

### Route precedence (by specificity, not order)

When several routes could match the same path, the **most specific** wins —
regardless of declaration order, so a `:param` or catch-all can never accidentally
swallow a more specific route:

```
exact segment  >  :param  >  *catchall
```

`route "GET /files/special"` beats `route "GET /files/:id"` beats
`route "GET /files/*path"` for `/files/special`, even if the catch-all is declared
first.

### Soft keywords

`serve`, `on`, `route`, `auth`, `errors`, `requires`, `expect`, `max_body`,
`max_streams`, `stream`, `send`, `rate_limit`, `per`, `static`, `from`, `cache`,
`fallback`, `cors`, `describe`, `private`, `docs`, `mount` and `at` are **soft keywords**:
they are special *only* at the start of their construction (`serve on N`,
`route "..."`, `requires auth`, `errors with <task>`, `expect body {...}`,
`max_body "10mb"`, `max_streams N`, a `stream` block, `send` inside one,
`rate_limit N per window`, `static "./dir" [cache "1h"] [fallback "index.html"]`,
`cors "*"`, a `describe` block (`about:` / `api:` / `version:`), `private`, `docs off`,
`mount <expr> [at "/p"]`). Everywhere
else they are ordinary names — `let route be "/x"`, `let static be 1`,
`let cache be 1` and `task auth(x)` are valid. The parser decides with fixed
lookahead, never heuristics.

### Mounted routes — `mount` (routes that live in a module)

A module can export a **routes group** and the serve block mounts it — the way to
split a big serve into files:

```
-- shop.syn (module)
task fmt(n)                       -- PRIVATE helper: mounted bodies can call it
    give "$" + text(n)
export routes tienda
    route "GET /shop"
        give html("<h1>" + fmt(99) + "</h1>")
    route "POST /shop/buy"
        expect body {item: text}
        ...

-- app.syn
use "./shop.syn" as shop
serve on 8080
    mount shop.tienda              -- routes join the table as declared
    mount shop.tienda at "/v2"     -- same group under a prefix
```

- Mounted route bodies are ordinary route bodies: `request`/`query`/`params`,
  `expect`, `give`, helpers of the module (exported or private) by simple name.
- The group's shape is validated when the serve is built (fail-fast), including
  "`requires auth` needs an `auth with` on the serve block". `render("literal.html")`
  calls inside mounted bodies are startup-validated too, like any route.
- Prefix rules: `at "/p"` must start with `/`; `route "GET /"` mounted at `/p`
  answers at `/p`. Precedence/specificity work as for any route.
- Per-route `rate_limit` / `timeout` inside a group work since v0.6.19 (own zone per
  mounted route; a mount prefix is another zone; ≤ v0.6.18 they were refused and the serve
  default applied). `stream` and `socket` routes inside a group work since **v0.6.20** (mounted like
  a direct route, own rate zone; before, `check` and `serve` refused them). A route in a group, or
  the whole group, can be **`private`** (v0.6.20+: the line `private` at the top of the route body
  or of the group) — served, but out of `/llms.txt`, `/openapi.json`, `/sitemap.xml`, `/docs` and
  `synsema openapi`. `mount` at serve level only (not inside `host` blocks).

## The request

Inside a handler you have:

```
request          -- map with .method .path .body .json .form .headers .cookies .user .body_file
json of request  -- parsed JSON body (a map), or nothing
form of request  -- parsed FORM body (a map; see below) — classic <form> posts
body of request  -- raw body text (in-memory bodies; "" when spilled to disk)
headers of request
cookies of request -- incoming cookies as a map (RFC 6265, undecoded; no header → empty map)
user of request  -- set after auth (see below)
ip of request    -- the client's real IP (the TCP peer; behind a `trust proxy`, the client it reports)
body_file of request  -- temp file path when a large body spilled to disk, else nothing
read_body()      -- read the full body TEXT (lossy for non-UTF-8)
read_body_bytes() -- read the full body as `bytes` (byte-exact, for binary uploads)
query            -- query string as a map: /x?page=2 → query.page == "2"
params           -- path params as a map: /products/:id → params.id
```

All `query` and `params` values are text. Use `read_body()` to get the whole
body regardless of where it lives (memory or disk) — see "Request body limits".

### `form of request` — classic HTML forms (no fetch/JSON needed)

Parsed from the body according to `Content-Type`; no form body → **empty map**
(always navigable, like `cookies`):

- `application/x-www-form-urlencoded` (a plain `<form method="post">`) →
  `{field: text}`, percent-decoded, `+` → space, last value wins.
- `multipart/form-data` (`<form enctype="multipart/form-data">`) → text fields as
  text; **file uploads** as `{filename, content_type, data}` where `data` is the
  exact `bytes`. Large bodies spilled to disk are read from the temp file.

```
route "POST /signup"
    let f be form of request
    when not contains(keys(f), "email")
        give fail(422, "missing email")
    give {"ok": true, "email": f.email}

route "POST /upload"
    let file be archivo of (form of request)
    write_file_bytes("uploads/" + (filename of file), data of file)   -- require file(...)
    give created({"bytes": length(data of file)})
```

⚠️ A missing map key errors (`Map has no key 'email'`) — check membership with
`contains(keys(f), "campo")` before accessing optional fields.

## What a route sees of the program (v0.6.50+)

Everything defined at the top level **before** the `serve` block: tasks, values, `type`s and
`enum`s (`Point(1)`, `Shape.circle(2)`), a builtin bound to another name (`let up be upper`), the
modules and their exports (`m.Point2(3)`, `m.Status.paid("x")`, a map of callbacks a module built,
`m.M["price"](3)`), and the trusted tools loaded with `--trusted` (modules.md § Trusted modules —
under `serve` since v0.6.50). A lambda or local task passed to `parallel_map` in a route carries its
locals (concurrency.md). Up to v0.6.49: `Undefined variable: 'Point'`, `Cannot call value of type
text` for a variant with a payload or a module's constructor, `Undefined variable` for a global
alias of a builtin.

## Shared mutable state across requests (`state_*`)

⚠️ A `set globalVar to ...` inside a route handler does NOT persist to the next request —
each request runs on a per-request snapshot of the globals (this keeps requests isolated and
fast). For state shared **across requests/handlers**, use the `state_*` builtins (an in-memory
store with the life of the server). The same goes for a seeded generator: one built at the top
level would restart the same sequence in every request, so using it in a handler is an error
(`the generator rng(1) was created at the top level; here it would restart the same sequence in every request/worker …`); build it per request
(`rng(int(params.seed))`) or use `random()` + `require random` — [builtins.md](builtins.md) §
Seeded randomness.

Engine **v0.6.39+** enforces this for every kind of write — a path (`set rows[0].name to …`), an
in-place `append`, a scalar, from a task the handler calls, and a module's own variables: each
request starts from the values the program set up. Up to v0.6.38 such a write could stay in the
worker that served the request (the same `GET` answered differently depending on the worker) —
never rely on it; what must outlive a request goes in `state_*`, a database or the memory.
```
route "POST /visit"
    state_incr("visits")            -- shared counter across all requests
    give "ok"
route "GET /count"
    give state_get("visits", 0)     -- default 0 if unset
```
- `state_set(key, value)` / `state_get(key, default?)` / `state_incr(key, delta?)` / `state_delete(key)` / `state_all()` → a map snapshot of every key (`{"a": 1, "hits": 2}`).
- **Read-modify-write must be atomic (v0.6.45+):** `state_get` + change + `state_set` of a shared map
  LOSES writes under concurrency (13 simultaneous webhooks left 7 entries). Use:
  - `state_merge(key, map)` → merges `map` into the stored map (shallow; a missing key starts from
    `{}`) and returns the result. Merging into a value that is not a map is an error:
    `state_merge: the value of 'n' is number, not a map — use state_set to replace it`.
  - `state_cas(key, expected, new)` → writes `new` only if the current value equals `expected` (a
    missing key is `nothing`; `2.0` equals `2`, as in the language) and returns whether it wrote
    (`true`/`false`). Retry in a loop for a computed update.
  - `state_incr(key, delta?)` is the atomic counter.

```
route "POST /hook/:id"
    state_merge("seen", {params.id: true})           -- every concurrent webhook lands
    give "ok"
route "POST /claim/:who"
    give {"won": state_cas("owner", nothing, params.who)}  -- only the first claimant writes
```
- In-memory (gone on restart). For durable state use SQL ([stdlib.md](stdlib.md)) or the agent
  memory (`remember`/`recall`) **and progress** (`create_progress`/`resume_point`/…) — **both persist
  across serve requests** (shared store), so a plan created in one request advances in the next.
  They require the program to declare its memory: `require memory("<name>")` at the top-level of the
  serve file (without it the whole family fails with `Capability not granted: memory` and no file is
  created). State lives in `<program-dir>/.synsema/state/<name>.db` ([memory.md](memory.md)). LLM ops
  (`reason`/`decide`/`generate`/`llm_step`) also work under serve with the `.env` provider — a modular
  orchestrator with memory, plans and an LLM runs directly from `serve`.

## Response contract (enforced by the runtime, on the BODY you `give`)

| You `give`            | Response body                                                        |
|-----------------------|----------------------------------------------------------------------|
| a **map**             | the object as-is                                                     |
| a **list**            | `{"items": [...], "count": <page>, "total": <real>, "cursor": <next or null>}` |
| a **scalar** (text/number/bool) | the value as JSON, as-is                                    |
| nothing / no `give`   | `null`                                                              |

Helpers set the HTTP status:

```
ok(x)             -- 200, body shaped per the table above
created(x)        -- 201
not_found(text)   -- 404 → {"error": text, "status": 404}
not_found(map)    -- 404 → the map as-is (custom 404 body)
fail(code, msg)   -- {"error": msg, "status": code}
fail(msg)         -- {"error": msg, "status": 400}
fail(code)        -- {"error": "error", "status": code}
```

Errors never crash the server:

```
expect failure         → 400  {"error": "...", "status": 400, "field": "..."}
malformed JSON body    → 400  {"error": "malformed JSON body", "status": 400}
uncaught error / 1/0   → 500  {"error": "...", "status": 500}
unauthorized           → 401
method not allowed     → 405  (with an `Allow` header listing valid methods)
unknown route          → 404
body larger than 1 MB  → 413  {"error": "payload too large", "status": 413}
```

`OPTIONS` returns `204` with an `Allow` header; `HEAD` behaves like `GET` with no
body. A malformed body is only an error when `Content-Type` says JSON; otherwise
`json of request` is `nothing` and `body of request` keeps the raw text.

### Error responses (dev vs `--secure`)

An uncaught error in a handler becomes a `500`. Its full detail is **always
logged** to the server console (observability). What the **client** sees depends
on the mode:

- **Dev (default):** the body includes the detail —
  `{"error": "<type>: <message>", "status": 500}` — so a human or agent can
  self-correct. (`expect`/`400` and other client errors always keep their detail.)
- **Production (`--secure`):** the body is generic —
  `{"error": "internal server error", "status": 500}` — no internals leak.

This applies to **all** uncaught 500s, not just templates.

### Custom error pages — `errors with <task>`

By default runtime errors are JSON. For a real website, declare an errors task on
the serve block — it shapes the BODY of `401` / `404` / `405` / `500`:

```
task error_page(status, message, request)
    when status == 401
        give redirect("/login")                 -- a redirect's 3xx IS honored
    let accept be accept of (headers of request)
    when accept == nothing
        set accept to ""
    when contains(accept, "text/html")
        give render("pages/error.html", {"status": status, "message": message})
    give nothing                                -- nothing → default JSON (agents keep JSON)

serve on 8080
    errors with error_page
    ...
```

- The task takes exactly **3 parameters** `(status, message, request)` — arity is
  validated when the serve is built.
- `request` is the **same map a route sees**: `path of request`, `query of request` (a map — the
  query string is *not* inside `path`), `method`, `headers`, `cookies`, `ip`. Verified v0.6.19: a
  404 for `/nope?next=/app/x` gives `path` = `"/nope"` and `query` = `{"next": "/app/x"}`, so the
  "401 → login and come back" redirect can carry its parameters instead of losing them.
- **The error status is preserved** — a 404 page is served WITH status 404 (no
  soft-404s). The single exception: returning `redirect(...)` keeps its 3xx +
  `Location` (the "401 → login" pattern).
- Return `html(...)`, `render(...)`, a map, or `content(...)` (negotiated by
  `Accept` — the same error page serves HTML to browsers and Markdown to agents).
  `with_header`/`set_cookie` wrappers work.
- `nothing` → the default JSON body. If the errors task itself errors, the default
  JSON responds and the failure is logged — a bug here can never take down the
  error path.
- On a 500 under `--secure`, the task receives the already-redacted message
  ("internal server error") so a custom page can't re-leak internals; the full
  detail still goes to the server log.
- The 405's `Allow` header and the 429/`expect`-400 bodies are untouched (429 and
  validation 400s stay JSON by design).

### Request logging (the terminal is quiet by default)

`serve` does **not** write an access log — add a `log` in your handlers to see requests live:
`log "GET " + (path of request)` shows as `[serve] [LOG] GET /…` in the server terminal. Both
`log` and `print` reach it with a `[serve]` prefix. See [observability.md](observability.md#logging-under-serve-and-where-it-shows-up).
An agent spawned from a route that fails writes `[serve] Agent error [<id>]: <file>:<line>:<col>: <message>`
there (v0.6.54+; not with `--labels`) — see [agents.md](agents.md).

## Serving web pages (HTML, static files, CORS)

`serve` is not only a JSON API — it can serve a real web app: HTML responses,
static assets (CSS/JS/images), and the CORS headers a browser needs.

### HTML and other content-types — `html()`, `respond()`

`give <value>` always produces JSON (`give "<h1>Hi</h1>"` returns the JSON string
`"<h1>Hi</h1>"`, **not** a page). To return non-JSON, use these helpers:

```
route "GET /"
    give html("<h1>Hello</h1>")           -- 200, text/html; charset=utf-8, raw body

route "GET /report.csv"
    give respond("a,b,c\n1,2,3", "text/csv")   -- any content-type

route "GET /legacy"
    give respond("<x/>", "application/xml", 404)   -- content-type + status

route "GET /old-path"
    give redirect("https://example.com/new-path")   -- 301 + Location, no body
```

- `html(content)` → status `200`, `Content-Type: text/html; charset=utf-8`, body
  written **verbatim** (no `json.dumps`, no quotes).
- `respond(content, content_type, status?)` → arbitrary content-type, optional
  status (default `200`).
- `binary(bytes, content_type?, status?)` → a **binary** response (default
  `application/octet-stream`, `200`); the body is written byte-exact, not compressed. Also
  `give bytes(...)` directly → an octet-stream. Use for images/files/downloads. See
  [builtins.md](builtins.md) (bytes).
- `redirect(url, status?)` → a `3xx` response with a `Location: <url>` header and no
  body. Default status `301` (permanent); pass `302` for a temporary redirect. The URL
  is rejected (500) if it contains CR/LF — this prevents header injection. Use it for
  canonical redirects (see `www → apex` under TLS below) or moved resources.
- `give <map>` / `give <list>` are unchanged — still JSON. For text plain use
  `respond(x, "text/plain")` (the `text(...)` builtin is value conversion, not a
  response helper).

### Static files — `static "./dir"` (and mounts)

Declare a directory and any GET/HEAD that doesn't match a declared route is served
from it. You can mount several dirs, each at its own URL prefix:

```
require serve(8090)
require file.read("./public/**")      -- v0.6.45+: each served folder is read, so it is declared
require file.read("./assets/**")
require file.read("./dist/**")
serve on 8090
    static "./public"                 -- root mount: "/" → ./public/index.html
    static "/assets" from "./assets" cache "1h"          -- + Cache-Control policy
    static "/app" from "./dist" fallback "index.html"    -- + SPA history-fallback
    route "POST /api/signup"          -- declared routes ALWAYS win over static
        ...
```

- **`cache "<spec>"`** (optional, per mount) → a `Cache-Control` header on the
  mount's responses (200/206/304): `"immutable"` (→ `public, max-age=31536000,
  immutable`, for fingerprinted assets), `"no-store"`, raw seconds, or `<N>s/m/h/d`
  (`"30s"`, `"5m"`, `"1h"`, `"7d"`). An invalid spec fails at startup, never on a
  request. Without `cache`, no Cache-Control is sent (ETag/304 still apply).
- **`fallback "<file>"`** (optional, per mount) → when a path misses inside the
  mount, that file is served with **200** (nginx `try_files` semantics) — the SPA
  history-fallback. The file must exist at startup (fail-fast).

- A `GET`/`HEAD` with no matching route falls through to the static handler:
  the file is served with a content-type from its extension (`.html`, `.css`,
  `.js`, `.png`, `.svg`, `.json`, … — these common web types are **pinned** so the
  result doesn't depend on the host's mime registry); a missing file → `404` JSON.
- **Directory index.** `/` serves `index.html`; a subfolder serves its
  `index.html` too — `/docs/` (and `/docs`) → `<dir>/docs/index.html`.
- **Multiple mounts.** `static "./dir"` mounts at the root; `static "/p" from
  "./dir"` mounts under `/p`. Longer prefixes are matched first, so `/assets/...`
  is served from the `/assets` mount before the root mount is tried. Declaring two
  mounts at the **same** prefix is an **error** (no silent shadowing).
- **Declared routes always win.** If a path is declared (for any method) it is
  never shadowed by a file — a different method on it gets `405`, not a file.
- **Only `GET`/`HEAD`.** A `POST` to a static path is not served (→ `404`/`405`).
- **Serving a folder is reading it: declare `require file.read("<dir>/**")` (v0.6.45+).**
  The file is chosen by a remote client, so the folder is a read grant like any other.
  Without it the serve refuses to start: `Capability not granted: static "/s" from "public"
  serves the files of that folder — … add `require file.read("public/**")` to the program's
  preamble`. (Up to v0.6.44 the declaration itself was the permission — even
  `static "/" from "/"` served the disk.) A folder that travels inside a `synsema build`
  binary is part of the program and needs nothing — and is served **only** from the bundle.
  Relative paths are resolved against the program's working directory.
- **Path traversal is blocked, per mount.** `../`, encoded `..%2f`, absolute paths
  and symlinks or junctions leading out of the directory are rejected — the real path
  must stay inside that mount's root (and inside the `file.read` grant).
- **Hidden files are never served (v0.6.58+, breaking).** A path with a segment that starts with
  `.` is a 404, from the disk and from a `synsema build` binary: with `static "/" from "."`,
  `/.env`, `/.git/HEAD` and `/%2eenv` answer `404 {"error": "no route for GET /.env", "status": 404}`.
  The one exception is `/.well-known/…` (`/.well-known/security.txt` → 200). On Windows a `:` in
  the path (an alternate data stream, `/public.txt:hidden`) is a 404 too. **To serve a dotfile on
  purpose, give it a `route`** (routes win over static):
  ```synsema
  require serve(8080)
  require file.read("**")
  serve on 8080
      static "/" from "./public"
      route "GET /.webmanifest-extra"
          give respond(read_file(".webmanifest-extra"), "text/plain")
  ```
  In a built binary that file must travel: `synsema build … --include .webmanifest-extra` (a
  `static` mount never bundles hidden files; deploy.md § `build` with a project and packages).
  `static "/" from "."` publishes everything else in the folder, the `.syn` code included — mount a
  folder that holds only what is public.

> **Same-origin tip:** if the landing page is served by `static` from the same
> server as the API, the browser's `fetch` is **same-origin** and needs no CORS.

### Installable app (PWA) — manifest, service worker, native push (engine v0.6.15+)

A Synsema site **installs** on phones and desktops as an app: home-screen icon, full screen,
an offline shell, and push notifications — with nothing but the web the server already
renders. No native client, no store, no framework. `synsema init --pwa` writes the whole
thing; this is what it is made of, so you can add it to any existing `serve`:

```
public/manifest.webmanifest   -- name, icons (192 + 512 png), start_url "/", display "standalone"
public/sw.js                  -- service worker: caches the shell, NEVER /api/ nor failed responses, shows pushes
public/app.js                 -- registers sw.js, install button (beforeinstallprompt), online/offline, push subscribe
public/icon.svg (+ icon-192.png, icon-512.png, apple-touch-icon.png generated from it)
index.html                    -- <link rel="manifest">, theme-color, apple-touch-icon, mobile-web-app-capable
app.syn                       -- static "/" from "./public" + the page + `mount api.api` (v0.6.19+; before: routes inline)
api.syn                       -- v0.6.19+: the API as `export routes api` (/api/ping + push routes with per-route rate_limit) — shared with desk.syn (`init --desktop`)
push_keys.syn                 -- one-off: prints the VAPID pair for .env
```

```
require serve(8080)
require file.read("index.html")            -- render() reads the page from disk
require file.read("./public/**")           -- v0.6.45+: the static folder is read
serve on 8080
    static "/" from "./public" cache "1h"  -- the service worker MUST live at /sw.js (scope "/")
    route "GET /"
        give render("index.html", {"title": "My app"})
```

- **`.webmanifest` is served as `application/manifest+json`** (pinned, whatever the host's registry
  says) — that content-type is what makes the browser accept the manifest.
- **Where it installs:** Android (Chrome/Edge/Samsung) → install prompt or menu, full screen,
  push; iOS/iPadOS (Safari 16.4+) → *Share → Add to Home Screen* (no prompt API), full screen via
  `apple-mobile-web-app-capable` + `apple-touch-icon`, **push only once installed** and after a
  user gesture; desktop Edge/Chrome → "Install" from the menu, own window, Start-menu entry.
  **HTTPS everywhere** except `localhost`/`127.0.0.1` (secure contexts) — iOS needs a *trusted*
  certificate: `synsema serve app.syn --domain app.example.com --tls-auto you@example.com`.
- **Offline honestly:** the scaffold's `sw.js` caches the shell (`/`, `/app.js`, manifest, icon),
  answers `/api/*` with a 503 `{"error": "offline"}` when there is no network, and never caches a
  non-OK response. If your `/` shows the logged-in user's data, take it out of the shell list
  (cache a public "offline" page instead): the cache is per browser, not per user.
- **Push, end to end:** `push_keys.syn` (`push_vapid_keys()` under `require random` +
  `require reveal("vapid_private")`) → paste `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY` /
  `VAPID_SUBJECT` into `.env`. The page reads the public key from `GET /api/push/config`,
  subscribes (`pushManager.subscribe`) and POSTs `PushSubscription.toJSON()` to
  `POST /api/push/subscribe`; the server keeps it (a table in real life — the scaffold keeps
  500 in `state_*`) and delivers with `push_send(sub, payload, {"vapid": …})` — see
  [builtins.md](builtins.md) § Web Push for every option. Declare one `require net(...)` per
  push service you serve: `fcm.googleapis.com` **and** `jmt17.google.com` (Chrome hands out
  either), `*.notify.windows.com`, `updates.push.services.mozilla.com`, `web.push.apple.com`.
  `r["gone"]` (404/410) means the subscription is dead → delete it. A **capability error**
  (`Capability not granted: net("…")`) or an unreachable service is *your* config/network, not a
  dead subscription: the scaffold's `recover` keeps it and logs which `require net` is missing;
  it only drops a subscription whose error names `subscription` (broken keys/endpoint). The scaffold's `POST /api/push/test` is a **demo** button
  with `rate_limit 2 per minute`; in your app that route carries `requires auth` or the send
  lives in a cron/agent, never in a public route.
- **A provider instead (OneSignal, FCM, Pusher Beams…):** `http_post` to its REST API under
  `require net(...)` and `bearer(secret(...))` — zero engine involvement; native push is a choice,
  not a mandate.
- **Existing app → PWA:** run `synsema init --pwa` in the project (it never overwrites: yours is
  kept, the factory copy lands as `<file>.new`), mount `public/` at `/`, copy the `<head>` lines
  of the scaffold's `index.html` into your layout, add the `require net` lines if you want push.
- **What the scaffold decides (v0.6.16+), so you don't relearn it on a phone:** the shell is
  **stale-while-revalidate** (cached copy answers now, the network refreshes it for the next open —
  bump `CACHE` in `sw.js` to force a new shell immediately); a tapped notification **focuses the
  window already open** and tells it via `postMessage({type: "notificationclick", url})`, opening a
  new one only when none exists (persist what must survive an OS kill in `localStorage`/IndexedDB);
  notifications carry `badge: "/badge-96.png"` (the monochrome status-bar icon Android needs) and
  `tag`/`renotify` when the payload has a `tag`; the manifest has `id: "/"` and **separate** `any` /
  `maskable` icons (generated from `icon.svg` / `icon-maskable.svg` / `badge.svg`); the SWR refresh
  runs inside `e.waitUntil` (the browser may kill the worker right after it answered); the
  worker's synthetic offline answer for `/api/*` carries `X-Synsema-Offline: 1`, so `app.js` can
  tell "server unreachable" from a real 503 (a `no-store` probe of `/api/ping`, re-run on
  `visibilitychange` and after a failed API call — `navigator.onLine` alone never sees a down
  server); `app.js` waits for the *activated* worker with a 10 s cap and survives a `redundant`
  one (a newer `sw.js` replaced it), reuses an existing subscription, retries the first
  `subscribe` with backoff (the first one after "Allow" fails on Android) and prints
  `name: message` on errors.
- **Test on a real phone:** HTTPS is mandatory off the machine — a tunnel (`cloudflared tunnel --url
  http://localhost:8080`, `ngrok http 8080`), `adb reverse tcp:8080 tcp:8080` + `http://localhost:8080`
  on Android, or a VPS with `--domain … --tls-auto` (iOS: trusted cert only). Playwright runs: close
  the browser in a `finally` and stop the serve child (orphans: `chrome.exe` with `ms-playwright`).
- **Stores:** Play = Trusted Web Activity (PWABuilder/Bubblewrap) + `public/.well-known/assetlinks.json`
  (served as JSON by the static mount); Microsoft Store takes the PWA directly; App Store needs a
  native wrapper and **Web Push does not work in WKWebView**.
- **One binary (v0.6.16+):** `synsema build app.syn -o app --serve --bind 0.0.0.0 --port 8080` —
  the serve block's static mounts and the templates travel inside; a bundled static mount is served
  only from the bundle (v0.6.45+: no fallback to the disk) and needs no `file.read`. See
  [deploy.md](deploy.md) § `synsema build`.

### Desktop app — `bind "127.0.0.1"` + `shutdown()` (engine v0.6.18+)

- **`bind <expr>`** — a clause of the serve block: `bind "127.0.0.1"` (an IP or a host name,
  evaluated at start). `synsema serve --bind` overrides it; no clause and no flag = `0.0.0.0`
  (unchanged). Inside a `host` block: error (`bind belongs to the serve block`). `synsema build
  --serve` bakes the literal — no `--bind` needed; neither → exit 2.
- **`shutdown(reason?)`** — the ordered drain (same as Ctrl-C: listener closed, `503` on open
  keep-alives, cron/agents stopped, grace `SYNSEMA_SHUTDOWN_GRACE`, `[serve] stopped`, exit 0) asked
  from a route, a `socket` block, a cron job or an agent. Log: `[serve] shutdown requested by the
  program: <reason>`. Idempotent. Error under `run` and before anything listens; a `secret` reason is
  refused; **no capability**.
- **`exit(code)` before `serve on` (v0.6.45+)** ends the process with that code and no error, so the
  lines before the serve block can decide not to serve (a single-instance desktop app asks the
  running one to show its window and leaves — the recipe is in [deploy.md](deploy.md) § Desktop app).
  Once the server listens, `exit` is still an error (it would cut requests in flight): use
  `shutdown(reason)`.
- **The recipe** (verified live on Windows, `synsema serve` and the built `.exe` alike): open the
  browser in app mode with `run()` under `exec` (`platform()["os"]` picks `cmd` / `open` /
  `xdg-open`; each attempt in `try … recover`, first success wins), count windows in a `socket`
  route (`state_incr("windows")` on connect, `state_incr("windows", -1)` + `state_set("last_close",
  now())` on `{type: "close"}`), `cron_every(2, maybe_quit)` calls `shutdown("window closed")` when
  there is no window and `last_close` is older than 3 s — AND `shutdown("no window opened in 30 s")`
  when `windows == 0`, `last_close` is still `nothing` and `now() - started > 30` (`let started be
  now()` at the top): without that second branch a `--no-console` process whose browser never
  opened stays invisible forever. The top level continues after the serve block, so
  `open_window()` goes right after it. `synsema init --desktop` (v0.6.19+) writes exactly this as
  `desk.syn` on top of the PWA scaffold, with the API shared in `api.syn`. A page's inline JS
  (`new WebSocket("ws://127.0.0.1:PORT/ws")`) must sit inside `{ raw } … { end }` in the template.
  Build flags: [deploy.md](deploy.md) § Desktop app.

### CORS — `cors "*"` / `cors "https://app.com"`

For APIs called from a browser on a **different** origin, declare CORS:

```
serve on 8090
    cors "*"                     -- or cors "https://app.example.com"
    route "GET /api/data"
        give [...]
```

- With `cors` declared, every response carries `Access-Control-Allow-Origin:
  <origin>`. A preflight `OPTIONS` additionally returns
  `Access-Control-Allow-Methods` (the path's methods),
  `Access-Control-Allow-Headers: Content-Type, Authorization` and
  `Access-Control-Max-Age`.
- Without `cors`, no CORS headers are sent (unchanged behavior).
- **Credentials caveat:** the CORS spec forbids `*` for requests with
  credentials (`Authorization`/cookies). If you send credentials cross-origin, set
  a **specific** origin (`cors "https://app.example.com"`), not `*`.

## Web for agents — SSR, negotiation & discoverability

Two ways to render server-side, for two jobs:

- **`render("page.html", data)`** — templates, for **design pages** (landing,
  marketing) where you control the exact HTML.
- **`content(tree)`** — a semantic tree, for **content** humans *and* agents
  consume (blog/docs), negotiated to HTML / Markdown / JSON.

### Templates — `render()` (pixel-control SSR)

`render("page.html", data)` returns a `text/html` response from a template file.
The data map's keys become variables inside the template:

```
route "GET /"
    give render("home.html", {"title": "Welcome", "items": ["a", "b"], "featured": true})
```

```html
<!-- home.html — { ... } holes are Synsema expressions, AUTO-ESCAPED -->
<h1>{ title }</h1>
<ul>{ each item in items }<li>{ item }</li>{ end }</ul>
{ when featured }<aside>★</aside>{ otherwise }<aside>—</aside>{ end }
{ raw trusted_html }              <!-- raw opts out of escaping -->
```

- **A hole `{ x }` shows the value of `x`.** `x` can be a **data field** (any
  name — even a reserved word like `type`, `show`, `state`) or an **expression**
  like `{ format_time(created) }` or `{ a + b }`. A single bare name is looked up
  directly in the data, so simple field names always work; if the field isn't in
  the data you get a clear `field 'x' is not in the template data` error.
- **Auto-escape (XSS-safe by default):** every `{ expr }` value is HTML-escaped
  (`<script>` → `&lt;script&gt;`) — you never have to remember. `{ raw expr }`
  opts out for trusted HTML.
- **Flow control reuses Synsema:** `{ each VAR in EXPR }…{ end }` (with an optional
  `{ otherwise }` empty-list branch, and `enumerate(xs)` for indexes) and
  `{ when EXPR }…{ otherwise when EXPR2 }…{ otherwise }…{ end }` — the same
  `each`/`when` chaining you already know, not a new dialect. `{ each }` over a
  non-list is a hard error (a map suggests `keys(m)`) — in templates only: the language's
  `each` walks a map's keys since v0.6.29.
- **Paths are cwd-relative** and may not escape the working directory (traversal
  blocked).
- **Errors are caught early.** A template referenced as `render("literal.html")`
  is validated **at startup** (file exists + parses), so a typo/missing file
  fails when the program runs — not on the first request (`template validation failed for
  render("…"): …`). **v0.6.46+: only with what the run may read** — each file (and its
  `include`/`layout`) passes the same check as `render()` before it is opened. A template whose
  `require file.read` is inside the route is not opened at start: stderr prints `note:
  render("templates/page.html"): "templates/page.html" is not checked at startup (Capability not
  granted: …); render() checks it when the route runs`, and `render()` checks it per request as
  before. Grant it at the top of the file to have it validated at start. A template in a `synsema
  build` bundle needs no grant; `synsema check`/`build` still read every template. A runtime error (e.g. a
  missing field) is a `500`: in dev the detail (with `file:line`) is returned so
  you or an agent can fix it; with `--secure` the body is generic and the detail
  only goes to the server log (see "Error responses" below).
- **`{`/`}` are delimiters — inline CSS/JS goes in a `{ raw }`…`{ end }` verbatim
  block** (everything inside is emitted literally, braces included). For a single
  literal brace use `{ "{" }`. External files via `static` remain the best home
  for big stylesheets/scripts. Holes themselves nest braces, so map literals in a
  hole (`{ include "c.html" with {"k": v} }`) are fine.
- **Template comments:** `{ -- anything }` emits nothing.
- **Data into inline `<script>`:** `{ raw json_for_script(x) }` — never
  `json_encode` there (a value containing `</script>` would break out of the tag;
  `json_for_script` escapes `<`/`>`/`&` as `\u00XX`).

### Semantic content — `content()` (negotiated)

For content that **both humans and agents** consume (blog posts, docs, a KB), you
describe the content **once** as a tree of semantic nodes and `give content(tree)`.
The runtime then negotiates the representation per request — HTML for browsers,
Markdown for agents, JSON for tools — from the **same route**.

```
task post_view(p)
    give page(
        [
            heading(1, title of p),
            prose("Published " + format_time(created of p)),
            prose(body of p),
            link("Back", "/blog")
        ],
        {"title": title of p, "description": excerpt of p}   -- <head> + SEO
    )

route "GET /blog/:slug"
    give content(post_view(load_post(params.slug)))          -- opt-in: negotiated
```

### Vocabulary (content nodes)

| Builtin | Renders to |
|---|---|
| `page(nodes, meta?)` | the document; `meta` (a map) feeds `<title>`/`<meta>` + JSON-LD |
| `heading(level, text)` | `<h1>`–`<h6>` / `#` |
| `prose(text)` | `<p>` / paragraph |
| `list(items)` / `ordered_list(items)` | `<ul>`/`<ol>` / `- ` / `1. ` |
| `link(text, href)` | `<a>` / `[text](href)` |
| `image(src, alt)` | `<img>` / `![alt](src)` |
| `section(nodes)` | `<section>` / grouped blocks |
| `code(text, lang?)` | `<pre><code>` / fenced ```` ``` ```` |
| `raw(html)` | the HTML **verbatim** (escape hatch) |

- **Opt-in:** only `give content(tree)` is negotiated. A route that gives
  `html()`/`respond()` stays HTML, a `{map}`/`list` stays JSON — no magic.
- **Auto-escape (XSS-safe by default):** all text in the HTML rendering is escaped
  (`<script>` → `&lt;script&gt;`), including the JSON-LD. Use `raw(html)` to opt
  out for trusted HTML. You never have to remember to escape.
- **SEO automatic:** `page` metadata (`title`, `description`) becomes `<title>`,
  `<meta name="description">` and a JSON-LD `WebPage` block.
- A content node used **without** `content()` (e.g. `give heading(...)`) degrades
  to its JSON form.

### Content negotiation (`Accept` + suffix)

The same `content()` route serves three formats. Two triggers, no `?query`:

```
GET /blog/hola                              # browser → HTML (default)
GET /blog/hola   Accept: text/markdown      # agent   → Markdown
GET /blog/hola.md                           # explicit → Markdown
GET /blog/hola.json                         # explicit → JSON (the node tree)
```

- **Default is HTML** — including `Accept: */*` or no/unclear `Accept`.
  `Accept: text/markdown` → Markdown; `Accept: application/json` → JSON.
- **Suffix** `.md`/`.json`/`.html` is an explicit selector. It is stripped before
  matching, so it works with `:param` routes (`/blog/hola.json` → slug `hola`) and
  (v0.6.51+) with **literal** routes: `route "GET /historial"` answers
  `/historial.md` and `/historial.json` (before v0.6.51 those were a 404). The suffix is
  tried only when no route matches the whole path.
- **No conflict with static files / literal routes.** A real file (`data.json`) or
  a route authored literally (`route "GET /report.json"`) is served **as-is** and
  wins over negotiation. A `*catch-all` keeps the dotted value too (it's not negotiated).
- **The runtime's URLs win over the suffix** (v0.6.51+): a route `GET /openapi` does not
  take `/openapi.json` (nor `//openapi.json`) or `GET /.well-known/agent-card` the agent
  card while the runtime publishes them; with `private` or `discovery off` it does, as a
  `:param` route does; under `serve --attested` it never does.
- Negotiation applies **only** to `content()` values; everything else is unchanged.

### Discoverability — `/llms.txt`, `/robots.txt`, `/sitemap.xml`, `/openapi.json`, `/docs`

Every server is **discoverable by agents from day 1, zero config**. All of it is
DERIVED from what is wired (route table, `expect`, `requires auth`, `rate_limit`,
`describe`, the capabilities the routes' code declares); nothing is declared twice,
and what can't be derived truthfully (a response schema) is omitted, not invented.

| URL | Content | Off with |
|---|---|---|
| `/llms.txt` | title + intent + every endpoint with the capabilities it may use (`- POST /pay  [net:api.stripe.com, llm]`) + `describe api:` list + `## Machine-readable` (links to the rest) | `private` |
| `/robots.txt` | `Allow: /` + `Sitemap: <base>/sitemap.xml`; `Disallow: /` when `private` | — |
| `/sitemap.xml` | GET routes with NO path params, NO `requires auth`, not `stream`/`proxy`. Parametric routes are NOT expanded (the runtime can't know the slugs); no `lastmod` | `private` |
| `/openapi.json` | OpenAPI 3.1, deterministic (paths asc, GET/POST/PUT/PATCH/DELETE). `expect body` (top-level only) → `requestBody` (all fields required; text→string, number→number, bool→boolean, list→array, map→object); `:id`/`*rest` → `{id}` path params; `requires auth` → `security` + `securitySchemes` bearer/cookie/httpsig (when the block has `auth with`) + `401`; `rate_limit` → `429` + `x-synsema-rate-limit {count, window}`/`"unlimited"`; `stream` → `text/event-stream` + `x-synsema-streaming`; `proxy to` → `x-synsema-proxy`; last `give` of `html()/render()/page()` → `text/html`, `content()` → html+markdown+json, `redirect()` → `302`, else `application/json`. NO response schema. `x-synsema-capabilities`: what the operation MAY touch, static and transitive (`require` of called tasks + builtin implications: fetch→net, sql→db, read_file→file.read, reason→llm, remember→memory, every chain reader/sender `evm_*`/`solana_*`/`algorand_*`/`btc_*`/`spl_balance` (and its deprecated `eth_*` name)→net…), always present (`[]` when none). `describe api:` entry with the exact prefix `"POST /x"` → that operation's `description` | `private` |
| `/docs` | own HTML page (inline CSS/JS, NO CDN) that reads `/openapi.json`: schema, forms, **Try it** (bearer field in sessionStorage; cookies travel alone). `Accept: text/markdown` → the same reference as Markdown for agents | `private` or `docs off` (keeps `/openapi.json`) |
| `/.well-known/synsema-auth` | auth mechanisms + protected endpoints (§ Agent identity) | `private` |
| `/.well-known/agent-card.json` (alias `/.well-known/agent.json`) | **Agent Card** (v0.6.28+): who this server is, in the **exact A2A 1.0 shape** (`message AgentCard` of `a2a.proto`, proto-JSON names — nothing a strict parser rejects): `name`/`description`/`version`/`documentationUrl`, one `skill` per route (`id` = OpenAPI operationId, tags `auth`/`stream`/`socket`, modes), `securitySchemes` (`httpAuthSecurityScheme` / `apiKeySecurityScheme`) + `securityRequirements` when auth is wired, `capabilities.streaming`, and — inside `capabilities.extensions` — the Synsema extension with the server's **`did:key`**, `baseUrl`, `/openapi.json`, `/.well-known/synsema-auth`, `/.well-known/attestation` (under `--attested`), engine version and `capabilityTokens: true`. **`supportedInterfaces` is `[]`** — this server does not speak the A2A transport and the card never claims it. **Signed** (JWS, A2A §8.4: `signatures: [{protected, signature}]` over the JCS of the card, `kid` = the did's verificationMethod URL) when the server has an identity: `SYNSEMA_IDENTITY_KEY` (ed25519 seed, 64 hex, `.env`) → `EdDSA`, or under `serve --attested` the attested P-256 key → `ES256` (card and attestation document then speak of the same key). No key → unsigned and without `did` (nothing is invented) | `private` |

Base URL for absolute links (`Sitemap:`, `<loc>`, OpenAPI `servers`): `domain "…"` of
the serve block if declared, else the request `Host`; scheme `https` when TLS is on
or a proxy listed in `trust proxy` sends `X-Forwarded-Proto: https` (v0.6.42+: from any
other peer that header is dropped before anything reads it).

**Behind a proxy, declare `domain`.** Proxies rewrite `Host` to the backend authority
(nginx's default `$proxy_host`, the built-in `proxy to` too), so without `domain` the
sitemap says `https://127.0.0.1:8090/...`. `X-Forwarded-Host` is deliberately ignored:
any client can inject it and a generic proxy passes it through (host header injection →
poisoned sitemap/robots/`servers`). Same stance as `X-Forwarded-For` for rate limiting.

```
serve on 8080
    describe                       -- optional; enriches everything
        about: "Bookshop API"                     -- title (/llms.txt, info.title, /docs)
        api: ["GET /books/:id -- one book", "POST /orders -- place an order"]
        version: "1.4.0"                          -- info.version (default "0.0.0")
    -- private                     -- internal server: the 5 documents → 404, robots Disallow: /
    -- docs off                    -- only the /docs page goes away
    -- discovery off               -- v0.6.46+: none of them; every reserved URL reaches your routes
    route "POST /orders" requires auth
        expect body {book: text, qty: number}
        give {"ok": true}
```

- **`discovery off`** (v0.6.46+), for an edge that only forwards with `proxy to`: the server generates
  none of `/llms.txt`, `/openapi.json`, `/sitemap.xml`, `/robots.txt`, `/docs`, the Agent Cards and
  `/.well-known/synsema-auth`; they reach the program's routes like any URL (a `GET /*path` forwards
  them to the backend, which answers its own; without a route → 404). Before, an edge had to declare
  each reserved URL as a literal route, and every new one the engine added published the edge's page in
  silence. With `discovery off` the engine answers none of them — `private` included (`/robots.txt` is
  a 404 too). `discovery` + anything but `off` → parse error `Expected 'off' after 'discovery'
  (discovery off)`. `/.well-known/attestation` is identity, not discovery: under `--attested` it is
  still served, and a literal route on any reserved URL is still a load error there (`serve
  --attested: route `GET /llms.txt` collides with a reserved path …`; `GET /*path` receives them).
  `synsema openapi` still describes the routes (offline tool).

```synsema
require serve(8080)
require net("127.0.0.1:9000")
serve on 8080
    discovery off
    route "GET /*path"
        proxy to "http://127.0.0.1:9000"
```

- A declared **literal** route or a static file at any of these paths **overrides** the
  generated one (so `route "GET /docs"` replaces the API page — intended). A **parametric**
  route does NOT (v0.6.20+): `GET /:lang` no longer swallows `/openapi.json` — the reserved URLs
  are served first (`/.well-known/synsema-auth` too since v0.6.53: before, a `GET /*path` took it;
  under `serve --attested` a literal route on it is now a load error, like the other reserved
  URLs) (a static file at the exact path still wins), and `synsema check` warns about
  such a route.
- **`private` per route / per group** (v0.6.20+): the line `private` at the top of a route body or of
  an `export routes` group keeps it served but out of the five documents and of `synsema openapi`
  (the serve-level `private` still hides everything).
- **`openapi_json()`** (v0.6.20+): the published document as text, from a route of your own —
  `give respond(openapi_json(), "application/json")` (a bare `give` JSON-quotes it). Per server;
  under `run` → `only available under serve`.
- **Health, opt-in of the HOST** (v0.6.20+): the runtime invents no `/health`. `SYNSEMA_HEALTH_PATH=/healthz`
  (process env) or `synsema serve --health /healthz` answers `GET /healthz` → `200
  {"ok":true,"uptime_s":n,"in_flight":n,"engine":"<version>"}`, no auth, no rate limit, absent from
  discovery. A declared `GET` route at that path **wins** (stderr warning at start: `collides with a
  declared route; the route answers and the host health endpoint is disabled`). Not baked by `build
  --serve`: set the variable where the binary runs. `--health healthz` (relative) → exit 2.
- Mounted groups (`mount m.api at "/v1"`) are published with the prefix; each
  `host "…"` publishes its own table under its `Host`.
- **CI without a server:** `synsema openapi app.syn [--out openapi.json] [--base-url URL]`
  emits the same document from the source (parse only: `route` + `mount m.group at "/p"`
  resolved syntactically; exit 2 without `serve`). Same emitter as the live server, so
  the two never drift.
- Combined with the `content()` page metadata → JSON-LD, this closes the SEO +
  agent-discovery loop.

## Pagination

Collections are **never** returned unbounded.

- Default `limit` is 100 (max 1000).
- `?limit=N` sets the page size.
- `?cursor=N` (or `?offset=N`) sets where the page starts.
- `total` is always the real total; `cursor` is the next offset, or `null` on the last page.

```
GET /products?limit=2          → {"items":[...2...], "count":2, "total":57, "cursor":2}
GET /products?limit=2&cursor=2 → {"items":[...2...], "count":2, "total":57, "cursor":4}
```

**Rule:** with `give <list>`, the handler must return the **whole** collection —
the runtime is the sole owner of `LIMIT`/`OFFSET`/`total`. Never put `LIMIT` in
your own query when you `give <list>`, or `total` would be wrong. Note that
`give <list>` also loads the full collection into memory.

### `paged()` — for large tables (SQL pushdown, exact total)

For big result sets, `give paged("SELECT ...", [params])` fetches **only the
requested page** (the runtime appends `LIMIT`/`OFFSET`) and computes `total` with
a `COUNT(*)`, so nothing is fully materialized:

```
route "GET /products"
    give paged("SELECT id, name, price FROM products ORDER BY id")
```

- Same envelope and `?limit`/`?cursor` semantics as `give <list>`, but `total` is
  exact and only one page is read from the DB.
- Always pass values as `params` (parameterized) — never string-concatenate.
- Do **not** add your own `LIMIT`/`;` to the query.
- Outside a route handler, `paged()` degrades to the full result set.

## Streaming responses (SSE)

(A `stream` route can also live inside an `export routes` group and be mounted — v0.6.20+.)

A route can emit many messages over time on one connection — LLM tokens, a data
feed, MCP events — using **Server-Sent Events**. Open a `stream` block and emit
with `send`:

```
serve on 8080
    max_streams 200                  -- optional; default 100

    route "GET /events"
        stream
            each tick in range(10)
                send {"count": tick}         -- → data: {"count":0}\n\n

    route "GET /llm"
        stream
            let answer be generate "reply" given prompt
            each token in answer
                send token as "token"        -- → event: token\n data: "..."\n\n
```

- `send <value>` emits `data: <json(value)>` (the value as-is — no pagination
  envelope; that is only for `give`). `send <value> as "name"` adds `event: name`.
- The stream ends when the `stream` block ends; the server then closes the
  connection. **`stream` and `give` are mutually exclusive** in a route: a route
  with a `stream` block responds in SSE mode, otherwise it follows the `give`
  contract.
- Response headers: `Content-Type: text/event-stream`, `Cache-Control: no-cache`,
  `X-Accel-Buffering: no` (disables proxy buffering), and no `Content-Length`.
  Each event is **flushed immediately**, so clients receive messages as they are
  produced.
- **Client disconnect:** if the client goes away mid-stream, the next `send`
  unwinds the handler cleanly (the `each`/loop stops), frees the thread, and
  never crashes the server.
- **Errors mid-stream:** the status was already sent, so the runtime emits a
  final `event: error` event and closes — never a crash.
- **Isolation:** each stream runs in an isolated scope, like any request — nothing
  it defines leaks into other requests or streams.
- **Concurrency cap:** in the current one-thread-per-connection model each open
  stream holds a thread, so `max_streams N` (default 100) bounds concurrent
  streams. Over the cap a new stream gets `503 {"error":"too many concurrent
  streams","status":503}` with a `Retry-After` header.
- **Heartbeat is automatic (engine v0.6.7+):** after `SYNSEMA_SSE_KEEPALIVE` seconds
  (default 15; `0` disables — process env, not `.env`) without a frame, the server
  writes an SSE comment `: keepalive` — invisible to `EventSource`, enough to keep
  proxies/browsers from cutting an idle stream. You no longer need a "ping" event.
  `sleep(seconds)` (requires `require time`) still paces a stream if you want it to.
- **Feeding a stream from elsewhere (an agent, a cron, another request):** subscribe to
  the [event bus](agents.md#event-bus--bus_-fan-out-no-polling) and forward — `let sub
  be bus_subscribe("agent.*")` then `bus_recv(sub, 30)` / `send ev.data as ev.topic`.
  No polling, N clients see the same event.

`stream`, `send` and `max_streams` are soft keywords — only special in this
construction; `let send be 1` is still valid.

## WebSocket routes — `socket` (bidirectional, engine v0.6.7+)

This is the primitive behind chat, multiplayer minigames, collaborative editing, live
dashboards, terminals-in-the-browser — anything with live state between clients, not
only agent UIs. A route with a `socket` block accepts an **incoming WebSocket**. Inside the block,
`socket` is the handle of *this* connection — the same kind of handle `ws_connect`
returns, so the whole `ws_*` family works on it unchanged (`ws_send`, `ws_recv`,
`ws_select`, `ws_status`, `ws_stats`, `ws_close`), and `select` mixes it with processes
and bus subscriptions:

```
require serve(8080)

serve on 8080
    route "GET /ws"                          -- the handshake is a GET (RFC 6455)
        socket
            ws_send(socket, {"hello": "agent"})
            while true
                let ev be ws_recv(socket, 30)      -- {type: "text"|"binary"|"close", data}
                when ev == nothing                 -- 30 s idle
                    stop
                when ev["type"] == "close"
                    stop
                otherwise
                    ws_send(socket, {"echo": ev["data"]})

    route "GET /private" requires auth        -- auth runs BEFORE the upgrade (401, no upgrade)
        socket
            ws_send(socket, "hello " + request.user.name)
```

- `request`, `params`, `query`, `headers`, `user` are bound like in any route.
  `ws_stats(socket)["role"]` is `"server"` (`"client"` for a `ws_connect` handle).
- **Closing is honest, never silent:** the block ending (or `stop`) → `Close 1000`; an
  uncaught error → `Close 1011` + the message (truncated to 123 bytes, the frame limit)
  and a `[socket] … handler failed: …` line in the server log; the server cancelling the
  handler (route `timeout`, ordered shutdown) → `Close 1001` (going away) + the reason.
  A client that vanishes without a close handshake shows up as
  `{type: "close", data: "connection reset without closing handshake"}` on the next
  `ws_recv`/`select`.
- A plain HTTP request to a socket route → **`426 Upgrade Required`** (JSON error +
  `Upgrade: websocket`). HTTP/2 clients get the same 426 — browsers always open
  WebSockets over HTTP/1.1, so this only matters for hand-written h2 clients.
- **Keepalive:** the server answers client pings and sends its own every
  `SYNSEMA_WS_SERVER_PING` seconds (default 30, `0` off) while the handler is waiting
  in `ws_recv`/`select`; no pong in 2 intervals → a `close` with reason
  `"keepalive timeout"`. Message cap `SYNSEMA_WS_MAX_MESSAGE` (default 16MB, ceiling
  64MB; over it = catchable error). Subprotocols are agreed only if listed in
  `SYNSEMA_WS_SUBPROTOCOLS`. Backpressure is real TCP backpressure in both directions.
- **Budget:** a socket occupies one `max_streams` slot (long connection, own thread) →
  `503` + `Retry-After` over the cap; it also counts against `SYNSEMA_WS_MAX_CONNS`.
- **No new capability** — the route is already inside `serve`. `ws_connect` from a
  handler still needs `net(host)`.
- Rules: `GET` only (parse error otherwise); `socket` and `stream` in the same route is
  a parse error; not supported inside an `export routes` group yet (clear error at serve
  start — and from `synsema check` since v0.6.19).
  `socket` stays an ordinary identifier outside a route (`let socket be 3` is fine).
- **The handle does not cross requests** (same isolation as a `ws_connect` inside a
  handler). To push to N open sockets from a cron/agent/another request, each socket
  handler subscribes to the bus and forwards — see the pattern below; there is
  deliberately no global mutable socket table.

The agentic pattern — one connection, one child process, one bus subscription, **one
wait**:

```synsema
require serve(8080)
require exec("sh")

serve on 8080
    route "GET /console"
        socket
            let sub be bus_subscribe("agent.*")
            let child be proc_spawn("sh", ["-c", "for i in 1 2 3; do echo step $i; sleep 1; done"])
            while true
                let ev be select({"ui": socket, "child": child, "bus": sub}, 60)
                when ev == nothing
                    ws_send(socket, "idle")
                otherwise when ev["name"] == "ui"
                    when ev["type"] == "close"
                        stop
                    otherwise
                        ws_send(socket, "you said " + ev["data"])
                otherwise when ev["name"] == "child"
                    when ev["type"] == "exit"
                        ws_send(socket, "exit " + text(ev["data"]["exit_code"]))
                    otherwise
                        ws_send(socket, ev["type"] + ": " + ev["data"])
                otherwise
                    ws_send(socket, "[" + ev["topic"] + "] " + json_encode(ev["data"]))
```

`select`, `proc_*` and `bus_*` are documented in [concurrency.md](concurrency.md),
[processes.md](processes.md) and [agents.md](agents.md); the full runnable version is
`examples/agent_console.syn` in the engine repo.

## Timeouts, cancellation & ordered shutdown (engine v0.6.7+)

**By default a handler has no time limit** (historical behaviour). Declare one on the
serve block (default for every route) and/or per route:

```
serve on 8080
    timeout 30                   -- seconds; default for all routes
    route "POST /think"
        timeout 300              -- route override (top of the route body, at most once)
        give reason "…" given request.json
    route "GET /events"
        timeout none             -- opt this route out of the block default
        stream
            …
```

- **Sized routes:** at the deadline the client gets `504 {"error": "gateway timeout: the
  handler exceeded 30s", "status": 504}` with `Connection: close`, and the handler is
  **cancelled** — it does not keep burning a worker (log line: `handler cancelled: request
  timed out after 30s`). Time spent queued for a pool worker counts.
- **`stream`/`socket`:** the timeout is the connection's max lifetime — SSE ends with
  `event: error` `{"error": "cancelled: request timed out after Ns"}`; a socket gets
  `Close 1001` + that reason.
- **Cancellation is cooperative and cannot be "cured":** the interpreter checks the flag
  before every statement and inside every wait (`sleep`, `ws_recv`, `select`,
  `proc_recv`/`proc_wait`, `bus_recv`, `wait_for`, `run`), raising
  `cancelled: <reason>`. A `try`/`recover` can observe it, but the next statement raises
  again — clean up and leave. Child processes started with `run`/`proc_spawn` are killed.
- `timeout` is a clause: outside a serve block / route body top level (in a `when`, a
  task, top-level) it is a **runtime error**, never silently ignored. Inside an
  `export routes` group it works since v0.6.19 (≤ v0.6.18: clear error — set it on the
  serve block).
- **Client disconnect on sized routes is not detected** (hyper does not expose it without
  a pending body); streams/sockets do detect it. Not promised, documented.

**Ordered shutdown (SIGINT / Ctrl-C, and SIGTERM on Unix):**

1. The listener closes (new connections are refused); a request arriving on an open
   keep-alive connection gets `503 {"error": "server shutting down"}` + `Retry-After: 2`.
2. Log: `[serve] shutting down: draining N in-flight request(s), grace 10s
   (SYNSEMA_SHUTDOWN_GRACE)`. Cron stops scheduling, live agents get `agent_stop`
   (`"server shutting down"`), streams and sockets are cancelled at once (SSE
   `event: error` `cancelled: server shutting down`; sockets `Close 1001`).
3. Sized requests in flight finish within the grace (`SYNSEMA_SHUTDOWN_GRACE`, default
   10 s, `0` = immediate); whatever is left is cancelled; `[serve] stopped`; **exit code
   0** (it was asked for). A second Ctrl-C during the drain exits immediately with 130.
4. A program with several `serve on` blocks exits when the **last** one has drained.

`synsema run` is untouched (no listener). Under `serve --watch`, the supervisor restarts
the child; Ctrl-C reaches both.

### Restarting without refusing connections (v0.6.53+, Linux)

A plain restart closes the port for a moment: connections that arrive then are refused. Two ways
to avoid it:

- **Socket activation (systemd).** When systemd passes the listening socket (`LISTEN_PID`/
  `LISTEN_FDS`, a `.socket` unit with `ListenStream=`), `serve` listens on it instead of opening the
  port, and says so: `[serve] port 8080: listening on the socket systemd passed in (socket
  activation)`. systemd keeps the port open between the old process and the new one, so during
  `systemctl restart` new connections **wait** instead of being refused. It takes the socket of each
  port it serves on (the main port, the `:80` of `redirect https` and of the ACME challenge); the
  ones it does not take are not inherited by its children. Two sockets for the same port are an
  error at start: ``systemd passed 2 sockets for port 8080; serve listens on one, so the connections
  of the others would never be accepted. Pass one socket per port (one ListenStream, or
  BindIPv6Only=both)``. Unit files: [deploy.md](deploy.md) § Zero-downtime restarts. (Measured with
  `systemd-socket-activate -l 8080 synsema serve app.syn`, which speaks the same protocol.)
- **`SYNSEMA_REUSE_PORT=1`** (process environment) opens the port with `SO_REUSEPORT`, so a new
  process can listen on the same port while the old one drains: start the new one with the
  variable, wait until it answers, send `SIGTERM` to the old one (it stops accepting, finishes what
  it has: `[serve] shutting down: draining …`, `[serve] stopped`). **Both** processes need the
  variable. Measured: requests during the handoff → `200 200 200`. A few connections already
  queued on the old process can be reset when it closes, unless the kernel has
  `net.ipv4.tcp_migrate_req=1`; socket activation does not have this gap. Without the variable a
  second `serve` on the same port is still `could not start server on 0.0.0.0:8080: Address
  already in use (os error 98)`. On Windows it is ignored: `[serve] SYNSEMA_REUSE_PORT is ignored
  on this system (Unix only): binding as usual` — there the handoff is the drain of
  `SYNSEMA_SHUTDOWN_GRACE`.
- **Approvals across the handoff:** pending approvals made with `approve … then <task>` live in a
  file both processes share, so either answers them, once ([human.md](human.md) § Approvals that
  do not wait). A gate that **waits** (without `then`) stays in the old process: while both listen
  an answer can reach the new one and get 404. Approvals that must survive a restart use `then`.

**A preamble that fails after `serve on` (v0.6.51+)** ends the run the same way: the server
already listening drains and stops, then the error comes back with its exit code. stderr:
``[serve] the preamble failed after `serve on`: stopping the server``, `[serve] shutting down:
draining …`, `[serve] stopped`, then `Runtime error: app.syn:5:12: Division by zero` (exit 1).
Before v0.6.51 `synsema serve` exited at once, cutting the requests in flight (an embedded
program kept serving).

## Rate limiting

Protect against brute-force, scraping and spam. Declare a limit on the serve
block (default for all routes) and/or override it per route:

```
serve on 8080
    rate_limit 100 per minute        -- default for every route, per client IP
    auth with check_token

    route "POST /login"
        rate_limit 5 per minute      -- stricter override
        ...

    route "GET /public"              -- inherits the 100/min default
        ...

    route "GET /webhook"
        rate_limit none              -- disable the inherited default
        ...
```

- `rate_limit <N> per <window>` — window is `second`, `minute` or `hour`.
- **Opt-in:** with no `rate_limit` there is no limit. `rate_limit none` (or
  `unlimited`) disables an inherited default on one route.
- **Algorithm:** token bucket — up to `N` per window sustained, with bursts up
  to `N`. Tokens refill continuously.
- **Keyed by the client IP** (`ip of request`): the TCP peer, or — when that peer is listed in
  `trust proxy` — the client it reports in `X-Forwarded-For` (read right to left, skipping the
  trusted hops). From any other peer `X-Forwarded-For` is dropped (a client could forge it to
  evade the limit or flood the table). Per-user keying is future work.
- **Order:** the limit is checked after route matching but **before** auth and
  the handler — so it also throttles the auth task (e.g. 5 login attempts/min
  even with invalid tokens).
- **Over the limit → 429** `{"error":"rate limit exceeded","status":429}` with a
  `Retry-After` header; responses also carry `RateLimit-Limit`,
  `RateLimit-Remaining` and `RateLimit-Reset`. The handler does not run.
- **Memory:** routes sharing the default share one bucket per IP; an overridden
  route gets its own. Stale buckets are purged automatically, so a flood of
  unique IPs can't grow the table without bound.
- The client IP is also available to handlers as `ip of request`.

`rate_limit` and `per` are soft keywords — `let per be 1` is still valid.

## Auth (incoming)

For delegated access and federated login, you can implement OAuth 2.0 and OpenID Connect in Synsema application code or a package. The [web auth guide](https://synsema.dev/en/0.6.x/40a-web-auth#oauth-2-0-and-openid-connect) walks through the redirect, callback, PKCE and token exchange using existing builtins.

```synsema
serve on 8080
    auth with check_token
    route "GET /me" requires auth
        give {"name": name of (user of request)}
```

For a route marked `requires auth`, the runtime:
1. extracts the bearer token from `Authorization: Bearer <token>`,
2. calls the `auth with` task with that token,
3. if it returns `nothing` → responds **401**,
4. otherwise the returned value is placed in `request.user`.

```synsema
task check_token(token)
    when token == "secret"
        give {"name": "alice"}
    give nothing
```

A route that uses `requires auth` must have an `auth with <task>` on the `serve`
block — otherwise it's a parse error (`synsema check` catches it).

### Cookie sessions — the auth task can take `(token, request)`

Declare the auth task with **2 parameters** and it also receives the full request
map (same shape the route handlers see, `user` still nothing) — that unlocks
cookie sessions, since `request.cookies` is available before the route runs. A
1-parameter task behaves exactly as before (bearer only). Any other arity is an
error when the serve is built.

```
task check_session(token, request)
    let sid be request.cookies.sid
    when sid == nothing
        give nothing                    -- nothing → 401, same contract
    give redis_get(db, "sess:" + sid)   -- the value lands in request.user
```

### Response headers & cookies — `with_header`, `set_cookie`, `clear_cookie`

Any value a handler can `give` can be wrapped with extra response headers.
Repeated `with_header`/`set_cookie` calls accumulate (order preserved; repeated
names emit separate lines — that's what multiple `Set-Cookie` needs).

```
give with_header(respond("hi", "text/plain"), "X-Request-Id", rid)
give with_header(ok(data), "Cache-Control", "no-store")
give set_cookie(redirect("/panel"), "sid", session_id, {"max_age": 86400})
give clear_cookie(redirect("/"), "sid")          -- Max-Age=0 + epoch Expires
let sid be request.cookies.sid                    -- incoming cookies (map, never nothing)
```

- `set_cookie(resp, name, value, opts?)` defaults are the safe ones: `Path=/;
  Secure; HttpOnly; SameSite=Lax`. Opts: `max_age` (seconds), `path`, `domain`,
  `secure`, `http_only` (bools), `same_site` (`"Strict"|"Lax"|"None"` — `None`
  requires `secure: true`, the browser rejects it otherwise).
- `clear_cookie(resp, name, opts?)` — `path`/`domain` must match the ones used
  at set time or the browser won't delete it.
- Everything **fails hard** (same doctrine as `redirect()`): CR/LF or control
  chars in a value, invalid RFC 6265 cookie chars (the error suggests
  `decode(bytes(v), "base64url")`), and framing/hop-by-hop headers
  (`Content-Length`, `Transfer-Encoding`, `Connection`, … and `Content-Type` —
  set that with `respond(body, ct)`).
- Streaming (SSE) routes do not accept `with_header` yet — clear error, the
  response head is already on the wire.
- CSRF for cookie-based POSTs is userland: issue `token()` per session, embed it
  in the form, compare with `constant_time_eq` in the handler.

Full login flow (password → session cookie → protected route → logout): hash at
signup with `password_hash`, verify at login with `password_verify`, create
`sid = token()` (declare `require random` — same gate as `random()`), store the
session (redis/sql/state_set), respond with `set_cookie(...)`; the 2-param auth
task above resolves it on every request.

## Agent identity — serving agents, not just browsers

A human logs in with a password and carries a cookie. An **agent** carries a
capability token or signs each request, and the runtime meters it **per identity**
rather than per IP. Both kinds of subject go through the same `auth with` task —
it just returns a different shape, and the userland branches on it.

### The auth task returns the subject

```
task authenticate(token, request)
    -- agent: a capability token (id, caps, caveats) — see builtins.md
    let agent be captoken_verify(token, secret("ROOT_KEY"), {"aud": "orders-api"})
    when agent != nothing
        give agent
    -- human: a session cookie
    let sid be request.cookies.sid
    when sid != nothing
        give redis_get(db, "sess:" + sid)
    give nothing
```

The runtime reads the **identity** from whatever the task returned, using the shape
the verifiers already produce — no adapter needed:

| Returned value | Identity used |
|---|---|
| map with `id` | `captoken_verify` |
| map with `sub` | `jwt_verify` / `oidc_verify` |
| map with `keyid` | `http_signature_verify` |
| text | the text itself |
| anything else | no identity (quotas fall back to the IP shield) |

### What the runtime enforces per identity

- **Rate limit.** A route's `rate_limit` is applied **twice**: once per client IP
  before auth (that shield is what stops an anonymous flood from burning a worker
  on every auth attempt) and once per identity after it. The effective budget is
  the stricter of the two, and agents behind the same NAT stop stealing each
  other's quota. An attenuated token keeps its root's `id` on purpose: delegating
  must not multiply the delegator's budget.
- **Spend.** `spend(...)` inside a handler is booked to that identity, the audit
  line carries `identity="…"`, and a **captoken's `spend` caveat becomes a real
  ceiling** — the orchestrator delegates `{"spend": {"ETH": 0.01}}` and the server
  refuses the spend that would cross it, before the payment call happens. Read
  back with `spend_total(unit, identity)`. Three ceilings can apply at once and the
  strictest wins: per unit (`SYNSEMA_SPEND_CEILING`), per identity
  (`SYNSEMA_SPEND_CEILING_PER_IDENTITY="agent-1=EUR:50"`) and the delegated one.
  The **unit is free text** — fiat, crypto, commodities, credits: the ledger
  privileges no currency and keeps up to 28 decimal places.
- **LLM tokens (v0.6.20+).** `SYNSEMA_LLM_BUDGET_PER_IDENTITY="alice=200000,agent-7=1500000"`
  (process env or `.env`) caps the tokens **each identity** may spend in this process — the same
  identity as above (`id`/`sub`/`keyid` of what the auth task returns), on every kind of route
  (`stream`/`socket` included). ONE process-wide counter per identity (workers and stream threads
  share it), beside the global `SYNSEMA_LLM_BUDGET`. Over the line, that identity's ops return
  `[llm budget exceeded for identity alice: used N of M tokens]` (marker, never an error; one
  stderr notice per identity) — others and anonymous requests continue. No identity (no auth,
  `run`, cron) → only the global budget. Real numbers: a normal task is 20k+ tokens per call, so
  identity ceilings are hundreds of thousands. The LLM primitives did not change — this is a host
  ceiling around the provider, like `SYNSEMA_SPEND_CEILING`; persistence across processes is the
  platform's ledger (read `llm_usage()`).
- **Since v0.6.20 a direct `stream` route with `requires auth` runs with the request's identity
  too** — so the per-identity `spend`/`sign` ceilings apply there (in v0.6.19 they silently did
  not). A service that relied on that gap will now see the ceilings.
- **Capabilities — the token IS the ceiling (v0.6.28+, breaking on purpose).** When the auth task
  returns the map of `captoken_verify`, its `caps` become the request's **delegated ceiling**, stacked
  under the host's: a capability the program declares but the token does not carry is denied at use —
  `db` in the handler with a token that only says `{"net": …}` fails, `llm` and `judge` included. The
  client gets **`403 {"error": "insufficient permissions", "status": 403}`**, a fixed body that never names
  the capability (a login says "credentials don't match", never "the password is wrong"); the detail goes
  to the server log (`[serve:port] 403 …`) and the audit (`reason: above delegated ceiling (token <id>)`).
  A denial the program itself caused (no `require`) stays a 500. `stdout`/`time`/`random` are process-local
  and never token-governed — unless the token says `deterministic: true`, which switches the clock and
  entropy off for that request. A `llm_tokens` caveat is a delegated LLM budget metered on the token's `id`
  beside `SYNSEMA_LLM_BUDGET_PER_IDENTITY`. Before v0.6.28 the `caps` were advisory (`captoken_allows`
  only): a handler that ignored them keeps working only if the token carries what it uses. If you don't want
  the ceiling, return the identity as text instead of the token map. `errors with` receives the 403 with the
  generic message.
- **The subject travels with the ceiling (v0.6.28+).** An agent spawned from a handler, a `parallel_map`
  worker and a `run_program` child run **on behalf of the same identity**, under the same delegated
  ceiling, spend limits and LLM budget — `spend` inside a spawned agent is booked to who asked, not to the
  agent's name. A cron tick runs as `cron:<job>` (never "nobody"), and `synsema run` runs as the operator
  (`SYNSEMA_IDENTITY`, optional). `SYNSEMA_IDENTITY_KEY` is different: the SERVER's signing key
  (Agent Card, did) — see § The Agent Card.

### Signed requests as auth

For machine-to-machine, the request itself is signed and the auth task verifies it
— a stolen token is useless without the key (the 2-parameter form gives you the
whole request, which is what verification needs):

```synsema
task verify_agent(token, request)
    let key be secret("AGENT_PUBKEY")
    let v be http_signature_verify(
        {"method": request.method, "url": base + request.path,
         "headers": request.headers, "body": request.body},
        key, {"alg": "ed25519"})
    when v == nothing
        give nothing
    give {"keyid": v.keyid, "kind": "agent"}      -- keyid becomes the identity
```

`v.nonce` (when the client sent one) is what you check against a replay store for
mutating routes — the builtin hands it to you; keeping it is userland.

### Discovery — `/.well-known/synsema-auth`

A serve that has auth wired publishes, in JSON, which mechanisms it understands
(bearer/captoken/JWT, cookie, RFC 9421 signatures with the covered components and
algorithms) and which endpoints are protected. It's the machine-readable companion
to `/llms.txt`: an agent that never read your docs can still figure out how to
authenticate. `private` hides it, exactly like `/llms.txt`.

### The Agent Card — `/.well-known/agent-card.json` (v0.6.28+)

Who this server is, for another agent or an on-chain registry (ERC-8004 points its `services`
at exactly this URL and at the did). Derived from the route table like `/openapi.json`, so it is
never stale; signed with the server's key so it cannot be swapped by whoever sits between.

```
SYNSEMA_IDENTITY_KEY=<64 hex>        # .env — the ed25519 seed; did = did_key_encode(pubkey)
```

Verify one from Synsema, offline (the key comes from the did in the card, no JWKS):

```syn
let card be json_decode(fetch("https://other.example/.well-known/agent-card.json"))
let unsigned be {}
each k in keys(card)
    when k != "signatures"
        set unsigned[k] to card[k]
let sig be card.signatures[0]
let tok be sig.protected + "." + decode(bytes(canonical_json(unsigned)), "base64url") + "." + sig.signature
let did be card.capabilities.extensions[0].params.did
when jwt_verify(tok, {"did": did}, {"now": now()}) == nothing
    give fail(502, "card signature does not verify")
```

Reserved like the other discovery paths: a declared literal route at `/.well-known/agent-card.json`
overrides it (`synsema check` warns on a parametric route that would swallow it). Under `run` there
is no card; the wasm handler mode publishes no discovery documents at all.

**Receipts under `serve`:** a route can `give receipt({"sign": key, ...})` — the receipt's `id` is
the request's identity (from `auth with`), `tokens` the captoken ids in force, `capabilities` the
request's own audit. See builtins.md § Identity documents.

### Enrolment and revocation (userland patterns)

- **Enrolling an agent:** it presents its ed25519 public key; a human approves via
  the approvals queue (`approve`); you store the key. From then on everything it
  does is signed and audited under that identity. De-registering = deleting the key.
- **Revoking a token:** captokens are attenuated offline, so there is no central
  check — keep TTLs short and pass a denylist of ids to `captoken_verify`
  (`{"revoked": [...]}`), typically read from redis.

## Input validation

```
route "POST /users"
    expect body {name: text, age: number}
    ...
```

`expect body {field: type, ...}` validates the request's JSON body. A missing
field or a type mismatch → **400** with the offending `field` named. Types:
`text`, `number`, `bool`, `list`, `map`.

For finer checks than a type (email, phone, slug…), use `matches(value, pattern)`
— it is a **full match** (the whole value must match), so an unanchored pattern is
already safe for validation; no `^...$` needed:

```
route "POST /signup"
    expect body {email: text}
    let email be email of (json of request)
    when not matches(email, "[^@ ]+@[^@ ]+\.[^@ ]+")
        give fail(422, "that doesn't look like an email")
    ...
```

(For "does the pattern appear somewhere" use `regex_find_all`/`regex_capture` — see builtins.md.)

## Request body limits

The request body is bounded so a single oversized request can't exhaust memory.

```synsema
serve on 8080
    max_body "10mb"        -- optional; default 1mb
    route "POST /upload"
        give {"bytes": length(read_body())}
```

- **Default:** 1 MB when `max_body` is not declared.
- **`max_body`** accepts a size string — `"512kb"`, `"10mb"`, `"1gb"`
  (case-insensitive, 1024-based) — or a raw byte count, or `"unlimited"` /
  `"none"` to disable the cap (only for trusted, internal use). The `"10mb"`
  form is recommended for readability.
- **Real bytes are counted**, never the declared `Content-Length`, so a lying
  length or a `Transfer-Encoding: chunked` body cannot evade the limit.
- **Over the limit → 413** `{"error":"payload too large","status":413}` and the
  connection is closed cleanly (`Connection: close`) — it never leaves an unread
  body to corrupt the next request on a keep-alive connection.
- **Memory vs disk:** small bodies stay in memory (`body of request`,
  `json of request`). Bodies larger than ~1 MB stream to a temp file;
  `body_file of request` is its path and `read_body()` reads it. The temp file
  is removed when the request finishes (even if the handler errors). It lives in a
  `synsema-spill-<random>` folder of the system temp dir; a killed/crashed process leaves its
  folder behind, and since v0.6.46 a `serve` sweeps those **once, on its first spill**: only real
  folders (not links), untouched for a day, holding only files as old (Unix: same owner + mode
  `0700`). Leftover `<name>.<random>.synsema.tmp` files of an interrupted atomic write are not
  swept — delete them by hand.
- **Chunked** request bodies (no `Content-Length`) are supported and counted.

This is why raising the limit is safe: the cap is on the in-memory buffer, not
on what can be served — large uploads stream to disk rather than being buffered.

## Performance and memory of a server

- **Where a route body runs.** Engine **v0.6.39+**: route bodies run on the bytecode VM and their
  hot loops on the native tier, like `synsema run` (measured: a 1M-iteration loop written in a
  handler, ~0.3 s → ~5 ms per request; reading a top-level global inside it is still native).
  With `--labels` / `serve --attested` they run on the reference interpreter, like any program.
  Up to v0.6.38 the route body itself ran on the reference interpreter: move a heavy loop into a
  `task` the route calls (it reaches native code from its second call).
- **Memory per worker.** Since engine v0.6.40 the top-level globals (and the modules' code) are
  frozen once and shared by every worker (`SYNSEMA_SERVE_WORKERS`, default one per core): a write in
  a handler copies first, so RAM is about one copy of the data plus a few MB per worker (measured:
  1 M records + 1 M integers in globals, 176 MB with 1 worker, 225 MB with 12; a worker's first
  request ~8–25 ms). Choose the worker count by CPU. Up to v0.6.39 each worker built its own copy
  (≈ 160–190 MB per worker for 1 M small records): there, keep N low with large globals.
- **Waiting does not hold a worker** (v0.6.42+). `SYNSEMA_SERVE_WORKERS` caps CPU work, not open
  requests: a handler that waits — `sleep`, `wait_for`, `select`, HTTP and LLM calls, databases,
  approvals, child processes, `tcp_*`/`pipe_*` — releases its CPU permit while it waits, and the
  pool adds threads (up to `SYNSEMA_SERVE_MAX_WAITING`, default 256) so other requests keep
  running. Measured with 2 permits: six routes sleeping 2 s finish together in ~2.7 s and a fast
  route answers meanwhile (before: two at a time, the fast one behind them). Write straight-line
  code — no `async`. Extra threads leave as soon as the queue is empty. A thread coming back from
  a wait takes its permit on credit, so CPU work can briefly exceed `SYNSEMA_SERVE_WORKERS`.
- **LLM token budgets** (`SYNSEMA_LLM_BUDGET` and friends) also cap LLM calls in flight at
  `SYNSEMA_SERVE_WORKERS` (process-wide, `synsema run` included), so the budget is not overshot;
  a call that gets no slot within `SYNSEMA_LLM_TIMEOUT` (or whose request was cancelled) returns a
  `[llm busy: …]` marker.
- **Recursion in a route or a cron job (v0.6.58+).** A route and a `cron_every`/`cron_after` job
  run on a thread with 64 MB of stack (`run` has 512 MB), and the recursion limit (3000 calls)
  also stops where that stack ends: a runaway recursion is a 500 for that request
  (`{"error": "maximum recursion depth exceeded", "status": 500}`) or `[cron] job 'tick' failed:
  maximum recursion depth exceeded` in the log, and the server keeps serving. Before v0.6.58 it
  could take the whole server down (v0.6.57 release, `serve --labels`, the call under 12 nested
  `when` × 2999: stack overflow, every route gone). Measured (v0.6.58 release):
  a flat recursion or one inside a `try` reaches `f(2999)` in a route, with or without `--labels`;
  with `--labels` and the call under 6 nested `when`, `f(2695)` (2999 under `run`); 8, 12 and 30
  nested `when` stop at 1499, 999 and 427 as under `run --labels`. In a cron job the tick's task is
  one more call (`f(2998)`). Table and workarounds: [syntax.md](syntax.md) § Limits.

## Isolation

Every request runs in its own isolated interpreter and scope (its own variables,
logs and trace) — just like a spawned agent. There is **no shared mutable state**
between requests except the blackboard (`share`/`observe`), `state_*`, the event bus and
the database (`sql`/`sql_exec`). When a handler ends, everything it opened goes with it:
WebSocket handles are closed, `proc_spawn` children are killed (TERM, then KILL after 2 s)
and bus subscriptions are dropped — nothing leaks into the next request served by the
same worker. Always use parameterized `sql(..., [params])` — never string
concatenation — so path/query/body values can't inject SQL.

## Full example

```synsema
require serve(8080)
require db("./store.db")

db_open("./store.db")
sql_exec("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price NUMBER)")

task check_token(token)
    when token == "admin-key"
        give {"role": "admin"}
    give nothing

serve on 8080
    auth with check_token

    route "GET /products"
        give sql("SELECT id, name, price FROM products")

    route "GET /products/:id"
        let rows be sql("SELECT id, name, price FROM products WHERE id = ?", [params.id])
        when length(rows) == 0
            give not_found("product not found")
        give rows[0]

    route "POST /products" requires auth
        expect body {name: text, price: number}
        let b be json of request
        sql_exec("INSERT INTO products (name, price) VALUES (?, ?)", [name of b, price of b])
        give created({"created": true})
```

Run it:

```bash
synsema serve store.syn    # serves and stays alive while the server runs; Ctrl+C to stop
```

---

## Production web stack

The server (async `tokio`/`hyper`/`rustls`) adds, natively, what you'd normally put Caddy/nginx
in front for: TLS, auto-HTTPS (ACME), virtual hosts, reverse proxy, HTTP/2.

### TLS / HTTPS

**Hybrid TLS (build feature `post-quantum`).** Set the host process environment variable `SYNSEMA_TLS_KX` to `prefer-hybrid` to prefer `X25519MLKEM768` with classical fallback, or `require-hybrid` to require that group and TLS 1.3. The default is `classic`. This policy applies to Synsema's HTTPS listeners and outbound HTTPS/WSS. Use `SYNSEMA_TLS_LOG_NEGOTIATION=1` to report the negotiated TLS version and group to stderr. Certificate validation follows the existing authentication rules. The separate ACME TLS-ALPN-01 challenge handshake uses its own policy and serves no HTTP.

**ML-DSA certificate authentication (experimental).** In a `post-quantum` build,
set `SYNSEMA_TLS_AUTH=require-ml-dsa` to require TLS 1.3, `X25519MLKEM768` and
ML-DSA signatures on the TLS handshake. Configure a private PKI with ML-DSA
keys and certificate signatures. Load its server certificate chain and private
key with manual TLS. For outbound HTTPS/WSS, install the trusted root or set
`SSL_CERT_FILE` to the root PEM. With `tls_pin` the pinned public key supplies
trust and must still verify an ML-DSA handshake signature. The strict policy
also requires an ML-DSA key when an outbound HTTP client presents its mTLS
identity. Use manually configured TLS for this mode. ACME issuance and the
current P-256 attested HTTPS identity are outside this profile.

```
require serve(443)
require file.read("./cert.pem")             -- v0.6.45+: the program reads both files
require file.read("./key.pem")
serve on 443
    domain "example.com"
    tls cert "./cert.pem" key "./key.pem"   -- manual cert
    redirect https                           -- also listen on :80 and 301 → https
    route "GET /" ...
```

- `tls cert <expr> key <expr>` — manual certificate. v0.6.45+: needs `file.read` on both files,
  like `mtls_identity`. The `--tls-cert`/`--tls-key` flags are the operator's and need nothing.
- `tls auto "email"` — **automatic HTTPS** via ACME (Let's Encrypt): issues the certs,
  serves the HTTP-01 challenge on :80, stores them in `~/.synsema/certs/` (or
  `SYNSEMA_CERT_DIR`), and a background thread renews each one by its own lifetime (v0.6.53+: a
  third of its life before it expires, at most 30 days before — a 90-day cert at 30 days, a
  six-day one at two).
  The ACME account is stored and reused. `domain` (or `domain ask`) is **required** with `tls auto`.
- `domain` accepts **one domain or a list**. Since v0.6.42 there is **one certificate per name**
  (it used to be one SAN cert for the whole list): adding a name issues only that one.

  ```
  serve on 443
      tls auto "admin@example.com"
      domain ["example.com", "www.example.com"]   -- one cert each
      route "GET /" ...
  ```

  Each name must resolve (DNS A/AAAA) to this server and be reachable on `:80`.
- **A certificate for the server's IP, without a domain (v0.6.53+):** `domain "203.0.113.7"` (or a
  list mixing names and one IP; IPv6 too). It is ordered with the ACME profile `shortlived` when
  the CA offers it — Let's Encrypt issues for an IP only with that profile, and the certificate
  lasts about six days (renewed every ~2 days, automatically). Rules:
  - **One IP per `serve`.** A client that connects to an IP sends no SNI, so it gets the IP's
    certificate even when a domain is listed first. Two IPs are an error at start: ``tls auto: one
    IP per serve (2 are listed: 203.0.113.7, 203.0.113.8). A client that connects to an IP sends no
    server name, so the server cannot tell which certificate to give; serve each IP on its own, or
    use names`` — `synsema check` warns of it with the same text (v0.6.54+, when `domain` is a literal
    list: `app.syn:3: warning: tls auto: one IP per serve (…) — `serve` stops with this error when it
    starts`; exit 0), and `serve` stops with it.
  - An IP is validated by HTTP-01 (`:80`) or TLS-ALPN-01, **never DNS-01**, even with `tls dns`.
  - With an IPv6 `domain`, the base URL of the sitemap, `robots.txt` and OpenAPI puts it in
    brackets (`https://[2001:db8::1]/…`).
  - Like a name, the server starts without the certificate when the CA cannot be reached
    (`ACME: serving without a certificate for 203.0.113.7 (retrying in the background)`).
- **The server starts even if the CA cannot be reached** (v0.6.42+): a name without a
  certificate is logged and retried in the background — every minute while a `domain` name is
  missing, each name backing off after a failure (1 min, doubling up to 1 h). Each issuance has
  a 2-minute limit. A certificate already on disk is reused after a restart (only if it names the
  domain and has not expired); keys are written atomically, `0600` in Unix, and checked against
  their certificate.
- **Wildcards — `tls dns <task>`** (v0.6.42+). `*.example.com` can only be proven over DNS-01: the
  engine calls your task `(name, value, action)` with `action` = `"set"` (publish a TXT record
  `name` = `value` at your DNS provider) and later `"clear"` (remove it). The engine knows no
  provider — the task talks to its API over HTTP, so it needs its own `require net(...)`. A wildcard
  `domain` without `tls dns` is refused (`synsema check` warns). `SYNSEMA_ACME_DNS_WAIT` (20 s) is
  the propagation wait before the CA checks.

  ```
  require net("api.cloudflare.com")
  task publish_txt(name, value, action)
      -- call your DNS provider's API here: create ("set") or delete ("clear") the TXT record
      give true

  serve on 443
      tls auto "admin@example.com"
      domain ["example.com", "*.example.com"]
      tls dns publish_txt
  ```
- **On-demand certificates — `domain ask <task>`** (v0.6.42+), for names you do not know in
  advance (your customers' own domains). When a handshake arrives for a name with no
  certificate, the engine calls the task with the name; `true` issues it right there (HTTP-01 on
  the `:80` listener, `SYNSEMA_ACME_HTTP_PORT`; TLS-ALPN-01 if the CA does not offer HTTP-01),
  anything else — or an error, or no answer within 10 s — refuses it. **There is no on-demand
  issuance without `ask`**: approve only names you know are yours (look them up in your
  database), or anyone can make you request certificates. Limits: one issuance per name at a time
  (parallel connections share it), `ask` runs at most 8 at a time and 20 new names per second (the
  rest is refused at once), and `SYNSEMA_ACME_MAX_PER_HOUR` (20) caps on-demand issuance. A name
  is asked again before it is renewed.

  ```
  task allow_host(host)
      give ends_with(host, ".customers.example")   -- or: is it in your table of custom domains?

  serve on 443
      tls auto "admin@example.com"
      domain ["example.com"]
      domain ask allow_host
  ```
- TLS 1.2+ enforced, **HSTS** automatic, **SNI** (per-host cert with vhosts).
- **HTTP/2** is negotiated automatically via ALPN over TLS; HTTP/1.1 is kept.

**`redirect https` and `www`:**
- With **`tls auto`**, the `:80` listener already serves the ACME challenge **and**
  301-redirects everything else to HTTPS — so `redirect https` is implicit; adding it is a
  silent no-op. `redirect https` only does work alongside a **manual** `tls cert`.
- The `:80 → :443` redirect **preserves the `Host`** — there is no automatic
  `www.example.com → example.com` canonicalization. To make `www` work over HTTPS, include
  it in the `domain` list (above) so it gets a valid cert. To *canonicalize* `www` to the
  apex, give `www` its own **vhost** (`host "www.example.com"`) whose only route redirects —
  do **not** add a catch-all route on the default host, because declared routes win over
  `static` mounts and a `GET /*path` would shadow all your assets:

  ```
  serve on 443
      tls auto "admin@example.com"
      domain ["example.com", "www.example.com"]
      host "www.example.com"
          route "GET /"
              give redirect("https://example.com/")
          route "GET /*path"
              give redirect("https://example.com/" + params.path)
      -- default host (apex) = your real site; statics keep working
      -- (with require file.read("./static/**") at the top, v0.6.45+)
      static "/assets" from "./static"
      route "GET /" ...
  ```

  Note: the catch-all `*path` **does not match the bare root `/`** (it needs at least one
  segment to capture), so the `www` vhost needs an explicit `route "GET /"` or
  `https://www.example.com/` — the most common case — would 404.

  vhost selection is by the request's `Host` (or, over HTTP/2, the `:authority` pseudo-
  header — both handled). If you need the host inside a handler, read it from
  `host of (headers of request)` (header keys are lower-case; there is no `host of request`
  shortcut).

### Deployment flags (CLI overrides)

The `serve` block stays declarative — there is **no `when`/conditional TLS**. Deployment
config is injected at launch with CLI flags so the **same `.syn` is dev-clean in the repo**
and prod-ready via flags (systemd/Docker). The flags **override the `serve` block**:

```bash
synsema serve <file>
    [--watch]                       # dev loop: restart on any .syn change (templates/static already hot-reload)
    [--port N]                      # overrides `serve on N` AND grants serve(N)
    [--domain d1[,d2,...]]          # overrides the file's `domain`
    [--tls-auto <email> | --tls-cert <p> --tls-key <p>]
    [--bind <addr>]                 # default 0.0.0.0
    [--health <path>]               # v0.6.20+: opt-in host health endpoint (= SYNSEMA_HEALTH_PATH); absolute path (/healthz)
    [--sandbox | --cap-set <list>]  # host ceiling for the WHOLE serve (v0.6.7+): the PREAMBLE, handlers,
                                    # cron ticks and spawned agents can `require` only within it — same as `run`.
                                    # --sandbox = stdout,time + serve (so it can bind); --cap-set "stdout,time,serve=8080,net=api.example.com"
                                    # (with a ceiling, `stdout` must be listed for handler print/log — v0.6.14+)
    [--audit json|<path>|fd:N]      # log every capability check (v0.6.14+); summary at shutdown
```

> `serve --profile pure` is a usage error (a server binds a socket — the pure profile has no sockets).
> **Rotate secrets without a restart (Unix, v0.6.20+):** `kill -HUP <pid>` (systemd: `ExecReload=/bin/kill -HUP $MAINPID`)
> makes the running server re-read its `.env` on the next `secret()`/`env()` resolution and rebuild the LLM
> provider with the new key — no restart, no dropped connections. A `secret` copied into a `let` at startup
> keeps the old value (resolve secrets where you use them). The process environ is read live (no signal).
> Windows has no SIGHUP: graceful restart.
> `synsema conform` honors these same `--sandbox`/`--cap-set`/`--profile`/`--audit` flags too (v0.6.14+
> — before, `conform` silently ignored the ceiling): the denials show up in its `{ok, out, err}` JSON.

**Precedence: CLI flag > file clause > default.**

| Knob | Default | File clause | CLI flag (wins) |
|---|---|---|---|
| port | — | `serve on N` | `--port N` (also grants `serve(N)`) |
| TLS on/off | off (plain HTTP) | `tls auto` / `tls cert` | `--tls-auto <email>` / `--tls-cert …` |
| domains | — | `domain …` | `--domain d1,d2` |
| bind addr | `0.0.0.0` | — | `--bind <addr>` |

- **The presence of `--tls-auto` is the dev↔prod toggle**: without it (and without `tls` in
  the file) you get plain HTTP for local dev; with it you get ACME HTTPS in prod — same file.
- Fail-loud: `--tls-auto` with no domain (flag or file) → error; `--tls-auto` + `--tls-cert`
  → error; invalid port → error.
- The flags configure one deployment: with **multiple `serve` blocks** they are rejected
  with a clear error.

See [deploy.md](deploy.md) for the canonical dev-clean `.syn` + prod systemd unit.

### Virtual hosts (multi-domain)

```
serve on 443
    host "api.example.com"
        auth with check_token
        route "GET /users" ...
    host "app.example.com"
        static "./app"                     -- needs require file.read("./app/**") (v0.6.45+)
    host "*.tenant.example.com"           -- wildcard subdomains
        route "GET /" ...
    route "GET /"                          -- default host (no Host match)
        give {"host": "default"}
```

Dispatched by the `Host` header: exact → wildcard → default. Each host has its own
routes/static/auth/cert, fully isolated (a route in one host 404s in another).

### Reverse proxy

```
route "GET /api/*path"
    proxy to "http://127.0.0.1:9000"      -- forwards the request to the upstream
```

The target is the base; the incoming path + query is appended (like nginx `proxy_pass`).
`http://` only — TLS terminates at the edge; an `https://` or host-less target is an error at
**startup**, not a 502 per request. The upstream is an outbound connection, so it is gated like
`http_get`/`ws_connect`: **`require net("<upstream host>")`** or the serve refuses to start
(deny-by-default — the edge only reaches the hosts it declares). Auth, rate limit, vhost and CORS run on the edge BEFORE the
upstream is contacted.

**`proxy to` anywhere in the route, to a destination decided per request** (v0.6.42+). It is a
statement like `give`: the route can check something first, answer by itself, or pick where to go.
The destination is an expression — a URL (`host:port` only: `@ ? # \ %` and spaces are refused),
whose `net` grant is then checked **per request** on the same host the edge connects to, or a
**pipe end** (below), over which the engine speaks HTTP/1.1, SSE and WebSocket upgrades included.
A literal, a constant or `env(...)` is still checked once at startup.

```
require net("127.0.0.1:9000")
require net("127.0.0.1:9001")

task backend_for(r)
    when get(r["query"], "v") == "2"
        give "http://127.0.0.1:9001"
    give "http://127.0.0.1:9000"

route "GET /api/*path"
    when get(headers of request, "x-token") != "ok"
        give fail(401, "unauthorized")       -- answered by the edge; nothing is forwarded
    proxy to backend_for(request)            -- a destination without its `net` grant → error, never a connection
```

**A wildcard `net` never reaches a private upstream (v0.6.46+).** With `require net("*")` (or bare
`require net`) the server starts, but `proxy to "http://127.0.0.1:9000"` answers every request
`502 {"error": "proxy error: upstream not allowed", "status": 502}` — checked on **every
connection** — and the reason goes to the log: ``[serve] proxy error: proxy to: `127.0.0.1` resolved
to 127.0.0.1, a private address; a `net` grant with a wildcard reaches only public addresses. Name it:
`require net("127.0.0.1:9000")`…``. Name the upstream (host, address or CIDR) — capabilities.md.

`proxy to` must be written in the route body (inside a task it is an error). A declared
`route "OPTIONS …"` wins over the automatic `OPTIONS` answer, so a CORS preflight can be proxied
to the service behind.

**The request body** of a route that runs `proxy to` streams to the destination without being read
first (`max_body` still counts the bytes; a declared `Content-Length` above it gets a 413 at once).
If the route reads the body itself — `read_body()`, `read_body_bytes()`, `expect`, or
`body`/`form`/`json of request` written in the route — it is read whole (up to `max_body`) and
forwarded byte for byte. Read any other way (inside a task the route calls, `get(request, "body")`,
`request[k]`) the streamed body is **not** there: that `request` has no `body`/`json`/`form`, and
`read_body` explains how to read it. So check a body (a filter, an HMAC) **in the route itself**.

**It streams** (v0.6.12+; before that `proxy to` buffered the whole response and dropped upgrades). The edge is a real edge for agentic apps, not a buffered forwarder:
- **SSE / `stream` routes** of the backend pass through in real time (chunks forwarded as they
  arrive; the edge adds no keepalive — the backend's `stream` already does).
- **WebSocket**: a client `Upgrade: websocket` is forwarded; the upstream's `101` comes back and
  the connection becomes a byte tunnel in both directions until either side closes — a backend
  `socket` route works behind the edge (`ws_connect("ws://edge/…")` from any program).
- **Large bodies** stream to the client; `Content-Length` is preserved when the upstream sent
  one (chunked/close-delimited upstreams stay unsized). The **request** body streams too
  (v0.6.42+; before, it was read whole first) — see "The request body" above.
- Tunnels and unsized responses count against `max_streams` (503 + `Retry-After: 5` when full)
  and are cancelled by the ordered shutdown, exactly like native `stream`/`socket` routes.
- A route/serve `timeout` bounds connecting and each wait for the next bytes while the request is
  sent and the head comes back (an idle timeout since v0.6.42: a slow but steady upload is not cut;
  504 past it); a body/tunnel has no ceiling, like `stream`.

Headers: status + content-type + the upstream's end-to-end response headers (`Location`,
`Set-Cookie` ×N, `Cache-Control`, `ETag`, `Content-Encoding`, …) cross, so redirects, cookies
and caching work through it; hop-by-hop (`Connection`, `Keep-Alive`, `Transfer-Encoding`, `TE`,
`Trailer`, `Proxy-*`) are dropped. Request side: end-to-end headers cross (incl. `Accept-Encoding`
— the upstream may compress and the bytes pass untouched), `Host` becomes the upstream's, and the
edge sets `X-Forwarded-For` (the client's own chain only if it came from a `trust proxy` peer,
plus that peer), `X-Forwarded-Proto` and `X-Forwarded-Host`. Response headers the upstream names
in its `Connection` header are dropped. A request with more than one `Host` is a 400. A malformed
upstream response (control byte in a header) is a `502 proxy error: …` — never a panic, the edge
stays up. WebSocket over HTTP/2 (RFC 8441) does not tunnel (h2 clients don't send `Upgrade`).

### Behind nginx, Caddy or a load balancer — `trust proxy` (v0.6.42+)

The client's IP, scheme and host travel in `X-Forwarded-For`/`-Proto`/`-Host` — headers any
client can also send. Synsema keeps them **only when the TCP peer is listed in `trust proxy`**;
from anyone else they (and `Forwarded`) are removed before the program, `ip of request`, the
rate limit, the generated URLs or a `proxy to` see them.

```
serve on 8080
    trust proxy ["127.0.0.1", "10.0.0.0/8"]   -- addresses or CIDRs of YOUR proxies (or --trust-proxy)
    route "GET /whoami"
        give {"ip": ip of request}            -- the real client, not the proxy
```

The trusted proxy must **set** (not pass through) `X-Forwarded-Proto` and `-Host`, or a client
can still inject them through it (nginx: `proxy_set_header X-Forwarded-Proto $scheme;`).
`Forwarded` (RFC 7239) is dropped, not parsed. Without `trust proxy`, behind a proxy every
request looks like it comes from the proxy (one rate-limit bucket for everyone).

### A tunnel in Synsema — `proxy to` a pipe end (v0.6.42+)

`pipe()` gives two connected byte ends; `proxy to` one of them makes the engine speak HTTP over
it, and whatever holds the other end carries the bytes anywhere — here an agent copies them to a
local service over TCP (a tunnel product with accounts and quotas is written the same way, in
Synsema, on these primitives):

```
require serve(8080)
require net("127.0.0.1:3000")

agent Bridge
    require net("127.0.0.1:3000")
    let svc be tcp_connect("127.0.0.1", 3000)
    let live be true
    while live
        let m be select({"pipe": peer, "svc": svc}, 20)
        when m == nothing
            set live to false
        otherwise when m["type"] == "close"
            set live to false
        otherwise when m["name"] == "pipe"
            tcp_send(svc, m["data"])
        otherwise
            pipe_send(peer, m["data"])
    tcp_close(svc)
    pipe_close(peer)

serve on 8080
    route "GET /*path"
        let p be pipe()                       -- one pipe per request
        spawn Bridge with peer = p["b"]       -- the agent takes one end…
        proxy to p["a"]                       -- …the engine speaks HTTP (SSE, WebSocket too) over the other
```

An end can be handed to another interpreter (a route → an agent, a request → a `socket` route);
the first one that uses it owns it. An end nobody takes is closed after 60 s without activity on
its pair; a program can have at most 4096 ends waiting to be taken. See builtins.md § Tunnels.

**Proxying a whole site?** `route "GET /*path"` does **not** match the root `/` (the wildcard
needs ≥1 segment) — declare `route "GET /"` as well, and one route per method you forward
(GET, POST, …). Full multi-site edge recipe in [deploy.md](deploy.md) ("Multiple sites on one host").

### Production static files

The `static` mounts get production behavior automatically:
- **ETag** + `304 Not Modified` on `If-None-Match`.
- **Range** / `206 Partial Content` (+ `416` on invalid range) for media.
- **gzip** when the client sends `Accept-Encoding: gzip` (compressible types).
- **`Cache-Control`** via the mount's `cache "<spec>"` clause (see the static section).

**Dynamic responses gzip too**: `render()`/`html()`/`content()`/JSON bodies ≥ 1 KB
of a compressible type are gzip-compressed automatically when the client accepts it
(`Vary: Accept-Encoding` included; SSE, 204/206/304 and already-encoded bodies are
skipped).

---

## Template composition (layouts, named slots, includes with props)

`render()` templates compose, so you don't duplicate the page chrome (head, nav, footer):

- **`{ include "partials/nav.html" }`** — inline another template at this point. It renders
  with the current data (and any surrounding `each` loop variables).
- **`{ include "partials/card.html" with {"title": t} }`** — a component with **props**:
  the partial sees ONLY the props map (plus tasks/globals) — fully isolated.
- **`{ layout "layouts/base.html" }`** — declared at the top of a page. The page's output is
  rendered, then injected into the layout where the layout has **`{ slot }`**. Layouts can
  themselves declare a layout (nested). The slot content is inserted raw (already rendered).
- **Named slots:** the layout declares `{ slot "head_extra" }`; the page provides
  `{ fill "head_extra" }…{ end }` at its top level. Unfilled named slots render empty
  (optional extension points); a `fill` without a `layout` is an error.

A base layout:
```html
<!DOCTYPE html><html><head><title>{ title }</title>
<link rel="stylesheet" href="/assets/style.css">
{ slot "head_extra" }</head>
<body>
  { include "partials/nav.html" }
  { slot }
  { include "partials/footer.html" }
</body></html>
```
A page that uses it:
```html
{ layout "layouts/base.html" }
{ fill "head_extra" }<style>{ raw } .wrap { max-width: 60rem; } { end }</style>{ end }
<main class="wrap"><h1>{ title }</h1> ... </main>
```

Recommended project structure: `layouts/`, `partials/`, `pages/`, `static/` (CSS/JS),
`content/` (markdown/content sources). Paths are cwd-relative and traversal-safe —
**including `include`/`layout` paths inside templates** (they resolve against the
working directory, not against the including template).

**Every template read from disk needs `file.read` (v0.6.45+)** — the page `render()` opens and
each `{ include }` / `{ layout }` it pulls in. A missing grant names the file:
`Capability not granted: file_read("templates/partials/nav.html") — … add require file.read(…)`.
Grant the template tree once:

```synsema
require file.read("./templates/**")     -- pages, layouts and partials under ./templates
let page be render("templates/page.html", {"title": "Home"})
print(body of page)
```

Templates bundled in a `synsema build` binary need no grant.

**content() and CSS:** a `content()` page's HTML is wrapped in `<main class="prose">` and
can declare a stylesheet via page meta (`{"stylesheet": "/assets/style.css"}`) — head-only,
so the Markdown/JSON representations for agents stay clean.
