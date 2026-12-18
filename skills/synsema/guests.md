# Guests — Synsema inside a host with its own wasm ABI (Vela / Horizen)

> **Historical Vela adapter.** New releases omit the Vela guest. Use a matching historical tag for an existing deployment. For other TEEs see [attestation.md](attestation.md).

Read this when the user writes a **Vela app** in `.syn`, a **client** that talks to it, a **trigger
contract** for it, or wants Synsema inside another host that instantiates a wasm module and calls
its own exports (not a WASI command, not the `synsema_host` imports). Everything below was read
from HorizenOfficial's code (`vela`, `vela-common-go`, `vela-nova`, `vela-starterkit`, v0.2.0) and
verified against the starter kit running in Docker; nothing is a guess. Repo:
`packages/guests/vela/` (README = the contract), `tests/vela_guest.probe.mjs`.
**Starter kit (private transfers):** `github.com/SYNSEMA/vela-transfers` (template repo; the app is private transfers with an invoice and a public receipt each) — app + tests, the client, `scripts/build.sh` / `smoke.mjs` / `devnet.sh` / `e2e.sh`, CI that builds `app.wasm`. Point a user there first. The public devnet `devnet.synsema.app` hands a token by command: `vela_client.syn -- devnet` writes the VELA_* lines into .env (or `curl -X POST https://devnet.synsema.app/token`); the token brings an account of its own (10 000 ETH, `DEPLOYER_ROLE`, 100 000 TST — `VELA_SECP_KEY`; no nonce collisions with other users) and an admin desk (`VELA_ADMIN_URL`) that signs `allow-token <address>` / `allow-authority <appId> <address>` for the user (an auditor only for an app their account deployed) — the user's to run, never "ask someone"; no admin key leaves the machine, and a transaction signed by one of Anvil's ten built-in accounts is refused. The RPC there serves only the standard `eth_`/`net_`/`web3_` methods (no `anvil_*`/`evm_*`; HTTP only, poll); the answer also carries `wallet_conf` for `novaw`; `https://devnet.synsema.app/` shows the stack live.
**Private payroll:** `github.com/SYNSEMA/vela-payroll` — a complete app on the kit: private payroll in a stablecoin (the employer funds, `payrun <csv>`, one encrypted payslip per person, a public receipt per run, pull-payment withdrawals through the facilitator so people need no ETH, an auditor's report). Its client adds `fund` / `payrun` / `payslips` / `withdraw` / `pending` / `claim-for` with amounts in tokens (converted by text with `decimals()`), and its `scripts/devnet.sh` deploys + allowlists a test ERC-20 with `permit` locally. Verified on the devnet. Point anyone building payments, treasury or payouts there; every payee must be registered (AssociateKey) before the run that pays them.
**Payment policy engine:** `github.com/SYNSEMA/vela-policy-engine` — policy inside, LLM outside: an agent proposes payments with its own key, the enclave applies the owner's policy (proposers, payees + caps, `max_auto`, allowance) and pays through `TreasuryTrigger.sol` (withdrawal to the trigger + app event `abi(bytes16 id, address payee, address token, uint256 amount)`; TRUSTPROCESS `abi(id, uint8 outcome)` settles or refunds) or holds for `approve`/`reject`. `agent.syn` (the standalone worker) reads `inbox/`; `client/vela_lib.syn` is the protocol as a module (`use "./client/vela_lib.syn" as v`; a module has no `require` and cannot be imported from a parent directory). Point anyone building agent payments, spend policies or treasury ops there.
**Dark pool:** `github.com/SYNSEMA/vela-dark-pool` — a dark pool for block trades (mechanically a sealed-bid batch auction): bids `(quantity, total)` encrypted to the enclave, matching inside (uniform or pay-as-bid; rank by cross-multiplication, NEVER `/` on big integers — it goes through a float; the kit's `div_floor` = long division on the digits, which `a // b` does exactly since v0.6.29), settlement from escrow as pull-payments, losing bids never revealed, public `opened`/`cleared` app events with no bidder in them. Point anyone building OTC blocks, token sales or private order matching there.
**The kits are web apps:** each recipe's entry is a console (`web.syn`, `kind = web`, `synsema serve web.syn`): payroll (fund / onboard / pay run / payslips / payouts), policy engine (deploy with a trigger from `TreasuryTriggerFactory` — written when a Synsema program could not send a contract-creation tx; since v0.6.29 `evm_tx_create` can — policy / payees / propose / approve / reject / receipts), dark pool (the seller's desk + a desk per buyer), and the private transfers workbench (deploy / register / deposit / any payload / events / users via the facilitator / reports). On synsema.com the project's env is provisioned at creation from `[provision] env_url = "https://devnet.synsema.app/token"` in `syn.toml` (token, addresses, keys, `VELA_TRIGGER_FACTORY`); declared `[secrets]` are stored as secrets. The library signs as any key the console custodies (`send_tx_as` / `submit_as`) or submits for it through the facilitator (`submit_for_with`; an ETH deposit cannot go through the facilitator — give the account ETH and let it deposit itself). The guest module comes from the release (`embed_lib.syn`: `release_guest(tag)` via `http_bytes` following redirects by hand, `embed(guest, program, name)`), cached on the volume. Templates: literal CSS/JS/JSON braces go inside `{ raw } … { end }`. A full devnet answers a deploy with `MaxNumOfApplicationsExceeded` (the kit's ProcessorEndpoint allows 10 apps; `devnet/admin.syn -- max-apps` raises it).

**The two-axis rule.** Client axis (Synsema talking *to* X): only protocol primitives with a public
spec enter the stdlib, named by family (EVM, WebCrypto), never by company. Host axis (Synsema
running *inside* X): the engine keeps one generic ABI (`synsema-wasm-web`: `synsema_call`), and each
host is a thin adapter in `packages/guests/<host>/` with the `.syn` embedded. Nothing enters
`engine/crates`; a company's name lives in that directory only.

## Your program → a module (no compiler); the adapter (Rust)

An app author NEVER needs Rust. Every release ships `synsema-vela-guest.wasm` (the interpreter as a
Vela guest) with an **app slot** — a fixed 512 KB (524 288 bytes) data block with a header.
`packages/guests/vela/tools/embed.syn` (in the kits: `scripts/embed.syn`) finds it in the file and
overwrites it with your app in a second; the kits' `scripts/build.sh` downloads the release asset once
and runs it:

```sh
synsema test app/app.syn                                                         # the app, natively (same code runs in the enclave)
synsema test --labels --cap-set stdout,declassify=app app/app.syn                # …with the guest's exact rules (labels on, its ceiling)
synsema run scripts/embed.syn -- synsema-vela-guest.wasm app/app.syn build/app.wasm   # what scripts/build.sh does
node scripts/smoke.mjs build/app.wasm                                            # optional; Node 20 or 24+ (NOT 22, see below)
```

**An app with packages (v0.6.58+).** Since v0.6.58 the slot is `SYNSEMA.APPSLOT2`: magic (16 bytes) ·
the bundle's length (u32 LE) · a `synsema build` bundle · 0x20 filler, so a bundle fits in up to
524 268 bytes. A plain `.syn` given to `embed.syn` becomes a one-file bundle (nothing changes for you).
An app that uses packages (`use "tok"`, its `synsema.json`, `synsema get` — modules.md) goes in as
what `synsema build` makes with the guest as the engine:

```sh
synsema build app.syn --engine-binary synsema-vela-guest.wasm -o app.built        # program + synsema.json + packages, hashed
synsema run tools/embed.syn -- synsema-vela-guest.wasm app.built app.wasm
# app.wasm: 11440108 bytes, the bundle of app.built (1342 bytes in the slot), sha256 …
synsema run tools/verify.syn -- app.wasm --release <tag> --source app.built [--extract out]
```

- The guest mounts the bundle like a built binary: packages come only from it (no cache, no network),
  each checked against its hash. Measured under Node's WASI: a `deploy` that returns
  `tok.greet("vela")` from a package answered `{"greeting":"hello vela"}`.
- `embed.syn` refuses a built app that bakes a ceiling (`embed.syn: the bundle bakes a ceiling
  (--sandbox or --cap-set); here the host sets it: build without it`) or `--serve`/`--audit` (`embed.syn:
  the bundle bakes --serve or --audit, which only a native binary applies: build without them`) — the
  guest would refuse it at deploy. An app plus packages larger than the slot: `the app and its bundle
  are N bytes; the app slot holds at most 524268`.
- **Tools and guest of the same release** (breaking): the new `embed.syn` against a v0.6.57 guest →
  `embed.syn: this guest has no package slot (APPSLOT2); use the guest of v0.6.58 or newer`; the
  v0.6.57 `embed.syn` against the new guest → `no app slot in this module: it needs a guest from
  Synsema v0.6.23 or newer …` (misleading: it means "use the new embed.syn"). The new guest still
  runs a module embedded the old way (`SYNSEMA.APPSLOT1`), and an already deployed `.wasm` keeps
  working (it carries its own slot). The published guest's hash changed with the slot.
- `verify.syn` reads both slot formats, lists every file and package of the slot with its sha256, and
  `--extract <dir>` writes the whole tree (packages under `pkg/tree-sha256-<hex>/`). `--source
  app.built` compares bundle against bundle (every file, `synsema.json`, every package and the
  manifest except `built_at`: a rebuild from the same source passes) → `VERIFIED: the release's
  interpreter, with exactly the app of app.built in its slot`. `--source app.syn` compares the main
  program only, so with packages it fails: `source: identical to the main program, but the slot also
  carries 1 other file(s) and 1 package(s) that a .syn does not cover: pass the built app (synsema
  build … --engine-binary … -o app.built) as --source`. Usage: `synsema run verify.syn -- app.wasm
  (--release <tag> | --asset <guest.wasm>) [--source app.built|app.syn] [--extract <dir>] [--audited
  <sha256>] [--cache <dir>]`. It also refuses what the engine would not load (entry names not in normal
  form or repeated, a package twice, a malformed package index, bytes after the section) and fails a
  package whose minimum `synsema` is above the `--release`.
- **Recursion in the guest:** it always runs with labels, so a recursive task reaches at most **150**
  calls counting the exported task (measured: `f(148)` from `deploy` answers, `f(149)` is
  `ERR runtime_error: Runtime error: maximum recursion depth exceeded`), fewer the deeper its body
  nests. Natively the same app reaches 3000: write loops, not deep recursion, in a guest app.

Only when changing the ADAPTER itself (packages/guests/vela):
```sh
rustup target add wasm32-wasip1
# FROM THE REPO ROOT, on Linux or WSL (v0.6.48+). Builds AND stubs the WASI imports Vela refuses; the
# STUBBED file IS the module — what the probes load, what the release publishes, what `embed.syn` fills.
bash packages/guests/vela/tools/build.sh my_guest.wasm   # ≈ 10.7 MB stubbed (unstubbed ≈ 11.1 MB in engine/target/wasm32-wasip1/wasm/); 2–5 min, LTO; imports: 23 -> 6
SYNSEMA_VELA_APP=/abs/path/app.syn bash packages/guests/vela/tools/build.sh my_guest.wasm   # fill the slot at build time (a relative path is read from packages/guests/vela)
cd packages/guests/vela
node ../../../tests/vela_guest.probe.mjs <the STUBBED .wasm>   # WASI ≈ the Executor: imports, exports, every entry point, formats, determinism, memory
cd tests/wasmtime-go && go run . <the STUBBED .wasm>   # wasmtime-go v1.0.0 = the Executor's exact runtime (needs Go + a C compiler)
cargo test --target <host triple>                      # unit tests — the crate's DEFAULT target is wasm, a bare `cargo test` builds a .wasm it cannot run
```

**Rebuilding the published hash (v0.6.48+).** `tools/build.sh` is the one recipe CI, the release
and the README use: it remaps the source paths Rust leaves in the module
(`--remap-path-prefix=<repo>=/synsema`, `<CARGO_HOME>=/cargo`, through `--config`, because
`RUSTFLAGS` would replace the guest's 64 MB stack flag), and the guest's workspace is the repo root's
`Cargo.toml` (lockfile `./Cargo.lock`). So a checkout of the tag rebuilds the release's
`synsema-vela-guest.wasm` byte for byte **from any folder and any `CARGO_HOME`, on Linux or WSL**.
Native Windows cannot: the paths inside the module keep `\`, and the script refuses to run there
(Git Bash, MSYS, Cygwin), as it does with `RUSTFLAGS` set. A hand-written `cargo build` inside
`packages/guests/vela` does not reproduce the hash. The release's `guest-reproducible` job checks
this on two runners, one from another folder and another `CARGO_HOME`; it warns, it does not fail.

The guest always targets `wasm32-wasip1` (`.cargo/config.toml`): Vela's linker defines WASI only,
and `print` becomes the Executor's log (`INF …`) — which under Nitro is written **outside** the
enclave, so it is a public sink: with information-flow labels on (the guest always turns them on)
`print`, `show` and `log` are refused with `label_violation` when they run under a private branch,
because the number of lines is not redactable even when the value is. Printing a private value
from public control flow still works and still shows `private(app)`. Since v0.6.45 the same rule
covers a `require` (in a private branch, or with a private scope) and the operations that write the
audit log (`sign` and the signing builtins, `spend`, `reveal`, wallet operations): under a private
branch they are a `label_violation` — declare capabilities at the top and decide signing with a
public value ([labels.md](labels.md)). Vela's upload limit is 50 MB.

**Publishing = `declassify` under the guest's ceiling (v0.6.46+, v0.6.49+).** `app` is the only
principal in the guest (`ctx["state"]`, `ctx["payload"]` and what derives from them are private to
`app`), and `declassify` is a capability: the guest runs every app under `stdout,declassify=app`,
and the app declares it in its preamble, `require declassify("app")` (v0.6.49+, like `require net`).
Then the app's own data (the outcome code in `error`, an app event, a withdrawal receipt) can be
published; a value private to any OTHER principal (one the program made with `private(x, "other")`)
cannot. **Breaking in v0.6.49:** an app written for v0.6.48 has no such line, and on the v0.6.49
guest each of its `declassify` calls is a `label_violation` (no request applies): add the line. The
shipped `app.syn` and the example apps already have it.

**What a failure looks like on chain and in the log (v0.6.47+).** The Executor's log is written
outside the enclave, so it never says where a label cut fell (a private value can choose which of N
sites fails):

| What happened | On chain | The Executor's log |
|---|---|---|
| any cut by the flow checker: a private value in a public field (`app_events`, `withdrawals`, `error`), a `declassify` the ceiling does not grant, a runtime error on private data (`decimal("abc")` on the payload), `print` under a private branch | `{"error": "label_violation"}`, nothing applied | one fixed line: `ERR label_violation: the flow checker stopped the run; what failed and where stay in the enclave` |
| a runtime error that touches no private data (e.g. a malformed address the adapter rejects) | `{"error": "runtime_error"}` | `ERR runtime_error: <the message>` |

Before v0.6.47 the log named the path (`app_events[0].data is private to app …`) and a refused
`declassify` or an error on the payload answered `runtime_error`. To see what failed, run the
app's tests natively **without** the ceiling, `synsema test --labels app/app.syn`: that run is
yours, so the error names the site and the fix (with `--cap-set` it shows the fixed text, as in the
enclave). Without the ceiling every `declassify` is granted, so check a refused `declassify` with
the ceiling and the rest without it ([labels.md](labels.md) § What a cut shows, and to whom). Test
with the guest's exact rules natively: `synsema test --labels --cap-set stdout,declassify=app app.syn`
(the shipped `app.syn` uses `private(...)` in its tests: without `--labels` they fail with
`private: labels are off; run with --labels or serve --attested`).

Node probe = Node 20 or 24+, **never 22**: Node 22.x segfaults intermittently inside V8 while
running this module (concurrent tier-up race; 22.23.2 on Linux crashed 1 run in 3, 20 and 24
never; `node --no-wasm-dynamic-tiering` is the workaround). Host bug, not guest: wasmtime-go
v1.0.0 (the Executor) is unaffected — CI runs both probes.

## The `.syn` contract (one task per export, one map in, one map out)

| Vela export | task | `ctx` | returns |
|---|---|---|---|
| `deploy(appId, params)` | `deploy(ctx)` | `{app_id, kind: "deploy", params}` — `params` = constructorParams JSON decoded, `nothing` if empty | `{state, policy?, fuel?}` (`state` required; `policy` = the output policy below, which the adapter stores inside the state under `_vela`) |
| `load_module(appId)` | `load_module(ctx)` → falls back to `deploy` with `params: nothing` | `{app_id, kind: "load_module", params: nothing}` | `{state, fuel?}` — cache warm-up after an Executor restart, the state is **discarded**; if the fallback `deploy` errors (it needed params) the adapter answers an empty state with `WRN` (an error here would leave the app unloadable) |
| `deposit(appId, sender, token, value, state)` | `deposit(ctx)` | `{app_id, kind: "deposit", sender, token, value, value_hex, state}` — addresses `0x`+40 hex lowercase; `value` exact **decimal text**, `value_hex` `0x…`; `state` = previous state decoded from JSON (text if not JSON) | `{state?, events?, app_events?, fuel?, error?}` |
| `process_request(…, type 1)` | `process(ctx)` | `{app_id, kind: "process", request_type: 1, sender, payload, payload_hex, state}` — `payload` decoded from JSON (or text), `payload_hex` the raw bytes | `{state?, events?, app_events?, withdrawals?, fuel?, error?}` |
| `process_request(…, type 2)` (deanonymization) | `deanonymize(ctx)` → falls back to `process` | same, `kind: "deanonymize"`, `request_type: 2` | `{report, state?, fuel?}` — `report` **required** on type 2; on any other type a report is dropped with `WRN` (Vela fails the request otherwise) |
| `trusted_request(appId, payload, state)` (TRUSTPROCESS) | `trusted(ctx)` → falls back to `process` | `{app_id, kind: "trusted", request_type: 4, sender: nothing, payload, payload_hex, state}` — the payload is what the trigger's `getTrustProcessPayload` returned: **ABI bytes in clear** → `abi_decode(types, hex_bytes(ctx["payload_hex"]))` | like `process`, and emit **no `app_events`** (an app event fires the trigger again; an empty one ends the loop) |

Never reaches the program: `AssociateKey` (type 3, the Executor registers the user's P-521 key +
seed itself) and a PROCESS with an **empty payload** (the Executor returns the state untouched
without calling the module; a deposit on that request still runs `deposit`). A deposit and a
process from the same on-chain request run back to back, the second on the state the first returned.

**Shapes in the returned map**
- `state` — any value: text as-is, anything else as compact JSON in the program's key order
  (deterministic). Omitted or `nothing` on deposit/process = unchanged, byte for byte.
- `events` — `[{user: "0x…", subtype?, data?}]` → encrypted for `user` by the Executor. **`user`
  must have registered a P-521 key** (`novaw registeruser` / the client's `register`), or the
  Executor fails the WHOLE request (`CodePubKeyNotRegistered`, code 9). A missing `subtype` = 32
  zero bytes (for a user with a seed the Executor overwrites it with an HMAC of the seed anyway).
- `app_events` — same without `user`: public, indexed by the subgraph, handed to a trigger contract.
- `subtype` — `"0x"`+64 hex, **or a label ≤ 32 bytes** (`"execute_requested"`) left-aligned and
  zero-padded (the starter kit's `subtypeToBytes32`, what a trigger contract compares against).
- **Bytes fields** (`state`, `report`, an event's `data`): first found wins — `<field>_hex`
  (`"0x…"`, exact bytes: what a contract `abi.decode`s), `<field>_base64`, or `<field>` (text
  as-is / map as compact JSON). A Synsema `bytes` value put in `data` would be JSON-encoded as
  base64 text — use `data_hex`.
- `withdrawals` — `[{token?: "0x…", to: "0x…", amount}]`; `token` defaults to ETH (zero address);
  pull-payment: the recipient later `claim`s on the ProcessorEndpoint. In a trigger app, `to` is
  the trigger contract and the matching app event carries the call.
- `amount`, `fuel`, `value` — decimal text (`text(n)`) to stay exact at 256 bits; a JSON int or a
  `0x…` text is accepted too; rendered as Vela's `Uint256` hex.
- `error` — non-empty text fails the request with that message (nothing applied). A runtime error
  does the same with the engine's message. Never a trap.
- `fuel` — declared, or the interpreter's deterministic `steps()`. Vela charges
  `fuel × EXECUTOR_FUEL_PRICE_PER_UNIT` (≥ `MIN_FEE_PER_REQUEST`, 10 wei in the kit) against the
  request's `maxFeeValue` and **fails the request if it doesn't cover it** — `steps()` is a few
  hundred per call, `novaw` reserves 100 wei by default: declare constants (the reference app uses
  5/20/35/50) or reserve more.

**Determinism.** The program runs under the ceiling `stdout,declassify=app` (v0.6.46+; before,
`stdout`): no `now()`, `random()`, `token()`, network, files, LLM (the Go reference app stamps `time.Now()`; here that line cannot compile in).
Maps keep insertion order, JSON is emitted in that order — the same input gives the same bytes
across runs and instances (verified: 5 processes, identical hashes). Available: types, JSON,
`decimal` (exact, 28 digits), `bytes_to_int`/`int_to_bytes` (exact 256-bit), `keccak256`,
`sha256`, `abi_encode`/`abi_decode`, `match`, `try`/`recover`, `test` blocks, `int`/`hex`/`//`.
**Numbers in JSON**: a decimal/big int is written as a bare JSON number. Before v0.6.29 it came
back as a float above 2⁵³; since v0.6.29 `json_decode` keeps integers of any size exact (a number
with `.` or an exponent is still a float) — keeping amounts as **text** in the state (`text(n)`, or
Uint256 hex) and converting on use stays the portable choice. Hex: Go's `Uint256.ToHex` form
(`"0x…"`, no leading zeros, `"0x0"`) is exactly `hex(n)`, and `int("0x…")` reads it back
(v0.6.29+; the kit's `hex_to_int`/`int_to_hex` in `examples/payment_app.syn` predate them).
`bytes(h, "hex")` accepts a `0x` prefix since v0.6.29 but still needs an even length.

## The output policy — what the CHAIN can see (engine v0.6.24+)

Labels keep the data inside the enclave. They do **not** hide the *shape* of what comes out, and on
a public chain the shape is readable by everyone: how many events a request emitted, how long they
are, whether the state root moved. `deploy` returns an optional `policy` and the adapter enforces
it on every later request.

```synsema
task deploy(ctx)
    give {"state": {"total": 0},
          "policy": {"reject": "private", "events_pad": 256, "events_min": 2}}
```

| key | value | what it closes |
|---|---|---|
| `reject` | `"private"` \| `"public"` (default) | on a **process** request only, an `{"error": …}` the app returns becomes a **successful** result — no withdrawals, no app events, the state the app sees unchanged — with one encrypted event to the sender carrying `{"rejected": <code>, "detail": …}`. On-chain the request just succeeded. Never for `deposit` (a failed deposit must fail, or the contract holds funds with no balance), `trusted` or `deanonymize`, and never for `runtime_error`/`invariant_violation`, which stay public |
| `events_pad` | integer ≥ 1 (bytes) | every private event whose `data` is a JSON object is padded with a `"_"` key of spaces up to the next multiple of N, so length stops being a channel. Clients ignore `_` |
| `events_min` | integer ≥ 0 | filler events to the sender until the request carries at least K — a transfer (2 events) and a withdrawal (1) stop being distinguishable by count. Needs a sender; a `trusted` request has none (`WRN`) |
| `state_pad` | integer ≥ 0 (bytes), default **256** under `reject: "private"` | pads the whole state to the next multiple of N, so an accepted and a rejected request return states of the **same size**. `0` turns it off by hand |

**Two things about the state that will bite you if you assume otherwise.**

- **`_vela` is reserved.** The adapter stores the policy there, as the **last key** of the state
  (the state must be a JSON object for this). The app never sees it: `ctx["state"]` arrives without
  it and it is put back on the way out. Do not write a key called `_vela`, and do not assume the
  state you returned is the state that goes on-chain byte for byte.
- **The state root moves on every transition.** `_vela` carries a counter `n` that goes up on
  *every* request. Without it, `reject: "private"` hid nothing: a rejected request returned the
  previous state byte for byte, so "the root did not move" *was* the rejection signal — and with
  `state_pad` off, the state's **length** recovered the exact amount of a sealed bid in 49 replays.
  If you compare states in a test, compare what the app sees, not the raw bytes.

**And one limit, stated.** Under `reject: "private"` the reason still reaches the sender, encrypted
by the Executor. That encryption is Vela's, not ours. If you cannot rely on it, run with
`reject: "public"`, or keep the detail out by returning `{"error": code}` with no `error_detail`.

The full table, with the `WRN` each degraded case logs, is in `packages/guests/vela/README.md`.

## Vela facts the adapter encodes (so you don't have to re-read Go)

- Request types (`vela/pkg/common/types.go`): `Deploy` 0, `Process` 1, `Deanonymize` 2,
  `AssociateKey` 3, `TrustProcess` 4. 4 goes to the `trusted_request` export (missing export =
  failed request), 3 is handled by the Executor, 1/2 go to `process_request`. `submitRequest`
  refuses 0 and 4; a deploy has its own entry points.
- Inputs: raw bytes via `allocate` (`ptr = 0` when empty): 20-byte addresses, `big.Int` big-endian
  value, JSON text for state/payload/params — except a TRUSTPROCESS payload (ABI bytes). Output:
  `[u32 LE length][JSON]`, freed by the host with `deallocate(ptr, 4+len)`. Result JSON uses Go's
  tags: `state`/`report`/`data` base64, addresses `0x…`, `Uint256`/`Big` as quoted lowercase `0x…`
  without leading zeros (`"0x0"`; at least one digit), `eventSubType` an array of 32 numbers,
  `appEvents`/`withdrawals` arrays, non-empty `error` = failure.
- The Executor: wasmtime-go **v1.0.0**, `DefineWasi()` only, never calls `_start`, caches the
  instance, one request per block, 30 s communication timeout, no metering (fuel is
  self-declared), memory ≤ 2 GB. Rust's default wasm features are accepted as built.
- Encryption (`vela/pkg/crypto/cipher.go`): payloads and events = `nonce(12) ‖ AES-256-GCM(key,
  data)`, no AAD, `key = HKDF-SHA256(ECDH-P-521 shared X, no salt, no info, 32)` between the
  user's P-521 key and the Executor's communication key (`TeeAuthenticator.getPubSecp521r1()`,
  133 bytes uncompressed). AssociateKey payload = user P-521 public (133) ‖ encrypted seed (93)
  = 226 bytes (133 alone is accepted); seed = `secp256k1_sign(keccak256("subtype-key-v1"))` (65
  bytes); per-user event subtypes = `HMAC-SHA256(seed, byte(i))`, i = 1..50. Reports are encrypted
  for the requester's registered key.
- Trigger cycle (`4_trigger-contract-app.md`): `process` returns a withdrawal to the trigger + ONE
  app event with the ABI call; during `stateUpdate` the ProcessorEndpoint claims the ETH into the
  trigger, calls `execute(appEventData)`, `withdraw()` sweeps what's left, `getTrustProcessPayload`
  returns bytes → if non-empty a TRUSTPROCESS is enqueued (priority queue, `maxFeeValue = 0`, no
  sender) → `trusted_request`. The guard `appEventData.events.length == 0 → ""` ends the loop.
- On-chain: `deployapp` needs `DEPLOYER_ROLE` (Anvil #0 in the kit); `requestreport` needs
  `AuthorityRegistry.checkAuthorityIsAllowed` → `DefaultAuthority.addAllowedAuthority(appId,
  addr)` from the admin (revert `AuthorityNotAllowed` otherwise); ERC-20 only if in
  `TokenAllowlist` (`addAllowedToken`, ADMIN role); multi-app works in 0.2.0 (each deploy gets its
  own applicationId from the requestId).

## What ships in `packages/guests/vela/`

| Path | What | Tests |
|---|---|---|
| `app.syn` | private ledger: balances per account/token, transfers, withdrawals with a public **ABI receipt** (`app_events` + `data_hex` + label subtype), deanonymization report, a `trusted` task decoding `(address,address,uint256)` from `payload_hex` | 10 (`synsema test --labels`); drives the Node probe |
| `examples/payment_app.syn` | Horizen's Private Transfer app (`vela-nova` `payment_app`) in Synsema, **wire-compatible with the `novaw` wallet** (same payload instructions, event bodies with `balance` in Uint256 hex, `allowedTokens` deploy params, `balances`/`tx_history` reports, keccak invoice receipts). No timestamps (no clock in the enclave) — `tx_history` filters by address | 10 (`--labels`) |
| `examples/trigger_app.syn` | execution pool for the trigger cycle: `execute` locks funds, withdraws to the trigger, emits `execute_requested` with abi `(bytes16,address,uint256,bytes)`; `trusted` decodes `(bytes16,uint256,uint8)`, credits the remainder, clears the lock; no app events on the way back | 8 (`--labels`) |
| `examples/trigger/` | `src/PoolTrigger.sol` (extends `AbstractTrigger`), `foundry.toml`, `build.sh` (clones `HorizenOfficial/vela` v0.2.0 — BSL, never vendored — and `forge create`s with the deployer key); only `IERC20` is a stub | — |
| `examples/erc20/` | `src/TestToken.sol` (minimal ERC-20 **with EIP-2612 `permit`**), `build.sh` (deploy + `addAllowedToken`) | — |
| `examples/client/vela_client.syn` | the client, below | 15 |
| `tests/wasmtime-go/` | Go probe on wasmtime-go v1.0.0 | — |
| `src/lib.rs` | the adapter | 4 (`cargo test --target <host>`) |

## The client: `examples/client/vela_client.syn`

`novaw` only speaks the payment app's payload; every other app needs its own client. This one does
everything a client can do, natively, with the builtins from v0.6.20 — no Go, no TS. Config in
`.env` (`.env.example`): `VELA_RPC_URL`, `VELA_PROCESSOR`, `VELA_TEE_AUTHENTICATOR`,
`VELA_AUTHORITY_URL`, `VELA_SUBGRAPH_URL`, `VELA_APP_ID`, `VELA_MAX_FEE` (wei), `VELA_SECP_KEY`
(hex; signs txs, pays), `VELA_P521_KEY` / `VELA_P521_PUB` (from `keys`), `VELA_USER_KEY`
(facilitator commands only).

| `synsema run vela_client.syn -- …` | Does |
|---|---|
| `keys` | a fresh P-521 pair printed for `.env` (`ecdh_keypair` + `reveal`) |
| `address` | the signing address (`VELA_SECP_KEY`) |
| `tee` | the Executor's P-521 key, read on-chain |
| `deploy <wasm> [params-json\|-] [trigger]` | multipart upload to `<authority>/deploy/upload` (`multipart_encode`), then `submitDeployRequest(0, descriptor)` or `submitDeployRequestWithTrigger(0, descriptor, trigger)`; `applicationId`/`requestId` from the `DeployRequestSubmitted` log; waits on the subgraph; tells you the `VELA_APP_ID` |
| `register` | AssociateKey (226 bytes) for `VELA_SECP_KEY`'s address |
| `deposit <amount> [token]` | ETH (wei) via `submitRequest` with an empty payload, or an allowlisted ERC-20 after `approve(processor, amount)` |
| `send '<json>' [wei]` | PROCESS: payload encrypted for the Executor; optional ETH deposit on the same request |
| `report '<json>'` / `report-download <id>` | DEANONYMIZATION (caller must be an allowed authority), then GET `/nonce` → EIP-191 signature of `chainId(8)‖appId(8)‖reportId(32)‖nonce(32)` → POST `/getreport` → decrypt → the guest's `report` (unwrapped from `reportDataBytes`) |
| `events [n]` / `app-events [n]` | your events (filtered by your 50 HMAC subtypes, decrypted) / the app's public events (label decoded when the subtype is one) |
| `status <requestId>` | the subgraph's `requestCompleteds` / `deployRequestCompleteds` row |
| `user` / `register-for` / `send-for '<json>' [amount token]` / `events-for [n]` | **facilitator** (`submitRequestFor`): the USER (`VELA_USER_KEY`, needs no ETH) signs an EIP-712 `RequestAuthorization` (domain `Vela`/`"0"`/chainId/endpoint, `nonce = getFacilitatorNonce(user)`) and, for an ERC-20 deposit, an EIP-2612 `Permit` under the token's domain; `VELA_SECP_KEY` submits and pays gas + fee (`msg.value = maxFee`). Only ASSOCIATEKEY and PROCESS; the deposit can only be an ERC-20 (never ETH) |

Every request waits for `RequestCompleted` through the subgraph (`status != 0` → the error code
and message). The pure parts have tests (`synsema test vela_client.syn`): cipher round trip, seed
and subtypes, log parsing, calldata, EIP-712 digests.

## Local stack (starter kit v0.2.0) — the recipe that worked on Windows

- `git clone HorizenOfficial/vela-starterkit`, `cp dockerfiles/.env.dev dockerfiles/.env`,
  `docker compose up -d` (9 images ≈ 1.5 GB; internal network `dockerfiles_pes_network`; chain
  `:8545`, authority `:8081`, subgraph `:8000` published on localhost). Addresses written by the
  deployer: ProcessorEndpoint `0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9`, TeeAuthenticator
  `0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0`, TokenAllowlist `0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9`,
  DefaultAuthority `0x5FbDB2315678afecb367f032d93F642f64180aa3`. Anvil #0 = deployer/admin.
- `novaw-linux` (vela-nova release): not runnable straight from a Windows bind mount
  (`input/output error`) — `docker run --rm --network dockerfiles_pes_network --entrypoint sh -v
  <wallet>:/wallet -w /wallet postgres:14 -c 'cp /wallet/novaw-linux /usr/local/bin/novaw && chmod
  +x /usr/local/bin/novaw && novaw <cmd>'` with `MSYS_NO_PATHCONV=1` in Git Bash; `wallet.conf`
  points at `10.10.40.30:8545`, `10.10.40.40:8081`, `vela-skit-subgraph-node:8000`.
- `forge`/`cast` are inside `horizen/cce-chain:v0.2.0`. Build contracts in a container on the
  DEFAULT network with `RPC_URL=http://host.docker.internal:8545` (the chain container itself has
  no DNS for solc/GitHub downloads): `docker run --rm --entrypoint sh -v <dir>:/x -w /x -e RPC_URL=…
  horizen/cce-chain:v0.2.0 -c 'sh build.sh'`.
- Timing: deploy ≈ 12 s, a request ≈ 10–15 s, a TRUSTPROCESS round trip ≈ 25 s.

## Language gotchas met while writing guests and clients

- `to` is a reserved word — not as a parameter or variable name (`from` is a soft keyword, but
  avoid it too). After a `.` any word works since v0.6.29 (`tx.to`, `ev.from`, `ev.type`). Hex
  literals exist since v0.6.29 (`0xab`, `0b101`); a digit character is `int(ch)`; `index_of` also
  takes text (`index_of(s, piece)` → position or `nothing`). **Maps and lists are values** since
  v0.6.29: a task that `set`s inside the state it received changes its own copy, not the caller's
  — `give` the new state back (on older engines it mutated the caller's map, which bit tests that
  reuse a state).
- `ecdh_shared_secret`/`hkdf_sha256`/`aes_gcm_*` take keys as **bytes/secret bytes**: a hex key from
  `.env` is `as_secret(bytes(env("K"), "hex"), "K")` (a text `secret()` is the hex characters).
  The old `hmac_sha256(data, key)` stringified a `bytes` (wrap both in `as_secret` there); its
  v0.6.29 replacement `hmac(data, key)` returns the MAC as **bytes** (`hex(mac)` to show). `ecdh_keypair`'s
  private is labelled `ecdh_keypair.private` (`require reveal("ecdh_keypair.private")` to print it).
- `secp256k1_sign` returns `r‖s‖v` with v = 0/1; OpenZeppelin's `ECDSA.recover` and EIP-2612
  `permit` want 27/28 — `evm_signature(sig)` (v0.6.29+; before, add 27 by hand). `eip712_digest(domain, types, primary, message)` with the standard
  JSON shape (`{"Type": [{"name","type"}, …]}`, domain keys `name`/`version`/`chainId`/`verifyingContract`).
- `http_post(url, map)` sends JSON with the Content-Type; `bytes` bodies go raw; the response has
  `status`, `ok`, `body`, `json`, `headers`. `multipart_encode(parts)` → `{body, content_type}`.
  `require file.read` (no scope) for a path given on the CLI — since v0.6.45 `file.read("*")` is
  only the files of the working directory, so grant the folder you expect (`"./in/**"`) or no scope;
  `args()` needs no capability; `sleep` needs
  `time`; `secp256k1_sign` needs `sign("<secret label>")`.

## Adding another host

Copy `packages/guests/vela/`, rename the crate, read the host's contract **from its source** (exports,
signatures, how it writes inputs and reads results, which imports it provides, what it forbids),
write that at the top of `src/lib.rs` with file + version. Keep the shape: decode inputs → one ctx
map → `run_app(task, fallback, ctx)` → encode the task's map into the host's exact result. Pick
`wasm32-wasip1` when the host links WASI, `wasm32-unknown-unknown` only if it provides the
`synsema_host` imports. The ceiling is the determinism contract. Write the probe, wire CI, document
the `.syn` contract in the guest's README. If the generic ABI lacks something, add a documented
`synsema_call` operation useful to every host — never a host-specific export.
