# Changelog

- Upcoming releases pause only the Vela adapter. They omit `synsema-vela-guest.wasm` and its checksum. Existing releases remain available. Generic WASM, attested execution and blockchain APIs are unchanged. See [Vela compatibility](packages/guests/vela/PAUSED.md).

- Package top-level capability errors now explain that the operation must move into a task declaring the capability, even if another task already declares it.

Notable changes to the Synsema language, engine and tooling. The entries that matter most are the
**breaking** ones: a program that used to load and no longer does, or that behaves differently.
Each says what changed, why, and what to write instead.

Versions follow the release tags (`v0.6.24`, `v0.6.25`, …). Dates are the release date.

## v0.6.80

- Updated the engine lockfile to address five RustSec findings and refresh yanked dependencies.
- [Engine validation](engine/perf/RESULTS-v0.6.80.md) covers training, BPE, matrix workloads, HTTP concurrency and memory against previous development builds.

## v0.6.79

- Matrix products and batches use the calling thread for the last block. Windows avoids small two-way splits and favors concurrent requests for medium products on hosts with bitwise guarantees. Explicit thread budgets remain in effect.
- [Measurements, throughput and latency](engine/perf/RESULTS-v0.6.79.md).

## v0.6.78

- On Windows, the CLI commits large mimalloc pages on demand. This reduces private memory after HTTP bursts and during training. Explicit host settings still take precedence.
- The HTTP probe supports repeated bursts and worker counts. Allocator diagnostics distinguish freed and replaced layouts. [Measurements and trade-offs](engine/perf/RESULTS-v0.6.78.md).

## v0.6.77

- The VM can evaluate `(a - b) / n` and `exp(logits - mx)` in one pass for compatible contiguous f32 arrays when the difference is consumed immediately. Both paths preserve intermediate f32 rounding. Saving the difference, inserting a timer or enabling labels keeps the separate operations.
- The training benchmark accepts `--inline-softmax` to time centering and exponentiation together. [Results and per-run measurements](engine/perf/RESULTS-v0.6.77.md).

## v0.6.76

- Native code uses a bit mask for integer floor modulo by a positive constant power of two and a shorter call for proven integer indices. JIT modules declare helper groups on demand.
- Calls to tasks without arguments that return a literal can be inlined while preserving step accounting, cancellation and depth checks.
- CSV parsing resolves column types once per header. [Measurements and limitations](engine/perf/RESULTS-v0.6.76.md).

## v0.6.75

- The VM can keep locals in registers for spaced integer division when the divisor is definitely defined. Undefined names retain the comment hint.
- Native loops skip exhausted ranges and throttle repeated short exits from while loops. Native append releases owned argument temporaries before checking whether the list must be copied. Borrowed arguments take a separate compiled path.
- Native calls reuse argument storage. Performance diagnostics report generated code size and live allocation bytes.
- The instruction guard now also reports changes from the last recorded development version. The fixed budget and per-row approvals are unchanged.

## v0.6.74

- Keep compact lists in their original storage during indexed reads, same-type writes, get, count, count_missing, contains and slice. Homogeneous boolean results from append and apply use one byte per element. A mixed write converts the list to general values.
- Preserve compact storage through reverse, compatible insertions and concatenations, flatten and boolean sorting. Membership checks, index_of and join can read compact elements directly.

## v0.6.73

- Avoid temporary strings when indexing maps or updating nested entries with text and integer keys in the interpreter. Integer keys still use their canonical decimal spelling.
- Reuse the validated position on cached map writes and use the same decimal formatter for integer keys in the JIT and interpreter.

## v0.6.72

- Accelerate exp on contiguous f32 arrays with at least 64 elements on supported x86-64 CPUs. Blocks near rounding boundaries or outside the fast range use the scalar implementation. Other formats and architectures retain the existing path.

## v0.6.71

- Reduce f32 arrays directly for sum and max, including axis reductions. Sum keeps the original f64 accumulation order. Both operations avoid a full f64 copy and per-lane vectors.

## v0.6.70

- Add opt-in performance diagnostics for JIT compilation, execution regions, allocator requests and array copies. The normal CLI keeps diagnostics disabled.
- Add a [library benchmark suite](engine/perf/LIBRARIES.md) for BPE equivalence across Python, Node.js and Synsema, training matrix checks, packaged imports, labels, array sizes and authenticated loopback HTTP load.

## v0.6.69

- Update Curve25519 dependencies to address RUSTSEC-2026-0620 in the engine and Vela guest lockfiles. Sealed receipt v1 retains its RFC 9180 format.
- Add opt-in native ML-KEM-768 and ML-DSA-65 builtins and an agent credential example. Build the CLI with the Cargo feature `post-quantum`.
- Add hybrid TLS 1.3 key exchange for HTTPS/WSS and experimental ML-DSA certificate authentication with manual TLS.
- Add experimental hybrid sealed receipts (v2), optional ML-DSA signatures, and offline receipt verification against a trusted attestation policy. The standard release binaries omit the feature.

## v0.6.68 — 2026-11-26

- **Breaking: packages must declare `stdout`.** `print`, `show`, `log`, `eprint`, `term_write`
  and the prompt of `read_line("…")` written in a package need `require stdout` inside its
  tasks, like `time`, `random` and `stdin` since v0.6.61 — in addition to the program's grant
  and the host's ceiling. Put the `require` inside any task: the declaration is the whole
  package's, so it also covers its lambdas, the program callbacks it calls, the workers of its
  `parallel_map`, its mounted routes and a program it launches with `run_program`. The program's
  own grant (and the ambient one under `run`) no longer reaches a package that does not declare
  it. `get` records the declaration and an update that adds it needs the hash-bound `--accept`.
- The denial comes before the first byte and says what to add:
  ``Capability not granted: stdout — the package mudo does not declare it; add `require stdout`
  inside its tasks``. It is a catchable error: the program keeps its own output before and after.
  Under `serve` the route answers 500 with that text and the console logs only what was allowed.
- A package's top level never prints: its initialization runs with an empty domain, also when
  one of its tasks declares `stdout`. A task that reads with a prompt declares `stdin` **and**
  `stdout`; reading without a prompt needs only `stdin`.
- Not changed: the host ceiling (`--sandbox`, `--cap-set`) still rules over the declaration, a
  plain `sandbox` block still denies output, tokens and `sandbox under` still leave the
  process's `stdout` alone, labels rule as before, and the wasm host applies the same rule.
- **What this breaks.** A dependency that writes output without the declaration fails at its
  first `print`, `log` or `eprint` as soon as you upgrade, even when it only writes to stderr.
  Nothing in your program can allow it: there is no compatibility flag and no grant that reaches
  a package that does not declare. Its author adds `require stdout` to any task and publishes;
  you then take that version with the hash-bound `--accept` that `get --update` prints.
- **Limit: a package that only exports `routes` cannot write output.** It has nowhere to put the
  `require`: `require` is refused inside a `route`, inside the `routes` block and at the top level
  of a package (the same since v0.6.61 for `time`, `random` and `stdin`), until that gets its own
  release. Give the package any task that declares what its routes use: the declaration is the
  whole package's.
- **Limit: a program launched by a package with `run_program` prints only if the launching
  package declares `stdout`.** When it does not, the child's error reads ``add `require stdout` to
  the program's preamble`` and, once the child declares it, ``declared but above the host
  ceiling``: neither names the package. Declare it in the package's task that calls `run_program`.
- Cost, measured with cachegrind on the engine's gate code (release profile without cross-crate
  LTO), per operation: a call into a package that does not print adds 5 instructions; a call that
  prints one line adds 81; a line printed inside a package adds 10; a line the program prints
  adds 4. The gate is consulted once per package chain, not once per call, and the audit shows
  one entry per chain.

## v0.6.67 — 2026-11-22

- `synsema update` now recommends `npx skills add kitecosmic/synsema --skill synsema -g -y` to refresh the Synsema skill alone.
- `perf-guard` retains the current CI anchor across releases. Its output reports each row's cumulative change from that fixed anchor and its allowed limit. Deliberately accepted costs are recorded per row in `engine/perf/approved.json` as the exact instruction total from CI, with a reason; one more instruction later fails instead of being absorbed by a new anchor.

## v0.6.66 — 2026-11-20

Fast, composable table filtering, and a labels fix that closes a decision leak shared by every
builtin that consumes a callback result.

- **New builtins** (pure): `column_mask(t, "col", op, value)` builds a 1-D bool mask straight from
  the column block, without row maps — operators `<`, `<=`, `>`, `>=`, `==`, `!=`, `is_missing`,
  `is_present`; ordering a missing cell errors exactly like scalar Synsema unless you pass
  `missing = "exclude"` (only accepted for the ordering operators). `column_mask(t, "col",
  (cell) => …)` runs your predicate once per cell, in row order. `where(t, mask)` selects rows and
  returns a table with the same schema, row order, physical column types and nulls (an
  all-false mask keeps the schema with zero rows). A mask is positional: align it with the
  table's row order.
- **Why it's fast:** on the 3.53 M-row NYC taxi file, the read → filter → summarize pipeline went
  from 17.2 s with `where(t, (row) => …)` (which materializes row maps) to 5.9 s with two masks
  composed by `logical_and` (median of 3; peak RSS 3.6 GB → 2.6 GB). `where(t, (row) => …)` keeps
  its row-callback behavior; it is simply no longer the only option. `examples/table_filters/`
  ships a filter library written entirely in Synsema, imported by a demo app that runs native and
  wasm.
- **Labels — a callback that returns a captured private no longer decides in public.** A value
  like `let flag be private(true, "app")` returned from a predicate rode inside the value, and the
  builtins that unwrap callback results in Rust never registered its label: `where` (list and
  table), `every`, `some`, `count_where`, `find_first`, `transform`'s predicate, `index_of`'s
  callback needle, `sort_by`'s keys and the new `column_mask` produced public masks, counts,
  verdicts and sort orders decided by private data, and a non-bool private return named its type
  in the error ("predicate must return bool, got number"). Every site now records the label
  before using the result: masks, selections, counts and orders come out private (sinks redact as
  usual), and the type-naming error is withheld as a label violation. This predates v0.6.66 —
  v0.6.65 leaked the same way through `where`.
- **The `perf-guard` anchor was re-measured on CI** (`engine/perf/baseline.json`, from this PR).
  Four rows move on purpose: `s_each_list` +0.89 % (jit) and +0.31 % (vm) are the callback label
  guard itself — about six instructions per callback result, the price of a captured private not
  deciding in public; `a_args4` +0.50 % (jit) and `j_task_enter` +0.33 % (jit) come from
  registering one more builtin (`column_mask`): `BuiltinTask::new` +550 instructions and the
  glibc heap consolidation routes shift for everything the interpreter allocates after startup.
  The other 119 rows measure within budget.

## v0.6.65 — 2026-11-19

`parquet_read`, `parquet_scan`, `table(rows)` and the table operations now produce **tables**: a
columnar layout (one typed block per column, Arrow-style validity bitmap) instead of a list of row
maps. On the 1 M-row language fixture, `parquet_read` went from 1.24 s to 30 ms (parity with
polars) and its memory from ~155 MB to 13–17 MB — below pandas' 24 MB for the same table.

- **Breaking — reads return tables.** `parquet_read`/`parquet_scan` return a table, always. A
  table prints, hashes and encodes JSON exactly like its row list, and `t[i]` materializes row *i*
  with the full schema, so most read-only code keeps working — but it is not a list: `==` only
  compares tables with tables (like arrays), `each(t, …)` is an error, and an index out of range
  says "table with N rows". Write `to_rows(t)` where a real list is required.
- **New builtins** (pure): `table(rows)` builds a table from a list of maps (two passes, no
  transient copies; ragged keys fill with `nothing`), `to_rows(t)` converts back, `columns(t)` is
  the schema in first-appearance order. `length(t)` is its row count; `slice(t, a, b)` is a
  zero-copy view over the same buffers.
- **Breaking — tables are immutable.** `set` on any path into a table errors with the message
  that names the way out (`to_rows(t)`, change, `table(rows)`). Generic list builtins
  (`transform`, `append`, …) reject tables with their usual message.
- **Breaking — same-type grouping.** `summarize`, `group_by`, `count_by` over a table group by
  reading the key from the column block and hand out each group as a **sub-table** (the same type
  as the input); the aggregators (`sum_of`, `count`, …) read columns from the blocks, and lambdas
  keep receiving the whole group. `sort_by` and `where` accept a table and return a table.
  `join`, `pivot` and the remaining row operations accept tables by deploying rows once (correct,
  not yet column-fast).
- **Lineage of a table uses its own recipe** (`table-v1`): sha256 over the column blocks
  (schema, physical kind, little-endian values, null counts and indices, `Value` cells via their
  grouping key) — labeled, third-party recomputable, old receipts intact; hashing 1 M rows no
  longer materializes a ~40 MB JSON string (that string was ~80 % of the old `parquet_read` time).
  `hash(t)` keeps the columnar canonical encoding; two `==` tables hash equal, and a slice hashes
  as its window.
- Labels walk tables: only `Value` columns can carry a `private` cell (typed blocks cannot), and
  sink checks name the path as `.col[row]`. Freezing a table marks one object (the buffers are
  immutable by construction), so table views cross `parallel_map` without copying. Snapshots
  (`serve` globals, agents) carry copied blocks. Nested Parquet columns (lists, groups), INT96 and
  FIXED_LEN_BYTE_ARRAY fall back to the row reader, which also returns a table.
- `parquet_write(rows_or_table, opts?)` accepts a table. `canonical_json(t)` renders the table as
  its row list.
- **The `perf-guard` anchor was re-measured on CI** (`engine/perf/baseline.json`, from this
  release's PR). Five rows move: `o_lt`/`o_eq`/`c_builtin_abs` (jit, +0.90–0.97 %) pick up
  glibc's `malloc_consolidate`/`unlink_chunk` once per process — the new `table`/`to_rows`/
  `columns` builtins shift early allocations past a fastbin consolidation threshold;
  `s_sort` (ref, +0.70 %) moves ~1.4 M instructions into glibc's `__memcpy_avx_unaligned_erms`,
  and `j_map_key_int` (vm, +0.31 %) into `__memcmp_avx2_movbe` — plus the two-instruction tag
  check in `set_leaf_index` that rejects tables in `set` (the immutability breaking above).
  Nothing in the engine's own hot paths grew: the differential A/B against the merge of v0.6.64
  was verified function by function (audit round 1), where `exec_binary` shrank 600k
  instructions in `t_template` (vm). The same heap-layout phenomenon was blessed in v0.6.64
  (`s_csv`) and in v0.6.55/v0.6.57.

## v0.6.64 — 2026-11-17

- `read_file_bytes(path, {"offset": n, "length": m})` reads a zero-based byte range from disk or a bundled asset. The one-argument form still reads the whole file.
- `parquet_info(bytes)` now includes each row group's column min, max and null count when trustworthy metadata exists. `parquet_info_file(path)` reads the same metadata from a path without loading data pages; it requires `file.read`.
- `hash(value)` uses a versioned canonical encoding and XXH3-64, returning an exact non-negative integer for reproducible partitioning across platforms. It rejects secrets and values without a stable key; a labeled `private` value hashes to a labeled result (the label propagates — hashing never declassifies); it is not a cryptographic hash. Common scalar keys use a stack buffer; a local optimized 1 M-integer probe measured 28–34 ms versus 95–96 ms for `sha256(text(k))`.
- `parallel_map` now skips preparing unrelated global tables and repeat generator scans for ordinary data. Scoped sharing recognizes numeric leaf maps without building a pointer set for every row. In a local optimized 1 M-row `summarize` probe with the same final result, 8 workers beat 1 thread in five consecutive runs (median 0.177 s vs 0.233 s; LTO disabled for this local build).
- **The `perf-guard` anchor was re-measured on CI** (`engine/perf/baseline.json`, from this release's PR). Two rows move on purpose:
  - `s_arrays_small` drops 0.85 % (jit), 0.85 % (vm) and 0.70 % (ref): the f64 array binop now runs the slice loop that ndarray's same-shape fast path runs, without its `strides_equivalent` check, which thin-LTO kept out of line (+0.39 % against the previous anchor).
  - `s_csv` rises 0.43 % (jit) and 0.75 % (vm): the same compiler redistribution moves ~900 000 instructions into glibc's `__memcmp_avx2_movbe` and, on the VM, ~800 000 into `indexmap`'s text `get`; nothing in csv's own code grew. The same phenomenon was blessed in v0.6.55 (`s_text_join`, `__memcmp_avx2_movbe`) and v0.6.57 (`s_words`, indexmap).
  - The `j_map_*` rows are 8–21 % below the previous anchor from an earlier release's map work; the guard only fails on increases, so it never showed. The new anchor includes them.

## v0.6.63 — 2026-11-16

- `get(m, k, default)` looks up a text key without copying it: the key is the text
  as it is, and only a value that is not text is converted (to its `Display`). Before,
  every call allocated and copied the key — 100,000 times in a word-count loop.
- `split(text, sep)` splits the text without copying it whole into a `String` first.
- The native tier understands an **integer key** on a map: a map's key is text, so an
  integer key is its decimal text (`m[1]` and `m["1"]` are the same key), exactly as
  in the tree-walker. Before, an integer key was a miss: the native code left to the
  virtual machine on every read and write, and the unit was discarded. Measured on the
  guard's corpus: a map read −77 %, a map write −47 %, a map counter −59 %.
- Native loops inside a task can write a list received as a parameter or held in a task
  local. The write keeps value semantics: a caller's list remains unchanged when the
  task updates its parameter. The differential oracle and native tests cover list and
  map parameters, a task local, and `append` through a parameter. CI measured
  `j_list_param|jit` at 49,780,240 instructions (−69.54 %) and `j_list_while|jit` at
  48,855,846 (−80.32 %). The VM's `j_list_while` row also fell 17.07 % because the
  setup `each` no longer reuses the `while` index name; that part is not credited to JIT.
- The performance guard's corpus gains seven probes for the native tier (maps, a
  list written through a parameter, `set lista[k]` inside a `while`, the cost of
  entering a compiled task, and the BPE's hot loop), plus a probe that repeats
  the BPE's `fusionar` loop to measure amortized compilation. CI measured that
  loop at 210.1 M instructions with JIT versus 1,377.2 M in the VM (6.6× fewer).
  **The anchor
  (`engine/perf/baseline.json`) was re-measured by CI with those rows and again after
  the parameter/local write change and the repeated fusion loop**; across all
  123 rows, the largest increase over the previous anchor was +0.044 %, below
  the +0.3 % budget.
- VM map reads and writes with integer keys now format the decimal key in a
  stack buffer. This preserves the text key and insertion order while avoiding
  temporary allocations on the BPE pair-counting path.
- The external byte-level BPE tokenizer keeps the same learned merges with
  packed integer pair keys. Its `fusionar` returns the existing list when the
  selected pair is absent; training also keeps token lists and their frequencies
  in separate lists instead of rebuilding a map per word after each merge. The
  library's 10 tests pass. A snapshot in `engine/perf/fixtures/bpe/` and
  `engine/perf/bpe_compare.py` reproduce full training against the same pure
  Python algorithm. On two 100,000-character corpora at vocabulary 512, the
  previous packed-key library took about 4.2 and 5.3 s; the optimized library
  took about 3.3 and 4.1 s (about 22% faster), with all 256 merges identical.
  Python took about 1.5 and 1.9 s on those corpora. At vocabulary 1024, all 768
  merges also match. The original report corpus is unavailable here.
- Full BPE training remains in the VM: an eager native probe entered no complete
  tasks (`entries=0`, one OSR region). The long-list fusion microbenchmark above
  measures a useful native loop but does not predict this workload of many short
  calls. BPE is still about 2.2 times slower than Python on the reproducible
  corpora; this release does not claim that the engine exceeds Python on BPE.

## v0.6.62 — 2026-11-15

- Deep list, map and server-value equality continues on the heap after a bounded
  recursive prefix, including the language's decimal/float conflict checks. This
  avoids stack overflow from data depth while preserving existing equality rules.
- Releasing deeply nested lists, maps and server wrappers also uses heap
  continuations, without changing shared children or boxing numeric lists.

- Text formatting writes deeply nested values directly to one output buffer,
  preserving nested escapes, private/secret redaction and array element order.
- Deep copies, label collection, label removal and sink checks use bounded stack
  depth. Removing labels shares clean branches and no longer rescans each subtree.
  Speculative snapshots retain their distinct list/map-only copy policy.
- Scoped freezing and owned worker snapshots continue on the heap for deep data,
  including snapshot cloning, display, reconstruction and release. Thaw restores
  the original reference counts after workers finish or panic.
- JSON validation, encoding and conversion continue on the heap for deep data,
  including content nodes and high rank arrays. The separate `json_decode` input
  depth limit is unchanged. Sorting deeply nested lists compares each position
  once per comparison and still reports decimal/float conflicts only when reached.
- Native registered threads check their remaining stack for heavy task bodies
  while counting actual task calls toward the recursion limit. Threads without
  stack registration retain the conservative weighted limit.
- **Breaking: a callback invoked by a builtin or host fails if a required task
  parameter is missing.** Give the parameter a default, or change the callback
  to declare only the arguments it uses. Extra protocol arguments remain allowed
  for tasks; an explicit `nothing` counts as an argument. Empty collections do
  not invoke their callback.

## v0.6.61 — 2026-11-14

- **Breaking: packages must declare `time`, `random` and `stdin`.** Put the
  corresponding `require` inside the package's tasks. The package domain no longer inherits
  the process-local exception of captokens and `sandbox under` for these three capabilities.
  Program grants and host ceilings still apply; declaring a capability never grants it. Seeded generators and
  explicit timestamps remain pure. `get` records these declarations and requires hash-bound
  `--accept` when an update adds them.
- Inside a package, `read_line()` checks `stdin` before reading input or emitting a prompt. Package printing
  retains its previous behavior; `requires nothing` describes capability declarations,
  not a guarantee of purity or full process isolation.
- `get` rejects agent definitions and `spawn` throughout every packaged `.syn` file,
  including unused tasks and branches, using the same validation as loading a package.
- Clock-dependent authentication builtins name the package and missing `require time`
  when its domain denies the clock.

## v0.6.60 — 2026-11-14

Text for tokenizers: what a BPE or WordPiece tokenizer written in Synsema was missing.

**Language and engine.**
- **Unicode normalization: `nfc(text)`, `nfd(text)`, `nfkc(text)`, `nfkd(text)`.** The four forms
  of UAX #15, text in and text out, pure (no capability; also in wasm).
  `nfc("e\u0301") == "\u00e9"` is `true`; `nfkc("\ufb01")` is `"fi"`; `nfd` splits a letter from
  its accents, so `regex_replace(nfd(s), "\\p{Mn}", "")` strips them (what BERT does).
  - **`==`, map keys and hashes still compare the bytes** — `"\u00e9" == "e\u0301"` is `false`, as
    in Rust, Go, Zig and C. To make the two spellings of a text equal (a key, a `sha256`, a
    comparison), normalize both with the same form.
  - **Text only:** `nfc(bytes("x"))` → `nfc expects text, got bytes — decode it first:
    nfc(decode(b))`; a number or a list → `nfc expects text, got number`.
  - **The tables are Unicode 17.0.** For every character assigned in an older version the result
    is the one that version gives (Unicode's stability policy); a character assigned since then
    normalizes by its new rules: `nfkc("\ua7f1")` is `"S"` here and the character itself in
    Python 3.12 (Unicode 15). A later Unicode version will be a line in this file.
- **Regex with look-around: `backtrack_find_all(text, pattern)`, `backtrack_capture(text, pattern)`,
  `backtrack_replace(text, pattern, replacement)`, `backtrack_matches(text, pattern)`.** The pairs
  of `regex_find_all`, `regex_capture`, `regex_replace` and `matches` — same arguments, same shape
  of result, same replacement template (`\1`, `\g<1>`, a literal `$`) — on an engine that
  backtracks (the one `tiktoken` uses): look-ahead `(?=…)` `(?!…)`, look-behind `(?<=…)` `(?<!…)`,
  backreferences `\1`, possessive repetitions `a++` `a*+` `a?+` and atomic groups `(?>…)`. Pure
  (no capability; also in wasm). The split pattern of GPT-2 and of `cl100k_base` runs as written:
  `backtrack_find_all("a   b", "\\s+(?!\\S)|\\s+")` → `["  ", " "]`.
  - **A family of its own, not `regex_*` choosing an engine by the pattern:** the two engines read
    the same text differently — `a++a` on `aaaa` matches in `regex_find_all` (a repetition of a
    repetition) and does not in `backtrack_find_all` (a possessive one) — so a pattern must not
    change meaning because a look-ahead was added to it. `regex_*` stay linear in time; reach for
    `backtrack_*` when the pattern needs what only they have.
  - **Every call has a step limit, `max_steps`,** so a pattern that does too much work on a text
    is an error the program can catch and not a hang: `backtrack_find_all: step limit exceeded
    (max_steps = 1048576) — the pattern did more work on this text than the limit allows; if a
    repetition is tried again from every position of a long run (\d+(?![\d.]) reads a long number
    once from each of its digits), say where a match may start ((?<!\d)\d+(?![\d.])); if it
    backtracks (nested or ambiguous repetitions, look-arounds inside repetitions), make
    repetitions possessive (a++, a*+) or atomic ((?>…)); if the work is what the pattern needs,
    pass a higher max_steps`.
    - **A step is work, not a backtrack:** one for each instruction the engine runs, and one more
      for every 16 bytes of a stretch of text that an instruction matched or compared (a run of
      `\w+`, the text of a backreference), walked back over (a look-behind of fixed length) or
      skipped (the newlines before `\Z`), and for every 16 capture slots at the start of each
      search. Both ways of doing too much run out of steps:
      backtracking that grows exponentially (`(a+)+$(?<!x)`), and look-arounds nested in
      repetitions, which do a lot of work between one backtrack and the next
      (`(?:(?=(?:(?=[^x]*y)a)*+y)a)*+y` on 3 200 characters is the error of the limit; with a
      `max_steps` high enough to let it finish, it runs for some 9 seconds).
    - **The limit is exact and deterministic:** a call that needs `max_steps` steps or fewer never
      fails, no call takes one step more, and the same call takes the same steps on every
      platform. It never looks at the clock.
    - **By default it is `max(1048576, (64 + the instructions of the compiled pattern) × the
      bytes of the text)`;** `max_steps = N` (by name, an integer of 1 or more) sets it for one
      call. A search that does not repeat work runs each instruction of the pattern at most once
      at each position of the text, so the default grows with the pattern, as the work of
      `regex_*` does: a lexer of 21 alternatives with look-arounds in each one compiles to 288
      instructions and takes 97 steps per byte (with 64 per byte alone it would fail from 11 KB
      of text). Tokenizer patterns take 4 to 8 steps per byte on prose with code and numbers
      (`cl100k_base` 6.8 with 49 instructions, GPT-2 8.0 with 44, `o200k_base` 3.7 with 29).
    - **What the default does not let through: a repetition that is read again from every
      start.** An engine that backtracks tries a match from each position. When a repetition is
      followed by something that fails at the end of a run, the run is read again from each of
      its characters: `\d+(?![\d.])` on a number of 1 000 digits followed by a `.` takes 2.5
      million steps, and with the default limit it is an error from runs of about 750 characters
      (the same with `\w+(?![\w-])`, `\w+(?=:)|\d+`, `\w+(?=\s*=)\s*=`). It is quadratic work, in
      this engine and in every one that backtracks, and making the repetition possessive does not
      remove it (each start still reads the run: `\d++(?![\d.])` gets through a run of 4 000
      and fails on one of 16 000). Saying where a match may start does: `(?<!\d)\d+(?![\d.])`
      takes 13 steps per byte whatever the run. A look-ahead `(?=…)` that is the last thing in
      the pattern does not have the problem (`\w+(?=:)` goes whole to the linear engine).
    - **The default is not a boundary for a pattern someone else wrote.** It grows with the
      pattern, so a pattern padded with alternatives that cost nothing raises it: with 16 KiB of
      padding (10 893 instructions) around `\d+(?![\d.])`, the default lets a call on 1 MB of text
      spend 11 500 million steps, about two minutes. A program that takes patterns from outside
      passes its own `max_steps`.
    - **It belongs to the call, not to each search:** a `backtrack_find_all` that finds a thousand
      matches, each after a costly search, adds them up.
    - **A pattern that uses nothing this family adds runs whole in the linear engine and takes no
      steps** (but for the two shapes of the next point). Word boundaries are not something
      this family adds: `\b`, `\B`, `\<` and `\>` go
      to the linear engine too (`\bfoo\b` with `max_steps = 1` gives its matches). So does what is
      left of a pattern whose only look-around is a look-ahead `(?=…)` at its end (`\w+(?=:)`),
      except in `backtrack_matches`, where the end of the pattern is the end of the text. Any
      other look-around runs in the backtracking engine and takes steps (`\w+(?!:)` and
      `(?<= )foo` with `max_steps = 1` are the error of the limit).
    - **What a pattern matches and captures does not depend on which of the two runs it.** The
      two engines read two shapes differently, so those two always run in the backtracking
      engine and take steps, also in a pattern with nothing else of this family:
      - **A repetition with no upper bound that can match empty** (`(b?)*`, `(a*)+`,
        `(?:a?|b)+`). When a time around matches nothing, this engine lets it through once and
        the repetition ends there, as in Perl and PCRE; the linear engine never follows it, and
        goes on to the next way through the body that matches text. So a group inside ends
        empty here — `backtrack_capture("b", "(b?)*")` → `[""]` — and a body that tries an
        empty way first gives a shorter match: `backtrack_find_all("ab", "(?:a?|b)+")` →
        `["a", ""]`. The linear engine reads as it did: `regex_capture("b", "(b?)*")` →
        `["b"]`, `regex_find_all("ab", "(?:a?|b)+")` → `["ab"]`. It is a shape that
        backtracks: `(a*)*b` on 30 `a` without a `b` is the error of the limit, and so is
        `backtrack_capture("b", "(b?)*", max_steps = 1)`.
      - **An alternation that the linear engine would try in another order** (`a?a|a?b`,
        `\s*\n|\s*x`, `\d+\.\d+|\d+e\d+`). When every branch starts with the same thing, the
        linear engine takes that beginning out of the alternation (`a?(?:a|b)`). When the
        beginning can end in more than one place, the branches are then not tried in the
        order they are written in, and another one can win: `regex_find_all("ab", "a?a|a?b")`
        → `["ab"]`, where the pattern as written gives `a` in Perl and in Python, and here:
        `backtrack_find_all("ab", "a?a|a?b")` → `["a", "b"]`.

      The same with a look-ahead or a look-behind anywhere in the pattern (`(b?)*(?=)`,
      `(?<!x)(?:a?|b)+`, `(?:a?a|a?b)(?<!x)`). A counted repetition (`(b?){0,3}`) and one whose
      body always matches text (`(?:a|b)*`) read the same in both engines and go to the linear
      one. So does an alternation that the linear engine leaves in the order it is written
      in: one with nothing that every branch starts with (`\w+|\d+`, `foo|ba+r`,
      `foo\s+bar|baz\s+qux`), and one whose common beginning is seen to end in one place only
      — an assertion, text, one character, or a fixed count of those (`\bfoo\b|\bba+r\b`,
      `ax*|ay*`, `\d{2}a+|\d{2}b`). Which ones those are is not worked out from the shape of
      the pattern: when a pattern with a `|` is compiled, what the linear engine would be
      given is built once more and looked at (for an alternation of 2 000 words, 12 KB, that
      is some 3 ms on top of some 9).
  - **What the limit does not bound** is time that is not steps. There are three kinds:
    - **A stretch of text that the engine reads and that does not match costs one step, however
      long it is.** A pattern that at every position reads the rest of the text without finding
      what it looks for takes quadratic time with few steps: `(?:(?![^x]*z)a)*+y` takes 3 seconds
      on 64 KB of `a` followed by a `y`, and with 29 of those look-aheads at each position,
      5.7 seconds on 16 KB; neither is an error. The time of a call is bounded by its steps
      times the bytes of the text, not by its steps alone.
    - **A pattern that goes whole to the linear engine takes no steps at all:** its time is the
      one of `regex_*`, the pattern times the text. A literal of 8 000 `a` followed by `b(?=c)`,
      on 1 MB of `a`, takes about 75 seconds with any `max_steps`; so does `regex_find_all` with
      the literal alone.
    - **A piece that the linear engine runs costs one step for every 16 bytes it reads, whatever
      its tables cost to build.** 200 alternatives like `(?=[ab])[ab]*a[ab]{12}c`, each with an
      ending of its own, on 40 KB of text: within the default limit, and 13.5 seconds.

    Exponential work, and polynomial work by nesting, are cut. A program that takes patterns
    from outside passes its own `max_steps` and does not take that as a bound on time.
  - **A pattern that needs more than 16 MiB is an error:** `invalid regex pattern
    '(a|b\\g<1>\\g<1>)': the compiled pattern, with the memory its searches need, is over 16 MiB:
    a subroutine call (\g<1>) copies its group at every call, a counted repetition of a Unicode
    class (\w{300}) is large, and capture groups multiply what a search needs (groups × size of
    the pattern); write it so that it repeats less, capture less ((?:…) does not capture) or use
    ASCII classes ([0-9A-Za-z_] for \w), or split it into several patterns`. `max_steps` does not
    see it (compiling comes before any search). Compiling stops where the pattern goes over the
    limit: the error comes in 25 to 170 ms. The three ways to get there:
    - **A subroutine call.** The engine copies a group at each call to it, and when the call is
      inside the group it calls, 19 levels deep. Measured before this limit existed, that pattern
      of 15 bytes compiled to 649 MB, and with one more `\g<1>` it took all the memory there was
      and the process aborted.
    - **A counted repetition of a Unicode class.** `\w{235}` compiles and `\w{236}` does not
      (`regex_*` have a limit of their own, lower: `\w{209}` compiles and `\w{210}` does not).
    - **Capture groups.** To say where each group matched, the linear engine keeps a table that
      measures the size of the pattern times its groups, and it needs it whatever the text. It
      is counted when the pattern is compiled, so that a pattern that would ask for hundreds of
      MB at its first search is an error before it: 35 groups `(\w)` compile and 36 do not; a
      row of 60 fields `(\w+)` separated by commas does not, and the same row with `([0-9a-z]+)`
      does (it counts under 1 MiB), as do 60 `(?:\w)` without groups. **`backtrack_*` are
      stricter here than `regex_*`,** which compile all of those as they did and ask for the
      table when they search (60 groups `(\w)`: 36 MB in a search with captures).

    What is counted: the instructions of the pattern, each piece the linear engine runs and what
    a search of each piece needs before it reads any text. That is 90 % or more of what the
    process holds for the compiled pattern. The split patterns of `cl100k_base`, GPT-2 and
    `o200k_base` count 0.37, 0.22 and 0.85 MiB; the lexer of 21 alternatives above, 0.28 MiB,
    and one of 143 alternatives, 1.9 MiB. Compiling what fits takes up to some 160 ms, and 38 MiB
    of memory while it compiles (`\w{235}`, the largest that fits).
    - **A long list of words** with boundaries around it, `\b(?:w1|w2|…)\b`, is one piece for the
      linear engine: 2 000 words count 0.36 MiB and take no steps. Between look-arounds,
      `(?<!\w)(?:w1|w2|…)(?!\w)`, the words are alternatives of the backtracking engine, tried
      one by one at every start: 1 400 steps per byte, within the default limit and slow (on
      94 KB of text, 395 ms against 16 ms).
  - **A pattern is at most 16 KiB:** `backtrack_find_all: the pattern is 20000 bytes long, and a
    backtrack_* pattern may be at most 16384; split it into several patterns`. Reading a pattern
    comes before compiling it, and neither limit above sees it: it takes memory in proportion to
    the pattern, and so the length is bounded too.
  - **A backreference written inside the group it names reads what the group matched the time
    before,** as in Perl and PCRE: `backtrack_find_all("aaaa", "(a\\1?)+")` → `["aaaa"]`, and
    `backtrack_capture("aaa", "(a\\1?)+")` → `["aa"]`. A conditional on the group written inside
    it, `(?(1)…)`, asks whether the group has matched before, not whether it has started:
    `backtrack_find_all("xacxab", "(?:x(a(?(1)b|c)))+")` → `["xacxab"]`. Where Perl and Python's
    `regex` module disagree, this reads as `regex` does (`(a(?(1)b|c))+` on `acab` matches
    `acab`; Perl, `ac`).
  - **What a pattern keeps to search faster has a budget.** Each piece of a pattern that the
    linear engine runs builds tables as it reads the text, and keeps them for the next search.
    What they grow over what was counted when compiling is measured, per pattern and per thread:
    over 16 MiB while a call runs they are dropped and built again as needed, and when the call
    ends a pattern keeps them only if they are under 2 MiB. Results and steps are the same with
    or without them.
    - What it bounds: with 200 alternatives that each build tables of their own, one search of
      40 KB had the process at 265 MB; with the budget its peak is 32 MB (the process holds up to
      twice what is counted).
    - What it costs: nothing that could be measured on a pattern that stays under it (the
      tokenizer patterns, the lexers of 21 and of 143 alternatives). A pattern whose pieces need
      more than the budget builds them again and again, and takes up to 1.9 times the time (those
      200 alternatives: 13.5 seconds against 7.4).
  - **The engine's backtrack stack is fixed (a million pending points).** A repetition that is not
    possessive over more than a million characters fills it: `backtrack_find_all: more than
    1000000 pending backtrack points — a repetition that is not possessive ran over a long stretch
    of text, or look-behinds inside repetitions left their alternatives pending; make repetitions
    possessive (a++, a*+) or atomic ((?>…))`.
  - **Text only:** the text, the pattern and the replacement must be text
    (`backtrack_find_all: the text must be text, got bytes — decode it first with decode(b)`).
    `regex_*` convert what they get; these do not.
  - **`\G` is rejected** (`\G (continue from the previous match) is not supported by backtrack_*`).
  - **A quantifier on a quantifier is an error:** `a{2}{3}` → `invalid regex pattern 'a{2}{3}':
    Parsing error at position 4: Target of repeat operator is invalid`, and so are `a*{2}`,
    `a+{2}`, `a**` and `a+?+`, as in Perl and in Python. Write the group: `(?:a{2}){3}`. (The
    engine underneath took a count after a quantifier as literal text: `a{2}{3}` matched `aa{3}`
    and not `aaaaaa`. `regex_*` read it as a repetition of the repetition, as they did.) A brace
    that is not a count stays literal text: `a{2}{x}`, `a{2}{3` without its `}`, and a brace
    with a comment inside (`a{(?#c)2}` matches the text `a{2}`, as in Perl and Python; the
    engine underneath read the count).
  - **A count with its minimum over its maximum is an error:** `a{3,2}` → `invalid regex pattern
    'a{3,2}': Parsing error at position 1: Repetition count has its minimum greater than its
    maximum`, as in `regex_*`, PCRE and Python. (The engine underneath took it, and read it as
    `a{3}` in one of its two engines and as `a{2}` in the other.)
  - **A capture group in a look-behind of variable length is an error:** `(?<=(\d+));` → `invalid
    regex pattern '(?<=(\\d+));': Error compiling regex: A look-behind of variable length has a
    capture group or a subroutine call in it: use (?:...) if the group is only for grouping,
    capture outside the look-behind, or give the look-behind one fixed length`. What such a group
    would hold is not one thing. On `id: 12345;` it is `5` when the body is tried from the nearest
    start (Java) and `12345` when the look-behind is read from right to left (JavaScript, .NET),
    and the engine underneath gave one or the other by what else the body had. A subroutine call
    in the look-behind (`\g<name>`, `(?P>name)`) writes the group it calls, and is the same
    error.
    - Capture outside the look-behind, before `\K`: `backtrack_capture("id: 12345;",
      "(\\d+)\\K;")` → `["12345"]`, and `backtrack_find_all` of the same → `[";"]`.
    - When the parentheses only group, `(?:…)`: `backtrack_find_all("abc", "(?<=(?:a|ab))c")` →
      `["c"]`.
    - Not an error: a look-behind of one fixed length, which has one start
      (`backtrack_capture("cde", "(?<=(ab|cd))e")` → `["cd"]`); a negative one, which leaves no
      groups (`backtrack_capture("cb ab", "(?<!(a+))b")` → `[nothing]`); and one with no group
      in it (`(?<=a+)b`).
  - **`\K` inside a look-around is an error:** `(?<=\K\w)\w` → `invalid regex pattern
    '(?<=\\K\\w)\\w': Error compiling regex: A look-around has \K in it, or calls a group that
    has it: \K sets where the match starts, and what a look-around reads is not part of the
    match; write \K outside the look-around`, as in Perl. The same for a `\K` in a group that
    the look-around calls (`(?<k>a\Kb)(?=\g<k>)`). Outside a look-around `\K` does what it
    did: `backtrack_find_all("ab ab", "a\\Kb")` → `["b", "b"]`, and
    `backtrack_replace("ab ab", "a\\Kb", "-")` → `a- a-`. (The engine underneath takes it. From
    inside a look-behind a match then started before the end of the one before it:
    `(?<=\K\w)\w` on `abc` gave `ab` and `bc`, and `backtrack_replace` of the same was the
    internal error described below.)
  - **`(?U)` swaps greedy and lazy, and a possessive repetition stays greedy,** as in PCRE:
    `backtrack_find_all("aaa", "(?U)a+")` → `["a", "a", "a"]`, with `(?U)a+?` → `["aaa"]`, and
    with `(?U)a++` → `["aaa"]`. (The engine underneath made `(?U)a++` lazy and possessive at
    once: three matches of one `a`.)
  - **A group name goes on one group:** `(?:(?<n>a)|(?<n>b))\k<n>` → `invalid regex pattern '…':
    the group name 'n' is on more than one group, and backtrack_* take one group per name (regex
    engines disagree on what \k<n> reads otherwise); give each group its own name`. `regex_*`
    reject it too. (The engine underneath takes the pattern, and its `\k<n>` reads only the last
    group of that name: on `aa` it did not match.)
  - **A group inside `{0}` is there and never matches:** `backtrack_capture("a", "a(b){0}")` →
    `[nothing]`, as in Perl. (`regex_capture` of the same gives `["a"]`: its engine drops the
    group.)
  - **`backtrack_matches` does not rewrite the pattern to cover the whole text:** the engine
    parses the pattern as written and puts it between the start and the end of the text. So an
    unbalanced pattern is an error (`backtrack_matches("ab", "a)(b")`), a verbose pattern that
    ends in a comment works (`backtrack_matches("a", "(?x)(?=a)a # an a")` is `true`), and
    `\g<0>` — the whole pattern — is the pattern the program wrote:
    `backtrack_matches("((a)(b))", "\\((?:[^()]|\\g<0>)*\\)")` is `true`. (Wrapped as `^(?:…)$`,
    which is what `matches` does with its engine, `\g<0>` would call the anchors too.)
  - **A repetition count that does not fit in 32 bits is an error:** `a{4294967296}` → `invalid
    regex pattern 'a{4294967296}': Parsing error at position 2: Repetition count is too large (the
    largest is 4294967295)`, on every platform, as in `regex_*`. (The engine underneath took it as
    the literal text `a{4294967296}`, from 2^64 in the native binary and from 2^32 in wasm.) Only
    when the braces close: `a{4294967296` without its `}` is literal text, as `a{2` is.
  - **A case-insensitive backreference compares letter by letter,** as a literal under `(?i)`
    does, and ends where its last letter does. Two letters that are the same without case can
    take a different number of bytes (`ẞ` three and `ß` two):
    `backtrack_find_all("STRAẞEstraße!", "(?i)(straẞe)\\1")` → `["STRAẞEstraße"]`, and
    `backtrack_find_all("sſ", "(?i)(s)\\1")` → `["sſ"]`, as in Perl. `(?i-u)` is rejected: these
    functions have no mode without Unicode.
  - **A recursion more than 20 levels deep does not match there, and it is not an error.** It is
    the limit of the engine (and of Oniguruma, where it comes from): `(a\g<1>?b)` on 25 `a` and
    25 `b` matches the 20 and 20 in the middle, where Perl matches the 50, and
    `backtrack_matches` of the same is `false`. Check that a match covers what it should, and
    read deep structures with a parser (`json_decode`).
  - **A panic inside the regex engine is an error of the call,** which `try` catches, and not the
    end of the program: `backtrack_find_all: internal error in the regex engine (a bug, not your
    program — please report it with the pattern and the text): …`. The ones that were found are
    fixed; this is for the ones that were not. It prints nothing: the message of the engine,
    which can quote the text it was reading, is in the error (with the file and line of the
    engine where it happened, in parentheses at the end) and not on standard error. And it
    leaves an open terminal (`term_open`) as it was: the console is put back for a panic that
    ends the program, not for one the program goes on after. Not in wasm, where a panic is a
    trap.
  - **The engine is `fancy-regex` 0.20.2 with a Synsema patch** (`engine/vendor/fancy-regex`; its
    `SYNSEMA.md` says what the patch changes and how to update it). Only `backtrack_*` use it:
    the crates that read a `tokenizer.json` keep the version they ask for. What upstream does
    not have: it counts backtracks, and counting work needs a counter inside its loop; its limit
    on what it compiles counts instructions, not bytes or what a search needs; nothing bounds
    what a pattern keeps to search; and it has no way to ask for the whole text without
    rewriting the pattern. Where the patch changes what a pattern matches:
    - a group that the pattern also calls as a subroutine holds one match of its own:
      `backtrack_capture("((a)(b))", "(\\((?:[^()]|\\g<1>)*\\))")` gives `["((a)(b))"]`
      (upstream: `(b))`, the start of one match of the group and the end of another, and a
      panic when they cross);
    - the case-insensitive backreference above (upstream compares a stretch of the same length
      in bytes, and does not match `sſ`);
    - repetitions are compiled as written: the pass that rewrites them, new upstream, changed
      which group captures (`backtrack_capture("baaa", "b(a){1,3}\\n??(a){2,}")` gives
      `["a", "a"]`; upstream, three groups for a pattern that has two). The part of that pass
      that takes a final look-ahead out of the pattern stays;
    - the repetition that can match empty and the alternation whose branches start alike, above
      (upstream: `["b"]` or `[""]` for `(b?)*` on `b`, `ab` or `a` for `(?:a?|b)+` and for
      `a?a|a?b` on `ab`, by what else the pattern has);
    - a group that only holds a place does not move the number of the others. After a
      `(?(DEFINE)…)` block: `backtrack_capture("a1", "(?(DEFINE)(?<d>\\d))(a)\\g<d>")` gives
      `["1", "a"]` and `backtrack_capture("c", "(?(DEFINE)(?<n>a)(?<m>b))(c)")` gives
      `[nothing, nothing, "c"]` (upstream: `["1", nothing]` and `["c"]`, because a group after
      the block took the number of one inside it). And with a group under a `{0}` in a pattern
      that ends in a look-ahead: `backtrack_capture("ab", "(x){0}(a)(?=b)")` gives
      `[nothing, "a"]` (upstream: `["", nothing]`);
    - a capture group or a subroutine call in a look-behind of variable length, above. Upstream
      compiles it and reads the group in two ways, by what else the body has: `["3"]` (a group
      that ends before the look-behind) or `["3.14"]` for `(?<== (\d+|\d+\.\d+));` on
      `x = 3.14;`, and `["12345"]` or `["5"]` for `(?<=(\d+));` on `id: 12345;`;
    - `\K` where a look-around would run it, above (upstream takes it: `["ab", "bc"]` for
      `(?<=\K\w)\w` on `abc`; `["aaab"]` or `["ab"]` for `(?<=\Ka+)b` on `aaab`, by what else
      the look-behind has; and an empty match for `a(?=bc\K)b` on `abc`);
    - a relative subroutine call to the whole pattern, `\g<-1>` before any capture (or
      `\g<-2>` after one), behaves like `\g<0>`: `x(?=y\g<-1>|z)` on `xyxz` finds both `x`s.
      Upstream could move the final look-ahead out of the match and let the call overwrite
      the match bounds. `a(?=(?<=\g<-1>.)|)` on `aa` is the look-behind error above, rather
      than a match before its search position and an internal error in replacement;
    - a negative look-behind with an empty group under a count:
      `backtrack_find_all("cx", "(?<!c+(){2,}?)x")` gives `[]` (upstream: `["x"]`, a match with
      a `c` before it);
    - a conditional written with its two branches empty, `(?(1)|)`, matches whatever its
      condition says: `backtrack_find_all("b", "(?:|(a))(?(1)|)b")` gives `["b"]`, as in Perl
      and in Python (upstream: `[]`; it read `(?(1)|)` as `(?(1))`, which goes on only if the
      group took part). Without the `|` an empty branch is no branch, here and upstream:
      `(?(1))`, and `(?x)(?(1) )`, are the condition alone;
    - a quantifier on a quantifier, above (upstream: literal text for `a{2}{3}`, and lazy and
      possessive at once for `a+?+`);
    - a count with its minimum over its maximum, `(?U)` with a possessive repetition and a
      comment inside the braces of a count, above.
- **`to_list(bytes)` gives the bytes as a list of integers** (`to_list(bytes("h\u00f1"))` →
  `[104, 195, 177]`); `bytes(list)` is the way back. It was a loop over `b[i]`. With an array it
  does what it did; anything else → `to_list expects an array or bytes, got list`.
- **`matches`, `find_all`, `capture`, `regex_find_all`, `regex_capture`, `regex_replace` keep their
  compiled patterns.** A pattern was compiled on every call; now each thread keeps the last 32
  (patterns up to 8 KiB), and so do `backtrack_*`. Results do not change by it (the one result
  of `regex_*` that changes in this version is under **Breaking**).
  - **They live for one unit of work.** In `serve`, a request (a cron tick, a socket handler)
    starts with none and leaves none: it does not hold memory in its worker, and it does not tell
    the next request, by how long a call takes, which patterns it used. In `run`, they live for
    the whole run. An agent keeps its own while it runs (it has its own thread).
  - **What it is for:** a loop of 20 000 calls with a small pattern on a small text takes 12 ms
    with `regex_find_all` and 16 ms with `regex_capture`; in v0.6.59, which compiled the pattern
    at every call, 1.8 and 6.1 seconds. On a text of 1 MB the two versions take the same.
  - **How much they hold:** the two limits of the cache (32 patterns, 8 KiB each) measure the text
    of the pattern, not what it compiles to: `\w{209}` is 7 bytes of pattern and 11 MB compiled.
    What bounds the compiled pattern is each engine (`regex_*` reject `\w{210}`; `backtrack_*`,
    what needs more than 16 MiB), and the process holds more than those limits count. Measured:
    a thread that uses 32 different patterns at the limit holds about 670 MB with `regex_*` and
    630 MB with `backtrack_*` while its unit of work lasts. That is the compiled patterns: of
    what a pattern builds to search, it keeps between calls 2 MiB at most, in both families.
    A tokenizer pattern is under 1 MiB.
- **`matches` takes a verbose pattern that ends in a comment:** `matches("a", "(?x)a # c")` is
  `true`. The comment swallowed the end of the wrapper that makes the pattern cover the whole
  text, and the call was an error that showed the wrapped pattern. A valid pattern that no longer
  fits once wrapped (it sits at the engine's nesting limit) says so: `invalid regex pattern '…':
  the pattern is valid, but not once it is wrapped as ^(?:…)$ to cover the whole text: …`.
- **`\p{…}` in both regex families use the Unicode 16.0 tables,** and normalization the 17.0 ones:
  a character added in Unicode 17 normalizes by its rules, and for `\p{…}` it is still unassigned
  (a new mark is not `\p{Mn}` yet).
- **`recover` gets the whole message of an error, always.** It cut off the beginning of a
  message that looked like a location (`file:line:column: `), and a message that quotes text of
  the program can look like one: `regex_find_all(t, "(?:a)(?:b")` inside a `try` gave `regex
  parse error: …` to `recover`, without the `invalid regex pattern '(?:a)(?:b': ` in front, and
  `int("1:2:3: x")` gave `x" to an integer: …`. Nothing is cut any more: the one error that wrote
  its own location in front of its message, a syntax error in a module loaded with `use`, keeps
  it apart now (it still prints as `file:line:column: message` when nothing catches it).
- **The error of a look-around or a backreference in `regex_*` names the family that has them:**
  it adds the line `regex_* run in linear time and have no look-around or backreferences — use
  backtrack_find_all, backtrack_capture, backtrack_replace or backtrack_matches`.

**Breaking.**
- **`matches` checks the pattern as written.** It wraps the pattern to cover the whole text
  (`^(?:…)$`), and an unbalanced pattern that came out balanced once wrapped was accepted:
  `matches("ab", "a)(b")` was `true`. It is now the error `regex_find_all` gives for the same
  pattern (`invalid regex pattern 'a)(b': …`). The error of any invalid pattern in `matches` shows
  the pattern the program wrote, not the wrapped one. A valid pattern gives what it gave.
- **`regex_find_all`, `regex_capture` and `regex_replace` (and `find_all`, `capture`) give the
  leftmost match in a case where they did not.** When two alternatives end in the same text
  and the longer one starts further left, a search could give the shorter one:
  `regex_find_all("zabb", ".abb|b")` was `["b", "b"]` and is `["zabb"]`;
  `regex_replace("zabb", ".abb|b", "-")` was `za--` and is `-`. It was a bug of the engine
  underneath (regex#1354): this version moves `regex-automata` from 0.4.14 to 0.4.18, which
  has the fix and which the engine of `backtrack_*` asks for. On 120 000 random patterns and
  texts the two versions give the same; `matches` does not change (it covers the whole text).

## v0.6.59 — 2026-11-11

**Language and engine.**
- **`sql_transaction(task)` runs a task as one SQL transaction.** It commits when the task returns
  and gives back what the task returned; it rolls back when the task fails, and the error goes on
  unchanged (also when the program ends inside it with `exit`):
  `sql_transaction(() => sql_exec("INSERT INTO t VALUES (?)", [x]))`, or a task with no parameters.
  SQLite, Postgres and MySQL, the same in `run`, `test` and `serve`.
  - **The transaction has the connection while its task runs.** In `serve`, where the routes share
    one connection, a `sql`/`sql_exec`/`sql_batch`/`sql_tables` of another route (or a cron job, or
    an agent) waits until it ends, so it is never inside it: its write is not undone by the other
    route's rollback. It waits up to 5 s; after that it fails with an error that says why
    (`the database has been inside another task's transaction (sql_transaction) for more than 5 s`),
    so keep slow calls (`sleep`, HTTP, an LLM) out of a transaction.
  - **Inside another `sql_transaction` it is a savepoint:** if the inner one fails only its
    statements are undone, and the outer one, if it catches the error, goes on and can commit.
  - **A statement that fails makes its transaction fail,** also when the task catches the error and
    goes on: the next statements fail without reaching the database and the transaction rolls back
    (`sql_transaction: a statement failed inside this transaction, so it rolls back … the first
    error was: …`). It is what Postgres does (the transaction is aborted); now it is the same in the
    three. To survive a statement that may fail, run it in its own `sql_transaction` and catch the
    error outside it.
  - What the program set on the connection (`PRAGMA foreign_keys = ON`, a temporary table,
    `SET search_path`) holds inside the transaction: it is the same connection.
  - SQLite opens it with `BEGIN IMMEDIATE`: a conflict with another process shows up at the start,
    after SQLite's own 5 s wait, not at the first write.
  - In MySQL, a statement that commits the open transaction by itself is an error inside a
    transaction, before it runs: MySQL could not roll it back. The list was measured against MySQL
    8.0: `CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `RENAME`, `GRANT`, `REVOKE`, `LOCK TABLES`,
    `ANALYZE`, `OPTIMIZE`, `CHECK`, `REPAIR`, `CACHE INDEX`, `LOAD INDEX`, `FLUSH`, `RESET`,
    `SET PASSWORD`, `SET DEFAULT ROLE`, `INSTALL`, `UNINSTALL`, `IMPORT TABLE`, `CLONE` and the
    replication statements (`START`, `STOP`, `CHANGE`); not `CREATE`/`DROP TEMPORARY TABLE`.
    With a comment that only some servers run right after `CREATE`, `DROP`, `SET` or `LOAD`
    (`CREATE /*!50000 TEMPORARY */ TABLE …`) the engine cannot tell which statement it is, and
    inside a transaction it counts as one that commits.
  - In MySQL, a `CALL` inside a transaction is checked: if the procedure ended the transaction
    (`COMMIT`, `ROLLBACK`, `START TRANSACTION` or a statement that commits), the `CALL` fails with
    `sql_transaction: this CALL ended the transaction …` and the transaction fails, instead of going
    on without one. A procedure that only reads and writes runs inside it as any statement.
  - In MySQL, a `CALL` outside a transaction is checked too. A procedure that opens and commits its
    own transaction is fine, also the usual `SET autocommit = 0; START TRANSACTION; …; COMMIT`, with
    or without a `SELECT` after its `COMMIT`: the engine turns `autocommit` back on when the
    procedure returns. One that leaves something a rollback would undo (a write it did not commit,
    a `SELECT … FOR UPDATE`), or a `START TRANSACTION` it did not close, is an error,
    `this CALL left a transaction open on the connection, and it was rolled back …`: what it had
    not committed is undone, and what it had already committed stays (so does a write to a MyISAM
    table). A `CALL` that fails gives its own error, and what it left open is rolled back too.
  - If what a `CALL` left open cannot be rolled back, the connection is closed, and the error says
    so (`this CALL left a transaction open on the connection and it could not be rolled back …, so
    the connection was closed — open it again with db_open`). It is what a procedure that leaves an
    XA transaction active or idle does (`XA START`, with or without `XA END`): `ROLLBACK` does not
    end one, and a statement run on that connection afterwards would stay inside it, uncommitted.
    The server ends the transaction when the connection closes. Until the program calls `db_open`
    again, `sql` and the others fail with `No database connection`. A procedure that prepares an
    XA transaction (`XA PREPARE`) leaves it on the server, not on the connection: the `CALL`
    passes, and that transaction keeps its locks until someone runs `XA COMMIT` or `XA ROLLBACK`;
    the engine does not see it.
  - The engine learns what a `CALL` left from the server's answer to the `CALL` itself (MySQL's
    session state tracking, asked for when the connection opens), so it sends nothing after a
    `CALL` that left nothing. A server or a proxy that does not report it is asked after each
    `CALL` instead, with two limits: a `SELECT` after the procedure's `COMMIT` with `autocommit`
    off counts as a transaction left open, and the isolation level set for the next transaction
    only (`SET TRANSACTION ISOLATION LEVEL …` without `SESSION`) is lost; set it with
    `SET SESSION TRANSACTION ISOLATION LEVEL …`.
  - `autocommit` and the two variables of that tracking (`session_track_transaction_info`,
    `session_track_system_variables`) belong to the engine. After a `SET` whose text does not show
    that it leaves them alone, the engine asks the server how they are: a `SET` that names
    `session_track`, or one with a character that is not ASCII (MySQL takes `autocommít` for
    `autocommit`). If the program changed the tracking, the connection is asked after each `CALL`,
    as above. If it turned `autocommit` off, the `SET` is an error and the engine turns it back
    on. A table called `session_tracking` changes nothing. Stored code that changes the tracking
    variables hides what a `CALL` leaves on the connection: a procedure, a function called from a
    `SELECT`, a trigger fired by an `INSERT`. The engine reads the statement and what the server
    reports, not what stored code does inside.
  - In MySQL the engine also reads what the server reports after every statement (the same
    tracking: it sends nothing more). Outside a transaction, a statement that is not a `CALL` and
    leaves a transaction open, however it is written, is an error and the transaction is rolled
    back (`this statement left a transaction open on the connection, and it was rolled back …`);
    one that leaves `autocommit` off is an error and the engine turns it back on. Inside
    `sql_transaction`, a statement that ends the transaction makes it fail
    (`sql_transaction: this statement ended the transaction …`): what the transaction wrote before
    it is already committed or rolled back, and the error says so. It is the check behind the one
    by text, for a statement the engine reads one way and the server another. `LOCK TABLES`
    outside a transaction is not a transaction and works as before. A server or a proxy that does
    not report its state has the check by text, and the engine still asks how `autocommit` is
    after a `SET` it cannot read.
  - What a `CALL` costs in MySQL. Outside a transaction: nothing when the procedure left nothing;
    one more statement to turn `autocommit` back on, one more to roll back what it left open, and
    one more when the `CALL` failed. Without the tracking, two more each time, and three when it
    left a transaction open. Inside a transaction: two more each, and one more when a transaction
    that ran a `CALL` ends. A `SET` the engine asks about costs one more statement. Opening a
    connection sends one more statement, which asks for the tracking and sets `autocommit = 1`: on
    a server where `autocommit` is off by default, what a program wrote outside a transaction was
    never committed, and now it is.
  - In Postgres the server refuses a `COMMIT` in a `CALL` or a `DO` inside a transaction
    (`invalid transaction termination`), and the transaction fails like with any failed statement.
  - In MySQL, the session variable `completion_type` does not change how a transaction ends: the
    engine commits and rolls back with `AND NO CHAIN NO RELEASE`.
  - A deadlock in MySQL rolls back the whole transaction of the loser, also what it wrote before a
    nested `sql_transaction`: the outer one fails, and its error names the deadlock.
  - `db_close()` and then `db_open()` of the same database inside a transaction leave it open when
    the transaction ends (a `db_close()` alone closes it then).
  - With `--labels` it is a sink like every builtin with an effect: it cannot be called under
    private control flow.

**Tooling.**
- **Fix: `synsema get --check` printed two spaces** for a module whose `hash` was written by hand
  without a `version` (`get --check: notes  is not in the cache`); also in the other messages that
  name a module and its version.
- **Fix: what a `cron_every`/`cron_after` job prints under `synsema run` came out with `[serve] `**
  in front. It now prints like the program does: `print` to stdout, `log` to stderr. Under `serve`
  nothing changes.
- **`.env.example` (from `synsema init`) says that `SYNSEMA_MODULE_CACHE` and
  `SYNSEMA_SAFE_PROJECT` are read from the process environment, not from `.env`.** It listed them
  as two more lines to uncomment.

**Breaking.**
- **`BEGIN`, `COMMIT`, `ROLLBACK`, `END`, `ABORT`, `SAVEPOINT`, `RELEASE`, `START TRANSACTION` and
  `PREPARE TRANSACTION` are an error in `sql`, `sql_exec` and `sql_batch`** (in MySQL also `XA …` and
  `SET autocommit`), in `run`, `test` and `serve`, also behind a comment, and they do not reach the
  database. In MySQL, `SET autocommit` is any `SET` with `autocommit` in its text, also between
  backticks or in a literal (``SET `autocommit` = 0``); and a statement that starts with a comment
  the server may or may not run is read both ways (`/*!99999 SELECT */ COMMIT` is a `COMMIT`
  for MySQL 8.0). In `serve` a hand-made transaction wrapped the writes of the other routes: a `ROLLBACK`
  erased a row another route had already answered as saved, and a second `BEGIN` failed with
  `cannot start a transaction within a transaction`. Before:
  `sql_exec("BEGIN")` … `sql_exec("COMMIT")`, with `sql_exec("ROLLBACK")` in a `recover`. Now: put
  the statements in a task and call `sql_transaction(task)`.
- **In SQLite, a statement that leaves a transaction open on the connection is an error** and the
  transaction is rolled back.
- **In MySQL, a `sql_exec` without values runs one statement, as in SQLite and Postgres.** It ran
  every statement in the text (the driver always negotiates multi-statements), so
  `sql_exec("UPDATE …; START TRANSACTION")` opened a transaction by hand without being seen. A text
  with a second statement is now an error and nothing in it runs (MySQL's syntax error, with
  `one SQL statement per call` after it): run each statement with its own call. A procedure or
  trigger body (`CREATE PROCEDURE … BEGIN …; …; END`) is one statement and works as before.
  What it costs: nothing for a text without a `;` (a final one does not count), which is one
  statement and goes as before. A text with a `;` inside, also in a literal or a comment
  (`VALUES ('a;b')`), is checked by the server and costs one more round trip, unless the
  connection ran that same text recently and the server could prepare it: a
  `CREATE PROCEDURE … BEGIN …; END` cannot be prepared, so it costs that round trip every time.
  With `?` and a list of values nothing changes: the statement is prepared, as before.
- **In MySQL, a `CALL` whose procedure fails after it returned a result is an error.** It passed
  as a success: `sql("CALL p()")` gave the rows of the first `SELECT` and the error was dropped,
  and `sql_exec("CALL p()")` returned as if the procedure had finished. Now the error comes out,
  as when the procedure fails before its first `SELECT`; inside `sql_transaction` it makes the
  transaction fail, like any statement that fails.
- **In MySQL, a comment that only some servers run, before the first word of a statement, is an
  error,** and the statement does not run: `/*!80000 … */` with a version, or `/*M! … */`. Whether
  the server runs what is inside depends on its version, so the engine cannot tell which statement
  it is: `/*!99999 SELECT */ CALL p()` is a `CALL` for MySQL 8.0, and it ran without the check of
  a `CALL`. The lines `mysqldump` writes are of this kind (`/*!40101 SET NAMES utf8 */`): write the
  statement itself, without the comment. `/*! … */` without a version is run by every server and
  works as before, and so does any of them after the first word
  (`SELECT /*!80000 SQL_NO_CACHE */ …`), with two exceptions: right after `START` or `PREPARE` it
  is an error (it could be `START TRANSACTION`), and right after `CREATE`, `DROP`, `SET` or `LOAD`
  it is an error inside a transaction (above).
- **In MySQL, `PREPARE` and `EXECUTE` are an error in `sql`, `sql_exec` and `sql_batch`:** the
  statement they run is a text the engine does not see (`PREPARE s FROM 'COMMIT'`, then
  `EXECUTE s`, committed by hand). Pass the statement itself with `?` and a list of values; the
  engine prepares it. In Postgres and SQLite nothing changes.

## v0.6.58 — 2026-11-10

**Language and engine.**
- **`use "name"` loads a package by name.** The project file `synsema.json` says where each name
  comes from and pins it by hash:
  `{"synsema": "0.6.58", "modules": {"tok": {"url": "https://reg.example/tok/0.1.0/synsema.json"}}}`.
  `synsema get` downloads it, checks it and writes `id`, `version`, `hash` and `requires`. A name is
  `^[a-z][a-z0-9_-]{0,63}$`; a path (`./x.syn`) and `trusted:` work as before; a URL in the code is
  an error that says to put it in `synsema.json`.
- **Nothing is downloaded when a program runs.** Before the first statement (`run`, `serve`, `test`,
  `check`, `build`, `code`, `openapi` and the wasm hosts), the engine resolves every name the program
  can reach, also inside a branch that never runs, reads every file of every package once, checks
  every hash and keeps the bytes. A missing package, a changed byte in the cache or a malformed
  `synsema.json` is an error at that point that names the command that fixes it
  (`is not downloaded: run synsema get`, `the cached files of tok (…) no longer match their hash`).
  Workers of `serve` and `parallel_map`, agents and `spawn` use those same bytes.
- **The project** is the folder of the nearest `synsema.json` above the entry file. Without one, a
  program works as before. `"synsema": "X.Y.Z"` is the minimum engine
  (`this project needs synsema >= 0.6.60; this is 0.6.58: synsema update`); an unknown key is an error.
  A `synsema.json` owned by another user, in the root of the system's temp folder, that cannot be
  opened, or that is not a regular file, is ignored with a warning; `SYNSEMA_SAFE_PROJECT` (folders,
  or `*`) accepts one owned by another user, like git's `safe.directory`; one in the root of the temp
  folder is always ignored, like Go does. A
  binary built with `synsema build` does not check the minimum again: it was checked when building.
- **A package only uses what it declares, and only if the program granted it.** Every task and lambda
  written in a package runs with the package's `requires` (the union of its `require`s) intersected
  with what is in force, by any path: a call, a callback, a value returned and called later, a
  worker. A `require` in a package goes inside a task, with literals; it does not grant anything by
  itself. A callback the program passes to a package runs with the intersection. Inside a package,
  `cron_every`, `cron_after`, `approve … then` and agents are errors (the code would run later or in
  another interpreter without the package's limits), and `use "trusted:…"` is rejected. A package's
  exports are read-only for the program.
- **A package's templates are its own:** `render`, `include` and `layout` in a package resolve only
  against the package's files, without `file.read` and without the disk; a template of the package
  does not see the program's names.
- **The receipt says which packages ran:** `credentialSubject.modules` and `header.modules` in the
  sealed receipt (`{"direct": {"tok": "<id>"}, "packages": {"<id>": {"version", "hash"}}}`), only
  with packages. `direct` has each name the program itself uses, with the package it points to; a
  package reached only through another one is only in `packages`. `--replay` compares them before
  `program_sha`; `--replay-any-program` runs anyway. The attestation (`serve --attested`,
  `run --attest`) binds them in `config_sha`; for a program without packages `config_sha` is
  unchanged.
- **Nesting limit:** code that nests deeper than 1024 levels (parentheses, blocks, a chain of
  operators, calls or indexes, a chain of `otherwise when`, the pieces of a template (each text and each hole is one level:
  about 500 holes with text between them), also templates inside templates, and the blocks of an
  HTML template (`when`, `otherwise when`, `each`, `fill`)) is an error with its line (`the code nests deeper than 1024 levels`),
  the same in every host and in `synsema get`.
- **Fix: a body with more than 32 767 values in flight** (a list literal of 70 000 items, 70 000
  `|>` in one expression) gave a wrong result without an error: `length` of a 70 001-item list was
  4465. Such a body now runs statement by statement in the reference interpreter, with the right
  result. The same for 70 000 loops or `set s to s + …` in one body, more than 65 535 locals in
  `each` bodies of a task, 65 535 parameters, or `set x to x + …` on a local past the 32 767th slot
  of a task (before, `internal error in the engine`).
- **Fix: a recursion through code the reference interpreter runs** (such a body, a `try`, a
  template rendered inside the recursion, and every call with `--labels` or in the Vela guest,
  which run all code there) crashed the host before the recursion limit: the process died with a
  stack overflow (8 nested `when` × 2999 calls with `--labels`), and in wasm the module trapped
  (`Maximum call stack size exceeded`; with labels, a flat recursion at 563 calls in the wasm-web
  and at 250 in the Vela guest under wasmtime). The recursion limit now also counts how deep that
  code nests (each nested block costs a stack frame per call), so it gives `maximum recursion
  depth exceeded` first, in every host. In `serve` such a recursion took the whole server down,
  not just the route (one `try` around it, at 1000 calls): a route runs on a thread with 64 MB of
  stack, and there the limit now also looks at the stack the thread has left. The same in a
  `cron_every`/`cron_after` job, under `serve` and `run`: it ran on a 2 MB thread, and a recursion in
  the tick took the whole process down (one `try` around the call, at 23 calls in a debug build). A
  job now runs on a 64 MB thread, like a route, and gives the error.
  Every thread that runs the interpreter (`run`, `test`, `repl`, `serve` and the rest) now also looks at
  the stack it has left: a host where each call takes more stack than the one the limit was
  measured on (a debug build on macOS arm64: 6 nested `when` × 2999 calls with `--labels`) gives the
  error instead of overflowing.
- **Fix: a recursive task with many locals alive across the call** (about 80 or more) crashed the
  process on Windows (access violation, no message) once it ran native, past ~1000 calls; also a
  `serve`. A native frame no longer grows with the square of the locals (one deopt buffer shared by
  all exits: with 1000 locals a frame took ~4 MB), and a frame larger than 4 KB probes the stack.
- **Fix: a task with more than 65 535 names** (`let`, parameters) read the wrong variable when a
  lambda captured one: with 70 000 `let`, `v0` gave the value of `v65536`. A frame with more than
  32 767 names now looks them up by name, like the reference interpreter.
- **Fix: a module of an entry outside the current folder** (`synsema run ../app/main.syn`) resolved
  against the current folder: `use "./lib/a.syn"` loaded `./lib/a.syn` of the cwd if there was one, or
  said `module not found`. It now resolves against the entry's folder.

**`synsema get`.**
- Fetches each package from its `url` (any `https`; `http` only to loopback; up to 5 redirects, only
  to https, or from loopback to loopback), checks every file against the sha256 of the package's index, validates the package,
  installs it in the cache (`~/.synsema/modules/`, or `SYNSEMA_MODULE_CACHE`, relative to the project
  root) and writes `synsema.json`. A package is an index (`synsema.json` with `id`, `version`, `main`,
  `files` with a sha256 each, and its own dependencies pinned with their hash) plus its files; the
  hash is `tree-sha256:` over the index and every file, like Go's `h1:`.
- **Transitive dependencies** use minimal version selection: for each `id` the highest version asked
  for anywhere in the graph; the ones not named by the project go in `indirect`. The `id` is a URL
  prefix: a package is fetched from under its `id`.
- **Nothing that changes what runs is written silently.** Growing `requires`, a different version of
  an `id` already written, a new `id` brought by a package already there, or a version raised by
  another package all make `get` write nothing and print the command that accepts it, with the hash:
  `synsema get --accept med@tree-sha256:…` (by a direct name, or by `id`).
- `get --update <name>` fetches again and shows what changed; `get --check` checks, without the
  network, that every entry is in the cache, matches its hash and gives the same selection.
- A registry that changes a file without changing the index, or republishes a version with other
  content, is an error and nothing is installed (`the registry changed the content of tok 0.1.0
  without changing its version …`).
- Limits: 256 files, 4 MiB per file, 32 MiB per package, 128 bytes per path, 1024 packages in the
  graph, 64 levels of dependencies.
- The path of a package `url` (and of every redirect) uses only letters, digits, `/` and
  `- . _ ~ ! $ & ' ( ) * + , = : @`: no `%`-escapes, no `;`, no `\`, no `.` or `..` segment. What
  reaches the registry is what was compared with the package's `id`, whatever the server normalizes.
- A cached index that does not match its hash and cannot be replaced (read-only) is an error that
  names the file.

**Tooling.**
- **`synsema build`** puts the project's `synsema.json` and the packages in the bundle; the binary runs
  them from the bundle, without the cache and without the network. The bundle's root is the project
  root.
- **Fix: `static "/" from "."` in a built server** now serves the files that travel in the binary.
  Before, the root folder had no name in the bundle, the mount fell back to the disk, and the binary
  answered 404 when it ran from another folder. A package's files are never served by path.
- **`synsema code sha --json`** adds `packages` (`name`, `id`, `version`, `hash`, `main` as
  `pkg:tree-sha256-…/<file>`; empty without packages). Packages do not enter `program_sha`.
- **`synsema init`** (also `--synfide`, `--pwa` and `--desktop`) writes `synsema.json` with
  `{"synsema": "<version>", "modules": {}}` if there is none; an existing one is never touched.
- **`run_program`** passes the parent's cache to the child (`SYNSEMA_MODULE_CACHE`, absolute).
- **WebAssembly.** wasip1 reads `synsema.json` and the cache through `--dir`, and the cache only from
  `SYNSEMA_MODULE_CACHE`:
  `wasmtime run --dir . --dir <cache>::/cache --env SYNSEMA_MODULE_CACHE=/cache synsema-wasm.wasm main.syn`.
  The embeddable engine's `call_json` (and `@synsema/wasm`: `project` and `packages` in the options of
  `load`/`loadNode` and of each call) takes `project` (the text of `synsema.json`) and `packages`
  (`{"tree-sha256:…": {"<path>": "<text>"}}`); the instance keeps the verified packages by hash (up
  to 128 MiB, the least used go first) and says which in every response (`packages_held`), and
  `@synsema/wasm` does not send them again. An instance is one trust domain: give each tenant its own
  if that matters.
- **The Vela guest** carries a `synsema build` bundle in its app slot (`SYNSEMA.APPSLOT2`), so an app
  can use packages: `synsema build app.syn --engine-binary synsema-vela-guest.wasm -o app.built`, then
  `synsema run tools/embed.syn -- synsema-vela-guest.wasm app.built app.wasm`. `embed.syn` refuses a
  built app with a ceiling, `--serve` or `--audit` (the guest would refuse it at deploy).
  `tools/verify.syn` reads both slot formats and lists every file and package of the slot.
  `--source app.built` compares the whole bundle: every file, package and manifest field except
  `built_at` (a rebuild from the same source passes; anything else that differs is named);
  `--source app.syn` compares the main program only, so it fails (`does not cover`) when the slot
  carries more than that file. `--extract <dir>` writes the whole tree the slot carries (packages
  under `pkg/`). A bundle whose entry names (also inside a package) are not in normal form (`./app.syn`)
  or repeat, or that carries a package twice, is refused by the engine and by `verify.syn`; and
  `verify.syn` checks each package against its hash and shows and extracts only the files its
  index lists, the ones the engine reads, so what it shows is what runs. It also refuses a package
  the engine would not load (its index: a BOM, an unknown key, a missing `main`, `id`, `version`
  or `files`, a `main` it does not list; its paths; the section against the manifest; bytes after
  it) and fails a package whose minimum `synsema` is above the `--release`. A file the section
  carries and the index does not list is named, and `--source` does not pass it.

**Security: SQLite 3.54.1 (`rusqlite` 0.41, `libsqlite3-sys` 0.39).** RUSTSEC-2026-0459, published
on 2026-10-30, is a flaw in the C SQLite that v0.6.57 bundled (`libsqlite3-sys` 0.30.1). The engine
now bundles the fixed SQLite. A SQLite database opened with `db_open`, and the agent memory declared
with `require memory(...)`, reach it. One behavior changed with it: more than one statement in one
`sql`/`sql_exec`/`sql_batch` call is an error (see **Breaking**).

**Breaking.**
- **A `synsema.json` in the entry's folder or above is now read, and its folder is the project
  root:** `use "../x.syn"` may reach any file under it (before, only under the entry's folder),
  `synsema build` bundles from it, and a relative `SYNSEMA_MODULE_CACHE` is relative to it. Broken
  JSON, an unknown key or a minimum version above the engine stops every command before it runs.
  Rename an unrelated file with that name, or move the program.
- **A `use` that is not a path to a `.syn` file is checked before the program runs**, also in a branch
  or a task that never runs: `use "lib"` without a `synsema.json` that declares it, `use "https://…"`
  or `use "data.json"` stop the program before its first statement (before, only when that line ran).
  A `use` of a `.syn` file in a branch that does not run works as before. A local module path that
  resolves to `pkg:…` (a folder with that name, possible only outside Windows) is an error: it is the
  prefix of a package's modules.
- **Modules are read once per process.** A program that rewrites a `.syn` and loads it again in a
  `parallel_map` worker gets the first version, and a running `serve` no longer sees a change to a
  module used inside a task: restart it. A `use` of a `.syn` file that did not exist when the program
  started fails even if the file appears later
  (`module not found: ./late.syn (it did not exist when the program started)`), and one that could
  not be read then fails the same way (`module cannot be read: …`).
- **`synsema build` reads templates, `static` folders and `--include` from the current folder**, like
  `run` (before, from the entry's folder). Run `build` from the folder you run the program from.
- **`static` no longer serves hidden files**: a path with a segment that starts with `.` (`/.env`,
  `/.git/HEAD`) is a 404, from the disk and from a built binary, except `/.well-known/…`. Through a
  `static` mount, `build` does not put them (or the binary it writes) in the bundle, nor what a link
  inside the folder reaches outside it or in a hidden folder (the same as the disk); `--include` puts
  what it names. A built server also applies a `deny` set by the host that embeds the engine. On
  Windows a `:` in the path (an alternate data stream, `/file.txt:hidden`) is a 404. To serve a
  dotfile on purpose, give it a `route`. When the project root (the folder of `synsema.json`) is above
  the current folder, `build` fails if a `static` mount would serve the program, a module or
  `synsema.json` that the disk does not serve there (`static "/" from "."` run from `app/`): mount a
  folder that holds only what is served, or run `build` from the project root, where `"."` is the
  project root and serves all of it, the code included.
- **A recursion through code the reference interpreter runs reaches fewer calls** (above): each
  call costs what its nesting costs on the stack. A recursive task whose body nests deeply inside a
  `try`, has more than 32 767 locals, runs with `--labels`, or renders a template with deeply
  nested blocks, stops with `maximum recursion depth exceeded` before 3000 calls, the deeper it
  nests. Measured in a release build: with `--labels`, a body with 6 nested `when` still reaches
  2999 calls, with 8 it stops at 1499, with 12 at 999 and with 30 at 427; a `try` around 12 nested
  `when` stops at 999, with or without labels. Moving the nested blocks to a helper task reaches
  2997 again. In a `serve` route such a recursion also stops where the route's 64 MB of stack ends
  (a flat recursion with `--labels` reaches 2999 in release, about 1100 calls in a debug build); the
  same in a `cron` job. In wasm, where the stack is
  smaller, any such call costs at least one more level: a recursion through a `try`, or any
  recursion with labels on, reaches at most half the limit (300 calls in the wasm-web). Calls that
  run on the VM (most code) count as before.
- **The recursion limit under WASI (wasip1) is 300 calls, not 600**: wasmtime, the runtime of the
  Vela executor and of the wasip1 build, gives wasm half the stack of Node or a browser, and a
  recursion trapped before the limit (at 250 flat calls in the Vela guest). A recursion in the Vela
  guest, which runs with labels, reaches at most 150 calls, fewer the deeper its body nests.
- **Code nested deeper than 1024 levels** no longer parses (above), including a template with more
  than about 1 000 pieces (500 holes with text between them) and an HTML template with more than 1024
  nested blocks.
- **Vela: the app slot changed** (`SYNSEMA.APPSLOT1` → `SYNSEMA.APPSLOT2`) and the published guest's
  hash with it. The new guest still runs a module embedded the old way; the `embed.syn` of v0.6.57 does
  not find a slot in the new guest, and the new `embed.syn` refuses an old guest. Use the tools of the
  same release as the guest.
- **SQLite: one statement per `sql`, `sql_exec` or `sql_batch` call.** A second statement in the
  same call is now an error (`one SQL statement per call: …`) and none of them runs. Before, the first
  ran and the rest were dropped without a word: `sql_exec("CREATE TABLE u (x); CREATE TABLE v (y)")`
  created only `u`. A trailing `;`, spaces or a comment still work. Run each statement with its own
  call. It comes with the SQLite update (above).

**The `perf-guard` anchor was re-measured on CI** (`engine/perf/baseline.json`, from this release's
PR). Five rows went over the +0.3 % budget: `c_call4` (jit) +0.72 %, `a_name64` (jit) +0.60 %,
`c_each_empty` (vm) +0.63 % and (jit) +0.33 %, and `s_text_join` (ref) +0.44 %. `s_text_join` (ref)
is the recursion guard on each call of the reference interpreter, measured and accepted in review;
the other four were not broken down.

## v0.6.57 — 2026-11-06

**Engine.**
- **`matmul` uses every core and the bits do not change.** The threads split the output into tiles
  and each element is still one sum in one thread, so 1 thread and 12 threads give the same bits.
  Products with several batches (`matmul` of 3-D arrays) split the batches the same way. `matmul` no
  longer converts the arrays to another library's layout on the way in and out.
- **The bitwise promise of `matmul`.** On x86-64 with AVX2+FMA (the full x86-64-v3 level) or AVX-512
  (any OS, any number of threads), `matmul` follows a written order and gives the same bits on every
  machine: for each element, `k` in blocks of 512; each block is a chain of fused multiply-adds
  starting at `-0.0`, with `k` increasing; the blocks are added in order (`k = 0` gives `+0`). That
  covers `f64` and `f32`, matrix × matrix, matrix × vector and vector × matrix. On ARM, WebAssembly
  and x86 without FMA the result is correct but can differ in the last bits from one machine to
  another; there is no promise there. A CPU that lacks part of x86-64-v3 (a VM that hides `movbe` or
  `bmi2`, say) reports `"isa": "scalar"` and is outside the promise. The CI checks the promise on
  Linux and Windows; macOS on x86-64 runs the same code (the kernel is chosen by the CPU, not the OS)
  but no CI job runs it.
- **`SYNSEMA_THREADS`** caps the threads of `matmul` (default: the logical cores). It is read from
  the process environment, like the `serve` knobs. Under `serve`, each worker gets
  `cores / workers` unless `SYNSEMA_THREADS` is set; inside `parallel_map`, each worker gets its share
  of the caller's cap. A value that is not a whole number `>= 1` is reported once on stderr and
  ignored.
- **The receipt says where it ran.** `receipt()` has `credentialSubject.compute` and the sealed
  receipt (`run --auditor`) has `header.compute`: `{"device": "cpu", "os": "linux", "arch": "x86_64",
  "isa": "avx2+fma", "cores": 12, "threads": 12, "matmul_bitwise": true}`. `isa` is what `matmul` uses
  on this machine (`"avx512f+fma"`, `"avx2+fma"`, `"neon+fma"` or `"scalar"`), `threads` is the cap
  of the process (not how many a `matmul` used, which depends on the size of the data), and
  `matmul_bitwise` says whether the promise of `matmul` applies here. It describes the platform, not
  what the program computed, and has no CPU model.
- **`--replay` says when the platform matters**, before it runs (also when the replay then fails): a
  warning if either side is outside the promise of `matmul` (two ARM machines can differ too), a
  warning if the operating system differs (`exp`, `ln`, `sin`, `tanh` and the rest come from the
  system's libm), and a note if both are inside the promise with other instructions or threads. It
  never changes the verdict; a receipt without `compute` says nothing.

**Breaking.**
- **Receipts have `compute`, so the receipt of the same program differs between machines**, also
  with `--deterministic`. To compare two runs, compare `program_sha`, `declared_result_sha256`,
  `inputs` and `outputs` instead of the hash of the whole receipt.
- **`dot` adds in 16 lanes**: element `i` goes to lane `i mod 16`, each product is rounded before
  it is added (no fused multiply-add), the lanes are added in a fixed tree (`+8`, `+4`, `+2`, `+1`)
  and the elements past the last full group of 16 are added at the end, in order. It gives the same
  bits on every platform and is several times faster. The last bits can differ from v0.6.56, which
  added in order: `dot` of `[1e16, 1, 0, …, -1e16 (index 16), 0, …]` (32 elements) with `ones(32)` was
  `0.0` and is now `1.0`. `dot` of `f32` arrays still accumulates in `f64` and rounds once.
- **`matmul` of a matrix by one column (`[m, k]` by `[k, 1]`) follows the written order above**:
  v0.6.56 added the whole `k` in one chain, so with `k > 512` the last bits can differ.

**Fixed.**
- The error of `complex` with an array named only `f64` and `bool`: it now says
  `arrays hold f64, f32 or bool, not complex numbers`.

## v0.6.56 — 2026-11-05

**Engine.**
- **`f32` arrays.** An array is now `f64`, `f32` or `bool`; an `f32` array takes half the memory
  (`ones([1000000], dtype = "f32")` is about 4 MB). `array`, `zeros`, `ones`, `full`, `arange`,
  `linspace`, `identity`, `eye`, `random_normal` and `random_uniform` take `dtype = "f32"` (the
  default stays `"f64"`), and `astype(a, "f32" | "f64" | "bool")` converts (`astype` of a mask gives
  0/1, to `"bool"` is `a != 0` with NaN true, like numpy). `dtype(a)` says `"f32"`.
- **The rule: `f32` in, `f32` out.** Arithmetic, comparisons, the elementwise functions (`exp`,
  `sqrt`, `tanh`, `maximum`, `clamp`, `if_else`, `where`, `apply`, …), reductions by axis,
  `cumsum`, `diff`, `concat`/`stack`, indexing, `transpose`, `reshape`, `index_add`, `matmul` and the
  linear algebra (`dot`, `solve`, `inv`, `svd`, `lstsq`, `cov`, `corr`, `polyfit`, …) keep `f32`.
  A loose number is rounded to `f32` first (`w * 0.1` multiplies by the `f32` nearest to 0.1, like
  numpy 2; the coefficients of `polyval` given as a list too), and a mask takes the type of the other
  side (`m * w` is `f32`).
- **Mixing `f32` and `f64` is an error**, never a silent promotion: `w + a` →
  `'+': cannot mix an f32 array and an f64 array — convert one first: astype(x, "f32") or astype(x, "f64")`.
  The same text for every operation (`matmul`, `concat`, `set`, `if_else`, …), with the order of the
  operands.
- **How it computes.** Each element is computed in `f64` and rounded once to `f32`: bit for bit with
  numpy for `+ - * / // % sqrt atan2 hypot`; for `exp`, `ln`, `sin`, `tanh` and the rest of libm it
  is almost always the correctly rounded result (≤ 1 ulp; it is not compared bit for bit across
  systems). Reductions accumulate in `f64` and round once at the end (more exact than numpy's `f32`
  pairwise sum); `cumsum` accumulates in `f32`, in order, like numpy. `random_uniform(…, dtype =
  "f32")` is the `f64` draw rounded, between `low` and `high` taken as `f32` (the way `u < high`
  compares them): it never gives `high`, since a draw that rounds up to it becomes the `f32` just
  below, so `every(u >= low)` and `every(u < high)` are always true; a sample is always finite, even
  with `low` or `high` outside the `f32` range. When `low` and `high` round to the same `f32` the
  interval is empty, and it says so (`random_uniform: low = 1e-45 and high = 2e-45 round to the same
  f32, so [low, high) is empty in f32 — widen the interval or use dtype = "f64"`). `matmul` in `f32`
  is native (faer's `f32` kernel), not `f64` rounded.
- **Reading an `f32` gives a Synsema number with the exact value**: `w[0]`, `each`, `to_list` and a
  reduction to a scalar give `0.10000000149011612` for an element stored as 0.1. Printing and `json_encode` use the
  shortest decimal that reads back to the same `f32` (`[0.1, 0.33333334]`); an array with more than
  100 elements prints as `array(shape=[…], N elements, f32)`. Vector parameters of the databases
  are written the same way.
- **`f16` and `bf16` are byte formats.** `array_to_bytes(a, "f16" | "bf16")` writes them and
  `array_from_bytes(b, "f16" | "bf16")` reads them into an `f32` array (model weights). They are not
  array dtypes: `zeros([2], dtype = "f16")` says so and names `array_from_bytes`.
- `array_to_bytes(w)` of an `f32` array writes 4 bytes per element (its own type); `"f64"` widens it.
- **`concat([m, m])` and `stack` of masks give a mask** (before, `f64` 0/1). A mask with a number
  array gives that array's type.
- **`where(a, (x) => …)` keeps the array's type**, and on a mask the predicate receives `true`/`false`
  (before, `f64` 0/1).

**Breaking.**
- **`array_from_bytes(b, "f32")` returns an `f32` array** (before, `f64` with the widened values).
  It prints its shortest decimals (`[1.5, -2, 0.1]`); mixed with an `f64` array it is the mixing
  error. To keep the old behavior: `astype(array_from_bytes(b, "f32"), "f64")`.
- **The lineage of a value with arrays carries their type and shape** (`encoding: "ndarray"`). Every
  array, `f64` included, is hashed as `{dtype, shape, data}` (`json_encode` of the value with each
  array replaced by that map). Before, `array([[1, 2]])` and the list `[[1, 2]]` had the same hash;
  now an `f32` and an `f64` with the same values, or an array and the list of its numbers, differ.
  Receipts recorded before keep their `"json"`/`"jcs"` encoding and still verify; a new run of the
  same program over arrays commits to different bytes. The recipe, so that anyone can recompute it:
  the keys of a map are sorted as in `"jcs"` (by UTF-16 code units), the map of an array is always
  `dtype`, `shape`, `data` in that order, numbers and text are written as `json_encode` writes them
  (`1.0`, `0.10000000149011612`; NaN and infinities as `NaN`/`Infinity`), and a value nested deeper
  than 64 levels is not this recipe (it goes to `"jcs"`, which rejects it).
- `w[0] == 0.1` is `false` for an `f32` array (`w[0]` is `0.10000000149011612`): compare in `f32`
  with `equal(w, 0.1)`, or round the number first.
- The `dtype` error of `array_to_bytes`/`array_from_bytes` lists the new formats
  (`dtype must be "f64", "f32", "f16", "bf16" or "bool", got …`).

**Fixed: `http_get` and the other `http_*` stop when the response is complete.** They read until
the server closed the connection, so a server that answers and keeps it open (Chrome's
`/json/list`, several proxies and embedded servers) made them wait for the whole `timeout` and fail
with `os error 10060`. Now they read the headers and then exactly `Content-Length` bytes, or up to
the last chunk and its trailers when chunked; the response to a `HEAD`, a `204` and a `304` have no
body, and an interim `1xx` (`100 Continue`, `103 Early Hints`) is skipped. A `Content-Length` that
lists the same number several times (`2, 2`, left by a proxy; empty elements are skipped) is that
length; a length is only digits (`+2` is invalid). A response with
neither a length nor chunked reads until the close, and so does one with an invalid or contradictory
length or a transfer coding other than chunked. The streaming reader of `llm_stream` and the
providers follows the same rule, and so does `attest` talking to the dstack agent. A response head
(status line and headers) larger than 1 MiB is an error
(`the HTTP response head is larger than 1048576 bytes`), and so are more than 8 interim responses
(`the server sent more than 8 interim (1xx) responses`). A chunk size line longer than 4096 bytes is
an invalid size, which ends the body there, as an invalid size always did. Decoding many small chunks
is linear (it was quadratic in the number of chunks: 786 KB in 1-byte chunks took 2.4 s of CPU).

**Fixed: signed zero.** `cumsum` of an array that starts with `-0.0` keeps `-0.0` (numpy), and `dot`
of two empty vectors is `0.0`, not `-0.0`, in `f64` and in `f32`.

**Fixed: an auditor key that starts with `--`.** The public key of `synsema receipt keygen` is
base64url of 32 random bytes, and one in 4096 starts with `--`: `run --auditor <key>` and
`test --auditor <key>` took it for a flag (`--auditor requires a value`). A valid auditor key is now
taken as the value; a flag in its place (`run --auditor --flat`) is still that error. `serve` and
`run --auditor=<key>` already took it.

**The `perf-guard` anchor was re-measured on CI** (`engine/perf/baseline.json`, from this release's
PR), with the new row `s_arrays_small` (arithmetic on small arrays). Three rows went over the
+0.3 % budget in code this release did not touch: `o_plus` (jit) +0.57 %, in the allocator
(`malloc_consolidate`, `unlink_chunk`), and `s_text_join` (jit and vm) +0.33 %, in
`__memcmp_avx2_movbe`.

## v0.6.55 — 2026-11-04

**Engine.**
- **An array carries its element type:** `f64` or `bool` (the mask that comparisons return),
  behind the same pointer, so a value is still 24 bytes. A mask prints as `[false, true]`, `to_list` gives booleans, `json` gives `true`/`false`, it keeps its type across
  `parallel_map` and the snapshots of `serve`, and the charts and database parameters reject it
  (`chart_svg: a mask (bool array) is not a series — m * 1.0 gives 0/1 floats`; for a parameter,
  `sql: a mask (bool array) is not a vector — …`).
- **Comparisons give masks.** `a > 2`, `2 < a`, `a >= b` (numpy broadcasting) return a mask; `NaN`
  compares `false`. `dtype(a)` is `"f64"` or `"bool"`. A mask in arithmetic is 0/1 (`m * 1.0`),
  `sum(m)` is the count of trues (an integer; by axis, the counts), `mean(m)` the fraction. Masks are not ordered
  (`m > m` is an error) and a list is never turned into an array behind your back
  (`a > [1, 2]` → `… make it an array first: array(xs)`).
- **Elementwise builtins:** `equal`, `not_equal`, `logical_and`, `logical_or`, `logical_not`,
  `if_else(m, x, y)` (numpy's three-argument `where`), `maximum`, `minimum` (NaN propagates), and
  `clamp` on arrays (with two numbers they follow the language: `maximum(2, 3)` is `3`, like
  `max`, and `equal` compares big integers exactly, like `==`). `where(a, m)` keeps the elements where the mask is true (`a[m]` in numpy);
  `some(m)`, `every(m)`, `count_where(m)`, and `some`/`every`/`count_where` with a predicate over an
  array; `apply` that returns bools gives a mask. `any`, `all`, `clip` and `scatter_add` are not
  defined and say what to write instead.
- **Index with positions and write into an array.** `M[[1, 0]]` and `a[array([0, 3])]` give those
  rows in that order (a position may repeat); `take(M, [1, 0], axis = 1)` does it on any axis (with
  more than one axis the axis is required: numpy's `take` without one flattens). `set a[1] to 9`,
  `set M[0] to array([7, 7])` (a number fills the row), `set M[0][1] to 9` and
  `set a[[0, 2]] to array([4, 4])` (a repeated position keeps the last value) write the array.
  Writing has value semantics, like lists: an alias, a task's argument or the array an `each`
  walks do not change, and an array nobody else holds is written in place, without a copy per
  write — `set T[i][j][k]` writes the element into `T` without copying its row, and the array a
  module exports is written in place by its tasks and from outside (`set m.STATE[1] to 70`). A mask holds `true`/`false` and an `f64` array numbers (`set a[0] to true` → `… use 1.0`);
  a mask as a position is an error that names `where(a, m)` / `if_else(m, 0, a)`. An index that
  rebinds the variable it writes (`set a[f()]` where `f` does `set a to …`) is an error
  (`set: the index changed 'a' while it was being written …`): the write never lands in the array
  the variable held before. With `--labels` an array is private as a whole: it takes values at most
  as private as the variable it is reached from (`set m.a[0]` is checked against `m`); writing into an array inside a list or map takes indices that run no
  code (`let i be f()` first), and when the statement touched private data the errors of the write
  reach the operator as a diagnostic (the program sees the fixed cut text). An alias taken inside the
  index is `in_use` with and without `--labels`.
- **`index_add(a, positions, values, axis = 0)`** returns a new array with the values added at those
  positions; repeated positions accumulate in order (the gradient of an embedding).
- **`each` walks an array** along its first axis: the elements of a 1-D array (numbers, or
  booleans for a mask) and the rows of a matrix, reading each one when its turn comes (it does not
  build them all first); `{ each }` in templates too. A 0-d array is an error.
- **Numeric functions work elementwise:** `sign`, `gamma`, `lgamma`, `erf`, `erfc`, `factorial`
  (as `f64`), `real`, `imag`, `conj`, `arg`; `is_nan`, `is_finite`, `is_infinite` give masks;
  `pow`, `atan2`, `hypot`, `log_base`, `beta`, `gcd` and `lcm` broadcast; `round_to(a, 2)`. A test
  walks every numeric builtin with an array so none is left out; `complex` on an array says that
  arrays hold `f64` or `bool`.
- **`transpose(a, axes)`** reorders the axes (`np.transpose`; a negative axis counts from the end).
  **`matmul` takes batches** (3-D or more, the batch axes broadcast like numpy's; 2-D with 3-D too).
  `matmul` and `dot` with a matrix and a vector name the Synsema form, with the vector's length
  (`… for a matrix times a vector: matmul(M, reshape(v, [3, 1]))`); before, each pointed to the
  other.
- **Arrays to bytes and back:** `array_to_bytes(a, "f64" | "f32" | "bool")` and
  `array_from_bytes(b, "f32", shape = [2, 3])`, little-endian in C order; `f32` rounds to nearest
  and reads back as `f64`.
- **Seeded random arrays:** `random_normal(g, [2, 3], mean = 0, std = 1)` and
  `random_uniform(g, [2, 2], low = 0, high = 1)` give the same numbers as numpy's
  `default_rng(seed).normal(…, size)` / `.uniform(…, size)`, bit for bit; without a shape they give
  one number (`random_uniform(g)` is `g()`).
- The errors of comparisons, `==`, conditions, broadcasting and array indexing say the line
  (`file.syn:3:6: an array is not true or false — …`).
- **Fixed:** with `--labels`, `apply` over a private array (or with a captured private value) stopped
  the run with `private(x)`; it now gives a private array.
- **Fixed (since before this version, for lists):** with `--labels`, an error of `set` that depends on
  private data — an out-of-range private index (`set xs[secret]`), the length of a private list or
  array walked with a public index, the shape or the type of a private value — could be caught with
  `try/recover` and showed the data in its text. It now stops the run like the same error in a read
  (`xs[secret]`): it is not caught and the run stops with `private(x)` and the place.
- A `set` that fails halfway through its path and is caught no longer keeps a copy of the array alive
  until much later (each caught failure on a large matrix held a full copy). The same holds for a
  failed block of `synsema test`, a failed line of the REPL and the next entry of a `serve` worker.

**Breaking.**
- **`==`/`!=` with an array no longer answer `false` in silence.** Two arrays are still compared as
  whole values (same type, shape and values). Against a number, a list or another type it is an
  error that names the elementwise form (`== compares whole values; for elementwise: equal(a, 3)`);
  a mask against a `f64` array is an error too. `x == nothing` still answers `false`. `in`, `match`
  and `contains` do not change.
- **An array is never true or false.** `when a`, `while m`, `assert(m)`, a guard, `and`/`or`/`not`
  and a predicate that returns an array are errors that suggest `some(m)` / `every(m)`,
  `length(a) > 0` or `logical_and`. Before, a non-empty array counted as true.
- `arrays do not support ordering comparisons` is gone (comparisons work now).
- **With `--labels`, a `try` whose body wrote into a private list, map or array runs its `recover`
  under that private context**, as if it had read it (the write now counts as touching the private
  data; a read already did this). A `recover` that then assigns a public variable stops the run. To
  count failures in public, move the write out of the `try` or make the counter private.
- **`-m` on a mask is an error**, like `-true` (numpy rejects it too): `logical_not(m)` flips it,
  `0 - m` gives the 0/-1 floats. Negating a `f64` array works.
- `each x in a` over an array walks it instead of failing with `Cannot iterate over array`, and
  `Cannot set index on array` is gone (`set a[i]` works).

**`perf-guard` allows +0.3 % over its anchor** (was +0.2 %). With `lto = true`, a change in one part
of the engine moves how LLVM inlines code elsewhere: in this release `s_csv` on the tree-walker
grew +0.22 % inside an `IndexMap::get` with `csv.rs` untouched, and the VM loop
moved 1-1.7 % depending on the build machine. The anchor was re-measured on CI for this release.

## v0.6.54 — 2026-11-02

**Behavior changes (read these first).**
- **An option that `run_program` does not know is an error, and nothing runs.** A misspelled key
  was ignored: with `{"ceilng": "net=*"}` the child ran without the ceiling you meant (with the one
  it inherits from the caller). The error lists the valid options (`ceiling`, `profile`, `env`,
  `timeout`, `cwd`, `filename`, `explain`), as `run` does since v0.6.52. Options that are not a map
  are an error too. **Breaking** for a program that passed keys of its own.
- **WebAssembly: a URL whose host is not plain ASCII is an error.** Write an internationalized name
  as punycode (`xn--…`). The host maps such a name (full-width digits, `。`) before connecting, and
  the engine cannot tell which address that is. Native builds are unchanged.
- **`synsema run --format json` keeps the first 50 000 audit entries (at most 16 MB of them)**
  and counts the rest in `audit_dropped`; `--audit <path>` still writes them all. Every capability check is an entry, so
  a program that read an allowed file 100 000 times carried all of them in the report.

**New.**
- **`run_program` returns the child's stderr.** `r.stderr` is the list of lines the child wrote to
  stderr (its `eprint`, and the notices of its engine), apart from `output` and `errors`; before,
  they were lost. It keeps up to 10 MB and 100 000 lines; past either, `r.stderr_truncated` is
  `true`.
- **`run_program(code, {"explain": true})` gives the structured diagnostic.** `r.diagnostic` is the
  map `run --explain --format json` prints: `error_type`, `message`, `line`, `column`,
  `source_context` (the child's own code around the error), `error_category`,
  `retry_makes_sense`, `suggestions`, `variables`… — what an agent needs to fix the code it wrote.
  It is `nothing` when the run went well, without `explain`, when the program ended with `exit`,
  when only an agent failed (its line is in `errors`) or when the flow checker stopped the run.
  `errors` stays a list of text.
- **`synsema run --format json --diagnostic`** adds that `diagnostic` to the report (it is how
  `run_program` gets it). Each variable is cut at 1000 characters (in `--explain` too), and with
  private data in the run (`--labels`) `variables` is `null`, like `steps`.
- **`--explain` on a lexer or parser error gives its line and column.** It gave `line: 0` and the
  place only inside the message; now the message is the error alone and the place is in its
  fields, with the code around it.
- **`synsema check` warns of `tls auto` with two IPs in `domain`**, with the text `serve` stops
  with when it starts (a client that connects to an IP sends no server name).
- **The wasip1 binary takes `--auditor <key>` and `--receipt <path>`** (or `SYNSEMA_AUDITOR_KEY`), like
  `synsema run`: the sealed receipt goes to stderr before the output, or to that file. A
  `--receipt` that cannot be written is an error before the program runs. The run key is
  ephemeral (the receipt says `"identity": "ephemeral"`): `SYNSEMA_IDENTITY_KEY` is not read.

**Fixes.**
- **An agent that fails under `serve` leaves its line in the console** (`Agent error [id]: …`, as
  under `run`). It left nothing. With `--labels` it still leaves nothing, like the rest of the
  agents' output in that mode.
- **`oidc_verify` no longer asks the identity provider again for every token with an unknown
  `kid`.** It fetches the JWKS again at most once every 30 seconds, also when many requests arrive
  at once (they wait for the one fetch in flight), and a fetch that failed is not repeated in that
  time (the error says so); a token with a known key is still checked against
  the cached keys. Before, whoever sent tokens with made-up `kid`s made the engine call the provider
  once per token. The error of an unreachable JWKS now says why (the connection, DNS, TLS or
  timeout error) instead of `status 0`.
- **WebAssembly: a private IP written in the URL is checked by the engine.**
  `http_get("http://169.254.169.254/")` reached the host's `http` hook with `require net`; now a
  private address has to be named by the program (`require net("169.254.169.254")`), as natively.
  Every form a browser reads as an IP counts too: `http://2852039166/`, `http://0xa9fea9fe/`,
  percent-encoded digits (`http://%31%36%39.254.169.254/`), long leading zeros and `http:` without
  slashes. A name that resolves to a private address is still the hook's to check: the engine does
  not resolve names there.
- **WebAssembly: `llm_step` and `llm_stream` with a host that offers `llm` are an error that says
  why** (the host's hook answers whole texts: tool calling and streaming are not available in that
  embedding). They returned `"[no llm provider]"`, which looked like an answer. Without the hook,
  the offline placeholder is unchanged.
- **A receipt made without a real clock leaves the time out.** In `wasm32-unknown-unknown` without
  `set_clock`, `validFrom` and the sealed receipt's `started` said `1970-01-01T00:00:00Z`; now
  `validFrom` is left out (as without `time`) and `started` is `null`.
- **WebAssembly: the `net` check reads the host and port as the browser does.** With
  `require net("example.org")`, `http_get("http://evil.example\@example.org/")` passed the
  check and the host connected to `evil.example` (a browser ends the host at `\`). Now a URL whose
  host or port a browser reads differently from the `net` check is an error before the `http`
  hook. With `require net("example.org:443")`, `https://example.org:8443\@example.org:443/`
  connected to port 8443 the same way. Native builds connect to the host they check and are
  unchanged.
- **WebAssembly: `http_get` and the other client builtins accept only http and https**, as native
  builds do; other schemes (`ftp://…`) reached the `http` hook.
- **A WebSocket opened inside `sandbox under` reconnects under that block's limits**, also when
  the block has ended. It was judged with the capabilities in force when it reconnected.
- **`run_program` reads the child's report with limits.** It read the child's output whole: a
  child that printed 40 MB took over 200 MB in the caller. Now `r.output` keeps the first 100 000
  lines (past that, `r.output_truncated` is `true`); a report larger than 32 MB is not read and
  is an error that says so; and more than 100 000 errors make `ok` false, with an error that says
  the rest was dropped. The audit keeps its first 50 000 entries and `r.audit_truncated` says when
  it was cut (it does not change `ok`). The audit takes at most 16 MB of the 32, and the rest is
  the program's output and errors: a child that prints more than 16 MB should write big results
  to a file.

## v0.6.53 — 2026-11-01

**Behavior changes (read these first).**
- **A `secret()` passed to the child of `run` is an error.** In `env` the child got the text
  `secret(K)`, as an argument too, and as `stdin` it was dropped without a word. Now each of them is
  an error that names where the secret is, and nothing runs, as in `run_program` and `proc_spawn`.
  **Breaking:** if the child really needs the value, pass `reveal(secret("K"))` (it needs
  `require reveal("K")` and stays in the audit).
- **`/.well-known/synsema-auth` is a reserved URL like `/llms.txt` or `/openapi.json`.** A route
  with parameters (`route "GET /*path"`) took it, while it lost every other URL the engine
  publishes. Now the engine answers it whenever it publishes it (a server with `auth with`, without
  `private` or `discovery off`); with `private` or `discovery off` the route gets it, as before.
  **Breaking** only under `serve --attested`, where a route declared for it is now a load error,
  like the other reserved URLs.
- **A gate inside `parallel_map` or an agent approved itself.** It had no human channel, and
  without one a gate said yes. Now it uses the program's channel: under `serve` it waits (or, with
  `then`, leaves a pending approval), and in a run without a terminal it is denied. In `conform`
  and `test` nothing changes. **Breaking** for a program that relied on the `true`.
- **`cron_every` and `cron_after` are an error inside a `sandbox`, a trusted tool, a tool run by
  `call_tool`, an agent or a request authenticated with a capability token.** The task runs
  later with the program's capabilities: under `serve`, a task scheduled from a `sandbox` wrote
  what the block could not. The error says why. **Breaking** for a program that scheduled from one of those places (under
  `run` the job had the block's capabilities and failed in the log).
- **`ask … with [options]` that nobody answers gives the first option as text**, like an answer
  typed by a person. A list of numbers gave the number, so a program that compared it with a
  number passed when nobody answered and failed when someone did. **Breaking** for a program that
  relied on the number.

**New.**
- **`make_dir(path)`** creates a folder and the ones above it that are missing (like `mkdir -p`)
  and returns `true`, also when it already exists. It needs `file.write` for each folder it
  creates, not only the last one, and a link on the way is judged by where it really leads. A file
  on the way is an error.
- **`run(…, {"isolate": …, "max_file_mb": N})`** caps the size of each file the isolated child
  writes. It is a cap per file, not on the disk: many small files still fill it. A child that writes
  past it is killed by the kernel (`SIGXFSZ`); then `r.killed_by` is `"max_file_mb"` and
  `r.exit_code` is `-1`. Without `isolate` it is an error, like `max_memory_mb`.
  `r.isolation.max_file_mb` says what was enforced.
- **`approve <message> then <task>`** (also `confirm … then` and `ask … then`): an approval that
  does not wait.
  - Under `serve` the route goes on at once. The gate gives back the id of the pending approval,
    which is listed and answered by the same `/approvals` routes, console line and webhook as
    always.
  - When a person answers, the engine calls `task(decision, message, id)`: `true`/`false` for
    `approve`/`confirm`, the answer text for `ask`. When it expires (`within`, or
    `SYNSEMA_HUMAN_TIMEOUT`, default 300 s), it calls the task with what a gate that waits gives
    when nobody answers: `false`, or for `ask … with [options]` the first option as text (`""`
    without options).
  - What is pending is kept in the state folder (`.synsema/state/approvals-<port>.json`, or
    `SYNSEMA_STATE_DIR`) with a hash of the token, never the token. It survives a restart, and the
    token sent before still answers it. A program that does not use `then` writes nothing.
  - The file is the truth for every process that shares it: two `serve` on the same port (the
    handoff of `SYNSEMA_REUSE_PORT`) see the same pending approvals, and each one is answered or
    expires once. While a `serve` is shutting down an answer gets 503 and stays pending.
  - Only the tasks the program names in a `then` can be called from the file, and the file has to
    be private and not a link (on Unix, owned by the user that runs `serve`, mode 600; on Windows
    it takes the permissions of its folder). An entry that does not qualify is ignored with a
    warning and left in the file. A filesystem that does not keep Unix permissions (a Windows drive
    mounted in WSL) cannot hold it: the gate is an error that says so, and `SYNSEMA_STATE_DIR`
    moves the file.
  - The task runs at most once: once an answer is taken, a crash before the task finishes loses it.
    A shutdown waits for a running task within `SYNSEMA_SHUTDOWN_GRACE`.
  - The task has to be a task of the program that takes three parameters; anything else is an
    error at the gate. Inside a `sandbox`, a trusted tool, a tool run by `call_tool`, an agent or a
    request authenticated with a capability token it is an error too: the task would run with the
    program's capabilities.
  - If the port changes between runs, `serve` names the files of the other ports that still have
    pending approvals.
  - Outside `serve` the gate is answered on the spot, as without `then`, and the task runs right
    away.
  - `when approve "x" then a otherwise b` is still the inline `when`: inside the condition of a
    `when`, `then` belongs to the `when`.
- **`r.killed_by` in the result of an isolated `run`:** `nothing` when the child exited on its own,
  `"max_file_mb"` as above, or `"signal N"` for any other signal.
- **Restarting a `serve` without refusing connections** (Linux):
  - **Socket activation:** when systemd passes the listening socket (`LISTEN_PID`/`LISTEN_FDS`,
    a `.socket` unit with `ListenStream=`), `serve` listens on it instead of opening the port.
    systemd keeps the port open between the old process and the new one, so with `systemctl
    restart` the connections that arrive meanwhile wait instead of being refused. It takes the
    socket of the port it serves on (the main port, the `:80` of `redirect https` and of the ACME
    challenge).
  - **`SYNSEMA_REUSE_PORT=1`** opens the port with `SO_REUSEPORT`: a new process listens on the
    same port while the old one drains (start the new one, wait until it answers, send `SIGTERM`
    to the old one, which stops accepting and finishes what it has). A few connections already
    queued on the old process can be reset when it closes, unless `net.ipv4.tcp_migrate_req=1`;
    socket activation does not have this gap. Without it, a second `serve` on the same port is
    still "address in use". On Windows it is ignored (with a notice): there the handoff is the
    drain of `SYNSEMA_SHUTDOWN_GRACE`.
  - A gate that waits (without `then`) stays in the old process: it is not handed over, and while
    both listen an answer can reach the new one and get 404. Approvals that have to survive a
    restart use `then`.
  - systemd passing two sockets for the same port is an error at start (one would never be
    accepted). The sockets synsema does not take are not inherited by its children.
- **`tls auto` for the server's IP, without a domain:** `domain "203.0.113.7"` (or a list with
  domains and IPs) gets a certificate for the IP.
  - It is ordered with the ACME profile `shortlived` when the CA offers it. Let's Encrypt issues
    for an IP only with that profile, and the certificate lasts about six days.
  - It is renewed by its own lifetime: a third of its life before it expires, at most 30 days
    before. A 90-day certificate is still renewed at 30 days.
  - A client that comes in by the IP sends no SNI; it gets the certificate of the IP even when a
    domain is listed first. So it is one IP per `serve`: two IPs with `tls auto` are an error at
    start.
  - An IP is validated by HTTP-01 or TLS-ALPN-01, never DNS-01, even with `tls dns`. The
    TLS-ALPN-01 challenge is found by the reverse name the CA sends (`7.113.0.203.in-addr.arpa`).
  - With an IPv6 `domain`, the base URL of the sitemap, `robots.txt` and OpenAPI puts it in
    brackets.
- **A warning when the program of an isolated `run` is a link that leads out of what the child
  sees** (the `python` of a venv made by uv or pyenv links to a base interpreter outside the
  project). The child can run that file but not read the folder around it, and fails with an error
  of its own; synsema now names the folder to add to `"file.read"`.

**Fixes.**
- **`http_get("http://localhost:…")` reaches a server that listens on IPv4 only.** `localhost`
  resolves to `::1` first (Windows) and a `serve` on `0.0.0.0` listens on IPv4 only; the client
  tried just the first address and failed. Now the HTTP client, `ws_connect` and `proxy to` try
  every address the name gives, Happy Eyeballs style (RFC 8305): the next one starts when the
  previous fails or has not connected in 250 ms, and the first to connect wins; the others are
  closed then. Each address is
  still checked against the program's `net` grants before it is tried.
- **Zombies when synsema adopts orphans** (it is PID 1 in a container, or a subreaper). What an
  isolated child left running and `run` killed was never reaped when the child had no folder to
  write to, and could be missed with one; each stayed a zombie of synsema until it exited.

## v0.6.52 — 2026-10-31

**Behavior changes (read these first).**
- **A `net` scope whose port is not a port is an error.** `require net("localhost:*")` loaded and
  granted nothing: `*` is not a port, so the scope named a host called `localhost:*` and
  `localhost:8080` stayed `Capability not granted`. Now the port has to be a number from 1 to
  65535, or absent, everywhere a `net` scope comes in: a literal `require` (a load error, so
  `check` reports it too), a computed one, the host of `require secret(…) for net(…)`,
  `--cap-set` and the caps of `captoken_mint`/`captoken_attenuate`. The port is written with
  digits only (`8080`, not `08080` or `+8080`), an IPv6 address with a port goes in brackets
  (`[::1]:8080`, not `::1:8080`), inside the brackets goes an IPv6 address, nothing may follow the
  bracket but `:port`, and a CIDR's prefix is a number without leading zeros, from 0 to 128 for
  IPv6 and 0 to 32 for IPv4 (`10.0.0.0/33` loaded and granted nothing). An IPv4 network written
  as IPv6 (`::ffff:10.0.0.0/104`) needs a prefix from 96 to 128 and now contains those IPv4
  addresses (`10.x`); before, it contained none. **Breaking:**
  write `net("localhost")`, which already reaches every port of the host, or
  `net("localhost:8080")` for one.
- **A link to another granted place works with the two grants.** With `file.read("./proj/**")` and
  `file.read("./outside/**")`, reading, listing or looking at `./proj/out_link/…` where `out_link`
  leads to `outside` was refused since v0.6.45, and the message asked for a grant the program
  already had. Now each side is judged by its own grant: the path by the one that covers its name,
  where it really leads by the one that covers that place. Both have to be in the same layer
  (program, host ceiling, `sandbox under`, token). Without the second grant it is refused as
  before.
- **`run` and `proc_spawn` reject an option they do not know.** `{"isolated": true}` ran the child
  without isolation; now it is an error that lists the valid options, and nothing runs. Options that
  are not a map (`run(cmd, args, 10, "isolate")`) are an error too.
  **Breaking** for a program that passes keys of its own. `proc_spawn(…, {"isolate": …})` is an
  error too: isolation for long-lived processes comes later.
- **`..` after a folder in the program of `run`/`proc_spawn` is an error**, and in its `cwd` when
  the program is named with a path. The permission check read `./x/../tool` by name as `./tool`,
  and the system ran the `tool` next to wherever `x` leads. Write the path without it.
- **`delete_file` of a link removes the link and is judged by where the link is**, not by where it
  leads, like `unlink`. Deleting `./out/link` with `file.write("./out/**")` was refused when the
  link led outside `./out`, although nothing outside is touched.
- **`run` reports the exit code when synsema was started with `SIGCHLD` ignored** (Linux). It
  inherited that from whoever launched it, and every `run` returned `-1`; synsema now restores the
  default at start, so its children no longer inherit it ignored either.

**New.**
- **`run(cmd, args, timeout, {"isolate": …})` runs the child isolated by the kernel** (Linux 6.12+,
  Landlock ABI 6). The child reads the system folders (`/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`,
  `/opt`) and writes nowhere but what the program delegates (`{"file.read": "./data/**",
  "file.write": "./out/**"}`, each one covered by the program's own grants) and a temporary folder
  of its own as `HOME`/`TMPDIR`. A folder or file delegated for writing is readable by the child
  as well (it reads what it wrote), so it needs `file.read` too. Where it may write it creates files,
  folders and links, but not FIFOs or sockets (FIFOs only in its temporary folder). It has no
  network; it cannot signal or trace processes outside its tree, read `/proc` or the kernel log,
  create namespaces, mount anything or use `io_uring`, and its environment is clean.
  `"max_memory_mb"` caps the address space of each process the child runs. When `run` returns,
  everything the child started has been killed too. The result says what was enforced:
  `isolation: {landlock_abi, network: "none", max_memory_mb}`.
  - Each delegated path is judged where it really leads, and the kernel is handed that same place
    (opened once), so a link that changes between the check and the start does not move it. A
    `..` after a folder is an error, and so is a folder with a `deny` (of reading or of writing)
    that reaches inside it: the kernel cannot leave a hole in a delegated folder, so delegate the
    parts the program may use.
  - Once a folder has been delegated for writing, no path the program names that goes through a
    link inside it is followed for the rest of the run: files, databases, the program to run and the
    `cwd` of a child. The child could have replaced a folder there with a link to somewhere no grant
    names. What the child wrote is read as usual, and a link it left can be deleted.
  - While a child with write access to a folder runs, the folder is lent to it: no path the program
    names that goes through the folder or ends in it is granted, under any name for that place
    (other capitals where the file system ignores them, a bind mount), and no other child receives
    it. Read or change it after `run` returns. Before the child starts, `run` waits up to 10 s for
    what another task is already doing in the folder; if that has not finished, `run` fails with
    `another task is still using …` and nothing runs. From the moment `run` asks for the folder,
    any further path in it is refused to that task as well, as to a new one. When the child ends,
    whatever it left running is killed; a process stuck in the kernel is waited for up to 2 s, and if
    it outlives that, the folder stays lent for the rest of the run. Isolated `run`s start one at a
    time, then run in parallel.
  - It fails closed where it cannot be enforced: an older kernel, Windows and macOS give an error
    and nothing runs. **An engine older than v0.6.52 ignores `isolate` and runs the child
    unconfined.**
  - It shares the host's kernel and its `/etc`. Unlike a container, the child sees the host's
    `/etc` and the numbers of other processes; unlike Docker's default, it has no network. For
    hostile code from several tenants on one machine the right tool is still a microVM. Network
    through a proxy that enforces the program's `net` grants, Windows and macOS come later.

**Fixes.**
- **`synsema check` (and `ast`, `openapi`, `code`, `build`) no longer overflow the stack** on a
  deeply nested program. On Windows the release died at about 90 levels, and `check` of a small file
  died too when a deep one sat in the same folder. They now parse on the engine's thread, like
  `run`.

**Messages.**
- **A missing handle names the builtin that gives it.** `term_write(nothing, "x")` said `expected a
  connection handle from ws_connect()`, and the same for processes, watchers, subscriptions, TCP
  connections and pipes. It now names `term_open()`, `proc_spawn()`, `watch()`, `bus_subscribe()`,
  `tcp_connect()` or `pipe()`, and for a terminal says that `term_open()` gives `nothing` without
  one.
- **`set r["status"] to 500` on what `ok`/`respond`/`render`/… return** said `Cannot set index on
  map`. It now says the value is read-only and how to build another one (`fail(500, msg)`,
  `respond(r["body"], r["content_type"], 500)`, `with_header(r, name, value)`).
- **`captoken_attenuate` speaks of a wildcard only when there was one.** From a token with
  `net("10.0.0.0/8")`, asking for `127.0.0.1:8080` said a wildcard reaches only public addresses;
  now it says the new caps are not covered, as it did before v0.6.51.

## v0.6.51 — 2026-10-29

**Behavior changes (read these first).**
- **`print` inside a plain `sandbox` block fails, with or without a host ceiling.** The block denies
  every capability, and the message has said so since v0.6.50, but without `--sandbox`/`--cap-set`
  `print` still went through (`time` and `random` did not). With a ceiling, `print` was denied
  only if it was the program's first `print`: one before the block let the ones inside through.
  Now `print`, `eprint`, `show`, `log` and `term_write` inside a plain `sandbox` fail with
  `Capability not granted: stdout — a sandbox block denies every capability…`, every time.
  `term_write` used to skip the `stdout` check altogether (a terminal opened before the block wrote
  inside it, and under `--cap-set` without `stdout`); it now asks for `stdout` like `print`.
  **Breaking:** compute the value in the
  block and print it after (`let r be 0` / `sandbox` / `set r to f(x)` / `print(r)`), or use
  `sandbox under {}`, which lets the process's capabilities (`stdout`, `stdin`, `time`, `random`)
  through within the host ceiling, as before.
- **`list_dir` no longer looks behind a link the program cannot follow.** Since v0.6.45 a link's row
  (`is_link: true`) carried the `is_dir` of what it points to, and the engine read that from disk
  even when the link led outside the program's `file.read`: listing a folder told the program
  whether a place it had no access to was a folder. Now the target is looked at only if the
  program could read it (the same decision `file_info` makes on the link's path, judged on disk);
  otherwise the row says `is_dir: false`, `size: 0`. This also applies when the grant is the folder
  alone (`file.read("./proj")` without `./proj/*`): `file_info` of the link was already denied
  there. A program that walks a tree checks `is_link` first; following such a link with `list_dir`
  or `read_file` is denied with the message that names the link, as before.

**Security.**
- **An attenuated capability token no longer reaches what its root token could not.** A token
  minted with `{"net": "*"}` (or `net` without a scope) reaches only public addresses: a wildcard
  never names a private one. Its holder could attenuate it, without the key, to
  `{"net": "127.0.0.1:…"}` or `10.0.0.0/8`, and `captoken_verify` gave back only the last block's
  caps, so the root's rule was lost: under `auth with`, `sandbox under` or `run_program`, the holder
  reached the internal network through a program that declared it. Now a token is the intersection
  of all its blocks, like Biscuit tokens and macaroons: `captoken_verify` also returns `chain` (each
  block's caps, root first), and every block is a layer that a private address has to be named by,
  including a name that resolves to one. `captoken_attenuate` refuses a private address the parent
  reaches only through a wildcard, saying why, and `captoken_verify` treats a hand-made block that
  does it as invalid. Since `captoken_attenuate` exists.
- **A `run_program` child no longer reaches a private address its caller could not.** The child's
  ceiling travelled as a flat `--cap-set` (what both allow, compared by name), which loses that
  same rule: a caller with `require net("*")` (public addresses only) could give its child
  `net("127.0.0.1:…")`, which the wildcard covers by name, and the child connected. Now the child
  also inherits, layer by layer, everything that limited its caller: its grants, its host ceiling,
  its `sandbox under` blocks and its tokens (with all their blocks), plus the token passed as
  `ceiling`. A denial in the child says it is outside what the calling program could do.

**Fixes.**
- **A task that defines a task (or binds a lambda) no longer keeps every call's frame alive.**
  `task mk(i)` with `task inner(x)` inside (or `let f be (x) => x + i`) left each call's variables in
  memory: the frame binds `inner` and `inner` closes over the frame, a reference cycle nothing
  freed. v0.6.50 release: 38 MB after 32 000 calls, ~1.4 KB per call (since v0.6.49 or before). Now,
  when a call ends and the only things holding its frame are closures bound in that same frame,
  the frame is freed on the spot, like a frame without closures (the same probe: 38 MB → 13 MB
  after 32 000 calls, and still 13 MB after 64 000). A closure that left the frame
  (given back, stored in a global or a list) keeps it alive and sees its variables, as before; when
  that escaped closure dies, the cycle it had with its frame is still not collected (there is no
  cycle collector).
- **A module with no tasks is one instance, like any other module.** With `use "./a.syn" as m` in the
  program and `use "./a.syn" as a` in a module `b`, `set m.X to 5` was not seen by `b` (`a.X` stayed
  `1`) when `a.syn` only exported data: nothing kept that module's scope alive, so once it finished
  loading its map stopped being a module, and `set m.X` copied it into the program's `m`. With a
  task in the module it already worked. Now the interpreter keeps every module it loads, and every
  view of it (`use` in the program, in another module, an alias, a `parallel_map` worker, a `serve`
  request) reads the same variable, like Python's `import`. Since v0.6.49 or before.
- **What `render`, `respond`, `ok` and the other server values return reads like the map it says it
  is.** `type_of(r)` said `map` and `r.body` worked, but `r["body"]` failed with `Cannot index into
  map` and `keys(r)` with `keys() requires a map, got map`. Now `r["body"]` is `r.body`, and
  `keys`, `values` and `contains` see its fields (`body`, `content_type`, `status` for `render`;
  `status`, `value` for `ok`). It stays read-only, as before.
- **`content()` honors the page's `lang` and keeps presentation out of its JSON.** The HTML page
  always said `<html lang="en">`; now `"lang": "es"` in the meta goes there (screen readers,
  translators and search engines read it), and without it the page is still `en`. The JSON form
  (`Accept: application/json` or `.json`) carried the raw HTML of `header`/`footer`, the `class`
  and the stylesheet URL in its `meta`, which the docs said it did not: they are how the HTML looks,
  not data of the page. They are left out now; `title`, `description`, `lang` and the rest stay.
- **A long decimal read from JSON outside `json_decode` is the nearest number.** `json_decode` has
  always read `1792711237.7256045` exactly, but the engine's other JSON readers (a persisted agent's
  state, the arguments of an LLM's tool call, a MySQL `JSON` column, a sealed receipt) could read it
  1 ULP off (`…7256043`). They all read the nearest `f64` now. Measured cost: +10 % parse time on a
  document made only of 17-digit decimals, +1 % on a typical mixed one.

- **Two programs in one process no longer share what belongs to each run.** Whether the program is
  a `serve`, whether it already listens, its `shutdown()`, the mTLS identity it declared with
  `mtls_identity`, the names it redacts private values with, and the `serve --sandbox`/`--cap-set`
  ceiling were process-wide, and the first program to set one set it for every other. A
  `shutdown()` drained every `serve` in the process and ended it, the next `serve` started already
  draining, a `run` beside a `serve` could shut the `serve` down, and a second `serve` ran under the
  first one's ceiling. A `synsema` process runs one program, so the CLI was not affected; an
  embedder or a test binary that runs several was. Now each run carries its own state, and
  everything that works for it shares it: its `serve` workers, cron jobs, agents and `parallel_map`
  workers, and the `test` blocks of `synsema test`. Signals (Ctrl+C, SIGTERM) still reach every `serve` in the process. For Rust embedders:
  `run_serve_program` now returns its result when the run's servers finish draining, instead of
  ending the process, and lets go of what served the run outside its listeners: the :80 redirect
  and the ACME challenge listener close their ports, certificate renewal stops (one in progress
  finishes first), and each worker of the interpreter pool drops the interpreters it kept for the
  run and the database they held open (a busy one, when it takes its next request), as does the
  registry `openapi_json()` reads (a finished `serve` no longer counts as another server of the
  process). A preamble that fails after a `serve on` is already listening ends the run the same
  way: the server drains and stops, and the error comes back; before, it kept serving. With
  `synsema serve` the process used to exit at once and cut the requests in flight; now they finish,
  within `SYNSEMA_SHUTDOWN_GRACE`, before it exits with the same code. Before the error, stderr says
  that the preamble failed after `serve on` and the server is stopping.
- **A `serve` under load no longer leaks a little memory per request.** The constructor a request's
  interpreter keeps for the agents it spawns held itself through a cell it owned, a reference cycle:
  every interpreter built for a request on an extra pool thread (one per request while others wait
  on I/O) left behind that constructor and the references it held. Each interpreter now gets a new
  constructor over the same shared state, with no cycle. Since v0.6.42 (from v0.6.7, once per
  worker).

**Messages.**
- **`state_get` and the other `state_*` outside a `serve` request say where they live.** In a
  `parallel_map` worker launched by a route, in an agent, or in a program without `serve`, they
  failed with a bare `Undefined variable: 'state_get'`. The message now adds that they are the
  shared state of `serve`, which exists in a request (the route and the tasks it calls), and to
  call it in the route and pass the value in.
- **`synsema update` and `synsema init` point to the skill installer every agent uses.** They named
  `install-skill.sh | bash`, which installs only into `~/.claude/skills`. Now `init`'s `hello.syn`
  and `.env.example` say `npx skills add kitecosmic/synsema -g -y` (once per machine, for every
  agent it finds), and `update` says `npx skills update -g`. Without Node, both give the `curl`
  installer and its `-s -- --agents` option for Codex and opencode.

- **A `run_program` whose child does not fit says so.** What limits the caller travels to the child
  in an environment variable, and its ceiling and `filename` on the command line; Windows caps each
  near 32 767 characters, and a caller with hundreds of long grants (or a very long `filename`)
  failed to start the child with a system error (`os error 206`). Now, past 30 000, on every
  platform, it fails with `run_program: the caller's capabilities are too many to pass to the
  child (N bytes; the limit is 30000)` or `run_program: the child's command line would be N
  characters (its ceiling and filename); the limit is 30000`.

**New.**
- **`synsema check --templates <dir> <file>`** checks every `render("…")` with a literal path (and
  its `include`/`layout`) against that folder, the way a trusted tool reads the folder the host gives
  it with `--trusted-templates name=<dir>`. Before, `check` of a tool looked for its templates in the
  current directory and failed unless it ran from inside that folder. Without the option, a missing
  template now says to pass it. The program's modules are still resolved from the file.
- **The `.md`, `.json` and `.html` suffix works on literal routes.** `route "GET /historial"` that
  gives `content(…)` now answers `GET /historial.md` with Markdown and `GET /historial.json` with
  JSON, as a route ending in a `:param` already did; before, those URLs were a 404. The suffix is
  tried only when no route matches the whole path, and a real static file at that path still wins,
  and so do the URLs the runtime publishes (`/openapi.json`, the agent card): a route named
  `/openapi` does not take `/openapi.json` while the runtime publishes it (with `private` or
  `discovery off` the route takes it, as a `:param` route does; under `serve --attested` it never
  does, since the program cannot declare those URLs there either).
  Same in `serve` and in the embeddable wasm handler. A route that gives
  something other than `content()` ignores the suffix, as with `:param` routes.

**Correction to the v0.6.50 notes.** They said that under `serve` a trusted tool's `set t.X` fails.
Measured, it does what it does under `run`: it changes the program's copy of `t.X` (the tool keeps
seeing its own value), and what fails is adding a name the tool does not export (`set t.Y`). The
docs already say this.

**Performance.**
- **Building a set of capabilities costs less than half.** Since v0.6.47 the grants are kept in
  their canonical order (most specific first), and every comparison recomputed how specific each
  grant was by walking its scope. That set is built on every `serve` request, every tool call and
  every `parallel_map` worker. Now each capability computes it once when it is created: building a
  set of 11 grants went from 2.5 µs to 1.0 µs. The order and every decision stay the same.
- **For Rust embedders:** `Capability`'s fields are private now; read them with `ty()` and
  `scope()`, and use `with_scope` to get one with another scope.

**Release pipeline.** Nothing a program sees changes; what changes is how the binaries are built.
- Every GitHub Action moved to its Node 24 release (`checkout` v7, `setup-node` v7, `setup-go` v7,
  `cache` v6, `upload-artifact` v7, `download-artifact` v8, `attest-build-provenance` v4,
  `action-gh-release` v3), still pinned by commit SHA. GitHub was running the old ones on Node 24
  by force with a deprecation warning. `download-artifact` v8 now fails on a digest mismatch
  instead of warning.
- The jobs that ran on `ubuntu-latest` now name `ubuntu-26.04`: GitHub moves that label to 26.04
  between 2026-10-19 and 2026-11-19, and a release whose legs land on different images is harder
  to reason about. `perf-guard` stays on `ubuntu-24.04` (its anchor was measured there) and the
  second Vela guest leg on `ubuntu-22.04`. The Linux binary still asks for glibc 2.17 at most (it
  is built against 2.17 with zig, and the release fails if that floor rises).
- The Windows build no longer installs NASM: `ring` 0.17 from crates.io ships its assembly already
  assembled for Windows, and nothing else in the tree calls NASM. The action that installed it had
  no Node 24 release.
- The npm jobs no longer write an `.npmrc` with a placeholder token and `always-auth` (npm 12 says
  `always-auth` stops working in its next major). They publish with the token npm exchanges through
  OIDC (trusted publishing), as before, and nothing else.

## v0.6.50 — 2026-10-28

**Behavior changes (read these first).**
- **A module sees only its own names and the builtins, never the names of the program that imports
  it.** Until now a file module (`use "./lib.syn" as lib`) looked up a name it did not define in the
  globals of whoever imported it: `lib.syn` could read (and `set`) the importer's `TASA` (defined
  before or after the `use`), and a program that bound a builtin's name (`let upper be 3`) changed
  that builtin for all its modules. The meaning of a module depended on who imported it. Now a
  module resolves its free names in its own definitions and in the prelude (the builtins, `pi`,
  `tau`, `e`, `inf`, `nan`, and whatever the host registered before the program's first
  statement), like modules in Rust, OCaml, Go or Python (a module sees its globals and `builtins`,
  never `__main__`'s). Trusted modules already worked this way (v0.6.46). The same rule holds under
  `serve`, `parallel_map`, agents, `synsema test` and the REPL. A value the program passes in (an
  argument, a callback, a lambda) keeps its own scope, as before, also when the module keeps it and
  calls it later from a request, a worker or an agent (a lambda of module `a` that module `b`
  keeps closes over `a`, whatever the order of the `use` lines, and never reads a name of `b`).
  **Breaking:** a module that read a global of its importer now fails with `Undefined variable:
  'TASA' — 'TASA' is a name of the program that imports this module, and a module sees only its own
  names and the builtins: pass it as an argument or define it in the module`. Write `lib.cobrar(n,
  TASA)`, or move `TASA` into the module (`export let TASA be 2` if the program needs it too). A
  `set` from the module on the importer's variable fails the same way. Measured over 247 modules of
  real programs: none depended on it.

**New.**
- **`--trusted` runs under `synsema serve`.** Each worker gets the same trusted tool the program
  loaded: its tasks, its siblings and its top-level state (each request starts from the state the tool had
  when the program loaded it, as with a file module),
  hung from the trusted base of that worker and wrapped in that worker's trusted scope (the task's
  `require` ∩ `--trusted-cap-set`). The tool's top level runs once, when the program loads it, not
  per request; a `use "trusted:t"` inside a route gets that same tool. Everything that holds under
  `run` holds here: the tool does not see the program's globals, `set t.X` fails, a task of the
  program passed as an argument fails (a trusted tool takes data, not code), and with `--labels` the
  argument keeps its label and the tool declassifies only what its task declares.
- **A trusted tool renders the templates the host gives it.** `--trusted-templates t=./dir` (also
  in the wasip1 CLI; in wasm, `trusted: { t: { source, templates: { "r.html": "…" } } }`, where a
  name is normalized as `render` looks it up and two names for one template are an error, as in a
  directory) reads the tool's templates at
  startup, before the program runs. Inside the tool, `render`, `include` and `layout` resolve only
  against that set: never the working directory (which the program can write) nor the program's
  bundle, and without `file.read` (they are part of the tool, as a bundle is part of its program).
  A template's free names are the builtins, not the program's (`{upper(x)}` is the builtin even if
  the program defines `task upper`). Symlinks in the directory are not followed. Without templates
  from the host, `render` inside a tool is still an error, now naming the flag, and a
  `render("literal")` in the tool's source fails when the tool loads, before any data reaches it.
  The sealed receipt's `trusted` sha of a tool with templates covers its source and its templates,
  so `--replay` notices a changed template; a tool without templates keeps the sha of its source.
- Under `run`, `parallel_map(t.f, xs)` and an agent that calls `t.f` now carry the trusted tool.
  Before, `parallel_map` failed with `Cannot call value of type nothing` and the agent did not find
  it.

**Fixes.**
- Under `serve`, a module that exports only data (a map of callbacks built by one of its tasks,
  `export let M be armar()`) crossed into each request as plain data: its lambdas lost the module and
  a call to a private helper of the module failed with `Undefined variable` (under `run` it worked).
  The module is now recognized as such, and its callbacks close over it.
- **A task that crosses into another interpreter keeps the locals of whoever made it.** A lambda or
  a local task that goes to a `parallel_map` worker, an agent or a `serve` request now carries the
  locals of the task that built it (copied: a `set` on a captured local changes the worker's copy,
  not the original). Before, `task f(n)` with `give parallel_map((x) => x * n, xs)` failed with
  `Undefined variable: 'n'`, and so did a local task that called itself or wrote a local of its
  task. A list that holds tasks now crosses like a map that holds them (`let L be [(x) => PRE + x]`
  then `L[0](x)` in a worker failed with `Cannot call value of type text`), also inside a module
  and in a trusted tool, whose task keeps the tool's scope. Only the locals the task names cross: a
  large local it does not use costs nothing.
- **A `type` or `enum` defined at the top level or exported by a module now works in a `serve`
  route, and a builtin, a constructor or a trusted task held under another name crosses too.**
  Under `serve`, `Punto(1)` in a route failed with `Undefined variable: 'Punto'`; an `enum` variant
  with a payload (`Forma.circulo(2)`) or the constructor of a module's `export type` or `export
  enum` (`m.Punto2(3)`, `m.Estado.pago("x")`) failed with `Cannot call value of type text` (a
  variant without one, `Forma.vacio`, already worked); and a global alias of a builtin (`let SS be
  state_set`) failed with `Undefined variable: 'SS'`. A builtin bound to another name (`let up be
  upper`, `{"f": upper}`, in a local, a global or a module) crosses by its own name; a `type`'s constructor or an `enum` variant's (`Punto(x)`,
  `Forma.circulo(r)`) crosses by its definition; a trusted task in a variable (`let G be t.leer`)
  keeps the tool's scope. Before, the name was missing in the worker (`Undefined variable: 'up'`)
  or arrived as text, and a local that shadowed an outer name read that other value without an
  error. A generator held in a local is an error that says so, like one at the top level, and a
  closure of the engine (`read_body`) fails when called in the worker, naming itself, as does a
  builtin the worker does not have (`state_get` in a `parallel_map` worker of a request).
- In a template, a private value is written as its value whether it comes straight from the data
  (`{c.name}`) or from a call (`{upper(c.name)}`), and the HTML carries its label. Before, the call
  wrote the marker `private(customers)` (its result carried the label of the render) and the plain
  field wrote the value. A private value the template reads from elsewhere (written, or deciding a
  `{ when }`) also labels the HTML.
- With labels, an error whose text was redacted because it touched private data
  (`Runtime error: private(customers)`) now tells the auditor why: the real text goes to the sealed
  receipt's envelope, which only the auditor opens, with or without a ceiling. With a ceiling the
  program still sees the same fixed text, and the operator detail (a log) stays redacted, with its
  location.
- A task with `require` defined inside another task, a route, an agent or a loop no longer copies
  its body each time its definition runs: every definition shares one body without the `require`
  lines, like a task without them. Before, each definition copied the whole body: in v0.6.49 a
  150-line task defined in each of 2 000 calls peaked at about 390 MB.
- **A task of a trusted tool that an export holds inside a map or a list** (`export let M be {"f":
  helper}`, then `t.M["f"]()`) now runs in the tool's scope, with its `require` ∩
  `--trusted-cap-set`, like an exported task. Before, it ran with the program's capabilities.
- **Embedding (Rust API, breaking):** what describes a run travels with it. `RunResult` has
  `exit_code` (the code of `exit(code)`, if the program called it), `steps` and `touched_private`;
  `engine::last_run_exit_code()`, `last_run_steps()` and `last_run_touched_private()` are gone. They
  were process globals ("the last run"): a host running two programs at once read the other's.
  Building a `RunResult` by hand takes `..Default::default()`.
- A receipt's `program_sha` describes the program of the process. A process that ran two different
  programs (an embedder, a test binary) has none, and the receipt carries `null`; before, the receipt
  of the second program carried the sha of the first. With one program per process (`synsema run`,
  `serve`) nothing changes, and under `serve --attested` the attested identity still decides;
  `synsema test` on several files runs several programs, and only the first carries its sha.
- A run waits for every agent, also the ones an agent spawns. Before, if `Pub` spawned `Sub` and
  finished first, the run ended without `Sub`: its output was lost and its label cut could miss the
  run (which then exited 0). The same under `synsema test`, `--explain` and `conform --swarm`. On
  `exit`, an agent spawned while the others are being stopped is stopped too, and `exit` now stops
  the live agents under `--explain`, `synsema test` and `conform --swarm` as well (before, they hung
  waiting for an agent that never ends). `run --explain` exits with the code of `exit`, like `run`
  (it exited 1).
- A missing `require` inside an agent now says to add it to the body of that agent (the program's
  `require` does not reach an agent); before, it pointed to the program's preamble. In a
  `parallel_map` worker, which inherits from whoever launched it, the text names both places. A
  `decide` served by the judge inside an agent names the agent's body too. Inside a `sandbox` block
  the text says that the block denies every capability and to use `sandbox under {…}` (stdout,
  stdin, time and random cannot be listed there, but any `sandbox under`, also `sandbox under {}`,
  lets them through), or to run it outside the block; before, it asked for a `require` that was
  already there. It names what decides there: the program, the agent, the trusted task, or, in a
  `parallel_map` worker, the program or the agent that launched it.
- Two startup warnings for lines that do nothing:
  - `--cap-set llm=P` (or `judge=P`, also in `--trusted-cap-set`) without `@`, when no other item
    names a provider for P: the program may
    declare `require llm("P")`, but P's data goes to no model until the item names the provider
    (`llm=P@<provider host>`, `P@*` for any). Before, it showed only at the first call.
  - In a trusted tool, a `require` in a task the module does not export grants nothing (the exported
    task the program calls opens the scope with what it declares). The tool now warns when it loads,
    once per line. A task the module exposes in an export (directly, by another name, or inside a
    map or a list) counts as exported; one that an exported task or lambda only calls does not.

**The `perf-guard` anchor was re-measured on CI** (`engine/perf/baseline.json`, from this release's
PR). No function of arithmetic or of maps changed; the compiler stopped inlining two of them into
the interpreter, whose code grew in this release:
- `Number::add` is now a call in the tree-walker (`ref`): `loop`, `loop_each`, `o_plus` and `c_base`
  rise 0.24–0.27 %, `s_spectral` 0.6 %;
- `indexmap`'s lookup by text (`get_index_of`, `get_full`, `get_mut`) is a call in `s_words`: +1.4 %
  (jit), +0.7 % (vm), +0.25 % (ref). The function now counted on its own accounts for more than the
  whole rise: the rest is what the callers no longer count.
- Other rows drop: `a_args*` and `a_name64` 0.4–0.6 % (vm, ref), `c_base` (vm) 0.5 %.

## v0.6.49 — 2026-10-26

**Behavior changes (read these first).**
- **Under a ceiling, a program publishes only what it declares: `require declassify("P")` bounds
  `declassify`, like `require net` bounds the network** (with `--labels`). Since v0.6.46 the ceiling
  alone decided: `--cap-set stdout,declassify=customers` let `declassify` remove `customers` from a
  program that never declared it. Now, under a ceiling (`--cap-set`, `ceiling` in wasm) nothing is
  granted from the environment: the program's `require declassify("customers")` grants it, and it
  goes through the ceiling like any other `require` (`--sandbox` and `--deterministic` have no
  `declassify` to allow: under them nothing is published, as before). A
  `require declassify("billing")` under `declassify=customers` is refused (the audit says so), and a
  bare `require declassify` under a scoped ceiling is wider than the ceiling and refused whole, as
  `require net` is under `net=api.x.com`. Without a ceiling nothing changes (`declassify` is still
  granted, like `unsafe` in your own crate), and without `--labels` it is not checked. A trusted
  task is "a program" here: under `--trusted-cap-set` it publishes what its own `require
  declassify(...)` declares (what the v0.6.46 entry already said; it is now true), and so is an
  agent, which declares its own capabilities: the program's `require` does not reach it.
  **Breaking:** a program that runs under a ceiling with `--labels` and declassifies needs `require
  declassify("<principal>")` in its preamble, in the trusted task, or in the agent that
  declassifies. The refusal says where the line goes: in a trusted module, the exported task that
  runs it and `--trusted-cap-set` (also when an agent calls it; while the module loads nothing
  is declared, not even by a task its top level calls, so it says to move it into an exported task
  that the program calls); in an agent, that agent's body (an
  agent spawned by another declares its own too); otherwise the program's preamble or the body of
  the agent that runs the code (a `parallel_map` inside an agent inherits the agent's
  capabilities, so the agent's line covers it).
- **The Vela guest's bundled app, and the two example apps, now declare `require
  declassify("app")`**, for the change above (the guest runs its app under `stdout,declassify=app`).
  An app written for the v0.6.48 guest that declassifies without declaring it gets a
  `label_violation` from this guest on: add the line. The guest's sha256 changes with its app.
- **A secret inside the payload of `push_send` is an error**, as in `json_encode` (A4). Before, the
  payload carried the marker `[redacted]` as if it were data, with a `[serve]` warning. The error
  names where the secret is (`push_send: the payload["k"] is secret(K)…`); the payload goes to the
  browser, another owner, so there is no host to bind it to: leave it out. A task or a builtin
  inside the payload is an error too.
- **`run --replay` refuses a receipt of another program.** It compares the receipt's `program_sha`
  with the program's (the same hash as `synsema code sha`) before running, and stops with exit 2 if
  they differ or the receipt has none; the receipt's header now also records the sha256 of each
  `--trusted` module (`trusted`), and a replay with other trusted modules stops the same way:
  `--replay: the receipt is of another program (program_sha … in the receipt, … here); to run this
  program against it anyway, add --replay-any-program (the result is not a verification)`. With
  `--replay-any-program` it runs, and the verdict ends with `(another program: not a
  verification)`. Before, a different program replayed in silence and could end in "match".
- **The `reason` of an `llm-data` audit entry names the permission**: `Granted by
  llm("customers@api.anthropic.com")`, like any other permission used (before it was the operation,
  `generate`). Receipts and audits written before this version say `generate`; a tool that reads
  them has to accept both. There is one entry per call, with the principals the program declares
  (never the real ones of the value, which would depend on the data).
- **Replacing a task of a trusted module from outside is an error** (`set t.reply to f`: `cannot
  replace the trusted task 'reply' from outside the module`), and so is adding a name it does not
  export (`set t.NEW to 1`). Before, the first changed only the program's copy and the second added
  a key; a module loaded from a file already refused both. Setting an exported variable still
  changes the program's copy only.

**Corrections to the v0.6.46 entry** (the engine already did this; the entry said otherwise, and is
corrected in place):
- the clock is fenced in the whole program, not only in a private branch (A2);
- `mnemonic_generate`, `hd_derive` and any operation that creates or returns a new secret do not run
  in a private branch (A3); `reveal` and `sign` do;
- a CIDR grant covers the addresses written inside it, never a name, whatever it resolves to (A5);
- `discovery off` turns `/robots.txt` off too, with `private` or without it (A6).

**Fixes.**
- **`@synsema/wasm`: `run()` and `runAsync()` pass `auditor` and `sealedBytes`**, and return
  `receipt`. Before, only the raw ABI did, so the sealed receipt the v0.6.46 entry announced for
  wasm never came back through the package. `test()` and `handle()` build no receipt: an `auditor`
  or a `sealedBytes` there is an error (`auditor: only run seals a receipt`), where the engine used
  to ignore it. `index.d.ts` declares them,
  with `dispatchHostSync` and `module`.
- **wasm: the audit entries of a trusted tool carry `context: "trusted:<module>"`**, as in the native
  runtime.
- **A `require llm("P")` (or `judge("P")`) refused by a ceiling with a bare `llm` says why**: the
  ceiling's `llm` allows public data only, and data private to `P` goes to the model with
  `llm=P@<provider host>` (before, only "above host ceiling"). The rule does not change: a bare `llm`
  in the ceiling never covered private data.
- **The redaction warning names `serve` only under `serve`.** Outside it (`evm_rpc` under `synsema
  run`, …) it says `synsema: warning: secret(K) was redacted in a value serialized to JSON`.
- **`synsema --help` (and `help`, `-h`) prints the usage**, which now lists `--trusted`,
  `--trusted-cap-set` and `--replay-any-program`.
- **`synsema code check`**: a deprecation warning has its line and the file as given (it had line 0
  and the absolute path in the message); a missing-capability warning points at the call that
  needs it, not at the start of the task; the `check` tool of the MCP server describes what it
  returns today. For a `declassify` without `require`, it suggests `require declassify("<principal>")`
  (a bare one allows any principal).
- **`synsema check` sees `declassify`/`private` read as a value** (an alias, a list entry, an
  argument), like `run` and `code check`: exit 1 with the file, line and column.
- **The tasks of a trusted module can be described with `tool_spec` and dispatched with
  `call_tool`**, with named arguments (`call_tool(t.reply, {"customer": c, "text": "hi"})`), and
  called with named arguments (`t.reply(c, text = "hi")`). They run in the module's scope as when
  called by position; typed parameters are checked; a task or a lambda among the arguments is still
  an error. Before, they could only be called by position.
- **`read_line` with a private prompt outside a private branch** says the prompt is private and goes
  to stdout (before, it said "under private control flow").
- **Sealed receipts:** what `edit_file` reads is a lineage input, like `read_file`; `synsema test`
  takes `--auditor` (and `--receipt`) for one test file, as `run` does; `serve` opens the
  `--receipt` file for each receipt, so one deleted or moved while it runs is created again (before,
  on Windows, the following receipts were lost in silence).
- **`--replay` says what it compared.** After a run that stopped with an error it no longer says
  "match" (it says how far it got); a run that ends with `exit(n)` is compared to the end, and the
  verdict says `ended with exit(n)` (a match exits with `n`; any difference exits with 1, with or
  without `exit(n)`, so a matching `exit(1)` and a difference share the code and the verdict's
  text tells them apart); it counts the clock readings (`the same 2 clock readings`) and
  a run that read the clock more or fewer times than the recorded one is a difference (exit 1),
  unless the receipt cut its clock readings, which the verdict then names; the warning names what
  was cut (`kept N clock readings and truncated M`), never "truncated 0 sealed entries".
- **`sign` with `SYNSEMA_SIGN_CEILING` in a private branch says the rule** (it said `Runtime error:
  private(app)`), and so does creating a secret there or from a private value: `a secret cannot be
  created or chosen under private control flow — … create or pick the secret before the when (or
  the loop) that depends on the private value`, and `a secret cannot be made from, combined with or
  chosen by a private value — …` (it said `a secret is already opaque; use private on the value you
  compute`). The texts are fixed: they name no site, key or value.
- **A CIDR grant and a name**: the error explains that the grant covers addresses, never a name,
  and gives the line to write (`require net("db.internal:5432")`).
- **A warning at load for `generate "x" + c`**: it reads `(generate "x") + c`, so the model does not
  see `c`; the warning (once per site, also in `check` and `code check`) suggests `generate "x"
  given c`.

**Messages.**
- `in_units(5, "hours")` suggests a duration in the unit asked for (it always said `"minutes"`);
  `in_units("5", "hours")` says the first argument is not a duration (it said the unit was wrong);
  an unknown unit lists the valid ones.
- `parquet_read`/`parquet_scan`: `row group 3 does not exist — the file has 3 row groups, numbered 0
  to 2` (it used Rust's range notation, `0..3`).
- `decide` served by the judge (`SYNSEMA_JUDGE_DECIDE`) under a ceiling with `judge` and without
  `llm` gives the line and says why it needs `llm` (it falls back to the model when the judge does
  not choose), and names both forms: `require llm`, or with private data `require
  llm("<principal>")` and a ceiling of `llm=<principal>@<provider host>`. Before, `Runtime error:
  private(…)` with neither. With private data too, whatever the `given` is: the check runs before
  `given` is evaluated. A `decide` whose statement already touched the private value before it, as
  in `[c + "!", decide … given c]`, still gets the redacted text, so give it its own line. Inside a
  private branch the first error is still `decide called under private control flow`.
- A `require` missing inside a trusted task says to add it to that task (within the host's
  `--trusted-cap-set`), not to the program's preamble.
- The `[INF] declassify` log says `from principals the program does not declare` instead of
  `from […]`.
- A bad `SYNSEMA_AUDITOR_KEY` is named as the variable (it said `--auditor: …`), in `run`, `test`
  and `serve`; a cut receipt alone in its file says it is cut (it said the file had none).
- On Windows, `read_file("a.txt.")` says the file is not found and why (a name cannot end in a dot
  or a space there); it said "a broken link".
- A secret the program made (`as_secret`, `hkdf_sha256`, …) in a URL, a query or a body says such a
  secret only goes in a header, and to keep the final value in the configuration; it suggested a
  binding, which only a secret read with `secret("NAME")` (or built only from such secrets, like
  `bearer(secret("K"))`) can have.
- A form field or a header of the wrong type says `must be text, a number, a bool or a secret` (a
  bool was accepted but not named).
- A refused connection to `localhost` that resolved to `::1` (Windows) says so and gives the
  `127.0.0.1` URL: a `serve` on `0.0.0.0` listens on IPv4 only.

**Security: `zstd` 0.14.3, `zstd-safe` 8.2.0, `zstd-sys` 2.1.2.** RustSec published on 2026-10-16
advisories against the versions v0.6.48 shipped (RUSTSEC-2026-0391, -0398, -0403, -0410, and the
`unsound` warnings between -0395 and -0406): data from an abandoned stream leaking into the next
one on a reused context, uninitialized memory and out-of-bounds reads in the safe wrapper, and the
wasm allocator shim. `zstd` is only reached by `parquet_read`/`parquet_scan`/`parquet_write` with
zstd-compressed files; the update is a patch release of each crate, with no API change.

**`csv_parse` with an `int` column parses the number as an `i64` first** and goes through `BigInt`
only when it does not fit; the result is the same. In this release LTO stopped inlining the
conversion from `BigInt` (+29 instructions per integer, +0.7 % in the `s_csv` row of `perf-guard`);
with the `i64` path the small integer no longer depends on that decision.

**The `perf-guard` anchor was re-measured on CI** (`engine/perf/baseline.json`, from this release's
PR). Three rows move on purpose and are recorded:
- `s_csv` drops 12 % (jit), 11.7 % (vm) and 7.9 % (ref), from the `i64` path above;
- `a_args0` and `a_name64` (jit) rise 0.6 %: about 100 000 instructions once at process start, all
  in glibc's `malloc_consolidate`/`unlink_chunk` (`BuiltinTask` carries one more field); nothing on
  the program's own path;
- `s_sort` (vm) rises 0.34 %: the same calls to `memcmp` as before, each costing more because the
  binary's constant data moved; no function of `sort` or of loading changed.

## v0.6.48 — 2026-10-25

**Security: RUSTSEC-2026-0387 fixed.** v0.6.47 shipped `crypto-bigint` 0.5.5, where some operations
meant to run in constant time may branch on secret values. The elliptic-curve crates now come from
the 0.14 generation (`k256`, `p256`, `p384`, `p521` 0.14, `ecdsa` 0.17, `elliptic-curve` 0.14), which
uses `crypto-bigint` 0.7.8. That covers every operation with an EC secret key: ES256 and VAPID
signing, Web Push ECDH, P-256 and P-521 ECDH (`ecdh_*`), secp256k1 and Schnorr (taproot) signing.
The advisory is no longer ignored in `.cargo/audit.toml`, and `cargo audit` passes on the engine and
the Vela guest.

Nothing changes for a program: signatures are byte for byte the same (RFC 6979 is deterministic; a
new test pins ES256 to the RFC's own vectors, and secp256k1 was already pinned to eth-account's), and
keys, points and DER/PEM encodings are read and written as before. One behavior does change: when
the host gives no entropy, `push_send` and `push_vapid_keys` now return an error instead of
panicking. The embeddable WebAssembly module grows by about 10 KB gzipped; the Vela guest is about
6 KB smaller and declares the same six WASI imports.

**The Vela guest now rebuilds byte for byte from any folder.** Before, the module depended on where
it was built: Rust leaves source paths in it (panic locations), and cargo hashed the absolute folder
of the engine's crates into their `-C metadata`, which changes the generated code. So a rebuild only
matched the published hash in GitHub Actions' own folders (`/home/runner/work/synsema/synsema`,
`/home/runner/.cargo`). Now:
- the source paths are remapped to `/synsema` and `/cargo`;
- the guest's workspace is a new `Cargo.toml` at the repo root, so the engine sits under it. Its
  lockfile moves from `packages/guests/vela/Cargo.lock` to `./Cargo.lock`.

The build is one script, `packages/guests/vela/tools/build.sh`, used by CI, by the release and in
the guest's README. The release's `guest-reproducible` check now builds one of its two copies from
another folder with another `CARGO_HOME`, so a path dependency fails the comparison. The guest's
sha256 changes once more than usual in this release (RustCrypto plus the paths), and from here on a
rebuild of the tag gives the published hash from any folder on Linux (or WSL). Native Windows does
not reach it: the source paths inside the module use `\` there, which Rust cannot normalize, so
`build.sh` refuses to run under Git Bash, MSYS or Cygwin instead of producing a hash that never
matches.

The release build uses `cc` 1.10 (was 1.2.65). `cc` 1.8.0 fixed how it forwarded rustc's
`-Cprofile-generate`/`-Cprofile-use` to clang-based C compilers (zig cc, Apple clang; cc-rs#1986),
which made the instrumented PGO binary crash on exit with rustc 1.99.1, so the workarounds v0.6.47
added (in `engine/pgo/zig`, and in `release.yml` for macOS) are gone.

## v0.6.47 — 2026-10-24

**Built with Rust 1.99.1 (was 1.96.0).** The releases in between fix four miscompilations (MIR
optimization in 1.96.1, an LLVM optimization in 1.97.1, vtables in 1.98.1, FFI `bool` returns on
x86_64 in 1.99.1). The Vela guest's sha256 changes, as it does every release; the published module
declares the same six WASI imports as v0.6.46, all inside Vela's eight (rustc 1.99.1 links two
more, `fd_seek` and `sched_yield`, which `tools/wasi-stub` replaces like the others; `sched_yield`
now returns success, since a single-threaded guest has nothing to yield to). The new compiler also
exposed a latent bug in the guest, caught before any release: comparing the app slot's header
against the literal magic left a second copy of `SYNSEMA.APPSLOT1` in the module's data, and
`tools/embed.syn`, `tools/verify.syn` and the probes, which require exactly one slot, refused the
module. The guest now recognizes the header by a hash of the magic, so no optimizer can bring the
literal back. Guests published up to v0.6.46 are not affected.

LLVM 23 compiles two of the interpreter's hottest paths with more instructions: the name lookup of
the tree-walker (iterating the frame's two halves as one chained iterator) and the arithmetic path,
where the array check (`array_binop`) is no longer inlined. Both are now written so that they do not
depend on the inliner. The net cost against v0.6.46, in instructions executed on the 31 programs of
the `perf-guard` corpus (deterministic, without PGO, as `perf-guard` measures, on x86-64):
- native tier (the default): −1.9 % to +1.2 % (`s_csv` +1.2 %, the other text and data programs
  at most +0.9 %);
- the VM alone (`--jitless`, and WebAssembly without labels): −1.8 % to +1.4 % (`s_matrix_list`
  +1.4 %, `s_csv` and `s_records` +0.9 %);
- the tree-walker (`--labels`, `serve --attested`, the Vela guest, WebAssembly with
  `labels: true`): −1.5 % to +1.2 %; 25 of the 31 programs run fewer instructions than in v0.6.46.

Release binaries are built with PGO, which shifts where the cost lands. On the same 31 programs:
native tier −2.2 % to +3.0 % (`s_text_join`), the VM −1.0 % to +3.7 % (`c_depth16`; 30 of the 31
run more instructions, median +2.3 %), the tree-walker −4.6 % to +1.9 % (`s_nbody_chico`). The new
name lookup costs the VM 0.5 to 2.6 points (median 1.7), mainly through how LLVM allocates
registers in the dispatch loop, and the native tier up to 1.8 where it falls back to the VM. The
previous lookup gives that back but costs the tree-walker up to 13.7 points with PGO (`c_depth16`;
median 0.8) and 3.7 without, so the new one stays. What was not recovered is tracked to be worked on
again. The `perf-guard` anchor (`engine/perf/baseline.json`) was re-measured on CI with rustc 1.99.1
in this same change, so it now measures against the new compiler.

**Known, not fixed in this release: RUSTSEC-2026-0387** (`crypto-bigint` 0.5.5, published
2026-10-23). Some operations meant to run in constant time may branch on secret values, depending on
the compiler and the CPU. It reaches Synsema through the elliptic-curve crates (`k256`, `p256`, `p384`,
`p521` 0.13), which handle secret keys in ES256 and VAPID signing, Web Push ECDH, P-521 ECDH and
`k256` transaction signing. Every release up to v0.6.46 ships the same version. The 0.5 series gets no
fix, so the fix is moving to the 0.14 curve crates. That is the first item of the next release; this
one ignores the advisory in `.cargo/audit.toml` with that reason.

**Breaking, with labels: a flow-checker cut no longer tells the program or the log where it
happened.** Before, the text of a `label_violation` named the site and the label, and how much
output, log or shared state survived depended on where the cut fell, which a private value could
choose. Now:
- under a ceiling (`--cap-set`, `--sandbox`, `--deterministic`, `--trusted`), under `serve`, and in
  the embeddable WebAssembly module, the program sees one fixed text, `private(labels): the run was
  stopped by the flow checker`, with no location, and output before the cut is replaced by that one
  line. `run` and `test` without a ceiling (native or the wasip1 binary) keep the detail, as the
  owner's own run. The detail goes to the operator: stderr without a ceiling, the sealed receipt
  with `--auditor`, and `operator_detail` in WebAssembly (`run` and `handle`), never `errors` nor
  the program's log;
- a cut in an agent cuts its whole run: from then on every sink of the run fails;
- `serve --labels`: each request, cron tick and socket handler is its own run. Its stdout and stderr
  are held and written when it ends, or replaced by the fixed line if it was cut (a notice at
  startup says so; run without `--labels` for a live log). Agents' output is not written.
  `agents()` and `agent_stop` see only the agents of the same run. A cut is always a 500 with the
  fixed text (a refused response counts as a cut);
- `serve --labels` and the blackboard and signal queue: a run (the request, or the preamble, with
  all its agents) is committed once, when all of it has ended without a cut, and undone entirely if
  any part is cut, including what its agents wrote after the request answered. What other runs read
  while it was open, and signals already consumed, stay (as with any effect before a cut);
- the Vela guest: any cut by the flow checker answers `{"error": "label_violation"}` on chain, the
  same code as a private value reaching a public field. That includes a `declassify` the host did not
  grant and a runtime error on private data, which used to be `runtime_error`. The Executor's log gets
  one fixed line, `ERR label_violation: the flow checker stopped the run; what failed and where stay
  in the enclave`, instead of the path and the label. An error that touches no private data is still
  `runtime_error`, with its text in the log.

**The audit names the same grant every run: the narrowest one.** When two grants covered a use
(`require llm` and `require llm("clientes")`, or `net("*.x.com")` and `net("api.x.com")`), the
audit's `Granted by …` named one at random, because grants were kept in a hash set whose seed
changes per run. A program with private data could not choose it, but the audit of the same run
differed from one execution to the next. Grants and denies are now kept in a fixed order, the grant
that covers least first, read the way each type matches: a scope before none, no wildcard (`*`,
`?`) before a wildcard, more literal characters before fewer. A CIDR counts as a range by its
prefix (`net("10.1.2.3")` before `net("10.1.0.0/16")` before `net("10.0.0.0/8")`, and a port
narrows it as it narrows a host: `net("10.0.0.0/8:9")` before `net("10.0.0.0/8")`); `[` is a literal
character, not a wildcard; a secret bound to hosts (`secret("k") for net("*.x.com")`) comes before
the unbound one; and in `llm`/`judge`, where the scope names whose private data may be sent, the
unscoped grant covers only public data, so a public call names `llm` and a call with data of `P`
names `llm("P…")`. The order is read from the text of the declaration, so a relative path against
an absolute one compares by length. Ties break by type and scope. The same order picks the `deny`
that the audit and the error name, the `deny` of a private-address `net` check and of a `static`
root, and the order of the hosts of a bound secret.

**The skill for coding agents moved to `skills/synsema/` and installs in any agent.** It was in
`.synsema-skill/`, a hidden folder that only the Claude Code installer knew, and its `SKILL.md`
frontmatter did not parse as YAML for strict readers (a `:` inside the unquoted description), so
`npx skills add` found no skill. Now it is the open Agent Skills layout (`skills/<name>/SKILL.md`,
description under 1024 characters) and installs once per machine with `npx skills add kitecosmic/synsema -g -y` (Claude
Code, Codex, opencode, Cursor, Gemini CLI, GitHub Copilot, Windsurf, …), as a Claude Code plugin
(`/plugin marketplace add kitecosmic/synsema`, then `/plugin install synsema@synsema`) or a Codex
plugin (`codex plugin marketplace add kitecosmic/synsema`, then `codex plugin add synsema@synsema`).
`install-skill.sh` copies the whole folder (no file list to keep in sync), still writes
`~/.claude/skills/synsema` by default, and takes `--agents` (`~/.agents/skills`, read by Codex and
opencode), `--dir <folder>` and `--ref <tag>` (a release's skill; tags up to v0.6.46 are read from
the old folder). `SYNSEMA_SKILL.md` described a Python prototype that no longer exists; it is now a
pointer to the skill. Links to `.synsema-skill/…` from older docs or projects stop working: use
`skills/synsema/…`.

## v0.6.46 — 2026-10-22

**Behavior changes (read these first).**
- **`json_encode`, `jsonl_encode`, `json_for_script` and `csv_encode` of a secret are an error.**
  Before, the secret came out as `"[redacted]"`: the key never leaked, but the program got a
  marker it could send on as if it were the data (in a body, in a file, to another agent). The
  error names the secret and where it is (`json_encode: the value["auth"]["key"] is secret(K)…`).
  Pass the secret to the request itself (a header, or the body or the URL once it is bound, see
  New) and the engine writes it at the socket; or leave it out of what you encode.
- **A list or a map with a secret inside, in a template hole, is an error.** `` `creds={creds}` ``
  with `creds = {"k": secret(...)}` gave the text `creds={k: secret(K)}`: plain text that could end
  up in a header or a URL with the placeholder instead of the key. Take the secret out on its own
  (`` `{creds.k}` ``, which stays a secret) or use `bearer(...)`/`basic(...)`. A secret on its own
  in a hole is unchanged.
- **`declassify` and `private` can only be called by their name.** Reading them as a value is a
  load error: an alias (`let d be declassify`), a list or map entry (`[declassify][0]`,
  `{"k": declassify}`), an argument (`f(declassify, x)`), a returned value or a pipe through an
  alias. Before, all of these published for real while `synsema code check --json` listed none of
  them, so the review missed the call. A program that binds the name to a value
  (`let private be 5`, a parameter called `private`) still loads; there, with labels on, a call
  that does not use the name (`g(x, "why")` with `g` the builtin) fails at the call. The
  `code check --json` inventory is now complete, and its `declassify_static_only` field is gone.
  A bare key with one of these names (`{private: 1}`) is a load error too: a bare key evaluates the
  name (v0.6.45 printed `{builtin:private: 1}`); write it quoted, `{"private": 1}`.
- **`declassify` is a capability, and a host ceiling bounds it** (with `--labels`). Without a
  ceiling nothing changes: the runtime grants it, like `unsafe` in your own Rust crate (explicit,
  with its mandatory reason, and listed in full by `synsema code check --json`). With a ceiling
  (`--cap-set`, `ceiling` in wasm) only the principals the ceiling names can be published:
  `--cap-set stdout,declassify=clientes` lets `declassify` remove `clientes` and nothing else
  (globs work, as for `secret`). **This breaks a program that runs under `--cap-set`, `--sandbox`
  or `--deterministic` with `--labels` and declassifies:** add `declassify=<principal>` to the
  ceiling (`--sandbox` and `--deterministic` never grant it). Inside a `sandbox` there is no
  `declassify` unless `sandbox under {"declassify": "…"}` delegates it. A refusal is a
  `label_violation` that `try`/`recover` cannot catch (whether it passes depends on the real label
  of the value) and its message names the declared set, never the real one. Without `--labels` it is not checked:
  `declassify` stays the identity. `require declassify("P")` is now understood (before it was
  ignored), and a bare `require declassify` warns like a bare `require sign`. The Vela guest
  (`synsema-vela-guest.wasm`) runs its app under `stdout,declassify=app` for this reason: its only
  principal is `app`, and the app publishes its outcome codes and withdrawal receipts itself.
- **A `net` grant with a wildcard reaches only public IP addresses.** `require net` without a
  scope, `net("*")`, `net("*.x.com")`, a host ceiling `--cap-set net`, a `sandbox under` and a
  capability token (`auth with`, `sandbox under verified`, the ceiling of `run_program`) with a
  wildcard no longer reach loopback, the private networks (RFC 1918, CGNAT, ULA), link-local (with
  the cloud metadata endpoint `169.254.169.254`), multicast or the documentation ranges. Before,
  `net` compared only the name: `127.0.0.1.nip.io` or any name that resolved inside reached it.
  The client resolves once, checks the address it is going to use and connects to that one (no
  window for a DNS answer that changes in between); an IPv4 mapped or translated in IPv6 counts as
  that IPv4. To reach a private address, every layer has to name it: the exact host
  (`require net("db")`, `net("localhost")`), the address, or a CIDR that contains it
  (`require net("10.0.0.0/8")`, which covers the addresses inside it written as such in the URL,
  never a name, whatever the name resolves to; this line was ambiguous until v0.6.49). A
  `deny` of a CIDR set by an embedder (`CapabilitySet::deny`) now also stops a name that resolves
  inside. The error names the line
  to write: ``http_get(): `db` resolved to 10.0.0.5, a private address; a `net` grant with a
  wildcard reaches only public addresses. Name it: `require net("db:5432")`…``. When the URL comes
  from the configuration, name it from there: `require net(env("CONTROL_URL"))`. It applies to
  `http`/`fetch` and the `http_*` builtins, `ws_connect` (and every reconnection), `tcp_connect`,
  the blockchain RPC builtins, `push_send`, `oidc_verify` and `proxy to` (on every connection; the
  client gets a 502 `proxy error: upstream not allowed` and the reason, with the address, goes to
  the server's log). A secret bound to a host goes to a private address only if its binding names
  it too. The engine's own requests (LLM and judge providers, the approval webhook, `synsema
  update`, ACME) are the host's configuration and are not affected, and neither are the database
  connections (`postgres`, `mysql`, `mongo`, `redis`), which come from the configuration. In
  `@synsema/wasm` the connection belongs to the embedder's `http` hook and the engine does not see
  the address: the hook has to resolve the name, check the address it connects to against the same
  ranges (listed in `Host.http`) and connect to that one; it does not know whether the program
  named the host.
- **A `require` with a name that does not exist is a load error.** Before, `require nett("x")`
  parsed and granted nothing, with no warning, and the program failed later with an error that
  did not name the typo. Now the error names it and, when there is one, the closest real name:
  ``unknown capability `nett` in `require` — did you mean `require net`?``, followed by the list
  of known names. The same holds for a dotted name (`require file.raed(...)`) and for a `require`
  inside a task or an agent. The audit form (`file_read`, `file_write`) still loads.
- **The `http`, `http_bytes`, `http_post` and `http_put` builtins take one more optional argument,
  `form`** (see New); a program never passed it, so nothing breaks, but a host that embeds the
  engine and implements `http` receives a new field, **`redirect: "error"`, when the request carries
  a secret** (in the URL, the query, the body or a header). A redirect would carry it to a host the
  program never named (a cross-origin redirect in `fetch` drops `Authorization`, but not `X-Api-Key`
  or any other header), and the native runtime does not follow redirects either; honor the field
  (the browser `fetch` option of the same name does) or the protection is lost on that host. `examples/embed/node/demo.mjs` and `@synsema/wasm`'s types show
  it.
- **In wasm, `judge` checks its capability, and a `llm` hook that throws is an error.** A `judge`
  block ran even when the `ceiling` did not grant `judge` (the native runtime always refused it);
  now it is refused the same way. A host `llm` hook that threw gave the program an empty answer
  with `ok: true`; now that call fails with the hook's message (or `the host's llm hook threw`;
  redacted like any error when the call carried private data). The hook receives a third
  argument, `{principals}` (see New).
- **A recursive `watch` needs `file.read("<folder>/**")`, like `grep` and `static`.** A program that
  watched a folder with `file.read("src")` (or `"src/*"`) no longer starts the watch: grant
  `"src/**"` or pass `{"recursive": false}`. The grant was checked only on the root, so it reported
  the names of files under `src/sub/`, which the program cannot read. A non-recursive `watch` still
  needs only the folder (like `list_dir`). A root that is a file when the watch starts, without
  the tree granted, is watched as `recursive: false`: if a folder replaces it, only its first level
  is seen (before, the whole tree). A root that does not exist is an error, as before. A `deny`
  the host sets inside the tree takes that part out of the watch: no entries and no events from
  there.
- **`run` and `proc_spawn` with `cwd` resolve a relative command against that folder, and that is
  what the grant must name.** `run("./tool", [], 60, {"cwd": "sub"})` asks for `exec("./sub/tool")`
  and runs that file, as `cd sub && ./tool` would. Before, it asked for `exec("./tool")` and which
  file ran depended on the platform (the one in `sub` on Unix, the one next to the program on
  Windows), so the grant did not say which file it allowed. A command without a separator (looked
  up in `PATH`) or an absolute path is unchanged. **Breaking:** a grant written for the old form
  has to name the path inside `cwd`. With `pty: true` on Windows, a path that does not exist as
  written is an error: before, the terminal layer tried the `PATHEXT` extensions, so a grant for
  `notes.txt` could run `notes.bat`, and an absolute path without an extension (`C:/x/node`) ran
  `node.exe`; now name the file with its extension. A command without a separator (`notes`) is
  still looked up with `PATHEXT`, and so is a path that disappears between the check and the
  start.
- **In `@synsema/wasm`, a host `kv` that fails or answers something else is an error, not "the key
  is not there".** Before, each of these read as an absent key, and the next write replaced what the
  host had stored:
  - a `kv.get` that throws, or that returns something other than a string or `null` (a number, an
    object already parsed);
  - a stored value that is not JSON (cut half-way, or written by something else): `state_incr` over
    it gave 1;
  - a `kv.list` that throws or that returns something other than a list of strings (the
    `{keys: [{name}]}` form of Cloudflare KV, a list of `{name}`, `undefined`): `state_all` gave
    `{}`.

  `state_get`, `state_incr`, `state_all`, `state_merge` and `state_cas` fail and say why. A
  declared `memory` whose load fails, or whose stored memory or progress is not readable, is not
  opened: its builtins fail and say why (before, it opened empty and the first `remember` replaced
  it). The audit log of `reveal`, `sign`, `wallet` and `spend` is not written over either: if
  reading it fails, the operation is refused (before, the log was replaced by one line and the
  operation went on). **Breaking** for a host whose `kv.get` returns numbers or objects, or whose
  `kv.list` returns another shape: return the stored text, and the list of key names. For an
  embedder written in Rust, `HostProvider::kv_get` now returns
  `Option<Result<Option<String>, String>>` and `kv_list` `Option<Result<Vec<String>, String>>`.

**Security.**
- **Dependencies with advisories updated:** `rustls-webpki` 0.103.16 (RUSTSEC-2026-0382, a
  certificate chain could be accepted through a distrusted intermediate), and `webpki-roots` and
  `webpki-root-certs` 1.0.10 (RUSTSEC-2026-0381 and 0383, distrusted emSign intermediates in the
  bundled roots). `cargo audit` is clean.
- **`receipt()` no longer publishes what depended on a private value** (with `--labels`). Three
  leaks, all with the program counter public and no `label_violation`: `steps` was the raw count
  (a loop with `when i < n` over a private `n` gave 222 or 378), now `nothing` once a private value
  was seen; `inputs` counted the reads made in a branch decided by a private value, which are now
  left out of the public lineage; and `declassified[].from` was the real label (`["a","c"]` or
  `["b","c"]` by a private index), now the declared set, and a `declassify` inside a private branch
  is left out of the list (and its `[INF] declassify` log line is not written), since how many
  there were told which branch was taken.
- **The prompt of `read_line(prompt)` is a public sink, like `print`** (with `--labels`). It was
  printed as is: a private prompt came out in clear (the labelled dispatch hands the builtin its
  arguments without labels), and so did a prompt inside a branch decided by a private value. Both
  are a `label_violation` now. `read_line()` without a prompt in a private branch is still allowed.
- **With `--labels`, `flush()` and `read_line` no longer write the pending output live.** `print`
  already kept it until the end with labels on, but these two emptied it to stdout, so how many
  lines came out before a prompt could depend on a private branch. The output now comes out at the
  end, after the prompts; without `--labels` nothing changes.
- **In `@synsema/wasm`, a run with `labels` that hits the memory limit reports `steps: null` and
  `private_seen: true`.** Whether the run ran out of memory can depend on a private value (one bit
  per run, like any error it causes), so the host treats that result as sensitive, the same as a
  run that ended with `private_seen`.
- **An LLM operation under a private branch no longer writes a "granted llm" audit entry before
  failing** (with `--labels`). `reason`/`decide`/`analyze`/`generate`/`judge` checked the
  capability first and the program counter second, so the audit said the call was allowed inside
  a branch decided by a private value, which tells which branch ran. The program counter is
  checked first now, and nothing is written.
- **A link swapped between the check and the open no longer takes a file operation outside the
  grant** (on Linux and Windows). v0.6.45 checked the path on disk and then opened it by name, so a
  folder changed into a link in between was followed. Now the file is opened without following any
  link (`openat2` with `RESOLVE_NO_SYMLINKS` on Linux, `NtCreateFile` with `OBJ_DONT_REPARSE` on
  Windows): if it opens, it is the file the check judged. With a link on the way, it is opened
  following it but without access to its data (`O_PATH` on Linux, its attributes only on Windows),
  the same check runs again on where it really is, and only then the same file is reopened with the
  access asked for: a FIFO or a device outside the grant is refused before it is opened. A link
  that stays inside the grant still works, as in v0.6.45. To
  replace a file (`write_file`, `edit_file`, `zip_extract`/`tar_extract`), the folder is opened the
  same way and the temporary file, the rename and the cleanup all go relative to that folder, so the
  name is never resolved again.
  - It covers `read_file` (whole or a range of lines), `read_file_bytes`, `edit_file`,
    `write_file`, `append_file`, `grep`, the files of `zip_create`/`tar_create` and the entries of
    `zip_extract`/`tar_extract`, `mtls_identity`, the fonts of `svg_to_png`/`svg_to_pdf`, `render`
    (and its `include`/`layout`) and the files of a `static` route (judged against the served
    folder).
  - `zip_extract` and `tar_extract` now write each entry like `write_file`: atomically (no half
    file if it fails) and, when a link has the entry's name, the link is replaced instead of
    written through.
  - Cost, measured in release with the open alone: without a link on the way, +1 to +3 µs on
    Windows (an open of 25 to 50 µs, depending on the antivirus) and +0.4 to +0.9 µs on Linux (a
    4.5 µs open); with a link, one more open, the query of the real path and the check again
    (Windows 66 → 131 µs and Linux 4.3 → 9.5 µs, without the check).
  - What remains as in v0.6.45: `list_dir`, `file_exists`, `file_info`, `delete_file`,
    `delete_dir`, the folders `write_file` creates when they are missing, and the PEM files of a
    `tls cert … key …` block in `serve` (read by the TLS setup after the check); macOS, a Linux
    kernel without `openat2` (before 5.6) or a container whose seccomp refuses it (Docker before
    20.10), and UNC paths on Windows; and a hard link, which is not visible from its name.
  - On Windows, a name the Win32 layer used to normalize is now opened as written: `a.txt.` and
    `a.txt ` (a trailing dot or space) no longer open `a.txt`, and `…/CON` no longer opens the
    device; they are "not found".
- **A `static` route honours a `deny` the host sets.** A file under a denied path is a 404, and a
  `deny` on the served folder itself (or on all of it) stops the server at start with a message.
  Before, only the `file.read("<dir>/**")` grant was checked. The `deny` is judged again where the
  file was opened, so a link swapped in between does not serve it. To deny a folder's content, deny
  `<folder>/**` (as everywhere in the engine, `<folder>` alone names only the folder).
- **`serve` checks the literal `render("…")` templates at start only with what the run may read.**
  The check read and parsed each template and its `include`/`layout` files from the working
  directory without the grant, so the start read files `render()` could not. Now each file passes
  the same check as `render()` before it is opened. One the start cannot read yet (its
  `require file.read` is inside the route) is not opened: a `note:` on stderr says so, and
  `render()` checks it when the route runs, as before. A template inside the bundle of
  `synsema build` does not need the grant. `synsema check` and `synsema build` still read them, as
  tools of the project.
- **`synsema code check` (and the `check` tool of `synsema-code` over MCP) shows the warnings of
  `synsema check`**, with file and line: a call to a name that does not exist, a positional
  `fetch(url, method, …)`, a third optional argument by position, a secret in a URL or body that is
  not bound to a host, and the warnings of the static check (an alias that hides a module, a missing
  export, a route that captures a reserved URL). Before, it only listed missing capabilities.
- **SQLite says why it refuses `ATTACH` and `VACUUM INTO` a file.** The message now explains that a
  query cannot open a database the program did not declare, and to use `db_open` (which needs
  `require db(...)`). Before, it was SQLite's `not authorized`.
- **`svg_to_png`/`svg_to_pdf` with `opts.fonts` reuse the restricted fallback copy across texts.**
  The cache key had every character of the SVG (text and markup), so a server rendering a different
  text per request rebuilt the copy each time. The key is now what the copy carries: two texts that
  miss the same glyphs share it.
- **A `serve` process sweeps the request-body spill folders that dead processes left in the temp
  folder** (`synsema-spill-*`, after a kill or a crash), once, when it first spills a body. Only
  real folders (not links), untouched for a day, with only files as old; on Unix, also of the same
  owner and with mode `0700` (on Windows the temp folder is per user and neither is checked). The temporary
  files of an atomic write (`<name>.<random>.synsema.tmp`) that a crash leaves next to the file are
  not swept (it would cost a folder listing per write); they can be deleted.

**New.**
- **Sealed receipts for an auditor: `--auditor <X25519 public key>`** (or `SYNSEMA_AUDITOR_KEY`)
  on `synsema run` and `synsema serve`, and `auditor` in wasm. With labels on, what a program does
  in a branch decided by a private value had to be refused (a signature, a `reveal`, an audit line
  would tell which branch ran). With an auditor the host designates, it runs, and what it leaves
  goes into an envelope only the auditor can open: HPKE (RFC 9180, X25519 / HKDF-SHA256 /
  AES-128-GCM) of a **fixed size** (`SYNSEMA_RECEIPT_SEALED_BYTES`, 64 KiB by default), so the
  receipt is as long after 0 sealed entries as after 50. What does not fit is cut inside and
  counted.
  - The receipt is one JSON line: a header (engine, `program_sha`, `config_sha`, the signing key,
    the auditor, a commitment to the run's seed), the public entries, the envelope, the root of a
    hash chain over all the entries in run order, and a signature. Anyone can check it with
    `synsema receipt verify` (on the file of `serve --receipt`, one receipt per line, it checks all
    of them and names the lines that fail, also a line that begins like a receipt and is not one,
    such as a receipt cut short; each receipt stands alone, so a receipt deleted whole from the
    file, or cut before its first key, is not noticed); the auditor opens it with `synsema receipt open
    <receipt> --key <private | @file> [--line N]`, which also checks the chain. `synsema receipt
    keygen` makes the auditor's keys; with `--out <file>` the private key goes to a new file (0600
    on Unix) and only the public one is printed.
  - It is signed with the host's `SYNSEMA_IDENTITY_KEY` if there is one, with the attested key
    under `serve --attested` (P-256; the same key the attestation document names), or with a key
    made for the run (`"identity": "ephemeral"`). An ephemeral key only detects accidental damage:
    whoever can change the receipt can make a new one, envelope and signature included. For tamper
    evidence, use `SYNSEMA_IDENTITY_KEY`, `run --attest` or `serve --attested`.
  - **It comes out before the output.** `run` writes it to stderr or to `--receipt <path|fd:N>`
    and only then prints; with an auditor `print`, `flush()` and the prompt of `read_line` do not go
    out live (`eprint` does: it is a sink, and it goes to stderr as it runs). A `--receipt` that
    cannot be written, or an auditor key that cannot seal, is an error before the program runs
    (and a receipt already in that file stays until a run writes its own).
    `fd:N` is Unix only, and N is a descriptor the parent left open: the program's children
    (`proc_spawn`, `run`) inherit it too. `run --format json` puts it first, as `receipt` (and also
    writes it to `--receipt`); wasm returns it in `receipt`. A binary from `synsema build` reads
    `SYNSEMA_AUDITOR_KEY` too.
    `serve` writes one per request that runs program code, to stderr or appended to `--receipt`,
    before the response; if it cannot be written the client gets a 500 instead. A `stream` or
    `socket` route is a load error with an auditor (its body leaves while it runs).
  - `reveal` and `sign` run in a private branch; their audit line goes into the envelope. **`spend`
    does not** (it spends a shared budget, and whether the next spend fits would tell what the
    branch did), nor a signature that counts against `SYNSEMA_SIGN_CEILING`, nor an operation that
    creates or returns a new secret (`mnemonic_generate`, `hd_derive`): a secret carries no label,
    so the branch would be lost in it. (Corrected in v0.6.49: this line said "the wallet operations"
    run there.)
  - The run's `random()` and `random_int()` come from a seed recorded in the envelope (each item
    of a `parallel_map` has its own stream, also under `--replay`), and with labels the clock is
    fenced in the whole program: `now()` returns the reading of the last public moment (the first
    reading, then each sink or outside read that runs with the program counter public; `print` and
    `eprint` do not count), so two `now()` in a row read the same time, and so does a `now()` after
    a loop over a private value. (Corrected in v0.6.49: this line said only "in a private
    branch".) The clock readings take at most a
    quarter of the envelope; past that they are counted (`clock_truncated`) and never push out an
    entry. Each reading is stored as text (`"1792711237.7256045"`), so it comes back bit for bit.
    `synsema run --replay <opened receipt>` runs the program again with that seed and those clock
    readings and stops, naming it, at the first input that differs. Keys and tokens
    (`random_bytes`, `token`, key generation) still come from the OS and are not reproduced.
  - **`run --attest` with an auditor binds the receipt's key:** `report_data` gets `sha256(run_key)`
    at the end, and the JSON line carries `run_key`. Without an auditor `report_data` does not
    change. A verifier of `run --attest` documents has to add it when `run_key` is present.
  - **What it does not hide:** that the run touched private data (`steps: null` already says so);
    the wall-clock time of the run (and, in wasm, when each host call arrives); and whether it
    stopped on a limit (`maxSteps`, `maxMemoryMb`, a handler's `timeout`): one bit per run, or per
    request. Under `serve`, a cron job or an agent outside a request has no receipt, so an audited
    operation in a private branch there is still refused; so is one that an agent started by a
    request (or by `run`) attempts after the receipt was built.
- **A secret bound to a host: `require secret("K") for net("api.example.com")`.** APIs that take
  the key in the URL (Alchemy, Infura, Telegram, Maps), in the query or in the body (OAuth
  `client_secret_post`) were an error, and the only way out was `reveal()`. A bound secret goes in
  the URL (`` `https://h/v2/{k}` ``), the query, a JSON body at any depth, a form or a header, only
  to the hosts it names (several: `for net("a.x.com"), net("b.x.com")`; a subdomain wildcard
  `*.x.com`), and only over https or wss (http and ws only to `127.0.0.1`, `localhost`, `::1`).
  - The host of a request never comes from a secret: in a URL that is a secret, the scheme and
    host have to be written out before it (`https://{k}.evil/`, `https://{k}@h/` and
    `https://h{k}/` are errors).
  - Adding two bound secrets keeps the hosts both allow (none in common is an error); `bearer`,
    `basic` and `oauth_basic` keep the binding of what they wrap.
  - An unbound secret still goes only in a header; in the URL, the query or the body the error now
    gives the exact line, with the host: `require secret("K") for net("api.example.com")`.
  - What the server echoes back (the body, the headers and the error of the response, a WebSocket
    text frame, a JSON-RPC error) is masked: each secret that went out, as is, percent-encoded,
    JSON-escaped or in base64, becomes `[secret K]`. It is a defense against an accidental echo,
    not against a hostile server; the guarantee is the binding.
  - The audit gets one entry per bound secret sent, `secret(K) → host` (source `bound-send`), and
    `lineage()` (and the receipt's `inputs`) names the secrets of each request in `secrets`; never
    the URL nor the value.
  - The host ceiling can bind too: `--cap-set secret=K@api.example.com` (or a delegated ceiling,
    `run_program`'s `ceiling`). A program that asks for `K` unbound, or bound to another host, gets
    the line to write. A child whose ceiling asks for `K` unbound gets nothing above its parent's
    binding.
  - `evm_rpc` and the other JSON-RPC builtins, `algod`, `btc_rpc` and `ws_connect` take a bound
    URL.
  - `synsema check` warns an unbound secret that goes in the URL, the query, the body or the form of
    a request, with the line to write.
  - A secret derived from a bound one (`hkdf_sha256`, `hd_derive`) is a new secret and is not
    bound; `as_secret` makes an unbound secret.
- **Private data can reach a model the host chose, and the answer stays private** (with
  `--labels`). Until now any private value in `reason`, `analyze`, `decide`, `generate`, `judge`,
  `llm_step` or `llm_stream` was a `label_violation`. Now the program declares whose data it may
  send (`require llm("customers")`, `require judge("customers")`) and the host allows it per
  principal and per provider in its ceiling: `--cap-set "llm=customers@api.anthropic.com"` (the
  host of `SYNSEMA_LLM_BASE_URL`, or the provider's default), `llm=customers@local` for a model in
  the process (`SYNSEMA_LLM_PROVIDER=local`, the judge `laya`), `llm=customers@embedder` in wasm
  (the host's `llm` hook). An item without a provider (`llm=customers`, `llm=*`) does not allow
  private data; `llm=customers@*` allows any provider, written on purpose. An item with a scope
  also allows the calls with public data, to whichever provider is configured. The program does not name the provider: the host picks it, and the
  check follows the provider of each call (one that reloads its `.env` and changes host is checked
  against the new one). A `decide` answered by the judge (`SYNSEMA_JUDGE_DECIDE`) is checked
  against `judge=`. Without the ceiling item, or under a private branch, it is still a
  `label_violation` and nothing is sent. With it, the prompt carries the data itself (before, the
  few cases that got through sent `private(customers)`), the answer carries the label of what went
  in (the whole map of `llm_step`, so choosing a tool with `r.name` needs a `declassify`, which
  has its own ceiling; each chunk of `llm_stream`, whose callback runs under the label of the answer,
  like the body of an `each` over a private list: how many chunks there were is private too, so a
  public effect in it is a `label_violation`), and each call writes an audit entry
  (`llm("customers@api.anthropic.com")`, source `llm-data`). In the receipt's lineage the answer
  to a private prompt is hashed with the prompt's salt and its length is left out. A bare
  `require llm` still means public data only, and `require llm("P")` now also covers public data
  (before it broke every LLM operation). In wasm the `llm` hook gets a third argument,
  `{principals}`, the owners of the private data in the prompt. **What this does not give:** the
  provider sees the data (this allows a provider the host trusts; it does not protect the data
  from it); what the model answers is private but not trusted (a `declassify` with its ceiling is
  what stands between it and a sink); and the size of the prompt is visible on the network, as in
  any `https` request.
- **Trusted tools: the host loads a module of its own, and code it does not trust can only call
  it.** `synsema run --trusted tools=./tools.syn app.syn` (repeatable; `trusted: {tools: source}`
  in wasm) and, in the program, `use "trusted:tools" as t`. Each exported task of a trusted module
  runs with **its own** `require` (bounded by `--trusted-cap-set`, `trusted_ceiling` in wasm, if
  the host gives one) and nothing from the caller: not its grants, not its ceiling, not a
  `sandbox`. So a program written by a model, under a ceiling without `declassify`, cannot publish
  a customer's data, but it can call `t.reply(customer, text)`, whose policy (written by a person)
  declassifies only the customer's own address. With `--trusted-cap-set`, a trusted task gets what
  it declares (`require declassify("customers")`, `require net("mail.example.com")`) within that
  ceiling; without it, it declassifies like a program without a ceiling (any principal), so give
  the trusted modules a ceiling. Its arguments are data: a task, a lambda or a builtin among them
  (also inside `ok(...)` or `content(...)`) is an error, since it would run with the tool's
  capabilities. A trusted module sees the builtins and its own names, never the program's: a
  program that defines `upper` before or after the `use` does not change what the tool runs. A
  task of the program that would still run inside a tool (a callback such as the `on_reconnect` of
  a WebSocket the program opened and passed to the tool) is an error there, not a call with the
  tool's capabilities. And a
  program cannot change a trusted module: `set t.x to …` changes only its own copy of the module's
  exports, and another `use` sees the original. Its audit entries carry the module's name
  (`trusted:tools`). A program cannot load a trusted module itself: the name comes only from the
  host (an unknown one is a load error), and the program never sees the path. **What it does not
  do yet:** inside a trusted tool, what would run in another interpreter next to the program's
  names is an error (defining or spawning an agent, `parallel_map`, `cron_every`/`cron_after`, a
  `use` of a file module; a trusted module can `use` another trusted one); so is `render` (with its
  `include`s and layouts), since the template file lives where the program can write it and it would
  run with the tool's capabilities: a tool builds its text itself. `--trusted` runs
  under `synsema run` and `synsema test`, not `serve`. With trusted modules the whole program runs
  on the tree-walker, without the bytecode VM.
- **`form = {...}` in `http`, `http_bytes`, `http_post`, `http_put` and `fetch`** sends an
  `application/x-www-form-urlencoded` body (the encoder of `oauth_basic`). Fields are text, a
  number, a bool or a bound secret; `body` and `form` together are an error.
- **`enumerate` takes an array** and walks its first axis, like `length(a)` and `a[i]`: each `item`
  is a number (1-D) or the row. A 0-d array is an error that says so.
- **Clearer errors.** `log(x)` says which logarithm to use (`ln`, `log10`, `log2`, `log_base`) and
  that `log "message"` is the log statement; `in_units` with a number shows how to make the
  duration (`in_units(duration(seconds = 90), "minutes")`). A named argument that a task or a
  builtin does not have lists the ones it has and the closest one (`unknown parameter 'limt' —
  did you mean 'limit'?; the parameters are: limit, offset`); before, a misspelled name on a task
  said that the right one was missing.
- **The receipt names what the run wrote.** `credentialSubject.outputs` lists each `write_file`,
  `append_file`, `edit_file`, `zip_extract` and `tar_extract` with `source`, `what` (the path),
  `sha256`, `bytes` and `encoding`, in order: a trained model written to disk is in the receipt
  without hashing it by hand. `what` is the path as the program wrote it (for an extraction, the
  destination as written plus the entry's name). `append_file` records the appended chunk;
  `edit_file`, the file as it was left. What the workers of `parallel_map` read and write is
  included, in the order of the items (their `inputs` were missing too), also when an item fails:
  what the workers read and wrote until then stays in the receipt. Under `serve`, `inputs` and
  `outputs` are those of the request (before, `inputs` also listed what earlier requests of the
  same worker read, which could be another user's). The same in the handler mode of
  `@synsema/wasm`: what the top-level read is no longer in the first request's receipt. The same cap as `inputs`, 10 000 entries;
  `inputs_truncated`/`outputs_truncated` now mean that an entry was dropped (they were `true` with
  exactly 10 000). With `--auditor`, each write also goes to the sealed receipt (`kind: "output"`),
  in the order it happened: the writes of `parallel_map` workers, in the order they were made, not
  of the items (as their `capability` entries).
  A write under a private context is refused (writing is a public sink), so it never reaches
  `outputs`. The `sha256` has no salt, as for `inputs`: after a `declassify`, the hash of a short
  value (a PIN) can be guessed by trying. An `append_file` that fails half-way can leave bytes on
  disk that are not listed.
- **`parquet_scan(path, opts)`** reads a Parquet file from disk by parts: only the footer, the
  row groups and the columns that `opts` asks for (`columns`, `row_groups`, `limit`, the same
  options and the same checks against hostile files as `parquet_read`). It needs `file.read` and
  is a lineage input with the path. `parquet_read(bytes)` is unchanged.
- **`discovery off` in a `serve` block**, for an edge that only forwards with `proxy to`: the
  server generates none of `/llms.txt`, `/openapi.json`, `/sitemap.xml`, `/robots.txt`, `/docs`,
  the Agent Cards and `/.well-known/synsema-auth`, and they reach the program's routes like any
  other URL (a `GET /*path` forwards them; without a route they are 404). Before, an edge had to
  declare each reserved URL as a literal route, and every new one the engine added published the
  edge's own page in silence. That includes `/robots.txt` with `private` too, and `private` still
  hides `/.well-known/synsema-auth`. (Corrected in v0.6.49: this line said `private` still answered
  `/robots.txt`.) `/.well-known/attestation` is identity, not discovery: under
  `--attested` it is still served and a route still cannot take it. Under `--attested`, a literal
  route on a reserved URL is still a load error (a `GET /*path` does receive them).
  `synsema openapi` still describes the routes: it is an offline tool you ask for.
- **Types on task parameters: `task estado(id: text, items: bool = false)`.** The same five types as
  `expect body` (`text`, `number`, `bool`, `list`, `map`); an unknown type, or a literal default of
  another type, is a load error. They are metadata, checked only where arguments arrive as data:
  `call(task, map)` and `call_tool(task, map)` reject a value of the wrong type or a missing typed
  parameter without a default (`call_tool(add): 'a' must be number, got text`), strictly, without
  converting; a normal call does not check them and costs nothing. A secret counts as `text`.
  - `tool_spec(task, describe)` builds the `llm_step` catalog entry from the signature
    (`{name, describe, params: ["a: number", …], optional: [...]}`), so the catalog is no longer
    written by hand. A catalog parameter can be `"name: type"`, and `optional` takes names out of
    `required`. The hosted providers (Anthropic, OpenAI-compatible) send each declared type in the
    tool's JSON Schema; the `local` provider lists them in its prompt (`a (number)`,
    `[optional]`). An argument the model returns for a typed parameter comes back with its type when
    it decodes to that type (`2` and `"2"` both give the number 2; an argument for a `text`
    parameter stays text); one that does not decode stays text and `call_tool` rejects it. A `null`
    for an optional parameter, or for a typed one other than `text`, counts as not passed (the
    default runs, or `call_tool` says it is missing). The model's JSON `null` and the text `"null"`
    arrive the same, so `"null"` for an optional `text` parameter also runs the default. From the
    program, `call_tool(f, {"n": nothing})` is still an error unless the default is `nothing`. Before, every argument arrived as text;
    parameters without a type still do. A parameter whose default is `nothing` accepts `nothing`
    in `call` and `call_tool`, and its `input_schema` has no `default`.
  - `synsema code outline --json` publishes, per task, `parameters` (name, type, required, literal
    default) and `input_schema` (the signature as JSON Schema); `params` is unchanged.

## v0.6.45 — 2026-10-20

**Behavior changes (read these first).**
- **A `*` in a file scope stays inside one folder.** Path scopes are now globs by segment, like
  gitignore and shell globs: `*` and `?` match within one path segment, `**` crosses folders (and
  `./data/**` also covers `./data` itself), and no wildcard matches `..` or jumps from a relative
  path to an absolute one. Before, `*` matched across `/` and `..`: `require file.read("./*")`
  granted `/etc/passwd`, and `file.read("*.csv")` any `.csv` on the disk, while the docs called them
  "this folder". To read a folder with its subfolders, write `./data/**`; `./data/*` is its files.
  `cwd()` now needs `file.read(".")`, `"./**"` or `"**"` (`"./*"` names the files, not the folder).
  The whole-disk grant is still `require file.read` with no scope.
- **`static "/x" from "./public"` needs `require file.read("./public/**")`.** Serving a folder is
  reading it, and the file is chosen by a remote client; before, nothing was declared (even
  `static "/" from "/"` served the disk). The error at startup says the exact line to add. A folder
  that travels inside a `synsema build` binary is part of the program and needs nothing, as with
  `read_file`. The `--pwa` and `--desktop` templates carry the line.
- **`{ include }` and `{ layout }` read from disk need `file.read`, like `render()`.** Before they
  were only kept inside the working directory, so a program that can write templates could include
  `.env` in a page without declaring it reads it.
- **`grep` on a folder needs `file.read("<folder>/**")`.** It reads the whole tree; with the new
  globs, `file.read("./proj")` is the folder alone. Same as `static`.
- **`edit_file` needs `file.read` as well as `file.write`.** It reads the file to find the text,
  and its answers (not found / ambiguous / how many replaced) tell whether a text is inside.
- **`tls cert "<c>" key "<k>"` in a `serve` block needs `file.read` on both files**, like
  `mtls_identity`. The `--tls-cert`/`--tls-key` flags are the operator's and need nothing.
- **A `static` folder that travels inside a `synsema build` binary is served only from the bundle:**
  a file that is not in the bundle no longer falls back to the disk without a grant.
- **SQLite refuses `ATTACH DATABASE '<file>'` and `VACUUM INTO '<file>'`,** with the name written
  out or computed (`ATTACH ? AS x`, `'a' || '.db'`), and the pragmas `temp_store_directory` and
  `data_store_directory`. They opened or created any file without `require db(...)` (and, with an
  SQL injection, the attacker picked the path). Open another database with `db_open`, which is
  gated. A plain `VACUUM` and `ATTACH ':memory:'` still work. `db_open` refuses a `file:` URI
  (`file:/etc/x.db`, also written `./file:…`) and a path with `://` that is not a known server: they
  name another place than the one the scope sees; open the database by its path. Connections run in
  SQLite's defensive mode: no `PRAGMA writable_schema`, no `journal_mode=OFF`, no hand writes to the
  schema or to FTS5's internal tables (FTS5 views, triggers and `rebuild` still work).
- **With labels on, a `require` in a branch decided by a private value (or with a private scope)
  is a `label_violation`:** what is granted cannot depend on private data (a later public
  `try random_int(...)` published the branch). Declare capabilities at the top of the program. The
  same holds for a `require` inside a `task` (it is the tool's ceiling in `call_tool`): a task with
  a `require` whose scope is private, or defined in a private branch, is a `label_violation`.
- **With labels on, an operation that writes the audit log (`sign` and the signing builtins,
  `spend`, `reveal`, the wallet operations) does not run in a branch decided by a private value.**
  Whether its audit entry existed told the operator (or the wasm host's `kv`) which way the branch
  went. It now fails with `label_violation` and writes nothing; decide with a public value, or
  `declassify` the condition first (that leaves its own record). A sealed run receipt that audits
  these without revealing the branch is planned for the next version.
- **`run_program` refuses an `env` that sets `SYNSEMA_*` variables or the ones the engine uses to
  pick host paths** (`HOME`, `USERPROFILE`, `TMP`/`TEMP`/`TMPDIR`, `APPDATA`, `XDG_*`,
  `OLLAMA_MODELS`, `HF_*`: `SYNSEMA_AUDIT` made the child create or truncate any file, `HOME` chose
  where `reveal` audits), **a ceiling whose scope has a comma or is empty** (it split into extra items:
  `{"file.read": "x,exec"}` gave the child `exec`), **and a `filename` with folders** (it is a label;
  with a folder, the child's `memory` state landed there). The child keeps its state and its
  temporary files where the parent keeps its own — the folder of the parent's `memory` database,
  absolute (with several programs in one `synsema test`, the one of the program that calls) — never
  in the `cwd` the program passes nor next to the module that calls; a parent whose memory does not
  persist (stdin, `--profile pure`) gives the child none, and the child's memory lives in memory
  for that run (also with `profile: "pure"`, the default: a pure child never touches the disk). A
  `"native"` child whose ceiling grants `memory=m` shares `m.db` with the parent — also from a
  `cron` tick or a `serve` handler: each process now writes only the entries it changed, the
  child's new ids carry a mark (`mem_<n>_p<process>`) so they cannot collide with the parent's, and
  when the child returns the parent reloads the base. Before, the child rewrote every entry from its
  own snapshot (a `forget` the parent did meanwhile came back) and the parent's next `remember`
  reused the id of the child's entry and overwrote it. Without a home
  directory to fall back on, a `memory` that cannot get its folder lives in memory for that run
  (it was a relative path, created in the working directory).
- **`env(name, nothing)` and `secret(name, nothing)` give `nothing` when the variable is not
  defined.** Before, the default went through its Python text form: `env` gave the text `"None"`,
  which passed as a valid value (an address, a name) and failed far from the cause, and `secret`
  sealed the text `"None"` (sent as a header it went out as `Bearer None`). Check it with
  `when v == nothing`. A defined variable still wins over the default, and without a default an
  undefined variable is still an error.
- **A bool default of `env` is Synsema text:** `env(name, true)` gives `"true"`, not `"True"`. A
  number keeps its text (`env("PORT", 8080)` → `"8080"`).
- **`read_file` says why it cannot read a file.** Everything was `File not found`, even a file that
  exists: one another process holds open without sharing (`in use by another process … retry
  later`), a folder (`it is a directory`), a broken link, a file that is not UTF-8 text
  (`use read_file_bytes`), or a permission. `File not found` is now only for what does not exist.
  Same for `read_file_bytes` and `edit_file`.
- **`svg_to_png`/`svg_to_pdf` refuse a `<text>` longer than 16 384 characters** (counting its
  `tspan`s and the text a `<tref>` pulls in, with entities expanded, and inside an SVG embedded in a
  `data:` URL; also for the icons of `synsema build --icon` and `synsema init --pwa`). The renderer lays a
  text out in a time that grows with the square of its length: 16 k characters take 0.3 s, 64 k
  2.6 s, 128 k 10 s, 400 k several minutes. A title that comes in the data could hold a `serve`
  worker for minutes. The error says how many characters there are; raise the limit with
  `{"max_text_chars": n}`, like `max_pixels`, or split the text into several `<text>` (the limit is
  per `<text>`, so a long document with one `<text>` per line is not affected). Content the renderer
  draws many times (`<use>`, markers, masks) multiplies the cost of the text inside it; a limit for
  that comes in a later version.

**Fixes.**
- **`svg_to_png`/`svg_to_pdf` refuse a font in `opts.fonts` that would make every lookup slow**
  (more than 16 character-map subtables, a format 13 subtable with more than 4096 groups, a face
  with more than 64 tables), take at most 16 fonts with at most 64 faces in total (a collection
  counts all its faces: pass the single faces you use instead of a whole "Super OTC"), and try at
  most 16 fallback fonts for one run of text (beyond that, the rest is shown as missing glyphs): the
  renderer looks every font up for every character and reshapes the whole text with each fallback,
  and crafted fonts made a render take minutes. The error names the font. Real fonts (one CJK
  collection per weight, color emoji, variable fonts, Apple's LastResort) are accepted.
- **`svg_to_png`/`svg_to_pdf` with `opts.fonts` fall back per glyph.** A title in your font with one
  character it lacks (an arrow, an emoji) came out entirely in the fallback font; now only that
  character does, and the rest keeps your font, as in a browser. Without `opts.fonts` the output is
  byte for byte the same. When the per-glyph layout would leave a missing glyph (your font forms a
  ligature or a combining mark in that text, or the fallback is a `.ttc` collection), the whole
  document is laid out as before, where the fallback replaces the run. A font with a malformed
  character map is used as before, without a per-glyph copy, and so is every pair of fonts after
  the first 16 in one document (each per-glyph copy weighs as much as its fallback font).
- **`judge` and the LLM operations inside `parallel_map` and inside a `spawn`ed agent** use the
  same providers as the code that started them. Before, each `parallel_map` item and each agent
  under `synsema run` ran in a fresh interpreter without providers: `judge` answered OFFLINE
  (`available: false`) and `reason`/`decide`/`analyze`/`generate` gave their placeholders, while
  the same code on the main thread got real answers. Under `serve`, agents were already wired. The
  process token budget (`SYNSEMA_LLM_BUDGET`) holds inside them too.
- **A WebSocket or TCP peer that goes away without closing (a reset: the process died, the network
  dropped; `os error 10054` on Windows) arrives as a `close` event with `connection reset by peer`**
  (TCP: `{type: "close", reason: …}`; WebSocket, with the same field its close events always had:
  `{type: "close", data: …}`). Before, `select` (and `ws_recv`/`tcp_recv`) raised `select: connection N: IO error: …`
  and the error cut the wait of every other connection in the same `select`. Sending on that TCP
  connection afterwards is an error that says the other side is gone. A protocol violation (an
  invalid frame, a message over the size limit) is still an error, as before.
- **`exit(code)` works in a `serve` program before it listens.** A single-instance desktop app can
  now do "if another instance is running, ask it to show its window and leave" in the lines before
  `serve on`: the process ends with that code and no error (before it was `exit() ends a synsema run
  program…`, and `synsema serve` exited with 1). Once the server listens, `exit` is still an error
  — it would cut the requests in flight — and `shutdown(reason)` is the way out, as before.
- **Windows: a `--no-console` binary no longer opens a console window for each child.** `run`,
  `proc_spawn` and `run_program` with pipes created the child (`ssh`, `git`, `powershell`) with its
  own visible console window, which the user could close and kill the process with. When the
  process has no console, children are now created with `CREATE_NO_WINDOW`. With a console (a
  program run from a terminal) nothing changes: the child shares it, so `ssh` can still ask for a
  password there.

**Security.**
- **A link no longer takes a path out of its limit.** `use`, the `file`/`file.read`/`file.write`
  scopes (the program's `require`, the host ceiling and a delegated ceiling) and `grep` compared
  paths by name, so a symlink or a junction under the allowed folder that pointed elsewhere passed:
  `use "./ext/o.syn"` loaded code from outside the project (what was approved by hash was not what
  ran), and `read_file("data/ext/x")` read outside `file.read("./data/**")`. Now the path is also
  judged where it really leads:
  - A link that IS part of the granted path (the project reached through a link, `./data` itself a
    link) still works; a link below it that leads out is refused with its own message (`a link
    (symlink or junction) on the way leads outside it`). A `deny` of a place also catches a path
    that reaches it through a link.
  - A broken link is followed to where it points: writing through `data/log.txt ->
    ~/.ssh/authorized_keys` (target not created yet) is refused, for `append_file`, `zip_extract`,
    `db_open` and the rest. If a path cannot be resolved, the answer is no: a link target with `..`
    after a name (which the system resolves through that name), a volume without a letter or a
    network share as a link target.
  - The temporary file of `write_file`/`edit_file` has a random name and is created with
    `create_new`, so a link planted with its name is never followed (it was `<path>.synsema.tmp`).
  - In a case-sensitive folder (those WSL creates), `DATA` and `data` are different places; a scope
    at a drive root (`C:/**`) covers the drive (it covered nothing); a `\\?\` path is resolved.
  - `grep` does not follow links to folders, and respects a `deny` inside the tree it searches.
  - `run_program` sends the child's ceiling with absolute paths, anchored where the parent decided
    them (with `cwd`, `./data` used to resolve against the child's folder).
  - `db_open`, `mtls_identity`, templates and `static` open the path that was checked (they checked
    the normalized path and opened the raw one).
  - A large request body spilled to disk goes to a private folder of the process, created once
    with a random name and mode 0700, each file 0600 and `create_new` (it was a predictable name in
    the temp folder, written through links, in a folder anyone could create first).
  - On Windows, a `/data` scope is compared as `<drive of the working directory>:/data` against a
    path with a drive, so a `run_program` child that declares `/data/**` fits the parent's ceiling.
  - Cost, only for file operations under a scoped grant: one disk query per path segment below the
    grant, up to four; deeper, or when a link shows up, the path and the grant are resolved on disk.
    Measured in release on Windows (every query goes through the antivirus), for a 54 µs read:
    +29 µs one level below the grant, +57 two, +80 three, +103 four, +117 deeper. Linux: +2.5 µs /
    +3.9 µs one and two levels below, for a 5 µs read. The interpreter is untouched.
  - What remains: the check and the open are two steps, so a link swapped in between is not caught
    (the fix is to open relative to the grant's folder with `openat2`/`RESOLVE_BENEATH` on Linux and
    `OBJ_DONT_REPARSE` on Windows: planned for the next version), and a hard link is not visible
    from its name.
- **RS256 signing (`jwt_sign` with `"alg": "RS256"`, `rsa_sign_sha256`) is constant-time or
  blinded.** The `rsa` crate is not constant-time on private-key operations (RUSTSEC-2023-0071,
  "Marvin"; no stable fix upstream) and the signature did not even use blinding. The native binary
  now signs with `ring` (BoringSSL, already in the binary for TLS) the keys `ring` accepts: 2048 to
  4096 bits, e ≥ 65537, two primes. Other keys (1024 or 8192 bits, e = 3, multi-prime), and every
  key in the wasm build, where `ring` does not compile, are signed by `rsa` with blinding. The
  signature bytes are the same either way. Blinding needs entropy: a wasm host without
  `host_random_fill` now gets an error instead of a trap. The audit configuration claimed the crate was only used to verify,
  which stopped being true in v0.6.20; it now says what is true.
- **Dependencies with advisories updated:** `rustls` 0.23.46 (RUSTSEC-2026-0346…0349), `zip` 9
  for `zip_extract`/`zip_create` (RUSTSEC-2026-0367…0369 — never reachable through `zip_extract`,
  which never used the affected `extract`), `lru` 0.18 (unsound `pop`), and `rust_decimal` 1.43,
  which drops `rkyv` 0.7 from the lock. `mysql` 28.0.4, `chacha20` and `private-gemm-x86` replace
  yanked versions. `cargo audit` is clean, also for the lock of the Vela guest, which CI now audits
  too (it still had `rkyv` 0.7).
- **`proc_spawn(…, {"pty": true})` no longer passes Synsema's secrets to the child.** Since the
  v0.6.14 audit, `run` and `proc_spawn` remove the provider keys, the human-channel secrets and the
  names loaded from `.env` from a child's environment, so a program with `exec` but without
  `env`/`secret` cannot read them with `printenv`. The pseudo-terminal path skipped that step: a
  child started with `pty: true` saw, for example, `ANTHROPIC_API_KEY`. It is removed there too.
- **`@synsema/wasm` with labels on now refuses private data at the host's hooks.** The embedded
  engine turned labels on but registered no sinks: `print` redacted, while `fetch`/`http_*` to
  your `http` hook, `state_set`/`remember` to your `kv` and a branch on a private value went out
  with the data in clear (natively the same programs gave `label_violation`). The wasm now uses the
  same sink list as the native engine, and a test fails if a new wasm builtin is left
  unclassified. The JS package also forwarded nothing: `labels`, `result` and `input` (with
  `sources`) are now passed through and typed.

**New.**
- **`tcp_write(conn, data)` and `pipe_write(end, data)`** take what fits right now and return how
  many bytes they took, never waiting (`0` = full right now). `tcp_send`/`pipe_send` stay
  all-or-timeout. A loop that serves many streams credits each one with what it really took,
  instead of parsing the text of a timeout error.
- **`pipe_stats(end)`** → `{queued_in, queued_out, status}`, like `tcp_stats`.
- **`state_merge(key, map)` and `state_cas(key, expected, new)`** under `serve`, both atomic.
  Read-modify-write of a shared map with `state_get`/`state_set` lost writes under concurrency (13
  simultaneous webhooks left 7 entries). `state_merge` merges the map into the stored one (shallow)
  and returns the result; merging into a value that is not a map is an error. `state_cas` writes
  `new` only if the current value equals `expected` (a missing key is `nothing`; `2.0` equals `2`,
  as in the language) and returns whether it wrote. `state_incr` was and stays the atomic counter.
- **`{"env_clean": true}` in `run` and `proc_spawn`**: the child starts with no environment from
  the parent, only what the program passes in `env` (plus `SystemRoot` on Windows, without which
  the C runtime and sockets do not start). Without it, the child inherits the environment minus
  Synsema's secrets, as before. The command itself is still found on the parent's `PATH`; pass
  `PATH` in `env` if the child starts other programs.
- **`synsema check` warns a call to a name that exists nowhere**: `without(xs, k)` with no `task
  without` and no builtin of that name passed `check` and failed only when that line ran. The
  warning names the line and, for a Python reflex (`len`, `str`), the Synsema form. It only fires
  when the name is not a builtin and is not defined or used as a value anywhere in the file, so it
  gives no false positives (run over 2325 `.syn` files: only deliberate cases). A warning does not
  change the exit code.

- **`@synsema/wasm` for untrusted code in a server.**
  - `maxSteps` and `maxMemoryMb` per call, in both modes (in `handle`, for each request): the run
    ends with `ok: false` and an error that says which limit it hit, never a trap. `maxSteps` counts
    deterministic interpreter steps from the start of the run; `maxMemoryMb` counts the bytes the
    run reserves — the module's allocator refuses the reservation that would go over (it counts
    bytes requested; the module's own memory can grow up to about twice that and is not given
    back). A `0` is an error, not "no limit". No call inherits the limits of the previous one. Cost in the wasm build: counting allocations is ~3–4 % on
    allocation-heavy code without limits; with limits on, 1–3 % when allocating and 9–14 % on a
    tight compute loop. The native binary compiles none of this.
  - `timeoutMs` in the async API, counted from when the call starts running (not while it waits in
    the queue): past it the call fails with a clear error and its Worker is replaced, so the
    server's thread never blocks. A host hook already running (a `fetch`) is not cut; its result is
    discarded.
  - Async calls wait in one queue and go to a free Worker, so a burst spreads over `workers: n`. A
    Worker that dies fails the call it was running (not retried: it may have had effects) and is
    replaced. `close()` is final: what waits fails with "closed", including on a Worker still
    starting. A Worker that does not start in `startMs` (default 30 s, an option of `Synsema.load`)
    is stopped. A host hook that returns something that is not JSON (a `BigInt`, a circular object)
    or throws a value without a message is an error of that call, in both APIs, not a hung Worker or
    a trapped module; `timeoutMs` is 0 (no deadline) or a finite number of milliseconds up to 2³¹−1.
  - With `labels`, `sleep` is a sink in the wasm build: its number crosses to the host's `sleep`
    hook, so a private value (or a private branch) cannot reach it.
  - With `labels`, `steps` is `null` when the run touched a private value or branch (how many steps
    it took depended on the data), as in the native binary.
  - With `labels`, a capability check made inside a private branch leaves no audit entry (here and
    in the native `--audit`): how many entries there were told which way the branch went, or how
    many times a private loop ran. The sealed run receipt of the next version will record them
    without revealing the branch.
  - The host sees a fixed shape: each call asks it for 32 bytes of entropy once, which seed the
    run's own ChaCha generator (`random_bytes(n)`, `token`, `random()` and RSA blinding never ask
    again, so a private `n` does not show); and with `labels`, `now()` returns the clock read at the
    start and at each interaction with the host, so when and how often it was called does not
    show.
  - `kv_cas`: a host that does not answer, or answers `swapped` with something other than a bool,
    gets its own error (it read as "kept changing under concurrent writers"), and the package
    requires the host's `kv.cas` to return `true` or `false`. `handle` keeps a separate prepared app
    per `labels` setting and per set of host hooks.
  - Concurrent async calls queue instead of failing with "one call at a time per instance", and
    `Synsema.load(src, { workers: n })` spreads them over n Workers (concurrent calls at startup
    no longer create more Workers than `n`).
  - After a trap, the sync API recreates the instance by itself (before, the next call asked for
    `await syn.ready()`).
  - `Synsema.loadNode()` loads the `synsema.wasm` that ships in the package, so it works in Next.js
    routes and Server Actions without resolving paths. The README's
    `new URL("@synsema/wasm/synsema.wasm", import.meta.url)` never resolved a package name and is
    replaced.
  - `state_merge` and `state_cas` exist in wasm too. With the host's `kv` they are atomic only if it
    offers `kv.cas(ns, key, expected, value)` (new, optional); without it they say so instead of
    risking lost writes. Without a host `kv`, the state belongs to the instance and is atomic.

- **Data builtins** (pure, in the native engine, `--profile pure` and wasm unless noted):
  - `gzip(data)` / `gunzip(bytes, {"max_bytes": n})` for loose `.json.gz`/`.csv.gz` files.
    `gunzip` reads concatenated members and stops a bomb: by default it refuses more than the larger
    of 256 MiB and 64 × the input. `gzip` is deterministic (no name or time in the header).
  - `url_encode(text)` / `url_decode(text)` (RFC 3986). Everything but `A-Z a-z 0-9 - . _ ~` is
    encoded; decoding is strict (a malformed `%` or invalid UTF-8 is an error) and `+` is not a
    space.
  - `header(r, name)`: a response header regardless of case (`get(r["headers"], "retry-after")`
    missed `Retry-After`). It takes a response or a map of headers (`request.headers`).
  - `parquet_read(bytes, {"columns": […], "row_groups": […], "limit": n})` reads a part of a file:
    the limits count only what is read, and the input is copied once instead of twice.
    `parquet_info(bytes)` gives the columns, the row count and the row groups without reading the
    data. (Native only, like the rest of Parquet.)
  - `chart_svg(…, {"x_axis": {"angle": 45, "every": 2, "format": "%b %d"}})` rotates, thins and
    formats the category labels under the X axis (bar, line, area, heatmap, boxplot, waterfall).
    `format` is the strftime of `format_time`. Without `x_axis` the SVG is byte for byte as before.
  - `qr_matrix(data, {"ecc", "version"})` → rows of 0/1, and `qr_svg(data, {…, "module", "margin",
    "dark", "light"})` → an SVG with the quiet zone (ISO/IEC 18004; `ecc` L/M/Q/H, default M).
  - `html_select(html, css)` → `[{tag, attrs, text, html}]` on real HTML (WHATWG parsing: unclosed
    tags, unquoted attributes, entities), `html_text(html)` → the readable text (no scripts or
    styles, one line per block) and `html_unescape(text)`. What they return keeps the input's
    labels: reading a private page does not make it public.

- **HTTP builtins take named arguments:** `http_get(url, headers = {…}, query = {…}, timeout = 10)`,
  `http_post(url, body, headers = {…}, timeout = 30)`, `http(method = "PUT", url = u, body = b)`;
  also `http_bytes`, `http_put`, `http_delete`. Positional calls keep working. An unknown name is an
  error, and so is passing the same argument by position and by name.
- **`list_dir` and `file_info` tell links apart:** each entry has `is_link`. A link's `is_dir` is
  that of what it points to, the same in both (a junction was `is_dir: false` in `list_dir` and
  `true` in `file_info`); in `list_dir` a link's `size` is 0 (ask `file_info`, which only answers
  when the link leads inside the grant).

**Deprecated.**
- **The positional form of `fetch(url, method, headers, body, timeout)` goes away in v1.** Write
  `fetch(url, {"method": …, "headers": …, "body": …, "timeout": …})`, the main form since v0.6.43.
  Until v1 the positional form still works and prints one notice per process to stderr;
  `synsema check` points at each call whose second argument is a text literal or `nothing`.
- **Beyond two optional positional arguments, pass them by name.** `http_get(url, headers, query,
  timeout)`, `http(…)`, `http_bytes(…)`, `http_post(…)` and `http_put(…)` with a third optional
  argument by position still work; `synsema check` says which name to use (`timeout = …`). The
  positional form of those goes away in v1. (An options map, as `fetch` has, would have been
  ambiguous here: the next argument is already a map — the headers, or a JSON body.)

## v0.6.44 — 2026-10-08

`hmac` with bytes, bit operations, values that leave as text are never their printed form, and the full list of drivers in the `serve --attested` notice.

**Behavior changes (read these first).**
- **`hmac`, `verify_hmac`, `hmac_sha256` and `constant_time_eq` use the raw bytes of a `bytes`
  argument.** Before, a `bytes` value was turned into its printed form (`bytes(6b6579)`) and that
  text was hashed: `hmac(bytes("data"), bytes("key"))` gave another MAC than `hmac("data", "key")`,
  with no warning. Now both give `0x5031fe3d…1bd0`, and binary keys can be chained (AWS SigV4,
  HKDF by hand). **Text gives exactly the same MAC as before**, so existing webhook signatures do
  not change. Any argument that is not text, bytes or a secret (a number, a list, `nothing`) is
  now an error naming the argument and its type, instead of being hashed as its printed form; the
  `algo` argument must be text. A `nothing` key used to be hashed as the text `"nothing"`, a key
  anyone can guess: it is an error now. `verify_hmac` also accepts the signature as the raw MAC in
  bytes; a text signature that does not decode is still `false`, and so is a missing one (`nothing`,
  the header did not come), so a webhook handler answers 401 and not 500.
- **Values that leave as text are never their printed form.** A header, a query parameter or
  `bearer(...)` takes text, a number, a bool or a secret. `nothing` (a missing env var or map key),
  `bytes`, lists and maps are an error naming the header or parameter: before, they went out as
  their printed form (`bearer(nothing)` sent `Authorization: Bearer None`). A secret in a query
  parameter or in a body (directly or inside a map or list) is an error: it used to go out as the
  text `secret(NAME)`, which the server took as the value. A sealed secret
  (`attestation_key()`) or a secret holding bytes that are not UTF-8 is an error wherever it would
  leave as text (headers, `bearer`, `btc_rpc` auth, a mnemonic or passphrase for the HD wallet
  builtins), never the placeholder `secret(NAME)`.
- **`+` with a secret follows the text rules.** Numbers and bools join as before; `nothing`,
  bytes, lists and maps are an error, as they are with text (before, with a secret they joined as
  their printed form: `secret + nothing` gave "…nothing"). A sealed secret is an error (it gave an
  unsealed secret holding the text `secret(NAME)`), and so is a secret holding bytes that are not
  UTF-8 (it changed silently, so a chained HMAC key came out different). A backtick template
  is unchanged: every hole shows its text (`token={tok} scopes={xs}` with `tok` a secret gives a
  secret holding the list as text, as without a secret); only a sealed secret or a non-UTF-8 bytes
  secret in a template is an error.
- **A bytes secret as a database parameter keeps its bytes** (SQLite BLOB, Postgres `bytea`, MySQL
  bytes, Mongo binary, Redis): it used to be converted to text, and bytes that are not UTF-8
  changed. A sealed secret as a database parameter is an error, also nested in a list or a
  document.

**New builtins.**
- `basic(user, secret)`: the `Authorization: Basic base64(user:password)` header value (RFC 7617)
  as a secret, materialized only at the socket — the pair of `bearer`. OAuth client credentials
  (RFC 6749 §2.3.1) and Basic-auth APIs could not be called with the password as a secret before
  without `reveal()`. The user cannot contain `:`.
- `oauth_basic(client_id, secret)`: the same for OAuth client credentials, with both parts
  form-encoded first as RFC 6749 §2.3.1 asks (a secret with `+`, `/` or `=` is rejected by strict
  servers otherwise).
- Bits on 64-bit signed integers: `bit_and(a, b)`, `bit_or(a, b)`, `bit_xor(a, b)`, `bit_not(a)`,
  `shl(x, n)`, `shr(x, n)` (arithmetic, keeps the sign). `n` is 0..63; a value outside 64 bits, a
  float, or a `shl` that overflows is an error — nothing wraps around silently.
- `xor_bytes(a, b)`: XOR of two `bytes` of the same length (different lengths or text → error).

**`serve --attested`.** The startup line names every driver and format, in order:
`Attested: drivers=tsm,nitro-tpm formats=sev-snp,nitro-tpm program_sha=… — GET
/.well-known/attestation` (it said `driver=`/`format=` with only the first one).

## v0.6.43 — 2026-10-08

Confidential VMs: AMD SEV-SNP reports verify, NitroTPM documents are produced and verified, one
attested server can publish both, and a Synsema client can pin the attested key. All of it is
hardware formats and pure primitives.

**Behavior changes (read these first).**
- **`program_sha` counts each module once.** The static check loads a `use`d module more than
  once, and up to v0.6.42 its hash went into `program_sha` once per load. Now each module enters
  once (by resolved path), depth first in the order the `use` lines appear in the source, a `use`
  inside a task that never runs included:
  `sha256(source ‖ 0x00 ‖ sha256(module_1) ‖ … ‖ sha256(module_n))`. A program with `use` gets a different `program_sha` than under v0.6.42; one
  without modules gets the same. `synsema code sha <file>` prints it.
- **`run`, `test` and `serve` no longer hash the program at startup.** The `program_sha` of
  `receipt()` is computed the first time a receipt asks for it, from the same bytes the module
  loader read to run (nothing is read or parsed again). Measured on `synsema run` (median of 40):
  a program with eight 1100-line modules started in 146.6 ms and now in 65.1 ms; one with eight
  small modules 22.9 → 18.9 ms; a program without modules is unchanged (~17 ms).
- **`config` in `/.well-known/attestation` and in `run --attest` gains `drivers`** (the attestation
  drivers, in order), so `config_sha` changes. Recompute it from the published `config`, as before.

**`attestation_verify`.**
- `format: "sev-snp"`: the 1184-byte report (`attest()["document"]`, configfs-tsm's `outblob`),
  with the VCEK or VLEK from `opts.aux` (the host's certificate table, `attest()["aux"]`) or
  `opts.vek` (DER or PEM). The chain uses AMD's ARK/ASK/ASVK for Milan, Genoa and Turin embedded
  in the engine and pinned by SHA-256 (the ones in `aux` are ignored); RSASSA-PSS with SHA-384 and
  a 48-byte salt and nothing else; validity of every certificate against `opts.now`; the report's
  ECDSA P-384 signature; the VEK's TCB against `REPORTED_TCB`; and `POLICY.DEBUG` set is an error
  with no option. Returns `measurements: {measurement, host_data}`, `tcb` and `policy`;
  `timestamp` is `nothing` (the report carries no time). `opts.root` is rejected.
- `format: "nitro-tpm"`: EC2 instance attestation (NitroTPM in a VM) under the same pinned AWS
  root as `nitro`, with `nitrotpm_pcrs` (`pcr0`..`pcr23`). It is a different format on purpose: a
  VM's document never verifies as `nitro` and an enclave's never as `nitro-tpm`.
- `opts.expect.report_data` (bytes or hex) for every format. In `sev-snp` a shorter value is
  padded with zeros to 64 bytes, so `sha256(spki ‖ program_sha ‖ config_sha)` is enough; in
  `nitro`/`nitro-tpm`/`mock` it must match exactly. A mismatch says how many bytes match, not the
  values.

**Attestation drivers.**
- `nitro-tpm`: produces the EC2 instance attestation document by talking to the TPM directly (no
  external tool). One request at a time per process; with `/dev/tpm0` (opened exclusively, waited
  for up to 10 s) it first releases what a killed process left in the TPM (loaded objects and
  sessions, and message buffers of exactly its own shape). Auto-detected only when the TPM answers AWS's vendor command; forced with
  `SYNSEMA_ATTEST=nitro-tpm`.
- `SYNSEMA_ATTEST` takes a list, e.g. `tsm,nitro-tpm`. `serve --attested` and `run --attest` ask
  every driver for a document binding the same `report_data`, and do not start if one fails.
  Auto-detection uses both when SEV-SNP and NitroTPM are present (`tsm` first). The identity's
  top-level fields stay those of the first driver and a new `documents` list carries all of
  them; `run --attest` keeps `attestation` and adds `attestations`. `attest()` and `attest_key()`
  use the first driver.

**Clients.**
- `fetch(url, {method, headers, body, timeout, tls_pin, attested})`: the options map is the main form of
  `fetch` (the positional `fetch(url, method?, headers?, body?, timeout?)` stays as the short
  form). With a map, no argument may follow it; an unknown key is an error that lists the valid
  ones.
- `tls_pin` in `fetch` and in `ws_connect`'s options: the server's SubjectPublicKeyInfo (hex, bytes
  or a `PUBLIC KEY` PEM — the `public_key_hex` of `/.well-known/attestation`). It replaces the
  check against the system roots and the host name with byte equality of the presented key; the
  handshake signature is still verified with it. It needs `https://`/`wss://` and `require net`
  as always. Without it nothing changes. `tls_pin: nothing` (and `attested: nothing`) is an error:
  a missing value never turns the check off.

- `attested` in `fetch`'s map and in `ws_connect`'s options: `{program_sha, formats, measurements?,
  now?}` connects to a `serve --attested` without knowing its key. On one TLS connection the
  handshake records the server's key without trusting any certificate authority, the identity is
  read over that same connection, its key must be the handshake's, `config_sha` and `program_sha`
  must match, every document must verify with its binding and every requested format must be there;
  only then is your request sent. If anything fails it is never sent and `error of r` says why. The
  answer carries `attested`. Not together with `tls_pin`. `attested.measurements` must name every
  format but `mock` (a non-empty map, or `"any"` to accept any measurement of that format on
  purpose): without expected measurements a platform document proves only that some machine of
  that platform answered, and `program_sha` alone is declared by the binary being checked. In
  `ws_connect`, `ws_stats(c)` gains `attested`, and an explicit `now` advances on reconnects. It fails against a server with an
  operator certificate (the channel's key is not the attested one). In the WebAssembly embedding
  (`synsema-wasm-web`), `tls_pin` and `attested` fail closed: the host's transport cannot do them.

**`serve --attested` renews its documents.** A Nitro/NitroTPM leaf lives about three hours: the
server asks every driver for fresh documents (same key, same binding) at half the life of the
shortest one, at least once a day, and swaps them all at once. A SEV-SNP report expires with the
VLEK/VCEK in its `aux` (about a year on AWS). If the current documents expire without a renewal,
the server shuts down with an error instead of serving an expired document, and
`/.well-known/attestation` answers `503` rather than an expired one.

**Tooling.**
- `synsema code sha <file>` (and the `sha` tool of `synsema code --mcp`): the `program_sha` that
  `serve --attested` and `run --attest` would bind; it runs the static check first, and `--json`
  adds each module with its sha256 and its path relative to the program's folder, written with `/`.

## v0.6.42 — 2026-10-04

Tunnels, programs that speak over stdio, and certificates that do not run into the CA's limits.
Everything is language primitives: a tunnel product (accounts, pages, quotas) is written in
Synsema on top of them.

**Behavior changes (read these first).**
- **`X-Forwarded-*` from an untrusted peer are dropped.** `proxy to` used to append the client's
  own `X-Forwarded-For`, so any client could tell the service behind it which IP it came from.
  Now `X-Forwarded-For`, `-Proto`, `-Host` and `Forwarded` are kept only when the TCP peer is
  listed in `trust proxy` (or `--trust-proxy`); from anyone else they are removed before the
  program, the generated URLs or a `proxy to` see them. Behind nginx/Caddy/a load balancer, add
  `trust proxy ["127.0.0.1"]` (or its address/CIDR) to the `serve` block; `ip of request` is then
  the real client. The trusted proxy must set (not pass through) `X-Forwarded-Proto`/`-Host`;
  `Forwarded` is dropped, not parsed. A request with more than one `Host` header is a 400.
- **`log` writes to stderr under `synsema run`** (like Go's `log`, Python's `logging` and the MCP
  stdio rule): stdout is the program's result, so `synsema run x.syn | jq` and stdio servers stay
  clean. Under `test`, `serve`, `run --format json`, `--explain` and `--attest` it is collected as
  before; inside an agent it keeps the agent's prefix.
- **Under `--labels`, the right side of `and`/`or` runs under the left side's label.** It only
  runs when the left side lets it, so `secret or exit(1)`, `secret and print("x")` or
  `when secret and notify()` reveal the secret; they are now a `label_violation`, like the same
  code written with `when`. The label of the result is unchanged.
- **`eprint` is a reserved builtin name** (like `print`, it is checked for private data): a program
  that defined its own `task eprint` must rename it.
- **In a route that runs `proxy to`, the request body streams to the destination** without being
  read first (with `max_body` still counting bytes, and a declared `Content-Length` above it
  answered with 413 right away) — unless the route reads it (`read_body`, `read_body_bytes`,
  `expect`, or the request's `body`/`form`/`json` written in the route): then it is read whole, up
  to `max_body`, and forwarded as is. Read any other way (in a task the route calls,
  `get(request, "body")`, `request[k]`), a streamed body fails instead of looking empty: that
  `request` has no `body`, `json`, `form` or `body_file`, and `read_body` says how to read it.
- **`tls auto` starts even if the CA cannot be reached**: names without a certificate are logged
  and retried in the background instead of stopping the server — every minute while a `domain`
  name is missing, each name waiting 1 min after a failure, doubling up to 1 h. Each issuance has
  a 2-minute limit (plus `SYNSEMA_ACME_DNS_WAIT`), so a CA that does not answer does not hold the
  start; the fixed names are requested in parallel.
- **`tls auto` keeps one certificate per name** (it was one certificate for every `domain`):
  adding a domain no longer re-issues the others. On the first start after upgrading, names that
  were only in the old shared certificate get their own.

**Tunnels.**
- `tcp_connect(host, port, opts?)`, `tcp_send`, `tcp_recv`, `tcp_close`, `tcp_stats`: outbound TCP,
  gated by `net("host:port")` with the exact port (a grant for `:8080` does not reach `:8081`).
  Bounded buffers both ways; `tcp_recv` gives `{type: "data", data}` or `{type: "close"}`, `nothing`
  on timeout; handles mix with the rest in `select`. `close` means the peer stopped sending: the
  connection stays open for an answer until `tcp_close`, and every later `tcp_recv` (or `select`)
  gives `close` again at once, like a closed channel in Go — drop the handle from a `select` you
  keep running. Name resolution runs in its own thread, at most 64 at a time in the process.
- `pipe(opts?)` → `{a, b}`: two connected byte ends with a bound per direction (`pipe_send`,
  `pipe_recv`, `pipe_close`, in `select`). An end can be handed to another interpreter (a route to
  an agent, a request to a `socket` route): the first one that uses it owns it. `close` is sticky
  as in TCP, and `pipe_close(x, "write")` is a half close. An end nobody took is closed after 60 s
  without activity on its pair (checked every 5 s); a program can have at most 4096 ends waiting
  to be taken.
- `proxy to <expr>` can run anywhere in a route body — after checking a token, or instead of an
  "offline" page — and its destination can depend on the request: a URL (its `net` grant is
  checked per request) or a pipe end, over which the engine speaks HTTP/1.1, SSE and WebSocket
  upgrades included. A literal, a constant or `env(...)` is still checked once at startup.
- A declared `route "OPTIONS …"` wins over the automatic answer, so a CORS preflight reaches the
  service behind a proxy. The automatic answer now lists the methods of the request's own vhost.

**Programs over stdio, and waiting without holding the server.**
- `eprint(…)` writes to stderr (a public sink, like `print`). `exit(code?)` ends a `synsema run`
  with that code (0–255); `try` does not catch it; agents still running are stopped; under `serve`
  it points to `shutdown(reason)`; inside a `test` block it fails that test. `run --format json`
  and `run()` of `@synsema/wasm` report it as `exit`.
- `serve` no longer lets a waiting handler hold a worker: `sleep`, `wait_for`, `select`, HTTP and
  LLM calls, databases (also while waiting for the shared connection another route is using),
  approvals and child processes release their CPU permit while they wait,
  and the pool adds threads (up to `SYNSEMA_SERVE_MAX_WAITING`, default 256) while others wait.
  CPU work is still capped at `SYNSEMA_SERVE_WORKERS`. With 2 permits, six routes sleeping 2 s
  now finish together in ~2.7 s and a fast route answers meanwhile; before, they ran two at a
  time and the fast route waited behind them. No new keyword: code stays straight-line. A thread
  coming back from a wait never blocks (it takes its permit back on credit), so a wait with a
  lock held cannot deadlock the server; extra threads leave as soon as the queue is empty. While a
  callback runs inside a wait (the `on_chunk` of an `llm_stream`), it holds a permit again, so CPU
  work can briefly exceed `SYNSEMA_SERVE_WORKERS` by the threads coming back from a wait.
- **With a token budget (`SYNSEMA_LLM_BUDGET` and friends), LLM calls in flight are capped** at
  `SYNSEMA_SERVE_WORKERS` (default: the CPU count), so the budget is not overshot by the extra
  threads. The cap is process-wide and also applies under `synsema run`: a `parallel_map` over 100
  prompts with a budget runs that many at a time. A call made from inside another one on the same
  thread (a `reason` in the `on_chunk` of an `llm_stream`) uses its slot; a call that gets no slot
  within `SYNSEMA_LLM_TIMEOUT`, or whose request was cancelled, returns a `[llm busy: …]` marker
  instead of waiting forever.

**Certificates (`tls auto`).**
- The ACME account is stored and reused (`SYNSEMA_CERT_DIR`); certificates renew by their real
  expiry.
- `domain ["x.app", "*.x.app"]` with `tls dns <task>`: wildcards through DNS-01, where the task
  `(name, value, "set" | "clear")` publishes the TXT record with your DNS provider over HTTP. The
  engine knows no provider.
- `domain ask <task>`: on-demand certificates. A new name in a handshake is offered to the task
  (`true` issues) and issued with HTTP-01 on the `:80` listener (`SYNSEMA_ACME_HTTP_PORT`), or
  TLS-ALPN-01 if the CA does not offer HTTP-01. There is no
  on-demand issuance without `ask`. One issuance per name at a time (parallel connections share
  it), a certificate on disk is reused after a restart, `ask` runs at most 8 at a time and 20 new
  names per second (the rest is refused at once, not remembered), `SYNSEMA_ACME_MAX_PER_HOUR`
  (20) caps on-demand issuance, failures back off per name, and `SYNSEMA_ACME_DNS_WAIT` (20 s) is
  the TXT propagation wait. Keys are written atomically, 0600 in Unix (also an older key found
  on disk), and checked against their certificate; the previous key is kept until the new
  certificate is in place, so an interrupted renewal still starts with the old pair. A
  certificate on disk is used only if it names the domain, and an expired one is not served (an
  on-demand name is issued again). `SYNSEMA_CERT_DIR`, `SYNSEMA_ACME_DIRECTORY`, `SYNSEMA_ACME_CA` and
  `SYNSEMA_ACME_HTTP_PORT` are now in the `.env.example` of `synsema init`.

**Also.**
- A comment (or several) before the first statement of a `socket`, `stream` or `reason` block
  parses; it gave `Unexpected token: INDENT`.
- `synsema check` warns about `alias.name` when the module does not export `name`, about a local
  variable, parameter, `each` or `recover` variable that shadows a module alias, and about a
  wildcard `domain` without `tls dns`.
- `ecdh_public(private, curve)`, and `"X25519"` for `ecdh_keypair`/`ecdh_shared_secret` (RFC 7748).
- A `net` grant or `deny` written without a scheme ignores case, like a URL: `net("API.x.com")`
  covers `api.x.com` (a `deny` in capitals used to miss it).
- `proxy to` drops the response headers the upstream names in its `Connection` header, and reads
  repeated `X-Forwarded-*` the same way everywhere (the first `-Proto`/`-Host`, every `-For`).
- After `exit`, an agent that had already failed is still reported; the ones `exit` stopped are not.
- `select` results count as external input for lineage, like `tcp_recv` and `pipe_recv`.

## v0.6.41 — 2026-10-03

Data work, faster: reading and writing CSV, `join`, `summarize`/`group_by` and record lambdas do
less work per row. The same language — every program gives the same results, errors and
`steps()`. Nothing to change in your programs. One fix you may notice (below).

**A data-science pipeline** — 1 M sales rows: `csv_parse`, `where`, `join` with a category
table, `apply` building a derived column, `summarize`, `sort_by`, `mean`/`std`/`median` —
takes **2.65 → 1.46 s** on Windows with the release builds (best of 5; v0.6.40 as released →
v0.6.41). The same program, same machine: pandas 1.61 s, Node 2.07 s, CPython without
libraries 4.31 s, polars 0.66 s, Go 0.67 s.

| step (1 M rows) | v0.6.40 | v0.6.41 |
|---|---:|---:|
| `csv_parse` | 0.49 s | **0.26 s** |
| `join` | 0.99 s | **0.29 s** |
| `summarize` | 0.53 s | **0.26 s** |
| `apply` (derived column) | 0.22 s | 0.20 s |
| `mean` + `std` + `median` | 0.12 s | 0.10 s |

Memory is unchanged: a table is still a list of maps (a columnar layout is the next step).

**What changed.**
- `csv_parse` reads the text in one pass and builds each row with one allocation (it was four);
  fields without escaped quotes are not copied before they become values. `csv_encode` writes
  every field straight into the output and formats numbers without intermediate text.
- `join`, `summarize`, `group_by` and `pivot` hash a key by its value (the same equality as `==`)
  instead of building a text form for every row, read columns by position when rows share a
  shape, read keys and numbers without copying them, and copy a left row's values in one go when
  its shape is the output's. The hash stays the standard library's keyed SipHash: tables often hold
  data a server received from third parties, and a faster unkeyed hash would let them build
  collisions.
- `r.field` on the VM reads the record where it is, without a copy per read.
- `sum` of only floats or only integers adds them directly; a float is formatted (`text`,
  `csv_encode`, `json_encode`) without intermediate strings.
- `csv_parse` checks for duplicate headers with a set: a header row with a huge number of columns
  no longer takes quadratic time.

**Fixed: reading a field after a row with more than 32 keys.** A read site on the VM or in native
code (`r.g`, `r["g"]`) that met a row in dictionary mode — a map with more than 32 keys —
remembered that row's position together with the previous row's shape. The next row with that
shape could then read another key: in v0.6.40, `apply(rows, (r) => r.g)` over
`[{"g": "a", "v": 1}, <a row with 40 keys and "g": "D">, {"g": "b", "v": 2}]` gave
`["a", "D", 2]`, and `set r.g to …` inside a task could write into `v`. The cache now forgets the shape when it
remembers a dictionary position (the new column readers of `group_by`, `summarize`, `join` and
`csv_encode` use the same cache, and are covered by the same fix).

## v0.6.40 — 2026-10-03

Memory, third step: the program's data is shared between threads instead of copied. A server's
workers, the items of a `parallel_map`, agents and `cron` read the same globals in place, so memory
no longer grows with the number of workers. The same language — every program gives the same
results, errors and `steps()`; a write to shared data copies first (copy-on-write), exactly as
before. Nothing to change in your programs.

**`serve`: memory decided by the data, not by the workers.** The top-level globals are frozen in
place once, when the program finishes setting them up, and every worker reads them (a write inside a
handler copies first, so v0.6.39's rule still holds: each request starts from the program's
globals). Before, each worker built its own copy on its first request. Measured on Windows with the
release builds (v0.6.39 as released → v0.6.40), a global of 1 M records plus 1 M integers:

| workers | memory with every worker warm | first request of a worker |
|---:|---:|---:|
| 1 | 839 → **176 MB** | 479 → **25 ms** |
| 4 | 1315 → **190 MB** | 302 → **8 ms** |
| 12 | 2575 → **225 MB** | 309 → **9 ms** |

Startup memory also drops (700 → 232 MB): the copy every worker was built from is gone. (Node 24,
the same service: 195 MB.) `SYNSEMA_SERVE_WORKERS` is again a CPU decision: more workers cost a few
MB each.

**Modules are shared too.** The bodies of tasks, lambdas, agents and routes are shared between
interpreters instead of copied (local build): a worker that rebuilt an app with 26 `use` (41 modules) reserved
13.1 MB, now 0.8 MB; that app with 12 workers 301 → 109 MB, first request 79 → 5 ms.

**`parallel_map`** reads the globals and its items frozen for the duration of the call (they are
thawed when every item has finished), instead of copying them for each item. Release builds on Windows,
v0.6.39 → v0.6.40: a global of 200 k records read from 10 calls of 16 items, 3.1 s / 291 MB →
**0.36 s / 44 MB**; a module with 20 k records and 200 calls of 5 items, 6.0 s / 142 MB → **1.2 s /
33 MB**. Same order of results and the same fail-fast as before.

**Agents and `cron`** started under `serve` share what is already frozen (the program's globals) and
copy the rest (local build): a handler that spawns an agent reading a global of 300 k records, ~200 ms → 4–5 ms
per request. Outside `serve`, an agent still gets its own copy.

**Fixed:** a module environment could inherit another module's variables when it was created at the
address of one that had been released (the module registry now checks the environment it recorded).

**How.** A new crate, `synsema-heap`, holds the engine's own heap objects: lists, maps, map shapes
and read-only values are objects with an 8-byte header and their own count, and can be made
*immortal* — readable from any thread, never written, never freed while shared. Every write decides
by the count, so a frozen value is always copied before it changes. All of its `unsafe` lives in that
crate (and the `Send`/`Sync` of a frozen value in `synsema-core/src/frozen.rs`), checked with Miri on
x86_64, i686 and s390x and with Miri's data-race detector over the frozen-value tests. The parser
builds the syntax tree without spare capacity, so sharing it costs nothing extra.

**For contributors.** `ListRef` and `MapRef` are `synsema-heap` objects (`ListRef::new(..)`,
`ListRef::ptr_eq`, `ListRef::strong_count` instead of the `Rc` functions). `synlist::list_values(&l)`
returns a `ListRead` (borrowed, or a copy when the list is frozen and unboxed): it never writes a
frozen list. `FrozenValue::new(v)` freezes for good or gives `v` back untouched; `ScopedFreeze` freezes
for one call and thaws after joining its threads. On `x86_64-pc-windows-gnu`, `.cargo/config.toml`
builds mimalloc with `MI_WIN_INIT_USE_FLS=1` (GCC ignores the TLS callbacks mimalloc uses to notice a
thread ending, so the memory of every finished thread was abandoned); the released Windows binary is
MSVC and was not affected.

## v0.6.39 — 2026-10-01

`serve`: route bodies run on the VM and the native tier, and every request starts from the program's
own globals. Programs give the same results, errors and `steps()`; the one behaviour that changes is
a bug fix (below).

**Faster handlers.** A route body used to run on the reference interpreter; now it runs like
`synsema run`: on the bytecode VM, with its hot loops in native code (reading the program's globals
from inside the loop stays native). A 1-million-iteration loop written in a handler: **~0.3 s →
~5 ms per request**. With `--labels` or `serve --attested`, route bodies still run on the reference
interpreter, like any program under labels.

**Each request starts from the program's globals (behaviour change).** `serve.md` always said that a
`set` of a global inside a handler does not reach the next request, but up to v0.6.38 such a write
could stay in the worker that served the request — the same `GET` answered differently depending
on which worker took it. From v0.6.39 every request starts from the values the program set up, for
every kind of write: a path (`set rows[0].name to …`), an in-place `append`, a scalar, a write from a
task the handler calls, and a module's own variables. **What to write instead**, if a program relied
on it: what must outlive a request goes in `state_*`, a database or the memory. The originals are
kept as shared references (nothing is copied); a write during a request copies first
(copy-on-write), so the next request still sees the originals.

**Memory per worker, documented.** Each worker builds its own copy of the top-level globals on its
first request, so RAM is about the size of the globals × the workers (1 M small records in a global
≈ 160–190 MB per worker). With large data in globals keep `SYNSEMA_SERVE_WORKERS` low or keep the
data in a database (`deploy.md`, `serve.md` § Performance and memory of a server).

**Memory leak in `parallel_map` and `spawn`, fixed.** Each `parallel_map` item and each spawned
agent runs on an interpreter rebuilt from the program, imported modules included. A task of a module
and the module's environment point at each other, and nothing broke that cycle when the interpreter
ended: every item and every agent left the program's modules alive. A long-running program that
calls `parallel_map` (from a `cron_every`, a handler, an agent) grew without bound — measured: a
module with 20 000 records, ~22 MB more per call, never released. Now the modules an interpreter
rebuilt are released with it: the same program stays flat (33 MB with 5 calls or with 20, nothing
left alive at the end). Nothing to change in your programs.

Also: a CLI test that writes an executable and runs it right away retries when Linux reports
"Text file busy" (a race between tests running in parallel, not a bug in the binary).

## v0.6.38 — 2026-10-01

Speed and memory, second step: the native tier runs code over data, lists of numbers take a third of
the memory, and text is built in place. The same language — every program gives the same result,
the same errors (text and location) and the same `steps()` count; copy-on-write, insertion order
and `==` by value are unchanged — only faster and lighter. Nothing to change in your programs.

**Faster and lighter.** Whole process on Windows, best of 5, this build *without* PGO (the release
is built with PGO, usually 20–35 % faster) against v0.6.37 as released:

| | v0.6.37 | v0.6.38 | CPython 3.12 |
|---|---:|---:|---:|
| sort 2 M integers | 1187 ms / 148 MB | **135 ms / 44.5 MB** | 1642 ms / 111 MB |
| n-body (records of floats) | 13.6 s | **1.53 s** | 2.87 s |
| 2 M records built and summed | 1113 ms / 330 MB | **603 ms / 254 MB** | 753 ms / 517 MB |
| `where` over 2 M integers | 516 ms / 145 MB | **192 ms / 37 MB** | 344 ms / 103 MB |
| `json_encode` + `json_decode`, 500 k rows | 883 ms / 322 MB | **737 ms / 168 MB** | 1070 ms / 337 MB |
| word count (map of thousands of keys) | 1679 ms / 282 MB | **1030 ms / 127 MB** | 1001 ms / 247 MB |
| `join` of 2 M texts | 842 ms / 223 MB | **577 ms / 84 MB** | 471 ms / 147 MB |
| `set s to s + x`, 100 k times | 3897 ms | **61 ms** | 703 ms |
| spectral norm (floats) | 461 ms | **97 ms** | 506 ms |
| matrix multiply on lists | 399 ms | **126 ms** | 275 ms |
| `while` loop, 10 M | 84 ms | **56 ms** | 1192 ms |

Small programs that compile native code use 1–3 MB more than v0.6.37 at peak (compiling with
Cranelift); that is the next thing to work on.

**How.**

- **The native tier runs loops over data**: reading and writing list elements and map fields
  (`set bodies[i].vx to …`), floats, `length`, `sqrt`, `abs`, `float` and `get` as instructions,
  text constants, and calls to any builtin or task from inside a native loop. Anything it does not do
  still runs in the VM, exactly as before.
- **Builtins that take a function** (`apply`, `where`, `reduce`, `count_where`, `every`, `some`,
  `find_first`, `sort_by`) call it without per-element overhead, straight into its native code when
  it has some.
- **Lists of integers or of floats are stored unboxed** (8 bytes per element instead of 24) and
  `sort` orders them as numbers. A list becomes a regular one the first time something needs it to
  (a mixed element, most builtins); the result is always the same.
- **Text**: up to 15 bytes inline (no allocation), `set s to s + x` appends in place when nothing
  else shares `s`, `text(n)` and `join` write digits and parts directly; `json_encode` and `serve`
  responses are written without an intermediate tree, and a paginated response reads only its page.
- **In place**: `set P to append(P, e)` appends without copying when `P` is the only owner; a map
  literal with constant keys builds its shape once per site.

**For contributors.** `ListRef` is `Rc<RefCell<SynList>>`. Read elements with `l.borrow().get(i)` /
`.len()`; for code that needs `&[SynValue]`, `synlist::list_values(&l)` (turns an unboxed list into
values for good) or `synlist::list_read(&l)` (reads a copy without changing it); build lists with
`syn_list(vec)` or `syn_list_of(SynList::from_ints(…))`. Every private value is built by
`labels::labelled` (a test checks it), which lets responses skip the label walk when there is none.
Still no `unsafe` in core. The differential oracle (508 programs), the native fuzzers (data, writes,
foreign calls, calls from builtins) and a new test that builds every list both ways cover it.

## v0.6.37 — 2026-09-29

Memory, first step: maps take a fraction of the memory they used to. The same language — every
program gives the same result, the same errors and the same `steps()` count; maps keep their
insertion order, copy-on-write and `==` by value — only lighter and faster. Nothing to change in
your programs.

**Lighter.** A list of 2 million records `{"id": i, "valor": i * i}` (built with `apply`, then
read): peak memory of the whole process **664 MB → 327 MB** against the previous build, and
**787 MB → 327 MB** against v0.6.36. A 500,000-row `csv_parse`: **560 MB → 284 MB** against v0.6.36.
A record literal is now **one** allocation (it was 5 in v0.6.36); a `csv_parse` row, 4 (was 8).

**Faster.** Instructions executed (release build without PGO, deterministic), against v0.6.36:
building and reading records **−30 %**, `csv_parse` **−25 %**, the n-body simulation (records of
floats) **−4 %**, word counting with a map of thousands of keys **−2.6 %**. Wall time on Windows:
the 2 million records **−35 %**, the 500,000-row CSV **−26 %**. Everything else within ±0.5 %,
native tier and `--jitless`.

**How.** The way V8 and JavaScriptCore represent objects:

- **Shared keys.** A key is stored once and shared by every map that has it: the keys of a literal,
  of `set m.k`, the columns of a CSV or of an SQL result, the repeated keys of a JSON document
  (`json_decode` and `jsonl_decode` no longer copy the document either).
- **Shapes with inline values.** Maps built with the same keys in the same order share a *shape*
  (the keys and where each one is); the map itself is a single block with its values inline, sized
  when it is built. Reading `r.valor` in a loop checks the shape and loads the value, without
  looking at the key. A map that grows keeps its shape and stores the extra values apart; past 32
  keys, or with keys that rarely repeat (a map used as a dictionary, like word counts), it switches
  to a hash table, as before.
- The hash seed is per process (like CPython and V8), not per map.

**For contributors.** `MapRef` is `Rc<RefCell<MapObj>>`; `SynMap` (the map you build before it
becomes a value) is the same type without inline slots and has the same API as before
(`IndexMap`-like: `insert`, `get`, `shift_remove`, `swap_remove`, `iter`, `get_index`, …). To turn a
`SynMap` into a value, `syn_map(m)` or `m.into_ref()` (not `Rc::new(RefCell::new(m))`); to copy a
map out of a value, `m.borrow().to_map()`. Still no `unsafe` in core. The differential oracle, a
fuzz of the map against `IndexMap` in every mode and a comparison of 467 programs against v0.6.36
cover it.

## v0.6.36 — 2026-09-28

Speed, sixth step: hot code runs as machine code. The same language — every program gives the
same result, the same errors (text and location) and the same `steps()` count; `Int` still becomes
a big integer instead of wrapping, cancellation and `timeout` still stop any loop — only much
faster. Nothing to change in your programs.

**Faster.** Measured on the interpreter built like the release (with PGO), against v0.6.35, best of
15 alternating runs:

- Recursive `fib(30)`: **258 ms → 14.6 ms**.
- A 10-million-iteration loop over integers: with `each i in range(…)` **691 ms → 28.5 ms**; with
  `while` **1305 ms → 55 ms**. Loops at the top level of a program (whose variables are globals)
  count too.
- Task calls from a loop, and chains of calls 16 deep: **−95 % to −97 %**; a loop calling a builtin
  (`abs(i)`): **−20 %**.
- With `--jitless` (the VM alone), no row is slower than v0.6.35.
- Everything else within the build-to-build variation of a PGO binary (about ±5 %).

**How.** A native tier compiles hot code with Cranelift (a code generator written in Rust):
tasks that are called often and loops that turn often (entered mid-loop, the way V8 and the JVM do
on-stack replacement), starting with integer and boolean arithmetic, comparisons, jumps, locals,
globals, calls between those tasks and `each` over `range`. It compiles the code the VM already
specialized, and it never produces a result or an error of its own: before anything it does not
handle (an overflow into a big integer, a division by zero, a cancellation, a value of another
type), it hands the exact state back to the VM, which carries on from that instruction. On x86-64 and
aarch64 (Linux, macOS, Windows); the wasm builds and embedded guests keep the VM. Calls to builtins
from the VM got their own fast path too (`CALL_BUILTIN_FAST` of CPython).

**New flag: `--jitless`** (like `node --jitless`), for every command that runs programs: no native
tier and no executable memory; everything runs in the VM. It turns no check off. `serve --attested`
implies it (a smaller surface in what is attested). With labels (`--labels`, `serve --attested`) the
reference interpreter runs, as before.

**For contributors.** New crate `synsema-jit` (Cranelift 0.136.1; the only `unsafe` of the engine
lives in its `abi.rs`, and a test fails if it appears anywhere else); core gains a safe hook
(`native_tier`, feature `native-tier`, no new dependencies). The generated code only touches memory
through its context at fixed offsets and its own stack slots (checked on every compiled function).
The differential oracle has an eager native pass (every hot task and loop compiled at once) and
fuzzing against the reference interpreter. Measuring: instructions executed (`cachegrind`) are now
the main metric — deterministic; time with PGO is the second one.

## v0.6.35 — 2026-09-28

Speed, fifth step: lighter task calls. The same language — every program gives the same result,
the same errors and the same `steps()` count — only faster. Nothing to change in your programs.

**Faster.** Measured on the interpreter built like the release (with PGO, same training corpus),
against v0.6.34, best of 15 alternating runs in both orders:

- A task call with 4 arguments: **−17 % to −18 %**; with 1 argument: **−10 %**; recursive `fib`:
  **−12 %**. The more arguments a call has, the more it saves.
- Everything else within the build-to-build variation of a PGO binary (about ±5 %).

**How.** A task whose variables nothing else can see now takes its parameters in the machine's
registers, and its registers start exactly where the caller left the arguments (the calling
convention of Lua): nothing is copied on entry. The bookkeeping of a call got smaller too.

**For contributors.** `vm.rs`: parameters as `r0..r(n-1)` of a body with its frame in registers
(the block value moves to `r(n)`), `VmFrame.top` (the register stack goes back to its length before
the call: frames can nest inside their caller's window), no labels taint in the VM's frames. New
oracle cases `vm_frames` and `errors/vm_frames_error`. Measuring: two PGO builds of the same code
differ by up to ±8 % on some rows (the training profile is not deterministic), and a binary without
PGO moves ±5 % with any change to the VM's dispatch loop; compare with PGO builds, and trust only
differences above that band.

## v0.6.34 — 2026-09-27

Speed, fourth step: the virtual machine learns from what it runs. The same language — every
program gives the same result, the same errors and the same `steps()` count — only faster.
Nothing to change in your programs.

**Faster.** Measured on the interpreter against v0.6.33 (same machine, best of 9 alternating
runs, without counting PGO or the Windows allocator, which both still apply on top):

- A loop counting to 10 million at the top level of a program: **−61 %**; the same loop inside
  a task: **−73 %**. Recursive `fib`: **−41 %**.
- Arithmetic and comparisons on integers: **−50 % to −56 %**; on floats: **−68 % to −78 %**.
- `each`: **−41 % to −53 %**; reading a variable several scopes up: −60 %.
- Reading records: `r.price` **−61 %**, `r["price"]` **−71 %**, `xs[i]` −62 %.
- `set`, `let`, a text literal, a builtin call: −37 % to −54 %; task calls: −22 % to −27 %.

**How.** Each operator starts generic and, the first time it runs, rewrites itself into a
version for the types it sees (two integers, a float): if other types arrive later it goes back
to the generic one, and an integer that overflows still becomes a big integer (the technique of
CPython 3.11, *quickening*). An `each` whose loop variable nothing captures keeps it in a
register instead of creating an environment per iteration (what Lua, CPython and V8 do). The
most frequent instruction pairs, measured over real programs, run as one instruction (the start
of every statement; a comparison and the jump that uses it). Global variables go straight to
where they are, and a map remembers where it found a key the last time (it still compares the
key, so nothing changes about how values behave). `m["k"]` no longer asks for memory to build
the key.

**For contributors.** `vm.rs` gained the adaptive `Binary` with its specialized forms
(`IntArith`, `IntCmp`, `IntCmpJump`, `FloatArith`, `NumCmp`, `BinaryAny`), `each` turns in the
VM's locals window (`EachInitV`, `EachNextV`, …; the choice is a fixpoint in `compile_unit`),
`StepsCancel`, `LoadGlobal`/`SetGlobal` and key caches on `GetProp`/`GetIndex`.
`explain_after_run` (hidden) shows the code after it specialized. A hidden cargo feature,
`vm-profile`, counts what the VM runs (`cargo run --release -p synsema-core --features vm-profile
--example vmprof -- files…`). New oracle cases `vm_quicken`, `vm_each_window`, `vm_superinstr`,
`vm_key_cache` and ten error cases. Note for measuring on Windows: two byte-identical copies of a
binary can differ by up to 9 % because of address-space randomization; compare binaries linked
with `-Wl,--no-dynamicbase`.

## v0.6.33 — 2026-09-27

Speed, third step: a bytecode virtual machine. The same language — every program gives the same
result, the same errors and the same `steps()` count — only faster. Nothing to change in your
programs.

**Faster.** Measured on the interpreter against v0.6.32 (same machine, best of 9 alternating
runs, without counting PGO or the Windows allocator, which both still apply on top):

- Task calls: **−21 % to −25 %**; recursive `fib`: **−15 %**; a builtin call: −7 %.
- `each`: **−36 %**; reading a variable several scopes up: **−45 %** (16 levels, now independent
  of the depth).
- A text literal: **−31 %**, and it no longer asks for memory; `set`: −21 %; `let`, `+`, `==`:
  −12 % to −15 %; `<` and a `while` loop: −6 % to −11 %.
- Programs that build data: maps −8 %, text −8 %, closures −3 %; lists and rows of maps unchanged.

**How.** Task bodies and the top level of a program are compiled to a register bytecode and run
by a small virtual machine; calls between compiled tasks no longer go through the Rust stack, and
a task whose variables nothing else can see keeps them in registers instead of an environment.
The tree-walking interpreter is still there and still the reference: it runs every program with
information-flow labels on, and everything the machine does not compile is handed back to it.

**For contributors.** New `synsema-core/src/resolve.rs` (where each variable lives, what
escapes, what closures capture) and `synsema-core/src/vm.rs` (compiler and machine). The
differential oracle (`reference_oracle.rs`) now also checks every by-name lookup of the reference
run against the resolver (`oracle_run --resolver-check`, a test-only cargo feature), and runs the
compiled path against the reference over the whole corpus: same output, errors and `steps()`.
`steps()` is counted per basic block and corrected on the error path, so it stays exact.
`cargo test` gained `resolver.rs`, `vm.rs` and new oracle cases (`vm_*.syn`, `resolver_scopes.syn`);
the allocation table now expects zero for a text literal.

## v0.6.32 — 2026-09-26

Speed, second step. The same language — every program gives the same result — only faster: a
task call, an `each` iteration and a builtin call no longer ask for memory at all, and variables
are found faster. Nothing to change in your programs.

**Faster.** Measured on the interpreter against v0.6.31 (same machine, best of 9 alternating
runs, without counting PGO or the Windows allocator, which both still apply on top):

- `each`: **−60 %**; a task call with 4 arguments: **−52 %**, with 1: **−39 %**, without
  arguments: **−21 %**; recursive `fib(27)`: **−49 %**; a builtin call: **−20 %**.
- Reading a variable several scopes up: **−43 %** (16 levels); `let`: −14 %; a `while` loop,
  `<` and `set`: −11 %.
- Programs that build data: closures −22 %, rows of maps −19 %, text −13 %, lists −9 %,
  maps −6 %.
- A call (with any number of arguments), an `each` iteration and a builtin call went from 1–9
  heap allocations to **none**: the environment of a call or an iteration that nothing captured
  is reused by the next one, and variables live in a small inline table instead of a hash map.
  A closure keeps exactly what it captured, and a call never sees the previous call's variables.

**For contributors.** `Bindings` (the variables of a scope) is now two parallel arrays with a
fast index past 16 names; a binding never changes position (the format a future compiler will
index). `cargo test` gained `frame_reuse.rs`, which checks captures and isolation in both the
reference and the fast path, and the allocation counts of `alloc_counts.rs` now expect zero for
calls and `each`.

## v0.6.31 — 2026-09-25

Speed. The same language — every program gives the same result — only faster: the interpreter's hot
paths no longer allocate or compare text, the released binaries are built with profile-guided
optimization, and the Windows binary uses a faster memory allocator. Three small fixes came out of
the checks that prove nothing else changed.

**Faster.** Measured on the interpreter (release build, same machine, best of 9 alternating runs,
before → after, without counting PGO below):

- a `while` loop: **−52 %**; `<` and `==` between integers: **−61 % / −56 %**; `set`: **−53 %**;
  `let`: **−50 %**; a builtin call: **−48 %**; task calls: **−47 % to −64 %**; `each`: **−43 %**;
  recursive `fib(27)`: **−37 %**. A loop, a `set`, a `let` and an integer comparison no longer ask
  for memory at all (they asked 4 to 7 times per iteration).
- **`each i in range(…)` does not build the list**: `each i in range(0, 5000000)` peaks at 6 MB
  instead of 311 MB, and `each` over a list no longer copies it first (a list of a million: 67 →
  36 MB).
- **Parsing**: a 20,000-line program loads 32 % faster (the file name was copied for every token).
- **Profile-guided optimization** in the released binaries: an instrumented build runs a training
  corpus (`engine/pgo/`) and the published binary is compiled with that profile. On Linux, measured
  on the release path: a further **−24 % to −38 %** on every row. The release fails if the profile
  did not apply, instead of shipping a slower binary.
- **Windows**: the binary uses mimalloc as its allocator. The system allocator made everything that
  allocates (calls, `each`, maps, lists, text, closures) 1.3–1.5× slower than on Linux; now the gap
  is 1.03–1.09× (**−17 % to −28 %** on those programs on Windows). Linux, macOS and wasm keep their
  allocator.
- A debug build of the engine (the one tests use) no longer crashes with a stack overflow at about
  1,750 levels of recursion: it reaches the 3,000 limit and gives the catchable
  `maximum recursion depth exceeded`, like the release build always did.

**Fixes (behaves differently).**

- **`steps()` counts one step per evaluated node on every path.** Since v0.6.29, `set x to x + 1`
  counted one step too many and `set xs to append(xs, v)` (also `insert`, `merge`, `xs + […]` on
  the same variable) one or two too few, because an internal shortcut took them. The count is now
  the same as the reference path; a program that stored exact `steps()` values for those
  statements sees them move by one or two. (The Vela guest's fee never used `steps()`.)
- **`range(a, b, step)` near the integer limits ends**: `range(9223372036854775800,
  9223372036854775807, 5)` → two numbers, like Python. It used to wrap around to negative numbers in
  the release build and loop until memory ran out.
- **`merge()` errors say where**: `merge(m, 5)` → `app.syn:3:15: merge(): argument 2 is number, not
  a map`. The line was missing when the call was written as `let n be merge(m, 5)` and present when
  it was `set m to merge(m, 5)`.

**For contributors.** `cargo test` gained guards that keep this from regressing: a differential
oracle that runs every `.syn` in the repo with and without the engine's shortcuts and demands the
same result, output, errors and `steps()`; exact heap-allocation counts per construct; size caps on
the values every evaluation moves; and a test of recursion near the limit.

## v0.6.30 — 2026-09-25

Fixes from the v0.6.29 audit, plus three things data and scheduling code kept asking for: cron in
an IANA time zone, decimals written with an exponent, and Parquet files that pandas and polars read
with their types. Nothing that worked right stops working; what changes is silent wrong results that
are now errors, and error messages that now say what to write.

**New.**

- **`cron_every` takes an IANA zone**: `cron_every("0 9 * * *", report, {"tz": "America/Santiago"})`
  runs at 09:00 Santiago time all year. Clock changes follow the rule every Linux cron uses (Vixie
  cron / cronie): a fixed time that falls in the hour skipped in spring runs right after the jump
  instead of being lost; a fixed time in the hour repeated in autumn runs once, the first time; a job
  with `*` in the minute or hour field (`*/15 * * * *`, `0 * * * *`) follows real time, so skipped
  minutes do not exist and the repeated hour runs twice. Fixed offsets (`"-03:00"`) work as before;
  an unknown zone is an error at registration. `cron_list()` shows the zone name in `tz`.
- **A decimal can be written with an exponent**: `decimal("1.5e-3")` → `0.0015`, `decimal("1e5")` →
  `100000`, `2e3d` → `2000`. The value is exact (mantissa × 10^exponent), like Postgres `numeric`;
  the scale is the mantissa's minus the exponent (`decimal("1.50e1")` → `15.0`). A CSV column typed
  `decimal` reads the same way. A value of more than 4300 digits (`"1e999999999"`) is an error, so a
  short text cannot ask for unbounded memory.
- **`parquet_write` writes the Arrow schema** (`ARROW:schema`), as pyarrow, polars and arrow-rs do:
  pandas, pyarrow and polars read a `duration` column as a duration (`timedelta64`) and a `datetime`
  column with its IANA zone (`datetime64[us, Europe/Madrid]`), not as an integer and UTC. A
  fixed-offset zone (`+05:30`) goes as UTC in that schema, because polars cannot open a file with
  one; Synsema still reads the offset back.
- **`synsema test` takes several files and directories** (`synsema test a.syn b.syn tests/`), and
  expands a glob the shell passed as is (PowerShell and cmd do not expand `tests/*.test.syn`). It
  used to run only the last path, without saying so.

**Silent wrong results that are now errors (or right).**

- **`parse_datetime` with `%Z` no longer ignores the zone.** `parse_datetime("24/09/2026 10:00 IST",
  "%d/%m/%Y %H:%M %Z")` gave 10:00 UTC. An abbreviation does not identify a zone (IST is India,
  Ireland or Israel), so it is now an error. `UTC` and `GMT` are unambiguous and still work, in any
  case, as in Python (an HTTP date parses); with `%z` in the same format (`"+0530 (IST)"`) the offset
  decides and the abbreviation is just text. **What to write instead:** `%z` for an offset
  (`+05:30`), or drop the abbreviation from the text and pass the zone:
  `parse_datetime(text, format, "Asia/Kolkata")`.
- **`parse_datetime` with a date-only format is midnight**: `parse_datetime("03/01/2026", "%d/%m/%Y")`
  → `2026-01-03T00:00:00Z` (it failed with `input is not enough`), like Python's `strptime` and
  `parse_time`; with a zone, midnight in that zone.
- **`polyval` keeps `nothing` apart from NaN.** A missing coefficient is an error (there is no
  polynomial); a missing `x` in a list stays `nothing` in its place, like `cumsum`:
  `polyval([2.0, 1.0], [1, nothing, 3])` → `[3.0, nothing, 7.0]` (was `[3.0, nan, 7.0]`). The same
  error for a missing value in `lstsq`'s `b`. **What to write instead:** `drop_missing(xs)` first.
- **`length` of a 0-d array is an error** (it gave 0, so a scalar looked empty; numpy raises too).
  **What to write instead:** `size(a)`, which is 1.
- **`json_encode`, `jsonl_encode` and `json_for_script` reject a task or a generator** instead of
  writing its text (`json_encode(rng(1))` gave `"builtin:rng(1)"`, revealing the seed and not the
  state). The error names where it is: `json_encode: the value["f"] is a task, not data`.
  `canonical_json` now says "generator" for a generator. **What to write instead:** store what the
  task computes, or leave it out of the value.
- **`int(x, 2.0)` is the same mistake as `int(x, 2)`**: a number with an integral value from 2 to
  36 in second place is an error that points at `base =` or `fallback =` (it returned `2.0` for any
  text that did not parse). **What to write instead:** `int(x, base = 2)` or `int(x, fallback = 2.0)`.
- **`request.json` reads the body with the same parser as `json_decode`**: `{"v": -0}` gives `0` in
  both (it was `-0.0` in `request.json`), and a body that starts with a byte order mark is read
  instead of answered with 400.
- **Parquet: durations round-trip.** `parquet_write` writes a `duration` column as INT64 (as Arrow
  does) with its unit in the file metadata (`synsema.durations`), in microseconds, or nanoseconds
  when a value needs them; `parquet_read` reads it back as a duration, and also reads the Arrow
  `duration` type that pyarrow and polars write (it came back as an integer without a unit).
  `parquet_read(parquet_write(rows)) == rows` holds with durations, including a `TIME` column read
  from another tool.
- **Parquet: nanoseconds are never dropped.** A column is written in one unit; one that had a value
  with nanoseconds and another beyond the nanosecond range (a datetime outside 1677-2262, a duration
  beyond ±292 years) went in microseconds and lost the nanoseconds without a word. It is now an
  error naming the column, as in pyarrow. **What to write instead:** put the far values in another
  column, or store that column as text (`text(x)` keeps every digit).

**Faster.**

- **`index_of` no longer copies the list** before searching: an early hit is O(1), like `in` and
  `contains`.

**Warnings and messages.**

- The deprecated-name warning is printed for a module loaded with `use`, once, like for the main file.
- `solana_message(1, 2)` and `algorand_tx_encode({}, 1)` name the function that was called (they
  spoke about `solana_tx` and `algorand_tx`).
- A C-style `//` comment gets the hint "comments in Synsema start with `--`": at the start of a line,
  after code (`let x be 1 // a note of several words`, whose error was about whatever word came
  next), on an indented line of its own, and when the note has an apostrophe (`// don't`, an
  unterminated string); also in `let x be 1 // note` when `note` is not a variable. `//` is integer
  division, which does not change.
- `set xs[10] to 1` out of range says where and the length, like reading `xs[10]`.
- `bytes(33)` suggests `int_to_bytes(33, size)` and `bytes([33])`.
- `json_decode("Infinityx")` and `json_decode("NaNa")` are the generic invalid-JSON error with the
  position, not "NaN/Infinity is not JSON".
- `format_time(t, "%#z")` says that `%#z` is a parsing-only specifier and points at `%z` / `%:z`.
- `synsema check` warns about `\u` only where the escape is decoded (`"\uD800"` alone and
  `"\u{110000}"` stay literal text, as before).
- `synsema check` warns when a task writes into a parameter and neither gives it back, passes it on,
  nor reads what it wrote: with value semantics that write is lost. **What to write instead:** end
  the task with `give cfg` and call it as `set c to touch(c)`.
- Reading a name a module does not export suggests the form it has: `export enum Color`,
  `export task helper`.
- `synsema check` decides file scopes with the runtime's own matcher: `require file.read("./**")`
  covers `read_file("x.csv")`, as it does when the program runs.

## v0.6.29 — 2026-09-24

Everything that had to break before v1.0, broken once (after v1.0 nothing breaks), plus EVM
contract deployment and events, and the start of data analysis (tables, dates, seeded randomness,
Parquet, lineage). Old names keep working as deprecated aliases until v1.0:
`synsema check` warns about each one, and a program that uses them says so once on stderr.

**Breaking, on purpose.**

- **Lists and maps are values (copy-on-write).** `let ys be xs` and passing a list or map to a task
  give a logical copy: `set ys[0] to 9` changes only `ys`, and a task that `set`s inside a map it
  received no longer changes the caller's. **What to write instead:** `give` the map back (that is
  how a change leaves a task). Shared state stays explicit: blackboard, memory, bus, `state_*`.
  Modules are namespaces, not values: an exported variable is ONE variable, seen the same by the
  module's tasks and by `mod.STATE` (`set mod.STATE[k] to v` writes it, `set mod.X to v` rebinds it);
  `let snap be mod.STATE` is a snapshot — through every alias, a re-export (`export let L be mod`),
  a module kept in a map, `parallel_map` and `serve`. A module gains no names from outside and its
  tasks are not replaceable (`set mod.f to …` and `set mod["f"] to …` are errors). The common idioms
  stay O(1) per step: `set xs to append(xs, v)`, `xs + [...]`, `insert(xs, i, v)`, `merge(m, …)` and
  `set m[k] to v` write in place, also through a path (`set s.items to append(s.items, v)`).
- **A `set` target starts from a variable**: `set get(m, "a")["b"] to 1` is an error (with value
  semantics it either wrote a throwaway copy or leaked into shared data). **What to write instead:**
  the path from the variable, `set m["a"]["b"] to 1`.
- **Strict arity** for calls written in the program: a missing parameter without default or an
  extra argument is an error (`task 'f' takes 1 argument, got 3`, `append() takes at most 2
  arguments, got 3`). Before, extras were dropped silently (`append([1], 2, 3)` lost the 3,
  `trim(s, "x")` ignored the `"x"`) and missing ones arrived as `nothing`. Callbacks that a builtin
  or the host calls (`apply`, `where`, route handlers, cron) keep receiving what they get.
- **`-2 ** 2` is -4** (power binds tighter than unary minus, as in math and Python).
- **`|>` has the lowest precedence** and a call step receives the value as its first argument:
  `1 + 2 |> double` is `double(3)`, `xs |> sort_by(f)` is `sort_by(xs, f)`.
- **`number(text)` of an integer beyond ±2⁵³ is an error** naming `int` (it used to lose digits).
- **Integer vs float comparison is exact**: `2**53 + 1 == 9007199254740992.0` is `false`.
- **A non-integer index, position or step is an error** (`xs[1.7]`, `range(0, 2.5)`); `2.0` is fine.
- **Text + `nothing`/list/map/bytes is an error** (was `"xnothing"`); text + number/bool still joins.
  A template hole takes any value, like an f-string: `` `xs={xs} n={nothing}` `` → `xs=[1, 2] n=nothing`.
- **Inside lists and maps, text is shown quoted**: `print(["1", 1])` → `["1", 1]`.
- **`--` glued to a value and followed by a number or `(` is a lexer error** (`5--1` and `x--(y)` used
  to be a value plus a comment: a silent arithmetic result). Followed by anything else it is still a
  comment, as in v0.6.28: `print(1)--note`, `x--note`, `"a"--note`. Inside
  parentheses, `print(x --1)` is a lexer error that points at `x - -1` (as a comment it would swallow
  the `)`); it fires only when a value comes before on the same line, a digit or `(` comes after, the
  innermost bracket is `(` and its closing `)` is on that same line. Any other `--` is a comment, as
  always: `"a": 1,  --TODO` in a multiline map or list, or `4 --note` in a call that spans lines,
  keeps working.
- **`sort_by` orders totally or errors** (it silently left mixed or NaN lists as they came);
  `nothing` and NaN go last; `min`/`max` skip `nothing` and propagate NaN.
- **`fmt` errors on a `{name}` without a value** (it was left in the text). `{a.b}` reads the key
  `"a.b"` if the map has it, else the field `b` of the map `a`; `{ x }` with spaces, and `{obj.prop}`
  when the map has no `obj`, stay literal (CSS and JavaScript in a template are safe). Text between
  braces that is EXACTLY a key of the map is always replaced, whatever its shape
  (`fmt("[{0}] {a-b}", {"0": "z", "a-b": 1})` → `[z] 1`). Otherwise a hole is a name that starts with
  a letter or `_` (dots between names): regex quantifiers such as `{3}` and `{3,5}`, `{}` and `{a..b}`
  stay literal — `fmt("^[0-9]{3}-{n}$", {"n": 1})` → `^[0-9]{3}-1$`.
- **`solana_tx` and `algorand_tx` now BUILD** (they were `solana_message` / `algorand_tx_encode`);
  assembling the signed transaction is `solana_tx_raw` / `algorand_tx_raw`. The old two-argument
  call errors pointing there.
- **`json_decode("1e400")` is an error** (it gave infinity, which JSON cannot carry back); integers of
  more than 4300 digits are an error in `json_decode`/`jsonl_decode`/`int(text)`/`number(text)` (the
  Python limit: converting them is quadratic, so a hostile document could buy minutes of CPU).
- **`int("ff", 16)` is an error that says why** (any whole number 2..36 as the second argument of
  `int`, whatever the first argument is — the result never depends on the data): that argument is the
  fallback, not the base. **What to write instead:**
  `int("ff", base = 16)`, or name a numeric fallback: `int(text, fallback = 10)`.
- **Float `//` and `%` are CPython's**: `7 // 0.1` is 69.0 and `7 % 0.1` is 0.09999999999999962 (they
  were 70.0 and 0.0); arrays too, as numpy.
- **Number literals take `_` only between digits** (`1_000`, `0x_ff`): `1__0`, `1_`, `1_.5`, `1e3_`
  are lexer errors, as in Python (`1__0` was 10 and `1_` was 1).
- **`\uXXXX` and `\u{1F600}` in a string are escapes** (`"\u00e9"` is `"é"`; a surrogate pair
  `"\uD83D\uDE00"` is one character); before, the six characters stayed as written. `synsema check`
  flags every literal that uses one. **What to write instead:** `"\\u00e9"` for a literal backslash + u.
  Anything that is not a complete escape stays literal (`"C:\users"`, `"\u12"`), `\x` is NOT an escape
  (`"C:\build\x64"` and the regex `"a\x2eb"` are unchanged), and inside a backtick only the four-digit
  form is one — `` `x\u{a}y` `` still interpolates `a`.
- **`decimal` has arbitrary precision and a stable type** (the best of Java's `BigDecimal`,
  Postgres `numeric`, Python `decimal` and Julia's promotion rules):
  - `+`, `-`, `*`, `//`, `%`, `**` with an integer exponent and every comparison are EXACT at any size.
    `1d + 10**30` is the decimal 1000000000000000000000000000001, `1d < 10**30` is true, and
    `1.1d ** 30` has its 30 decimals. Before, a result past 28 digits turned into a float.
  - `/` and `std` round to 28 SIGNIFICANT digits, half to even (Python's default context), never cutting
    the integer part (like Postgres). `0.00000000000000000001d / 10000000000d` is 1e-30 exactly; it was
    `0`, because the old decimal only had 28 places after the point.
  - A decimal operation always gives a decimal; it never turns into a float or an integer depending on the
    value. Literals, `decimal(text)`, CSV `decimal` columns, Parquet decimal columns and Postgres
    `numeric` take any number of digits (up to 4300 in text). A Parquet decimal of more than 28 digits
    used to come back as text.
  - `floor`, `ceil`, `round` and `trunc` of a decimal give the exact integer. They returned the decimal
    unchanged.
- **A decimal compared with a float is an error wherever they really meet**, as `1d == 1.0` already
  was: inside lists and maps (`[1d] == [1.0]`), in `in`, `match` value patterns, `contains` and
  `index_of` (`contains([1.5d], 1.5)` was a silent `false`; a `match` fell to `otherwise`), and as a
  key of `group_by`, `unique`, `join`… (details under Added). Integers mix freely (`[1d] == [1]` is
  `true`). **What to write instead:** convert first, `decimal(x)` or `float(x)`.
- **`join(xs, sep)` with `nothing`, a list or a map inside is an error** (it wrote "a,nothing"), and
  text + a task is an error like text + a list.
- `while` has no iteration cap (was 1,000,000; the wasm build keeps it — its host has no `timeout`,
  threads or signal to stop a loop that never ends, and would hang); `print`, `log` and `show` under `synsema run` are
  written immediately, in order.

### Added

- **Numbers:** `int(x)` / `int(x, default)` / `int(text, base = b)` (exact; decimal, `0x…`, `0b…`,
  a sign before `0x`), the floor-division
  operator `//` (exact for integers of any size), `hex(x)` (quantity for integers, data for bytes),
  literals `0x1f18`, `0b101`, `1e-9`, `json_decode` keeps integers of any size exact,
  `bytes(s, "hex")` accepts `0x`, `is_integer`/`is_text`/`is_list`/`is_map`.
- **Syntax:** `in` / `not in`, chained comparisons (`1 < x <= 10`), negative indexes (`xs[-1]`),
  text indexing (`s[0]`), any word as a member after `.` (`ev.type`, `tx.to`), `each` over maps
  (keys), text (characters) and bytes, a trailing comma in calls, as in lists and maps.
- **Maps and order:** `insert(xs, i, v)`, `get(m, k, default)`, `remove`, `merge`, `items`, `sort(xs, desc = true)`,
  `sort_by(xs, key, desc = true)`, `index_of` on text, `min`/`max` on text.
- **Renamed** (old names are deprecated aliases): `replace_text`→`replace`,
  `find_all`→`regex_find_all`, `capture`→`regex_capture` (always a list or `nothing`),
  `replace_re`→`regex_replace`, `fold`→`fold_text`, `eye`→`identity`, `hmac_sha256`→`hmac` (bytes).
- **Blockchain, `<family>_<action>`:** `eth_*`/`tx_eip1559*` → `evm_*` (`evm_tx`, `evm_tx_raw`,
  `evm_send`, `evm_wait`, `evm_balance`, …), `solana_confirm`→`solana_wait`,
  `algo_address`→`algorand_address`. New: `evm_tx_create` (contract deployment), `evm_tx_raw` checks
  what is signed (it recomputes the digest from `fields`, every echoed field must match `fields`, a
  creation must carry `from`, the signer must be `from` and `contract_address` is re-derived — a map
  edited after `evm_tx` is refused), `evm_create_address`, `evm_create2_address`, `evm_signature`
  (v = 27/28 for wallets and `ecrecover`), `secp256k1_recover` accepts v = 27/28,
  `evm_block_number`, block parameters accept the node's `0x…` quantity (also in
  `evm_estimate_gas(url, tx, block?)` and `evm_fee_history(url, blocks?, percentiles?, newest?)`), `evm_logs`,
  `abi_event_topic`, `abi_decode_log`, `abi_encode(types, values)` without selector (constructor
  arguments), `evm_address` of 20 raw bytes.
- **Errors that speak Python:** `return x`, `x = 1`, `x += 1`, `if x:`, `len(xs)`, `None`,
  `xs.append(y)`, `d.get(k)`, `f"…"`, `lambda y: y`, `x is None`, `a if c else b`, `xs[1:]`,
  `type(x)`, `"%d" % x` and friends get the Synsema form in the message.
- **HTTP:** a URL with `user:pass@` sends `Authorization: Basic` (as curl and requests do); a URL with
  a query and no path, IPv6 hosts and fragments work; `Host` carries a non-default port. A URL
  without a host is an error that does not echo the URL, and `require net("https://u:p@api.x.com/v1")`
  is stored as `net("api.x.com")`: credentials never reach a message or the audit. An EXPLICIT port is
  part of the grant: `require net("http://localhost:8545")` is `net("localhost:8545")` and covers only
  that port (v0.6.28 did not take a URL as a grant at all); `net("localhost")` still covers any port,
  and `[::1]:8545` works.
- **Strings and numbers:** the `\u` escapes above; octal literals `0o17`; `number("1_000.5")`. A decimal
  with a float is an error also inside lists when a comparison meets them at the same position
  (`sort([[1.5d], [1.0]])`; `sort([[1d, 1.5], [2d, 2.5]])` sorts fine) and as a `join` key (they never
  match — it returned `[]`). The same error, `cannot mix decimal and float`, whenever a decimal and a
  float are really compared: in `x in list` (item by item: `1.5 in [1.5d]` is an error,
  `"a" in ["a", 1.5, 1d]` is `true`), and in `group_by`, `count_by`, `summarize`, `unique`, `mode`,
  `pivot` and `n_unique_of` when two keys land on the same number (`unique([1.5d, 1.5])` gave both;
  `unique(["a", 1.5, 1d])` is fine, 1.5 and 1 never meet). NaN does not count. `match` value patterns,
  `contains` and `index_of` follow the same rule (`contains([1.5d], 1.5)` was a silent `false`; a
  `match` fell to `otherwise`). Every equality stops at the first difference: `["a", 1d] == ["b", 1.0]`
  is `false`, and two maps with different keys are `false`. `==` on lists and maps
  compares item by item with the same rule — `[1d] == [1.0]` and `{"a": 1d} == {"a": 1.0}` are the
  error of `1d == 1.0` (they were `false` in silence), `[1d] == [1]` is `true`, and `in` compares
  the same way.
- **More Python/pandas reflexes:** `else`/`pass`/`break`/`continue` on their own line, `c ? a : b`,
  comprehensions, `round(x, 2)`, `x --1` inside parentheses, `dropna`/`fillna`/`groupby`/`value_counts`.
- An engine panic reports itself as an internal error with its message (it blamed a stack overflow).
- Clearer errors: `if (x > 0)` with an indented body says `if` is not a Synsema statement (use
  `when`) instead of `Unexpected token: INDENT` on the next line; an error inside a template hole
  points at the hole (it said 1:1); SQLite's own texts are rewritten — a statement that returns rows
  in `sql_exec`/`sql_batch`, and `the statement has 1 parameter(s) but 0 value(s) were passed`.
  `synsema check` no longer says a glob `require file.read("./*")` misses `read_file("./x.csv")`.
- **Fixed:** `btc_rpc` against a real Bitcoin Core failed with an empty `RPC error:` — JSON-RPC 1.0 sends
  `"error": null` in every good answer. On SQLite, `sql_exec` refuses a `RETURNING`
  statement before running it (SQLite had already written the row); the word inside a string or a
  comment does not count. Postgres and MySQL run it as before and return the count. `sql_batch` does
  the same check before running any row (it wrote the first one and then failed).
  `abi_decode_log` refuses two inputs that would get the same name (one value was lost), `evm_logs` a
  filter with more than 4 topics, `evm_create_address` a nonce of 2^64 − 1 or more (EIP-2681).
  `synsema code caps` reads `require net(<url>)` as its host (and its port, when the URL has one), like
  the runtime. `except`/`catch` after a `try` and `finally` name the Synsema form.

**Breaking, on purpose (data).**

- **`std` and `var` are sample statistics** (`ddof = 1`, like pandas, polars, R and Excel `STDEV.S`):
  `std([1,2,3,4])` is 1.29, not 1.118. **What to write instead:** `std(xs, ddof = 0)` for the population
  figure. `synsema check` flags every `std`/`var` until v1.0.
- **`group_by(rows, key)` returns `[{key, items}]`** in first-appearance order, with the key's own type
  (`1` and `1.0` are one group). It returned a map keyed by text. **What to write instead:**
  `each g in group_by(rows, "region")` → `g.key`, `g.items`; for per-group figures, `summarize`.
- **`dot` is the inner product of two vectors only**; for matrices use `matmul(a, b)`.
- **Reductions skip `nothing` and propagate NaN** (`mean([1, nothing, 3])` is 2.0; `median` no longer
  errors on NaN, it returns NaN).
- **An empty CSV field is `nothing`** (was `""`); a quoted `""` is empty text, and `csv_encode` writes
  them apart, so a round trip is exact. `synsema check` warns about `x == ""` in a program that reads CSV.
  A blank line is always skipped when reading, also in a one-column CSV (like Python `csv` and pandas):
  `csv_parse("x\n1\n\n2\n")` has 2 rows. So a row whose only field is `nothing` is written `""`, as
  Python's writer does — the one case where the round trip does not tell `nothing` from `""`: in a
  one-column CSV a missing value comes back as empty text (or `nothing` if the column has a type), and
  `csv_encode` warns once on stderr. For an exact round trip with any number of columns,
  `csv_encode(rows, {"missing": "NA"})` writes each `nothing` as `NA` without quotes (pandas'
  `na_rep`) and quotes a text that equals the mark; read it back with `{"missing": ["NA"]}`. An empty
  mark is an error (an empty field already reads as `nothing`, and in one column it would be a blank
  line that reading skips).
  A quote left open in a CSV whose lines end in `\r` (old Mac) is an error with the right line, like
  `\n` and `\r\n` (it was read to the end of the text in silence).
- **A column name that no row has is an error** in `group_by`, `summarize` aggregates (`sum_of("vv")`),
  `join` and `pivot` (a misspelling summed to 0); an aggregate named like a key column, or two pivot
  values that would become the same column, are errors instead of overwriting.
- **`polyfit` errors when the data does not determine the fit** (fewer distinct x than degree + 1);
  numpy only warns.
- **`round_to` rounds a float's real binary value, like Python** (`round_to(2.675, 2)` is 2.67) and keeps
  decimals decimal.
- `format_time`, `parse_time` and `date_parts` no longer require `time` (they don't read the clock).
- **Fixed:** `format_time` with an unknown specifier (`%Q`), or with one the value does not have (`%H`
  of a `date`), crashed the engine and `try` could not catch it. Now it is an error that names it:
  `format_time: "%Q" is not a strftime specifier (…)`.

### Added (data)

- **Tables** (lists of maps): `summarize(rows, by, aggs)` with `sum_of`, `mean_of`, `min_of`, `max_of`,
  `median_of`, `quantile_of`, `first_of`, `n_unique_of`, `count()`; `count_by`; `join(left, right, on,
  how?)` (inner/left/right/outer/semi/anti, by hash, every output row with every column);
  `pivot(rows, index, columns, values, agg?)`; `is_missing`, `fill_missing`, `drop_missing`,
  `fill_nan`; `mode`; `count(xs)` (present values) and `count_missing(xs)`. A column is checked
  against the whole table (ragged rows are fine; a name no row has is an error); `join` refuses an
  output name that already exists (not in `semi`/`anti`, which add no right columns). Keys follow `==`: maps with
  the same entries in another order, the same instant in another zone, `1` and `1.0` are one group;
  the text `"1"` is another; NaN is one group. `unique`, `mode` and `n_unique_of` are linear.
- **Reductions:** named `axis =` and `ddof =`, `quantile(values, q)`, decimals kept, `min`/`max` on
  dates. **Arrays:** elementwise math, `**`/`//`/`%`, `length`, negative index, `slice`, `apply`,
  `where` as a mask, `concat`, `stack`, `argmin`, `argmax` (a list skips `nothing`), `cumsum`, `diff`.
  **Statistics:** `corr`, `cov`, `lstsq` (numpy's: SVD, minimum norm, works rank-deficient),
  `polyfit`, `polyval`. `median`, `var`, `std`, `quantile` and `percentile` of decimals (with integers of
  any size) are computed exactly, like Python's `statistics`, and are always decimals — exact when the
  result terminates, else 28 significant digits (`std` of decimals that differ by 1e-15 is
  `0.000000000000001527525231651946668862682398`, never `0`).
- **Seeded randomness, pure — the same numbers as numpy:** `rng(s)` is `numpy.random.default_rng(s)`
  bit for bit (SeedSequence + PCG64): `g()`/`random(g)`, `random_int(g, lo, hi)` (=
  `integers(lo, hi + 1)`), `random_normal(g, mean =, std =)` (numpy's ziggurat), `shuffle`
  (`permutation`), `choice`, `sample` (`choice(…, replace=False)`) and `rng_spawn(g, n)` (`spawn`) —
  verified value by value against numpy 2.2. A generator is a process, like numpy's: `let h be g` is
  the same stream; `rng_spawn` gives independent ones, and they travel to `parallel_map` workers,
  which hand back how far they advanced (as `apply` would: using `g` or the children again continues
  the sequence). Passing the SAME generator to two items (at any depth), or using a top-level
  generator — by name, inside a global map or list — inside a worker or a `serve` request, is an
  error (numpy silently repeats the sequence).
  Allowed under `--deterministic`.
- **Dates as types:** `date`, `datetime` (an IANA zone, DST-correct, or a fixed offset) and `duration`,
  with arithmetic,
  comparison, `add_days`, `add_months`, `truncate`, `date_range` (by `"second"`, `"minute"`, `"hour"`
  — elapsed time — or by a calendar unit or a duration), `to_timezone`, `timestamp`,
  `in_units`, `parse_date`, `parse_datetime`; JSON and CSV write them as ISO 8601. Calendar steps keep
  the local time across a DST change, a day without midnight starts when it starts (01:00), a day
  that never existed is skipped by `date_range` instead of repeating the next one (Pacific/Apia,
  30/12/2011), and
  truncating or adding days/months inside the repeated hour keeps which of the two it was
  (`add_days(t, 0)` is `t`); a day whose midnight repeats is one day. **An offset is kept**, as in
  Python, java.time, Temporal, Arrow and pandas: `datetime("2026-09-24T02:00:00+05:30")` prints as
  such, `date_parts` gives hour 2 and zone `"+05:30"`, and calendar operations use that local time
  (equality and order are by instant); `+0530` reads too, and a zone can be a fixed offset anywhere
  (`to_timezone(t, "-03:00")`, `parse_datetime` with `%z`). RFC 9557 as in Temporal:
  `…T10:00:00[Asia/Kolkata]` is 10:00 local time there (a DST gap → error), and an offset that does
  not match its bracketed zone → error.
- **Formats:** `csv_parse(text, {"types": {...}})` (int/float/decimal/text/bool/date/datetime per
  column) and `{"missing": ["NA", "NULL"]}` (those texts, unquoted, are `nothing` — polars'
  `null_values`; a quoted `"NA"` stays text); a `float` column refuses `1e400` (it was infinity) and
  reads `nan`/`inf` written as such; an integer of more than 4300 digits is an error, as in `int()`;
  the delimiter cannot be the quote or a line end. `csv_encode(rows, {"escape_formulas": true})`
  prefixes `'` to a text that starts with `=`, `+`, `-`, `@`, tab or CR, so Excel and Sheets show it
  instead of running it (OWASP "CSV injection"; off by default because it changes the data).
  `jsonl_encode`/`jsonl_decode`, `parquet_read`/`parquet_write` (read and written by polars in
  tests; zstd/snappy/gzip/lz4; a datetime column keeps its zone, also the zone polars and pyarrow
  write in the Arrow schema (`ARROW:schema`), a fixed offset such as `+05:30` included; nanoseconds
  are read and written; a file with two columns of the same name is an error, and so is writing an
  integer beyond 2^53 in a column that mixes integers and floats (it would be rounded to a DOUBLE); a
  `TIME` column (time of day) reads as a `duration` since midnight, in ms, µs or ns (polars writes ns;
  it came back as a bare integer);
  a file that would expand past its caps — a page over 256 MiB, max(1 GiB, 64 × the file), 50 million
  cells — is refused before allocating, `{"max_cells": n, "max_bytes": n}` raises them; not in the
  wasm build). `json_decode` skips a BOM and reads the `NaN`/`Infinity` that `json_encode` writes only
  when asked — `json_decode(text, allow_nan = true)` (also `jsonl_decode`); by default they are an
  error, because a NaN passes every `amount <= 0` check;
  raw RPC answers (`evm_rpc`, `solana_rpc`, `btc_rpc`, algod) keep integers beyond 64 bits exact.
- **Lineage:** the engine records every input the program reads — files, directory listings, `grep`,
  Parquet, stdin and the terminal, HTTP, SQL/Mongo/Redis reads, `recall`, chain nodes (EVM, Solana,
  Algorand, Bitcoin), sockets and processes, and every model answer (`reason`/`decide`/`analyze`/
  `generate`) and what `run`/`run_program` return — with the sha256 of what it received and its
  `encoding` — `"text"` (utf-8), `"bytes"`, `"jcs"` (`canonical_json(x)`), `"json"` (`json_encode(x)`,
  for integers beyond 2^53 or NaN) or `"display"` (the printed form, for what neither can carry) — so
  anyone recomputes it; `lineage()` lists it and `receipt()` publishes it as `inputs`, so a signed receipt
  proves which inputs, which program and which output. A host is published without credentials,
  path or query; a read that never arrived is not an input.
  - **The receipt never carries data.** An input's `what` is only a path the program passed as text,
    a host, a salted commitment or a size: `parquet_read(bytes)` records `bytes <n>` (not the file's
    first bytes), `grep` the target and never the pattern, and a host comes only from the CONNECTION —
    the URL of `http_*`/`fetch` or the node of a chain reader — with a network scheme (`http`, `https`,
    `ws`, `wss`): a `://` inside a SQL query, a redis or Mongo key, or a `recall` category such as
    `"session://TOKEN"` is data, not a host, and only its salted commitment is published.
  - **Queries and prompts are salted commitments**, like SD-JWT disclosures. This covers a SQL query, a
    Mongo filter, `run` arguments, an RPC call and a model prompt.
  - The receipt publishes `query sha256-salted:<hex>` = `sha256(salt ‖ canonical_json([args…]))`, with a
    fresh 128-bit salt per entry. Nobody can recover the query by hashing guesses (a plain sha256 of
    `run("id", "-u")` can be recovered that way).
  - The salt stays in the local `lineage()` (`salt`, `committed_encoding`) and never in the receipt.
    With it, the owner can later reveal one query and anyone can check it:
    `hex(sha256(bytes(salt, "hex") + bytes(canonical_json(args), "utf8")))`.
  - Redis counters (`redis_incr`, `redis_incrby`, `redis_decr`, `redis_hincrby`) are inputs too.
- **`synsema check`** also warns about `each r in rows` + `set r[…]` (it changes the loop's copy):
  it warns when the write is lost, even if the loop reads other fields to compute it
  (`set r["total"] to r["p"] * 2`, `when r.p > 1`), and stays quiet when `r` leaves the loop whole
  (passed, appended, printed) or a field the loop wrote is read afterwards.


## v0.6.28 — 2026-09-22

Identity and trust between agents: the token is the ceiling, passkeys, `did:key`, signed
documents, receipts and the Agent Card. One breaking change, on purpose, below.

**Breaking, on purpose.** Under `serve`, when the `auth with` task returns the map of
`captoken_verify`, the token's `caps` are now the request's **delegated ceiling**: a capability the
program declares but the token does not carry is **denied at use**, `llm` and `judge` included, and
the client receives `403 {"error": "insufficient permissions", "status": 403}` — a fixed body that
never names the capability. Before, the `caps` were advisory (`captoken_allows` only) and only the
`spend` caveat was enforced; a handler that ignored the token's `caps` kept working. It keeps
working only if the token carries what the handler uses. **What to write instead:** mint the token
with the capabilities the holder needs (list `llm`/`judge` if it must reason); or, if you never
wanted the ceiling, return the identity as text from `auth with` rather than the token map.

**Breaking, on purpose (tokens).** `captoken_mint`/`captoken_attenuate` refuse the process-local
capabilities `stdout`, `stdin`, `time`, `random` (`… is process-local: a token cannot delegate it`),
and `captoken_allows` errors when asked about them. A token carries transferable authority, not
another process's clock; the host ceiling governs those. To run a holder without clock or entropy,
use the new caveat `deterministic: true`.

### Added

- **The delegated ceiling, in three places.** A verified captoken is the ceiling of a `serve`
  request (above), of a child program (`run_program(src, {"ceiling": verified})`, which also takes a
  plain `{capability: scopes}` map) and of a block: **`sandbox under <caps>`**, a least-privilege block
  that runs its body under `caps ∩ the current ceiling` — a literal map or the map of
  `captoken_verify` — with `require` inside still a no-op. Nested blocks stack; every level must cover
  the use. Process-local capabilities are never delegable; the host ceiling always wins.
- **Two caveats.** `deterministic: true` (the holder runs without `time` and `random`, like
  `--deterministic`; once set, no attenuation turns it off) and `llm_tokens: N` (a delegated LLM
  budget, metered on the token's `id` beside `SYNSEMA_LLM_BUDGET_PER_IDENTITY`; can only decrease).
  `captoken_verify` reports both in `caveats`.
- **The subject travels with the ceiling.** An agent spawned from a handler, a `parallel_map` worker
  and a `run_program` child run on behalf of the same identity, under the same delegated ceiling,
  spend limits and LLM budget (the child gets them through an internal variable set after the
  program's `env`: a program cannot choose its child's identity); the `errors with` page runs under
  the request's subject too; a cron tick runs as `cron:<job>`; `synsema run` runs as the operator
  (`SYNSEMA_IDENTITY`, optional, from the environ or `.env`, in `.env.example`).
- **A verified token's ceiling never opens.** Process-local names in a token's `caps` are ignored
  (a token minted by an earlier engine keeps being a ceiling); an unknown name closes it (empty
  ceiling, one stderr warning). The `sign`, `spend`, `wallet`, `secret`/`env`, `reveal` and
  `render` gates keep the delegated cause: denied by the caller's token → the fixed 403, never a
  500 that says `add require …` about a program that already declares it.
- **Denials say they are permissions.** `Capability not granted: X` now ends with `— this is a
  permission, not a bug: add `require X` to the program's preamble (or to the importing file, when
  this code runs in a module)`; a denial by a token says `denied by the delegated ceiling of token
  <id>` (the caller must present a token that carries it), a `sandbox under` one says so too. The
  audit gains the reasons `above delegated ceiling (token <id>)` and `above sandbox ceiling (sandbox
  under)`, with `source: token`/`sandbox` on rejected grants.
- **`synsema check` warns about undeclared capabilities**, including what an imported module's tasks
  need and the importing file does not declare, with the exact `require` to add (reusing `synsema
  code caps`). Warning, not error.
- **Handler mode (wasm)** applies the same delegated ceiling and 403, so the native ↔ wasm audit
  parity holds.
- **Passkeys (WebAuthn), pure.** `webauthn_register(credential, opts)` verifies the registration
  ceremony and returns the credential's public key as a JWK (`id`, `public_key`, `alg`,
  `sign_count`, `fmt`, `aaguid`, flags, `transports`); `webauthn_verify(assertion, credential,
  opts)` takes the **stored credential map** (what register returned, plus the `sign_count` and
  `user_handle` you keep) and verifies an authentication (challenge, origin — one or a list —,
  `rp_id`, flags, signature over `authenticatorData ‖ sha256(clientDataJSON)`, the counter, and
  that the assertion's credential id IS the stored one — `rawId`/`userHandle` are not signed, so the
  returned `id`/`user_handle` are the stored ones, never what the assertion declares) and returns
  `{id, user_handle, alg, sign_count, …}` or `nothing` on any failure. ES256, RS256 and EdDSA; the
  registered key fixes the algorithm. Attestation is reported (`fmt`) and not verified, on
  purpose; the builtins keep no state.
- **`canonical_json` (RFC 8785 / JCS)**: deterministic bytes for hashing and signing; refuses what
  JCS cannot carry exactly (integers beyond 2^53, decimals over 15 significant digits, bytes,
  secrets) instead of approximating.
- **`did:key`**: `did_key_encode(public_key, alg?)` (ed25519, p256, x25519, secp256k1),
  `did_key_decode`, `did_key_document` (DID Document with Multikey verification methods and, for
  ed25519, the derived X25519 `keyAgreement`).
- **Signed documents (W3C Data Integrity)**: `document_sign(doc, key, opts?)` adds a
  `DataIntegrityProof` — `eddsa-jcs-2022` with an ed25519 secret (gate `sign("NAME")`, audited) or
  PKCS#8 PEM, `ecdsa-jcs-2019` with a P-256 scalar or PEM (`verificationMethod` defaults to the
  signing key's `did:key`); `document_verify(doc, public_key, opts?)`
  takes bytes, a `did:key`, a public-key PEM or a JWK and returns the proof's metadata or
  `nothing`.
- **Receipts**: `receipt(opts?)` — the receipt of the running unit of work as a Verifiable
  Credential **derived by the engine**: identity, captoken ids in force, the capability audit (the
  snapshot at issue time), this identity's spend totals per unit, `declassify` log, steps,
  `program_sha`, engine version and `declared_result_sha256` (of the value the program passes as
  `result`). `issuer` is always the `did:key` of the signing key and `validFrom`/`created` are the
  engine's clock (omitted without `time`): neither is an option, so a receipt cannot be antedated
  or issued in another's name. Opts: `sign`, `verification_method`, `cryptosuite`, `challenge`,
  `domain`, `result`. `receipt_verify(receipt, public_key, opts?)` also requires the issuer and the
  verification method to be the verifying key's did.
- **EdDSA JWTs**: `jwt_sign` gains `opts.alg = "EdDSA"` (Ed25519 PKCS#8 PEM or the 32-byte seed;
  with a `secret` it goes through `require sign("NAME")` + audit, like `ed25519_sign`);
  `jwt_verify`'s key map gains `{"did": "did:key:z…"}` (ed25519 → EdDSA, P-256 → ES256, resolved
  offline; a `kid` in the token must be `did:key:z…#z…`); `oidc_verify` accepts OKP/Ed25519 JWKs.
- **The Agent Card, derived and signed.** Every `serve` publishes
  `/.well-known/agent-card.json` (alias `/.well-known/agent.json`): the **A2A 1.0** card shape
  (`message AgentCard` of `a2a.proto` in proto-JSON: `securitySchemes` as `httpAuthSecurityScheme`
  / `apiKeySecurityScheme`, `securityRequirements`, no `url`) — skills from the route table,
  security schemes when auth is wired, and inside `capabilities.extensions` the Synsema extension
  with the server's `did:key`, base URL, OpenAPI, auth discovery, attestation (under `--attested`)
  and engine — with `supportedInterfaces: []` because a Synsema server does not speak the A2A
  transport and the card never claims it. Signed as a JWS (A2A §8.4, payload = JCS of the card, `kid` = the did's
  verification method) with **`SYNSEMA_IDENTITY_KEY`** (new knob: the server's ed25519 seed, 64
  hex, in `.env.example`) or, under `serve --attested`, with the attested P-256 key. Without a key
  the card is served unsigned and without `did`. Both paths are reserved (`synsema check` warns
  on a parametric route that would swallow them); `/llms.txt` lists the card.
- **ERC-8004 as an example module** (`examples/erc8004/`): the registration file (pointing at the
  Agent Card and the did), `document_hash`, and the calldata of the Identity, Reputation and
  Validation registries via `abi_encode` — a client of the registry, not a primitive of the engine.

## v0.6.27 — 2026-09-21

No breaking changes to programs: a program that loads on v0.6.26 loads unchanged, and the new
inference engine is opt-in. **One answer does change, on purpose:** a GGUF of the llama family
(llama 1/2, Mistral, Gemma) was being tokenised wrong and now is not, so with those weights the
local provider generates different — correct — text than it did before. See *Fixed*.

### Added

- **`synsema-infer`: local inference is now a crate of our own.** The GGUF loading, the tokenizer,
  the instance pool, the KV cache, generation and sampling moved out of `llm_local.rs` into
  `engine/crates/synsema-infer`, behind a facade with three doors — `generate` (the `local` LLM
  provider), `embed` and `decide` (the local judge). candle is one backend behind our own trait,
  not the shape of the code. Nothing in the language changed; the reason is in
  `specs/synsema-infer.md`.

- **`SYNSEMA_LLM_MODEL` takes a name, not only a path.** Three forms, and **none of them downloads
  anything**: a path to a `.gguf`, a `model:tag` already in the Ollama cache, or an `org/repo`
  already in the Hugging Face cache. A developer who already has Ollama runs their first `.syn`
  with a local model without fetching a byte. Ollama's store is content-addressed, so the sha256
  of the weights comes for free and is reported as provenance.

- **A backend written by us: `SYNSEMA_INFER_BACKEND=rust`.** No candle in the tree for that path.
  Two things it buys today: it runs **gemma3**, which candle does not ship quantized, and it picks
  its SIMD (AVX, AVX2+FMA, AVX-512, NEON) **at run time**, so the official binary uses the
  instructions of the machine it lands on — the `-C target-cpu=native` rebuild that the docs used
  to ask for is no longer the only way to get it. The default stays candle while both exist:
  switching engines changes the generated text, so it is part of what you declare to reproduce an
  output, next to the binary and the weights.

- **Architectures are declared in a file, not compiled in: `SYNSEMA_INFER_ARCHDEF`.** An
  architecture is a list of named steps over the tensors of a GGUF (`.archdef`) — the four we ship
  (llama, qwen2, qwen3, gemma3) are embedded in the binary, and a directory of your own adds new
  ones, or replaces ours, **without recompiling anything**. The format has no conditionals, no
  loops and no way to read a file, open a socket or call anything, so using someone else's
  definition does not execute their code: the worst it can do is not load, or give wrong numbers
  with your own weights. A file that fails to parse leaves **that** architecture unavailable with
  the error of the file — it never silently falls back to ours. `synsema llm status` says which
  definition is running and with what sha.

- **`judge` runs locally: `SYNSEMA_JUDGE_PROVIDER=laya`.** The third backend of the judge slot,
  next to `typesafe` and `mock`: a Laya (ModernBERT) checkpoint on disk answers `whether`, `choose`
  and `rate` **with no network, no secret and no cost per token**, so the offline degradation to
  confidence 0 stops being the common case. The same `judge` block runs unchanged; point
  `SYNSEMA_JUDGE_MODEL` at the checkpoint directory (or an `org/repo` already in the Hugging Face
  cache). The official binaries ship with it compiled in.

- **`synsema llm status` says what is actually on this machine.** The models already downloaded
  (name, origin and sha when the store gives it for free), the architectures this binary knows with
  their origin and sha, and the definitions from your directory that failed to load with their
  error. `--json` carries the same under an `inference` key, with the **full** sha — provenance is
  only useful if it can be compared, and comparing prose is not comparing.

- **`synsema judge status` shows only what applies to the backend.** `typesafe` gets key, model,
  base URL and timeout; `laya` gets the checkpoint; `mock` gets none of it. It used to print
  `TYPESAFE_API_KEY ✗ FALTA` and a base URL nobody was going to call, which is noise that makes
  people doubt a diagnosis that is right.

### Fixed

- **The SentencePiece tokenizer was wrong for the whole llama family.** GGUF files whose
  `tokenizer.ggml.model` is `llama` (llama 1 and 2, Mistral, Gemma) store **ranks**, not
  log-probabilities, and we were segmenting them with a Viterbi pass that maximises the sum of the
  scores. `The capital of France is` entered the model as eleven fragments instead of five words,
  and nothing failed — the model just answered badly. It is now the reference algorithm (merge the
  neighbouring pair with the best score, as llama.cpp does), written by us, with literal
  recognition of special tokens, byte fallback and `add_space_prefix` read from the metadata. The
  BPE family (qwen, llama 3) was never affected.

- **gemma3's MLP activation was `silu` and it is `gelu_pytorch_tanh`.** Copied from candle's
  `quantized_gemma3`, which hardcodes `silu` while its own non-quantized `gemma3` reads the config.
  With the tokenizer fixed, both produce readable text — the difference shows in the numbers (top
  logit 7.91 vs 27.02) and in the exact answer. The engine now generates, token for token, what
  Ollama generates for the same prompt.

- **Gemma had no chat template.** `<start_of_turn>` was not recognised, so a gemma GGUF fell back
  to plain mode and behaved like a base model.

- **`synsema llm status` listed the wrong architectures with candle active.** It printed the four
  `.archdef` definitions — gemma3 among them, and any file of yours — no matter which backend was
  selected, while candle runs neither. The runtime was always right; the report was the one
  dressing it up. It now lists the architectures of the backend that will actually run.

- **`SYNSEMA_INFER_BACKEND` and `SYNSEMA_INFER_ARCHDEF` are read from the `.env`.** They were
  resolved straight from the process environment while `synsema init` documents them in the LLM
  section of `.env.example`, which is the part that *is* auto-loaded. Setting them there did
  nothing, silently. They now follow the same `environ > .env > default` precedence as every other
  knob, and `synsema init` writes both.

## v0.6.26 — 2026-09-20

No breaking changes to programs. `synsema check` is stricter on `judge` blocks: see below.

### Added

- **`synsema check` fails on a `judge` block the API would reject.** With literal criteria: fewer than
  2 options or levels (the API accepts one and answers with confidence 1.0 — an empty answer dressed
  as certainty), more than 255 options or 10 levels, duplicate option or level ids; also an empty
  literal instruction and a literal `state` that is a number, a bool or `nothing`. These were a 400
  in production or a fake certainty; they are a check error now. Dynamic criteria keep the run-time
  check before the call.
- **`synsema check` warns**, never fails, on a `whether` phrased in the negative (P(not A) is not
  1 − P(A): measured 0.37 + 0.78), on an instruction that asks for arithmetic or counting over the
  state (the model recognises the shape of an answer, it does not calculate), on an empty literal
  state, and on the same `judge <variable>` appearing in more than one block (one call would do).
- **Backticked paths are verified against the state before the call.** `` `ticket.messages[0].text` ``
  is the vendor's idiom and it points at the exact element; a path the state does not have gets a
  warning with the fix — including the common trap of `judge ticket` with `` `ticket.x` `` in the
  question, where the model sees the value and not the variable name.
- **`synsema judge status [--json]`**: the resolved configuration of the judge slot with the source
  of each value — provider, key presence (never the value), model, base URL, timeout, budget, whether
  `decide` is served by the judge — and, when offline, one line that names what is missing. Exit 0
  live, 1 offline. Same `--env-file` / `--no-env-file` as the rest.
- **`SYNSEMA_JUDGE_DECIDE=1`: `decide` served by the judge.** Every `decide between […] given X`
  becomes one calibrated `choose`: one of your options byte-for-byte, no normalisation, no retry,
  cheaper and faster than a chat model, with no change to the program. Opt-in and off by default
  because it changes which model answers; it needs the `judge` capability (under `serve` a `decide`
  without `require judge` fails naming the knob); when the judge is unavailable the `decide` falls
  back to the LLM path. Verified live. Written by `synsema init` into `.env.example`.

## v0.6.25 — 2026-09-20

No breaking changes. Programs that load on v0.6.24 load unchanged.

### Added

- **`judge` — calibrated judgments as values.** A new expression asks a *System One* model (the first
  backend is TypeSafe's Jev) typed questions about one `state` and gets probabilities back, not text:
  `whether "…"` (the probability a statement is true), `choose "…" between {…} [or nothing]` (an
  option, its distribution and a confidence), `rate "…" across […]` (a position on ordered levels,
  the winning level, the distribution and a confidence). One block is one call; the block is the
  only form on purpose. The result is a flat map id → answer; every answer carries `kind` and
  `available`. `or nothing` adds an escape option so a state that fits no option yields `choice` =
  `nothing` instead of a confident wrong pick. Options and levels take a list or a map (id →
  description) under one rule. The instruction may be a map (read as structure).

- **`require judge`, a capability of its own.** Not granted by `llm` and not granting it: classifying
  and generating are different rights. Auto-granted in plain `run`/`conform`, required under `serve`
  and in secure mode, emptied in `sandbox`, denied under `--deterministic`, offline in a wasm guest.
  Under `--labels` the block is a declared public sink.

- **Honest degradation.** Without a provider, over `SYNSEMA_JUDGE_BUDGET`, or after a network
  failure, every answer is `available: false` with `confidence: 0` and its main value `nothing` —
  a confidence gate then routes to the human path by itself, and a direct comparison fails loud
  instead of branching in silence. An invented probability is never returned.

- **The parallel slot.** `TYPESAFE_API_KEY`, `SYNSEMA_JUDGE_PROVIDER` (`typesafe` | `mock`),
  `SYNSEMA_JUDGE_MODEL`, `SYNSEMA_JUDGE_BASE_URL`, `SYNSEMA_JUDGE_TIMEOUT`, `SYNSEMA_JUDGE_BUDGET`,
  all written by `synsema init` into `.env.example`. The key never enters the program; the host is
  fixed by the runtime. 429/529 are retried with backoff honouring `retry-after`; a 400/422 is a
  runtime error carrying the vendor's message. Builtins `judge_available()`, `judge_usage()`,
  `judge_model()`.

- **Checks before the call**: verbs and prepositions, `or nothing` only after `choose`, duplicate
  ids and an empty block at load time; 2–255 options, 2–10 levels, duplicate option or level ids,
  empty instruction and the type of the state at run time, before any token is spent.

### Not in this release

`synsema judge status`, static checking of option counts by `check`, `whether` with explicit yes/no
criteria, the non-calibrated `llm` fallback, the Cloudflare Workers AI wire variant, and serving
`decide` with the judge. The skill page `.synsema-skill/judge.md` lists what was measured live.

## v0.6.24 — 2026-09-20

### Breaking

- **A protected builtin cannot be bound to something callable.** The five builtins that decide a
  program's information-flow labels — `private`, `declassify`, `label_of`, `is_private` and
  `print` — can no longer be bound to a task, a lambda, or anything else callable, and a call to
  one of those names must resolve to the builtin itself. A program that redefined `declassify`
  could otherwise un-label its own sources in silence and still look clean in the audit listing
  that `synsema code check` produces.

  They remain **soft keywords**: binding one to a plain value is still legal, so `let private be 5`
  and `print(private)` keep working. What is refused is `task print(x) …`, `let declassify be
  (v, r) => v`, and `set label_of to …` with a callable on the right.

  The rule is active **with or without `--labels`**, because the same file can be loaded by a host
  that turns labels on — the guest adapters do exactly that.

- **`when <condition> then <statement>` is a load error.** The inline `when … then …` is an
  *expression*: in statement position its value is discarded, so a guard written after `then` —
  `raise`, `give`, `set` — never took effect and the program carried on with no warning. That
  turned security checks into silent no-ops. It is an error rather than a warning because there is
  no legitimate case: in statement position the value is never used.

  Write the block form:

  ```synsema
  when balance < amount
      raise "insufficient funds"
  ```

  The inline form still belongs anywhere a value is consumed:
  `let fee be when premium then 0 otherwise 25`.

- **Under `--labels`, `print`, `show` and `log` are refused inside a private branch.** Writing to
  stdout is an effect on something outside the program, so it follows the rule every other
  effectful builtin already follows: called under control flow that depended on private data, it
  is a `label_violation` *before* anything is written.

  Redacting the value was only half the job — the *number of lines* is not redactable, so one
  `print` per loop iteration over private data spells that data out by line count to whoever reads
  the output. Under a guest running inside an enclave, that reader is the operator, outside it.

  ```
  label_violation: print called under private control flow (pc = [app]); stdout is public and the
  NUMBER of lines is not redacted, so one line per iteration spells the private data out. Move it
  out of the private branch, or declassify(<the condition>, "<why it may be published>")
  ```

  Printing a private **value** from public control flow is unchanged and still redacts
  (`private(app)`). With labels off — the default for `synsema run` — nothing changes at all.

- **Anything that reads the clock needs `time`, and now says so.** Ten builtins read it: the
  **verifiers** `jwt_verify`, `totp_verify`, `captoken_verify`, `captoken_attenuate`,
  `http_signature_verify` and `oidc_verify`, the **emitters** `jwt_sign` (`iat`/`exp`),
  `captoken_mint` (`now`) and `http_signature` (`created`), and `totp`. When the `time` capability is not granted they used to fail with a diagnosis rather than
  an action. They now all say the same thing, and the action comes first:

  ```
  jwt_verify: this needs the clock. Add `require time` to the program, or pass opts.now
  explicitly (a unix timestamp in seconds) to verify against a clock you choose.
  ```

  What actually changed for a running program: nothing, unless it runs **under a ceiling without
  `time`** (`--deterministic`, or `--cap-set` without it) and verifies tokens without passing the
  clock. Plain `synsema run` and `--sandbox` grant `time`, so they are unaffected. The reason for
  the requirement is that an enclave has no trustworthy clock, and reading the host's silently
  turns the verdict into a host oracle.

  `attestation_verify` is deliberately *not* in that list: there `opts.now` is required always.

- **`steps()` carries what the run touched, and the host stops publishing it.** Under `--labels`
  the step counter comes out labelled with the union of everything private the run has touched,
  and `run --format json` / `run --attest` report `"steps": null` for such a run. The counter is
  one step per AST node — linear in what the program walked — so after a loop whose condition
  depended on a secret it *is* the secret with arithmetic on top: `(steps() - base - 24) / 4`
  reconstructed a private scalar exactly, with no `declassify` and no violation, and the attested
  document published it unasked. Before the first private value it is a plain public number, as
  before. To publish it afterwards: `declassify(steps(), "<why>")`.

- **A `stop` may not leave the task it is written in, under private control flow.** A `stop` with
  no enclosing loop in its own task breaks the *caller's* loop. When the branch that fires it is
  in the caller and the jump is indirect (`when secret == i` → `bail()`, with `task bail() /
  stop`), whether a call breaks a loop is an interprocedural question the engine cannot answer
  before the loop runs — and by the time the `stop` fires, the earlier iterations have already
  written public state in the clear. It is now refused:

  ```
  label_violation: 'stop' left the task 'bail' under private control flow (pc = [app]); a 'stop'
  that breaks the CALLER's loop cannot be checked until the loop has already run, so it is
  refused. Write the 'stop' in the loop it belongs to (give a value and decide there), or
  declassify(<the condition>, "<why it may be published>")
  ```

  With public control flow the same program is unchanged. Writing the `stop` inside its own loop —
  the ordinary form — was never affected.

- **A label violation stops the whole `synsema test --labels` run.** It used to become a `✗` on
  that block and the suite carried on. That is catching the enforcement verdict: with eight blocks
  each probing one bit, the column of ✓/✗ spells the byte. The run now ends with a single outcome
  naming the violation. An ordinary failure — a failed assertion, an error — is still a per-block
  verdict, as always.

- **`require <cap> "<scope>"` without parentheses now honours the scope.** The unparenthesised
  form parsed and then **threw the scope away**, so `require secret "API_KEY"` granted the
  capability *unscoped* — wider than what the program said, which is the worst kind of no-op. It
  now means the same as `require secret("API_KEY")`.

  What breaks: a program that declared one destination and used another. `require secret "A"` then
  `secret("B")`, or `require file "data/in.txt"` then `read_file("data/out.txt")`, used to run and
  now fail with the capability error naming the scope. That is the declaration finally being
  enforced, but it *is* a behaviour change, and it applies to **every** capability with a
  destination, not just `net`. If you meant the wide form, write it: `require secret`.

- **A statement may not carry leftover tokens.** The parser used to discard whatever followed a
  complete statement, in silence. `assert_eq 1, 2` (no parentheses) parsed as the bare identifier
  `assert_eq` and the rest vanished — a test that asserted nothing and always passed. Anything
  after the end of a statement is now a load error naming the two fixes (write the parentheses, or
  put the statements on separate lines).

- **`private(v, "p")` over a container COPIES it.** Marking a public list or map private gives a
  private copy, so a pre-existing public alias keeps seeing the public original and no longer
  observes writes made through the private handle. Sharing the `Rc` would have left a public alias
  into private data, which is the leak the labels exist to stop. The guest apps declassify
  explicitly where they used to rely on the alias.

- **The guest build has one more step.** Between `cargo build` and everything else, run
  `packages/guests/vela/tools/wasi-stub` over the module: it rewrites the built `.wasm` so it declares only the WASI
  imports Vela v0.3.0 admits. A module built without it is rejected by the Executor.

- **An error caused by private data is not catchable, and the output of a stopped run is
  withheld.** `try/recover` already refused to catch an error *born under a private branch*. It
  now also refuses one *caused by private data* — `xs[private_index]`, `1 / (secret - i)` — because
  whether the operation failed is exactly the bit the rule exists to hide. Until now the
  catchability test looked only at the control context while the message redaction looked at the
  context *union what the node touched*, and through that asymmetry a loop could leave a private
  scalar whole in a public counter and still exit 0. The same union now decides both.

  Two consequences. A label violation ends a `synsema test --labels` run even when it arrives as an
  ordinary error (eight blocks were eight bits). And the buffered output of a run the flow checker
  stopped is replaced by one fixed line: the *number* of lines printed before the stop depends on
  the private data. Effects the prefix already performed on sinks the engine does not own — a
  `write_file`, an HTTP call — did happen; that residue is documented, not fixed. (What it *does*
  own it now undoes: see the `state_*` rollback below.)

- **`steps()` is per request under `serve`.** The server reuses the interpreter between requests
  and the counter used to carry over, so a request could read the previous one's private work with
  no label on it. It now starts at zero for each request, which is also what "the cost of this
  request" should have meant.

- **The redaction text no longer names the value's own principals.** A redacted value printed as
  `private(<the principals of that value>)`, and that list varies with *which* value was selected,
  so the mechanism that exists to hide the data published it:

  ```synsema
  let xs be [private(10, "p0"), private(20, "p1")]
  print(xs[private(n, "app")])      -- used to answer private(app,p0) or private(app,p1)
  ```

  A table of 256 entries spelled a byte out in one line of output, with the run succeeding and
  `synsema code check` green. In a multi-tenant deployment the principal *is* the tenant, so
  printing a redacted value told the operator whose data it was. What comes out now is the set of
  principals the **program declares** — collected from the source before anything runs, so it is
  constant. A program with one principal (the guest, and any enclave) is unchanged:
  `private(app)`. A program with several loses the precision, which is exactly where the channel
  was. The same applies to the violation message, to the `declassify` trace and to the `from`
  field the wasm host reports.

- **An error the flow checker raised carries no location toward the host.** The text was already
  redacted; the line was not, so if a secret chooses which of N sites fails, `file:line:column` is
  log₂(N) bits — and under `serve` the caller makes one request per query. The HTTP response, the
  guest's report and the test runner's outcome now carry the message alone, and the runner no
  longer names the block it stopped at (the block name is written by whoever wrote the program).
  The local CLI still prints the location: there the host is whoever wrote the `private(…)`.

- **What a stopped request wrote to the shared `state_*` store is rolled back.** The prefix of a
  loop could `state_incr` with public control flow — legal at that moment — and then the request
  died on the secret's iteration, leaving the counter for another route to read as a public
  number. Every write a request makes is journalled while labels are on and undone if the flow
  checker stopped it. A request that ends any other way keeps its writes, as always.

- **`json_decode(text, default)` and `number(value, default)` — total variants.** Since an error
  caused by private data cannot be caught, a program had no way left to validate untrusted input:
  neither `try`/`recover` nor declaring the destination private. That is precisely an enclave's
  job, so parsing external input now has a form that returns a fallback instead of raising:

  ```synsema
  let d be json_decode(payload, nothing)
  when d == nothing
      set status to private("malformed payload", "app")
  ```

  With no error there is no bit. Without the second argument both still raise, and the message
  names the fallback.

- **A builtin's result now carries what its callback touched.** The label of a builtin's result
  was computed from its **arguments** only, so a callable that read a private value by *capture*
  was invisible — the predicate runs in Rust, so the language's private-context machinery never
  entered. The same count written by hand failed closed and the idiomatic one published the
  secret:

  ```synsema
  let n be 0                                 let n be count_where(range(0, 256),
  each v in range(0, 256)                        (v) => v < SECRET)
      when v < SECRET                        -- used to give 165, label_of(n) = []
          set n to n + 1
  -- label_violation
  ```

  That is not a side channel: it is **explicit flow** coming out unlabelled, in the builtins on
  the first page of the manual — `count_where`, `where`, `find_first`, `index_of`, `every`,
  `some`, `sort_by`, `group_by`. The fix is the mechanism the interpreter already uses to scope
  what a node "saw", applied to the boundary with Rust: the call is scoped, and whatever the
  builtin unwrapped joins the result's label. It covers those eight, and any builtin a host
  registers later. A result that touched nothing private stays public, as before.

- **Total variants for the rest of the untrusted input.** `aes_gcm_decrypt(key, nonce, ct, aad,
  default)` — the canonical operation of an enclave: a tampered tag is "reject this request", not
  "the process dies". Also `decimal`, `float`, `toml_parse`, `abi_decode`, `bech32_decode` and
  `rlp_decode`, all with the same shape: one extra argument, which is returned instead of raising.
  The fallback **never swallows a label error** — that would be a `try`/`recover` in disguise.

  Two details of the language, not of these builtins: the fallback is **evaluated eagerly**, so an
  effect inside it fires on the happy path too; and the result's label does not reveal whether the
  operation failed (valid and invalid input give the same thing at the sink).

### Added

- **Information-flow labels** (`--labels`, and always on under `serve --attested`). `private(v,
  "principal")` marks a value as belonging to a principal; every operation, field read, index and
  builtin propagates the union; branching on a private condition labels what the branch assigns
  and returns; a private value printed from public control flow shows as `private(app)`. Public
  sinks — stdout, the HTTP response, streams, files, network, memory, processes — refuse a
  labelled value, and refuse the call itself under a private branch, unless the value
  goes out through `declassify(value, "reason")`, which is recorded for review and listed by
  `synsema code check --json`. `declassify(v, "reason", ["bank"])` narrows to a subset instead of
  publishing outright.

- **`attest` capability** and **`serve --attested`**. `attest(opts)` asks the platform for an
  attestation document binding `report_data` to the code that is running (AWS Nitro, TDX/SEV-SNP
  through configfs-tsm, dstack, plus a `mock` driver that is never auto-detected). Deny-by-default
  like every other capability, absent from `--sandbox` and from the deterministic ceiling.
  `serve --attested` generates a P-256 identity before the program's first statement, binds it and
  a hash of the program and its configuration into the document, serves TLS with that key and
  publishes `GET /.well-known/attestation`. `synsema run --attest` is the job form: it runs under
  `--deterministic` and closes with one JSON line tying program, input and output together.

- **`attestation_verify(document, opts)`** — the client side: COSE signature, certificate chain to
  the platform's pinned root, measurement expectations and an explicit `now`. `nitro` and `mock`
  verify today; other formats answer with an honest error rather than a guess.

- **`groth16_verify(vk, proof, public_inputs)`** — Groth16 over BN254, taking snarkjs JSON as it
  comes. Pure, no capability, no network: an enclave can verify a proof carried in its own payload
  instead of trusting an oracle.

- **Deterministic noise** for published aggregates (`laplace_noise`, `gaussian_noise`): same seed,
  same noise, so repeating a query does not average the noise away.

- **`invariant`** conditions evaluated per state transition, with the guest adapters running them
  on every entry point.

- **Vela guest: `state_pad` and the `_vela.n` counter.** Under the output policy `reject:
  "private"` the state that goes on-chain is now padded to a bucket (256 bytes by default,
  `state_pad: N` to tune it, `state_pad: 0` to turn it off with a warning) and carries a counter
  that goes up on every transition. Without them, a rejected request returned the previous state
  byte for byte while an accepted one had grown, so its **size** — and the fact that the state root
  had not moved — was one bit per request.

## v0.6.23 and earlier

Not covered here — this file starts with the release that follows it (`v0.6.23` is the last tag as
of this writing). For older versions see the release notes attached to each tag.
