"""Measure library workloads in fresh processes. See LIBRARIES.md."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import shutil
from statistics import median
import subprocess
import tempfile
from time import perf_counter

import psutil
from bpe_compare import python_bpe

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
BASE = "2803378d069229bc137394513e0027ed94f0a7c3"
PREFIX = "SYNSEMA_PERF "


def digest(data):
    return hashlib.sha256(data).hexdigest()


def corpus(path, chars):
    raw = path.read_bytes() if path else subprocess.check_output(
        ["git", "show", f"{BASE}:CHANGELOG.md"], cwd=HERE)
    return raw.decode("utf-8").replace("\r\n", "\n")[:chars]


def measure(binary, source, jitless, labels=False):
    args = [str(binary), "run", *(["--jitless"] if jitless else []), *(["--labels"] if labels else []), source.name]
    peak = private = None
    # Files avoid pipe deadlock while polling the child and exclude JSON parsing.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = perf_counter()
        cache = source.parent / "module-cache"
        env = dict(os.environ, SYNSEMA_MODULE_CACHE=str(cache)) if cache.is_dir() else None
        with subprocess.Popen(args, cwd=source.parent, stdout=out, stderr=err, env=env) as child:
            try:
                process = psutil.Process(child.pid)
                while child.poll() is None:
                    try:
                        mem = process.memory_info()
                        peak = max(peak or 0, getattr(mem, "peak_wset", mem.rss))
                        if hasattr(mem, "private"):
                            private = max(private or 0, mem.private)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        break
                    try:
                        child.wait(timeout=0.005)
                    except subprocess.TimeoutExpired:
                        pass
                child.wait()
            except psutil.NoSuchProcess:
                child.wait()
            except BaseException:
                if child.poll() is None:
                    child.kill()
                raise
        elapsed = perf_counter() - start
        out.seek(0)
        err.seek(0)
        stderr = err.read().decode("utf-8", errors="replace")
        if child.returncode:
            raise RuntimeError(f"{source.name} exit {child.returncode}: {stderr[-600:]}")
        diag = next((json.loads(line[len(PREFIX):]) for line in stderr.splitlines()
                     if line.startswith(PREFIX)), None)
        result = json.load(out)
    return result, dict(process_s=elapsed, peak_rss_bytes=peak,
                        sampled_private_bytes=private, diagnostics=diag)


def timed_library(source):
    """Instrument only a temporary copy. Fail loudly if the fixture changes."""
    prefix, source = source.split("export task entrenar(", 1)
    source, suffix = source.split("export task ", 1)
    edits = [
        ("    let veces be {}", "    let startTime be now()"),
        ("    while nuevo < tam_vocab", """    let prepTime be now() - startTime
    let countTime be 0.0
    let selectTime be 0.0
    let fuseTime be 0.0"""),
        ("        let cuentas be {}", "        let countStart be now()"),
        ("        let mejor be nothing", """        let selectStart be now()
        set countTime to countTime + (selectStart - countStart)"""),
        ("        when mejor == nothing", """        let fuseStart be now()
        set selectTime to selectTime + (fuseStart - selectStart)"""),
        ("        set nuevo to nuevo + 1", "        set fuseTime to fuseTime + (now() - fuseStart)"),
    ]
    for anchor, before in edits:
        if source.count(anchor) != 1:
            raise ValueError(f"unexpected tokenizer fixture near {anchor}")
        source = source.replace(anchor, before + "\n" + anchor)
    marker = '    give {"tipo": "bpe", "version": VERSION, "fusiones": fusiones}'
    if source.count(marker) != 1:
        raise ValueError("missing BPE return")
    source = source.replace(marker, marker[:-1] + ', "phases": {"prep": prepTime, "count": countTime, "select": selectTime, "fuse": fuseTime}}')
    return prefix + "export task entrenar(" + source + "export task " + suffix


def prepare(folder, text, vocab, phases=False):
    library = FIXTURES / "bpe/tokenizador.syn"
    if phases:
        (folder / "tokenizador.syn").write_text(timed_library(library.read_text(encoding="utf-8")), encoding="utf-8")
    else:
        shutil.copyfile(library, folder / "tokenizador.syn")
    extra = ', "phases_s": m.phases' if phases else ''
    source = folder / "bpe.syn"
    source.write_text(
        'use "./tokenizador.syn" as tok\n'
        f'let input be {json.dumps(text, ensure_ascii=False)}\n'
        'let start be now()\n'
        f'let m be tok.entrenar(input, {vocab})\n'
        'let elapsed be now() - start\n'
        'print(json_encode({"merges": m.fusiones, "train_s": elapsed' + extra + '}))\n',
        encoding="utf-8")
    return source


def package_bpe(source):
    """Build a pinned, offline one-file package using modtable::tree_hash."""
    folder = source.parent
    data = (folder / "tokenizador.syn").read_bytes()
    identity = dict(id="https://example.invalid/tokenizer", version="0.1.0")
    index = dict(**identity, main="m.syn", files=[dict(path="m.syn", sha256=digest(data))])
    files = {"m.syn": data, "synsema.json": json.dumps(index).encode()}
    tree = "".join(sorted(f"{digest(content)}  {name}\n" for name, content in files.items()))
    key = "tree-sha256:" + digest(tree.encode())
    directory = folder / "module-cache" / key.replace(":", "-")
    directory.mkdir(parents=True)
    for name, content in files.items():
        (directory / name).write_bytes(content)
    module = dict(**identity, url=identity["id"] + "/0.1.0/synsema.json", hash=key, requires=[])
    (folder / "synsema.json").write_text(json.dumps({"modules": {"tok": module}}), encoding="utf-8")
    program = source.read_text(encoding="utf-8").replace('"./tokenizador.syn"', '"tok"', 1)
    source.write_text(program, encoding="utf-8")


def inline_softmax(body):
    """Keep one timer around exp(logits - mx) in both compared binaries."""
    changes = [
        ("    let cen be logits - mx\n    let s2 be now()\n    let ex be exp(cen)",
         "    let ex be exp(logits - mx)"),
        ("    set t_centrar to t_centrar + (s2 - s1)\n    set t_exp to t_exp + (s3 - s2)",
         "    set t_exp to t_exp + (s3 - s1)"),
        ('set phases["centrar"] to t_centrar * 1000 / reps\nset phases["exp"] to t_exp * 1000 / reps',
         'set phases["center_exp"] to t_exp * 1000 / reps'),
    ]
    for old, new in changes:
        if body.count(old) != 1:
            raise ValueError(f"unexpected training fixture near {old}")
        body = body.replace(old, new)
    return body


def training_source(folder, training_corpus, inline=False):
    template = FIXTURES / "training.syn"
    if training_corpus is None and not inline:
        return template
    folder.mkdir()
    body = template.read_text(encoding="utf-8")
    if inline:
        body = inline_softmax(body)
    probe = folder / "training.syn"
    if training_corpus is None:
        probe.write_text(body, encoding="utf-8")
        return probe
    shutil.copyfile(FIXTURES / "bpe/tokenizador.syn", folder / "tokenizador.syn")
    shutil.copyfile(training_corpus, folder / "corpus.txt")
    prefix = '''intent: "Measure f32 bigram training after BPE"
require file.read("./corpus.txt")
use "./tokenizador.syn" as tok
let texto be read_file("./corpus.txt")
let m be tok.entrenar(texto, 512)
let ids be tok.codificar(m, texto)
let V be tok.tam_vocab(m)
'''
    probe.write_text(prefix + body[body.index("let D be 16"):], encoding="utf-8")
    return probe


def node_bpe(text, vocab, expected):
    data = json.dumps(dict(text=text, vocab=vocab)).encode()
    result = json.loads(subprocess.check_output(["node", HERE / "bpe_node.mjs"], input=data))
    validate("bpe", result, expected)
    return result


def checked_training(source, folder):
    # Hash all entries of each matrix in a separate, deliberately untimed run.
    program = source.read_text(encoding="utf-8")
    program = program.replace("let paso be 0", "let fingerprints be []\nlet paso be 0")
    lines = ["    when paso == 0 or paso == 99 or paso == 199"]
    for matrix in ("logits", "P", "dlogits", "dW", "dX", "dE", "W", "E"):
        lines.append(f'        set fingerprints to append(fingerprints, text(sha256(json_encode(to_list({matrix})))))')
    program = program.replace("    set paso to paso + 1", "\n".join(lines) + "\n    set paso to paso + 1")
    path = folder / "checked.syn"
    path.write_text(program.split("let total be now()")[0] + "print(json_encode(fingerprints))\n", encoding="utf-8")
    return path


def validate(case, result, expected):
    if case == "bpe":
        merges = result.pop("merges")
        if merges != expected:
            raise ValueError("BPE merge mismatch")
        result["merge_count"] = len(merges)
    else:
        weights = result["weights"]
        if len(weights) != 2 or not all(math.isfinite(w) for w in weights):
            raise ValueError("nonfinite or missing weights")
        if expected is not None and weights != expected:
            raise ValueError("training checksum mismatch")
        if result["steps"] != 200 or result["step_ms"] <= 0:
            raise ValueError("invalid training sample")


def summarize(rows):
    summary = {}
    for key in sorted({r["group"] for r in rows}):
        group = [r for r in rows if r["group"] == key]
        stats = {}
        for field in ("train_s", "step_ms", "process_s", "peak_rss_bytes", "sampled_private_bytes"):
            values = [r[field] for r in group if r.get(field) is not None]
            if values:
                mid = median(values)
                stats[field] = dict(median=mid, mad=median(abs(x - mid) for x in values), n=len(values))
        summary[key] = stats
    return summary


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", required=True, type=Path)
    ap.add_argument("--bpe-phases", action="store_true", help="instrument a temporary copy of BPE")
    ap.add_argument("--package", action="store_true", help="import BPE through the offline package cache")
    ap.add_argument("--node", action="store_true", help="also validate and measure Node BPE")
    ap.add_argument("--labels", action="store_true", help="enable information-flow labels")
    ap.add_argument("--check-matrices", action="store_true", help="extra untimed differential training run")
    ap.add_argument("--inline-softmax", action="store_true", help="time exp(logits - mx) as one expression")
    ap.add_argument("--candidate", type=Path)
    ap.add_argument("--corpus", type=Path)
    ap.add_argument("--training-corpus", type=Path, help="tokenize this file instead of generating ids")
    ap.add_argument("--chars", type=int, default=100_000)
    ap.add_argument("--vocab", type=int, default=512)
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--case", choices=["training", "bpe", "all"], default="all")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    if min(args.repeat, args.chars) < 1 or args.vocab <= 256:
        ap.error("require repeat and chars > 0, vocab > 256")
    binaries = {"base": args.bin.resolve()}
    if args.candidate:
        binaries["candidate"] = args.candidate.resolve()
    info = {}
    for label, path in binaries.items():
        info[label] = dict(sha256=digest(path.read_bytes()), version=subprocess.check_output(
            [str(path), "--version"], stderr=subprocess.DEVNULL, text=True).strip())
    rows = []
    weights = expected = None
    text = corpus(args.corpus, args.chars) if args.case != "training" else ""
    meta = dict(platform=platform.platform(), cpu=platform.processor(), python=platform.python_version(),
                threads=os.cpu_count(), binaries=info, chars=len(text), input_sha256=digest(text.encode()),
                vocab=args.vocab, bpe_phases=args.bpe_phases, repeat=args.repeat, seed=11,
                fixtures={name: digest((FIXTURES / name).read_bytes())
                          for name in ("training.syn", "bpe/tokenizador.syn")})
    meta["labels"] = args.labels
    meta["package"] = args.package
    if args.node:
        meta["node"] = subprocess.check_output(["node", "-v"], text=True).strip()
    if args.training_corpus:
        meta["training_corpus_sha256"] = digest(args.training_corpus.read_bytes())
    with tempfile.TemporaryDirectory() as tmp:
        cases = {}
        if args.case != "training":
            cases["bpe"] = prepare(Path(tmp), text, args.vocab, args.bpe_phases)
            if args.package:
                package_bpe(cases["bpe"])
        if args.case != "bpe":
            cases["training"] = training_source(Path(tmp) / "training", args.training_corpus, args.inline_softmax)
            meta["inline_softmax"] = args.inline_softmax
            meta["training_source_sha256"] = digest(cases["training"].read_bytes())
        configurations = [(label, mode) for label in binaries for mode in ("jit", "vm")]
        if args.check_matrices and "training" in cases:
            probe = checked_training(cases["training"], cases["training"].parent if args.training_corpus else Path(tmp))
            for label, mode in configurations:
                hashes, _ = measure(binaries[label], probe, mode == "vm", args.labels)
                if len(hashes) != 24 or hashes != meta.setdefault("matrix_hashes", hashes):
                    raise ValueError(f"training matrix mismatch: {label}/{mode}")
        for run in range(args.repeat):
            for case, source in cases.items():
                if case == "bpe":
                    expected, phases = python_bpe(text, args.vocab)
                    rows.append(dict(group="bpe/python", run=run, train_s=sum(phases.values()), phases_s=phases))
                    if args.node:
                        rows.append(dict(group="bpe/node", run=run, **node_bpe(text, args.vocab, expected)))
                for label, mode in configurations[::(-1 if run % 2 else 1)]:
                    result, metrics = measure(binaries[label], source, mode == "vm", args.labels)
                    validate(case, result, expected if case == "bpe" else weights)
                    if case == "training":
                        weights = result["weights"]
                    rows.append(dict(group=f"{case}/{label}/{mode}", run=run, **metrics, **result))
    report = dict(metadata=meta, rows=rows, summary=summarize(rows))
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    for group, stats in report["summary"].items():
        field = "step_ms" if "step_ms" in stats else "train_s"
        print(f"{group} {field}={stats[field]['median']:.6g} n={stats[field]['n']}")


if __name__ == "__main__":
    main()
