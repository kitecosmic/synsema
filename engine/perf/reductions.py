"""Differential f32 reductions and a focused per-row workload."""
import argparse
import json
from pathlib import Path
import random
from statistics import median
import subprocess
import tempfile

from libraries import digest, measure


def cases():
    rng = random.Random(671)
    values = ["-0.0", "0.0", "16777216", "1", "-16777216", "1e-38", "-1e-38", "3e38", "-3e38"]
    yield "array([16777216, 1, -16777216])", 1
    yield "array([nan, 1, 2])", 1
    yield "array([1, nan, 2])", 1
    yield "array([1, 2, nan])", 1
    yield "array([inf, -inf, 0])", 1
    yield "array([-0.0, 0.0])", 1
    yield "array([0.0, -0.0])", 1
    for dims in ([1], [17], [3, 4], [2, 3, 4], [7, 31], [2, 512]):
        count = 1
        for n in dims:
            count *= n
        data = ", ".join(rng.choice(values) for _ in range(count))
        yield f"reshape(array([{data}]), {dims})", len(dims)
    yield "transpose(array([[1, 2, 3], [4, 5, 6]]))", 2


def differential(base, candidate, directory):
    statements = []
    for i, (expr, ndim) in enumerate(cases()):
        statements.append(f'let a{i} be astype({expr}, "f32")')
        for op in ("sum", "max"):
            statements.append(f"print({op}(a{i}))")
            for k in range(-ndim, ndim):
                call = f"{op}(a{i}, axis = {k})"
                if ndim > 1:
                    statements.append(f"print(dtype({call}))")
                    call = f"to_list({call})"
                statements.append(f"print({call})")
    for dims in ("[0]", "[0, 3]", "[2, 0]"):
        statements.append(f'print(sum(zeros({dims}, dtype = "f32")))')
        statements.append(f'print(sum(zeros({dims}, dtype = "f32"), 0))')
    path = directory / "oracle.syn"

    def run(binary, mode):
        proc = subprocess.run([binary, "run", *mode, path.name], cwd=directory, capture_output=True)
        return proc.returncode, proc.stdout, proc.stderr

    path.write_text("\n".join(statements) + "\n", encoding="utf-8")
    code, oracle, err = run(base, ["--jitless"])
    if code or len(oracle.splitlines()) != sum(s.startswith("print") for s in statements):
        raise RuntimeError(err[-500:])
    modes = ([], ["--jitless"], ["--labels"])
    for mode in modes:
        rc, actual, err = run(candidate, mode)
        if rc or actual != oracle:
            raise ValueError(f"differential mismatch for {mode}: {err[-300:]}")
    errors = [
        ('max(zeros([0], dtype = "f32"))', "empty array"),
        ('sum(zeros([2,3], dtype = "f32"), -3)', "out of range"),
        ('max(zeros([2,3], dtype = "f32"), 2)', "out of range"),
        ('max(zeros([0], dtype = "f32"), 5)', "empty array"),
    ]
    for expression, needle in errors:
        path.write_text(f"print({expression})\n", encoding="utf-8")
        for binary in (base, candidate):
            rc, out, err = run(binary, [])
            if not rc or needle.encode() not in out + err:
                raise ValueError(f"unexpected error for {expression}: {err[-300:]}")
    return dict(outputs=len(oracle.splitlines()), sha256=digest(oracle), errors=len(errors), modes=modes)


def workload(directory):
    source = directory / "reduce.syn"
    source.write_text("""let g be rng(11)
let a be random_normal(g, [256, 512], mean = 0, std = 1, dtype = "f32")
let n be 400
let s be sum(a, 1)
let m be max(a, 1)
let start be now()
each i in range(0, n)
    set s to sum(a, 1)
let mid be now()
each j in range(0, n)
    set m to max(a, 1)
let stopTime be now()
print(json_encode({"sum_ms": (mid-start)*1000/n, "max_ms": (stopTime-mid)*1000/n, "values": [to_list(s), to_list(m)]}))
""", encoding="utf-8")
    return source


def main():
    ap = argparse.ArgumentParser()
    for key in ("base", "candidate", "diagnostic", "output"):
        ap.add_argument("--" + key, type=Path, required=True)
    ap.add_argument("--repeat", type=int, default=5)
    args = ap.parse_args()
    if args.repeat < 1:
        ap.error("positive repeat required")
    base, candidate, diag = (p.resolve() for p in (args.base, args.candidate, args.diagnostic))
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        checks = differential(base, candidate, folder)
        print("differential OK", checks["outputs"], flush=True)
        source = workload(folder)
        expected = None
        rows = []
        builds = [("base", base), ("candidate", candidate)]
        for i in range(args.repeat):
            for label, binary in builds[::(-1 if i % 2 else 1)]:
                result, metrics = measure(binary, source, False)
                values = result.pop("values")
                if expected is None:
                    expected = values
                if values != expected:
                    raise ValueError("different row results")
                rows.append(dict(run=i, build=label, **metrics, **result))
        result, metrics = measure(diag, source, False)
        if result["values"] != expected or any(metrics["diagnostics"]["copies"].values()):
            raise ValueError("unexpected materialization or changed result")
        report = dict(checks=checks, rows=rows, diagnostic=metrics["diagnostics"],
                      builds={key: digest(path.read_bytes()) for key, path in builds})
        args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        for label, _ in builds:
            print(label, {k: median(r[k] for r in rows if r["build"] == label) for k in ("sum_ms", "max_ms")})


if __name__ == "__main__":
    main()
