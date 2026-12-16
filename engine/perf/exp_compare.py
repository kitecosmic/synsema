"""Compare exp by size and dtype. Require identical results before reporting time."""
import argparse
import json
from pathlib import Path
from statistics import median

from libraries import FIXTURES, digest, measure


def validate(rows):
    expected = [(n, dtype) for n in (4, 63, 64, 67, 512, 4096, 131072) for dtype in ("f32", "f64")]
    if [(r["n"], r["dtype"]) for r in rows] != expected:
        raise ValueError("unexpected sizes or result dtype")
    if any(r["ns"] <= 0 for r in rows):
        raise ValueError("invalid measurement")
    return [r["hash"] for r in rows]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--candidate", type=Path, required=True)
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    if args.repeat < 1:
        ap.error("positive repeat required")
    binaries = [("base", args.base.resolve()), ("candidate", args.candidate.resolve())]
    source = FIXTURES / "exp.syn"
    samples = []
    expected = None
    for run in range(args.repeat):
        for label, binary in binaries[::(-1 if run % 2 else 1)]:
            rows, metrics = measure(binary, source, False)
            if metrics["diagnostics"] is not None:
                raise ValueError("use a normal CLI for timings")
            hashes = validate(rows)
            if expected is None:
                expected = hashes
            if hashes != expected:
                raise ValueError(f"exp output changed in {label} run {run}")
            samples.append(dict(run=run, label=label, rows=rows, **metrics))
    for jitless in (True, False):
        rows, _ = measure(args.candidate.resolve(), source, jitless, labels=not jitless)
        if validate(rows) != expected:
            raise ValueError("VM or labels changed exp results")
    report = dict(samples=samples, binaries={name: digest(p.read_bytes()) for name, p in binaries},
                  fixture=digest(source.read_bytes()))
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf-8")
    for i, case in enumerate(samples[0]["rows"]):
        times = [median(row["rows"][i]["ns"] for row in samples if row["label"] == name)
                 for name, _ in binaries]
        print(f"{case['dtype']} n={case['n']} {times[0]:.3f} -> {times[1]:.3f} ns/element")


if __name__ == "__main__":
    main()
