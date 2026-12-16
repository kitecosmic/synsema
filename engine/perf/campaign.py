"""Run the v0.6.70 measurements serially. Requires two matched local builds."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from libraries import FIXTURES, HERE, digest, measure


def startup(reference, normal, repeat):
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        program = Path(tmp) / "short.syn"
        program.write_text("print(1)\n", encoding="utf-8")
        builds = [("reference", reference), ("normal", normal)]
        for i in range(repeat):
            for label, binary in builds[::(-1 if i % 2 else 1)]:
                value, metrics = measure(binary, program, False)
                if value != 1:
                    raise ValueError("unexpected short process result")
                rows.append(dict(run=i, build=label, **metrics))
    return rows


def sweep(normal, diagnostic, repeat):
    rows = []
    for i in range(repeat):
        for mode in (("jit", "vm") if i % 2 == 0 else ("vm", "jit")):
            samples, metrics = measure(normal, FIXTURES / "sweep.syn", mode == "vm")
            if [s["n"] for s in samples] != [4**j for j in range(11)]:
                raise ValueError("unexpected sweep sizes")
            if any(s["check"] != 4 * s["n"] for s in samples):
                raise ValueError("array checksum mismatch")
            rows.append(dict(run=i, mode=mode, samples=samples, **metrics))
    samples, metrics = measure(diagnostic, FIXTURES / "sweep.syn", False)
    if any(s["check"] != 4 * s["n"] for s in samples):
        raise ValueError("diagnostic sweep checksum mismatch")
    return dict(rows=rows, diagnostic=metrics["diagnostics"])


def verify_pair(report):
    for row in report["rows"]:
        if "diagnostics" not in row:
            continue
        diag = row["diagnostics"]
        if "/base/" in row["group"]:
            if diag is not None:
                raise ValueError("normal CLI must have diagnostics disabled")
            continue
        if not diag or not diag["regions"]:
            raise ValueError("missing diagnostic feature")
        if row["group"].endswith("/vm") and any(diag["jit"].values()):
            raise ValueError("native activity with --jitless")
        if row["group"].startswith("training/"):
            # 200 steps x 2 reductions plus two scalar checks on [512,16] weights.
            copies = diag["copies"]
            minimum = (200 * 2 * 256 * 512 + 2 * 512 * 16) * 8
            if copies["materialized_bytes"] < minimum or copies["reduction_vector_bytes"] < minimum:
                raise ValueError("expected v0.6.70 reduction copies missing")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("normal", "diagnostic", "reference", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--training-corpus", type=Path)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--seconds", type=int, default=30)
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    normal, diag, reference = (path.resolve() for path in (args.normal, args.diagnostic, args.reference))
    if digest(normal.read_bytes()) == digest(diag.read_bytes()):
        parser.error("provide separate normal and diagnostic executables")
    if args.repeat < 1 or args.seconds < 1:
        parser.error("positive repeat and seconds required")

    def run(name, binary, *flags, script="libraries.py"):
        output = args.out / (name + ".json")
        options = ["--repeat", str(args.repeat)] if script == "libraries.py" else []
        subprocess.run([sys.executable, HERE / script, "--bin", binary, "--output", output,
                        *options, *flags], check=True)
        print(f"{name} OK", flush=True)
        return json.loads(output.read_text(encoding="utf-8"))

    cold = startup(reference, normal, args.repeat)
    (args.out / "startup.json").write_text(json.dumps(cold, indent=2), encoding="utf-8")
    verify_pair(run("overhead", normal, "--candidate", diag, "--check-matrices",
                    "--chars", "10000", "--vocab", "320"))
    result = sweep(normal, diag, args.repeat)
    (args.out / "sweep.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("sweep OK", flush=True)
    extra = ["--training-corpus", args.training_corpus] if args.training_corpus else []
    run("reference", reference, "--node", "--check-matrices", *extra)
    for package in (False, True):
        for labels in (False, True):
            name = ("package" if package else "local") + ("-labels" if labels else "")
            run(name, normal, "--case", "bpe", "--chars", "10000", "--vocab", "320",
                *(["--package"] if package else []), *(["--labels"] if labels else []))
    run("service", normal, "--seconds", str(args.seconds), script="service_load.py")


if __name__ == "__main__":
    main()
