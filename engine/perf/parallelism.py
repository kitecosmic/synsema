"""Compare single products and batches at fixed thread budgets, alternating binaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile


def product(folder, binary, side, batch, cap, dtype):
    shape = [side, side] if batch == 1 else [batch, side, side]
    repeats = max(5, 1_000_000_000 // (batch * side ** 3))
    source = folder / "product.syn"
    source.write_text(f'''let a be ones({shape}, dtype = "{dtype}")
let b be matmul(a, a)
let start be now()
let i be 0
while i < {repeats}
    set b to matmul(a, a)
    set i to i + 1
print(json_encode([1000 * (now() - start) / i, sum(b)]))
''', encoding="utf-8")
    child = subprocess.run([binary, "run", source.name], cwd=folder,
                           env=dict(os.environ, SYNSEMA_THREADS=str(cap)),
                           capture_output=True, timeout=120)
    if child.returncode:
        raise RuntimeError(child.stderr[-500:])
    ms, total = json.loads(child.stdout)
    if total != batch * side ** 3:
        raise ValueError((shape, dtype, total))
    return dict(side=side, batch=batch, cap=cap, dtype=dtype, repeats=repeats, ms=ms)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("repeat must be positive")
    binaries = [("base", args.bin.resolve()), ("candidate", args.candidate.resolve())]
    hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in binaries}
    cases = [("f32", 1, [128, 256, 324, 384, 448, 512, 768]),
             ("f32", 8, [128, 192, 256]), ("f64", 1, [128, 208, 320, 512])]
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for run in range(args.repeat):
            for dtype, batch, sizes in cases:
                for side in sizes:
                    for cap in (1, 2, 4, os.cpu_count() or 1):
                        for label, binary in binaries[::(-1 if run % 2 else 1)]:
                            result = product(Path(tmp), binary, side, batch, cap, dtype)
                            rows.append(dict(run=run, label=label, **result))
    report = dict(platform=platform.platform(), cpu=platform.processor(), hashes=hashes, rows=rows)
    args.output.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
