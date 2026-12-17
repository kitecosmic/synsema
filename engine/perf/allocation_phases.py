"""Estimate phase costs by differencing process totals for adjacent fixture prefixes.

The stop checks are present at every boundary in every variant. They can affect
JIT choices. These are diagnostic samples, never timed runs or exact event counts.
"""
import argparse
import json
from pathlib import Path
import tempfile

import libraries as lib


def prefixes(binary, folder, case):
    if case == "training":
        source = target = lib.training_source(folder / "train", None, True)
        anchors = [f"let {letter}0 be now()" for letter in "abcsdefhiu"] + ["set paso to paso + 1"]
        indent, condition = "    ", "paso == 20"
    else:
        source = lib.prepare(folder, lib.corpus(None, 100_000), 512)
        target = folder / "tokenizador.syn"
        anchors = ["let cuentas be {}", "let mejor be nothing", "when mejor == nothing",
                   "set nuevo to nuevo + 1"]
        indent, condition = "        ", "nuevo == 276"
    body = target.read_text(encoding="utf-8")
    for index, statement in enumerate(anchors):
        anchor = indent + statement + "\n"
        if anchor not in body:
            raise ValueError(f"missing {case} boundary {statement}")
        check = f"{indent}when {condition} and {index} == CUT\n{indent}    stop\n"
        body = body.replace(anchor, check + anchor, 1)
    result = {}
    for mode in ("jit", "vm"):
        rows = []
        for index in range(len(anchors)):
            target.write_text(body.replace("CUT", str(index)), encoding="utf-8")
            diag = lib.measure(binary, source, mode == "vm")[1]["diagnostics"]
            if not diag or "deallocs" not in diag:
                raise ValueError("requires perf-diagnostics from 0.6.78 or later")
            rows.append({k: v for k, v in diag.items() if type(v) is int})
        result[f"{case}/{mode}"] = rows
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    samples = {}
    for case in ("training", "bpe"):
        with tempfile.TemporaryDirectory() as tmp:
            samples.update(prefixes(args.bin.resolve(), Path(tmp), case))
    args.output.write_text(json.dumps(samples, indent=2) + "\n", encoding="utf-8")
