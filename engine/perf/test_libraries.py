"""Offline tests for the library benchmark. No cargo build required."""
import json
import os
from pathlib import Path
import sys
import shutil
import tempfile
import unittest

import libraries as lib


class LibraryBenchTests(unittest.TestCase):
    def test_corpus_is_identical_across_line_endings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input"
            path.write_bytes("á\r\nb".encode())
            self.assertEqual(lib.corpus(path, 2), "á\n")

    def test_phases_are_opt_in(self):
        original = (lib.FIXTURES / "bpe/tokenizador.syn").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for phases in (False, True):
                lib.prepare(folder, "café", 257, phases)
                source = (folder / "tokenizador.syn").read_text(encoding="utf-8")
                self.assertEqual(source != original, phases)
                self.assertEqual("countTime" in source, phases)
        with self.assertRaises(ValueError):
            lib.timed_library(original.replace("let cuentas be {}", "let cuentas be missing"))

    @unittest.skipUnless(shutil.which("node"), "optional Node runtime")
    def test_node_preserves_order_and_utf8(self):
        text = " azul café 123 💡 " * 50
        expected, _ = lib.python_bpe(text, 268)
        self.assertEqual(lib.node_bpe(text, 268, expected)["merge_count"], len(expected))

    def test_equivalence_checks_order(self):
        with self.assertRaises(ValueError):
            lib.validate("bpe", {"merges": [[2, 1], [1, 2]]}, [[1, 2], [2, 1]])

    def test_nonfinite_weights_and_drift_fail(self):
        for values in ([0, float("nan")], [1, 3]):
            with self.assertRaises(ValueError):
                lib.validate("training", {"weights": values}, [1, 2])

    def test_summary_keeps_missing_memory_unknown(self):
        rows = [dict(group="a", process_s=n, peak_rss_bytes=None) for n in (2, 3, 100)]
        self.assertEqual(lib.summarize(rows)["a"], {"process_s": dict(median=3, mad=1, n=3)})

    def test_optional_diagnostics_are_separate_from_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            script = folder / "run"
            for diag in (None, {"requests": 123}):
                msg = lib.PREFIX + json.dumps(diag) if diag else "unrelated warning"
                script.write_text(f"import sys\nprint({msg!r}, file=sys.stderr)\nprint('[]')\n")
                result, metrics = lib.measure(sys.executable, script, False)
                self.assertEqual(result, [])
                self.assertEqual(metrics["diagnostics"], diag)


@unittest.skipUnless(os.getenv("SYNSEMA_PERF_BIN"), "optional diagnostic CLI")
class DiagnosticBinaryTests(unittest.TestCase):
    def test_conversion_bytes_and_regions(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "reduce.syn"
            source.write_text('let a be ones([2, 8], dtype = "f32")\nprint(sum(a))\n')
            value, row = lib.measure(Path(os.environ["SYNSEMA_PERF_BIN"]).resolve(), source, False)
            self.assertEqual(value, 16)
            diag = row["diagnostics"]
            self.assertFalse(any(diag["copies"].values()))
            self.assertEqual(diag["regions"]["WIDEN"]["calls"], 0)
            self.assertEqual(diag["regions"]["REDUCE"]["calls"], 1)
            self.assertGreater(diag["regions"]["VM"]["exclusive_ns"], 0)
            source.write_text('let a be ones([2, 8], dtype = "f32")\nprint(mean(a))\n')
            value, row = lib.measure(Path(os.environ["SYNSEMA_PERF_BIN"]).resolve(), source, False)
            self.assertEqual(value, 1)
            copies = row["diagnostics"]["copies"]
            self.assertEqual(copies["materialized_bytes"], 128)
            self.assertEqual(copies["reduction_vector_bytes"], 128)

    def test_packaged_with_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = "azul azul azul " * 50
            source = lib.prepare(Path(tmp), text, 265)
            lib.package_bpe(source)
            result, _ = lib.measure(Path(os.environ["SYNSEMA_PERF_BIN"]).resolve(), source, False, True)
            lib.validate("bpe", result, lib.python_bpe(text, 265)[0])

    def test_jit_and_vm_counters(self):
        binary = Path(os.environ["SYNSEMA_PERF_BIN"]).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            source = lib.prepare(Path(tmp), "hola mundo " * 500, 265)
            expected, _ = lib.python_bpe("hola mundo " * 500, 265)
            for jitless in (False, True):
                result, metrics = lib.measure(binary, source, jitless)
                lib.validate("bpe", result, expected)
                diag = metrics["diagnostics"]
                self.assertGreater(diag["requested_bytes"], 0)
                self.assertGreater(diag["peak_live_bytes"], 0)
                self.assertLessEqual(diag["live_bytes"], diag["peak_live_bytes"])
                self.assertLessEqual(diag["peak_live_bytes"], diag["requested_bytes"])
                self.assertGreaterEqual(diag["requests"], diag["reallocs"])
                jit = diag["jit"]
                attempts = jit["task_attempts"] + jit["loop_attempts"]
                self.assertEqual(attempts, jit["units"] + jit["rejected"])
                self.assertLessEqual(jit["backend_rejected"], jit["rejected"])
                if jitless:
                    self.assertEqual(sum(jit.values()), 0)
                else:
                    self.assertGreater(attempts, 0)


if __name__ == "__main__":
    unittest.main()
