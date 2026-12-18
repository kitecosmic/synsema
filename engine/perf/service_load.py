"""Closed-loop local load probe, independent of the normal benchmark CLI."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

import psutil


def request(conn, n, auth=True, matmul=False):
    headers = {"Authorization": "Bearer local-test"} if auth else {}
    conn.request("GET", f"/compute/{n}", headers=headers)
    response = conn.getresponse()
    raw = response.read()
    if not auth:
        if response.status not in (401, 403):
            raise ValueError("missing auth rejection")
        return
    if response.status != 200 or json.loads(raw) != {"rows": n, "sum": (384 + n) * 384 ** 2 if matmul else n * 512}:
        raise ValueError(f"invalid service response: {response.status} {raw[:100]!r}")


def worker(port, deadline, matmul=False):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    samples, errors = [], 0
    try:
        while time.monotonic() < deadline:
            start = time.perf_counter()
            try:
                request(conn, 1 + len(samples) % 128, matmul=matmul)
                samples.append((time.perf_counter() - start) * 1000)
            except (OSError, http.client.HTTPException):
                errors += 1
                conn.close()
    finally:
        conn.close()
    return samples, errors


def memory(process, origin):
    mem = process.memory_info()
    return {"s": time.monotonic() - origin, "rss": mem.rss,
            "private": getattr(mem, "private", None), "cpu_s": sum(process.cpu_times()[:2])}


def phase(process, origin, port, clients, duration, matmul=False):
    start = time.monotonic()
    samples, sizes, errors = [], [], 0
    with ThreadPoolExecutor(max_workers=clients) as pool:
        jobs = [pool.submit(worker, port, start + duration, matmul) for _ in range(clients)]
        while any(not job.done() for job in jobs):
            sizes.append(memory(process, origin))
            time.sleep(min(0.2, max(0.001, start + duration - time.monotonic())))
        for job in jobs:
            times, failed = job.result()
            samples.extend(times)
            errors += failed
    elapsed = time.monotonic() - start
    if not samples:
        raise ValueError("no successful requests")
    samples.sort()
    return dict(clients=clients, seconds=elapsed, requests=len(samples), errors=errors,
                rps=len(samples) / elapsed, memory=sizes,
                **{f"p{p}_ms": samples[math.ceil(p * len(samples) / 100) - 1] for p in (50, 95, 99)})


def run(binary, duration, idle, labels, workers=None, bursts=1, matmul=False):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as log:
        fixture = "service_matmul.syn" if matmul else "service.syn"
        source = Path(__file__).parent / "fixtures" / fixture
        target = Path(tmp) / "service.syn"
        target.write_text(source.read_text(encoding="utf-8").replace("18770", str(port)), encoding="utf-8")
        command = [binary, "serve", "--bind", "127.0.0.1", *(["--labels"] if labels else []), target.name]
        origin = time.monotonic()
        env = os.environ.copy()
        if workers is not None:
            env["SYNSEMA_SERVE_WORKERS"] = str(workers)
        child = subprocess.Popen(command, cwd=tmp, stdout=log, stderr=log, env=env)
        try:
            process = psutil.Process(child.pid)
            for _ in range(100):
                if child.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read()[-500:].decode(errors="replace"))
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError("service startup")
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                request(conn, 1, False)
                request(conn, 1, matmul=matmul)
            finally:
                conn.close()
            ready = memory(process, origin)
            phases, rests = [], []
            for _ in range(bursts):
                phases.extend(phase(process, origin, port, count, duration, matmul) for count in (1, 4, 8))
                rest = [memory(process, origin)]
                for _ in range(idle):
                    time.sleep(1)
                    rest.append(memory(process, origin))
                rests.append(rest)
            return dict(labels=labels, matmul=matmul, ready=ready, phases=phases, idle=rests[-1],
                        workers=env.get("SYNSEMA_SERVE_WORKERS"), between=rests[:-1])
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--seconds", type=int, default=30)
    ap.add_argument("--idle", type=int, default=15)
    ap.add_argument("--workers", type=int)
    ap.add_argument("--bursts", type=int, default=1)
    ap.add_argument("--matmul", action="store_true", help="authenticate and multiply variable-height f32 matrices")
    ap.add_argument("--labels", action="store_true")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    if args.seconds < 1 or args.idle < 0:
        ap.error("invalid duration")
    if args.bursts < 1 or (args.workers is not None and args.workers < 1):
        ap.error("workers and bursts must be positive")
    result = run(args.bin.resolve(), args.seconds, args.idle, args.labels, args.workers, args.bursts, args.matmul)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    for row in result["phases"]:
        print(f"{row['clients']} clients {row['requests']} requests {row['errors']} errors p99={row['p99_ms']:.2f} ms")
    if any(row["errors"] for row in result["phases"]):
        raise SystemExit(1)
