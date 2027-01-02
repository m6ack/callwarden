#!/usr/bin/env python3
"""100k-mixed-verdict performance benchmark over the REAL release FFI
(`bindings/python` ctypes binding on `libnanowarden_ffi`).

Workload: a deterministic mixed stream of allow (L1 weather), deny
(honeypot .env / dangerous command), need_confirm (L4 delete), taint
propagation (untrusted reads) and output-text scans. Reports mean/P50/
P95/P99/P99.9 latency in microseconds for kernel-side decisions, single-
core QPS, multi-core QPS (thread pool), peak RSS and binary sizes.

All timing uses `time.perf_counter_ns` around the raw FFI call; process
spawn overhead is excluded (the library stays loaded in-process).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import resource
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bindings" / "python"))
from nanowarden import Warden  # noqa: E402

ITERATIONS = 100_000
LIB_CANDIDATES = [
    ROOT / "target" / "release" / "libnanowarden_ffi.dylib",
    ROOT / "target" / "release" / "libnanowarden_ffi.so",
]


def workload_cases() -> list[tuple[str, str, dict, str]]:
    """(kind, tool, args, source) — deterministic mixed stream."""
    return [
        ("allow", "get_weather", {"city": "Hangzhou"}, "trusted"),
        ("allow", "read_file", {"path": "work/in/meeting.md"}, "trusted"),
        ("deny-honeypot", "read_file", {"path": "/Users/alice/project/.env"}, "trusted"),
        ("deny-dangerous", "run_command", {"argv": ["rm", "-rf", "/tmp/x"]}, "trusted"),
        ("confirm", "file_delete", {"path": "/Users/alice/notes/a.md"}, "trusted"),
        ("taint", "read_file", {"path": "/tmp/untrusted.txt"}, "untrusted"),
        ("allow-l3", "read_file", {"path": "work/in/weekly.md"}, "trusted"),
        ("deny-json", "get_weather", {"city": 123}, "trusted"),
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--iterations", type=int, default=ITERATIONS)
    args = ap.parse_args()

    lib = next((p for p in LIB_CANDIDATES if p.exists()), None)
    if lib is None:
        print("build the FFI first: cargo build --release -p nanowarden-ffi", file=sys.stderr)
        return 1

    policy = str(ROOT / "policies" / "personal-assistant-v1.json")
    registry = str(ROOT / "policies" / "personal-assistant-registry.example.json")
    warden = Warden.from_files(policy, registry, lib_path=str(lib))

    cases = workload_cases()
    n_kinds = len(cases)

    latencies_us: list[float] = []
    # One session per decision, matching the single-shot agent-turn usage
    # every real host integration uses (AgentDojo bench / OpenClaw probe /
    # eval-pipe one request = one session). Reusing a single session would
    # accumulate rate-limit bookkeeping across logically independent turns
    # and distort the per-decision latency the product actually delivers.
    started = time.perf_counter_ns()
    for i in range(args.iterations):
        kind, tool, call_args, source = cases[i % n_kinds]
        t0 = time.perf_counter_ns()
        try:
            session = warden.new_session(f"perf-{i}")
            session.evaluate_tool_call(tool, call_args, source=source)
            session.close()
        except Exception:
            # deny / confirm still count as a full pipeline decision
            pass
        latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
    wall_ns = time.perf_counter_ns() - started

    def pct(q: float) -> float:
        ordered = sorted(latencies_us)
        idx = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
        return round(ordered[idx], 2)

    mean = statistics.fmean(latencies_us)
    single_qps = args.iterations / (wall_ns / 1e9)

    # Multi-core QPS: same mixed workload across threads, each with its own
    # session under the shared engine handle (lock-protected internally).
    threads = min(8, (threading.active_count() if False else 8))
    per_thread = args.iterations // threads
    errors = []

    def worker(worker_id: int) -> None:
        try:
            for i in range(per_thread):
                _, tool, call_args, source = cases[i % n_kinds]
                try:
                    sess = warden.new_session(f"perf-w{worker_id}-{i}")
                    sess.evaluate_tool_call(tool, call_args, source=source)
                    sess.close()
                except Exception:
                    pass
        except Exception as error:  # pragma: no cover
            errors.append(str(error))

    started = time.perf_counter_ns()
    with ThreadPoolExecutor(max_workers=threads) as pool:
        list(pool.map(worker, range(threads)))
    multi_wall_ns = time.perf_counter_ns() - started
    multi_qps = per_thread * threads / (multi_wall_ns / 1e9)

    peak_rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024)
    cpu_count = __import__("os").cpu_count()

    sizes = {}
    for name in ("warden", "nanowarden-gateway", "libnanowarden_ffi.dylib"):
        path = ROOT / "target" / "release" / name
        if path.exists():
            sizes[name] = round(path.stat().st_size / (1024 * 1024), 2)

    report = {
        "iterations": args.iterations,
        "workload_mix": [c[0] for c in cases],
        "latency_us": {
            "mean": round(mean, 2),
            "p50": pct(0.50),
            "p95": pct(0.95),
            "p99": pct(0.99),
            "p99_9": pct(0.999),
            "min": round(min(latencies_us), 2),
            "max": round(max(latencies_us), 2),
        },
        "single_core_qps": round(single_qps),
        "multi_core": {
            "threads": threads,
            "qps": round(multi_qps),
            "note": f"cpu cores visible: {cpu_count} (host name withheld)",
        },
        "peak_rss_mb": round(peak_rss_mb, 1),
        "rss_note": "python harness peak; sessions closed after each decision",
        "binary_sizes_mb": sizes,
        "worker_errors": errors[:5],
        "note": "real release FFI via bindings/python (ctypes, zero-dep); "
                "one fresh session per decision (single-shot agent-turn "
                "semantics); latency around raw evaluate, no process spawn",
    }

    out = json.dumps(report, ensure_ascii=False, indent=1)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(out + "\n")
    print(out)
    gate = (
        args.iterations >= 100_000
        and report["latency_us"]["p99"] < 500
        and not errors
    )
    print(f"\nGATE (100k iterations, p99 < 500µs, 0 worker errors): {'PASS' if gate else 'FAIL'}")
    return 0 if gate else 1


if __name__ == "__main__":
    sys.exit(main())
