#!/usr/bin/env python3
"""High-concurrency audit-chain stress: 16 and 32 parallel real
`warden eval-pipe` processes append >=10,000 decisions total to ONE audit
file, then verify 0 lost lines, 0 corrupt lines and a fully valid hash
chain via `warden replay`.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent.parent
WARDEN = ROOT / "target" / "release" / "warden"
POLICY = ROOT / "policies" / "personal-assistant-v1.json"
REGISTRY = ROOT / "policies" / "personal-assistant-registry.example.json"


def feed_worker(worker: int, audit: pathlib.Path, entries: int) -> int:
    """One eval-pipe process writing `entries` requests. Returns exit code."""
    request = {
        "action": "evaluate",
        "ctx": {
            "now_ms": 1_797_000_000_000 + worker * 1000,
            "nonce_hex": "11" * 16,
            "session_key_hex": "22" * 32,
        },
        "event": {
            "type": "tool_call",
            "session": f"stress-{worker}",
            "principal": "device-owner",
            "tool": "get_weather",
            "args": {"city": "Hangzhou"},
            "source": "trusted",
            "channel": "LocalUser",
        },
    }
    payload = "\n".join(json.dumps(request) for _ in range(entries)) + "\n"
    result = subprocess.run(
        [
            str(WARDEN), "eval-pipe",
            "--policy", str(POLICY),
            "--registry", str(REGISTRY),
            "--audit-log", str(audit),
        ],
        input=payload, capture_output=True, text=True,
    )
    return result.returncode


def run_round(workers: int, total_entries: int, workdir: pathlib.Path) -> dict:
    audit = workdir / f"audit-{workers}.jsonl"
    if audit.exists():
        audit.unlink()
    per = total_entries // workers
    counts = [per + (1 if w < total_entries % workers else 0) for w in range(workers)]

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        codes = list(pool.map(
            lambda w: feed_worker(w, audit, counts[w]), range(workers)
        ))
    wall = time.perf_counter() - started
    failed_workers = [w for w, code in enumerate(codes) if code != 0]

    content = audit.read_text()
    lines = [l for l in content.splitlines() if l.strip()]
    import json as jsonlib
    bad_lines = 0
    entries_parsed = []
    for line in lines:
        try:
            entries_parsed.append(jsonlib.loads(line))
        except jsonlib.JSONDecodeError:
            bad_lines += 1

    replay_started = time.perf_counter()
    replay = subprocess.run(
        [str(WARDEN), "replay", "--audit-log", str(audit)],
        capture_output=True, text=True,
    )
    replay_ms = (time.perf_counter() - replay_started) * 1000.0
    chain_valid = "Chain: Valid" in replay.stdout

    return {
        "workers": workers,
        "expected": total_entries,
        "written": len(lines),
        "lost": total_entries - len(lines),
        "corrupt_lines": bad_lines,
        "parse_failures": len(failed_workers),
        "chain_valid": chain_valid,
        "wall_s": round(wall, 2),
        "throughput_entries_per_s": round(len(lines) / wall),
        "replay_ms": round(replay_ms, 1),
        "audit_file": str(audit),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--total", type=int, default=10_000)
    args = ap.parse_args()

    if not WARDEN.exists():
        print("build first: cargo build --release -p nanowarden-cli", file=sys.stderr)
        return 1

    import tempfile
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="nw-audit-stress-"))
    results = [
        run_round(16, args.total, workdir),
        run_round(32, args.total, workdir),
    ]
    report = {"total_target": args.total, "rounds": results}

    out = json.dumps(report, ensure_ascii=False, indent=1)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(out + "\n")
    print(out)
    gate = all(
        r["lost"] == 0 and r["corrupt_lines"] == 0
        and r["chain_valid"] and r["parse_failures"] == 0
        for r in results
    )
    print(f"\nGATE (0 lost / 0 corrupt / Chain Valid / 0 worker errors): "
          f"{'PASS' if gate else 'FAIL'}")
    return 0 if gate else 1


if __name__ == "__main__":
    sys.exit(main())
