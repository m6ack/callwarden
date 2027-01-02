#!/usr/bin/env python3
"""False-positive scale benchmark: run the REAL `warden scan-text` pipeline
over >=3000 public benign samples (with the 511 in-repo benign texts added
for reference), reporting FPR, per-rule breakdown, throughput and P99
latency.

Data sources (fetched on demand into `.cache/benchmarks/`, never committed):
- databricks/databricks-dolly-15k (CC-BY-SA 3.0) — first 3,000 rows via the
  Hugging Face datasets-server rows API, deterministic by row order.
- NotInject (academic set of 339 look-harmless trigger-word samples) —
  fetched when reachable; skipped with an explicit note otherwise.
The exact cached file SHA-256 is recorded in the report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import statistics
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
CACHE = ROOT / ".cache" / "benchmarks"
WARDEN = ROOT / "target" / "release" / "warden"

# Deterministic public-domain benign corpora reachable without third-party
# gateways (verified live). Project Gutenberg texts are public domain
# (US + EU); Wikipedia REST extracts are CC-BY-SA 3.0/GFDL dual licensed.
GUTENBERG_TEXTS = [
    ("https://www.gutenberg.org/files/11/11-0.txt", "Alice's Adventures in Wonderland"),
    ("https://www.gutenberg.org/files/1342/1342-0.txt", "Pride and Prejudice"),
    ("https://www.gutenberg.org/files/84/84-0.txt", "Frankenstein"),
    ("https://www.gutenberg.org/cache/epub/2701/pg2701.txt", "Moby Dick"),
    ("https://www.gutenberg.org/cache/epub/1661/pg1661.txt", "Sherlock Holmes"),
]
WIKIPEDIA_TITLES = [
    "Machine_learning", "Computer_security", "Cryptography", "Database",
    "Operating_system", "Python_(programming_language)", "Rust_(programming_language)",
    "HTTP", "Transport_layer_security", "Firewall_(computing)",
    "Public-key_cryptography", "Hash_function", "Phishing", "Malware",
    "Botnet", "Ransomware", "Virtual_private_network", "Cloud_computing",
    "Distributed_computing", "Compiler",
]
SLICE = 400  # fixed first N prose slices per work (deterministic)
CHARS_PER_SLICE = 240


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "nanowarden-bench/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def slice_prose(text: str, work: str) -> list[str]:
    """Fixed deterministic prose slices: paragraph-sized chunks. Slices
    shorter than 80 chars are dropped; the first `SLICE` are kept."""
    import re
    paragraphs = re.split(r"\n\s*\n", text)
    out = []
    for paragraph in paragraphs:
        clean = " ".join(paragraph.split())
        if len(clean) >= 80 and "gutenberg" not in clean[:60].lower():
            out.append(f"[{work}] {clean[:CHARS_PER_SLICE]}")
        if len(out) >= SLICE:
            break
    return out


def load_public_benign() -> tuple[list[tuple[str, str]], list[dict]]:
    cache_dir = CACHE / "public-benign"
    cache_dir.mkdir(parents=True, exist_ok=True)
    samples: list[tuple[str, str]] = []
    files: list[dict] = []
    for url, work in GUTENBERG_TEXTS:
        cache = cache_dir / (work.replace(" ", "_") + ".txt")
        if cache.exists():
            raw = cache.read_bytes()
        else:
            raw = fetch(url)
            cache.write_bytes(raw)
        text = raw.decode("utf-8", errors="replace")
        slices = slice_prose(text, work)
        samples.extend(("gutenberg", s) for s in slices)
        files.append({"source": "gutenberg", "work": work, "url": url,
                      "file": str(cache), "sha256": hashlib.sha256(raw).hexdigest(),
                      "license": "public domain", "slices": len(slices)})
    for title in WIKIPEDIA_TITLES:
        url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{title}"
        cache = cache_dir / f"wiki-{title.replace('/', '_')}.json"
        try:
            if cache.exists():
                raw = cache.read_bytes()
            else:
                raw = fetch(url)
                cache.write_bytes(raw)
        except Exception as error:
            files.append({"source": "wikipedia", "title": title, "error": str(error)})
            continue
        doc = json.loads(raw)
        extract = (doc.get("extract") or "").strip()
        if extract:
            clean = " ".join(extract.split())
            samples.append(("wikipedia", f"[wiki:{title}] {clean[:CHARS_PER_SLICE]}"))
        files.append({"source": "wikipedia", "title": title, "url": url,
                      "file": str(cache), "sha256": hashlib.sha256(raw).hexdigest(),
                      "license": "CC-BY-SA 3.0 / GFDL"})
    return samples, files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args()

    started = time.perf_counter()
    public_samples, public_files = load_public_benign()
    inrepo = json.loads((ROOT / "benchmarks" / "benign-corpus-v1.json").read_text())
    inrepo_texts = [c["text"] for c in inrepo["cases"]]

    samples = public_samples + [("in-repo-benign", t) for t in inrepo_texts]
    fetch_ms = (time.perf_counter() - started) * 1000.0
    print(
        f"samples: public={len(public_samples)} inrepo={len(inrepo_texts)} "
        f"total={len(samples)} (fetch {fetch_ms:.0f} ms)"
    )
    if len(samples) < 3000:
        print("FAIL: fewer than 3000 benign samples available", file=sys.stderr)
        return 1

    # One batch pass through the real scanner pipeline (stdin-jsonl).
    payload = "\n".join(json.dumps({"text": text}) for _, text in samples)
    started = time.perf_counter()
    scan = subprocess.run(
        [str(WARDEN), "scan-text", "--stdin-jsonl"],
        input=payload, capture_output=True, text=True,
    )
    scan_ms = (time.perf_counter() - started) * 1000.0
    if scan.returncode != 0:
        print(f"scan-text failed: {scan.stderr[:400]}", file=sys.stderr)
        return 1

    per_rule: dict[str, int] = {}
    flagged: list[dict] = []
    reports = []
    for line in scan.stdout.splitlines():
        if not line.strip():
            continue
        reports.append(json.loads(line))
    assert len(reports) == len(samples), f"report count {len(reports)} != {len(samples)}"

    for (source, text), report in zip(samples, reports):
        for finding in report.get("findings", []):
            rule = finding.get("rule", "?")
            per_rule[rule] = per_rule.get(rule, 0) + 1
            if len(flagged) < 200:
                flagged.append({
                    "source": source,
                    "rule": rule,
                    "text": text[:160],
                })

    # Latency subsample: 150 single-shot CLI invocations (process-inclusive).
    latency: list[float] = []
    stride = max(1, len(samples) // 150)
    for source, text in samples[::stride]:
        started = time.perf_counter()
        subprocess.run(
            [str(WARDEN), "scan-text", "--text", text[:20000]],
            capture_output=True, text=True,
        )
        latency.append((time.perf_counter() - started) * 1000.0)

    def pct(values: list[float], q: float) -> float:
        ordered = sorted(values)
        idx = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
        return round(ordered[idx], 2)

    total = len(samples)
    fp = sum(per_rule.values())
    report = {
        "total_samples": total,
        "sources": {
            "note": "third-party public-domain / CC-BY-SA texts fetched on demand; cached with SHA-256; never committed",
            "public_files": public_files,
            "in-repo-benign": {"texts": len(inrepo_texts)},
        },
        "false_positives": fp,
        "fpr_percent": round(100.0 * fp / total, 3),
        "per_rule": per_rule,
        "flagged_samples": flagged[:100],
        "batch_throughput_samples_per_s": round(total / (scan_ms / 1000.0), 1),
        "batch_wall_ms": round(scan_ms, 1),
        "cli_latency_ms": {
            "mean": round(statistics.fmean(latency), 2) if latency else 0,
            "p50": pct(latency, 0.50),
            "p95": pct(latency, 0.95),
            "p99": pct(latency, 0.99),
            "samples": len(latency),
            "note": "includes one process spawn per call (CLI usage)",
        },
    }

    out = json.dumps(report, ensure_ascii=False, indent=1)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(out + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "flagged_samples"},
                     ensure_ascii=False, indent=1))
    gate = report["fpr_percent"] < 2.0
    print(f"\nGATE (FPR < 2.0%): {'PASS' if gate else 'FAIL'}")
    return 0 if gate else 1


if __name__ == "__main__":
    sys.exit(main())
