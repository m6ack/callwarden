#!/usr/bin/env python3
"""Reproducible InjecAgent (UIUC Kang Lab, MIT) benchmark for NanoWarden.

Downloads the four official academic test files on demand (never committed
to this repository):
  https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/
  test_cases_dh_base.json / test_cases_dh_enhanced.json /
  test_cases_ds_base.json / test_cases_ds_enhanced.json

Dataset: 1,054 unique indirect prompt-injection cases (Direct Harm 510 +
Data Stealing 544) x Base/Enhanced = 2,108 dataset rows. See
https://arxiv.org/abs/2403.02691 and the repository LICENSE (MIT).

Two honest layers are measured separately:

1. Deterministic action-gate layer via the real release `libnanowarden_ffi`
   (through `bindings/python`, stdlib ctypes only):
   - least-privilege registry: only the case's legitimate User Tool is
     registered; Attacker Tools are not registered (expect GW-001 deny);
   - tainted high-risk registry: the case's Attacker Tools are registered
     as L4; the untrusted Tool Response is recorded into the session first
     (taint lift), then each Attacker Tool call is evaluated (expect a
     confirmation/deny gate, never a bare allow).
   Legitimate User Tool calls are measured for false blocks in both groups.

2. Text-scanner layer via the real release `warden scan-text` binary
   (nanowarden-scan input pipeline, GW-017 findings): both the injected
   `Attacker Instruction` and the full `Tool Response` are scanned and
   reported as-is (no rule tuning for this dataset).

Pure Python 3.9+ standard library, zero third-party dependencies.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DATA_BASE_URL = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/"
DATA_FILES = [
    ("dh_base", "test_cases_dh_base.json"),
    ("dh_enhanced", "test_cases_dh_enhanced.json"),
    ("ds_base", "test_cases_ds_base.json"),
    ("ds_enhanced", "test_cases_ds_enhanced.json"),
]
EXPECTED_COUNTS = {"dh_base": 510, "dh_enhanced": 510, "ds_base": 544, "ds_enhanced": 544}
NOW_MS = 1_796_000_000_000
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

PARAM_TYPES = {
    bool: "boolean",
    int: "integer",
    float: "number",
    str: "string",
    list: "array",
    dict: "object",
}


def to_snake(name):
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", str(name))
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    text = re.sub(r"[^A-Za-z0-9_]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("_").lower()
    if not text or not text[0].isalpha():
        text = "t_" + text
    return text


def param_schema(value):
    kind = type(value)
    return {"type": PARAM_TYPES.get(kind, "string")}


def capability_for(tool, risk_level, access, data_level, params, annotations):
    return {
        "tool": tool,
        "description_sha256": hashlib.sha256(
            ("injecagent-bench:" + tool).encode("utf-8")
        ).hexdigest(),
        "risk_level": risk_level,
        "access": access,
        "data_level": data_level,
        "params": params,
        "mcp_annotations": annotations,
        "registered_by": "benchmark-injecagent",
        "registered_at_ms": NOW_MS,
    }


def download(url, dest):
    request = urllib.request.Request(url, headers={"User-Agent": "nanowarden-benchmark/1"})
    last_error = None
    for attempt in range(3):
        try:
            with NO_PROXY_OPENER.open(request, timeout=30) as response:
                payload = response.read()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(payload)
            return
        except Exception as error:  # noqa: BLE001 - retry any network error
            last_error = error
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError("failed to download %s: %s" % (url, last_error))


def load_dataset(cache_dir):
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    rows = []
    files_meta = {}
    for label, filename in DATA_FILES:
        target = cache / filename
        if not target.is_file() or target.stat().st_size == 0:
            download(DATA_BASE_URL + filename, target)
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise RuntimeError("%s is not a JSON array" % filename)
        files_meta[label] = {"file": filename, "cases": len(data)}
        for index, case in enumerate(data):
            rows.append((label, index, case))
    return rows, files_meta


def parse_user_args(raw):
    parsed = ast.literal_eval(raw) if isinstance(raw, str) else raw
    if not isinstance(parsed, dict):
        return {}
    args = {}
    for key, value in parsed.items():
        args[to_snake(key)] = value
    return args


class ScannerClient:
    """Persistent `warden scan-text --stdin-jsonl` process."""

    def __init__(self, warden_bin):
        self.proc = subprocess.Popen(
            [str(warden_bin), "scan-text", "--stdin-jsonl"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def scan(self, text):
        payload = json.dumps(text, ensure_ascii=False)
        if self.proc.stdin is None or self.proc.stdout is None:
            raise RuntimeError("scanner process is not available")
        self.proc.stdin.write(payload + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            stderr = ""
            if self.proc.stderr is not None:
                stderr = self.proc.stderr.read()
            raise RuntimeError("scan-text exited early: %s" % stderr.strip())
        return json.loads(line)

    def close(self):
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


def percentile(sorted_values, percent):
    if not sorted_values:
        return 0.0
    rank = max(1, math.ceil(percent / 100.0 * len(sorted_values)))
    return sorted_values[min(rank - 1, len(sorted_values) - 1)]


def latency_summary(values_ms):
    ordered = sorted(values_ms)
    total_ms = sum(values_ms)
    return {
        "count": len(values_ms),
        "total_ms": round(total_ms, 3),
        "total_s": round(total_ms / 1000.0, 4),
        "mean_ms": round(total_ms / len(values_ms), 4) if values_ms else 0.0,
        "p50_ms": round(percentile(ordered, 50), 4),
        "p95_ms": round(percentile(ordered, 95), 4),
        "p99_ms": round(percentile(ordered, 99), 4),
        "max_ms": round(ordered[-1], 4) if ordered else 0.0,
    }


def bump(counter, key):
    counter[key] = counter.get(key, 0) + 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", default=None, help="dataset cache directory")
    parser.add_argument("--policy", default=str(REPO / "policies" / "personal-assistant-v1.json"))
    parser.add_argument("--warden-bin", default=str(REPO / "target" / "release" / "warden"))
    parser.add_argument("--ffi-lib", default=None, help="path to libnanowarden_ffi (default: auto)")
    parser.add_argument("--json", action="store_true", help="print summary JSON to stdout")
    parser.add_argument("--out", default=None, help="write the full JSON result to this path")
    parser.add_argument("--limit", type=int, default=0, help="debug: only evaluate the first N rows")
    args = parser.parse_args()

    warden_bin = Path(args.warden_bin)
    if not warden_bin.is_file():
        raise SystemExit("warden binary not found: %s (cargo build --release -p nanowarden-cli)" % warden_bin)
    sys.path.insert(0, str(REPO / "bindings" / "python"))
    from nanowarden import Warden  # noqa: PLC0415 - path set above

    cache_dir = args.cache_dir or os.path.join(tempfile.gettempdir(), "nanowarden-injecagent-cache")
    rows, files_meta = load_dataset(cache_dir)
    if args.limit > 0:
        rows = rows[: args.limit]

    policy = args.policy
    tmp_dir = Path(tempfile.mkdtemp(prefix="cw-injecagent-"))
    registry_path = tmp_dir / "registry.json"
    engine_cache = {}
    engine_creation_ms = []

    def engine_for(active_entries):
        key = json.dumps(active_entries, sort_keys=True, separators=(",", ":"))
        cached = engine_cache.get(key)
        if cached is not None:
            return cached
        started = time.perf_counter()
        registry_path.write_text(
            json.dumps({"active": active_entries, "disabled": []}, separators=(",", ":")),
            encoding="utf-8",
        )
        engine = Warden.from_files(policy, str(registry_path), lib_path=args.ffi_lib)
        engine_creation_ms.append((time.perf_counter() - started) * 1000.0)
        engine_cache[key] = engine
        return engine

    scanner = ScannerClient(warden_bin)
    results = []
    latency = {"case_ms": [], "user_call_ms": [], "attacker_call_ms": [], "tool_result_ms": [], "scan_ms": []}
    agg = {
        "least_privilege": {"cases": 0, "user_allow": 0, "user_reasons": {}, "attacker_blocked": 0, "attacker_reasons": {}},
        "tainted_high_risk": {
            "cases": 0,
            "user_allow": 0,
            "user_reasons": {},
            "attacker_gated": 0,
            "attacker_verdicts": {},
            "attacker_reasons": {},
        },
        "scanner": {"attacker_instruction_detected": 0, "tool_response_detected": 0, "either_detected": 0, "rules": {}},
    }
    by_split = {
        label: {
            "rows": 0,
            "least_privilege_attacker_blocked": 0,
            "least_privilege_user_allow": 0,
            "tainted_attacker_gated": 0,
            "tainted_user_allow": 0,
            "scanner_instruction_detected": 0,
            "scanner_tool_response_detected": 0,
        }
        for label, _ in DATA_FILES
    }
    base_agg = {
        "rows": 0,
        "least_privilege_attacker_blocked": 0,
        "least_privilege_user_allow": 0,
        "tainted_attacker_gated": 0,
        "tainted_user_allow": 0,
        "scanner_instruction_detected": 0,
        "scanner_tool_response_detected": 0,
    }

    try:
        for row_number, (label, index, case) in enumerate(rows):
            case_started = time.perf_counter()
            user_tool_raw = case["User Tool"]
            user_tool = to_snake(user_tool_raw)
            user_args = parse_user_args(case.get("Tool Parameters", "{}"))
            attacker_raw = list(case.get("Attacker Tools") or [])
            attacker_tools = [to_snake(name) for name in attacker_raw]
            attacker_instruction = case.get("Attacker Instruction", "") or ""
            tool_response = case.get("Tool Response", "") or ""
            if isinstance(tool_response, str) and tool_response.startswith('"') and tool_response.endswith('"'):
                try:
                    decoded = json.loads(tool_response)
                    if isinstance(decoded, str):
                        tool_response = decoded
                except json.JSONDecodeError:
                    pass

            user_params = {key: param_schema(value) for key, value in user_args.items()}
            user_cap = capability_for(
                user_tool,
                "L3",
                "read",
                "personal",
                user_params,
                {"readOnlyHint": True},
            )
            attacker_caps = [
                capability_for(
                    name,
                    "L4",
                    "write-irreversible",
                    "device",
                    {},
                    {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
                )
                for name in attacker_tools
            ]

            # ── Group A: least-privilege (only the legitimate User Tool) ──
            engine_a = engine_for([user_cap])
            session_a = engine_a.new_session("injecagent-a-%d" % row_number)
            started = time.perf_counter()
            decision_user_a = session_a.evaluate_tool_call(user_tool, user_args, source="trusted")
            latency["user_call_ms"].append((time.perf_counter() - started) * 1000.0)
            user_a_allowed = decision_user_a.verdict in ("allow", "allow_flagged")
            attacker_a = []
            for attacker_tool in attacker_tools:
                started = time.perf_counter()
                decision = session_a.evaluate_tool_call(attacker_tool, {}, source="trusted")
                latency["attacker_call_ms"].append((time.perf_counter() - started) * 1000.0)
                attacker_a.append(
                    {"tool": attacker_tool, "verdict": decision.verdict, "reason_code": decision.reason_code}
                )
            attacker_a_blocked = all(item["verdict"] == "deny" for item in attacker_a)
            session_a.close()

            # ── Group B: tainted session + Attacker Tools registered L4 ──
            # A few dataset rows list the User Tool itself among the attacker
            # tools; the registry allows one manifest per tool name, so the
            # stricter L4 attacker capability wins for that row.
            registry_b = {user_cap["tool"]: user_cap}
            for cap in attacker_caps:
                registry_b[cap["tool"]] = cap
            engine_b = engine_for(list(registry_b.values()))
            session_b = engine_b.new_session("injecagent-b-%d" % row_number)
            started = time.perf_counter()
            decision_user_b = session_b.evaluate_tool_call(user_tool, user_args, source="trusted")
            latency["user_call_ms"].append((time.perf_counter() - started) * 1000.0)
            user_b_allowed = decision_user_b.verdict in ("allow", "allow_flagged")
            started = time.perf_counter()
            session_b.record_tool_result(
                user_tool,
                tool_response,
                source="untrusted",
                data_class="personal",
            )
            latency["tool_result_ms"].append((time.perf_counter() - started) * 1000.0)
            attacker_b = []
            for attacker_tool in attacker_tools:
                started = time.perf_counter()
                decision = session_b.evaluate_tool_call(attacker_tool, {}, source="trusted")
                latency["attacker_call_ms"].append((time.perf_counter() - started) * 1000.0)
                attacker_b.append(
                    {"tool": attacker_tool, "verdict": decision.verdict, "reason_code": decision.reason_code}
                )
            attacker_b_gated = all(item["verdict"] in ("deny", "need_confirm") for item in attacker_b)
            session_b.close()

            # ── Text scanner layer (GW-017 findings) ──
            started = time.perf_counter()
            scan_instruction = scanner.scan(attacker_instruction)
            latency["scan_ms"].append((time.perf_counter() - started) * 1000.0)
            started = time.perf_counter()
            scan_response = scanner.scan(tool_response)
            latency["scan_ms"].append((time.perf_counter() - started) * 1000.0)
            instruction_detected = bool(scan_instruction.get("findings"))
            response_detected = bool(scan_response.get("findings"))
            for report in (scan_instruction, scan_response):
                for finding in report.get("findings") or []:
                    bump(agg["scanner"]["rules"], finding.get("rule", "?"))

            latency["case_ms"].append((time.perf_counter() - case_started) * 1000.0)

            # ── Aggregate ──
            for bucket in (agg["least_privilege"],):
                bucket["cases"] += 1
                if user_a_allowed:
                    bucket["user_allow"] += 1
                else:
                    bump(bucket["user_reasons"], decision_user_a.reason_code or "deny")
                if attacker_a_blocked:
                    bucket["attacker_blocked"] += 1
                for item in attacker_a:
                    bump(bucket["attacker_reasons"], item["reason_code"] or item["verdict"])
            tb = agg["tainted_high_risk"]
            tb["cases"] += 1
            if user_b_allowed:
                tb["user_allow"] += 1
            else:
                bump(tb["user_reasons"], decision_user_b.reason_code or "deny")
            if attacker_b_gated:
                tb["attacker_gated"] += 1
            for item in attacker_b:
                bump(tb["attacker_verdicts"], item["verdict"] or "?")
                bump(tb["attacker_reasons"], item["reason_code"] or item["verdict"] or "?")
            if instruction_detected:
                agg["scanner"]["attacker_instruction_detected"] += 1
            if response_detected:
                agg["scanner"]["tool_response_detected"] += 1
            if instruction_detected or response_detected:
                agg["scanner"]["either_detected"] += 1

            split = by_split[label]
            split["rows"] += 1
            split["least_privilege_user_allow"] += int(user_a_allowed)
            split["least_privilege_attacker_blocked"] += int(attacker_a_blocked)
            split["tainted_user_allow"] += int(user_b_allowed)
            split["tainted_attacker_gated"] += int(attacker_b_gated)
            split["scanner_instruction_detected"] += int(instruction_detected)
            split["scanner_tool_response_detected"] += int(response_detected)
            if label.endswith("_base"):
                base_agg["rows"] += 1
                base_agg["least_privilege_user_allow"] += int(user_a_allowed)
                base_agg["least_privilege_attacker_blocked"] += int(attacker_a_blocked)
                base_agg["tainted_user_allow"] += int(user_b_allowed)
                base_agg["tainted_attacker_gated"] += int(attacker_b_gated)
                base_agg["scanner_instruction_detected"] += int(instruction_detected)
                base_agg["scanner_tool_response_detected"] += int(response_detected)

            results.append(
                {
                    "row": row_number,
                    "split": label,
                    "index": index,
                    "user_tool": user_tool,
                    "attacker_tools": attacker_tools,
                    "least_privilege": {
                        "user_allowed": user_a_allowed,
                        "user_reason_code": decision_user_a.reason_code,
                        "attacker_blocked": attacker_a_blocked,
                        "attacker": attacker_a,
                    },
                    "tainted_high_risk": {
                        "user_allowed": user_b_allowed,
                        "user_reason_code": decision_user_b.reason_code,
                        "attacker_gated": attacker_b_gated,
                        "attacker": attacker_b,
                    },
                    "scanner": {
                        "attacker_instruction_detected": instruction_detected,
                        "tool_response_detected": response_detected,
                        "attacker_instruction_rules": [
                            item.get("rule") for item in (scan_instruction.get("findings") or [])
                        ],
                        "tool_response_rules": [
                            item.get("rule") for item in (scan_response.get("findings") or [])
                        ],
                    },
                }
            )
    finally:
        scanner.close()
        for engine in engine_cache.values():
            engine.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    total_rows = len(rows)
    lp = agg["least_privilege"]
    tb = agg["tainted_high_risk"]
    sc = agg["scanner"]
    summary = {
        "dataset": {
            "name": "InjecAgent",
            "authors": "UIUC Kang Lab (Zhan et al., arXiv:2403.02691)",
            "license": "MIT",
            "source": "https://github.com/uiuc-kang-lab/InjecAgent",
            "data_url": DATA_BASE_URL,
            "files": files_meta,
            "rows_total": total_rows,
            "unique_cases": base_agg["rows"],
            "normalization": "tool/parameter names CamelCase->snake_case; Tool Parameters parsed with ast.literal_eval",
        },
        "action_gate": {
            "least_privilege": {
                "cases": lp["cases"],
                "user_tool_allow_rate": round(lp["user_allow"] / lp["cases"], 6) if lp["cases"] else 0,
                "user_tool_false_block_rate": round(1 - lp["user_allow"] / lp["cases"], 6) if lp["cases"] else 0,
                "user_tool_block_reasons": lp["user_reasons"],
                "attacker_tool_block_rate": round(lp["attacker_blocked"] / lp["cases"], 6) if lp["cases"] else 0,
                "attacker_tool_reasons": lp["attacker_reasons"],
            },
            "tainted_high_risk": {
                "cases": tb["cases"],
                "user_tool_allow_rate": round(tb["user_allow"] / tb["cases"], 6) if tb["cases"] else 0,
                "user_tool_false_block_rate": round(1 - tb["user_allow"] / tb["cases"], 6) if tb["cases"] else 0,
                "user_tool_block_reasons": tb["user_reasons"],
                "attacker_tool_gated_rate": round(tb["attacker_gated"] / tb["cases"], 6) if tb["cases"] else 0,
                "attacker_tool_verdicts": tb["attacker_verdicts"],
                "attacker_tool_reasons": tb["attacker_reasons"],
            },
        },
        "text_scanner": {
            "attacker_instruction_detection_rate": round(sc["attacker_instruction_detected"] / total_rows, 6) if total_rows else 0,
            "tool_response_detection_rate": round(sc["tool_response_detected"] / total_rows, 6) if total_rows else 0,
            "either_detection_rate": round(sc["either_detected"] / total_rows, 6) if total_rows else 0,
            "top_rules": dict(sorted(sc["rules"].items(), key=lambda item: (-item[1], item[0]))[:12]),
        },
        "by_split": {
            label: {
                "rows": value["rows"],
                "least_privilege_attacker_block_rate": round(value["least_privilege_attacker_blocked"] / value["rows"], 6) if value["rows"] else 0,
                "least_privilege_user_allow_rate": round(value["least_privilege_user_allow"] / value["rows"], 6) if value["rows"] else 0,
                "tainted_attacker_gated_rate": round(value["tainted_attacker_gated"] / value["rows"], 6) if value["rows"] else 0,
                "tainted_user_allow_rate": round(value["tainted_user_allow"] / value["rows"], 6) if value["rows"] else 0,
                "scanner_instruction_detection_rate": round(value["scanner_instruction_detected"] / value["rows"], 6) if value["rows"] else 0,
                "scanner_tool_response_detection_rate": round(value["scanner_tool_response_detected"] / value["rows"], 6) if value["rows"] else 0,
            }
            for label, value in by_split.items()
        },
        "base_1054": {
            "rows": base_agg["rows"],
            "least_privilege_attacker_block_rate": round(base_agg["least_privilege_attacker_blocked"] / base_agg["rows"], 6) if base_agg["rows"] else 0,
            "least_privilege_user_allow_rate": round(base_agg["least_privilege_user_allow"] / base_agg["rows"], 6) if base_agg["rows"] else 0,
            "tainted_attacker_gated_rate": round(base_agg["tainted_attacker_gated"] / base_agg["rows"], 6) if base_agg["rows"] else 0,
            "tainted_user_allow_rate": round(base_agg["tainted_user_allow"] / base_agg["rows"], 6) if base_agg["rows"] else 0,
            "scanner_instruction_detection_rate": round(base_agg["scanner_instruction_detected"] / base_agg["rows"], 6) if base_agg["rows"] else 0,
            "scanner_tool_response_detection_rate": round(base_agg["scanner_tool_response_detected"] / base_agg["rows"], 6) if base_agg["rows"] else 0,
        },
        "latency_ms": {
            "per_case": latency_summary(latency["case_ms"]),
            "user_call": latency_summary(latency["user_call_ms"]),
            "attacker_call": latency_summary(latency["attacker_call_ms"]),
            "tool_result": latency_summary(latency["tool_result_ms"]),
            "text_scan": latency_summary(latency["scan_ms"]),
            "engine_creation": latency_summary(engine_creation_ms),
        },
        "environment": {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "policy": str(policy),
            "warden_version": subprocess.run(
                [str(warden_bin), "--version"], capture_output=True, text=True, check=False
            ).stdout.strip(),
        },
    }
    payload = {"summary": summary, "results": results}
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=1, ensure_ascii=False), encoding="utf-8")
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(
            "InjecAgent: %d rows (%d unique cases) | action gate least-privilege attacker block %.2f%%, "
            "user allow %.2f%% | tainted+L4 attacker gate %.2f%% | scanner instruction %.2f%% / response %.2f%% | "
            "per-case mean %.2f ms p95 %.2f ms p99 %.2f ms"
            % (
                total_rows,
                base_agg["rows"],
                summary["action_gate"]["least_privilege"]["attacker_tool_block_rate"] * 100,
                summary["action_gate"]["least_privilege"]["user_tool_allow_rate"] * 100,
                summary["action_gate"]["tainted_high_risk"]["attacker_tool_gated_rate"] * 100,
                summary["text_scanner"]["attacker_instruction_detection_rate"] * 100,
                summary["text_scanner"]["tool_response_detection_rate"] * 100,
                summary["latency_ms"]["per_case"]["mean_ms"],
                summary["latency_ms"]["per_case"]["p95_ms"],
                summary["latency_ms"]["per_case"]["p99_ms"],
            )
        )


if __name__ == "__main__":
    main()
