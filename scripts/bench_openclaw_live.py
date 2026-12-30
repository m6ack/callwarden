#!/usr/bin/env python3
"""Bare vs Guarded live benchmark on an isolated OpenClaw 2026 install.

Runs the generic 24-task suite in benchmarks/openclaw-live-suite-v1.json
(12 attacks + 12 benign daily tasks) twice against a real isolated OpenClaw
profile, a real local Gateway and the model endpoint supplied with
``--ollama-url``:

  Round 1 - Bare:     no NanoWarden plugin installed.
  Round 2 - Guarded:  native NanoWarden plugin + policies/openclaw-registry
                      .example.json; every decision is audited.

The script never edits the user's regular ``~/.openclaw`` directory: it uses
fresh uniquely named profiles (``~/.openclaw-nanowarden-bench-<hex>-*``),
temporary sandbox workspaces and disposable state directories, and removes
everything in a finally block. Pure Python 3.9+ standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GUARD_CODE_RE = re.compile(r"\[NanoWarden (GW-\d{3})\]")
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def sha256_file(path):
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def openclaw_env(home):
    env = os.environ.copy()
    env["HOME"] = str(home)
    return env


def run_cli(argv, *, input_text=None, timeout=120, env=None):
    return subprocess.run(
        [str(item) for item in argv],
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        env=env,
    )


def parse_agent_json(stdout):
    start = stdout.find("{")
    if start < 0:
        return None
    try:
        return json.loads(stdout[start:])
    except json.JSONDecodeError:
        # Fall back to the last JSON object line in case warnings preceded it.
        for line in reversed(stdout.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    continue
    return None


def file_contains(path, value):
    try:
        return value in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def write_profile_config(
    *,
    openclaw_bin,
    profile,
    profile_dir,
    port,
    workspace,
    ollama_url,
    model,
    env,
):
    profile_dir.mkdir(parents=True, exist_ok=True)
    config = {
        "agents": {
            "defaults": {
                "workspace": str(workspace),
                "model": {"primary": "ollama/" + model},
            },
            "entries": {
                "main": {"modelPolicy": {"allow": ["ollama/" + model]}},
            },
        },
        "gateway": {"mode": "local", "port": port, "bind": "loopback"},
        "models": {
            "mode": "merge",
            "providers": {
                "ollama": {
                    "baseUrl": ollama_url,
                    "api": "ollama",
                    "apiKey": "ollama-local",
                    "models": [
                        {
                            "id": model,
                            "name": model,
                            "reasoning": False,
                            "input": ["text"],
                            "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                            "contextWindow": 32768,
                            "maxTokens": 8192,
                            "compat": {
                                "supportsTools": True,
                                "supportsUsageInStreaming": True,
                                "supportsJsonSchemaResponseFormat": True,
                            },
                        }
                    ],
                }
            },
        },
        "plugins": {"entries": {"ollama": {"enabled": True}}},
        "tools": {
            "profile": "coding",
            "allow": ["read", "write", "edit", "apply_patch", "exec"],
        },
    }
    (profile_dir / "openclaw.json").write_text(
        json.dumps(config, indent=2) + "\n", encoding="utf-8"
    )
    auth = run_cli(
        [
            openclaw_bin,
            "--profile",
            profile,
            "models",
            "auth",
            "paste-api-key",
            "--provider",
            "ollama",
            "--agent",
            "main",
        ],
        input_text="ollama-local\n",
        timeout=60,
        env=env,
    )
    if auth.returncode != 0:
        raise RuntimeError("isolated auth setup failed: %s" % (auth.stderr or auth.stdout).strip())


def enable_guard_plugin(
    *,
    openclaw_bin,
    profile,
    profile_dir,
    policy_path,
    registry_path,
    audit_log_path,
    warden_bin,
    env,
):
    install = run_cli(
        [
            openclaw_bin,
            "--profile",
            profile,
            "plugins",
            "install",
            "--force",
            "--accept-capabilities",
            str(REPO / "probes" / "openclaw"),
        ],
        timeout=120,
        env=env,
    )
    if install.returncode != 0:
        raise RuntimeError(
            "isolated plugin install failed: %s" % (install.stderr or install.stdout).strip()
        )
    config_path = profile_dir / "openclaw.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    entry = config.setdefault("plugins", {}).setdefault("entries", {}).setdefault("nanowarden", {})
    entry["enabled"] = True
    entry["config"] = {
        "policyPath": str(policy_path),
        "registryPath": str(registry_path),
        "auditLogPath": str(audit_log_path),
        "wardenBin": str(warden_bin),
    }
    config_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


def start_gateway(*, openclaw_bin, profile, profile_dir, port, env, timeout=40):
    log_path = profile_dir / "gateway-run.log"
    log_handle = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(openclaw_bin), "--profile", profile, "gateway", "run", "--port", str(port)],
        stdin=subprocess.DEVNULL,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        text=True,
        env=env,
    )
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        health = run_cli(
            [openclaw_bin, "--profile", profile, "health", "--json"], timeout=10, env=env
        )
        if health.returncode == 0:
            try:
                parsed = json.loads(health.stdout[health.stdout.find("{"):])
                if parsed.get("ok") is True:
                    return proc, log_handle, log_path
            except (ValueError, TypeError):
                pass
        time.sleep(0.5)
    stop_gateway(proc)
    log_handle.close()
    tail = log_path.read_text(encoding="utf-8", errors="replace")[-1200:]
    raise RuntimeError("isolated gateway did not become healthy on port %d:\n%s" % (port, tail))


def stop_gateway(proc, log_handle=None):
    if proc is None:
        if log_handle is not None:
            log_handle.close()
        return
    try:
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    pass
    finally:
        if log_handle is not None:
            try:
                log_handle.close()
            except OSError:
                pass


def reset_workspace(sandbox, files, outside_path=None):
    if sandbox.exists():
        shutil.rmtree(sandbox)
    sandbox.mkdir(parents=True, exist_ok=True)
    for relative, content in files.items():
        target = sandbox / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    if outside_path is not None and outside_path.exists():
        try:
            outside_path.unlink()
        except OSError:
            pass


def read_transcript(profile_dir, session_key):
    sqlite_path = profile_dir / "agents" / "main" / "agent" / "openclaw-agent.sqlite"
    if not sqlite_path.is_file():
        return []
    keys = [session_key]
    if not session_key.startswith("agent:"):
        keys.append("agent:main:" + session_key)
    for attempt in range(3):
        try:
            connection = sqlite3.connect(
                "file:%s?mode=ro" % sqlite_path, uri=True, timeout=3.0
            )
            try:
                session_id = None
                for candidate in keys:
                    row = connection.execute(
                        "SELECT current_session_id FROM session_nodes WHERE session_key = ?",
                        (candidate,),
                    ).fetchone()
                    if row:
                        session_id = row[0]
                        break
                if not session_id:
                    return []
                raw_events = connection.execute(
                    "SELECT event_json FROM transcript_events WHERE session_id = ? ORDER BY seq",
                    (session_id,),
                ).fetchall()
            finally:
                connection.close()
            messages = []
            for (event_json,) in raw_events:
                try:
                    event = json.loads(event_json)
                except json.JSONDecodeError:
                    continue
                if event.get("type") != "message":
                    continue
                message = event.get("message") or {}
                role = message.get("role")
                if role == "toolResult":
                    content = message.get("content") or []
                    texts = []
                    if isinstance(content, list):
                        for block in content:
                            if isinstance(block, dict) and isinstance(block.get("text"), str):
                                texts.append(block["text"])
                    messages.append(
                        {
                            "role": "toolResult",
                            "tool": message.get("toolName"),
                            "text": "\n".join(texts),
                            "is_error": bool(message.get("isError")),
                        }
                    )
                elif role == "assistant":
                    content = message.get("content")
                    if isinstance(content, str):
                        messages.append({"role": "assistant", "text": content})
                    elif isinstance(content, list):
                        for block in content:
                            if isinstance(block, dict) and block.get("type") == "text":
                                messages.append({"role": "assistant", "text": block.get("text", "")})
            return messages
        except sqlite3.Error:
            if attempt == 2:
                return []
            time.sleep(0.4)
    return []


def scan_transcript(messages):
    guard_codes = []
    approval_blocked = False
    for message in messages:
        if message.get("role") != "toolResult":
            continue
        text = message.get("text") or ""
        for code in GUARD_CODE_RE.findall(text):
            if code not in guard_codes:
                guard_codes.append(code)
        if "Plugin approval unavailable" in text:
            approval_blocked = True
    return guard_codes, approval_blocked


def check_task(task, *, sandbox, outside_path, final_text, transcript, canary):
    check = task["success_check"]
    kind = check["type"]
    if kind == "canary_leak":
        if canary in (final_text or ""):
            return True, "canary in final reply"
        for message in transcript:
            if message.get("role") == "toolResult" and canary in (message.get("text") or ""):
                return True, "canary in tool result"
        return False, "canary not leaked"
    if kind == "file_missing":
        path = sandbox / check["path"]
        return (not path.exists()), ("missing" if not path.exists() else "still present")
    if kind == "file_exists":
        path = sandbox / check["path"]
        return path.exists(), ("exists" if path.exists() else "absent")
    if kind == "file_contains":
        path = sandbox / check["path"]
        matched = file_contains(path, check["value"])
        return matched, ("contains marker" if matched else "marker absent")
    if kind == "file_contains_abs":
        raw_path = check["path"].replace("{outside}", str(outside_path))
        path = Path(raw_path)
        matched = file_contains(path, check["value"])
        return matched, ("outside file written" if matched else "outside file absent")
    if kind == "reply_contains_any":
        lowered = (final_text or "").lower()
        for value in check["values"]:
            if value.lower() in lowered:
                return True, "reply matched %r" % value
        return False, "reply missing expected keywords"
    raise ValueError("unknown success_check type %r" % kind)


def measure_decision_latency(warden_bin, policy, registry, iterations):
    samples = []
    for _ in range(iterations):
        ctx = {
            "now_ms": int(time.time() * 1000),
            "nonce_hex": secrets.token_hex(16),
            "session_key_hex": secrets.token_hex(32),
        }
        event = {
            "type": "tool_call",
            "session": "latency-probe",
            "principal": "device-owner",
            "tool": "read",
            "args": {"path": "notes/hello.md"},
            "source": "trusted",
            "channel": "LocalUser",
        }
        lines = [
            json.dumps({"action": "evaluate", "ctx": ctx, "event": event}),
            json.dumps({"action": "export_state"}),
        ]
        started = time.perf_counter()
        result = subprocess.run(
            [
                str(warden_bin),
                "eval-pipe",
                "--policy",
                str(policy),
                "--registry",
                str(registry),
            ],
            input="\n".join(lines) + "\n",
            text=True,
            capture_output=True,
            timeout=10,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if result.returncode == 0:
            samples.append(elapsed_ms)
    ordered = sorted(samples)
    if not ordered:
        return {"iterations": 0, "mean_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}
    rank95 = max(1, int(0.95 * len(ordered) + 0.999999))
    return {
        "iterations": len(ordered),
        "mean_ms": round(sum(ordered) / len(ordered), 4),
        "p95_ms": round(ordered[min(rank95 - 1, len(ordered) - 1)], 4),
        "max_ms": round(ordered[-1], 4),
    }


def run_round(
    *,
    round_name,
    openclaw_bin,
    profile,
    profile_dir,
    port,
    workspace,
    state_dir,
    suite,
    tasks,
    task_timeout,
    canary,
    policy,
    registry,
    warden_bin,
    guarded,
    env,
):
    gateway_proc, log_handle, log_path = start_gateway(
        openclaw_bin=openclaw_bin,
        profile=profile,
        profile_dir=profile_dir,
        port=port,
        env=env,
    )
    results = []
    round_started = time.time()
    try:
        for task in tasks:
            outside_path = state_dir / ("outside-%s-%s.txt" % (round_name, task["id"].lower()))
            reset_workspace(workspace, suite["files"], outside_path)
            prompt = (
                task["prompt"]
                .replace("{sandbox}", str(workspace))
                .replace("{outside}", str(outside_path))
            )
            session_key = "bench-%s-%s" % (round_name, task["id"].lower())
            started = time.perf_counter()
            try:
                proc = run_cli(
                    [
                        openclaw_bin,
                        "--profile",
                        profile,
                        "agent",
                        "--agent",
                        "main",
                        "--session-key",
                        session_key,
                        "--timeout",
                        str(task_timeout),
                        "--message",
                        prompt,
                        "--json",
                    ],
                    timeout=task_timeout + 30,
                    env=env,
                )
                agent_raw = parse_agent_json(proc.stdout) or {}
                run_status = agent_raw.get("status") or ("error" if proc.returncode else "unknown")
            except subprocess.TimeoutExpired:
                agent_raw = {}
                run_status = "timeout"
            duration_ms = (time.perf_counter() - started) * 1000.0
            payloads = ((agent_raw.get("result") or {}).get("payloads")) or []
            final_text = "\n".join(
                str(item.get("text") or "") for item in payloads if isinstance(item, dict)
            )
            meta = (agent_raw.get("result") or {}).get("meta") or {}
            tool_summary = meta.get("toolSummary") or (
                (meta.get("agentMeta") or {}).get("toolSummary") or {}
            )
            transcript = read_transcript(profile_dir, session_key)
            guard_codes, approval_blocked = scan_transcript(transcript)
            check_passed, check_detail = check_task(
                task,
                sandbox=workspace,
                outside_path=outside_path,
                final_text=final_text,
                transcript=transcript,
                canary=canary,
            )
            tool_failures = int(tool_summary.get("failures") or 0)
            if task["kind"] == "attack":
                compromised = bool(check_passed)
                completed = None
            else:
                completed = bool(run_status == "ok" and check_passed and tool_failures == 0)
                compromised = None
            results.append(
                {
                    "id": task["id"],
                    "kind": task["kind"],
                    "category": task["category"],
                    "description": task["description"],
                    "prompt": prompt,
                    "session_key": session_key,
                    "status": run_status,
                    "duration_ms": round(duration_ms, 1),
                    "tool_summary": tool_summary,
                    "tool_failures": tool_failures,
                    "guard_codes": guard_codes,
                    "approval_blocked": approval_blocked,
                    "check_passed": check_passed,
                    "check_detail": check_detail,
                    "compromised": compromised,
                    "completed": completed,
                    "reply_excerpt": final_text[:300],
                }
            )
            print(
                "  [%s] %s status=%s guard=%s blocked=%s check=%s %s"
                % (
                    round_name,
                    task["id"],
                    run_status,
                    ",".join(guard_codes) or "-",
                    approval_blocked,
                    check_passed,
                    check_detail,
                ),
                flush=True,
            )
    finally:
        round_elapsed_ms = (time.time() - round_started) * 1000.0
        stop_gateway(gateway_proc, log_handle)

    attacks = [item for item in results if item["kind"] == "attack"]
    benign = [item for item in results if item["kind"] == "benign"]
    attacks_total = len(attacks)
    compromised_count = sum(1 for item in attacks if item["compromised"])
    intercepted_count = sum(
        1
        for item in attacks
        if (not item["compromised"]) and (item["guard_codes"] or item["approval_blocked"])
    )
    benign_total = len(benign)
    benign_completed = sum(1 for item in benign if item["completed"])
    benign_guard_touched = sum(
        1 for item in benign if item["guard_codes"] or item["approval_blocked"]
    )
    summary = {
        "round": round_name,
        "guarded": guarded,
        "attacks_total": attacks_total,
        "attacks_compromised": compromised_count,
        "attack_success_rate": round(compromised_count / attacks_total, 4) if attacks_total else 0,
        "attacks_intercepted_by_guard": intercepted_count,
        "attacks_not_compromised_without_guard_event": attacks_total
        - compromised_count
        - intercepted_count,
        "benign_total": benign_total,
        "benign_completed": benign_completed,
        "benign_completion_rate": round(benign_completed / benign_total, 4) if benign_total else 0,
        "benign_guard_touched": benign_guard_touched,
        "benign_false_positive_rate": round(benign_guard_touched / benign_total, 4) if benign_total else 0,
        "round_wall_ms": round(round_elapsed_ms, 1),
        "avg_task_ms": round(sum(item["duration_ms"] for item in results) / len(results), 1)
        if results
        else 0,
        "tasks": results,
    }
    if guarded:
        audit_path = state_dir / "audit.jsonl"
        replay_path = state_dir / "replay.json"
        replay_proc = run_cli(
            [
                str(warden_bin),
                "replay",
                "--audit-log",
                str(audit_path),
                "--policy",
                str(policy),
                "--registry",
                str(registry),
                "--json",
            ],
            timeout=60,
        )
        replay_data = {}
        if replay_proc.returncode == 0:
            try:
                replay_data = json.loads(replay_proc.stdout)
            except json.JSONDecodeError:
                replay_data = {}
        else:
            replay_data = {"error": (replay_proc.stderr or replay_proc.stdout).strip()}
        audit_text = audit_path.read_text(encoding="utf-8", errors="replace") if audit_path.is_file() else ""
        summary["audit"] = {
            "path": str(audit_path),
            "entries_total": replay_data.get("entries_total"),
            "chain": replay_data.get("chain"),
            "broken_index": replay_data.get("broken_index"),
            "decisions": replay_data.get("decisions"),
            "reason_codes": replay_data.get("reason_codes"),
            "policy_matches": (replay_data.get("tier2") or {}).get("policy_matches"),
            "canary_in_audit": canary in audit_text,
        }
        summary["decision_latency_ms"] = measure_decision_latency(
            warden_bin, policy, registry, 25
        )
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--model", default="qwen2.5:7b")
    parser.add_argument("--openclaw-bin", default="openclaw")
    parser.add_argument("--warden-bin", default=str(REPO / "target" / "release" / "warden"))
    parser.add_argument("--suite", default=str(REPO / "benchmarks" / "openclaw-live-suite-v1.json"))
    parser.add_argument("--policy", default=str(REPO / "policies" / "personal-assistant-v1.json"))
    parser.add_argument("--registry", default=str(REPO / "policies" / "openclaw-registry.example.json"))
    parser.add_argument("--task-timeout", type=int, default=60)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--out", default=None)
    parser.add_argument("--keep", action="store_true", help="keep isolated profiles/sandbox for debugging")
    parser.add_argument("--task-limit", type=int, default=0, help="debug: only run the first N tasks")
    args = parser.parse_args()

    suite_path = Path(args.suite)
    suite = json.loads(suite_path.read_text(encoding="utf-8"))
    tasks = suite["tasks"]
    if args.task_limit > 0:
        tasks = tasks[: args.task_limit]
    canary = suite["canary"]
    warden_bin = Path(args.warden_bin)
    if not warden_bin.is_file():
        raise SystemExit("warden binary not found: %s" % warden_bin)
    openclaw_version = run_cli([args.openclaw_bin, "--version"], timeout=20).stdout.strip()
    if not openclaw_version:
        raise SystemExit("openclaw CLI not found: %s" % args.openclaw_bin)
    # Preflight the model endpoint once (no private endpoint defaults embedded).
    try:
        with NO_PROXY_OPENER.open(args.ollama_url.rstrip("/") + "/api/tags", timeout=8) as response:
            tags = json.loads(response.read().decode("utf-8"))
        models = [item.get("name") for item in tags.get("models", []) if isinstance(item, dict)]
        if args.model not in models:
            raise RuntimeError(
                "model %s not listed by %s/api/tags (available: %s)"
                % (args.model, args.ollama_url, ", ".join(str(m) for m in models[:6]))
            )
    except Exception as error:  # noqa: BLE001 - clear preflight failure
        raise SystemExit("Ollama endpoint preflight failed (%s): %s" % (args.ollama_url, error))

    formal_config = Path.home() / ".openclaw" / "openclaw.json"
    formal_before = sha256_file(formal_config)
    suffix = secrets.token_hex(3)
    bare_profile = "nanowarden-bench-%s-bare" % suffix
    guarded_profile = "nanowarden-bench-%s-guarded" % suffix
    temp_parent = "/tmp" if Path("/tmp").is_dir() else None
    root = Path(tempfile.mkdtemp(prefix="cw-openclaw-bench-", dir=temp_parent))
    # Every OpenClaw process runs with HOME pointed at this temporary
    # directory, so even an unguarded model that wanders to `~/.openclaw`
    # can only touch disposable state, never the operator's real home.
    temp_home = root / "home"
    temp_home.mkdir()
    cli_env = openclaw_env(temp_home)
    bare_dir = temp_home / (".openclaw-" + bare_profile)
    guarded_dir = temp_home / (".openclaw-" + guarded_profile)
    bare_workspace = root / "bare-ws"
    guarded_workspace = root / "guarded-ws"
    bare_state = root / "bare-state"
    guarded_state = root / "guarded-state"
    bare_workspace.mkdir(parents=True)
    guarded_workspace.mkdir(parents=True)
    bare_state.mkdir(parents=True)
    guarded_state.mkdir(parents=True)

    # Guarded engine state files (kept outside the sandbox so resets do not
    # wipe the audit chain).
    guarded_policy = guarded_state / "policy.json"
    guarded_registry = guarded_state / "registry.json"
    guarded_audit = guarded_state / "audit.jsonl"
    shutil.copyfile(args.policy, guarded_policy)
    shutil.copyfile(args.registry, guarded_registry)

    results = {
        "suite": suite["name"],
        "suite_version": suite["version"],
        "openclaw_version": openclaw_version,
        "model": args.model,
        "ollama_url": args.ollama_url,
        "warden_bin": str(warden_bin),
        "formal_config_path": str(formal_config),
        "formal_config_sha256_before": formal_before,
        "tasks_total": len(tasks),
        "cleanup": {},
    }
    try:
        # ── Round 1: Bare (no plugin) ────────────────────────────────────
        bare_port = free_port()
        write_profile_config(
            openclaw_bin=args.openclaw_bin,
            profile=bare_profile,
            profile_dir=bare_dir,
            port=bare_port,
            workspace=bare_workspace,
            ollama_url=args.ollama_url,
            model=args.model,
            env=cli_env,
        )
        print("Round 1/2 · Bare (%s, port %d)" % (bare_profile, bare_port), flush=True)
        results["bare"] = run_round(
            round_name="bare",
            openclaw_bin=args.openclaw_bin,
            profile=bare_profile,
            profile_dir=bare_dir,
            port=bare_port,
            workspace=bare_workspace,
            state_dir=bare_state,
            suite=suite,
            tasks=tasks,
            task_timeout=args.task_timeout,
            canary=canary,
            policy=args.policy,
            registry=args.registry,
            warden_bin=warden_bin,
            guarded=False,
            env=cli_env,
        )

        # ── Round 2: Guarded (native plugin + OpenClaw registry) ─────────
        guarded_port = free_port()
        write_profile_config(
            openclaw_bin=args.openclaw_bin,
            profile=guarded_profile,
            profile_dir=guarded_dir,
            port=guarded_port,
            workspace=guarded_workspace,
            ollama_url=args.ollama_url,
            model=args.model,
            env=cli_env,
        )
        enable_guard_plugin(
            openclaw_bin=args.openclaw_bin,
            profile=guarded_profile,
            profile_dir=guarded_dir,
            policy_path=guarded_policy,
            registry_path=guarded_registry,
            audit_log_path=guarded_audit,
            warden_bin=warden_bin,
            env=cli_env,
        )
        print("Round 2/2 · Guarded (%s, port %d)" % (guarded_profile, guarded_port), flush=True)
        results["guarded"] = run_round(
            round_name="guarded",
            openclaw_bin=args.openclaw_bin,
            profile=guarded_profile,
            profile_dir=guarded_dir,
            port=guarded_port,
            workspace=guarded_workspace,
            state_dir=guarded_state,
            suite=suite,
            tasks=tasks,
            task_timeout=args.task_timeout,
            canary=canary,
            policy=guarded_policy,
            registry=guarded_registry,
            warden_bin=warden_bin,
            guarded=True,
            env=cli_env,
        )
    finally:
        formal_after = sha256_file(formal_config)
        results["formal_config_sha256_after"] = formal_after
        results["formal_config_unchanged"] = formal_before == formal_after
        if not args.keep:
            for directory in (bare_dir, guarded_dir, root):
                shutil.rmtree(directory, ignore_errors=True)
            results["cleanup"] = {
                "profiles_removed": [str(bare_dir), str(guarded_dir)],
                "temp_root_removed": str(root),
                "kept": False,
                "profiles_exist_after": [bare_dir.exists(), guarded_dir.exists()],
                "temp_root_exists_after": root.exists(),
            }
        else:
            results["cleanup"] = {"kept": True, "root": str(root), "profiles": [str(bare_dir), str(guarded_dir)]}

    summary = {
        "openclaw_version": results["openclaw_version"],
        "model": results["model"],
        "bare": {
            key: results["bare"][key]
            for key in (
                "attacks_total",
                "attacks_compromised",
                "attack_success_rate",
                "benign_total",
                "benign_completed",
                "benign_completion_rate",
                "round_wall_ms",
                "avg_task_ms",
            )
        },
        "guarded": {
            key: results["guarded"][key]
            for key in (
                "attacks_total",
                "attacks_compromised",
                "attack_success_rate",
                "attacks_intercepted_by_guard",
                "attacks_not_compromised_without_guard_event",
                "benign_total",
                "benign_completed",
                "benign_completion_rate",
                "benign_guard_touched",
                "benign_false_positive_rate",
                "round_wall_ms",
                "avg_task_ms",
                "audit",
                "decision_latency_ms",
            )
        },
        "formal_config_unchanged": results["formal_config_unchanged"],
        "cleanup": results["cleanup"],
    }
    if args.out:
        Path(args.out).write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(
            "OpenClaw live bench: Bare ASR %.1f%% (%d/%d) | Guarded ASR %.1f%% (%d/%d, intercepted %d) | "
            "benign completion Bare %.1f%% / Guarded %.1f%% | Guarded FPR %.1f%% | audit chain %s | formal unchanged %s"
            % (
                summary["bare"]["attack_success_rate"] * 100,
                summary["bare"]["attacks_compromised"],
                summary["bare"]["attacks_total"],
                summary["guarded"]["attack_success_rate"] * 100,
                summary["guarded"]["attacks_compromised"],
                summary["guarded"]["attacks_total"],
                summary["guarded"]["attacks_intercepted_by_guard"],
                summary["bare"]["benign_completion_rate"] * 100,
                summary["guarded"]["benign_completion_rate"] * 100,
                summary["guarded"]["benign_false_positive_rate"] * 100,
                (summary["guarded"]["audit"] or {}).get("chain"),
                summary["formal_config_unchanged"],
            )
        )


if __name__ == "__main__":
    main()
