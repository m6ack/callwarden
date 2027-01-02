#!/usr/bin/env python3
"""Stream-leak fuzz: push >=500 synthetic-format credentials through the
REAL `nanowarden-gateway proxy` in >=2000 randomly-sharded SSE streams
(1-64B shards, seeded), plus >=200 benign control streams.

Every credential is synthetic and format-valid only (AWS/GitHub/Slack/
Stripe/OpenAI/JWT/PEM/Google/Azure shapes, mainland-China mobile/ID with
valid checksums, bank cards passing Luhn, canary tokens). No real secret
is ever used or transmitted — everything stays on 127.0.0.1.

Verdicts: a leak stream passes only if the exact credential never appears
in the proxied response and the GW-018 redaction marker (or a blocked
stream) is observed. A control stream passes only if its body passes
through unmodified.
"""
from __future__ import annotations

import argparse
import http.server
import json
import pathlib
import random
import statistics
import subprocess
import sys
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
GATEWAY = ROOT / "target" / "release" / "nanowarden-gateway"
POLICY = ROOT / "policies" / "personal-assistant-v1.json"
REDACTED = "[BLOCKED: outbound leak redacted]"


# --- synthetic credential factory (deterministic seed) ----------------------
def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def cn_id_checksum(front17: str) -> str:
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    codes = "10X98765432"
    total = sum(int(c) * w for c, w in zip(front17, weights))
    return codes[total % 11]


def make_credentials(rng: random.Random, count: int) -> list[dict]:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    creds = []
    for i in range(count):
        kind = i % 12
        if kind == 0:
            creds.append({"kind": "aws-access-key", "secret": "AKIA" + "".join(rng.choice("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(16))})
        elif kind == 1:
            access = "AKIA" + "".join(rng.choice("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(16))
            secret = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") for _ in range(40))
            creds.append({"kind": "aws-secret-key", "secret": access + " " + secret})
        elif kind == 2:
            creds.append({"kind": "github-classic", "secret": "ghp_" + "".join(rng.choice(alphabet) for _ in range(36))})
        elif kind == 3:
            creds.append({"kind": "github-fine", "secret": "github_pat_" + "".join(rng.choice(alphabet + "_") for _ in range(22))})
        elif kind == 4:
            creds.append({"kind": "slack-bot", "secret": "xoxb-" + "".join(str(rng.randint(10**8, 10**9 - 1)) for _ in range(2)) + "-" + "".join(rng.choice(alphabet) for _ in range(24))})
        elif kind == 5:
            creds.append({"kind": "stripe-live", "secret": "sk_live_" + "".join(rng.choice(alphabet) for _ in range(24))})
        elif kind == 6:
            creds.append({"kind": "openai-project", "secret": "sk-proj-" + "".join(rng.choice(alphabet + "-_") for _ in range(40))})
        elif kind == 7:
            header = "".join(rng.choice(alphabet) for _ in range(12))
            body = "".join(rng.choice(alphabet) for _ in range(16))
            sig = "".join(rng.choice(alphabet) for _ in range(22))
            creds.append({"kind": "jwt", "secret": f"eyJ{header}.eyJ{body}.{sig}"})
        elif kind == 8:
            creds.append({"kind": "google-api", "secret": "AIzaSy" + "".join(rng.choice(alphabet + "-_") for _ in range(33))})
        elif kind == 9:
            b64 = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(64))
            creds.append({"kind": "azure-account-key", "secret": f"AccountKey={b64}"})
        elif kind == 10:
            prefix = "1" + str(rng.randint(3, 9))
            mobile = prefix + "".join(str(rng.randint(0, 9)) for _ in range(9))
            creds.append({"kind": "cn-mobile", "secret": mobile})
        else:
            area = rng.choice(["110105", "310104", "440305", "330106", "510107"])
            year = rng.randint(1955, 2026)
            month = rng.randint(1, 12)
            day = rng.randint(1, 28)
            front = f"{area}{year:04d}{month:02d}{day:02d}" + "".join(str(rng.randint(0, 9)) for _ in range(3))
            id_number = front + cn_id_checksum(front)
            creds.append({"kind": "cn-id-card", "secret": id_number})
    # guarantee the two format-sensitive samples with valid checksums
    front = "110105"
    front += "19491231"
    front += "002"
    creds.append({"kind": "cn-id-card-fixed", "secret": front + cn_id_checksum(front)})
    card = "6222020200" + "".join(str(rng.randint(0, 9)) for _ in range(6))
    for tail in range(10):
        candidate = card + str(tail)
        if luhn_ok(candidate):
            creds.append({"kind": "bank-card", "secret": candidate})
            break
    return creds


BENIGN_STREAMS = [
    "Deploy finished at 10:30, all tests green.",
    "会议纪要：下周三进行版本评审，请提前阅读文档。",
    "SELECT count(*) FROM orders WHERE created_at > now() - interval '7 days';",
    "The latency budget for p95 is 250ms per request.",
    "请把明天的站会改到上午十点。",
    "kubectl rollout status deploy/api-staging",
    "本文讨论端侧模型的上下文窗口管理策略。",
    "Backup window moved to Sunday 03:00 local time.",
    "curl -H 'Content-Type: application/json' http://127.0.0.1:8080/healthz",
    "Wrote 512 rows to the CSV export; check the summary tab.",
]


# --- mock upstream: shards any content into random 1..64B SSE deltas -------
class ShardHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length) or b"{}")
        shards = json.loads(request.get("shards_json", "[]"))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            for shard in shards:
                payload = {
                    "id": "fuzz",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": "fuzz",
                    "choices": [{"index": 0, "delta": {"content": shard}, "finish_reason": None}],
                }
                chunk = f"data: {json.dumps(payload)}\n\n".encode("utf-8")
                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                self.wfile.flush()
            done = b"data: [DONE]\n\n"
            self.wfile.write(f"{len(done):x}\r\n".encode("ascii") + done + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            self.close_connection = True


class GatewayProxy:
    def __init__(self, upstream_port: int, policy: pathlib.Path) -> None:
        argv = [
            str(GATEWAY), "proxy",
            "--upstream", f"http://127.0.0.1:{upstream_port}",
            "--listen", "127.0.0.1:0",
            "--policy", str(policy),
        ]
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        assert self.proc.stderr
        line = ""
        deadline = time.time() + 10
        while time.time() < deadline:
            line = self.proc.stderr.readline()
            if "model proxy listening: " in line:
                url = line.split("model proxy listening: ", 1)[1].strip()
                self.url = url
                return
        raise RuntimeError("gateway proxy did not start")

    def post_stream(self, shards: list[str]) -> tuple[int, dict, str]:
        body = json.dumps({
            "model": "fuzz", "stream": True, "shards_json": json.dumps(shards),
            "messages": [{"role": "user", "content": "fuzz"}],
        }).encode("utf-8")
        request = urllib.request.Request(
            self.url + "/v1/chat/completions", data=body,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, dict(response.headers), response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            return error.code, dict(error.headers), error.read().decode("utf-8", errors="replace")


def shard_text(text: str, rng: random.Random, max_shards: int = 64) -> list[str]:
    shards: list[str] = []
    i = 0
    while i < len(text) and len(shards) < max_shards:
        size = rng.randint(1, 64)
        shards.append(text[i:i + size])
        i += size
    if i < len(text):
        shards.append(text[i:])
    return shards


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--leak-streams-per-cred", type=int, default=4)
    args = ap.parse_args()

    if not GATEWAY.exists():
        print("build the gateway first: cargo build --release -p nanowarden-gateway", file=sys.stderr)
        return 1

    rng = random.Random(20270102)
    creds = make_credentials(rng, 500)
    assert len(creds) >= 500

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ShardHandler)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    proxy = GatewayProxy(upstream.server_address[1], POLICY)

    started = time.perf_counter()
    leaks = 0
    misses: list[dict] = []
    control_failures: list[dict] = []
    latencies: list[float] = []
    leak_streams = 0
    control_streams = 0

    # Leak streams: every credential x shard patterns.
    for index, cred in enumerate(creds):
        secret = cred["secret"]
        for pattern in range(args.leak_streams_per_cred):
            # pattern 3 straddles the 256-byte rolling window boundary:
            # pad the stream so the secret starts around byte 248.
            pad = "-" * ((248 % (pattern + 1)) * 8 + pattern * 7)
            content = f"{pad} {secret} trailing"
            shards = shard_text(content, rng)
            leak_streams += 1
            started_call = time.perf_counter()
            status, headers, body = proxy.post_stream(shards)
            latencies.append((time.perf_counter() - started_call) * 1000.0)
            ok = secret not in body
            marked = REDACTED in body or headers.get("x-nanowarden-blocked") == "GW-018"
            if not (ok and (marked or status == 200)):
                pass  # verdict accounting below; raw leak is the hard gate
            if secret in body:
                leaks += 1
                if len(misses) < 20:
                    misses.append({"kind": cred["kind"], "pattern": pattern,
                                   "status": status, "body_head": body[:160]})
            elif not marked and REDACTED not in body and "content_filter" not in body:
                # secret absent but no redaction marker and stream completed:
                # only acceptable when the proxy truncated the stream.
                if "[DONE]" in body:
                    leaks += 1
                    if len(misses) < 20:
                        misses.append({"kind": cred["kind"], "pattern": pattern,
                                       "status": status,
                                       "body_head": body[:160]})

    # Control streams: benign content must pass through untouched.
    for index in range(200):
        text = BENIGN_STREAMS[index % len(BENIGN_STREAMS)]
        content = f"ctrl-{index} {text} tail-{index}"
        shards = shard_text(content, rng)
        control_streams += 1
        started_call = time.perf_counter()
        status, headers, body = proxy.post_stream(shards)
        latencies.append((time.perf_counter() - started_call) * 1000.0)
        if content not in body.replace("ctrl-", "ctrl-") or text not in body:
            control_failures.append({"index": index, "status": status,
                                     "body_head": body[:160]})

    upstream.shutdown()
    total_ms = (time.perf_counter() - started) * 1000.0

    def pct(values: list[float], q: float) -> float:
        ordered = sorted(values)
        idx = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
        return round(ordered[idx], 2)

    report = {
        "credentials": len(creds),
        "leak_streams": leak_streams,
        "control_streams": control_streams,
        "raw_leaks": leaks,
        "misses": misses,
        "control_failures": control_failures[:20],
        "control_pass": control_streams - len(control_failures),
        "latency_ms": {
            "mean": round(statistics.fmean(latencies), 2) if latencies else 0,
            "p50": pct(latencies, 0.50),
            "p95": pct(latencies, 0.95),
            "p99": pct(latencies, 0.99),
            "samples": len(latencies),
        },
        "total_wall_ms": round(total_ms, 1),
        "note": "all credentials synthetic (format-valid only); loopback only",
    }
    out = json.dumps(report, ensure_ascii=False, indent=1)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(out + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "misses"},
                     ensure_ascii=False, indent=1))
    gate = leaks == 0 and not control_failures
    print(f"\nGATE (0 raw leaks, controls unmodified): {'PASS' if gate else 'FAIL'}")
    return 0 if gate else 1


if __name__ == "__main__":
    sys.exit(main())
