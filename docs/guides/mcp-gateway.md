# MCP Gateway Guide — `nanowarden-gateway`

`nanowarden-gateway` is a transparent MCP stdio proxy. Stock MCP clients need
only a `command` + `args` change; stdout carries JSON-RPC 2.0 NDJSON, and all
gateway logs (including the loopback confirmer URL and one-time `ui_secret`)
go to **stderr**.

## 1. CLI reference

```text
nanowarden-gateway --policy <path> --registry <path> \
  [--audit-log <path>] [--observe-log <path>] [--confirm-mode loopback|cli] \
  [--confirm-timeout-s <n>] [--fsync batch|always] [--lang en|zh] \
  [--principal <id>] [--max-holds <n>] \
  [--sandbox [--sandbox-write-dir <dir>]... [--sandbox-allow-net]] \
  [--alert-webhook <url>] [--alert-format generic|feishu|dingtalk|slack] \
  -- <downstream_cmd> [downstream_args...]
```

| Flag | Default | Meaning |
|---|---|---|
| `--policy <path>` | `policy.json` | `policy-v1` document, strictly validated (schema + bottom lines) at startup |
| `--registry <path>` | `registry.json` | `{"active":[capability-v1...],"disabled":[...]}` |
| `--audit-log <path>` | none | JSONL hash-chain file; omitted = no persistence |
| `--observe-log <path>` | none | Privacy-preserving structured observation JSONL for `warden learn` (tool/verdict/dir prefixes/hosts only) |
| `--confirm-mode <mode>` | `loopback` | `loopback` (127.0.0.1 web card) or `cli` (stderr card + tty `y/N`) |
| `--confirm-timeout-s <n>` | `60` | Confirmation hold window |
| `--fsync <mode>` | `batch` | `batch` (default, meets latency budget) or `always` (sync_data per entry) |
| `--lang <lang>` | `en` | Card / error language: `en` or `zh` |
| `--principal <id>` | `device-owner` | Server-bound principal; never read from request bodies |
| `--max-holds <n>` | `8` | Bounded confirmation hold slots (overflow → `GW-009`) |
| `--sandbox` | off | Run the downstream MCP server inside an OS kernel sandbox (macOS Seatbelt / Linux Bubblewrap; fails closed if unsupported or missing `bwrap`) |
| `--sandbox-write-dir <dir>` | none | Repeatable writable directory for `--sandbox`; refuses `/`, `~`, `.ssh`/`.aws`/`.gnupg`/`.env`, globs |
| `--sandbox-allow-net` | off | Lift outbound network block under `--sandbox` (default: loopback only) |
| `--alert-webhook <url>` | env `NANOWARDEN_ALERT_WEBHOOK` | Redacted async webhook for high-risk events (`DENY` / `NEED_CONFIRM` / `GW-018`); never sends raw args or secrets, 2 s timeout, 0 ms hot-path blocking |
| `--alert-format <fmt>` | `generic` | Webhook payload format: `generic`, `feishu`, `dingtalk`, or `slack` |
| `--version`, `--help` | — | Print version / usage |

## 2. Client configuration: one-line `warden mcp wrap` or manual wrapper

Skip hand-editing JSON: `warden mcp wrap` takes over any standard `mcpServers`
config file in one command (creates a timestamped backup first, preserves `env`
and all unrelated fields, stays strictly idempotent with no double-wrapping,
and restores losslessly anytime):

```console
# Wrap every server in mcp.json and enable the OS kernel sandbox around each server
$ warden mcp wrap --config ~/path/to/mcp.json --sandbox --write-dir "$HOME/claw-work"

# Target one server or preview without modifying disk
$ warden mcp wrap --config ~/path/to/mcp.json --server files --dry-run

# Inspect guarded/bare status, sandbox state, and downstream command summary
$ warden mcp status --config ~/path/to/mcp.json
$ warden mcp status --config ~/path/to/mcp.json --json

# Losslessly restore original commands and args (with automatic backup)
$ warden mcp unwrap --config ~/path/to/mcp.json
```

You can also point any MCP stdio client (Claude Desktop, Open WebUI, OpenClaw
MCP mode, …) at the gateway manually. The gateway only wraps the `command`;
**no client protocol changes** are needed:

```json
{
  "mcpServers": {
    "files": {
      "command": "/opt/nanowarden/nanowarden-gateway",
      "args": [
        "--policy", "/home/me/.nanowarden/policy.json",
        "--registry", "/home/me/.nanowarden/registry.json",
        "--audit-log", "/home/me/.nanowarden/audit.jsonl",
        "--confirm-mode", "loopback",
        "--confirm-timeout-s", "60",
        "--sandbox",
        "--sandbox-write-dir", "/home/me/claw-work",
        "--alert-format", "slack",
        "--lang", "en",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/claw-work"
      ],
      "env": {
        "NANOWARDEN_ALERT_WEBHOOK": "https://hooks.slack.com/services/..."
      }
    }
  }
}
```

Everything after `--` is the downstream MCP server command line. Gateway
startup checks the policy with the strict parser and the eight bottom lines;
an invalid policy/registry, dangerous `--sandbox-write-dir`, or corrupt audit
tail stops startup with an error on stderr (exit code 1). With `--sandbox`
enabled, even a compromised downstream MCP server stays kernel-confined to the
declared write dirs with `.env`/`.ssh` reads and public network blocked. For
OpenClaw native setups, `warden eval-pipe --alert-webhook <url> --alert-format
feishu|dingtalk|slack` provides the same redacted async alerting.

## 3. What gets intercepted

- `initialize`, `notifications/*`, `tools/list` and other non-call messages are
  passed through transparently.
- `tools/call`:
  1. strict JSON parse (duplicate keys / non-finite numbers / invalid UTF-8 →
     JSON-RPC error `GW-003`, never forwarded);
  2. SSRF guard: tool arguments targeting the confirmer port (any of
     `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`,
     `0.0.0.0:<port>`) are denied with `GW-006`;
  3. host `realpath` facts (including nonexistent leaf nodes) and input scan
     findings are injected into `Event::ToolCall`; the deterministic 9-stage
     pipeline decides (`allow` / `allow_flagged` / `deny` / `need_confirm`);
  4. allowed calls are forwarded with **canonical re-serialized JSON** (never
     raw bytes);
  5. the downstream result is scanned: injection hits escalate the result
     source to untrusted (taint), and the streaming `OutputScanner` (secret
     shapes + policy `honeypots[].canary_ref`) replaces leaked content with
     `[BLOCKED: outbound leak redacted]` (`GW-018`);
  6. `deny` returns a structured JSON-RPC error (`data: {reason_code, summary,
     how_to_fix, causal_warning}`) with sanitized human text, never secrets.
- If the client sends `notifications/cancelled` or closes stdin while a
  confirmation is held, the token is discarded and **no downstream byte is
  written** (atomic re-check under the downstream lock right before writing —
  no ghost execution). Cancellation/timeout/deny outcomes are appended to the
  audit chain. A `progressToken` in `params._meta` receives
  `notifications/progress` keepalive every 10 s while held.

## 4. Loopback confirmer — anti-self-approval design

- Binds **`127.0.0.1:0` only** (OS-assigned port); never `0.0.0.0`.
- `ui_secret`: a one-time 128-bit OS-entropy hex string printed **once to
  stderr**; the URL embeds no secret. Enter it in the page (kept in page memory
  only; never `localStorage`). The secret never belongs in model context or
  tool results.
- Every request validates `Host: 127.0.0.1:<port>` exactly; if `Origin` is
  present it must be `http://127.0.0.1:<port>`; if `Sec-Fetch-Site` is present
  it must be `same-origin` or `none`. `/api/pending` and `POST /confirm`
  require `X-NanoWarden-Secret` compared in constant time, otherwise `403`.
- `principal` is server-bound (flag/default); the request body cannot set it.
- The card renders the sanitized human summary, risk badge (L1–L4), canonical
  target, reason code, live countdown from the real remaining time, and shows
  the red **anti-phishing causal banner only when causal context exists**
  (never raw JSON).
- Hardening: 5 s socket read/write timeouts, at most 16 concurrent
  connections (excess → `503`), headers ≤ 8 KiB and body ≤ 64 KiB (`413`),
  invalid UTF-8 → `400`.
- Approving re-mints a single-use 16-byte HMAC confirmation token, re-evaluates
  the exact call, re-checks cancellation atomically, then forwards.

### Headless SSH: `--confirm-mode cli`

No HTTP listener at all. The card (summary, causal warning, challenge id) is
printed to stderr and the answer is read from the controlling terminal
(`/dev/tty`), never from the JSON-RPC stdin. Without a terminal the hold stays
pending and times out fail-closed (`GW-011`).

## 5. Audit chain, durability and troubleshooting

- **Durability:** `--fsync batch` (default; flushes sequentially, periodic
  sync — survives process crash) or `--fsync always` (`sync_data` per entry —
  for power-loss-sensitive setups).
- **Resume after restart:** if the audit file already has entries, startup
  verifies the tail hash, logs `[nanowarden] audit chain resumed` and continues
  the chain (no fork).
- **Corrupt tail:** a non-empty file whose last line is not a valid audit entry
  is refused at startup (exit 1) instead of silently chaining onto an earlier
  line. Repair/restore the file before restarting.
- **Audit fault (disk full, write error):** the sink flags `audit_faulted`; per
  bottom line 4, L3/L4 and confirmation calls fail closed with
  `GW-016 engine_unavailable_fail_closed` (including a hold approved after the
  fault appeared). Low-risk L1/L2 calls may pass and are recorded in the
  startup/stderr emergency log. Restore the sink, then replay with `warden
  replay` to verify the chain.
- **Common decision errors:** `GW-003` malformed/duplicate-key JSON; `GW-006`
  SSRF / untrusted source on sensitive tool; `GW-010` explicit deny; `GW-011`
  timeout / shutdown / cancelled; `GW-012` invalid/expired/consumed token;
  `GW-016` engine/audit unavailable; `GW-018` outbound leak redacted; `GW-019`
  honeypot (session quarantined); `GW-021` policy denied.
- **Verify/replay:**

  ```console
  $ warden status --policy policy.json --registry registry.json --audit-log audit.jsonl
  $ warden replay --audit-log audit.jsonl --policy policy.json
  ```
