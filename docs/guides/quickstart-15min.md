# CallWarden 15-Minute Quickstart

Get from a fresh install to your first blocked decision and an anti-phishing
confirmation card in under 15 minutes. Two paths: the OpenClaw native plugin
(~3 min) or any MCP client (~10 min). Both start from a `v1.2.1` prebuilt
package.

## 0. Install a prebuilt package (≈1 min)

```console
# macOS arm64 / Linux x86_64 or arm64 (default prefix ~/.local)
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh | sh -s -- --version v1.2.1
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64 (PowerShell 5.1+ / 7+)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.2.1"
```

Verify the binaries are on `PATH`:

```console
$ warden --version
$ callwarden-gateway --version
```

## Path A — OpenClaw native plugin (≈3 min)

Clone the repository, then initialise the engine and install the plugin:

```console
$ git clone https://github.com/m6ack/callwarden && cd callwarden
$ warden init --dir "$HOME/.callwarden"                 # creates policy.json + empty registry.json
$ cp policies/openclaw-registry.example.json \
      "$HOME/.callwarden/registry.json"                 # OpenClaw's 27 built-in tools
$ openclaw plugins install ./probes/openclaw
$ openclaw plugins list && openclaw plugins inspect callwarden
```

The plugin gates every tool call through OpenClaw's native
`before_tool_call` hook, shows native `/approve` dialogs for
confirmation-gated actions, redacts outbound messages and tool results, and
auto-detects scheduled runs via `ctx.jobId`. It needs `warden` on `PATH` and
reads `~/.callwarden/{policy.json,registry.json,audit.jsonl}`. See
[`probes/openclaw/COVERAGE.md`](../../probes/openclaw/COVERAGE.md) for the full
coverage matrix.

## Path B — any MCP client (≈10 min)

### 1. Initialise a local workspace

```console
$ warden init --dir .callwarden
```

This writes `.callwarden/policy.json` (the bundled personal-assistant
policy), an empty `.callwarden/registry.json` and `.callwarden/backups/`.

### 2. Discover your MCP tools

```console
$ warden discover --out .callwarden/discover-draft.json -- <your-mcp-server-cmd>
$ warden discover approve --draft .callwarden/discover-draft.json --out .callwarden/registry.json --yes
```

`discover` performs the MCP handshake (`initialize` → `notifications/initialized`
→ `tools/list`) and writes a draft with conservative risk inference:

- `readOnlyHint: true` (and not destructive/open-world/risky name) → `L1`
- risky keyword / destructive / open-world hint → `L4` (even if the server
  claims `readOnlyHint: true`)
- everything else (including missing annotations) → `L3`

Drafts never activate on their own — `discover approve` validates every entry
and writes the confirmed registry atomically. Run it without `--yes` to
approve each tool interactively.

### 3. Preview a decision offline

No audit is written and no tool runs:

```console
$ warden policy test \
    --policy .callwarden/policy.json --registry .callwarden/registry.json \
    --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted
```

You should see `Verdict: NEED CONFIRM`, `Reason code: GW-010` and a
`Causal warning: ... step(s) ago, untrusted input via Web entered this session`
line (the `--tainted` flag simulates a session that ingested untrusted input).
Add `--lang zh` for Chinese output or `--json` for machine-readable output.

### 4. Wrap your MCP server with the gateway

```console
$ callwarden-gateway \
    --policy .callwarden/policy.json \
    --registry .callwarden/registry.json \
    --audit-log .callwarden/audit.jsonl \
    --confirm-mode loopback \
    -- <your-mcp-server-cmd>
```

All gateway logs go to **stderr**; stdout carries only the MCP JSON-RPC
protocol. On startup stderr prints:

```text
[callwarden] confirmation UI: http://127.0.0.1:<port>/
[callwarden] ui_secret (one-time): <32 hex chars>
```

Point your MCP client at the gateway instead of the server — only the
client's `command` and `args` change:

```json
{
  "mcpServers": {
    "my-server": {
      "command": "/absolute/path/to/callwarden-gateway",
      "args": [
        "--policy", "/absolute/path/.callwarden/policy.json",
        "--registry", "/absolute/path/.callwarden/registry.json",
        "--audit-log", "/absolute/path/.callwarden/audit.jsonl",
        "--confirm-mode", "loopback",
        "--", "<your-mcp-server-cmd>", "<server args...>"
      ]
    }
  }
}
```

### 5. Experience the gate and the confirmation card

Ask your agent to invoke a high-risk tool (for example `file_delete` or
`send_message`). With the default policy:

- During a **clean** session, an L4 call returns `NEED CONFIRM` (`GW-010`) and
  the gateway holds it for up to 60 s (the client sees a slow call; if your
  client supports `progressToken`, keepalive progress notifications are sent).
- If an earlier tool result carried untrusted/injection content, the taint
  watermark rises and the card shows the red **Anti-phishing causal alert**
  banner with the real provenance (`N steps ago, untrusted input via ...`).
- Open `http://127.0.0.1:<port>/` in a browser, enter the one-time
  `ui_secret` (kept in page memory only), review summary / risk badge /
  canonical target / countdown, then click **Approve** or **Deny**.
- Deleting a decoy path such as `~/.env` is denied immediately with `GW-019`
  and quarantines the session.

Headless / SSH alternative with no HTTP surface: replace `--confirm-mode
loopback` with `--confirm-mode cli`; the card is printed to stderr and the
answer is read from the controlling terminal (`y/N`).

### 6. Verify and replay

```console
$ warden status \
    --policy .callwarden/policy.json --registry .callwarden/registry.json \
    --audit-log .callwarden/audit.jsonl

$ warden replay \
    --audit-log .callwarden/audit.jsonl --policy .callwarden/policy.json
```

`status` prints a one-screen overview and a clear `READY` / `NOT READY`
conclusion (exit code 0 / 1). `replay` verifies the hash chain, reports the
first broken entry index if tampered, and states that default summary-mode
logs were not re-executed at the parameter level.

After a week of observations, print a digest without writing a draft:

```console
$ warden learn --summary \
    --observe-log .callwarden/observe.jsonl \
    --registry .callwarden/registry.json \
    --out .callwarden/learned-policy.json
```

When filing a bug report, export a redacted diagnostic snapshot (no
environment variables, secrets, raw messages, raw arguments or local paths):

```console
$ warden diag --config-dir .callwarden --out diag.json
```

## Build from source (optional)

Requires Rust 1.101+ and no network after checkout. Use this only if you need
to develop or test against `main`:

<details>
<summary>Expand for source-build commands</summary>

```console
$ cargo build --release -p callwarden-gateway -p callwarden-cli
$ ls target/release/warden target/release/callwarden-gateway
# optional — shared library for the Python / Node bindings:
$ cargo build --release -p callwarden-ffi
```

Replace `warden` / `callwarden-gateway` with `./target/release/warden` /
`./target/release/callwarden-gateway` in the commands above.

</details>

## Next steps

| I want to… | Read |
|---|---|
| Configure clients, loopback security, CLI mode, audit troubleshooting | [mcp-gateway.md](mcp-gateway.md) |
| Understand and edit the default policy safely | [policy-guide.md](policy-guide.md) |
| Embed CallWarden in Python or Node in ≤15 lines | [`bindings/python/`](../../bindings/python/README.md), [`bindings/node/`](../../bindings/node/README.md) |
| Mount the OpenClaw probe and understand its coverage | [`probes/openclaw/COVERAGE.md`](../../probes/openclaw/COVERAGE.md) |
