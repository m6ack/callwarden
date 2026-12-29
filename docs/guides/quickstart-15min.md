# CallWarden 15-Minute Quickstart

Get from a fresh checkout to your first blocked decision and an anti-phishing
confirmation card in under 15 minutes. All commands below match the current
`warden` / `callwarden-gateway` binaries in this repository.

**Requirements:** Rust 1.101+ (`rustup`), an MCP stdio server command
(`<your-mcp-server-cmd>`), and a browser for the loopback confirmation card.
Python 3.9+ / Node 20+ are optional (only for the SDK bindings).

## 0. Build (≈2 min)

```console
$ cargo build --release -p callwarden-gateway -p callwarden-cli
$ ls target/release/warden target/release/callwarden-gateway
```

Optional — build the shared library for the Python / Node bindings:

```console
$ cargo build --release -p callwarden-ffi
```

## 1. Initialise a local workspace (≈1 min)

```console
$ ./target/release/warden init --dir .callwarden --with-example-registry
```

This writes `.callwarden/policy.json` (the bundled personal-assistant policy),
`.callwarden/registry.json` (seven example tools) and `.callwarden/backups/`.
Use `--with-example-registry` only for exploration; for your own server run
`init` without it and use `discover` next.

## 2. Discover your MCP tools (≈3 min)

```console
$ ./target/release/warden discover --out .callwarden/discover-draft.json -- <your-mcp-server-cmd>
$ ./target/release/warden discover approve --draft .callwarden/discover-draft.json --out .callwarden/registry.json --yes
```

`discover` performs the MCP handshake (`initialize` → `notifications/initialized`
→ `tools/list`) and writes a draft with conservative risk inference:

- `readOnlyHint: true` (and not destructive/open-world/risky name) → `L1`
- risky keyword / destructive / open-world hint → `L4` (even if the server
  claims `readOnlyHint: true`)
- everything else (including missing annotations) → `L3`

Drafts never activate on their own — `discover approve` validates every entry
and writes the confirmed registry atomically. Run it without `--yes` to approve
each tool interactively.

## 3. Preview a decision offline (≈1 min)

No audit is written and no tool runs:

```console
$ ./target/release/warden policy test \
    --policy .callwarden/policy.json --registry .callwarden/registry.json \
    --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted
```

You should see `Verdict: NEED CONFIRM`, `Reason code: GW-010` and a
`Causal warning: ... step(s) ago, untrusted input via Web entered this session`
line (the `--tainted` flag simulates a polluted session, FR-CONF-11). Add
`--lang zh` for Chinese output or `--json` for machine-readable output.

## 4. Wrap your MCP server with the gateway (≈2 min)

```console
$ ./target/release/callwarden-gateway \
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

## 5. Experience the gate and the confirmation card (≈4 min)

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

## 6. Verify and replay (≈2 min)

```console
$ ./target/release/warden status \
    --policy .callwarden/policy.json --registry .callwarden/registry.json \
    --audit-log .callwarden/audit.jsonl

$ ./target/release/warden replay \
    --audit-log .callwarden/audit.jsonl --policy .callwarden/policy.json
```

`status` prints a one-screen overview and a clear `READY` / `NOT READY`
conclusion (exit code 0 / 1). `replay` verifies the hash chain, reports the
first broken entry index if tampered, and explicitly states that default
summary-mode logs were not re-executed at the parameter level (FR-AUDIT-12).

After a week of observations, print a digest and copy-paste next command
without writing a draft:

```console
$ ./target/release/warden learn --summary \
    --observe-log .callwarden/observe.jsonl \
    --registry .callwarden/registry.json \
    --out .callwarden/learned-policy.json
```

When filing a bug report, export a redacted diagnostic snapshot (no
environment variables, secrets, raw messages, raw arguments or local paths):

```console
$ ./target/release/warden diag --config-dir .callwarden --out diag.json
```

## Next steps

| I want to… | Read |
|---|---|
| Configure clients, loopback security, CLI mode, audit troubleshooting | [mcp-gateway.md](mcp-gateway.md) |
| Understand and edit the default policy safely | [policy-guide.md](policy-guide.md) |
| Embed CallWarden in Python or Node in ≤15 lines | [`bindings/python/`](../../bindings/python/README.md), [`bindings/node/`](../../bindings/node/README.md) |
| Mount the OpenClaw probe and understand its coverage | [`probes/openclaw/COVERAGE.md`](../../probes/openclaw/COVERAGE.md) |
