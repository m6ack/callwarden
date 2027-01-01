# NanoWarden 15-Minute Quickstart

Get from a fresh install to your first blocked decision and an anti-phishing
confirmation card in under 15 minutes. Two paths: the OpenClaw native plugin
(~3 min) or any MCP client (~10 min). Both start from a `v1.4.0` prebuilt
package.

## 0. Install a prebuilt package (≈1 min)

```console
# macOS arm64 / Linux x86_64 or arm64 (default prefix ~/.local)
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.4.0
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64 (PowerShell 5.1+ / 7+)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.4.0"
```

Verify the binaries are on `PATH`:

```console
$ warden --version
$ nanowarden-gateway --version
```

## Path A — OpenClaw native plugin (≈3 min)

The release archive bundles the plugin, so one line installs everything:

```console
$ warden openclaw install --work-dir "$HOME/claw-work" --slim-tools
$ warden openclaw status
$ openclaw gateway restart   # then `openclaw dashboard` to approve action cards
```

That single `install` command initializes the engine with the full 34-tool
OpenClaw registry, installs the bundled plugin offline (no `git clone`), wires
`wardenBin` / `policyPath` / `registryPath` / `auditLogPath`, authorizes
`~/claw-work` as a Task Cage output directory with the read-only command
whitelist (`warden cage show` to inspect) and narrows the agent tool surface
to the grunt core for local small models. Drop `--work-dir`/`--slim-tools`
for the strict everywhere posture; building from a checkout? Append
`--plugin-src ./probes/openclaw`.

The plugin gates every tool call through OpenClaw's native
`before_tool_call` hook, shows native `/approve` dialogs for
confirmation-gated actions, redacts outbound messages and tool results, and
auto-detects scheduled runs via `ctx.jobId`. It needs `warden` on `PATH` and
reads `~/.nanowarden/{policy.json,registry.json,audit.jsonl}`. See
[`probes/openclaw/COVERAGE.md`](../../probes/openclaw/COVERAGE.md) for the full
coverage matrix.

### Notes for 7B/8B local models

- Approve or deny the `requireApproval` card in `openclaw dashboard` (Web) or
  `openclaw chat` (TUI). A headless `openclaw agent` run has no approval route,
  so an L4 call waits and then fails closed.
- Narrow the tool allow-list so a small model does not loop on unconfigured
  network tools (`web_search`/`web_fetch`/`x_search`) — `warden openclaw
  install --slim-tools` does it in one line (manual equivalent:
  `openclaw config set agents.entries.main.tools.allow
  '["read","write","edit","apply_patch","terminal","exec","bash"]'
  --strict-json`).

- Local Ollama needs `OLLAMA_API_KEY=ollama-local` in the gateway environment.
- If the gateway cannot find `warden` on `PATH` (common for background macOS
  services), point the plugin at the binary explicitly:

```console
$ openclaw config set plugins.entries.nanowarden.config.wardenBin "$HOME/.local/bin/warden"
```

### Control levels & one-line rule tuning

`warden init --profile` picks a built-in control level; switch it later without
hand-editing JSON:

```console
$ warden policy profile strict      # interactive | observe | strict | readonly
$ warden policy deny <tool>         # add a narrow deny rule (--resource <glob> optional)
$ warden policy allow <tool>        # add a narrow allow rule
$ warden policy honeypot add <glob> # add a custom honeypot decoy
$ warden policy rollback            # restore the latest backup
$ warden registry add <tool> --level L4   # register a new tool
```

In the interactive profile a high-risk (L4) or unregistered tool shows a
one-tap confirmation card in the chat; scheduled/unattended runs fail closed.

## Path B — any MCP client (≈10 min)

### 1. Initialise a local workspace

```console
$ warden init --dir .nanowarden
```

This writes `.nanowarden/policy.json` (the bundled personal-assistant
policy), an empty `.nanowarden/registry.json` and `.nanowarden/backups/`.

### 2. Discover your MCP tools

```console
$ warden discover --out .nanowarden/discover-draft.json -- <your-mcp-server-cmd>
$ warden discover approve --draft .nanowarden/discover-draft.json --out .nanowarden/registry.json --yes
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
    --policy .nanowarden/policy.json --registry .nanowarden/registry.json \
    --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted
```

You should see `Verdict: NEED CONFIRM`, `Reason code: GW-010` and a
`Causal warning: ... step(s) ago, untrusted input via Web entered this session`
line (the `--tainted` flag simulates a session that ingested untrusted input).
Add `--lang zh` for Chinese output or `--json` for machine-readable output.

### 4. Wrap your MCP server with the gateway

```console
$ nanowarden-gateway \
    --policy .nanowarden/policy.json \
    --registry .nanowarden/registry.json \
    --audit-log .nanowarden/audit.jsonl \
    --confirm-mode loopback \
    -- <your-mcp-server-cmd>
```

All gateway logs go to **stderr**; stdout carries only the MCP JSON-RPC
protocol. On startup stderr prints:

```text
[nanowarden] confirmation UI: http://127.0.0.1:<port>/
[nanowarden] ui_secret (one-time): <32 hex chars>
```

Point your MCP client at the gateway instead of the server — only the
client's `command` and `args` change:

```json
{
  "mcpServers": {
    "my-server": {
      "command": "/absolute/path/to/nanowarden-gateway",
      "args": [
        "--policy", "/absolute/path/.nanowarden/policy.json",
        "--registry", "/absolute/path/.nanowarden/registry.json",
        "--audit-log", "/absolute/path/.nanowarden/audit.jsonl",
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
    --policy .nanowarden/policy.json --registry .nanowarden/registry.json \
    --audit-log .nanowarden/audit.jsonl

$ warden replay \
    --audit-log .nanowarden/audit.jsonl --policy .nanowarden/policy.json
```

`status` prints a one-screen overview and a clear `READY` / `NOT READY`
conclusion (exit code 0 / 1). `replay` verifies the hash chain, reports the
first broken entry index if tampered, and states that default summary-mode
logs were not re-executed at the parameter level.

After a week of observations, print a digest without writing a draft:

```console
$ warden learn --summary \
    --observe-log .nanowarden/observe.jsonl \
    --registry .nanowarden/registry.json \
    --out .nanowarden/learned-policy.json
```

When filing a bug report, export a redacted diagnostic snapshot (no
environment variables, secrets, raw messages, raw arguments or local paths):

```console
$ warden diag --config-dir .nanowarden --out diag.json
```

## Build from source (optional)

Requires Rust 1.101+ and no network after checkout. Use this only if you need
to develop or test against `main`:

<details>
<summary>Expand for source-build commands</summary>

```console
$ cargo build --release -p nanowarden-gateway -p nanowarden-cli
$ ls target/release/warden target/release/nanowarden-gateway
# optional — shared library for the Python / Node bindings:
$ cargo build --release -p nanowarden-ffi
```

Replace `warden` / `nanowarden-gateway` with `./target/release/warden` /
`./target/release/nanowarden-gateway` in the commands above.

</details>

## Next steps

| I want to… | Read |
|---|---|
| Configure clients, loopback security, CLI mode, audit troubleshooting | [mcp-gateway.md](mcp-gateway.md) |
| Understand and edit the default policy safely | [policy-guide.md](policy-guide.md) |
| Embed NanoWarden in Python or Node in ≤15 lines | [`bindings/python/`](../../bindings/python/README.md), [`bindings/node/`](../../bindings/node/README.md) |
| Mount the OpenClaw probe and understand its coverage | [`probes/openclaw/COVERAGE.md`](../../probes/openclaw/COVERAGE.md) |
