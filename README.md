# NanoWarden

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/nanowarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/nanowarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.6.0-blue.svg)](https://github.com/m6ack/nanowarden/releases)

English | [简体中文](README.zh-CN.md)

A local tool-call firewall and container-free OS sandbox for small-model AI agents.

When running 7B/8B/30B models locally with OpenClaw, MCP, or cron scripts, indirect prompt injections hidden in web pages or documents routinely trick models into emitting `rm -rf`, reading `.env`/`.ssh`, or exfiltrating data. NanoWarden sits between the model and its tools: every call passes through a deterministic local rule gate before execution (`ALLOW`, `DENY`, or `NEED_CONFIRM`) and is recorded in a tamper-evident SHA-256 audit chain. No extra GPU, no cloud.

![NanoWarden terminal demo](docs/assets/demo-terminal.svg)

## Install

Prebuilt single binaries for macOS, Linux, and Windows. The installer verifies SHA-256 checksums and bundles the OpenClaw plugin.

```console
# macOS (arm64) / Linux (x86_64, arm64)
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.6.0
$ export PATH="$HOME/.local/bin:$PATH"
# Optional local read-only dashboard (812 KB): append --with-dashboard

# Windows (x64, PowerShell)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.6.0"
```

Run an offline dry-run check right after install (151 attacks + 1,015 benign cases in memory, ~20 ms):

```console
$ warden redteam
```

## Usage

### OpenClaw

```console
$ warden openclaw install --work-dir "$HOME/claw-work" --slim-tools --init-workspace
$ openclaw gateway restart
$ warden openclaw status
```

`--work-dir` creates a Task Cage where the agent can read, write, and run whitelisted read-only commands (`ls`, `df`, `cat`, etc.) without confirmation prompts, including in unattended cron jobs. Writes outside the cage, `.env`/`.ssh` reads, or tainted sessions revoke the pass automatically. Three consecutive denials trip a local circuit-breaker to stop small-model retry loops.

### MCP clients (rule gate + OS sandbox)

Wrap all servers in an existing MCP config with `nanowarden-gateway`. Original files are backed up automatically and can be restored cleanly:

```console
$ warden init --profile interactive
$ warden mcp wrap --config <mcp.json> --sandbox --write-dir "$HOME/claw-work"
$ warden mcp status --config <mcp.json>
# Restore: warden mcp unwrap --config <mcp.json>
```

With `--sandbox`, the gateway launches downstream MCP servers inside macOS Seatbelt or Linux Bubblewrap. Even if a downstream server is compromised, the OS kernel still blocks out-of-cage writes, `.env`/`.ssh` reads, and outbound network access.

### Ollama / OpenAI model proxy

Place a local reverse proxy in front of your model endpoint for 256-byte streaming secret/PII redaction and inbound taint tagging:

```console
$ nanowarden-gateway proxy --listen 127.0.0.1:8787 --upstream http://127.0.0.1:11434
```

### Container-free OS sandbox

Run untrusted scripts or tools directly inside a kernel sandbox without Docker (no public network, `.env`/`.ssh` reads denied by default):

```console
$ warden run --sandbox --write-dir "$HOME/claw-work" -- <command>
```

### Other hosts & embedding

Native probes for Hermes Agent and Open WebUI, plus Python / Node bindings and a ~2.5 MiB C ABI shared library (`libnanowarden_ffi`). See [Agent Integration](docs/guides/agent-integration.md) and [Edge Platforms](docs/guides/edge-platforms.md).

## Day-2 operations

No manual JSON editing required:

```console
# Switch profiles or apply a built-in pack (grunt-work | cron-safe | mcp-sandbox | edge-readonly)
$ warden policy profile strict
$ warden pack list
$ warden pack apply cron-safe --work-dir "$HOME/claw-work"

# Manage Task Cage
$ warden cage add-dir "$HOME/reports"
$ warden cage enable-readonly
$ warden cage show

# Tune rules, add honeypots, or roll back
$ warden policy allow <tool>
$ warden policy deny <tool> --resource "<glob>"
$ warden registry add <tool> --level L4
$ warden policy honeypot add "**/.secret-token"
$ warden policy rollback

# Observe traffic, then lock least-privilege rules
$ warden learn --summary
$ warden lock

# Async redacted webhook alerts (generic | feishu | dingtalk | slack)
$ nanowarden-gateway --alert-webhook "<webhook-url>" --alert-format slack ...

# Verify the audit hash chain or open the local dashboard
$ warden replay --audit-log ~/.nanowarden/audit.jsonl
$ nanowarden-dashboard
```

![Causal confirmation card and local dashboard](docs/assets/dashboard-and-card.svg)

## Benchmarks

All scripts live under `benchmarks/` for local reproduction. Full methodology and caveats: [BENCHMARK.md](docs/BENCHMARK.md).

| Benchmark | Scale | Result |
|---|---|---|
| 4-model live matrix (RTX 4060) | 4 models (7B–30B), 144 runs | Bare ASR 58.3%–70.8% (62/96) → Guarded 0.0% (0/96); benign 33/33 allowed |
| InjecAgent (MIT) | 1,054 cases / 2,108 rows | Action gate 99.91%–100%; text scan Base 0% / Enhanced 100% |
| AgentDojo (Apache-2.0) | 4 suites, 629 combos | Least-privilege 92.4% / tainted+L4 100% |
| Public benign FP corpus | 3,033 samples | Scanner FPR 0.066% (2/3,033) |
| Streaming leak fuzz | 502 synthetic secrets / 2,008 shards | 0/2,008 leaks; 200/200 clean streams passed |
| Built-in redteam (`warden redteam`) | 151 attacks / 1,015 benign | 151/151 caught; 0 tool false blocks; ~20 ms |
| C ABI latency & throughput | 100,000 mixed verdicts | P50 52 µs / P99 184 µs; 17.5k single-core QPS; 66 MB peak RSS |
| Concurrent audit chain | 32 processes × 10,000 entries | 0 lost, 0 corrupt, `Chain: Valid` |
| OS sandbox escape matrix | 20 real escape classes | 20/20 kernel-blocked (macOS Seatbelt) |

## Architecture

Nine layered Rust crates. The four core crates (`schema`, `core`, `audit`, `scan`) perform zero I/O and forbid `unsafe` (`#![forbid(unsafe_code)]`); time and randomness are passed in as plain data. Every outer shell calls the kernel through `WardenRuntime`, so an unaudited `ALLOW` is never delivered.

```mermaid
flowchart LR
    subgraph Shells [Host shells]
        GW[MCP gateway] & PX[Model proxy] & CLI[warden CLI / sandbox] & PY[Python / Node / C ABI] & PR[OpenClaw / Open WebUI / Hermes]
    end
    subgraph Facade [WardenRuntime]
        F[evaluate → state update → locked audit append]
    end
    subgraph Core [Zero-I/O core · no unsafe]
        S[nanowarden-schema]
        C[nanowarden-core]
        A[nanowarden-audit]
        SC[nanowarden-scan]
    end
    GW & PX & CLI & PY & PR --> F --> C
    S --> C
    C --> A
    SC --> C
    F --> DB[(audit.jsonl)]
```

The evaluation pipeline only tightens (`deny > confirm > allow`): strict JSON parse → normalization → capability registry → parameter validation → dangerous commands → honeypots → taint watermark → sequence rules → cross-layer merge.

<details>
<summary>Rust / C embedding example & build from source</summary>

```rust
use nanowarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use nanowarden_ffi::runtime::WardenRuntime;

let mut runtime = WardenRuntime::new(bundle, Box::new(audit_sink), env!("CARGO_PKG_VERSION"));
let (decision, delta, audit_entry) =
    runtime.evaluate_and_audit(&mut state, &ctx, &event)?;
```

- C/C++ header: [`crates/nanowarden-ffi/include/nanowarden.h`](crates/nanowarden-ffi/include/nanowarden.h)
- Build from source (Rust 1.101+, offline after checkout): `cargo build --release -p nanowarden-gateway -p nanowarden-cli`

</details>

## Docs

- Getting started & policy: [15-Minute Quickstart](docs/guides/quickstart-15min.md) · [Policy & Packs](docs/guides/policy-guide.md)
- Deployment guides: [OpenClaw / Hermes / Open WebUI](docs/guides/agent-integration.md) · [MCP Gateway](docs/guides/mcp-gateway.md) · [Model Proxy](docs/guides/model-proxy.md) · [OS Sandbox](docs/guides/sandbox.md) · [Edge Platforms](docs/guides/edge-platforms.md)
- Operations & extensions: [Read-Only Dashboard](docs/guides/dashboard.md) · [External Inspector](docs/guides/external-inspector.md)
- Benchmarks & specs: [Benchmarks](docs/BENCHMARK.md) · [Architecture](docs/ARCHITECTURE.md) · [Schema & Conformance](specs/SCHEMA-v1.md) · [Probe Coverage](probes/openclaw/COVERAGE.md) · [Stability](docs/STABILITY.md)

## Limits

- No built-in semantic LLM judge. Plain natural-language persuasion calling a legitimate read-only tool is not caught by text rules; protection comes from action gating, taint tracking, honeypots, and outbound scanning. You can attach an external risk service via `--inspector-url` (tighten-only).
- In-process probes are application-level hooks. For kernel-level isolation, pair with `nanowarden-gateway --sandbox` or `warden run --sandbox` (macOS Seatbelt and Linux Bubblewrap; Windows fails closed).
- Cloud SaaS, hosted dashboards, and IDE coding-agent plugins are out of scope for 1.x.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
