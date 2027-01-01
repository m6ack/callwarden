<div align="center">

# NanoWarden

**A deterministic, embeddable security gate for agents running local small models.**

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/nanowarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/nanowarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.3.0-blue.svg)](https://github.com/m6ack/nanowarden/releases)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

NanoWarden sits between a local-model agent and its tools. The model may
propose anything; before a tool call executes, it crosses a deterministic
rule gate that returns `ALLOW`, `DENY` or `NEED_CONFIRM` in milliseconds,
fully offline, and appends every verdict to a tamper-evident audit chain.

```text
local LLM proposes tool call → NanoWarden gate → ALLOW / DENY / NEED_CONFIRM
                                      ↓ every verdict
                        append-only audit hash chain (tamper-evident)
```

![NanoWarden terminal demo: the OpenClaw native plugin denies honeypot, dangerous-command and protected-write calls in a live session, and `warden redteam` / `warden replay` report the measured offline check and a valid audit chain](docs/assets/demo-terminal.svg)

## Quick Start

**1. Install a prebuilt package** (macOS / Linux / Windows). SHA-256
verification is mandatory — a missing entry or a single tampered byte aborts
before anything is written:

```console
# macOS arm64 / Linux x86_64 or arm64 (default prefix ~/.local, override with --prefix)
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.3.0
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64 (PowerShell 5.1+ / 7+)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.3.0"
```

**2. OpenClaw users: one line.** The release archive bundles the plugin, so
`warden openclaw install` initializes the engine with the 34-tool registry,
installs the plugin offline (no `git clone`), wires the config and verifies
the load state. Add `--work-dir` to carve a Task Cage output directory with a
read-only whitelist, and `--slim-tools` to narrow the agent tool surface for
local 7B/8B models:

```console
$ warden openclaw install --work-dir "$HOME/claw-work" --slim-tools
$ warden openclaw status
```

No proxy, no extra port, no model-provider changes. Prefer another control
level? Run `warden init --host openclaw --profile strict` first — install
keeps an existing workspace. Tune rules later with `warden policy
deny/allow/honeypot/rollback`, `warden registry add/list` and `warden cage
show/add-dir/enable-readonly/clear`. Building from a checkout? Append
`--plugin-src ./probes/openclaw`.

**3. Run the offline check** (`warden redteam` replays the bundled attack and
benign corpora in memory, ~11 ms, 100% dry-run), or build from source:

```console
$ warden redteam                    # add --lang zh for Chinese output
$ cargo build --release -p nanowarden-gateway -p nanowarden-cli   # build from source
```

Build from source needs Rust 1.101+ and no network after checkout. Mainland
China crates.io access: `export RUSTUP_DIST_SERVER=https://rsproxy.cn`
(`RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup`) per [rsproxy.cn](https://rsproxy.cn).

## How It Works

Four zero-I/O core crates (no filesystem, network, clock, randomness or
`unsafe`) feed one deterministic pipeline; time and randomness enter as plain
data. Host shells — the C ABI, MCP gateway, model-endpoint proxy, `warden`
CLI, language bindings and native probes — wrap the core through the
no-bypass `WardenRuntime` facade: an `ALLOW` verdict is never delivered
without its audit entry in the chain.

```mermaid
flowchart LR
    subgraph Shells [host shells — I/O lives here]
        GW[MCP gateway] & PX[model-endpoint proxy] & CLI[warden CLI] & PY[Python / Node bindings] & PR[OpenClaw / Open WebUI / Hermes probes]
    end
    subgraph Facade [WardenRuntime — no-bypass facade]
        F[evaluate ⚙ apply CAS ⚙ audit ⚙ chain]
    end
    subgraph Core [deterministic core — zero I/O]
        S[nanowarden-schema<br/>types · strict JSON · validators]
        C[nanowarden-core<br/>9-stage pipeline<br/>allow never loosens]
        A[nanowarden-audit<br/>hash chain · anchors · replay]
        SC[nanowarden-scan<br/>bounded decode · GW-017 / GW-018]
    end
    GW & PX & CLI & PY & PR --> F
    F --> C
    S --> C
    C --> A
    SC --> C
    F -- audit hash chain --> DB[(append-only<br/>audit store)]
```

The nine-stage pipeline is tighten-only — every stage can only make the
verdict stricter, never looser: strict JSON parse → normalization → registry
→ params → dangerous-command patterns → honeypot tripwire → taint watermark
→ sequence rules → cross-layer policy merge with the frozen three-state grid
(`deny > confirm > allow`; `confirm` alone never grants).

Embed the core directly:

```rust
use nanowarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use nanowarden_ffi::runtime::WardenRuntime;

let mut runtime = WardenRuntime::new(bundle, Box::new(audit_sink), env!("CARGO_PKG_VERSION"));
let (decision, delta, audit_entry) =
    runtime.evaluate_and_audit(&mut state, &ctx, &event)?;
// `decision.verdict` gates the action; `audit_entry` is already chained.
```

C/C++ hosts use the flat `nw_*` ABI in
[`crates/nanowarden-ffi/include/nanowarden.h`](crates/nanowarden-ffi/include/nanowarden.h)
(JSON-in/JSON-out, every export panic-fenced, no global error state).

## Key Capabilities

- **Deterministic action gate with causal confirmation cards.** A
  `NEED_CONFIRM` card shows the provenance chain (*"N steps ago, untrusted
  input via Web entered this session → sensitive action `file_delete` is
  about to run"*), so blind-approval phishing has no room to work.
- **Observation-driven least privilege.** `warden learn` watches real agent
  traffic and drafts a minimal allow policy; `warden lock` enforces it. The
  gate tightens to what the workflow needs, and never learns from attacks or
  honeypot decoys.
- **Offline check and redacted diagnostics.** `warden redteam` replays the
  bundled corpora against the gate; `warden diag` exports a diagnostic
  snapshot without environment variables, secrets or raw messages.
- **Client integrations.** OpenClaw, Open WebUI and Hermes probes; Python and
  Node bindings; a transparent MCP gateway.
- **Optional advanced components.** A model-endpoint proxy, an external risk
  inspector, and a read-only dashboard (`--with-dashboard`).

![NanoWarden causal confirmation card and read-only dashboard: a NEED_CONFIRM decision shows its provenance chain, and the 127.0.0.1 dashboard reports a valid audit chain](docs/assets/dashboard-and-card.svg)

## Benchmarks

| Measurement | Result |
|---|---:|
| Core evaluate, 1 KB / 8 KB args | 14.6 µs / 96.3 µs |
| Built-in corpus (57 attacks / 511 benign) | 57/57 caught · 0 false blocks · 0 false flags |
| InjecAgent (MIT, 1,054 cases) | action gate 99.91%–100% · text scan 0%–100% |
| OpenClaw 2026 + `qwen2.5:7b`, 24 tasks | Bare ASR 12/12 → Guarded 0/12 |
| `warden` / `nanowarden-gateway` binaries | 5.06 MiB / 4.01 MiB |

Full results, method and reproduction commands: [Benchmark report](docs/BENCHMARK.md).

## Documentation

| Guide | Covers |
|---|---|
| [Quickstart (15 min)](docs/guides/quickstart-15min.md) | first blocked call and confirmation card |
| [Agent integration](docs/guides/agent-integration.md) | OpenClaw, Hermes Agent, Open WebUI configs |
| [MCP gateway](docs/guides/mcp-gateway.md) | deployment, loopback security, CLI mode |
| [Model proxy](docs/guides/model-proxy.md) | `nanowarden-gateway proxy` |
| [External inspector](docs/guides/external-inspector.md) | inspector protocol, `context_state` + TTL |
| [Dashboard](docs/guides/dashboard.md) | read-only loopback dashboard |
| [Policy guide](docs/guides/policy-guide.md) | default policy, `policy test`, backup/rollback |
| [OS sandbox](docs/guides/sandbox.md) | `warden run --sandbox`: Seatbelt / Bubblewrap execution |
| [Edge platforms](docs/guides/edge-platforms.md) | Raspberry Pi 4B, Android/Termux |
| [Benchmarks](docs/BENCHMARK.md) | reproducible measurements and limitations |
| [Stability](docs/STABILITY.md) | SemVer 2.0.0 promises for `1.x` |
| [Architecture](docs/ARCHITECTURE.md) | crate graph, kernel contract, pipeline |
| [Specs](specs/SCHEMA-v1.md) | frozen data contracts and conformance vectors |
| [Probe coverage](probes/openclaw/COVERAGE.md) | per-probe coverage and trust boundaries |

## Limitations

- Prompt-injection rules do not cover semantic paraphrase evasion; the
  model-endpoint proxy gates the model conversation, not local tool execution.
- In-process probes are cooperative hooks, not OS hard sandboxes. Pair them
  with the MCP gateway and an external sandbox when a hard boundary is needed.
- Raspberry Pi 4B reference benchmarks are not yet measured; all published
  numbers are from Apple Silicon and RTX 4060 hosts.
- Cloud service, hosted dashboard, coding-agent specialization and a second
  "safety model" on the hot path are out of scope for `1.x`.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
