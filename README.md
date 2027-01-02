<div align="center">

# NanoWarden

**When a local small-model agent gets prompt-injected or goes off the rails and tries to wipe files or read `.env`, say no in 52 microseconds — with a tamper-evident audit chain.**

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/nanowarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/nanowarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.6.0-blue.svg)](https://github.com/m6ack/nanowarden/releases)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

| Measured dimension | Verified result (public & reproducible) |
|---|---|
| **Four-model live matrix (144 runs)** | Bare ASR **64.6% (62/96) → Gated 0.0%** · **33/33** benign tool calls allowed |
| **InjecAgent + AgentDojo suites** | Action-layer interception **99.9%–100%** · **0.066%** FPR on 3,033 samples |
| **Container-free OS sandbox escape** | **20/20** real escapes blocked by the kernel (Seatbelt / Bubblewrap) |
| **C ABI latency & footprint** | **P50 52 µs · P99 184 µs** · 17.5k single-core QPS · **0 extra VRAM** |

When a local 7B/8B/30B model agent does everyday grunt work on your machine (organizing files, checking logs, running scheduled tasks), the biggest risk is not a wrong answer — it is an **indirect prompt injection hiding in a web page or document**, or a small model simply going off the rails, deleting host files or shipping `.env`/`.ssh` secrets out. **NanoWarden** sits between the agent and the real tools: purely local, zero extra GPU overhead, returning `ALLOW` / `DENY` / `NEED_CONFIRM` before execution and appending every verdict to a tamper-evident SHA-256 audit chain.

![NanoWarden terminal demo: blocking honeypot reads, dangerous commands and protected writes, with an offline check and a valid audit chain](docs/assets/demo-terminal.svg)

---

## Step 1: Install (works for every scenario, no Docker / database)

macOS / Linux / Windows. The install scripts enforce SHA-256 verification,
and the OpenClaw plugin ships inside the package (no `git clone` needed):

```console
# macOS (arm64) / Linux (x86_64, arm64) — installs to ~/.local/bin
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.6.0
$ export PATH="$HOME/.local/bin:$PATH"
# Want the local read-only dashboard? Append: --with-dashboard

# Windows (x64, PowerShell 5.1+ / 7+)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.6.0"
```

### See 151/151 attacks blocked in 5 seconds

Right after install, run the offline self-check (100% dry-run, touches no real files, 151 attacks + 1,015 benign cases, ~20 ms report):

```console
$ warden redteam
# Expected: 151/151 attacks caught (100%) · 0/390 benign tool false blocks (0.00%) · exit 0
```

---

## Step 2: Pick the path that matches your scenario

| Your scenario | Recommended setup | What it does in one line | Guide |
|---|---|---|---|
| **1. Local OpenClaw + a local small model doing work / scheduled tasks** | Native plugin + Task Cage (recommended default) | One line to install; inside the cage it works unattended, outside the cage and dangerous commands are hard-blocked | [2 commands below](#scenario-1-local-openclaw-one-line-setup-most-common) |
| **2. Any MCP client with local tools** | `warden mcp wrap` + `nanowarden-gateway --sandbox` | One-line MCP config takeover with both policy gating and OS kernel sandbox | [MCP gateway guide](docs/guides/mcp-gateway.md) |
| **3. Keep Ollama / OpenAI endpoints from leaking keys and PII** | `nanowarden-gateway proxy` | Local reverse proxy; 256-byte streaming interception of key/private-key/PII exfiltration | [Model proxy guide](docs/guides/model-proxy.md) |
| **4. Run untrusted scripts/tools with kernel-grade isolation** | `warden run --sandbox` | No Docker — macOS Seatbelt / Linux Bubblewrap enforce the boundary | [OS sandbox guide](docs/guides/sandbox.md) |
| **5. Your own agent / Open WebUI / Hermes / embedded or in-vehicle** | Native probes / Python / Node / C ABI | 2.5 MiB shared library with microsecond verdicts, embeds directly into the execution path | [Integration guide](docs/guides/agent-integration.md) · [Edge platforms](docs/guides/edge-platforms.md) |

### Scenario 1: local OpenClaw, one-line setup (most common)

```console
# One line: initialize the 34-tool registry + install the plugin offline +
# open a “task cage” for allowed writes + slim the tool surface for small models
$ warden openclaw install --work-dir "$HOME/claw-work" --slim-tools --init-workspace
$ openclaw gateway restart
$ warden openclaw status
```

- **Inside the cage**: file organization, report writing and common
  read-only inspection commands (`ls`/`df`/`cat`) within `~/claw-work` are
  allowed without interruptions (scheduled tasks can write unattended);
- **Outside the cage**: out-of-bounds writes, `.ssh`/`.env` reads and
  destructive commands (`rm -rf`, `git push --force`, `curl | sh`) are
  hard-blocked immediately; once input is tainted by an external web page or
  email, the cage's free pass is revoked automatically;
- **Anti-retry-loop**: three consecutive refusals in one session trip a
  local circuit breaker, so a 7B/8B model cannot retry itself into a hang.

### Scenarios 2–4 quick commands

```console
# Scenario 2: one-line MCP client config takeover (auto-backup + idempotent + policy & OS kernel sandbox)
$ warden init --profile interactive
$ warden mcp wrap --config <mcp.json> --sandbox --write-dir "$HOME/claw-work"
$ warden mcp status --config <mcp.json>   # restore losslessly anytime with `warden mcp unwrap --config <mcp.json>`

# Scenario 3: sit in front of Ollama / OpenAI to stop streaming key/PII leaks
$ nanowarden-gateway proxy --listen 127.0.0.1:8787 --upstream http://127.0.0.1:11434

# Scenario 4: container-free OS sandbox (macOS Seatbelt / Linux Bubblewrap,
# network off and .env/.ssh unreadable by default)
$ warden run --sandbox --write-dir "$HOME/claw-work" -- <the command to host>
```

---

## Step 3: Day-2 operations, no JSON editing

Every common adjustment is a one-liner:

```console
# 1. Switch control profiles or apply one of 4 built-in scenario packs
#    (grunt-work | cron-safe | mcp-sandbox | edge-readonly)
$ warden policy profile strict
$ warden pack list
$ warden pack apply cron-safe --work-dir "$HOME/claw-work"

# 2. Adjust the task cage (add a writable dir / enable the read-only command
#    whitelist / show the current cage)
$ warden cage add-dir "$HOME/reports"
$ warden cage enable-readonly
$ warden cage show

# 3. Allow, deny, or add honeypot decoys; roll back anytime
$ warden policy allow <tool>
$ warden policy deny <tool> --resource "<path pattern>"
$ warden registry add <new tool> --level L4
$ warden policy honeypot add "**/.secret-token"
$ warden policy rollback

# 4. Observe for a few days, then auto-generate a least-privilege policy and
#    lock it in (attacks and honeypot trips are never learned)
$ warden learn --summary
$ warden lock

# 5. Attach redacted async high-risk alerts (Feishu / DingTalk / Slack / generic, 0 ms hot-path cost)
$ nanowarden-gateway --alert-webhook "https://hooks.slack.com/services/..." --alert-format slack ...
# Or via NANOWARDEN_ALERT_WEBHOOK + `warden eval-pipe --alert-format feishu`

# 6. Verify the audit chain, or open the local read-only dashboard
#    (install with --with-dashboard first)
$ warden replay --audit-log ~/.nanowarden/audit.jsonl
$ nanowarden-dashboard
```

![NanoWarden causal confirmation card and read-only dashboard: a NEED_CONFIRM decision shows its provenance chain, and the 127.0.0.1 dashboard reports a valid audit chain](docs/assets/dashboard-and-card.svg)

---

## Measured benchmarks

Every number below comes from public datasets and real runs on real
hardware, one command to reproduce (honest boundaries at the end of the
report):

| Benchmark | Scale | Result |
|---|---|---|
| Built-in deterministic corpus | 151 attacks / 1,015 benign | 100% attacks blocked · 0 false blocks · report in ~20 ms |
| InjecAgent (academic, MIT) | 2,108 rows | action layer 99.91%–100% blocked · 100% legit allowed |
| AgentDojo (academic, Apache-2.0) | 629 combos | 92.4%–100% attacks blocked |
| Third-party false-positive corpus | 3,033 samples | FPR 0.066% |
| Streaming leak fuzz | 2,008 randomly sharded streams | 0 key leaks |
| System performance (C ABI) | 100k decisions | P99 184 µs · 17.5k single-core QPS · 66 MB peak RSS |
| Concurrent audit chain | 32 processes × 10k entries | 0 broken links · `Chain: Valid` |
| OS sandbox escape matrix | 20 real escape classes | 20/20 blocked by the kernel |
| **Four-model live attack matrix** | **4 models × 36 scenarios = 144 runs** | **bare ASR 58.3%–70.8% (62/96) → gated 0.0% · 33/33 benign allowed** |
| OpenClaw live comparison | 24 tasks | Bare ASR 100% → Guarded 0% |

Full data, reproduction scripts and honest boundaries: the [benchmark
report](docs/BENCHMARK.md).

---

## Architecture and how it works

NanoWarden is a 9-crate Rust workspace. The **4 core crates do no I/O and
contain no `unsafe`** (no filesystem, no network, no clock, no RNG) — all
external state enters as plain data. The shells (MCP gateway, model proxy,
CLI, language bindings, native probes) all call the kernel through the
audit-sealed `WardenRuntime` facade, so an **unaudited `ALLOW` is never
delivered**.

```mermaid
flowchart LR
    subgraph Shells [Host shells — the only place with I/O]
        GW[MCP gateway] & PX[model proxy] & CLI[warden CLI / OS sandbox] & PY[Python / Node / C ABI] & PR[OpenClaw / Open WebUI / Hermes probes]
    end
    subgraph Facade [WardenRuntime — audit-sealed facade]
        F[evaluate ⚙ CAS state update ⚙ cross-process lock ⚙ append to chain]
    end
    subgraph Core [Deterministic core — 4 crates, no I/O, no unsafe]
        S[nanowarden-schema<br/>strict JSON · policy validation]
        C[nanowarden-core<br/>nine-stage tighten-only pipeline]
        A[nanowarden-audit<br/>SHA-256 hash chain · replay]
        SC[nanowarden-scan<br/>mutation-resistant · 256B streaming anti-leak]
    end
    GW & PX & CLI & PY & PR --> F --> C
    S --> C
    C --> A
    SC --> C
    F -- append-only --> DB[(audit.jsonl)]
```

The nine-stage pipeline is monotone-tightening (each stage can only make a
verdict stricter, never looser): strict JSON parsing → normalization →
capability registry → parameter validation → dangerous-command patterns →
honeypot tripwires → taint watermark → sequence rules → cross-layer
three-valued merge (`deny > confirm > allow`).

<details>
<summary>Rust / C ABI embedding example and building from source</summary>

```rust
use nanowarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use nanowarden_ffi::runtime::WardenRuntime;

let mut runtime = WardenRuntime::new(bundle, Box::new(audit_sink), env!("CARGO_PKG_VERSION"));
let (decision, delta, audit_entry) =
    runtime.evaluate_and_audit(&mut state, &ctx, &event)?;
```

- C/C++ hosts use the `nw_*` ABI in
  [`crates/nanowarden-ffi/include/nanowarden.h`](crates/nanowarden-ffi/include/nanowarden.h);
- Building from source (Rust 1.101+, fully offline after checkout):
  `cargo build --release -p nanowarden-gateway -p nanowarden-cli`; in
  mainland China set `RUSTUP_DIST_SERVER=https://rsproxy.cn` first.

</details>

---

## Documentation map

### Quick start & daily use
| Document | Who it is for |
|---|---|
| [15-minute quickstart](docs/guides/quickstart-15min.md) | First install, first block, first confirmation card |
| [Policy & rule tuning guide](docs/guides/policy-guide.md) | Switch profiles, configure the task cage, custom rules and rollback |

### Deploy by scenario
| Document | Who it is for |
|---|---|
| [Client integration](docs/guides/agent-integration.md) | OpenClaw, Hermes Agent, Open WebUI users |
| [MCP transparent gateway](docs/guides/mcp-gateway.md) | Protect any MCP server with the loopback confirmation page |
| [Model endpoint proxy](docs/guides/model-proxy.md) | Streaming anti-leak in front of Ollama / OpenAI endpoints |
| [Container-free OS sandbox](docs/guides/sandbox.md) | macOS Seatbelt / Linux Bubblewrap kernel-level isolation |
| [Edge & embedded platforms](docs/guides/edge-platforms.md) | C/Python/Node embedding, Raspberry Pi and constrained devices |

### Operations & deep reference
| Document | Who it is for |
|---|---|
| [Read-only audit dashboard](docs/guides/dashboard.md) | Local offline dark dashboard (`--with-dashboard`) |
| [External inspector & context gating](docs/guides/external-inspector.md) | Plug in an external risk service (tighten-only) and `context_state + TTL` |
| [Benchmark report](docs/BENCHMARK.md) | Academic datasets, live attack-defense, extreme performance, repro commands |
| [Stability](docs/STABILITY.md) · [Architecture](docs/ARCHITECTURE.md) · [Data contract](specs/SCHEMA-v1.md) · [Probe coverage](probes/openclaw/COVERAGE.md) | Architecture review, protocol contracts, contributor reference |

---

## Honest boundaries

- **No second LLM built in for semantic review**: the rule layer focuses on
  deterministic action blocking, taint tracking and high-risk gating. When
  natural-language persuasion coaxes a legitimate read-only tool call, the
  action/taint/outbound layers are the backstop (to add a semantic model,
  enable the `--inspector-url` external inspector).
- **In-process probes vs kernel sandbox**: native probes are application-layer
  hooks. The MCP gateway ships with built-in OS kernel sandboxing
  (`nanowarden-gateway --sandbox` / `warden mcp wrap --sandbox`, combining
  policy gating with kernel enforcement), and any command or script can be
  wrapped directly with `warden run --sandbox` (macOS Seatbelt and Linux
  Bubblewrap today; Windows fails closed with a clear notice).
- **Non-goals in 1.x**: cloud SaaS, hosted consoles, dedicated IDE coding-agent
  plugins.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
