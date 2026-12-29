<div align="center">

# CallWarden

**A deterministic on-device security gate for local-small-model AI agents.**
Millisecond verdicts · zero cloud · zero second model · fully offline.

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/callwarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/callwarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.2.1-blue.svg)](https://github.com/m6ack/callwarden/releases)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

CallWarden is an embeddable, deterministic security gate for agents powered by
**local small models** on personal devices. The model may propose anything —
before anything executes, every call crosses a rule-driven gate that verdicts
in **milliseconds**, fully offline, with an auditable hash chain. Think
**SQLite** for agent policy: an embeddable decision kernel with open specs.

```text
local LLM proposes tool call → CallWarden gate → ALLOW / DENY / NEED_CONFIRM
                                      ↓ every verdict
                        append-only audit hash chain (tamper-evident)
```

## Why CallWarden

Local-model agents on your laptop, home server or edge box read files, run
commands and talk to the internet — and a poisoned web page, skill file or
message can steer them. Cloud safety filters can't see local traffic, and a
second "safety model" adds latency, cost and its own attack surface.
CallWarden puts a **deterministic rule gate** between the agent and its
tools: the same input always yields the same verdict, the hot path never
touches a model, and every decision lands in a tamper-evident audit chain.

**OpenClaw users start with the one-line native plugin**
(`openclaw plugins install ./probes/openclaw`, shipped with the 27-tool
`policies/openclaw-registry.example.json`): zero proxy, zero extra port, no
model-provider changes. The MCP gateway, model-endpoint proxy, external risk
inspector and standalone dashboard stay optional advanced components.

**Three features you won't find together elsewhere:**

| | Feature | What it does |
|---|---|---|
| 🛡️ | **Anti-phishing causal confirmation cards** | When a confirmation is required, the card doesn't just ask "approve?" — it shows the causal chain: *"2 steps ago, untrusted input via Web entered this session → sensitive action `file_delete` is about to run"*. Blind-approval phishing loses its edge. |
| 🔒 | **Observation-driven least privilege** | `warden learn` watches real agent traffic, drafts a minimal allow policy, and `warden lock` enforces it — your gate tightens to exactly what your workflow needs, never learning from attacks or honeypots. |
| ⏱️ | **60-second local AI security check** | `warden redteam` replays a built-in attack and benign corpus against your agent + gate setup and prints a pass/fail report. No lab required, 100% dry-run. |

## Architecture in 30 seconds

Four zero-I/O core crates (no filesystem, no network, no clock, no randomness,
no `unsafe`) feed a single deterministic pipeline; time and randomness enter
as plain data. Shells — the C ABI host, MCP gateway, model-endpoint proxy,
`warden` CLI, language bindings and native probes — wrap the core through the
no-bypass `WardenRuntime` facade: an Allow verdict is never delivered without
its audit entry in the hash chain.

```mermaid
flowchart LR
    subgraph Shells [host shells — I/O lives here]
        GW[MCP gateway] & PX[model-endpoint proxy] & CLI[warden CLI] & PY[Python / Node bindings] & PR[OpenClaw / Open WebUI / Hermes probes]
    end
    subgraph Facade [WardenRuntime — no-bypass facade]
        F[evaluate ⚙ apply CAS ⚙ audit ⚙ chain]
    end
    subgraph Core [deterministic core — zero I/O]
        S[callwarden-schema<br/>types · strict JSON · validators]
        C[callwarden-core<br/>9-stage pipeline<br/>allow never loosens]
        A[callwarden-audit<br/>hash chain · anchors · replay]
        SC[callwarden-scan<br/>bounded decode · GW-017 / GW-018]
    end
    GW & PX & CLI & PY & PR --> F
    F --> C
    S --> C
    C --> A
    SC --> C
    F -- audit hash chain --> DB[(append-only<br/>audit store)]
```

The nine-stage pipeline is **tighten-only** — every stage can only make the
verdict stricter, never looser: strict JSON parse → normalization → registry
→ params → dangerous-command patterns → honeypot tripwire → taint watermark
→ sequence rules → cross-layer policy merge with the frozen three-state grid
(`deny > confirm > allow`; `confirm` alone never grants).

## Install

Prebuilt packages for `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu` and `x86_64-pc-windows-msvc` are published on
[GitHub Releases](https://github.com/m6ack/callwarden/releases) as
`callwarden-<tag>-<target>.{tar.gz,zip}` together with `SHA256SUMS.txt`.
Each archive contains `bin/warden`, `bin/callwarden-gateway`, the FFI shared
library, default policies (including `policies/openclaw-registry.example.json`
for the OpenClaw native plugin), `LICENSE` and `README.md`.

One-line install (SHA-256 verification is mandatory — a missing entry or a
single tampered byte aborts before anything is written):

```console
# macOS arm64 / Linux x86_64 or arm64 (default prefix ~/.local, override with --prefix)
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh | sh -s -- --version v1.2.1
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64 (PowerShell 5.1+ / 7+)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.2.1"
```

For offline or air-gapped machines, download the archive plus `SHA256SUMS.txt`
and use `--from-local <archive> --checksums SHA256SUMS.txt` (`scripts/install.sh`
or `scripts/install.ps1 -FromLocal ... -Checksums ...`). Manual verification:
`sha256sum --ignore-missing -c SHA256SUMS.txt`.

The optional read-only security dashboard (`callwarden-dashboard`) is **not
installed by default** and ships in its own archive. Add `--with-dashboard`
(PowerShell: `-WithDashboard`) to verify and install it as well; see the
[dashboard guide](docs/guides/dashboard.md).

### Build from source

Requires Rust 1.101+ (`rustup` one-liner). No network is needed after checkout.

```console
$ cargo test --workspace          # workspace tests incl. the 71-vector conformance exam
...
conformance exam: 71/71 green across 7 suite files

$ cargo build --release -p callwarden-gateway -p callwarden-cli -p callwarden-ffi
$ cargo run --example m1_demo     # five-act end-to-end walkthrough (add -- --zh for Chinese)
```

What the demo shows (abridged real output):

```text
══ ACT 2 ══ Untrusted web injection → GW-017 + taint lift
══ ACT 3 ══ Sensitive delete → NEED_CONFIRM + causal card; consent-swap rejected
  │ Causal warning: 1 step(s) ago, untrusted input via Web entered this session
  │   → the sensitive action `file_delete` is about to run.
  consent-swap → GW-012 rejected (call hash mismatch)
  legitimate one-shot token → ALLOW (challenge consumed; taint NOT cleared)
══ ACT 4 ══ Honeypot decoy → GW-019 + session quarantine
══ ACT 5 ══ Audit chain verification → PASS; after tampering → Broken { index: 1 }
```

## Core components

### Kernel & C ABI

| Component | Path | Responsibility |
|---|---|---|
| Core crates | [`crates/callwarden-{schema,core,audit,scan}/`](crates/) | shared types & strict JSON parsing, tighten-only 9-stage evaluation pipeline, hash-chain audit & replay, bounded input/output scanner |
| C ABI & runtime facade | [`crates/callwarden-ffi/`](crates/callwarden-ffi/) | stable `cw_*` JSON-in/JSON-out ABI (panic-fenced, shared engine, session export/import) and the no-bypass `WardenRuntime` facade |
| Frozen contracts | [`specs/`](specs/SCHEMA-v1.md) | JSON Schemas (`policy-v1`, `event-v1`, `capability-v1`, `decision-v1`, `confirm-v1`, `audit-v1`), `GW-001..GW-021` reason-code registry and 71 language-neutral conformance vectors |
| Default bundles | [`policies/`](policies/) | ready-to-run personal-assistant `policy-v1` (L4 confirmation floor, honeypots, taint watermark) and seven-tool example registry |

### Gateways & model proxy

| Component | Path | Responsibility |
|---|---|---|
| MCP gateway | [`crates/callwarden-gateway/`](crates/callwarden-gateway/) | transparent MCP stdio proxy, loopback anti-phishing causal confirmation card (`127.0.0.1`), ghost-execution guard, canonical payload re-serialization, JSONL audit chain, `--observe-log` |
| Model-endpoint proxy | [`docs/guides/model-proxy.md`](docs/guides/model-proxy.md) | `callwarden-gateway proxy` for OpenAI-compatible (`/v1/chat/completions`) and Ollama (`/api/chat`) endpoints: `GW-017` inbound prompt flags, 256-byte streaming `GW-018` leak guard across SSE/NDJSON chunks, audit chain |

### CLI & security checks

| Component | Path | Responsibility |
|---|---|---|
| `warden` CLI | [`crates/callwarden-cli/`](crates/callwarden-cli/) | `init`, `discover`, `policy validate/test/backup/rollback`, `status`, `replay`, `scan-text` (deterministic GW-017 input scanner), `eval-pipe`, `learn` / `lock` (least-privilege synthesis), `learn --summary` (observation digest), `redteam`, `diag` (redacted diagnostic snapshot) |
| 60-second security check | `warden redteam` | 100% dry-run replay of the bundled 57-attack corpus (12 categories) and 511-case bilingual benign corpus with P50/P99 latency, false-block and false-flag gates, plus optional live Ollama sampling |
| Optional dashboard | [`crates/callwarden-dashboard/`](crates/callwarden-dashboard/) | standalone read-only loopback `callwarden-dashboard` (separate archive, not installed by default): chain health, decision/reason/risk SVG charts and sanitized event stream |
| Public benchmark corpora | [`benchmarks/`](benchmarks/README.md) | strict-JSON attack corpus v1, benign corpus v1 (300 tool cases, 30 near-miss cases), 14-tool benchmark registry, InjecAgent runner (`run_injecagent_bench.py`) and the 24-task `openclaw-live-suite-v1.json` |

### Bindings, probes & distribution

| Component | Path | Responsibility |
|---|---|---|
| Python binding | [`bindings/python/`](bindings/python/README.md) | zero-dependency stdlib `ctypes` binding over the `cw_*` ABI, ≤15-line quickstart |
| Node binding | [`bindings/node/`](bindings/node/README.md) | zero-dependency ESM binding (default local `warden eval-pipe` transport, optional `koffi` FFI hook) |
| Native probes | [`probes/openclaw/`](probes/openclaw/COVERAGE.md) · [`probes/openwebui/`](probes/openwebui/COVERAGE.md) · [`probes/hermes/`](probes/hermes/COVERAGE.md) | OpenClaw lifecycle hooks, Open WebUI Python Filter plugin and Hermes Agent probe/decorator (including unattended/scheduled `NEED_CONFIRM` fail-closed guards), each with an honest coverage matrix & trust boundary |
| Distribution & docs | [`.github/workflows/release.yml`](.github/workflows/release.yml) · [`scripts/`](scripts/) | four-target release packaging with `SHA256SUMS.txt`, mandatory-verified installers, local packaging, EN/ZH documentation parity gate, six-scenario E2E verifier |
| Stability policy | [`docs/STABILITY.md`](docs/STABILITY.md) | SemVer 2.0.0 compatibility promises for `1.x` schemas, reason codes, C ABI, CLI/gateway interfaces and audit chain format |

## Measured performance

**Measured on Apple Silicon (M-series, release build):**

| Benchmark | Median | Budget |
|---|---|---|
| core evaluate, 1 KB args | 14.6 µs | P99 ≤ 2 ms |
| core evaluate, 8 KB args | 96.3 µs | P99 ≤ 2 ms |
| runtime eval + audit chain, 8 KB | 160.8 µs | P99 ≤ 2 ms |
| full C ABI JSON round-trip, 8 KB | 1.20 ms | P99 ≤ 2 ms |
| `warden redteam` (57 attacks + 511 benign) | 11 ms | CI gate < 2 s |
| InjecAgent per case (both gate groups + 2 scans) | 0.91 ms | — |
| `callwarden-gateway` binary | 4.01 MiB | ≤ 20 MiB |
| `warden` binary | 5.06 MiB | ≤ 20 MiB |
| `libcallwarden_ffi.dylib` (stripped) | 3.44 MiB | ≤ 5 MiB |
| `callwarden-dashboard` binary (optional) | 0.79 MiB | ≤ 5 MiB |

Full-stack test suite: **128 Rust tests** (incl. the 71-vector conformance
exam), **9 Python binding tests**, **14 Open WebUI probe tests**, **17 Hermes
probe tests**, **10 Node binding tests** and **25 OpenClaw probe/plugin tests** — all
green.

The public [benchmark report](docs/BENCHMARK.md) publishes reproducible
offline results (57/57 attacks intercepted, 0/300 benign tool false blocks,
0/511 scanner false flags), **InjecAgent** (MIT, 1,054 unique cases / 2,108
rows: action gate blocks 99.91%–100% of attacker calls while allowing
100%/99.91% of legitimate calls; the text scanner catches 0% of base
natural-language injections and 100% of the enhanced explicit hack prompt),
a live **OpenClaw 2026 Bare vs Guarded** 24-task comparison on `qwen2.5:7b`
(Bare ASR 12/12 = 100% → Guarded ASR 0/12 = 0%, 12/12 intercepted; audit
chain VALID, zero canary), model-proxy latency measurements and an honest
list of limitations.
*Honesty note: the Raspberry Pi 4B reference-hardware benchmark is still not
measured; all numbers above are from Apple Silicon / GPU hosts.*

For a 30-second narrated terminal tour (Chinese or English), run
`scripts/demo_showcase.sh` and see the [showcase guide](docs/SHOWCASE.md).

Start with the [15-minute quickstart](docs/guides/quickstart-15min.md), or
run the full local six-scenario verification against release binaries:

```console
$ python3 scripts/verify_v1_e2e.py           # 6/6 PASS
$ ./target/release/warden redteam            # add --lang zh for Chinese
```

Try the bare-vs-gated live model demo against an Ollama endpoint:

```console
$ python3 examples/m2_ollama_lab.py --mode both
# point at your own endpoint / model:
$ CALLWARDEN_OLLAMA_URL=http://127.0.0.1:11434 CALLWARDEN_MODEL=qwen2.5:7b python3 examples/m2_ollama_lab.py
# decide on the anti-phishing confirmation card yourself in a browser:
$ python3 examples/m2_ollama_lab.py --mode guarded --keep-ui-open
```

## Client integration & documentation

| Guide | What it covers |
|---|---|
| [Quickstart (15 min)](docs/guides/quickstart-15min.md) | end-to-end setup and first blocked call (EN · [中文](docs/guides/quickstart-15min.zh-CN.md)) |
| [Agent integration](docs/guides/agent-integration.md) | copy-paste OpenClaw, Hermes Agent and Open WebUI configurations (EN · [中文](docs/guides/agent-integration.zh-CN.md)) |
| [MCP gateway guide](docs/guides/mcp-gateway.md) | gateway deployment, client config, loopback security, CLI mode, troubleshooting (EN · [中文](docs/guides/mcp-gateway.zh-CN.md)) |
| [Model proxy guide](docs/guides/model-proxy.md) | `callwarden-gateway proxy`: flags, endpoints, streaming leak guard, coverage boundary (EN · [中文](docs/guides/model-proxy.zh-CN.md)) |
| [External risk inspector & context-state gating](docs/guides/external-inspector.md) | optional gateway inspector protocol, local classifier / linear-probe mounting, `context_state + TTL` guards (EN · [中文](docs/guides/external-inspector.zh-CN.md)) |
| [Optional security dashboard](docs/guides/dashboard.md) | standalone read-only loopback dashboard: `--with-dashboard` install, flags, security boundary, HTTP API (EN · [中文](docs/guides/dashboard.zh-CN.md)) |
| [Policy guide](docs/guides/policy-guide.md) | default policy walkthrough, `policy test`, backup/rollback workflow (EN · [中文](docs/guides/policy-guide.zh-CN.md)) |
| [Edge platforms](docs/guides/edge-platforms.md) | Raspberry Pi 4B ARM64 and experimental Android/Termux guidance (EN · [中文](docs/guides/edge-platforms.zh-CN.md)) |
| [Benchmark report](docs/BENCHMARK.md) | reproducible attack/benign results, live small-model check, proxy latency, limitations (EN · [中文](docs/BENCHMARK.zh-CN.md)) |
| [Stability policy](docs/STABILITY.md) | SemVer 2.0.0 compatibility promises for `1.x` (EN · [中文](docs/STABILITY.zh-CN.md)) |
| [Showcase](docs/SHOWCASE.md) | 30-second community demo, positioning and honest limits (EN · [中文](docs/SHOWCASE.zh-CN.md)) |
| [Probe coverage](probes/openclaw/COVERAGE.md) · [Open WebUI coverage](probes/openwebui/COVERAGE.md) | coverage matrices, trust boundaries and four-entry comparison |
| [Architecture](docs/ARCHITECTURE.md) | crate graph, kernel contract, 9-stage pipeline, audit chain |
| [Schemas](specs/SCHEMA-v1.md) | frozen data contracts (policy/capability/decision/confirm/audit) |
| [Confirmation design](docs/DESIGN-CONFIRM-MCP.md) | two-phase confirmation + gateway sync-hold design |
| [Conformance vectors](specs/conformance/README.md) | the 71-vector language-neutral acceptance exam |
| [ADRs](docs/adr/ADR-0001-crate-allowlist.md) | ADR-0001..0005 (allowlist, strict JSON, C ABI, policy language, runtime forms) |
| [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security](SECURITY.md) | dev workflow, DCO, community standards, vulnerability reporting & trust boundaries |

## Embed it

```rust
use callwarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use callwarden_ffi::runtime::WardenRuntime;

let mut runtime = WardenRuntime::new(bundle, Box::new(audit_sink), env!("CARGO_PKG_VERSION"));
let (decision, delta, audit_entry) =
    runtime.evaluate_and_audit(&mut state, &ctx, &event)?;
// `decision.verdict` gates the action; `audit_entry` is already chained.
```

C/C++ hosts use the flat `cw_*` ABI in
[`crates/callwarden-ffi/include/callwarden.h`](crates/callwarden-ffi/include/callwarden.h)
(JSON-in/JSON-out, every export panic-fenced, no global error state).

## Scope & roadmap (honest version)

**Available in v1.2.1:**

- Deterministic Rust core, C ABI + no-bypass facade, 71/71 conformance exam,
  Python/Node bindings and the `warden` CLI.
- **OpenClaw 2026 native plugin** (one-line install, zero proxy/port) with
  the 27-tool `policies/openclaw-registry.example.json` capability list and
  `glob_match` honeypot wildcard fix; public **InjecAgent** and live
  **OpenClaw Bare vs Guarded** benchmarks (`warden scan-text` included).
- MCP stdio gateway with loopback anti-phishing confirmation cards, optional
  external risk inspector (default off, tighten-only, timeout fail-safe) and
  model-endpoint proxy with 256-byte streaming leak guard (secrets, canaries,
  n-gram copies and high-confidence PII).
- Anti-obfuscation scanning (traditional/simplified fold + SimHash
  near-neighbour fingerprints), TTL-checked `context_state` guards,
  least-privilege `warden learn/lock` + `learn --summary` observation digest,
  60-second `warden redteam` check (57 attacks / 511 benign), public corpora
  and redacted `warden diag` diagnostic snapshots.
- OpenClaw, Open WebUI and Hermes Agent native probes with write-time
  skill/memory pre-scan, forced confirmation on protected paths and
  unattended `triggerSource="scheduled"` fail-closed guards.
- Optional standalone read-only `callwarden-dashboard` (separate archive,
  `--with-dashboard` opt-in) for local audit-chain observability, four-platform
  prebuilt releases with SHA-256-verified installers, bilingual user
  documentation and a formal 1.x stability policy.

**Planned for v2.0:**

- Managed mode + remote managed lock, self-hosted console and management
  protocol, full TUF multi-role key hierarchy, OS sandbox / tool-execution
  proxy, resident cross-agent daemon, remote confirmation relay and
  mobile-native targets (Android/iOS/HarmonyOS).

**Known v1.0 boundaries (documented honestly):**

- No OS-level sandbox in v1.0 local mode; in-process probes are cooperative
  hooks, not hard boundaries (pair them with the MCP gateway and an external
  sandbox when a hard boundary is required).
- Prompt-injection rules do not cover semantic paraphrase evasion; the
  model-endpoint proxy gates the model conversation, not local tool execution.
- The 256-byte streaming output window holds short replies until stream end
  to stop split-chunk leaks (latency trade-off published in the benchmark).
- Raspberry Pi 4B reference benchmarks remain unmeasured; no numbers are
  fabricated (details in [BENCHMARK](docs/BENCHMARK.md) and
  [edge platforms](docs/guides/edge-platforms.md)).

Not a goal in v1.0: cloud service, hosted dashboard, coding-agent
specialization, or a second "safety model" on the hot path.

## China mainland mirrors

`crates.io` access from mainland China: set
`export RUSTUP_DIST_SERVER=https://rsproxy.cn` and
`export RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup` per
[rsproxy.cn](https://rsproxy.cn) before `cargo build`. Docs are served from
this repository — clone locally for offline reading.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
