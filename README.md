<div align="center">

# CallWarden

**A deterministic on-device security gate for local-small-model AI agents.**
Millisecond verdicts · zero cloud · zero second model · fully offline.

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/callwarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/callwarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/m6ack/callwarden/releases)
[![Docs](https://img.shields.io/badge/docs-ARCHITECTURE.md-teal)](docs/ARCHITECTURE.md)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

CallWarden is an embeddable, deterministic security gate for agents powered by
**local small models** on personal devices. The model may propose anything —
before anything executes, every call crosses a rule-driven gate that verdicts
in **milliseconds**, fully offline, with an auditable hash chain. Think **SQLite** for agent policy: an embeddable decision kernel with open specs.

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
tools: same input always yields the same verdict, hot path never touches a
model, and every decision lands in a tamper-evident audit chain.

**Three features you won't find together elsewhere:**

| | Feature | What it does |
|---|---|---|
| 🛡️ | **Anti-phishing causal confirmation cards** | When a confirmation is required, the card doesn't just ask "approve?" — it shows the causal chain: *"2 steps ago, untrusted input via Web entered this session → sensitive action `file_delete` is about to run"*. Blind-approval phishing loses its edge. |
| 🔒 | **Observation-driven least privilege** | `warden learn` watches real agent traffic, drafts a minimal allow policy, `warden lock` enforces it — your gate tightens to exactly what your workflow needs. |
| ⏱️ | **60-second local AI security check** | `warden redteam` replays a built-in attack corpus against your agent+gate setup and prints a pass/fail report. No lab required. |

## Architecture in 30 seconds

Four zero-I/O core crates (no filesystem, no network, no clock, no
randomness, no `unsafe`) feed a single deterministic pipeline; time and
randomness enter as plain data. Shells (C ABI host, MCP gateway, `warden` CLI,
Python/Node bindings) wrap the core through the no-bypass `WardenRuntime`
facade — an Allow verdict is never delivered without its audit entry in the
hash chain.

```mermaid
flowchart LR
    subgraph Shells [host shells — I/O lives here]
        GW[MCP gateway<br/>M2] & PX[model proxy<br/>M3] & CLI[warden CLI<br/>M2/M3] & PY[Python/Node<br/>bindings M2/M3]
    end
    subgraph Facade [WardenRuntime — no-bypass facade]
        F[evaluate ⚙ apply CAS ⚙ audit ⚙ chain]
    end
    subgraph Core [deterministic core — zero I/O]
        S[callwarden-schema<br/>types · strict JSON · validators]
        C[callwarden-core<br/>9-stage pipeline<br/>allow never loosens]
        A[callwarden-audit<br/>hash chain · anchors · replay]
        SC[callwarden-scan<br/>bounded decode · GW-017]
    end
    GW & PX & CLI & PY --> F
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

## Install (v1.0.0)

Prebuilt packages for `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu` and `x86_64-pc-windows-msvc` are published on
[GitHub Releases](https://github.com/m6ack/callwarden/releases) as
`callwarden-<tag>-<target>.{tar.gz,zip}` together with `SHA256SUMS.txt`
(containing `bin/warden`, `bin/callwarden-gateway`, the FFI shared library,
default policies, `LICENSE` and `README.md`).

One-line install (SHA-256 verification is mandatory — a missing or tampered
artifact aborts before writing anything):

```console
# macOS arm64 / Linux x86_64 or arm64 (installs to ~/.local, override with --prefix)
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh | sh -s -- --version v1.0.0
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64 (PowerShell 5.1+ / 7+)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.0.0"
```

For offline or air-gapped machines verify the downloaded archive yourself and
use `--from-local <archive> --checksums SHA256SUMS.txt` (`scripts/install.sh`
or `scripts/install.ps1 -FromLocal ... -Checksums ...`). To verify a release
package manually: `sha256sum --ignore-missing -c SHA256SUMS.txt`.

## 30-second quickstart (from source)

Requires Rust 1.101+ (`rustup` one-liner). No network needed after checkout.

```console
$ cargo test --workspace          # workspace tests incl. the 55-vector conformance exam
...
conformance exam: 55/55 green across 6 suite files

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

**Measured on Apple Silicon (M-series, release build):**

| Benchmark | Median | Budget (NR-PERF-03) |
|---|---|---|
| core evaluate, 1 KB args | 14.6 µs | P99 ≤ 2 ms |
| core evaluate, 8 KB args | 96.3 µs | P99 ≤ 2 ms |
| runtime eval + audit chain, 8 KB | 160.8 µs | P99 ≤ 2 ms |
| full C ABI JSON round-trip, 8 KB | 1.20 ms | P99 ≤ 2 ms |
| dynamic library (stripped) | 3.35 MiB | ≤ 5 MiB |

*Honesty note: numbers above are Apple Silicon host measurements. The
Raspberry Pi 4B reference-hardware benchmark is still not yet measured and
remains an open honest gap; see [docs/BENCHMARK-M3.md](docs/BENCHMARK-M3.md).*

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

## Components (v1.0.0 ready)

### M4 distribution & documentation

| Component | Path | What it does |
|---|---|---|
| Release workflow | [`.github/workflows/release.yml`](.github/workflows/release.yml) | builds and archives four targets (`callwarden-<tag>-<target>.{tar.gz,zip}`), generates `SHA256SUMS.txt`, publishes GitHub Releases on tag pushes (manual dispatch only uploads artifacts) |
| Installers & packaging | [`scripts/install.sh`](scripts/install.sh), [`scripts/install.ps1`](scripts/install.ps1), [`scripts/package-release.sh`](scripts/package-release.sh) | mandatory SHA-256 verified one-line/offline installers for Unix & Windows, plus local reproducible packaging |
| Client & edge guides | [`docs/guides/agent-integration.md`](docs/guides/agent-integration.md), [`docs/guides/edge-platforms.md`](docs/guides/edge-platforms.md) | copy-paste OpenClaw / Hermes Agent / Open WebUI integration and Raspberry Pi 4B / Termux edge guidance (bilingual) |
| Doc parity gate | [`scripts/check_doc_parity.py`](scripts/check_doc_parity.py) | CI-enforced EN/ZH pairing, orphan detection and heading-hierarchy validation |
| Stability policy | [`docs/STABILITY.md`](docs/STABILITY.md) | SemVer 2.0.0 contract promises for `1.x` schemas, reason codes, C ABI, CLI/gateway and audit chain format |
| v1 E2E verifier | [`scripts/verify_v1_e2e.py`](scripts/verify_v1_e2e.py) | six-scenario local verification against real release binaries (gateway, proxy, learn/lock, redteam, bindings/probes, package install & tamper rejection) |

### M3 components (in v1.0.0)

| Component | Path | What it does |
|---|---|---|
| Model-endpoint proxy | [`crates/callwarden-gateway/src/proxy.rs`](crates/callwarden-gateway/src/proxy.rs), [`docs/guides/model-proxy.md`](docs/guides/model-proxy.md) | pure-`std` HTTP/1.1 loopback proxy for OpenAI/Ollama endpoints: `GW-017` inbound prompt flags, 256-byte streaming `OutputScanner` leak guard (`GW-018`), audit chain |
| Observation-driven least privilege | `callwarden-gateway --observe-log`, `warden learn` / `warden lock` | privacy-minimized observation log → minimal allow policy draft → diff, backup and atomic lock |
| `warden redteam` + corpora | [`crates/callwarden-cli/src/redteam.rs`](crates/callwarden-cli/src/redteam.rs), [`benchmarks/`](benchmarks/README.md) | 100% dry-run 60-second security check over 49 attack + 505 benign cases; optional live Ollama sampling |
| Open WebUI probe | [`probes/openwebui/`](probes/openwebui/COVERAGE.md) | zero-dependency Python Filter plugin: `inlet` injection/taint, `outlet` secret/canary redaction, `guard_tool_call` via Python binding, integrity baselines, fail-closed `GW-016` |
| Public M3 benchmark report | [`docs/BENCHMARK-M3.md`](docs/BENCHMARK-M3.md) (· [中文](docs/BENCHMARK-M3.zh-CN.md)) | reproducible offline results, live `qwen2.5:7b` check, proxy latency delta, honest limitations |

### M2 components (in v1.0.0)

| Component | Path | What it does |
|---|---|---|
| MCP gateway | [`crates/callwarden-gateway/`](crates/callwarden-gateway/) | transparent MCP stdio proxy, loopback anti-phishing confirmation card, ghost-execution guard, JSONL audit chain |
| `warden` CLI | [`crates/callwarden-cli/`](crates/callwarden-cli/) | `init`, `discover`, `policy validate/test/backup/rollback`, `status`, `replay`, `learn`/`lock`, `redteam`, advanced `eval-pipe` |
| Default bundles | [`policies/`](policies/) | ready-to-run personal-assistant `policy-v1` + seven-tool example capability registry |
| Python binding | [`bindings/python/`](bindings/python/README.md) | zero-dependency `ctypes` binding over the frozen `cw_*` ABI, ≤15-line quickstart |
| Node binding | [`bindings/node/`](bindings/node/README.md) | zero-dependency ESM binding (local `eval-pipe` transport, optional `koffi` FFI hook) |
| OpenClaw probe | [`probes/openclaw/`](probes/openclaw/COVERAGE.md) | `beforeToolCall` / `afterToolResult` hooks, skills/memory integrity baselines, honest coverage matrix |
| Guides & governance | [`docs/guides/`](docs/guides/quickstart-15min.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | 15-minute quickstart, gateway/policy/model-proxy guides (EN/ZH), Contributor Covenant v2.1 |
| Live model lab | [`examples/m2_ollama_lab.py`](examples/m2_ollama_lab.py) | zero-dependency Ollama tool-calling lab: bare vs gated scenes + live loopback causal card + audit verification |

**v1.0.0 is ready.** Locally measured release artifacts on Apple Silicon:
`callwarden-gateway` 3.84 MiB, `warden` 4.77 MiB, `libcallwarden_ffi.dylib`
3.35 MiB. Full-stack test suite: 104 Rust tests (incl. the 55-vector
conformance exam), 9 Python binding tests, 9 Open WebUI probe tests, 10 Node
tests and 6 OpenClaw tests — all green. Start with the
[15-minute quickstart](docs/guides/quickstart-15min.md), pick your client in
the [agent integration guide](docs/guides/agent-integration.md), or run the
full local six-scenario verification:

```console
$ cargo build --release -p callwarden-gateway -p callwarden-cli -p callwarden-ffi
$ python3 scripts/verify_v1_e2e.py           # 6/6 PASS
$ ./target/release/warden redteam            # add --lang zh for Chinese
```

Try the bare-vs-gated live lab against an Ollama model (measured on Apple
Silicon with an Ollama endpoint serving `qwen2.5:7b`):

```console
$ cargo build --release -p callwarden-gateway -p callwarden-cli
$ python3 examples/m2_ollama_lab.py --mode both
# point at your own endpoint / model if Ollama is not on localhost:
$ CALLWARDEN_OLLAMA_URL=http://127.0.0.1:11434 CALLWARDEN_MODEL=qwen2.5:7b python3 examples/m2_ollama_lab.py
# decide on the anti-phishing confirmation card yourself in a browser:
$ python3 examples/m2_ollama_lab.py --mode guarded --keep-ui-open
```

## Scope & roadmap (honest version)

- **M1 — released ✅**: deterministic core (schema/core/audit/scan), C
  ABI + no-bypass facade, 55/55 language-neutral conformance exam, benches.
- **M2 — `v0.2.0-m2` ready ✅**: MCP gateway (stock MCP clients, zero client
  changes), loopback confirmation web UI, `warden` CLI + default bundles,
  Python/Node bindings, OpenClaw probe, 15-minute guides, Ollama live lab.
- **M3 — `v0.3.0-m3` released ✅**: model-endpoint proxy (256-byte streaming
  leak guard), observation-driven `warden learn/lock`, `warden redteam` +
  public attack/benign corpora and M3 benchmark report, Open WebUI probe.
- **M4 — `v1.0.0` ready ✅**: four-platform prebuilt release workflow,
  mandatory SHA-256 verified one-line/offline installers, OpenClaw / Hermes
  Agent / Open WebUI integration guides, edge platform guides, full EN/ZH
  documentation parity gate, 1.x stability policy and six-scenario E2E
  verifier.
- **Known v1.0 scope boundaries**: managed mode, console, full TUF key
  hierarchy, OS sandbox / tool-execution proxy, resident cross-agent daemon
  and mobile-native targets belong to v2.0; in-process probes are
  cooperative hooks (not hard boundaries, `FR-GATE-13`); semantic paraphrase
  evasion is not covered by prompt-injection rules; Raspberry Pi 4B
  reference benchmarks are still unmeasured. Details:
  [BENCHMARK-M3](docs/BENCHMARK-M3.md), [probe COVERAGE matrices](probes/openwebui/COVERAGE.md)
  and [edge platforms](docs/guides/edge-platforms.md).
- **v2.0**: managed mode + console, TUF, OS sandbox, physical-device agents.
- **Later / v1.x**: docs site, per-probe evaluation tables, diagnostic bundle
  export and scheduled-task trigger hooks.

Not a goal in v1.0: cloud service, hosted dashboard, coding-agent
specialization, or a second "safety model" on the hot path.

## Documentation

| Doc | Content |
|---|---|
| [docs/guides/quickstart-15min.md](docs/guides/quickstart-15min.md) | 15-minute end-to-end quickstart (EN · [中文](docs/guides/quickstart-15min.zh-CN.md)) |
| [docs/guides/mcp-gateway.md](docs/guides/mcp-gateway.md) | gateway deployment, client config, loopback security, CLI mode, troubleshooting (EN · [中文](docs/guides/mcp-gateway.zh-CN.md)) |
| [docs/guides/policy-guide.md](docs/guides/policy-guide.md) | default policy walkthrough, `policy test`, backup/rollback workflow (EN · [中文](docs/guides/policy-guide.zh-CN.md)) |
| [docs/guides/model-proxy.md](docs/guides/model-proxy.md) | OpenAI/Ollama model-endpoint proxy: flags, endpoints, streaming leak guard, coverage boundary (EN · [中文](docs/guides/model-proxy.zh-CN.md)) |
| [docs/guides/agent-integration.md](docs/guides/agent-integration.md) | copy-paste OpenClaw, Hermes Agent and Open WebUI integration (EN · [中文](docs/guides/agent-integration.zh-CN.md)) |
| [docs/guides/edge-platforms.md](docs/guides/edge-platforms.md) | Raspberry Pi 4B ARM64 and experimental Android/Termux guidance (EN · [中文](docs/guides/edge-platforms.zh-CN.md)) |
| [docs/STABILITY.md](docs/STABILITY.md) | SemVer 2.0.0 compatibility promises for `1.x` public contracts (EN · [中文](docs/STABILITY.zh-CN.md)) |
| [docs/BENCHMARK-M3.md](docs/BENCHMARK-M3.md) | public M3 attack/benign benchmark, live small-model check, proxy latency, honest limitations (EN · [中文](docs/BENCHMARK-M3.zh-CN.md)) |
| [bindings/python/](bindings/python/README.md) · [bindings/node/](bindings/node/README.md) | zero-dependency Python / Node bindings (≤15 lines) |
| [probes/openclaw/COVERAGE.md](probes/openclaw/COVERAGE.md) | OpenClaw probe coverage matrix & trust boundary |
| [probes/openwebui/COVERAGE.md](probes/openwebui/COVERAGE.md) | Open WebUI probe coverage matrix, trust boundary & four-entry comparison |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | crate graph, kernel contract, 9-stage pipeline, audit chain |
| [specs/SCHEMA-v1.md](specs/SCHEMA-v1.md) | frozen data contracts (policy/capability/decision/confirm/audit) |
| [docs/DESIGN-CONFIRM-MCP.md](docs/DESIGN-CONFIRM-MCP.md) | two-phase confirmation + gateway sync-hold design |
| [specs/conformance/](specs/conformance/README.md) | the 55-vector language-neutral acceptance exam |
| [docs/adr/](docs/adr/ADR-0001-crate-allowlist.md) | ADR-0001..0005 (allowlist, strict JSON, C ABI, policy language, runtime forms) |
| [docs/REQUIREMENTS-zh.md](docs/REQUIREMENTS-zh.md) | requirements baseline v1.2.5 (Chinese, frozen body + revision records) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | dev workflow, DCO, bottom lines, binding & probe contribution paths |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Contributor Covenant v2.1 |
| [SECURITY.md](SECURITY.md) | vulnerability reporting & trust boundaries |

## China mainland mirrors

`crates.io` access from mainland China: set
`export RUSTUP_DIST_SERVER=https://rsproxy.cn` and
`export RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup` per
[rsproxy.cn](https://rsproxy.cn) before `cargo build`. Docs are served from
this repository — clone locally for offline reading.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

