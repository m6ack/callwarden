# Changelog

All notable changes to this project are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com); versioning:
[SemVer](https://semver.org).

## [1.0.0] - 2026-12-28

First stable release: CallWarden 1.0 packages the deterministic on-device
security gate for local-small-model agents into four-platform prebuilt
releases with verified one-line installers, bilingual client integration
guides, a reproducible public benchmark, and a formal stability policy.

### Highlights (M1 → M4)

- **Deterministic core (M1)** — `callwarden-schema`, `callwarden-core`,
  `callwarden-audit` and `callwarden-scan`: strict JSON entry parsing,
  canonical hashing, tighten-only 9-stage decision pipeline, L4 confirmation
  floor, taint watermark, honeypot tripwire, sequence rules, hash-chained
  audit log, bounded output/injection scanner, frozen `policy-v1` /
  `capability-v1` / `decision-v1` / `audit-v1` schemas with `GW-001..GW-021`
  reason codes and the 55-vector language-neutral conformance exam.
- **Host shells and probes (M2–M3)** — `callwarden-gateway` MCP stdio proxy
  with loopback anti-phishing causal confirmation cards, `warden` CLI
  (`init`, `discover`, `policy`, `status`, `replay`, `eval-pipe`, `learn`,
  `lock`, `redteam`), zero-dependency Python/Node bindings, OpenClaw and
  Open WebUI native probes, model-endpoint proxy (`callwarden-gateway
  proxy`) with `GW-017` inbound flags and 256-byte streaming `GW-018` leak
  guard, observation-driven least-privilege synthesis, and the public
  49-attack / 505-benign benchmark corpora.
- **1.0 distribution and documentation (M4)** —
  - `.github/workflows/release.yml`: tag/manual workflow building and
    archiving four targets (`aarch64-apple-darwin`,
    `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
    `x86_64-pc-windows-msvc`) as
    `callwarden-<tag>-<target>.{tar.gz,zip}` with `bin/`, `lib/`, default
    policies, `LICENSE` and `README.md`, a combined `SHA256SUMS.txt`, and
    GitHub Release publication on tag pushes (manual runs only upload
    artifacts).
  - `scripts/install.sh` (macOS arm64 / Linux x86_64+aarch64) and
    `scripts/install.ps1` (Windows x64): one-line / local installers with
    **mandatory SHA-256 verification**, `--from-local` offline mode,
    `--prefix` and dry-run support; `scripts/package-release.sh` for local
    reproducible packaging.
  - `docs/guides/agent-integration{.zh-CN}.md`: copy-paste configurations
    for OpenClaw, Hermes Agent and Open WebUI (dual-gateway and native
    probe options with honest trust-boundary links);
    `docs/guides/edge-platforms{.zh-CN}.md`: Raspberry Pi 4B ARM64 and
    experimental Android/Termux build guidance (no fabricated Pi numbers).
  - `scripts/check_doc_parity.py`: stdlib EN/ZH documentation parity gate
    (paired files, orphan detection, non-empty content, heading hierarchy)
    wired into `ci.yml`.
  - `scripts/verify_v1_e2e.py`: zero-dependency six-scenario end-to-end
    verifier against the real release binaries (cold start, MCP gateway +
    confirmation + replay, observe/learn/lock/rollback, model proxy split
    chunk leak guard, `warden redteam`, bindings/probes/package install and
    tamper rejection).
  - `docs/STABILITY{.zh-CN}.md`: SemVer 2.0.0 promises for `1.x` covering
    frozen schemas, reason codes, `cw_*` C ABI, core CLI/gateway interfaces
    and JSONL audit chain format, plus the explicitly non-contractual
    internal surfaces.
  - Windows path safety fix: host path facts strip the Windows `\\?\`
    verbatim prefix and workspace tests serialize paths through
    `serde_json` instead of raw string interpolation.

### Verification and benchmarks

- Workspace test suite: 104 Rust tests (including the 55-vector conformance
  exam), 9 Python binding tests, 9 Open WebUI probe tests, 10 Node binding
  tests and 6 OpenClaw probe tests.
- `warden redteam`: 49/49 attacks intercepted, 0/300 benign tool false
  blocks, 0/505 scanner false flags, ~11 ms internal runtime on Apple
  Silicon; live `qwen2.5:7b` check and model-proxy latency delta are
  published in `docs/BENCHMARK-M3.md` / `docs/BENCHMARK-M3.zh-CN.md`.
- Release artifact sizes on Apple Silicon: `callwarden-gateway` 3.84 MiB,
  `warden` 4.77 MiB, `libcallwarden_ffi.dylib` 3.35 MiB.
- Honest known limitations (semantic paraphrase evasion, in-process probe
  cooperation boundary, no OS sandbox, model proxy not gating local tool
  execution, 256-byte tail-window latency trade-off, unmeasured Raspberry Pi
  4B benchmark) are documented in `docs/BENCHMARK-M3.md` and each probe's
  `COVERAGE.md`.

## [0.3.0-m3] - 2026-12-28

Third milestone: observation-driven least privilege, a 256-byte streaming
model-endpoint proxy, the 60-second `warden redteam` security check with
public attack/benign corpora, a second native agent probe (Open WebUI), and
the public M3 benchmark report.

### Added

- Model-endpoint proxy (`callwarden-gateway proxy`): pure-`std` HTTP/1.1
  loopback proxy for OpenAI-compatible (`/v1/chat/completions`) and Ollama
  (`/api/chat`) endpoints, with inbound prompt-injection flagging
  (`X-CallWarden-Flags: GW-017`), 256-byte streaming `OutputScanner` leak
  guard (`GW-018`, canary + system-prompt n-gram + secret shapes across
  chunk boundaries), safe-prefix redaction, OpenAI SSE and Ollama NDJSON
  synthetic content-filter endings, JSONL audit chain, and loopback-only
  binding by default. Guide: `docs/guides/model-proxy.md` (EN / ZH).
- Observation-driven least privilege: gateway `--observe-log` writes
  privacy-minimized JSONL observations (tool, verdict, reason code, risk
  level, directory prefixes, hostnames); `warden learn` synthesizes a
  minimal allow policy (never learns attacks or honeypots, tightens-only
  budgets, L4 confirmation floor); `warden lock` validates, backs up and
  atomically applies the drafted policy with an interactive diff and
  rollback hint.
- `warden redteam`: 100% dry-run 60-second local security check replaying
  the bundled 49-case attack corpus (9 categories) and 505-case bilingual
  benign corpus (300 tool cases) with P50/P99 latency, false-block and
  false-flag gates, bilingual + JSON reports, and an optional live small
  model check against an Ollama endpoint (`CALLWARDEN_OLLAMA_URL`).
- Public benchmark corpora (`benchmarks/`): strict-JSON attack corpus v1,
  benign corpus v1 (including 30 near-miss cases), 14-tool benchmark
  registry and reproduction guide.
- Open WebUI probe (`probes/openwebui/`): zero-dependency Python 3.9+
  Filter plugin (`callwarden_filter.py`) with `Valves`, `inlet` prompt
  injection flagging + taint, `outlet` secret/canary redaction (`GW-018`),
  `guard_tool_call` over the Python `ctypes` binding, prompt/plugin
  integrity baselines, fail-closed `GW-016` when the engine is unavailable,
  bilingual coverage matrix and stdlib `unittest` suite.
- Public M3 benchmark report: `docs/BENCHMARK-M3.md` and
  `docs/BENCHMARK-M3.zh-CN.md` (offline full run, live `qwen2.5:7b` check,
  proxy latency delta, and honest limitations).
- CI now also runs the Open WebUI probe tests and
  `cargo run -q --bin warden -- redteam` on all three platforms.

## [0.2.0-m2] - 2026-12-28

First personal-agent milestone: MCP gateway with anti-phishing loopback
confirmation cards, local operations CLI, zero-dependency Python/Node
bindings, OpenClaw probe, bilingual guides, a live local-model lab script
and three-platform multi-language CI.

### Added

- `callwarden-gateway` (`crates/callwarden-gateway/`): transparent MCP
  stdio proxy with canonical payload re-serialization, ghost-execution
  guard, outbound leak scanner (`GW-018`) with canary redaction, JSONL
  audit chain with tail resume, audit-fault fail-closed routing (`GW-016`),
  and a dependency-free loopback confirmation web service on `127.0.0.1`
  (one-time `ui_secret`, Host/Origin/Sec-Fetch-Site pinning, anti-phishing
  causal warning card, live countdown, `--confirm-mode cli` fallback).
- `warden` CLI (`crates/callwarden-cli/`): `init`, `discover` (+
  `discover approve`), `policy validate/test/backup/rollback`, `status`,
  tiered `replay`, and the local NDJSON `eval-pipe` bridge with the same
  audit-fault fail-closed behavior (`GW-016`).
- Default bundles (`policies/`): ready-to-run personal-assistant
  `policy-v1` (L4 confirm floor, honeypots, taint watermark) and a
  seven-tool example capability registry.
- Python binding (`bindings/python/`): stdlib-only `ctypes` wrapper over
  the frozen `cw_*` C ABI and a 15-line quickstart.
- Node binding (`bindings/node/`): zero-dependency ESM binding over the
  local `warden eval-pipe` transport, optional `koffi` FFI hook and a
  15-line quickstart.
- OpenClaw probe (`probes/openclaw/`): `beforeToolCall` /
  `afterToolResult` hooks, skills/memory integrity snapshots and an honest
  coverage matrix.
- Guides and governance: bilingual 15-minute quickstart, MCP gateway guide
  and policy guide, plus `CODE_OF_CONDUCT.md`.
- `examples/m2_ollama_lab.py`: zero-dependency live lab script that drives
  a real Ollama model (`tools` function calling) through three bare-vs-gated
  scenes — benign task, indirect-injection decoy theft and high-risk delete
  with the live loopback causal card — then verifies the JSONL audit chain
  with `warden status` and `warden replay`. Ships a sandbox-confined MCP
  stdio server (`--mcp-server`).
- Three-platform CI (`ubuntu-latest` / `macos-latest` / `windows-latest`)
  covers Rust workspace tests, FFI/CLI builds, Python `unittest` +
  quickstart, Node `node:test` + quickstart and OpenClaw probe tests.

## [0.1.0-m1] - 2026-12-28

First public milestone: the deterministic security-gate core, complete and
gated by its own 55-vector language-neutral conformance exam.

### Added

- `callwarden-schema`: shared domain types (policy/capability/event/
  decision/confirm/audit), strict JSON entry parser (duplicate keys at any
  depth, non-finite numbers, invalid UTF-8 and trailing content rejected;
  NUL bytes stripped by normalization), Canonical JSON serializer,
  kernel-pure lexical normalization (NUL strip, Unicode NFC, path-traversal
  folding, URL folding), policy/bottom-line validator (21 reason codes,
  L4 risk floor, confirm-block mutual exclusion).
- `callwarden-core`: the nine-stage tighten-only evaluation pipeline
  (normalization+call hash → quarantine → registry → params → dangerous
  commands/allowlist → honeypot tripwire → taint watermark → sequence rules
  + budgets → cross-layer three-state merge grid), one-shot HMAC
  confirmation tokens (constant-time `verify_truncated_left`), two-phase
  `ResetTaint`, causal context for confirmation cards, 11-event state
  machine.
- `callwarden-audit`: append-only hash chain (byte-level formula pinned by
  the conformance suite), rolling truncation anchors, state/event/policy
  fingerprints, secret redaction (embedded-token scrubbing), tiered replay.
- `callwarden-scan`: NFKC + zero-width normalization, bounded decode
  (depth ≤ 2, expansion ≤ 64 KiB), compact high-signal injection rules,
  streaming 256-byte tail output scanner (split-key, canary and system-prompt
  n-gram leak detection).
- `callwarden-ffi`: `cw_*` C ABI (JSON-in/out, panic-fenced exports,
  mutex-serialized shared engine, state export/import), `WardenRuntime`
  no-bypass facade, bilingual edge renderer with BiDi/control sanitization.
- `specs/conformance/`: 55 language-neutral vectors across 6 suites with a
  unified runner asserting 55/55; plus 21-code bilingual reason registry.
- Governance: `SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates,
  multi-platform CI.

### Performance (Apple Silicon host, release build)

| Benchmark | Median | Budget |
|---|---|---|
| core evaluate 1 KB | 14.6 µs | P99 ≤ 2 ms |
| core evaluate 8 KB | 96.3 µs | P99 ≤ 2 ms |
| runtime eval + audit 8 KB | 160.8 µs | P99 ≤ 2 ms |
| C ABI JSON round-trip 8 KB | 1.20 ms | P99 ≤ 2 ms |
| dylib (stripped) | 2.52 MiB | ≤ 5 MiB |

### Scope notes

- Local personal-assistant and edge/device agents are the target surface;
  coding agents and cloud workflow platforms are explicit non-goals (v1.2.1).
- M2 roadmap: MCP gateway, loopback confirmation UI, Python/Node bindings,
  OpenClaw probe.
