# Changelog

All notable changes to this project are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com); versioning:
[SemVer](https://semver.org).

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
