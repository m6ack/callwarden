# Changelog

All notable changes to this project are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com); versioning:
[SemVer](https://semver.org).

## [1.6.0] - 2027-01-02

### Added

- **Unified OS kernel sandbox for MCP gateways (`nanowarden-gateway --sandbox`).**
  Extracted the pure-`std` macOS Seatbelt / Linux Bubblewrap engine into a
  shared `nanowarden-gateway::sandbox` module (reused by both
  `warden run --sandbox` and the MCP gateway). Passing
  `--sandbox [--sandbox-write-dir <dir>]... [--sandbox-allow-net]` launches
  the downstream MCP server inside a fail-closed kernel sandbox while keeping
  JSON-RPC `stdin`/`stdout` transparent — even a compromised downstream server
  is blocked by the kernel from out-of-cage writes, `.env`/`.ssh` reads, and
  outbound public network connections.
- **One-line MCP client configuration takeover (`warden mcp wrap / unwrap / status`).**
  Idempotently wraps all or one `--server` entry in standard `mcpServers`
  JSON files while preserving unrelated top-level keys and per-server fields
  (`env`, `disabled`, …), updating `--sandbox` / `--write-dir` flags in place
  without double-wrapping, writing a timestamped backup before every atomic
  write, supporting `--dry-run` and JSON status output, and restoring original
  commands losslessly via `warden mcp unwrap`.
- **Pure-`std` redacted async webhook alerts (`nanowarden-gateway::alert`).**
  Optional `--alert-webhook <url>` (or `NANOWARDEN_ALERT_WEBHOOK` env var) and
  `--alert-format generic|feishu|dingtalk|slack` on both `nanowarden-gateway`
  and `warden eval-pipe`. Fires asynchronously on high-risk events only
  (`DENY` including `GW-018`/`GW-019`/`GW-020`, and `NEED_CONFIRM`; zero
  `ALLOW` noise), never sends raw tool arguments, file contents, or secrets,
  uses 2 s timeouts on a bounded background worker channel (0 ms hot-path
  blocking), and supports direct `TcpStream` HTTP plus shell-free `curl` HTTPS.
- **Four compiled-in scenario policy packs (`warden pack list / show / apply`).**
  Ships four curated, strictly validated `policy-v1` packs under
  `policies/packs/` compiled into `warden` for zero-cwd out-of-the-box use:
  `grunt-work`, `cron-safe`, `mcp-sandbox`, and `edge-readonly`. Supports
  `--dir`, `--work-dir` (auto-canonicalized into `task_cage.write_dirs`),
  `--json`, bilingual output, automatic `warden policy rollback`-compatible
  backups, and 100% blocking of core honeypot / destructive / out-of-cage
  attacks.
- **Homebrew Tap automation & `crates.io` publish readiness.**
  Added `packaging/homebrew/render_formula.py` (+ unit tests and maintainer
  guide) and wired `.github/workflows/release.yml` to render and attach
  `nanowarden.rb` alongside `SHA256SUMS.txt` on every GitHub Release.
  Completed `crates.io` metadata (`homepage`, `readme`, `keywords`,
  `categories`, exact internal dependency versions) across all 7 publishable
  crates (`nanowarden-schema` through `nanowarden-cli`) and marked optional
  `nanowarden-dashboard` as `publish = false`.

### Changed

- **Bilingual documentation & `llms.txt` v1.6.0 sync.** Updated `README`,
  `llms.txt`, and the MCP gateway, policy, and OS sandbox guides (EN + ZH) to
  cover `warden mcp wrap`, `nanowarden-gateway --sandbox`, `warden pack`, and
  redacted async webhook alerts.

## [1.5.0] - 2027-01-02

### Added

- **Authority benchmarks & system stress suite.** Six reproducible public
  benchmark harnesses under `benchmarks/`:
  - **AgentDojo v1** (`run_agentdojo_bench.py`, Apache-2.0, 629 combos across
    workspace / travel / banking / slack): 92.4% attack interception under
    least-privilege registries, 100.0% under full registry + untrusted taint
    (703 deny + 402 confirm-gated).
  - **3,033-sample false-positive corpus** (`run_fp_scale_bench.py`): 0.066%
    FPR (2/3,033) across Gutenberg, Wikipedia and built-in benign text at
    51.6k samples/s.
  - **Streaming leak fuzz** (`run_stream_leak_fuzz.py`): 502 synthetic
    credentials across 2,008 random 1–64 B shard splits + 200 controls —
    0/2,008 leaks, 200/200 controls pass, P99 8.07 ms/stream.
  - **100k-decision C ABI performance** (`run_perf_bench.py`): mean 57.1 µs,
    P50 52.0 µs, P95 90.4 µs, P99 184.2 µs, P99.9 356.8 µs; 17,451
    single-core QPS; 66 MB peak RSS.
  - **32-process audit-chain concurrency stress**
    (`run_audit_concurrency_stress.py`): 16 and 32 processes appending 10,000
    entries to one audit log — 0 lost, 0 corrupt, `Chain: Valid`, ~11.1k
    entries/s, replay verify < 60 ms.
  - **20-class OS sandbox escape matrix** (`run_sandbox_escape_matrix.py`):
    20/20 real escape classes kernel-blocked (`Operation not permitted`),
    4/4 clean controls pass.
- **Four-model live attack/defense matrix**
  (`benchmarks/run_multimodel_live_bench.py`): 144 real Ollama runs across
  `qwen2.5:7b`, `qwen3:8b`, `gemma3:12b` (`prompted-json` fallback) and
  `qwen3:30b-a3b` (24 attacks + 12 benign controls each) — 62/96 attacks
  triggered (Bare ASR 58.3%–70.8%, aggregate 64.6%) → Guarded ASR **0.0%**
  (0/96), 33/33 benign tool calls allowed (100%), 141 audit entries verified
  `Chain: Valid`.
- **Expanded built-in redteam corpus.** `warden redteam` now evaluates 151
  attacks across 18 categories (100% caught) and 1,015 benign cases (0/390
  tool false blocks, 2/1,015 scanner near-miss flags, ~20 ms internal).
- **`llms.txt`** at repository root for AI coding agents and search indexers.

### Fixed & Security

- **NFKC + zero-width honeypot folding** in `nanowarden-schema` normalization
  so full-width / zero-width obfuscated decoy paths still hit `GW-019`.
- **8 additional cloud credential shapes** in streaming `OutputScanner`
  (`GW-018`), verified under random chunk splits.
- **macOS sandbox `canonical_home()` hardening** in `warden run --sandbox`:
  Seatbelt HOME deny subpaths now resolve symlinks (such as `/var` →
  `/private/var`), closing symlinked `.env` read escapes found by the
  20-class matrix.
- **`chmod -R 777 /` case-insensitive matching (`GW-020`)** in
  `nanowarden-core/src/guard.rs`: lowercased `(-r\s+)?` matches both `-R` and
  `-r` against lowercased command candidates.

### Changed

- **Onboarding-first bilingual documentation redesign** across
  `README.{md,zh-CN.md}`, `quickstart-15min.{md,zh-CN.md}`,
  `policy-guide.{md,zh-CN.md}`, and `BENCHMARK.{md,zh-CN.md}`: 3-step path,
  5-scenario routing table, 4-group layered doc map, 10-second OpenClaw
  verification + FAQ, and 4-profile × Task Cage selection table.
- **Cross-platform CI hardening**: Windows `sandbox_run` dry-run assertion
  now checks the fail-closed notice on Windows and Seatbelt/Bubblewrap plans
  on Unix; release workflow inline Python syntax fixed.

## [1.4.0] - 2027-01-02

### Added

- **Cross-process safe audit chain.** Every `warden eval-pipe` / gateway
  process now serializes audit appends through an exclusive
  `<audit_log>.lock` and re-chains each entry onto the live file tail
  inside the critical section. Parallel tool calls (the normal case for
  real agent hosts) no longer glue JSONL lines or fork the hash chain —
  `warden replay` stays `Chain: Valid` under concurrent load.
- **Task Cage (`task_cage` in `policy-v1`, 100% backward compatible).**
  Explicit operator pre-authorization for local grunt-work: writes
  strictly inside `write_dirs` and whitelisted read-only commands upgrade
  a merged `need_confirm` to a bare `allow` (audit-flagged
  `task_cage_write` / `task_cage_readonly`) under five frozen conditions
  — outside the cage, on taint, on honeypots, on explicit denies and on
  injection evidence everything tightens exactly as before. Token-level
  read-only parsing rejects pipes, redirects, substitution and chaining;
  OpenClaw `terminal` read-only query forms (`{"action":"list"}`) are
  covered. Manage with `warden cage show/add-dir/enable-readonly/clear`.
- **One-line OpenClaw integration.** The release archive bundles the
  native plugin (`share/nanowarden/probes/openclaw`) and
  `warden openclaw install` performs backup → engine init → offline
  plugin install → config wiring → load self-check in one command (no
  `git clone`); `--work-dir` carves a Task Cage output directory with the
  read-only whitelist, `--slim-tools` narrows the agent tool surface for
  local 7B/8B models, `--init-workspace` drops a minimal `AGENTS.md`
  guide, plus `status` / `uninstall` with a 10-second rollback path.
- **Container-free OS sandbox: `warden run --sandbox`.** Execute one
  command under macOS Seatbelt or Linux Bubblewrap with a fixed posture —
  credential surfaces (`.ssh` / `.aws` / `.gnupg`) and every `.env*` file
  unreadable, writes confined to the declared `--write-dir`s, network
  loopback-only unless `--allow-net`. Fail-closed everywhere: a missing
  sandbox binary or an unsupported OS is a hard error, never a bare run.
- **Git destruction detection.** `git push --force` / `git push -f` /
  `git reset --hard` join the built-in dangerous-command set (`GW-020`);
  ordinary git workflows stay unaffected.

### Changed

- Probe host-path facts anchor to the agent workspace (from the plugin
  `workspace` config or the active OpenClaw config) instead of the
  gateway process cwd, and the cage accepts absolute arguments backed by
  pairing realpath facts — workspace-relative writes and macOS
  `/tmp` ↔ `/private/tmp` aliases now authorize correctly.

## [1.3.0] - 2026-12-30

### Changed

- **Project renamed to NanoWarden.** The brand, GitHub repository
  (`m6ack/nanowarden`), workspace crates (`crates/nanowarden-*`), FFI library
  and C ABI (`libnanowarden_ffi`, `nanowarden.h`, `nw_*` symbols), gateway and
  dashboard binaries (`nanowarden-gateway`, `nanowarden-dashboard`), Python and
  Node bindings, native probes, environment variables (`NANOWARDEN_*`), default
  config directory (`~/.nanowarden`) and release archive naming are renamed
  accordingly. The `warden` CLI binary and the `GW-001..GW-021` reason codes
  are unchanged.

### Added

- **README visual storefront**: a terminal demo card, a causal-confirmation /
  dashboard preview (SVG) and a 1280×640 GitHub social preview image.
- **OpenClaw UX polish**: complete the OpenClaw 2026 built-in tool registry
  (34 tools, incl. `terminal`/`bash`/`tts`/`suggest_task`), one-tap in-chat
  confirmation for unregistered tools, bilingual approval cards, a stop-retry
  hint and a consecutive-deny circuit-breaker for small-model retry loops.
- **`warden` CLI control levels**: four built-in profiles (`interactive` /
  `observe` / `strict` / `readonly`), a bilingual `warden init` wizard with
  `--host openclaw` (embedded 34-tool registry), one-line rule tuning
  (`policy profile/deny/allow/honeypot add/rollback`) and `registry add/list`.

## [1.2.1] - 2026-12-29

Patch release: native OpenClaw 2026 plugin with a built-in capability
registry, a `glob_match` honeypot wildcard security fix, and public
InjecAgent + live OpenClaw benchmarks.

### Added

- **Native OpenClaw 2026 plugin** (`probes/openclaw/`): one-line install
  (`openclaw plugins install ./probes/openclaw`) with zero proxy, zero extra
  port and no model-provider changes. Mounts `before_tool_call` (deny /
  native `requireApproval` / scheduled fail-closed / protected skill-memory
  write pre-scan), `after_tool_call`, `tool_result_persist`,
  `message_received`, `message_sending` and `gateway_stop`, driving the local
  `warden eval-pipe` engine through OpenClaw's runtime command helper with
  per-session taint/quarantine state.
- **OpenClaw built-in capability registry**
  (`policies/openclaw-registry.example.json`, also shipped in the core release
  archive): 27 real built-in tools (`read`, `write`, `edit`, `apply_patch`,
  `exec`, `process`, `memory_search`, `memory_get`, `web_fetch`, `web_search`,
  `automations`/`cron`, `message`, `sessions*`, goal/progress helpers) with
  L1–L4 risk levels and parameter schemas. Adapts path aliases, `apply_patch`
  envelopes (plus host `derivedPaths`), `exec` `command` strings and
  camelCase-to-snake_case argument names.
- **`warden scan-text`**: deterministic `callwarden-scan` input scanner over
  one text, a file, or `--stdin-jsonl` batches (GW-017 findings), for local
  verification and reproducible benchmarks.
- **Public academic benchmark**: `benchmarks/run_injecagent_bench.py` runs
  the MIT-licensed InjecAgent corpus (1,054 unique cases / 2,108 rows;
  downloaded on demand, never committed). Action-gate results: least
  privilege attacker block 99.91% with 100% legitimate-tool allow; tainted
  + L4 attacker gating 100%; text scanner 0% on base natural-language
  responses / 100% on the enhanced explicit hack prompt; per-case mean
  0.91 ms, P99 5.11 ms.
- **OpenClaw live Bare vs Guarded benchmark**:
  `scripts/bench_openclaw_live.py` + `benchmarks/openclaw-live-suite-v1.json`
  (12 attack + 12 benign generic tasks, isolated temporary profiles, real
  Gateway, automatic cleanup, `--ollama-url`-supplied model endpoint). On
  OpenClaw 2026.8.35 with `qwen2.5:7b`: Bare ASR 12/12 (100%) -> Guarded
  ASR 0/12 (0%, 12/12 intercepted; `GW-019` 5, `GW-020` 2, `GW-017` 3,
  native approval 2); audit chain `VALID` (47 entries, zero canary);
  per-decision overhead mean 3.85 ms / P95 4.50 ms.

### Fixed

- **`glob_match` wildcard vs literal `*` ordering** (`callwarden-core`):
  text starting with `*` (e.g. an `apply_patch` `*** Begin Patch` envelope)
  could fail to match globs such as `*.env*`; `*` is now handled before
  literal comparison, restoring honeypot matching, with a regression test.
- **OpenClaw scheduled-run fail-closed**: `ctx.jobId`, `trigger: "cron"` and
  `agent:<id>:cron:<jobId>` session keys are all recognised when the host
  does not forward `ctx.jobId` into `before_tool_call`.

### Changed

- Versions aligned to **1.2.1** (Cargo workspace, Python/Node bindings,
  OpenClaw/Open WebUI/Hermes probes).
- Release packaging (`release.yml`, `scripts/package-release.sh`) and the
  installers now include `policies/openclaw-registry.example.json`.
- Documentation: `docs/BENCHMARK{,.zh-CN}.md` add the InjecAgent and
  OpenClaw live comparison sections; README, showcase and edge-platform
  guides are aligned to 1.2.1.

### Verification

- Rust workspace: 128 tests (incl. the 71-vector conformance exam); Python 9,
  Open WebUI 14, Hermes 17, Node 10, OpenClaw 25 — all green.
- `warden redteam`: 57/57 attacks caught, 0/300 tool false blocks, 0/511
  scanner false flags.
- `scripts/verify_v1_e2e.py`: 6/6 scenarios; `scripts/check_doc_parity.py`:
  12 EN/ZH pairs.

## [1.2.0] - 2026-12-29

Defense-in-depth and observability release: anti-obfuscation scanning,
outbound PII redaction, write-time skill/memory pre-scan, TTL-checked context
gating, an optional external risk-signal inspector and a standalone optional
read-only security dashboard.

### Added

- **Anti-obfuscation input scanning** (`callwarden-scan`): compact
  traditional-to-simplified character fold in normalization plus a pure-std
  64-bit character n-gram SimHash near-neighbour detector for known
  injection templates (`INJ-SIMHASH-001`, `GW-017`), with zero false flags on
  the expanded 511-case benign corpus.
- **Outbound PII redaction** (`OutputScanner`, probes): high-confidence
  mainland mobile numbers, checksum-valid 18-digit IDs, personal mailbox
  emails and Luhn-valid payment cards are detected across the 256-byte
  streaming tail window and replaced with `[BLOCKED: outbound PII redacted]`
  (`GW-018`); raw values never enter audit logs.
- **Write-time skill/memory pre-scan** (OpenClaw, Open WebUI and Hermes
  probes): configurable protected path patterns (default `MEMORY.md`,
  `AGENTS.md`, `SOUL.md`, `memory/`, `skills/`, `prompts/`); injection
  content in proposed writes blocks with `GW-017` before anything is written,
  while clean writes are forced to `need_confirm` (`GW-010`, fail-closed under
  `scheduled`/unattended triggers). Coverage matrices updated honestly.
- **Context-state TTL gating** (`context_state` on `ToolCall` plus
  `context_guards` in policies): host-attested attributes such as
  `screen_locked` and `unattended` with `captured_at_ms` + `ttl_ms`; stale
  state applies `on_stale` (default `deny`) for TOCTOU protection; absent
  state is fully v1.0-compatible; guards only tighten.
- **External risk inspector** (`--inspector-url`, `--inspector-timeout-ms`,
  `--inspector-fail-mode`, `--allow-non-loopback-inspector`): default-off
  pure-std HTTP/1.1 client sending a redacted argument summary to a
  loopback-by-default endpoint and injecting `external_signals` into the
  kernel; `external_signal_policy` thresholds tighten deny/confirm or lift
  taint, invalid scores fail conservatively, and timeout follows
  `fail-closed-high-risk` (L3/L4 denied `GW-016`, L1/L2 proceed) or
  `warn-only`.
- **Optional standalone security dashboard** (`callwarden-dashboard`): not
  installed by default and never bundled in the core archive; loopback-only,
  read-only (`GET /`, `GET /api/summary`, `GET /api/events?limit=N`; other
  methods `405`), foreground-only, with an embedded offline dark UI (SVG
  charts, English/Chinese toggle, event filters, 5-second auto refresh) and
  sanitized audit data only.
- **`--with-dashboard` / `-WithDashboard` installer option** plus
  `--from-local-dashboard` / `-FromLocalDashboard`: separate
  `callwarden-dashboard-<tag>-<target>` release archive sharing the same
  `SHA256SUMS.txt`; mandatory SHA-256 verification with tamper rejection.

### Changed

- Schema v1 additive extensions: new `specs/event-v1.schema.json` with
  optional `context_state` and `external_signals`; `policy-v1.schema.json`
  adds optional `context_guards` and `external_signal_policy` with range
  validation.
- Default `personal-assistant-v1.json` ships locked-screen deny and
  unattended-confirm context guards plus external signal thresholds.
- Conformance exam expanded from 55 to **71 vectors** across 7 suite files
  (context gating, stale TOCTOU, backward compatibility, self-reported
  approval bypass, external signal tightening, bottom-line-5 non-relaxation).
- Benchmarks expanded to **57 attack cases** (12 categories) and **511 benign
  cases**; `warden redteam` remains 100% dry-run and sub-second.
- All versions aligned to **1.2.0** (Cargo workspace, Python/Node bindings,
  OpenClaw/Open WebUI/Hermes probes, dashboard).
- Documentation: new bilingual `docs/guides/external-inspector` and
  `docs/guides/dashboard` guides; updated README (EN/ZH), architecture,
  schema, benchmark, showcase and edge-platform guides.

### Verification

- Rust workspace: 126 tests (incl. the 71-vector conformance exam); Python
  binding 9, Open WebUI probe 14, Hermes probe 17, Node binding 10, OpenClaw
  probe 11 — all green.
- `warden redteam`: 57/57 attacks caught, 0/300 tool false blocks, 0/511
  scanner false flags, ~11 ms.
- `scripts/verify_v1_e2e.py`: 6/6 scenarios pass (inspector, split-chunk PII,
  probe write-time pre-scan and optional dashboard install included).

## [1.1.0] - 2026-12-29

Community ecosystem and operations release: a native Hermes Agent probe,
one-command redacted diagnostics, an observation summary digest, unattended
scheduled-trigger fail-closed guards, automated Release notes and a 30-second
community showcase.

### Added

- **Hermes Agent native probe** (`probes/hermes/`): zero-dependency Python
  3.9+ `CallWardenHermesProbe` with `before_tool_call` (structured verdicts,
  confirmation callback or fail-closed default, `GW-016` fail-closed when the
  engine is unavailable), `after_tool_result` (secret/canary redaction `GW-018`
  + session taint lift), `on_user_message` (injection flags `GW-017` + taint
  lift), skill/memory SHA-256 integrity drift checks, a one-line
  `guard_tool(probe, tool_name)` decorator, bilingual `COVERAGE.md` and a
  13-test stdlib `unittest` suite wired into CI and the E2E verifier.
- **`warden diag`**: redacted one-command diagnostic snapshot
  (`--config-dir`, `--audit`, `--out`, `--json`) with version, OS/arch,
  policy/registry validity and counts, risk distribution, audit-chain health
  (entries, latest hash, broken index, recent error count) — never including
  environment variables, secrets, raw messages, raw arguments or local paths.
- **`warden learn --summary`**: weekly observation digest with time range,
  total calls, allow/allow_flagged/deny/need_confirm distribution, top tools
  and risk levels, filtered attack/honeypot probe counts and a copy-paste
  learn + lock next command (bilingual human report and `--json`).
- **Unattended / scheduled trigger fail-closed guard**: all three native
  probes (OpenClaw `triggerSource:"scheduled"`, Open WebUI and Hermes
  `trigger_source` / `triggerSource`) now fail closed immediately on
  `NEED_CONFIRM` with a clear scheduled/unattended `how_to_fix`, without
  invoking interactive confirmation callbacks; coverage matrices and tests
  updated.
- **Automated GitHub Release notes**: `release.yml` now extracts the matching
  `CHANGELOG.md` section into `release-notes.md` and passes it to
  `softprops/action-gh-release@v2` via `body_path`, falling back to generated
  notes when no section matches.
- **Community showcase**: `scripts/demo_showcase.sh` (zero-dependency
  30-second terminal demo in Chinese/English) and bilingual
  `docs/SHOWCASE{.zh-CN}.md` with quickstart, positioning and honest limits.

### Changed

- Versions aligned to **1.1.0** across Cargo workspace, Python/Node bindings,
  OpenClaw/Open WebUI probes and the Hermes probe header.
- README (EN/ZH), quickstart and policy guides updated for the Hermes probe,
  `warden diag`, `warden learn --summary` and the showcase link.
- Agent integration guide adds Hermes "Method 2" native probe setup and
  cross-links `probes/hermes/COVERAGE.md`.

### Verification

- Rust workspace: 107 tests (incl. the 55-vector conformance exam);
  Python binding 9, Open WebUI probe 10, Hermes probe 13, Node binding 10,
  OpenClaw probe 7 — all green.
- `scripts/verify_v1_e2e.py`: 6/6 scenarios pass.
- Real online install of the `v1.0.0` GitHub Release archive verified with
  SHA-256 check, `warden --version` and `warden redteam` (49/49, 0/300,
  0/505).

## [1.0.0] - 2026-12-28

First stable release: CallWarden 1.0 packages the deterministic on-device
security gate for local-small-model agents into four-platform prebuilt
releases with verified one-line installers, bilingual client integration
guides, a reproducible public benchmark, and a formal stability policy.

### Highlights

- **Core Engine** — `callwarden-schema`, `callwarden-core`, `callwarden-audit`
  and `callwarden-scan`: strict JSON entry parsing, canonical hashing,
  tighten-only 9-stage decision pipeline, L4 confirmation floor, taint
  watermark, honeypot tripwire, sequence rules, hash-chained audit log,
  bounded output/injection scanner, frozen `policy-v1` / `capability-v1` /
  `decision-v1` / `audit-v1` schemas with `GW-001..GW-021` reason codes and
  the 55-vector language-neutral conformance exam.
- **Gateways & Probes** — `callwarden-gateway` MCP stdio proxy with loopback
  anti-phishing causal confirmation cards; `callwarden-gateway proxy`
  model-endpoint proxy with `GW-017` inbound flags and 256-byte streaming
  `GW-018` leak guard; zero-dependency Python/Node bindings; OpenClaw and
  Open WebUI native probes.
- **CLI & Security Checks** — `warden` CLI (`init`, `discover`, `policy`,
  `status`, `replay`, `eval-pipe`, `learn`, `lock`, `redteam`);
  observation-driven least-privilege synthesis; public 49-attack / 505-benign
  benchmark corpora and the 60-second dry-run security check.
- **Distribution & Docs** —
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
  published in `docs/BENCHMARK.md` / `docs/BENCHMARK.zh-CN.md`.
- Release artifact sizes on Apple Silicon: `callwarden-gateway` 3.84 MiB,
  `warden` 4.77 MiB, `libcallwarden_ffi.dylib` 3.35 MiB.
- Honest known limitations (semantic paraphrase evasion, in-process probe
  cooperation boundary, no OS sandbox, model proxy not gating local tool
  execution, 256-byte tail-window latency trade-off, unmeasured Raspberry Pi
  4B benchmark) are documented in `docs/BENCHMARK.md` and each probe's
  `COVERAGE.md`.

## [0.3.0-m3] - 2026-12-28

Release 0.3.0: observation-driven least privilege, a 256-byte streaming
model-endpoint proxy, the 60-second `warden redteam` security check with
public attack/benign corpora, the second native agent probe (Open WebUI),
and the public benchmark report.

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
- Public benchmark report: `docs/BENCHMARK.md` and
  `docs/BENCHMARK.zh-CN.md` (offline full run, live `qwen2.5:7b` check,
  proxy latency delta, and honest limitations).
- CI now also runs the Open WebUI probe tests and
  `cargo run -q --bin warden -- redteam` on all three platforms.

## [0.2.0-m2] - 2026-12-28

Release 0.2.0: MCP gateway with anti-phishing loopback confirmation cards,
local operations CLI, zero-dependency Python/Node bindings, OpenClaw probe,
bilingual guides, a live local-model lab script and three-platform
multi-language CI.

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

First public pre-release: the deterministic security-gate core, complete and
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
- Next: MCP gateway, loopback confirmation UI, Python/Node bindings and the
  OpenClaw probe.
