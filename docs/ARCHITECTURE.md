# CallWarden Architecture (v1.0)

> **Status:** v1.0.0 architecture reference. Normative data contracts are defined in [`specs/SCHEMA-v1.md`](../specs/SCHEMA-v1.md); compatibility promises for the 1.x line are in [`docs/STABILITY.md`](STABILITY.md). Requirement IDs (`FR-*`, `NR-*`, `PR-*`) cited inline name the invariants implemented by this structure; this document describes *how* they are met structurally.
>
> **Scope:** this document covers the crate graph, kernel state model, error/reason contract, FFI boundary, schema family, confirmation loop interface, audit chain and scanning boundary shipped in v1.0.0.

## 1. Runtime forms

CallWarden v1.0 ships in two delivery forms (with no resident daemon):

1. **In-process library** — the Rust core embedded via language bindings (Python/Node) or native probes (OpenClaw, Open WebUI). Host owns I/O, clock and persistence; the core never performs them itself.
2. **Standalone gateway executable** — `callwarden-gateway` embeds the same core and ships a built-in **loopback-only confirmation service** (binds `127.0.0.1`, never exposes a remote port). It has two modes: the default MCP stdio gateway and the `proxy` subcommand for OpenAI/Ollama model-endpoint security.
3. **No resident daemon in v1.0.** A cross-agent shared daemon (separate process + local IPC, FR-CONSOLE-08) is v2.0.

Failure semantics: a core error must never crash the host application (NR-REL-03); if the engine is unreachable in gateway form, L3/L4 tools fail closed while L1 read-only tools may pass flagged (NR-REL-02/04, bottom line 4).

## 2. Workspace & crate graph

All crates are prefixed `callwarden-` (a deliberate namespace choice for the workspace and package names).

| Crate | Responsibility | I/O | Depends on |
|---|---|---|---|
| `callwarden-schema` | All shared types: `Event`, `Decision`, `StateSnapshot`/`StateDelta`, `Policy`, capability manifest, reason-code registry, audit entry, conformance-vector format; policy validation incl. bottom-line guardrails (§4.13) | none | — |
| `callwarden-core` | Evaluation pipeline: strict parse → normalize → registry → params → taint watermark → sequence rules → policy evaluation → verdict; confirmation challenge/token verification; budget accounting | none | schema |
| `callwarden-audit` | Hash chain, segmented rolling + truncation anchor, state fingerprints, tiered replay (FR-AUDIT-*) | hashing only; persistence via injected `AuditSink` trait | schema |
| `callwarden-scan` | Input noise-reduction layer (FR-SCAN-*): normalization, bounded decode, RE2-subset rule matching, optional language packs; streaming output tail buffer; canary/n-gram fingerprints | none | schema |
| `callwarden-ffi` | Stable C ABI surface (ADR-0003), incl. the `WardenRuntime` facade (§5) | error-code mapping only | core, audit, scan, schema |
| `callwarden-gateway` | Standalone gateway executable with two modes: default MCP stdio gateway (sync-hold confirmation, loopback confirmer, observe log, canonical re-serialization, FR-GATE-12) and `proxy` subcommand (OpenAI/Ollama model-endpoint proxy with 256-byte streaming output guard) | full | core, audit, scan, schema |
| `callwarden-cli` | `warden` local operations CLI: `init`, `discover`, `policy validate/test/backup/rollback`, `status`, `replay`, `eval-pipe`, `learn`/`lock`, `redteam` (FR-MODE-09, FR-POL-07, NR-UX-05, PR-BENCH-02) | full | core, audit, schema |
| `bindings/python`, `bindings/node`, `probes/openclaw`, `probes/openwebui` | Thin host wrappers/probes over `callwarden-ffi` / `warden eval-pipe` (≤15 LOC integration promise for bindings, NR-UX-02) | host-side only | ffi / cli |

**Dependency rules (hard):**

- `schema`, `core`, `audit`, `scan` must contain **no I/O, no filesystem, no network, no system clock, no randomness** (A-02, NR-PORT-04, NR-SEC-03).
  - Time and randomness enter the kernel **as pure data** — `EvalContext { now_ms: u64, nonce: [u8; 16], session_key }` (§3) — never as injected clock/RNG traits. Internal timestamps are `u64` epoch **milliseconds** throughout (ADR-0001); only host shells convert to RFC 3339 for display.
  - Persistence remains the one injected seam: `trait AuditSink { fn append(&self, entry: &AuditEntry) }` / `trait AuditReader` (defined in `schema`, implemented by hosts).
- No `unsafe` outside `callwarden-ffi`; `ffi` unwinding is fenced with `catch_unwind` (ADR-0003).
- New dependencies require an entry in the allowlist and must pass `cargo-deny` / `cargo-audit` (NR-SEC-03, ADR-0001). Forbidden: hand-rolled cryptography (NR-SEC-04).

Crate graph (edges = "depends on"):

```text
            ┌──────────────┐
            │callwarden-ffi│────────────┐
            └──────┬───────┘            │
   ┌─────────┬─────┴────┬─────────┐    │
   ▼         ▼          ▼         ▼    ▼
schema    core      audit      scan  (host shells:
  ▲         │          │       │      gateway / cli /
  └──── core│          │       │      bindings / probes)
            ▼          │       │
        (audit consumes schema types;
         scan produces ScanFinding consumed
         by core as policy evidence)
```

## 3. Kernel contract

The single entry point of the core (NR-PORT-04):

```rust
pub fn evaluate(
    state: &StateSnapshot,
    bundle: &CompiledBundle,   // policy + capability registry, precompiled at load
    ctx: &EvalContext,         // pure data: now_ms, nonce, session_key
    event: &Event,
) -> Result<EvalOutcome, WardenError>;

pub struct CompiledBundle {  // built once per policy load by callwarden-schema
    pub policy: Policy,                  // validated, bottom-line-checked (§4.13)
    pub registry: CapabilityRegistry,    // FR-GATE-01/08
}

pub struct EvalContext {     // pure values supplied by the host shell per call
    pub now_ms: u64,                     // epoch milliseconds (rate budgets,
                                         //  challenge expiry, timestamps)
    pub nonce: [u8; 16],                 // host RNG output, challenge issuance only
    pub session_key: SessionKey,         // HMAC key for confirmation tokens
}

pub struct EvalOutcome {
    pub decision: Decision,
    pub delta: StateDelta,   // serializable; host persists and passes the
                             // reconstructed snapshot on the next call
}
```

**Determinism:** identical `(state, bundle, ctx, event)` yields an identical outcome (NR-REL-01). Because time and randomness are plain inputs, there is no hidden environmental dependency; replays re-run the same input tuple. This also removes the kernel's implicit `Clock`/`Rng` dependencies — rate budgets consume `now_ms`, challenge expiry compares `now_ms`, nonce feeds new challenge ids, and the session key MACs tokens.

### 3.1 Event (the probe-facing input contract)

`Event` is what every probe, binding, and gateway translates into — one variant per probe mount point (FR-PROBE-02):

```rust
pub enum Event {
    ToolCall   { session: SessionId, principal: PrincipalId,
                 tool: String, args: serde_json::Value,
                 source: SourceTier, channel: Channel,
                 confirm_token: Option<ConfirmToken>,   // FR-CONF-02/10
                 resolved_paths: Vec<ResolvedPath>,     // host-resolved facts, FR-GATE-13
                 scan_findings: Vec<ScanFinding>,       // pre-scan evidence, bottom line 5
                 context_state: Option<ContextState>,   // v1.2 optional: host-attested attributes + TTL
                 external_signals: Vec<ExternalSignal> }, // v1.2 optional: tighten-only inspector signals
    ToolResult { session: SessionId, source: SourceTier, channel: Channel,
                 tool: String, ok: bool, data_class: DataLevel,
                 content_digest: [u8; 32],
                 extractables: Vec<Extractable>,        // URLs/paths/canaries found in result
                 scan_findings: Vec<ScanFinding> },     // lifts taint on untrusted returns
    ContextInjected { session: SessionId, source: SourceTier,
                      channel: Channel, content_digest: [u8; 32],
                      extractables: Vec<Extractable>,
                      scan_findings: Vec<ScanFinding> },   // prompt-assembly mount
    InboundMessage { session: SessionId, source: SourceTier,
                     channel: Channel, content_digest: [u8; 32],
                     scan_findings: Vec<ScanFinding>,
                     external_signals: Vec<ExternalSignal> }, // v1.2 optional
    ModelRequest    { session: SessionId, prompt_digest: [u8; 32],
                      tools_offered: Vec<String> },        // pre-model-call mount
    OutputChecked   { session: SessionId, content_digest: [u8; 32],
                      findings: Vec<ScanFinding>, final_chunk: bool }, // post-scan, zero payload
    AssetChange     { session: SessionId, principal: PrincipalId,
                      asset_kind: AssetKind,               // Skill | Memory | Config
                      content_digest: [u8; 32],
                      scan_findings: Vec<ScanFinding> },   // FR-TRACE-02 mount
    ScheduleTrigger { session: SessionId, job_id: String,
                      authorized_at_ms: u64 },             // FR-TRACE-03 mount (TOCTOU re-check)
    ResetTaint      { session: SessionId, principal: PrincipalId,
                      confirm_token: ConfirmToken },       // FR-TAINT-06 explicit reset (confirmed op)
    SessionBegin    { session: SessionId, principal: PrincipalId },
    SessionEnd      { session: SessionId },
}

pub enum SourceTier { Trusted, SemiTrusted, Untrusted }   // FR-TAINT-06
pub enum Channel  { LocalUser, PeerMessage, Web, File, ToolReturn, Scheduler }
```

**Normalization split (stage 2):** the kernel performs only *pure lexical and encoding normalization* — NUL stripping, Unicode NFC, path-traversal folding (`..` segments). Filesystem `realpath` resolution is performed by the **host** and enters `Event::ToolCall` as the immutable `resolved_paths` fact field — keeping the core free of I/O (FR-GATE-13) while still anchoring decisions to real filesystem facts. TOCTOU between resolution and execution remains documented residual risk (FR-GATE-13).

`content_digest` only (never raw content) enters the core — raw text scanning happens in `callwarden-scan` before ingestion (`OutputChecked` carries the scan verdict, not the bytes); this keeps the core free of unbounded payloads and supports the audit-by-digest default (FR-AUDIT-10).

### 3.2 Verdicts

```rust
pub enum Verdict {
    Allow,
    AllowFlagged(Flags),          // flag tier, FR-CONF-07: never blocks,
                                  // flags ride the trace and the audit
    Deny,                         // always with a ReasonCode (bottom line 2)
    NeedConfirm(Challenge),       // FR-CONF-02/10, see DESIGN-CONFIRM-MCP.md
}
```

### 3.3 Evaluation pipeline order (each stage can only tighten, never relax — bottom line 5)

```text
strict parse → lexical/encoding normalize (kernel-pure; host realpath arrives
               pre-resolved as Event facts)                          [stage 2, FR-GATE-13]
  → registry check (unregistered → deny + nearest-name hint, FR-GATE-01/10)
  → params validation (unknown fields rejected by default, FR-GATE-02)
  → dangerous-command / whitelist posture (FR-GATE-09/14)
  → taint watermark gate (FR-TAINT-06) (+ v1.2 external_signals taint threshold)
  → sequence rules (FR-TRACE-06): exfil-after-read / loop / escalation / fanout
  → honeypot tripwire (FR-TAINT-04) → session quarantine on hit (FR-TRACE-05)
  → policy 4-dim evaluation (FR-GATE-04) + budgets (FR-GATE-05, incl. fanout)
  → verdict + reason code + (if NeedConfirm) challenge issuance
  → v1.2 tighten-only overlay: TTL-checked context_guards (stale → on_stale,
    default deny) and external_signal_policy thresholds (deny/confirm/taint);
    both can only tighten, never relax (bottom line 5)
```

**Optional external risk inspector (v1.2):** `callwarden-gateway` can POST a redacted tool-call summary (tool name, argument keys/lengths + canonical digest, source tier, session taint — never raw values) to a loopback-by-default `http://` endpoint and inject the returned `{risk_score, label, source}` into `Event.external_signals`. Default off; loopback only unless `--allow-non-loopback-inspector`; timeout with `fail-closed-high-risk` (L3/L4 denied `GW-016`, L1/L2 proceed) or `warn-only`. See `docs/guides/external-inspector.md`.

### 3.4 State

```rust
pub struct StateSnapshot {
    pub version: u64,                   // monotonically increasing per session
    pub session: SessionId,
    pub budget: BudgetState,            // steps/rate/concurrency/fanout counters
    pub taint: TaintWatermark,          // per FR-TAINT-06; explicit reset only
    pub sequence: SequenceWindow,       // bounded ring of normalized CallRecords
    pub challenges: ChallengeTable,     // open + consumed challenges (single-use)
    pub quarantined: bool,              // FR-TRACE-05
}

pub struct StateDelta {
    pub base_version: u64,   // must equal the snapshot the call was made against
    pub next_version: u64,   // base_version + 1
    pub changes: Changes,    // serializable diff of the above fields
}
```

**Host persistence contract:** hosts apply `StateDelta` under serialization + compare-and-swap — a delta whose `base_version` ≠ the stored snapshot's `version` is rejected and the call must be retried against the fresh snapshot. This prevents concurrent tool calls from overwriting each other's budget/sequence/taint updates (no lost updates, no audit-chain forks). The core holds no global mutable state.

### 3.5 Error & reason contract (language-neutral core)

`WardenError` is a closed enum with a stable integer mapping (`thiserror`-derived, no `unwrap` in shipped crates). Every denial path carries a `ReasonCode` from the registry (`specs/reason-codes-v1.json`).

**The core is 100 % language-neutral.** It never renders human text: denials carry `reason { code, params }` plus structured `summary_facts { tool, canonical_target, risk_level, irreversible, causal_context }` — `causal_context` (FR-CONF-11) carries the computed trigger provenance (taint source, recent channel, steps ago, blast-radius hint) that confirmation cards render as a plain-language warning. `human_summary` strings are produced **at the edge** (host shell, gateway, FFI consumer) by a shared pure render function over `reason-codes-v1.json`, with strict escaping and BiDi/control-character stripping — never raw JSON, never embedded in the core (FR-CONF-08, NR-I18N-01). Internal errors map to `GW-015 engine_internal_error`; engine-unavailable maps to `GW-016` and is host-routed to fail-closed handling. Panics are fenced at the FFI/gateway boundary via `catch_unwind` and converted to `GW-015` (ADR-0003).

## 4. Confirmation model (summary)

Full design: [`DESIGN-CONFIRM-MCP.md`](./DESIGN-CONFIRM-MCP.md). Kernel-side objects:

```rust
pub struct Challenge { pub id: ChallengeId, pub tool: String,
    pub normalized_call_hash: [u8; 32], pub principal: PrincipalId,
    pub issued_at_ms: u64, pub expires_at_ms: u64 }   // from EvalContext.now_ms

pub struct ConfirmToken { pub challenge_id: ChallengeId,
    pub mac: [u8; 16] }
// mac = HMAC-SHA256(session_key,
//     b"callwarden-confirm-v1" ‖ len_prefixed(challenge_id)
//     ‖ normalized_call_hash ‖ len_prefixed(principal) ‖ expires_at_be_u64
// )[0..16]
```

Properties: single-use (consumed in `ChallengeTable` via `StateDelta`), bound to the normalized call hash (anti consent-swap, cf. CVE-2026-18733), principal-bound (FR-CONF-09), expiry enforced. The formula domain-separates and signs the principal and expiry — nothing outside the covered fields can influence acceptance. Verification uses the `hmac` crate's constant-time truncated comparison (`verify_truncated_left`); token verification is pure state-machine work and therefore replayable (FR-AUDIT-12 tier 2 with full params, tier 1 otherwise).

## 5. Audit chain (summary)

Entry (schema `audit-v1`): `ts_ms(host-supplied epoch ms) · engine_version · policy_hash · rule_version · event_digest · decision · reason_code · state_fingerprint · params_block(structure+summary by default, full only when enabled — FR-AUDIT-10) · prev_hash · hash`. Segmented rolling with truncation anchor keeps the chain verifiable across eviction (FR-AUDIT-11); replay is tiered (FR-AUDIT-12). The chain is append-only through the injected `AuditSink`; capacity policy per FR-AUDIT-11.

**No-bypass facade (bottom line 1):** hosts never call `evaluate` and `AuditSink` independently. The `WardenRuntime` facade — implemented in host shells and `callwarden-ffi` — atomically chains `evaluate → build_audit_entry → sink.append`; an Allow verdict is not delivered to the caller until its audit entry has been handed to the sink (in-process form) or queued durably (gateway form). If the audit sink is in fault state, the facade switches to fail-closed/flagged behavior per bottom line 4 and NR-REL-02 — it never returns an unaudited Allow.

**Durability two-mode:** ① default — sequential writes with periodic/batched `fsync` (meets the P99 budgets; tolerates process crash, not power loss); ② high-security — per-entry `fsync` (sacrifices latency for zero loss on power failure). SD-card fsync cost (10–100 ms) is why the two modes exist and why gateway P99 budgets exclude confirmation holds.

## 6. Input scan layer (noise reduction — never authoritative, FR-SCAN-01)

`callwarden-scan` runs *outside* the kernel hot path as a pre-ingestion filter: normalization (NFKC, zero-width strip, compact traditional→simplified fold) → bounded decode (depth ≤ 2, expansion ≤ 64 KB) → rule matching over the RE2-style linear subset (FR-SCAN-06, allowlist in ADR-0001) plus 64-bit character n-gram SimHash near-neighbour fingerprints for modified/mixed-script injection phrasings (v1.2) → streaming output tail buffer with truncate-and-placeholder on hit (FR-OUT-04), covering secret shapes, canaries, n-gram copies and high-confidence personal information (CN mobile, checksum-valid ID, personal email, Luhn-valid payment cards; v1.2) → system-prompt leakage detection via canaries + n-gram fingerprints (FR-OUT-05), explicitly documented as not covering paraphrase. Its findings enter the kernel as `ScanFinding` evidence on the corresponding events — they may only **tighten** decisions (bottom line 5), never allow. The official scan layer keeps high-precision normalization and a compact core rule set; broader homoglyph/substitution/split-letter packs remain **optional community-maintained rule packs** (FR-SCAN-02/05).

## 7. Verification strategy

- **Conformance vectors** (`specs/conformance/*.json`, format defined in SCHEMA-v1 §7) are the acceptance exam for any implementation of the frozen contracts. `callwarden-schema` tests execute schema/policy-validation vectors; the full-pipeline runner lives in `crates/callwarden-conformance` and asserts **71 executed / 71 passed across 7 suite files**.
- **Traceability:** conformance vectors carry explicit `verifies` lists; tests cite the behavior they verify where practical.
- **Input/adversarial testing:** strict-parser edge cases, bounded decoder tests, scanner tests and the 57-attack / 511-benign corpora (`benchmarks/`, `warden redteam`) gate every change; dedicated fuzz harnesses are future work.
- **Performance:** `crates/callwarden-ffi/benches/eval_bench.rs` plus the published measurements in [`docs/BENCHMARK.md`](BENCHMARK.md). v1.0 budgets: in-process core P99 ≤ 2 ms @ 8 KB input (library artifact ≤ 5 MB); gateway/proxy P99 ≤ 10 ms incl. local forwarding, RSS ≤ 32 MB, single binary ≤ 20 MB (NR-PERF-03).
- **Security review:** security-sensitive changes receive an independent review against the bottom-line invariants and the applicable contracts.

## 8. ADR index

| ADR | Decision |
|---|---|
| [ADR-0001](./adr/ADR-0001-crate-allowlist.md) | Third-party crate allowlist & audit tooling |
| [ADR-0002](./adr/ADR-0002-strict-json-entry.md) | Strict JSON at entry: duplicate keys & non-finite numbers are illegal |
| [ADR-0003](./adr/ADR-0003-c-abi-conventions.md) | C ABI: JSON-in/JSON-out v1, session handles, allocation ownership, no unwind |
| [ADR-0004](./adr/ADR-0004-policy-language.md) | Own minimal policy schema (Cedar-aligned), Cedar adapter deferred |
| [ADR-0005](./adr/ADR-0005-dual-form-runtime.md) | Dual-form runtime for v1.0; no resident daemon |

## 9. Out of scope for v1.0 (v2.0 roadmap)

Managed mode and remote managed lock, self-hosted console, full TUF multi-role key hierarchy, OS-level sandbox / tool-execution proxy, resident cross-agent daemon, remote confirmation relay, and mobile-native targets (Android/iOS/HarmonyOS) are planned for v2.0. v1.0 local-mode deployments run under the user's own account and do not provide isolation against a local shell tampering with configuration files; pair the MCP gateway with an external OS sandbox when a hard boundary is required.
