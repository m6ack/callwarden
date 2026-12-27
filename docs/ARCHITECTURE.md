# CallWarden Architecture (v1.0 skeleton)

> **Status:** Draft for adversarial review (design phase, pre-M1). References the frozen requirements: [`REQUIREMENTS-zh.md`](./REQUIREMENTS-zh.md) v1.2. Requirement IDs (FR-*, NR-*, A-*) cited inline are normative; this document defines *how* they are met structurally, not *what* they require.
>
> **Scope rule (two-layer design):** this document freezes only the global skeleton and cross-milestone contracts (crate graph, kernel state model, error/reason contract, FFI boundary, schema family, confirmation loop interface). Detailed design for M2 deliverables (gateway internals, confirmer UI, bindings, OpenClaw probe) is deliberately deferred and must only consume the contracts frozen here.

## 1. Runtime forms

Per the scope partition (REQUIREMENTS §8, "运行形态归属"):

1. **In-process library** — the Rust core embedded via language bindings (Python/Node) or native probes. Host owns I/O, clock, persistence; the core never performs them itself.
2. **Standalone gateway executable** — the MCP gateway and the model-endpoint proxy are separate binaries that embed the same core and ship a built-in **loopback-only confirmation service** (binds `127.0.0.1`, never exposes a remote port — FR-CONSOLE-04, FR-PROBE-11).
3. **No resident daemon in v1.0.** A cross-agent shared daemon (separate process + local IPC, FR-CONSOLE-08) is v2.0.

Failure semantics: a core error must never crash the host application (NR-REL-03); if the engine is unreachable in gateway form, L3/L4 tools fail closed while L1 read-only tools may pass flagged (NR-REL-02/04, bottom line 4).

## 2. Workspace & crate graph

All crates are prefixed `callwarden-` (bare `warden*` names are taken on crates.io; `callwarden` itself is free on crates.io / PyPI / npm — name check 2026-12-27, final naming decision pending PR-BRAND-01 sign-off).

| Crate | Responsibility | I/O | Depends on |
|---|---|---|---|
| `callwarden-schema` | All shared types: `Event`, `Decision`, `StateSnapshot`/`StateDelta`, `Policy`, capability manifest, reason-code registry, audit entry, conformance-vector format; policy validation incl. bottom-line guardrails (§4.13) | none | — |
| `callwarden-core` | Evaluation pipeline: strict parse → normalize → registry → params → taint watermark → sequence rules → policy evaluation → verdict; confirmation challenge/token verification; budget accounting | none | schema |
| `callwarden-audit` | Hash chain, segmented rolling + truncation anchor, state fingerprints, tiered replay (FR-AUDIT-*) | hashing only; persistence via injected `AuditSink` trait | schema |
| `callwarden-scan` | Input noise-reduction layer (FR-SCAN-*): normalization, bounded decode, RE2-subset rule matching, optional language packs; streaming output tail buffer; canary/n-gram fingerprints | none | schema |
| `callwarden-ffi` | Stable C ABI surface (ADR-0003) | error-code mapping only | core, audit, scan, schema |
| `callwarden-gateway` | MCP gateway binary; sync-hold confirmation; loopback confirmer; downstream forwarding with canonical re-serialization (FR-GATE-12) | full | core, audit, scan, schema |
| `callwarden-proxy` (M3) | OpenAI-compatible model-endpoint proxy (FR-PROBE-06) | full | core, scan, schema |
| `callwarden-cli` | `warden status / discover / policy test / replay / confirm / enroll` (FR-MODE-09, NR-UX-05/06) | full | core, audit, schema |
| `bindings/python`, `bindings/node` | Thin cdylib wrappers over `callwarden-ffi` (≤15 LOC integration promise, NR-UX-02) | host-side only | ffi |

**Dependency rules (hard):**

- `schema`, `core`, `audit`, `scan` must contain **no I/O, no filesystem, no network, no system clock, no randomness** (A-02, NR-PORT-04, NR-SEC-03). All host interactions are injected traits defined in `schema`:
  - `trait Clock { fn now(&self) -> u64 }` — used only for challenge expiry.
  - `trait Rng` — used only for challenge nonces.
  - `trait AuditSink { fn append(&self, entry: &AuditEntry) }` / `trait AuditReader`.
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
  └──── core│          │       │      proxy / bindings)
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
    policy: &Policy,
    event: &Event,
) -> Result<EvalOutcome, WardenError>;

pub struct EvalOutcome {
    pub decision: Decision,
    pub delta: StateDelta,   // serializable; host persists and passes the
                             // reconstructed snapshot on the next call
}
```

**Determinism:** identical `(state, policy, event)` yields an identical outcome (NR-REL-01). `Clock`/`Rng` are consulted only inside challenge issuance/expiry paths, and their effects are carried in `StateDelta` (challenge table), so replays with the recorded snapshot + delta chain reproduce the decision (FR-AUDIT-09).

### 3.1 Event (the probe-facing input contract)

`Event` is what every probe, binding, and gateway translates into (FR-PROBE-02). It is deliberately small:

```rust
pub enum Event {
    ToolCall   { session: SessionId, principal: PrincipalId,
                 tool: String, args: serde_json::Value,
                 source: SourceTier, channel: Channel },
    ToolResult { session: SessionId, tool: String, ok: bool,
                 data_class: DataLevel },
    ContextInjected { session: SessionId, source: SourceTier,
                      channel: Channel, content_digest: [u8; 32],
                      extractables: Vec<Extractable> },   // URLs/paths/canaries
    InboundMessage { session: SessionId, source: SourceTier,
                     channel: Channel, content_digest: [u8; 32] },
    OutputChunk   { session: SessionId, bytes: &[u8], final_chunk: bool },
    SessionBegin  { session: SessionId, principal: PrincipalId },
    SessionEnd    { session: SessionId },
}

pub enum SourceTier { Trusted, SemiTrusted, Untrusted }   // FR-TAINT-06
pub enum Channel  { LocalUser, PeerMessage, Web, File, ToolReturn, Scheduler }
```

`content_digest` only (never raw content) enters the core — raw text scanning happens in `callwarden-scan` before ingestion; this keeps the core free of unbounded payloads and supports the audit-by-digest default (FR-AUDIT-10).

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
strict parse → normalize(path/url/command, realpath where applicable)
  → registry check (unregistered → deny + nearest-name hint, FR-GATE-01/10)
  → params validation (unknown fields rejected by default, FR-GATE-02)
  → dangerous-command / whitelist posture (FR-GATE-09/14)
  → taint watermark gate (FR-TAINT-06)
  → sequence rules (FR-TRACE-06): exfil-after-read / loop / escalation / fanout
  → honeypot tripwire (FR-TAINT-04) → session quarantine on hit (FR-TRACE-05)
  → policy 4-dim evaluation (FR-GATE-04) + budgets (FR-GATE-05)
  → verdict + reason code + (if NeedConfirm) challenge issuance
```

### 3.4 State

```rust
pub struct StateSnapshot {
    pub session: SessionId,
    pub budget: BudgetState,            // steps/rate/concurrency counters
    pub taint: TaintWatermark,          // per FR-TAINT-06; explicit reset only
    pub sequence: SequenceWindow,       // bounded ring of normalized CallRecords
    pub challenges: ChallengeTable,     // open + consumed challenges (single-use)
    pub quarantined: bool,              // FR-TRACE-05
}

pub struct StateDelta { /* serializable diff of the above */ }
```

Host shells (gateway, CLI, bindings) own persistence: they apply `StateDelta` to their stored snapshot between calls. The core holds no global mutable state.

### 3.5 Error contract

`WardenError` is a closed enum with a stable integer mapping (`thiserror`-derived, no `unwrap` in shipped crates). Every denial path carries a `ReasonCode` from the registry (`specs/reason-codes-v1.json`); human-readable bilingual strings are resolved **host-side** by code, never embedded in the core (NR-I18N-01). Internal errors map to `GW-015 engine_internal_error`; engine-unavailable maps to `GW-016` and is host-routed to fail-closed handling. Panics are fenced at the FFI/gateway boundary via `catch_unwind` and converted to `GW-015` (ADR-0003).

## 4. Confirmation model (summary)

Full design: [`DESIGN-CONFIRM-MCP.md`](./DESIGN-CONFIRM-MCP.md). Kernel-side objects:

```rust
pub struct Challenge { pub id: ChallengeId, pub tool: String,
    pub normalized_call_hash: [u8; 32], pub principal: PrincipalId,
    pub issued_at: u64, pub expires_at: u64 }   // Clock-injected

pub struct ConfirmToken { pub challenge_id: ChallengeId,
    pub mac: [u8; 16] }   // HMAC-SHA256(session_key, id ‖ call_hash), truncated
```

Properties: single-use (consumed in `ChallengeTable` via `StateDelta`), bound to the normalized call hash (anti consent-swap, cf. CVE-2026-18733), principal-bound (FR-CONF-09), expiry enforced. Token verification is pure state-machine work and therefore replayable (FR-AUDIT-12 tier 2 with full params, tier 1 otherwise).

## 5. Audit chain (summary)

Entry (schema `audit-v1`): `ts(host-injected) · engine_version · policy_hash · rule_version · event_digest · decision · reason_code · state_fingerprint · params_block(structure+summary by default, full only when enabled — FR-AUDIT-10) · prev_hash · hash`. Segmented rolling with truncation anchor keeps the chain verifiable across eviction (FR-AUDIT-11); replay is tiered (FR-AUDIT-12). The chain is append-only through the injected `AuditSink`; capacity policy per FR-AUDIT-11.

## 6. Input scan layer (noise reduction — never authoritative, FR-SCAN-01)

`callwarden-scan` runs *outside* the kernel hot path as a pre-ingestion filter: normalization (NFKC, zero-width strip; homoglyph/t2s as optional language packs — FR-SCAN-05) → bounded decode (depth ≤ 2, expansion ≤ 64 KB) → rule matching over the RE2-style linear subset (FR-SCAN-06, ADR-candidate list in ADR-0001). Hits become `Flags` or `SourceTier::Untrusted` evidence — they may only **tighten** decisions (bottom line 5), never to allow. Streaming output uses a 256-byte tail buffer with truncate-and-placeholder on hit (FR-OUT-04); system-prompt leakage detection via canaries + n-gram fingerprints (FR-OUT-05), explicitly documented as not covering paraphrase.

## 7. Verification strategy

- **Conformance vectors** (`specs/conformance/*.json`, format defined in SCHEMA-v1 §7) are the acceptance exam: written against v1.2 requirement IDs *before* business logic lands, executed by a runner in `callwarden-schema` tests; expected all-red until implemented (Phase 2 gate).
- **Traceability:** every test carries `// verifies: FR-...` tags; a generated matrix maps requirements → tests (PR-TEST-01, §6 of this repo flow).
- **Fuzz targets:** strict parser/normalizer (T2) and bounded decode/stream scanner (T7) get `cargo-fuzz` harnesses; gate on no panic/OOM/hangs.
- **Performance:** Criterion benches in `callwarden-ffi` + a cross-compile/bench script for Raspberry Pi 4B; M1 freezes the in-process budget (P99 ≤ 2 ms @ 8 KB input, ≤ 5 MB artifact), M2 freezes the gateway budget (P99 ≤ 10 ms incl. local forwarding, ≤ 32 MB RSS, ≤ 20 MB binary) — NR-PERF-03.
- **Red-team loop:** per task, a zero-context reviewer session receives only the diff + requirement slice + bottom-line list (workflow, not a code artifact).

## 8. ADR index

| ADR | Decision |
|---|---|
| [ADR-0001](./adr/ADR-0001-crate-allowlist.md) | Third-party crate allowlist & audit tooling |
| [ADR-0002](./adr/ADR-0002-strict-json-entry.md) | Strict JSON at entry: duplicate keys & non-finite numbers are illegal |
| [ADR-0003](./adr/ADR-0003-c-abi-conventions.md) | C ABI: JSON-in/JSON-out v1, allocation ownership, no unwind |
| [ADR-0004](./adr/ADR-0004-policy-language.md) | Own minimal policy schema (Cedar-aligned), Cedar adapter deferred |
| [ADR-0005](./adr/ADR-0005-dual-form-runtime.md) | Dual-form runtime for v1.0; no resident daemon |

## 9. Deliberately deferred (must not be designed now)

Gateway internals beyond the sync-hold contract, confirmer UI, bindings ergonomics, OpenClaw probe packaging, model-endpoint proxy, benchmark pipeline, managed mode / console (v2.0). These consume frozen contracts only (M2/M3 detailed design, per the two-layer design rule).
