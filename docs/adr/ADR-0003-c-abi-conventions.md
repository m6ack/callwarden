# ADR-0003: C ABI conventions

**Status:** Accepted · **Refs:** NR-PORT-01/02, NR-REL-03, NR-I18N-01

## Context

One Rust core serves Python/Node bindings and arbitrary FFI consumers. The ABI is a public interface covered by the 1.x compatibility promise (NR-COMP-01, `docs/STABILITY.md`) and cannot churn.

## Decision

1. **Data plane = UTF-8 JSON strings in / JSON strings out** for v1 (pointers + lengths). Rich typed structs stay internal; the ABI stays small and stable.
2. **Stateful session handles (hot path):** full `StateSnapshot` serialization across FFI on every call would ship the whole sequence window and challenge table over the boundary and blow the Raspberry Pi 2 ms P99 budget (NR-PERF-03). The ABI therefore exposes **opaque session handles**: `session_new(config_json)`, `session_evaluate(handle, event_json) → decision_json + delta_applied`, `session_export_json(handle)`, `session_import_json(blob)`, `session_free(handle)`. The hot path (`session_evaluate`) passes **only the Event JSON** and receives **only the Decision JSON** — state stays inside the opaque handle. The stateless batch functions (`evaluate`, `state_apply_delta`, `replay_verify`, `policy_load/free`, `engine_new/free`, `version`) remain for tooling, CLI and replay use-cases.
3. **Ownership:** caller-allocated output buffers (`capacity` in, `written` out) or warden-allocated blobs released via `warden_free` — each function documents exactly one convention; mixing is impossible by signature.
4. **No unwinding across the boundary:** every export is wrapped in `catch_unwind`; panics become error code `GW-015`. All exports are panic-free by review + fuzz.
5. **Errors:** stable integer codes mirroring `WardenError`; the error detail (code + neutral-English message, i18n is host-side per NR-I18N-01) is **returned directly inside the result JSON** — there is no separate `last_error` global (which would contradict the no-global-mutable-state rule). Handle misuse (null/double-free) returns `GW-015`-class codes.
6. Thread-safety: session handles are `Send` (one at a time per handle, enforced by `&mut` in the Rust API and documented for FFI consumers); different handles are independent — no global mutable state.

## Consequences

- Bindings stay thin (≤15 LOC promise) — they marshal JSON and map codes; session state never round-trips through JSON on the hot path, keeping the Raspberry Pi 2 ms budget realistic.
- Opaque handles mean hosts cannot inspect/forge internal state — a hardening benefit; export/import exists for backup, migration and replay tooling.
- Session handles pin the ABI to a process lifetime; crashes lose in-handle state (mitigated by `session_export_json` checkpoints — same durability model as the gateway).
- JSON marshalling costs for the Event/Decision pair are inside the published performance budgets (measured, NR-PERF-03); if hot paths need a typed ABI later, that is an additive v2 surface, not a break.
