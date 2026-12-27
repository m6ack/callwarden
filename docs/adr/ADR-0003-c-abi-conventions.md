# ADR-0003: C ABI conventions

**Status:** Accepted (design phase) · **Refs:** NR-PORT-01/02, NR-REL-03, NR-I18N-01

## Context

One Rust core serves Python/Node bindings and arbitrary FFI consumers. The ABI is a public interface frozen from M2 (NR-COMP-01) and cannot churn.

## Decision

1. **Data plane = UTF-8 JSON strings in / JSON strings out** for v1 (pointers + lengths). Rich typed structs stay internal; the ABI stays small and stable: `engine_new`, `engine_free`, `policy_load`, `policy_free`, `evaluate`, `state_apply_delta`, `replay_verify`, `version`, `last_error`. Extensions are additive (new functions/suffixes), never signature changes.
2. **Ownership:** caller-allocated output buffers (`capacity` in, `written` out) or warden-allocated blobs released via `warden_free` — each function documents exactly one convention; mixing is impossible by signature.
3. **No unwinding across the boundary:** every export is wrapped in `catch_unwind`; panics become error code `GW-015`. All exports are panic-free by review + fuzz.
4. **Errors:** stable integer codes mirroring `WardenError`; `last_error` returns a JSON with code + neutral-English detail (i18n is host-side, NR-I18N-01).
5. Thread-safety: engines are `Send + Sync`; the ABI makes no global mutable state.

## Consequences

- Bindings stay thin (≤15 LOC promise) — they marshal JSON and map codes.
- JSON marshalling costs are inside the M1/M2 performance budgets (measured, NR-PERF-03); if hot paths need a typed ABI later, that is an additive v2 surface, not a break.
