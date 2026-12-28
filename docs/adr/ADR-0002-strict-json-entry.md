# ADR-0002: Strict JSON at entry

**Status:** Accepted · **Refs:** FR-GATE-02, FR-GATE-12, risk "parser differential"

## Context

A validator that accepts a different parse than the downstream executor gets bypassed (classic WAF differential: duplicate JSON keys, invalid UTF-8 toleration, NaN/Inf floats).

## Decision

1. All JSON crossing the entry boundary is parsed with a **strict profile**: duplicate keys anywhere (including nested objects) → reject; non-finite numbers (`NaN`, `Inf`) → reject; invalid UTF-8 → reject; trailing content → reject; unknown fields → reject (schema-level default).
2. In gateway/proxy forms, what is forwarded downstream is the **canonically re-serialized payload** produced by CallWarden, never the raw input bytes (FR-GATE-12).
3. serde_json's default duplicate-key behavior (last-wins) is neutralized by a strict parsing wrapper (capture raw object spans and detect duplicates during parse); the wrapper is covered by strict-parser edge tests and adversarial payloads.

## Consequences

- Legitimate-but-weird payloads are rejected rather than guessed — matches the deny-by-default posture (bottom line 3) and keeps the validator's view identical to what downstream receives.
- Slight compatibility cost for sloppy producers; error messages carry `GW-003` with the offending pointer.
