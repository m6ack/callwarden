# ADR-0001: Third-party crate allowlist

**Status:** Accepted (design phase) · **Refs:** NR-SEC-03, NR-SEC-04, FR-SCAN-06

## Context

v1.0 must be a zero-runtime-external-dependency single artifact, but Rust's stdlib has no cryptography, no linear-time regex, and no JSON serialization. Hand-rolling any of these is itself a security defect.

## Decision

Maintain a closed allowlist of compile-time crates, enforced by `cargo-deny` (deny everything not listed) plus `cargo-audit` in CI. Initial allowlist:

| Purpose | Crate | Notes |
|---|---|---|
| Serialization | `serde`, `serde_json` | strict entry parsing per ADR-0002 |
| Linear regex | `regex` crate (RE2-style; no backtracking) | FR-SCAN-06 |
| Hashing | `sha2` | audit chain, digests |
| MAC | `hmac` | confirmation tokens |
| Errors | `thiserror` | `WardenError` |
| Digests encoding | `hex` | audit fields |
| FFI | `libc` (ffi only) | C ABI surface |

Additions require an ADR, a supply-chain note (maintainer, release cadence), and CI green. `cargo-fuzz`/`criterion` are dev-only (not shipped, not part of the runtime allowlist).

## Consequences

- Single static artifact preserved; dependency SBOM is tiny and reviewable.
- `regex` crate pulls a small transitive tree (accepted, audited).
- Upgrading allowlisted crates = logged dependency audit (NR-SEC-03 cadence).
