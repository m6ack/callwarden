# ADR-0001: Third-party crate allowlist

**Status:** Accepted · **Refs:** NR-SEC-03, NR-SEC-04, FR-SCAN-05/06, FR-POL-06

## Context

v1.0 must be a zero-runtime-external-dependency single artifact, but Rust's stdlib has no cryptography, no linear-time regex, no JSON serialization, no Unicode normalization forms, and no base64 codec. Hand-rolling any of these is itself a security defect.

## Decision

Maintain a **two-tier closed allowlist**, enforced by `cargo-deny` (deny everything not listed) plus `cargo-audit` in CI.

**Tier 1 — core crates (`nanowarden-{schema,core,audit,scan}`), strict minimal:**

| Purpose | Crate | Notes |
|---|---|---|
| Serialization | `serde`, `serde_json` | strict entry parsing per ADR-0002 |
| Linear regex | `regex` crate (RE2-style; no backtracking) | FR-SCAN-06 |
| Hashing | `sha2` | audit chain, digests |
| MAC | `hmac` | confirmation tokens (constant-time `verify_truncated_left`) |
| Unicode | `unicode-normalization` | NFKC normalization (FR-SCAN-05) |
| Encoding | `base64` | bounded decode of encoded payloads (FR-SCAN-02) |
| Signature verify | `ed25519-dalek` | policy single-public-key verification (FR-POL-06) |
| Errors | `thiserror` | `WardenError` |
| Digest encoding | `hex` | audit fields |
| FFI | `libc` (ffi only) | C ABI surface |

**Tier 2 — I/O shell binaries (`gateway`, `cli`):** shell dependencies are reviewed independently per addition (same ADR + supply-chain note process) and are **forbidden in Tier-1 crates** — the zero-I/O iron rule keeps the security core clean even if shells grow. Both v1.0 shells are implemented with the Rust standard library only (plus `getrandom` for OS entropy in the gateway), so the shipped runtime tree remains minimal.

**Tier-2 supply-chain notes (per NR-SEC-04 — hand-rolled randomness is a security defect, so OS entropy is mandatory):**

| Crate | Purpose | Review note |
|---|---|---|
| `getrandom` 0.2 | OS-secure random bytes in the gateway (≥128-bit `ui_secret`, session keys, per-call nonces) | Maintained by the RustCrypto utils team; MIT OR Apache-2.0; slow, stable release cadence wrapping direct OS entropy syscalls; no mandatory transitive dependencies on the three CI platforms. Confined to `nanowarden-gateway` (Tier-2) — the four core crates stay free of randomness by construction. The gateway ships a pure-`std` stdio proxy (thread + `mpsc`), deliberately **not** `tokio`/`hyper`, keeping the shell dependency tree to one added crate. |

**Time representation:** core-internal timestamps are `u64` epoch **milliseconds** (`EvalContext.now_ms`, audit `ts_ms`) — no date/time library is allowlisted; RFC 3339 conversion happens only in display layers.

Additions require an ADR, a supply-chain note (maintainer, release cadence), and CI green. `cargo-fuzz`/`criterion` are dev-only (not shipped, not part of the runtime allowlist).

## Consequences

- Single static artifact preserved; dependency SBOM is tiny and reviewable.
- `regex`, `unicode-normalization` and `ed25519-dalek` pull small transitive trees (accepted, audited).
- Upgrading allowlisted crates = logged dependency audit (NR-SEC-03 cadence).
- Shell binaries may grow richer dependency trees than the core without touching the Tier-1 guarantee.

