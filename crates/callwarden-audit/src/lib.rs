//! callwarden-audit — the append-only audit chain (ARCHITECTURE.md §5).
//!
//! Pure, deterministic verification and construction over the shared
//! `audit-v1` types: hash chain (byte-level formula pinned by
//! `specs/conformance/README.md`), rolling truncation anchors
//! (FR-AUDIT-11), state fingerprints (FR-AUDIT-09), secret redaction
//! (bottom line 6) and tiered replay (FR-AUDIT-12). No I/O: persistence
//! stays behind the injected `AuditSink` seam.

#![forbid(unsafe_code)]

pub mod chain;
pub mod fingerprint;
pub mod replay;

pub use chain::{
    append_to_sink, build_audit_entry, verify_chain, verify_truncation_anchor, AuditInput,
    AuditVerifyError, ChainVerification, GENESIS_PREV_HASH,
};
pub use fingerprint::{
    compute_event_digest, compute_policy_hash, compute_state_fingerprint, redact_secrets,
    summarize_params,
};
pub use replay::{replay_tiered, ReplayOutcome, ReplayTier};
