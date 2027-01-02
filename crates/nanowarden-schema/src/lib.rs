//! nanowarden-schema — shared domain types and pure validation for NanoWarden.
//!
//! This crate is the single home of every cross-milestone data contract
//! (see `docs/ARCHITECTURE.md` §2): the strict JSON entry parser (ADR-0002),
//! Canonical JSON, kernel-pure lexical normalization and the policy /
//! bottom-line validator. It contains **no I/O, no filesystem, no network,
//! no system clock and no randomness** (A-02, NR-PORT-04, NR-SEC-03); time
//! and randomness enter the kernel as plain data (`EvalContext`).
//!
//! English code and comments per NR-DOC-02. All structured documents reject
//! unknown fields (`#[serde(deny_unknown_fields)]`, FR-GATE-02 posture
//! applied to our own configuration surface).

#![forbid(unsafe_code)]

pub mod audit;
pub mod capability;
pub mod confirm;
pub mod decision;
pub mod error;
pub mod event;
pub mod normalize;
pub mod parser;
pub mod policy;
pub mod reason;
pub mod state;
pub mod validate;

pub use audit::AuditMode;
pub use error::WardenError;
pub use normalize::{
    normalize_compat, normalize_path, normalize_string, normalize_url, normalize_value,
    normalize_value_strict, percent_decode,
};
pub use parser::{parse_strict_json, to_canonical_json};
pub use reason::{ReasonCode, ReasonCodeEntry, ReasonRegistry, Severity};
pub use state::EvalOutcome;
pub use validate::{parse_and_validate_capability, parse_and_validate_policy};
