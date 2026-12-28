//! callwarden-core — the deterministic security kernel (ARCHITECTURE.md §3).
//!
//! Single entry point [`evaluate`]: a nine-stage, tighten-only pipeline
//! (bottom line 5) over the frozen state model. The core is 100 %
//! language-neutral: it carries no I/O, no filesystem, no network, no
//! system clock and no randomness — time and randomness arrive as plain
//! data inside [`callwarden_schema::EvalContext`] (A-02, NR-PORT-04,
//! NR-SEC-03). It never renders human text (FR-CONF-08).

#![forbid(unsafe_code)]

pub mod eval;
pub mod guard;
pub mod merge;
pub mod token;

pub use eval::evaluate;
pub use merge::FinalVerdict;
pub use token::{challenge_id_from_nonce, mint_confirm_token, verify_confirm_token};
