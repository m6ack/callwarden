//! callwarden-scan — input noise-reduction layer (ARCHITECTURE.md §6).
//!
//! Runs *outside* the kernel hot path as a pre-ingestion filter and a
//! streaming post-output guard. Per the v1.2.3 scope decision
//! (FR-SCAN-02/05) the official layer maintains only high-precision base
//! normalization and a compact core rule set — complex deobfuscation
//! packs (t2s, homoglyph, substitution, split-letter) are optional
//! community rule packs and never block M1/M2. Findings may only tighten
//! decisions, never allow (bottom line 5).

#![forbid(unsafe_code)]

pub mod decode;
pub mod normalize;
pub mod output;
pub mod rules;

pub use decode::{bounded_decode, DecodeResult};
pub use normalize::normalize_text;
pub use output::{NgramConfig, OutputChunkVerdict, OutputScanner};
pub use rules::{scan_input, ScanReport};
