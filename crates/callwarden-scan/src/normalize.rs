//! Base text normalization (FR-SCAN-05): NFKC plus zero-width stripping.
//! High-precision, low-false-positive — the official scope per v1.2.3;
//! homoglyph/t2s/split-letter packs are community add-ons.

use unicode_normalization::UnicodeNormalization;

/// Zero-width characters stripped before any matching.
const ZERO_WIDTH: [char; 5] = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}', '\u{2060}'];

/// NFKC-normalize and strip zero-width characters. Deterministic and pure.
pub fn normalize_text(input: &str) -> String {
    let stripped: String = input.chars().filter(|c| !ZERO_WIDTH.contains(c)).collect();
    stripped.nfkc().collect()
}
