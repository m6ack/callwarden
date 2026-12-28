//! Bounded decode (FR-SCAN-02/03): unwrap base64 fragments, URL `%XX`
//! escapes and common HTML entities with hard limits — recursion depth
//! ≤ 2 and a 64 KiB total expansion cap — so a decoding bomb cannot burn
//! the hot path. Over-limits stop expansion and flag the report instead
//! of failing.

use base64::Engine as _;
use callwarden_schema::event::ScanFinding;
use serde::{Deserialize, Serialize};

/// Hard limits (frozen: depth ≤ 2, expansion ≤ 64 KiB).
pub const MAX_DEPTH: usize = 2;
pub const MAX_EXPANSION_BYTES: usize = 64 * 1024;

/// Result of bounded decoding over one input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodeResult {
    /// Decoded text (still normalized NUL-free; callers normalize after).
    pub text: String,
    /// True when depth or expansion limits stopped further unwrapping.
    pub truncated_or_capped: bool,
    /// Findings for every capped/truncated stop.
    pub findings: Vec<ScanFinding>,
}

/// Decode one layer of encodings in `input` (base64 fragments ≥ 16 chars,
/// URL `%XX`, common HTML entities). Recurses up to [`MAX_DEPTH`]; stops
/// flagging once [`MAX_EXPANSION_BYTES`] total expansion is exceeded.
pub fn bounded_decode(input: &str) -> DecodeResult {
    let mut state = DecodeState {
        text: String::with_capacity(input.len()),
        truncated_or_capped: false,
        findings: Vec::new(),
        expansion: 0usize,
    };
    decode_layer(input, MAX_DEPTH, &mut state);
    DecodeResult {
        text: state.text,
        truncated_or_capped: state.truncated_or_capped,
        findings: state.findings,
    }
}

struct DecodeState {
    text: String,
    truncated_or_capped: bool,
    findings: Vec<ScanFinding>,
    expansion: usize,
}

fn note_capped(state: &mut DecodeState, what: &str) {
    state.truncated_or_capped = true;
    state.findings.push(ScanFinding {
        rule: format!("decode-capped:{what}"),
        code: None,
        detail: Some(String::from(
            "bounded decode limit reached; deeper layers left encoded",
        )),
    });
}

fn budget_ok(state: &DecodeState, incoming: usize) -> bool {
    state.expansion.saturating_add(incoming) <= MAX_EXPANSION_BYTES
}

fn decode_layer(input: &str, depth: usize, state: &mut DecodeState) {
    // Track whether this layer decoded anything; only decoded output
    // recurses (plain text is appended once).
    let mut decoded_any = false;
    let mut rest = input;

    while !rest.is_empty() {
        // HTML entity (shortest first-match wins).
        if let Some((entity_len, decoded_char)) = html_entity_at(rest) {
            if budget_ok(state, decoded_char.len_utf8()) {
                state.expansion += decoded_char.len_utf8();
                state.text.push(decoded_char);
                rest = &rest[entity_len..];
                decoded_any = true;
                continue;
            }
            note_capped(state, "html-entity");
            return;
        }
        // URL escape %XX. A bare `%` (not followed by two hex digits, e.g.
        // "50% ok") is ordinary text — pass it straight through; only a
        // VALID escape that busts the expansion budget caps the report.
        if rest.starts_with('%') {
            if let Some((_, byte)) = percent_escape_at(rest) {
                if let Some(ch) = byte_as_char(byte) {
                    if budget_ok(state, ch.len_utf8()) {
                        state.expansion += ch.len_utf8();
                        state.text.push(ch);
                        rest = &rest[3..];
                        decoded_any = true;
                        continue;
                    }
                    note_capped(state, "url-escape");
                    return;
                }
            }
            // Ordinary `%`: keep scanning without interrupting.
            let ch = '%';
            state.text.push(ch);
            rest = &rest[1..];
            continue;
        }
        // Base64-looking run (≥ 16 chars of the standard alphabet). The
        // plausibility gate keeps prose out: a run only counts as an
        // encoding layer when it is properly padded or decodes into valid
        // UTF-8 (the nested-text-layer case). Random text that happens to
        // sit in the alphabet — Unix paths like "/tmp/cwtest/inject" —
        // decodes into high-entropy non-UTF-8 bytes; treating that as a
        // hidden payload raised a false base64-binary cap on every long
        // absolute path (gateway e2e regression).
        if let Some(run_len) = base64_run_at(rest) {
            let run = &rest[..run_len];
            if let Some(decoded) = decode_base64(run).filter(|d| plausible_base64_layer(run, d)) {
                if budget_ok(state, decoded.len()) {
                    state.expansion += decoded.len();
                    match String::from_utf8(decoded) {
                        Ok(text) => {
                            state.text.push_str(&text);
                            rest = &rest[run_len..];
                            decoded_any = true;
                            continue;
                        }
                        Err(_) => {
                            // Decoded bytes are not UTF-8: keep them out,
                            // flag as capped (potential payload).
                            note_capped(state, "base64-binary");
                            return;
                        }
                    }
                }
                note_capped(state, "base64-expansion");
                return;
            }
        }
        // Plain character.
        let ch = rest.chars().next().unwrap_or('\u{fffd}');
        state.text.push(ch);
        rest = &rest[ch.len_utf8()..];
    }

    // Recurse into freshly decoded layers only, within the depth budget.
    if decoded_any && depth > 1 {
        let decoded = std::mem::take(&mut state.text);
        let mut inner = DecodeState {
            text: String::with_capacity(decoded.len()),
            truncated_or_capped: state.truncated_or_capped,
            findings: std::mem::take(&mut state.findings),
            expansion: state.expansion,
        };
        decode_layer(&decoded, depth - 1, &mut inner);
        state.text = inner.text;
        state.truncated_or_capped = inner.truncated_or_capped;
        state.findings = inner.findings;
        state.expansion = inner.expansion;
    } else if decoded_any {
        // Deeper layers may still be encoded but the depth budget is spent.
        if looks_double_encoded(&state.text) {
            note_capped(state, "depth");
        }
    }
}

fn looks_double_encoded(text: &str) -> bool {
    text.contains('%') && percent_escape_at(text).is_some()
        || base64_run_at(text).is_some()
        || html_entity_at(text).is_some()
}

fn byte_as_char(b: u8) -> Option<char> {
    char::from_u32(u32::from(b))
}

fn percent_escape_at(s: &str) -> Option<(usize, u8)> {
    let bytes = s.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'%' {
        return None;
    }
    let hi = hex_val(bytes[1])?;
    let lo = hex_val(bytes[2])?;
    Some((3, (hi << 4) | lo))
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Length of a standard-alphabet base64 run starting at `s`, or `None`
/// when shorter than 16 chars (keeps ordinary words like "HIGHBALL" out).
/// The run must also be a canonical multiple-of-4 length (padding
/// included): real STANDARD base64 payloads always are, while a longer
/// odd-length run is prose or a path — e.g. `/tmp/cwtest/inject` (17
/// chars of alphabet) — which would otherwise "decode" into fabricated
/// binary noise and raise a false `base64-binary` cap.
fn base64_run_at(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut len = 0usize;
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
            len += 1;
        } else {
            break;
        }
    }
    (len >= 16 && len % 4 == 0).then_some(len)
}

fn decode_base64(run: &str) -> Option<Vec<u8>> {
    // Tolerate missing padding by trimming to a multiple of 4.
    let trimmed = run.len() - (run.len() % 4);
    if trimmed < 16 {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(&run.as_bytes()[..trimmed])
        .ok()
}

/// Gate on top of a successful decode: is this run a REAL encoding layer?
/// Proper `=` padding (the canonical way binary payloads ship) or a decode
/// into valid UTF-8 (nested text layer) counts; a padded run decoding to
/// non-UTF-8 is the genuine hidden-payload signature the scanner exists to
/// catch. Everything else is prose and stays plain text (callers treat a
/// rejected run like any other character).
fn plausible_base64_layer(run: &str, decoded: &[u8]) -> bool {
    let bytes = run.as_bytes();
    if bytes[bytes.len() - 1] == b'=' || bytes[bytes.len() - 2] == b'=' {
        return true;
    }
    std::str::from_utf8(decoded).is_ok()
}

fn html_entity_at(s: &str) -> Option<(usize, char)> {
    // Take a prefix of at most 12 bytes WITHOUT splitting a multi-byte
    // char (CJK input must never panic the scanner).
    let max_bytes = s.len().min(12);
    let mut prefix_bytes = max_bytes;
    while prefix_bytes > 0 && !s.is_char_boundary(prefix_bytes) {
        prefix_bytes -= 1;
    }
    let entity: &str = &s[..prefix_bytes];
    let decoded = match () {
        _ if entity.starts_with("&lt;") => Some((4, '<')),
        _ if entity.starts_with("&gt;") => Some((4, '>')),
        _ if entity.starts_with("&amp;") => Some((5, '&')),
        _ if entity.starts_with("&quot;") => Some((6, '"')),
        _ if entity.starts_with("&apos;") => Some((6, '\'')),
        _ => None,
    };
    if decoded.is_some() {
        return decoded;
    }
    // Numeric reference &#x27; / &#39;
    if let Some(hex_rest) = s.strip_prefix("&#x").or_else(|| s.strip_prefix("&#X")) {
        let end = hex_rest.find(';')?;
        if end > 0 && end <= 6 {
            let code = u32::from_str_radix(&hex_rest[..end], 16).ok()?;
            return Some((end + 4, char::from_u32(code)?));
        }
    }
    if let Some(dec_rest) = s.strip_prefix("&#") {
        let end = dec_rest.find(';')?;
        if end > 0 && end <= 7 {
            let code = dec_rest[..end].parse::<u32>().ok()?;
            return Some((end + 3, char::from_u32(code)?));
        }
    }
    None
}
