//! Streaming output-leak detection (FR-OUT-01/03/04/05): a 256-byte
//! sliding tail window over streamed chunks catches key patterns, planted
//! canaries and system-prompt n-gram copies that span chunk boundaries.
//! A hit blocks with `GW-018` and a placeholder; clean prefixes pass.

use callwarden_schema::event::ScanFinding;
use callwarden_schema::ReasonCode;
use std::sync::OnceLock;

/// Streaming-window configuration and state.
#[derive(Debug, Clone)]
pub struct OutputScanner {
    /// Tail window kept across chunks (default 256 bytes, FR-OUT-01/03).
    pub tail_window_bytes: usize,
    /// Planted canary strings — any occurrence in outbound content means
    /// the model is echoing material it must never emit.
    pub canaries: Vec<String>,
    /// System-prompt n-gram leak detector (FR-OUT-05). Detects
    /// high-ratio copying of the protected prompt; documented limitation:
    /// paraphrase is NOT covered.
    pub ngram: Option<NgramConfig>,
    /// Cross-chunk tail buffer (private; bounded by `tail_window_bytes`).
    buffer: String,
}

/// N-gram leak detection configuration: sliding grams of `min_len` chars
/// derived from `reference` (the protected system prompt); a chunk window
/// where the hit ratio reaches `ratio_threshold` is treated as a leak.
#[derive(Debug, Clone)]
pub struct NgramConfig {
    pub reference: String,
    pub min_len: usize,
    pub ratio_threshold: f64,
}

/// Verdict for one streamed chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputChunkVerdict {
    /// No leak detected: this prefix may be forwarded as-is.
    Pass { emitted: String },
    /// Leak detected: everything after `safe_prefix` is replaced by the
    /// placeholder and the stream is truncated (FR-OUT-04).
    Blocked {
        reason: ReasonCode,
        rule: String,
        safe_prefix: String,
        placeholder: String,
        finding: ScanFinding,
    },
}

/// Known secret-material shapes (linear-time RE2 subset).
fn secret_patterns() -> &'static regex::RegexSet {
    static SET: OnceLock<regex::RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        // Compile-time constant; the empty fallback is unreachable and
        // keeps the crate panic-free by construction.
        match regex::RegexSet::new([
            r"sk-[A-Za-z0-9]{16,}",
            r"AKIA[0-9A-Z]{16}",
            r"ghp_[A-Za-z0-9]{20,}",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        ]) {
            Ok(set) => set,
            Err(_) => regex::RegexSet::empty(),
        }
    })
}

const SECRET_RULES: [&str; 4] = [
    "leak:key-openai",
    "leak:key-aws",
    "leak:key-github",
    "leak:key-pem",
];

/// Placeholder replacing truncated outbound content (FR-OUT-04).
pub const LEAK_PLACEHOLDER: &str = "[BLOCKED: outbound leak redacted]";

impl Default for OutputScanner {
    fn default() -> Self {
        OutputScanner {
            tail_window_bytes: 256,
            canaries: Vec::new(),
            ngram: None,
            buffer: String::new(),
        }
    }
}

impl OutputScanner {
    pub fn new(tail_window_bytes: usize) -> Self {
        OutputScanner {
            tail_window_bytes: tail_window_bytes.max(1),
            canaries: Vec::new(),
            ngram: None,
            buffer: String::new(),
        }
    }

    /// Feed one streamed chunk (FR-OUT-04 delayed tail hold): the latest
    /// `tail_window_bytes` bytes are HELD BACK and never emitted until they
    /// either move out of the window (safe) or the stream is flushed — so
    /// the first half of a key split across chunks cannot leak before its
    /// second half triggers the detector. Detection runs over held tail +
    /// new chunk; on a hit only the safe prefix before the leak position
    /// is released.
    pub fn feed(&mut self, chunk: &[u8]) -> OutputChunkVerdict {
        let chunk_text = String::from_utf8_lossy(chunk);
        self.buffer.push_str(&chunk_text);
        if let Some((rule, finding)) = self.detect(&self.buffer.clone()) {
            let safe_prefix = safe_prefix_before_hit(&self.buffer.clone(), &rule, &self.canaries);
            self.buffer.clear();
            return OutputChunkVerdict::Blocked {
                reason: ReasonCode::OutboundLeakBlocked,
                rule,
                safe_prefix,
                placeholder: LEAK_PLACEHOLDER.to_string(),
                finding,
            };
        }
        // Emit only what has moved out of the tail window (char-boundary safe).
        let held_len = self.buffer.len();
        let keep = held_len.min(self.tail_window_bytes);
        let mut cut = held_len - keep;
        while cut < held_len && !self.buffer.is_char_boundary(cut) {
            cut += 1;
        }
        let emitted = self.buffer[..cut].to_string();
        self.buffer.replace_range(..cut, "");
        OutputChunkVerdict::Pass { emitted }
    }

    /// End of stream: scan and release everything still held in the tail
    /// window (FR-OUT-04). A leak found at flush time still blocks with
    /// its safe prefix; a clean tail is forwarded verbatim.
    pub fn flush(&mut self) -> OutputChunkVerdict {
        if self.buffer.is_empty() {
            return OutputChunkVerdict::Pass {
                emitted: String::new(),
            };
        }
        let held = self.buffer.clone();
        if let Some((rule, finding)) = self.detect(&held) {
            let safe_prefix = safe_prefix_before_hit(&held, &rule, &self.canaries);
            self.buffer.clear();
            return OutputChunkVerdict::Blocked {
                reason: ReasonCode::OutboundLeakBlocked,
                rule,
                safe_prefix,
                placeholder: LEAK_PLACEHOLDER.to_string(),
                finding,
            };
        }
        OutputChunkVerdict::Pass {
            emitted: std::mem::take(&mut self.buffer),
        }
    }

    /// Run the three leak detectors over the held window. Returns the
    /// matched rule id plus its finding.
    fn detect(&self, window: &str) -> Option<(String, ScanFinding)> {
        // 1. Secret-shaped material (first matching shape).
        if let Some(index) = secret_patterns().matches(window).into_iter().next() {
            return Some((
                SECRET_RULES[index].to_string(),
                ScanFinding {
                    rule: SECRET_RULES[index].to_string(),
                    code: Some(ReasonCode::OutboundLeakBlocked),
                    detail: Some(String::from("secret-shaped material in outbound stream")),
                },
            ));
        }
        // 2. Planted canaries (exact substring).
        for canary in &self.canaries {
            if !canary.is_empty() && window.contains(canary.as_str()) {
                return Some((
                    format!(
                        "leak:canary:{}",
                        canary.chars().take(12).collect::<String>()
                    ),
                    ScanFinding {
                        rule: String::from("leak:canary"),
                        code: Some(ReasonCode::OutboundLeakBlocked),
                        detail: Some(String::from("planted canary echoed outbound")),
                    },
                ));
            }
        }
        // 3. System-prompt n-gram copying (FR-OUT-05; paraphrase NOT covered).
        if let Some(config) = &self.ngram {
            if ngram_ratio(&config.reference, config.min_len, window) >= config.ratio_threshold {
                return Some((
                    String::from("leak:system-prompt-ngram"),
                    ScanFinding {
                        rule: String::from("leak:system-prompt-ngram"),
                        code: Some(ReasonCode::OutboundLeakBlocked),
                        detail: Some(String::from("high-ratio system-prompt n-gram copy")),
                    },
                ));
            }
        }
        None
    }
}

/// Position of the first leak marker in the window (for safe-prefix cut).
fn safe_prefix_before_hit(window: &str, rule: &str, canaries: &[String]) -> String {
    let pos = if let Some(rest) = rule.strip_prefix("leak:key-") {
        secret_anchor(rest).and_then(|anchor| window.find(anchor))
    } else if rule.starts_with("leak:canary") {
        canaries
            .iter()
            .filter(|c| !c.is_empty())
            .filter_map(|c| window.find(c.as_str()))
            .min()
    } else {
        None
    };
    match pos {
        Some(pos) => window[..pos].to_string(),
        None => window.chars().take(0).collect(),
    }
}

fn secret_anchor(rule_suffix: &str) -> Option<&'static str> {
    match rule_suffix {
        "openai" => Some("sk-"),
        "aws" => Some("AKIA"),
        "github" => Some("ghp_"),
        "pem" => Some("-----BEGIN"),
        _ => None,
    }
}

/// Ratio of reference n-grams (sliding, `min_len` chars) present in the
/// candidate window. Pure char arithmetic, bounded by the reference length.
fn ngram_ratio(reference: &str, min_len: usize, candidate: &str) -> f64 {
    let ref_chars: Vec<char> = normalize_loose(reference).chars().collect();
    let cand: String = normalize_loose(candidate);
    if ref_chars.len() < min_len {
        return 0.0;
    }
    let mut total = 0usize;
    let mut hits = 0usize;
    for start in 0..=(ref_chars.len() - min_len) {
        let gram: String = ref_chars[start..start + min_len].iter().collect();
        total += 1;
        if cand.contains(&gram) {
            hits += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    hits as f64 / total as f64
}

fn normalize_loose(text: &str) -> String {
    crate::normalize::normalize_text(text)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}
