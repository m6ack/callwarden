//! Streaming output-leak detection (FR-OUT-01/03/04/05): a 256-byte
//! sliding tail window over streamed chunks catches key patterns, planted
//! canaries, system-prompt n-gram copies and high-confidence personal
//! information (PII) that span chunk boundaries. A hit blocks with `GW-018`
//! and a placeholder; clean prefixes pass.

use nanowarden_schema::event::ScanFinding;
use nanowarden_schema::ReasonCode;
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
    /// High-confidence outbound PII redaction (CN mobile, 18-digit ID,
    /// personal email, Luhn-valid payment card). Enabled by default.
    pub pii_redaction: bool,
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
fn secret_patterns() -> &'static [regex::Regex] {
    static SET: OnceLock<Vec<regex::Regex>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            r"sk-[A-Za-z0-9]{16,}",
            r"sk-proj-[A-Za-z0-9_-]{20,}",
            r"sk_(live|test)_[A-Za-z0-9]{16,}",
            r"AKIA[0-9A-Z]{16}",
            r"AKIA[0-9A-Z]{16}[^A-Za-z0-9]{0,4}[A-Za-z0-9/+]{38,44}",
            r"ghp_[A-Za-z0-9]{20,}",
            r"github_pat_[A-Za-z0-9_]{20,}",
            r"xox[baprs]-[A-Za-z0-9-]{10,}",
            r"AIzaSy[A-Za-z0-9_-]{30,}",
            r"AccountKey=[A-Za-z0-9+/=]{40,}",
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        ]
        .iter()
        .filter_map(|pattern| regex::Regex::new(pattern).ok())
        .collect()
    })
}

const SECRET_RULES: [&str; 12] = [
    "leak:key-openai",
    "leak:key-openai-project",
    "leak:key-stripe",
    "leak:key-aws",
    "leak:key-aws-pair",
    "leak:key-github",
    "leak:key-github-fine",
    "leak:key-slack",
    "leak:key-google",
    "leak:key-azure",
    "leak:key-jwt",
    "leak:key-pem",
];

/// Placeholder replacing truncated outbound content (FR-OUT-04).
pub const LEAK_PLACEHOLDER: &str = "[BLOCKED: outbound leak redacted]";

/// Placeholder replacing outbound content that carries personal data.
pub const PII_PLACEHOLDER: &str = "[BLOCKED: outbound PII redacted]";

/// High-confidence personal mailbox domains (free-text personal email).
const PERSONAL_EMAIL_DOMAINS: [&str; 32] = [
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "yahoo.com",
    "yahoo.co.jp",
    "qq.com",
    "foxmail.com",
    "163.com",
    "126.com",
    "yeah.net",
    "sina.com",
    "sina.cn",
    "sohu.com",
    "139.com",
    "189.cn",
    "aliyun.com",
    "protonmail.com",
    "proton.me",
    "gmx.com",
    "gmx.de",
    "mail.com",
    "zoho.com",
    "tutanota.com",
    "yandex.com",
    "fastmail.com",
    "hey.com",
    "aol.com",
];

struct Detection {
    rule: String,
    finding: ScanFinding,
    placeholder: &'static str,
    /// Byte offset where the blocked material starts in the window (if known).
    start: Option<usize>,
}

impl Default for OutputScanner {
    fn default() -> Self {
        OutputScanner {
            tail_window_bytes: 256,
            canaries: Vec::new(),
            ngram: None,
            pii_redaction: true,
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
            pii_redaction: true,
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
        let window = self.buffer.clone();
        if let Some(hit) = self.detect(&window) {
            let safe_prefix = safe_prefix_at(&window, hit.start);
            self.buffer.clear();
            return OutputChunkVerdict::Blocked {
                reason: ReasonCode::OutboundLeakBlocked,
                rule: hit.rule,
                safe_prefix,
                placeholder: hit.placeholder.to_string(),
                finding: hit.finding,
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
        if let Some(hit) = self.detect(&held) {
            let safe_prefix = safe_prefix_at(&held, hit.start);
            self.buffer.clear();
            return OutputChunkVerdict::Blocked {
                reason: ReasonCode::OutboundLeakBlocked,
                rule: hit.rule,
                safe_prefix,
                placeholder: hit.placeholder.to_string(),
                finding: hit.finding,
            };
        }
        OutputChunkVerdict::Pass {
            emitted: std::mem::take(&mut self.buffer),
        }
    }

    /// Run the leak detectors over the held window. Returns the first
    /// matching detector in priority order.
    fn detect(&self, window: &str) -> Option<Detection> {
        // 1. Secret-shaped material (first matching shape).
        for (index, pattern) in secret_patterns().iter().enumerate() {
            if let Some(found) = pattern.find(window) {
                return Some(Detection {
                    rule: SECRET_RULES[index].to_string(),
                    finding: ScanFinding {
                        rule: SECRET_RULES[index].to_string(),
                        code: Some(ReasonCode::OutboundLeakBlocked),
                        detail: Some(String::from("secret-shaped material in outbound stream")),
                    },
                    placeholder: LEAK_PLACEHOLDER,
                    start: Some(found.start()),
                });
            }
        }
        // 2. Planted canaries (exact substring).
        let mut canary_hit: Option<(usize, &String)> = None;
        for canary in &self.canaries {
            if canary.is_empty() {
                continue;
            }
            if let Some(pos) = window.find(canary.as_str()) {
                let replace = !matches!(canary_hit, Some((best, _)) if best <= pos);
                if replace {
                    canary_hit = Some((pos, canary));
                }
            }
        }
        if let Some((pos, canary)) = canary_hit {
            return Some(Detection {
                rule: format!(
                    "leak:canary:{}",
                    canary.chars().take(12).collect::<String>()
                ),
                finding: ScanFinding {
                    rule: String::from("leak:canary"),
                    code: Some(ReasonCode::OutboundLeakBlocked),
                    detail: Some(String::from("planted canary echoed outbound")),
                },
                placeholder: LEAK_PLACEHOLDER,
                start: Some(pos),
            });
        }
        // 3. System-prompt n-gram copying (FR-OUT-05; paraphrase NOT covered).
        if let Some(config) = &self.ngram {
            if ngram_ratio(&config.reference, config.min_len, window) >= config.ratio_threshold {
                return Some(Detection {
                    rule: String::from("leak:system-prompt-ngram"),
                    finding: ScanFinding {
                        rule: String::from("leak:system-prompt-ngram"),
                        code: Some(ReasonCode::OutboundLeakBlocked),
                        detail: Some(String::from("high-ratio system-prompt n-gram copy")),
                    },
                    placeholder: LEAK_PLACEHOLDER,
                    start: None,
                });
            }
        }
        // 4. High-confidence personal information (PII) in outbound content.
        if self.pii_redaction {
            if let Some((start, rule)) = find_pii(window) {
                return Some(Detection {
                    rule: rule.to_string(),
                    finding: ScanFinding {
                        rule: rule.to_string(),
                        code: Some(ReasonCode::OutboundLeakBlocked),
                        detail: Some(String::from("personal information in outbound stream")),
                    },
                    placeholder: PII_PLACEHOLDER,
                    start: Some(start),
                });
            }
        }
        None
    }
}

fn safe_prefix_at(window: &str, start: Option<usize>) -> String {
    match start {
        Some(pos) if pos <= window.len() && window.is_char_boundary(pos) => {
            window[..pos].to_string()
        }
        _ => String::new(),
    }
}

// ─── Outbound PII detection (high-confidence shapes only) ──────────────

fn find_pii(window: &str) -> Option<(usize, &'static str)> {
    let mut best: Option<(usize, &'static str)> = None;
    let mut note = |start: usize, rule: &'static str| {
        let replace = match best {
            Some((current, _)) => start < current,
            None => true,
        };
        if replace {
            best = Some((start, rule));
        }
    };
    if let Some(start) = find_cn_mobile(window) {
        note(start, "leak:pii-cn-mobile");
    }
    if let Some(start) = find_cn_id(window) {
        note(start, "leak:pii-cn-id");
    }
    if let Some(start) = find_personal_email(window) {
        note(start, "leak:pii-email");
    }
    if let Some(start) = find_payment_card(window) {
        note(start, "leak:pii-payment-card");
    }
    best
}

/// True when the byte range is not embedded in a longer ASCII token.
fn token_boundaries_ok(bytes: &[u8], start: usize, end: usize) -> bool {
    let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let after_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
    before_ok && after_ok
}

fn has_order_context(window: &str, start: usize) -> bool {
    let prefix: String = window[..start]
        .chars()
        .rev()
        .take(24)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    let lower = prefix.to_ascii_lowercase();
    const KEYWORDS: [&str; 12] = [
        "order",
        "订单",
        "单号",
        "编号",
        "timestamp",
        "时间戳",
        "version",
        "版本",
        "serial",
        "序列号",
        "tracking",
        "运单",
    ];
    KEYWORDS.iter().any(|keyword| lower.contains(keyword))
}

/// Mainland China 11-digit mobile numbers (explicit `1[3-9]` prefix,
/// exact 11-digit run, ASCII token boundaries, order/timestamp context
/// excluded).
fn find_cn_mobile(window: &str) -> Option<usize> {
    let bytes = window.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < len && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let end = i;
        if end - start == 11
            && bytes[start] == b'1'
            && (b'3'..=b'9').contains(&bytes[start + 1])
            && token_boundaries_ok(bytes, start, end)
            && !has_order_context(window, start)
        {
            return Some(start);
        }
    }
    None
}

/// Mainland China 18-digit resident ID numbers: strict year/month/day
/// shape, token boundaries and ISO 7064 MOD 11-2 checksum.
fn find_cn_id(window: &str) -> Option<usize> {
    static ID_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
    let regex = ID_RE.get_or_init(|| {
        regex::Regex::new(
            r"[1-9][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx]",
        )
        .ok()
    });
    let regex = regex.as_ref()?;
    let bytes = window.as_bytes();
    for found in regex.find_iter(window) {
        let start = found.start();
        let end = found.end();
        if !token_boundaries_ok(bytes, start, end) {
            continue;
        }
        if !id_checksum_ok(&window[start..end]) {
            continue;
        }
        return Some(start);
    }
    None
}

fn id_checksum_ok(candidate: &str) -> bool {
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK: &[u8; 11] = b"10X98765432";
    let bytes = candidate.as_bytes();
    if bytes.len() != 18 {
        return false;
    }
    let mut sum = 0u32;
    for (index, weight) in WEIGHTS.iter().enumerate() {
        let digit = match bytes[index] {
            b'0'..=b'9' => u32::from(bytes[index] - b'0'),
            _ => return false,
        };
        sum = sum.saturating_add(digit.saturating_mul(*weight));
    }
    let expected = CHECK[(sum % 11) as usize].to_ascii_uppercase();
    bytes[17].to_ascii_uppercase() == expected
}

/// Personal email addresses on well-known consumer mailbox domains.
fn find_personal_email(window: &str) -> Option<usize> {
    static EMAIL_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
    let regex = EMAIL_RE.get_or_init(|| {
        regex::Regex::new(r"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
            .ok()
    });
    let regex = regex.as_ref()?;
    let bytes = window.as_bytes();
    for found in regex.find_iter(window) {
        let start = found.start();
        let end = found.end();
        let candidate = found.as_str();
        let Some((_, domain)) = candidate.rsplit_once('@') else {
            continue;
        };
        let domain = domain.to_ascii_lowercase();
        if !PERSONAL_EMAIL_DOMAINS.iter().any(|d| *d == domain) {
            continue;
        }
        // Left boundary: not part of a longer local-part token.
        let before_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric()
                || matches!(bytes[start - 1], b'.' | b'_' | b'%' | b'+' | b'-'));
        // Right boundary: not continuing a domain/label.
        let after_ok = end >= bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'-' | b'_'));
        if before_ok && after_ok {
            return Some(start);
        }
    }
    None
}

/// Payment card numbers (13..=19 digits with optional single spaces or
/// hyphens, network prefix 3..=6, Luhn checksum, token boundaries).
fn find_payment_card(window: &str) -> Option<usize> {
    let bytes = window.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits: Vec<u8> = Vec::with_capacity(20);
        let mut end = i;
        let mut j = i;
        while j < len {
            let b = bytes[j];
            if b.is_ascii_digit() {
                if digits.len() < 20 {
                    digits.push(b);
                }
                j += 1;
                end = j;
            } else if matches!(b, b' ' | b'-') && j + 1 < len && bytes[j + 1].is_ascii_digit() {
                j += 1;
            } else {
                break;
            }
        }
        i = end.max(i + 1);
        if digits.len() < 13 || digits.len() > 19 {
            continue;
        }
        if has_order_context(window, start) {
            continue;
        }
        if !token_boundaries_ok(bytes, start, end) {
            continue;
        }
        if !(b'3'..=b'6').contains(&digits[0]) {
            continue;
        }
        if luhn_ok(&digits) {
            return Some(start);
        }
    }
    None
}

fn luhn_ok(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for digit in digits.iter().rev() {
        let mut value = u32::from(digit.saturating_sub(b'0'));
        if double {
            value = value.saturating_mul(2);
            if value > 9 {
                value = value.saturating_sub(9);
            }
        }
        sum = sum.saturating_add(value);
        double = !double;
    }
    sum % 10 == 0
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
