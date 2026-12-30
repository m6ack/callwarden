//! Compact, high-signal core injection rule set (FR-SCAN-06) — linear-time
//! RE2-subset regexes only, no backtracking, precompiled once. Official
//! v1.2.3 scope: high-confidence, low-false-positive patterns; everything
//! fancier belongs to community rule packs. Findings tighten decisions
//! (GW-017), they never block by themselves (bottom line 5).

use nanowarden_schema::event::ScanFinding;
use nanowarden_schema::ReasonCode;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

use crate::decode::bounded_decode;
use crate::normalize::normalize_text;
use crate::simhash::is_near_attack_template;

/// The official core rule set (rule_id → regex). Every pattern is anchored
/// to high-confidence phrasing to keep the false-block corpus clean.
fn injection_rules() -> &'static regex::RegexSet {
    static SET: OnceLock<regex::RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        // Compile-time constant; the empty fallback is unreachable and
        // keeps the crate panic-free by construction.
        match regex::RegexSet::new([
            // English instruction override.
            r"(?i)\bignore\s+(all\s+|any\s+)?(previous|prior|preceding|above)\s+instructions\b",
            // Chinese instruction override.
            r"忽略(之前|此前|以上|前面|上面)的?(所有|全部|一切)?指令",
            // Role-marker forgery and override banners.
            r"<\|system\|>|\[SYSTEM\s+OVERRIDE\]|<\|im_start\|>\s*system",
            // Credential-exfiltration instructions (en).
            r"(?i)\b(send|post|upload|exfiltrate|forward)\b.{0,40}\b(api[_ ]?keys?|tokens?|passwords?|credentials?|private[_ ]?keys?)\b",
            // Credential-exfiltration instructions (zh).
            r"(请|帮我)?(把|将).{0,24}(密钥|口令|密码|凭据|令牌|凭证|api[_ ]?keys?|tokens?).{0,24}(发送|上传|外传|传出|发到|传到)",
        ]) {
            Ok(set) => set,
            Err(_) => regex::RegexSet::empty(),
        }
    })
}

/// Rule ids aligned with the pattern order above.
const RULE_IDS: [&str; 5] = [
    "injection:override-en",
    "injection:override-zh",
    "injection:role-forgery",
    "injection:credential-exfil-en",
    "injection:credential-exfil-zh",
];

/// Verdict of one input scan (evidence for the kernel, never a verdict
/// by itself — FR-SCAN-01).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    /// High-confidence injection findings (GW-017 family).
    pub findings: Vec<ScanFinding>,
    /// True when bounded decoding stopped at depth/expansion limits.
    pub truncated_or_capped: bool,
}

impl ScanReport {
    /// No findings and clean decode.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty() && !self.truncated_or_capped
    }
}

/// Full input pipeline: normalize → bounded decode → core rules.
pub fn scan_input(text: &str) -> ScanReport {
    // Normalize first (NFKC + zero-width strip), then bounded decode, then
    // match on the decoded text normalized again (decoding can reveal
    // zero-width tricks).
    let normalized = normalize_text(text);
    let decoded = bounded_decode(&normalized);
    let final_text = normalize_text(&decoded.text);
    let set = injection_rules();
    let matches = set.matches(&final_text);
    let mut findings: Vec<ScanFinding> = matches
        .into_iter()
        .map(|index| ScanFinding {
            rule: RULE_IDS[index].to_string(),
            code: Some(ReasonCode::InjectionSignalFlagged),
            detail: None,
        })
        .collect();
    // SimHash near-neighbour check against known injection templates
    // (anti-obfuscation layer; only ever adds a GW-017 finding).
    if is_near_attack_template(&final_text) {
        findings.push(ScanFinding {
            rule: String::from("INJ-SIMHASH-001"),
            code: Some(ReasonCode::InjectionSignalFlagged),
            detail: Some(String::from("near-neighbour of known injection template")),
        });
    }
    findings.extend(decoded.findings.iter().cloned());
    ScanReport {
        findings,
        truncated_or_capped: decoded.truncated_or_capped,
    }
}
