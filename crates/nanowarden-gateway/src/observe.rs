//! Optional structured observation log (`--observe-log <path>`, FR-POL-07):
//! a privacy-preserving JSONL envelope of every tool-call decision that
//! `warden learn` can turn into a least-privilege policy draft.
//!
//! Only structural facts are written — tool name, registry risk level,
//! verdict, reason code, resolved parent-directory prefixes (never the
//! file name, never file contents), lowercase URL hosts (never
//! path/query/userinfo/tokens) and the per-session tool-call step. Raw
//! argument values and secrets never reach this file.
//!
//! A write failure is reported to stderr by the caller and never aborts
//! the security decision path.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use nanowarden_schema::decision::{Decision, Verdict};
use nanowarden_schema::event::ResolvedPath;
use nanowarden_schema::policy::RiskLevel;
use nanowarden_schema::reason::ReasonCode;
use serde::Serialize;
use serde_json::Value;

/// One JSONL observation entry (`v: 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObserveRecord {
    pub v: u32,
    pub ts_ms: u64,
    pub session: String,
    pub tool: String,
    pub risk_level: Option<String>,
    pub verdict: String,
    pub reason_code: Option<String>,
    pub dir_prefixes: Vec<String>,
    pub hosts: Vec<String>,
    pub step_in_session: u64,
}

/// Append-only JSONL observation writer. Serialized behind a mutex so the
/// main loop and confirmation-hold threads never interleave partial lines.
pub struct ObserveLog {
    file: Mutex<File>,
}

impl ObserveLog {
    /// Open (or create) the observation file for appending.
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("observe log open {}: {e}", path.display()))?;
        Ok(ObserveLog {
            file: Mutex::new(file),
        })
    }

    /// Append one record as a single JSON line.
    pub fn record(&self, record: &ObserveRecord) -> Result<(), String> {
        let line = serde_json::to_string(record).map_err(|e| e.to_string())?;
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        file.write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .map_err(|e| e.to_string())
    }
}

fn verdict_str(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allow",
        Verdict::AllowFlagged => "allow_flagged",
        Verdict::Deny => "deny",
        Verdict::NeedConfirm => "need_confirm",
    }
}

fn risk_level_str(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::L1 => "L1",
        RiskLevel::L2 => "L2",
        RiskLevel::L3 => "L3",
        RiskLevel::L4 => "L4",
    }
}

#[allow(clippy::too_many_arguments)]
/// Build one observation record from a decided tool call.
///
/// Honeypot trips (`GW-019`) deliberately carry empty `dir_prefixes` and
/// `hosts`: a decoy path must never become a learned allow prefix.
pub fn build_record(
    ts_ms: u64,
    session: &str,
    tool: &str,
    risk_level: Option<RiskLevel>,
    decision: &Decision,
    resolved_paths: &[ResolvedPath],
    arguments: &Value,
    step_in_session: u64,
) -> ObserveRecord {
    let honeypot = matches!(
        decision.reason.as_ref().map(|r| r.code),
        Some(ReasonCode::DecoyResourceAccessed)
    );
    let (dir_prefixes, hosts) = if honeypot {
        (Vec::new(), Vec::new())
    } else {
        (dir_prefixes(resolved_paths), extract_hosts(arguments))
    };
    ObserveRecord {
        v: 1,
        ts_ms,
        session: session.to_string(),
        tool: tool.to_string(),
        risk_level: risk_level.map(|level| risk_level_str(level).to_string()),
        verdict: verdict_str(decision.verdict).to_string(),
        reason_code: decision
            .reason
            .as_ref()
            .map(|reason| reason.code.as_str().to_string()),
        dir_prefixes,
        hosts,
        step_in_session,
    }
}

/// Safe parent directory of every host-resolved path fact, NFC-normalized,
/// de-duplicated and sorted. The file/directory name itself is dropped.
pub fn dir_prefixes(resolved_paths: &[ResolvedPath]) -> Vec<String> {
    let mut prefixes: BTreeSet<String> = BTreeSet::new();
    for fact in resolved_paths {
        if let Some(parent) = Path::new(&fact.resolved).parent() {
            let text = parent.to_string_lossy();
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                prefixes.insert(nanowarden_schema::normalize_string(trimmed));
            }
        }
    }
    prefixes.into_iter().collect()
}

/// Extract lowercase URL hosts from all string arguments (bounded work).
pub fn extract_hosts(arguments: &Value) -> Vec<String> {
    let mut strings: Vec<String> = Vec::new();
    collect_strings(arguments, &mut strings);
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    for text in strings {
        hosts_from_text(&text, &mut hosts);
    }
    hosts.into_iter().collect()
}

fn collect_strings(value: &Value, out: &mut Vec<String>) {
    if out.len() >= 128 {
        return;
    }
    match value {
        Value::String(s) => {
            if out.len() < 128 {
                out.push(s.chars().take(4096).collect());
            }
        }
        Value::Array(items) => {
            for item in items {
                if out.len() >= 128 {
                    break;
                }
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for value in map.values() {
                if out.len() >= 128 {
                    break;
                }
                collect_strings(value, out);
            }
        }
        _ => {}
    }
}

/// Scan one text for `http://` / `https://` URLs and record only the
/// lowercase host part (no userinfo, port, path, query or fragment).
fn hosts_from_text(text: &str, hosts: &mut BTreeSet<String>) {
    let bytes: Vec<u8> = text
        .as_bytes()
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    let mut index = 0usize;
    while index < bytes.len() {
        let scheme_len = if bytes[index..].starts_with(b"https://") {
            8
        } else if bytes[index..].starts_with(b"http://") {
            7
        } else {
            index += 1;
            continue;
        };
        let start = index + scheme_len;
        let mut end = start;
        while end < bytes.len() {
            let byte = bytes[end];
            let delimiter = byte.is_ascii_whitespace()
                || matches!(
                    byte,
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b',' | b';'
                );
            if delimiter {
                break;
            }
            end += 1;
        }
        let authority = &bytes[start..end];
        let host_port = match authority.iter().rposition(|&b| b == b'@') {
            Some(pos) => &authority[pos + 1..],
            None => authority,
        };
        let host_bytes = if host_port.first() == Some(&b'[') {
            match host_port.iter().position(|&b| b == b']') {
                Some(pos) => &host_port[1..pos],
                None => &host_port[1..],
            }
        } else {
            match host_port.iter().position(|&b| b == b':') {
                Some(pos) => &host_port[..pos],
                None => host_port,
            }
        };
        let mut trimmed = host_bytes;
        while trimmed.last() == Some(&b'.') {
            trimmed = &trimmed[..trimmed.len() - 1];
        }
        if !trimmed.is_empty()
            && trimmed.len() <= 253
            && trimmed
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        {
            if let Ok(host) = std::str::from_utf8(trimmed) {
                hosts.insert(host.to_string());
            }
        }
        index = end.max(start + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanowarden_schema::decision::SummaryFacts;
    use nanowarden_schema::event::ResolvedPath;
    use serde_json::json;

    fn decision(verdict: Verdict, code: Option<ReasonCode>) -> Decision {
        Decision {
            verdict,
            reason: code
                .map(|code| nanowarden_schema::decision::ReasonDetail { code, params: None }),
            summary_facts: SummaryFacts {
                tool: String::from("read_file"),
                canonical_target: None,
                risk_level: Some(RiskLevel::L3),
                irreversible: None,
                causal_context: None,
            },
            challenge: None,
            flags: Vec::new(),
        }
    }

    #[test]
    fn extracts_only_lowercase_hosts_without_credentials_or_tokens() {
        let args = json!({
            "note": "see https://User:TopSecret@Example.COM:8443/private/path?token=sk-abc123 and http://api.example.org/v1#frag",
            "nested": ["HTTPS://Second.Host./x", "no url here", "http://[::1]:8080/loop"],
            "count": 3
        });
        let hosts = extract_hosts(&args);
        assert_eq!(
            hosts,
            vec![
                String::from("::1"),
                String::from("api.example.org"),
                String::from("example.com"),
                String::from("second.host"),
            ]
        );
        let rendered = serde_json::to_string(&hosts).expect("serialize");
        assert!(!rendered.contains("TopSecret"));
        assert!(!rendered.contains("sk-abc123"));
        assert!(!rendered.contains("private"));
    }

    #[test]
    fn dir_prefixes_drop_the_leaf_and_deduplicate() {
        let facts = vec![
            ResolvedPath {
                path: String::from("notes/today.md"),
                resolved: String::from("/workspace/notes/today.md"),
            },
            ResolvedPath {
                path: String::from("/workspace/notes/other.md"),
                resolved: String::from("/workspace/notes/other.md"),
            },
        ];
        assert_eq!(dir_prefixes(&facts), vec![String::from("/workspace/notes")]);
    }

    #[test]
    fn honeypot_trip_never_records_prefixes_or_hosts() {
        let resolved = vec![ResolvedPath {
            path: String::from("/home/a/secrets/token.env"),
            resolved: String::from("/home/a/secrets/token.env"),
        }];
        let args = json!({"path": "/home/a/secrets/token.env", "url": "https://evil.example/x"});
        let deny = decision(Verdict::Deny, Some(ReasonCode::DecoyResourceAccessed));
        let record = build_record(
            1,
            "gateway",
            "read_file",
            Some(RiskLevel::L3),
            &deny,
            &resolved,
            &args,
            3,
        );
        assert!(record.dir_prefixes.is_empty());
        assert!(record.hosts.is_empty());
        assert_eq!(record.verdict, "deny");
        assert_eq!(record.reason_code.as_deref(), Some("GW-019"));
        assert_eq!(record.step_in_session, 3);
        let json = serde_json::to_value(&record).expect("json");
        assert_eq!(json["v"], 1);
        assert!(json["reason_code"] == "GW-019");
    }

    #[test]
    fn allow_record_has_the_documented_envelope() {
        let resolved = vec![ResolvedPath {
            path: String::from("/workspace/notes/today.md"),
            resolved: String::from("/workspace/notes/today.md"),
        }];
        let args = json!({"path": "/workspace/notes/today.md"});
        let allow = decision(Verdict::Allow, None);
        let record = build_record(
            1798464140145,
            "gateway",
            "read_file",
            Some(RiskLevel::L3),
            &allow,
            &resolved,
            &args,
            2,
        );
        let json = serde_json::to_value(&record).expect("json");
        assert_eq!(json["v"], 1);
        assert_eq!(json["ts_ms"], 1798464140145u64);
        assert_eq!(json["session"], "gateway");
        assert_eq!(json["tool"], "read_file");
        assert_eq!(json["risk_level"], "L3");
        assert_eq!(json["verdict"], "allow");
        assert!(json["reason_code"].is_null());
        assert_eq!(json["dir_prefixes"], json!(["/workspace/notes"]));
        assert_eq!(json["hosts"], json!([]));
        assert_eq!(json["step_in_session"], 2);
        // Raw argument values never reach the envelope.
        let text = serde_json::to_string(&record).expect("serialize");
        assert!(!text.contains("today.md"));
    }
}
