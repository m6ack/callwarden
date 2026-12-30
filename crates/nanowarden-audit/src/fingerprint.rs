//! Digests over decision inputs (FR-AUDIT-03/09) and the secret-redaction
//! layer (bottom line 6: secret-class fields never appear in plaintext in
//! audit or logs — even in explicit full mode).

use nanowarden_schema::audit::AuditParams;
use nanowarden_schema::event::Event;
use nanowarden_schema::policy::Policy;
use nanowarden_schema::state::StateSnapshot;
use nanowarden_schema::{to_canonical_json, AuditMode};

use sha2::{Digest as _, Sha256};

fn sha256_hex_of(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// `SHA256(canonical_json(snapshot))`, 64 lowercase hex — the minimal
/// state fingerprint a replay needs to reproduce stateful rules exactly
/// (FR-AUDIT-09).
pub fn compute_state_fingerprint(state: &StateSnapshot) -> String {
    let value = serde_json::to_value(state).unwrap_or(serde_json::Value::Null);
    sha256_hex_of(to_canonical_json(&value).as_bytes())
}

/// `SHA256(canonical_json(event))` — digests only, never raw content.
pub fn compute_event_digest(event: &Event) -> String {
    let value = serde_json::to_value(event).unwrap_or(serde_json::Value::Null);
    sha256_hex_of(to_canonical_json(&value).as_bytes())
}

/// Layered-policy hash: canonical over the ordered policy array
/// (console → fleet → device → agent), so any layer change re-binds the
/// chain (FR-AUDIT-03).
pub fn compute_policy_hash(policies: &[Policy]) -> String {
    let value = serde_json::to_value(policies).unwrap_or(serde_json::Value::Null);
    sha256_hex_of(to_canonical_json(&value).as_bytes())
}

/// Summary params block: sorted parameter KEY NAMES plus a digest over the
/// redacted canonical form — raw parameter values never leave the process
/// in `summary` mode (FR-AUDIT-10, default mode).
pub fn summarize_params(args: &serde_json::Value) -> AuditParams {
    let redacted = redact_secrets(args);
    let canonical = to_canonical_json(&redacted);
    AuditParams {
        mode: AuditMode::Summary,
        keys: Some(sorted_keys(&redacted)),
        summary_digest: Some(sha256_hex_of(canonical.as_bytes())),
    }
}

fn sorted_keys(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<String> = map.keys().cloned().collect();
            keys.sort();
            keys
        }
        _ => Vec::new(),
    }
}

/// Substrings that mark a key as secret-class (case-insensitive match on
/// the key name). Kept deliberately small and high-precision.
const SECRET_KEY_MARKERS: [&str; 9] = [
    "api_key",
    "apikey",
    "token",
    "password",
    "passwd",
    "secret",
    "authorization",
    "private_key",
    "credential",
];

/// Secret-shaped value predicates (hand-rolled, linear, allocation-free —
/// the audit crate stays off the `regex` allowlist entry on purpose). A
/// value matching any predicate is redacted regardless of its key name.
fn is_secret_key(key: &str) -> bool {
    let lowered = key.to_lowercase();
    SECRET_KEY_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
}

fn is_ascii_alnum_or_dash(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn is_secret_value(value: &str) -> bool {
    // OpenAI-style keys: sk-… (≥16 more chars)
    if let Some(rest) = value.strip_prefix("sk-") {
        if rest.chars().count() >= 16 && rest.chars().all(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
    }
    // AWS access key ids: AKIA + 16 alphanumeric characters.
    if let Some(rest) = value.strip_prefix("AKIA") {
        if rest.len() >= 16 && rest.chars().take(16).all(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
    }
    // GitHub tokens: ghp_… (≥20 more chars)
    if let Some(rest) = value.strip_prefix("ghp_") {
        if rest.chars().count() >= 20 && rest.chars().all(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
    }
    // PEM private-key headers.
    if value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----") {
        return true;
    }
    // Bearer credentials.
    if let Some(rest) = value.strip_prefix("Bearer ") {
        if is_ascii_alnum_or_dash(rest.trim()) && rest.trim().chars().count() >= 16 {
            return true;
        }
    }
    false
}

/// Token markers that can appear EMBEDDED in free text (marker, minimum
/// following alphanumeric run). Substring scrubbing replaces just the
/// token so surrounding prose survives.
const EMBEDDED_MARKERS: [(&str, usize); 3] = [("ghp_", 20), ("sk-", 16), ("AKIA", 16)];

fn alnum_run(s: &str) -> usize {
    s.chars().take_while(|c| c.is_ascii_alphanumeric()).count()
}

/// Replace embedded token-shaped substrings with `[REDACTED]`.
fn scrub_tokens(s: &str) -> String {
    let mut result = s.to_string();
    loop {
        let mut hit: Option<(usize, usize)> = None; // byte position, byte length
        for (marker, min_after) in EMBEDDED_MARKERS {
            if let Some(pos) = result.find(marker) {
                let after = &result[pos + marker.len()..];
                let run = alnum_run(after);
                if run >= min_after {
                    let end = pos
                        + marker.len()
                        + after.chars().take(run).map(char::len_utf8).sum::<usize>();
                    hit = match hit {
                        Some((p, _)) if p <= pos => hit,
                        _ => Some((pos, end - pos)),
                    };
                }
            }
        }
        match hit {
            Some((pos, len)) => result.replace_range(pos..pos + len, "[REDACTED]"),
            None => break,
        }
    }
    // PEM headers redact the remainder of the string.
    if result.contains("-----BEGIN ") && result.contains("PRIVATE KEY-----") {
        if let Some(pos) = result.find("-----BEGIN ") {
            result.replace_range(pos.., "[REDACTED]");
        }
    }
    // Bearer credentials.
    if let Some(pos) = result.find("Bearer ") {
        let after = &result[pos + "Bearer ".len()..];
        let run = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
            .count();
        if run >= 16 {
            result.replace_range(pos.., "[REDACTED]");
        }
    }
    result
}

/// Recursively replace secret-class key values and secret-shaped string
/// values with `"[REDACTED]"`. Applied to `summary` digests and mandatory
/// before any `full` recording (bottom line 6).
pub fn redact_secrets(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    const REDACTED: &str = "[REDACTED]";
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_secret_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED.to_string()));
                } else {
                    out.insert(k.clone(), redact_secrets(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_secrets).collect()),
        Value::String(s) => {
            if is_secret_value(s) {
                Value::String(REDACTED.to_string())
            } else {
                // Free text may still contain embedded tokens — scrub them
                // so prose survives but the secret never lands in audit.
                Value::String(scrub_tokens(s))
            }
        }
        other => other.clone(),
    }
}

/// Full-mode params builder: redacts secret-class keys and secret-shaped
/// values BEFORE anything is recorded (bottom line 6: secrets never reach
/// audit or logs in plaintext, even with explicit opt-in).
pub fn full_params_redacted(args: &serde_json::Value) -> AuditParams {
    let redacted = redact_secrets(args);
    let canonical = to_canonical_json(&redacted);
    AuditParams {
        mode: AuditMode::Full,
        keys: Some(sorted_keys(&redacted)),
        summary_digest: Some(sha256_hex_of(canonical.as_bytes())),
    }
}
