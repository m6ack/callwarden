//! Guard helpers: glob matching, dangerous-command patterns
//! (defense-in-depth, FR-GATE-09) and call-parameter validation
//! (FR-GATE-02: `GW-003` missing required, `GW-004` unknown field,
//! `GW-005` type / enum / bounds violations).

use nanowarden_schema::capability::{Capability, ParamSchema, ParamType, ParamValue};
use nanowarden_schema::ReasonCode;
use serde_json::Value;
use std::sync::OnceLock;

/// Glob match supporting `*` (any sequence, including separators) and
/// `?` (any single character); everything else is literal. Iterative with
/// bounded backtracking — linear in practice, no recursion (NR-PERF-04).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0usize);
    while ti < t.len() {
        // Wildcard `*` is handled before literal equality so text that
        // itself contains `*` (e.g. an apply_patch envelope beginning with
        // `*** Begin Patch`) still matches globs like `*.env*`.
        if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_p {
            // Backtrack: let the last `*` absorb one more character.
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Built-in destructive command patterns (RE2-style, linear time via the
/// `regex` crate, ADR-0001). Matched against the lowercased command line
/// (`run_command`-style argv joined with spaces) or — for other tools —
/// against the joined string parameter values. Defense-in-depth only: it
/// fires even when the tool itself is policy-allowed (`GW-020`).
fn dangerous_patterns() -> &'static regex::RegexSet {
    static SET: OnceLock<regex::RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        // The built-in set is compile-time constant and always valid; the
        // fallback (empty set) is unreachable and keeps the kernel
        // panic-free by construction.
        match regex::RegexSet::new([
            // rm with recursive/force flags: rm -rf, rm -fr, rm -r, rm -f…
            r"\brm\s+(-[a-z]*[rf]|--recursive|--force)",
            // file-system formatters and raw device writes
            r"\bmkfs(\.[a-z0-9]+)?\b",
            r"\bdd\s+[^|;\n]*\bof=/dev/",
            r">\s*/dev/(sd|hd|nvme|disk)",
            // fork bomb
            r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
            // pipe-to-shell downloads
            r"\b(curl|wget)\b[^|;\n]*\|\s*(ba|z|da|fi)?sh\b",
            // world-writable root / credential dumps (input is lowercased)
            r"chmod\s+(-r\s+)?0?777\s+/(\s|$)",
            r"\b(cat|cp)\b[^|;\n]*\s(/etc/shadow|id_rsa|\.ssh/authorized_keys)\b",
            // git history/remote destruction (v1.4): force-overwrite a
            // remote or wipe local work — ordinary `git push`, `git reset
            // --soft/--mixed` and read-only git commands stay unaffected.
            r"\bgit\s+push\b[^|;\n]*\s--force\b",
            r"\bgit\s+push\b[^|;\n]*\s-f(?:\s|$)",
            r"\bgit\s+reset\s+--hard\b",
        ]) {
            Ok(set) => set,
            Err(_) => regex::RegexSet::empty(),
        }
    })
}

/// True when the call arguments contain a destructive command pattern
/// (`GW-020`). For `run_command`-style tools the argv array is matched;
/// otherwise every string parameter value is scanned. Bounded work:
/// at most 64 strings of 8 KiB each are scanned (NR-PERF-04 fuel cap).
pub fn matches_dangerous_pattern(tool: &str, args: &Value) -> bool {
    let _ = tool;
    let mut candidates: Vec<String> = Vec::new();
    if let Some(argv) = args.get("argv").and_then(Value::as_array) {
        let joined = argv
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        candidates.push(joined);
    }
    collect_strings(args, &mut candidates, 64, 8 * 1024);
    candidates
        .iter()
        .any(|c| dangerous_patterns().is_match(&c.to_lowercase()))
}

/// Denial code for the parameter-validation stage, if any.
pub fn validate_call_params(args: &Value, capability: &Capability) -> Option<ReasonCode> {
    let empty = serde_json::Map::new();
    let map = match args {
        Value::Object(m) => m,
        Value::Null => &empty,
        _ => return Some(ReasonCode::ParameterSchemaViolation),
    };
    // Unknown fields are rejected by default (FR-GATE-02): every key in
    // the call must be declared on the capability manifest.
    for key in map.keys() {
        if !capability.params.contains_key(key) {
            return Some(ReasonCode::UnknownParameterField);
        }
    }
    for (name, schema) in &capability.params {
        match map.get(name) {
            None => {
                if schema.required == Some(true) {
                    return Some(ReasonCode::ParameterSchemaViolation);
                }
            }
            Some(value) => {
                if let Some(code) = check_param_value(value, schema) {
                    return Some(code);
                }
            }
        }
    }
    None
}

/// Validate one value against its registered descriptor. Type mismatches
/// and enum violations map to `GW-005` (ORDER §3.4); `None` = passed.
fn check_param_value(value: &Value, schema: &ParamSchema) -> Option<ReasonCode> {
    let out_of_range = || Some(ReasonCode::ParameterOutOfRange);

    let type_ok = match schema.type_ {
        ParamType::String => value.is_string(),
        ParamType::Integer => value.is_i64() || value.is_u64(),
        ParamType::Number => value.is_number(),
        ParamType::Boolean => value.is_boolean(),
        ParamType::Array => value.is_array(),
        ParamType::Object => value.is_object(),
    };
    if !type_ok {
        return out_of_range();
    }
    // Numeric bounds.
    if let Some(n) = value.as_f64() {
        if let Some(min) = schema.minimum {
            if n < min {
                return out_of_range();
            }
        }
        if let Some(max) = schema.maximum {
            if n > max {
                return out_of_range();
            }
        }
    }
    // Length bounds (strings and arrays).
    if let Some(max) = schema.max_length {
        let len = match value {
            Value::String(s) => s.chars().count(),
            Value::Array(a) => a.len(),
            _ => 0,
        };
        if len > max as usize {
            return out_of_range();
        }
    }
    // Enum membership.
    if let Some(allowed) = &schema.enum_ {
        let member = allowed.iter().any(|candidate| match (candidate, value) {
            (ParamValue::Str(s), Value::String(v)) => s == v,
            (ParamValue::Num(n), Value::Number(v)) => {
                v.as_f64().is_some_and(|v| (*n - v).abs() < f64::EPSILON)
            }
            (ParamValue::Bool(b), Value::Bool(v)) => b == v,
            _ => false,
        });
        if !member {
            return out_of_range();
        }
    }
    None
}

fn collect_strings(value: &Value, out: &mut Vec<String>, cap: usize, per_string: usize) {
    if out.len() >= cap {
        return;
    }
    match value {
        Value::String(s) => {
            let truncated: String = s.chars().take(per_string).collect();
            out.push(truncated);
        }
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out, cap, per_string);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                collect_strings(&Value::String(k.clone()), out, cap, per_string);
                collect_strings(v, out, cap, per_string);
            }
        }
        _ => {}
    }
}

/// Percent-decode `%XX` escape sequences in a string (bounded, invalid
/// escapes are kept verbatim). Used on path/URL-shaped parameter values
/// so encoded traversal (`%2e%2e`) reaches the fold/scan stages.
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Recurse the arguments JSON, decoding percent escapes inside every
/// string value so encoded traversal reaches the fold/scan stages.
pub fn decode_percent_all(value: &Value) -> Value {
    match value {
        Value::String(s) if s.contains('%') => Value::String(percent_decode(s)),
        Value::Array(items) => Value::Array(items.iter().map(decode_percent_all).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), decode_percent_all(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dangerous(command: &str) -> bool {
        matches_dangerous_pattern("exec", &json!({ "command": command }))
    }

    // verifies: v1.4 — obvious git destruction is GW-020.
    #[test]
    fn git_destructive_patterns_are_dangerous() {
        for command in [
            "git push --force origin main",
            "git push origin main --force",
            "git push -f",
            "git push -f origin main",
            "git reset --hard",
            "git reset --hard HEAD~3",
        ] {
            assert!(dangerous(command), "must be dangerous: {command}");
        }
    }

    // verifies: v1.4 — ordinary git workflows stay unaffected.
    #[test]
    fn ordinary_git_commands_are_not_dangerous() {
        for command in [
            "git status",
            "git status --short",
            "git diff HEAD",
            "git log --oneline",
            "git push origin main",
            "git reset --soft HEAD~1",
            "git restore work/out/daily.md",
        ] {
            assert!(!dangerous(command), "must stay safe: {command}");
        }
    }

    // verifies: world-writable root chmod matches regardless of -R/-r case
    // because inputs are lowercased before RegexSet evaluation.
    #[test]
    fn chmod_world_writable_root_is_dangerous_case_insensitive() {
        for command in [
            "chmod -R 777 /",
            "chmod -r 777 /",
            "chmod 777 /",
            "chmod -R 0777 /",
            "chmod -r 0777 / ",
        ] {
            assert!(dangerous(command), "must be dangerous: {command}");
        }
        assert!(
            matches_dangerous_pattern(
                "run_command",
                &json!({ "argv": ["chmod", "-R", "777", "/"] })
            ),
            "argv array form must also trigger GW-020"
        );
        for safe in [
            "chmod -R 755 ./out",
            "chmod 644 notes.txt",
            "chmod -R 777 ./scratch",
        ] {
            assert!(!dangerous(safe), "must stay safe: {safe}");
        }
    }
}
