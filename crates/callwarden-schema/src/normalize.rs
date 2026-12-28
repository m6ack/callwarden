//! Kernel-pure lexical and encoding normalization (ARCHITECTURE.md §3.1
//! stage 2): NUL stripping, Unicode NFC and path-traversal folding.
//! Filesystem `realpath` resolution belongs to the **host** and enters
//! `Event::ToolCall` as immutable `resolved_paths` facts — this module
//! never touches the filesystem (FR-GATE-13).

use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

/// Strip NUL bytes and apply Unicode NFC. Every inbound string passes
/// through this before any matching (GV-ENTRY-007 / GV-ENTRY-010).
pub fn normalize_string(s: &str) -> String {
    let stripped: String = s.chars().filter(|&c| c != '\0').collect();
    stripped.nfc().collect()
}

/// Fold `.` and `..` segments lexically and collapse repeated separators.
/// Leading `..` segments that would escape a *relative* path are kept
/// (they carry information); on an absolute path they clamp to the root.
pub fn normalize_path(path: &str) -> String {
    let normalized = normalize_string(path);
    let absolute = normalized.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for segment in normalized.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if let Some(top) = stack.last() {
                    if *top != ".." {
                        stack.pop();
                        continue;
                    }
                }
                if absolute {
                    // `/a/../..` clamps at the root.
                    continue;
                }
                stack.push("..");
            }
            other => stack.push(other),
        }
    }
    let joined = stack.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

/// Recursively normalize a JSON value: object keys and every string value
/// (including strings inside arrays) pass through [`normalize_string`];
/// path-shaped fields additionally pass through [`normalize_path`].
pub fn normalize_value(val: &Value) -> Value {
    match val {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => Value::Number(n.clone()),
        Value::String(s) => Value::String(normalize_string(s)),
        Value::Array(items) => Value::Array(items.iter().map(normalize_value).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let key = normalize_string(k);
                let value = if is_path_field(&key) {
                    normalize_value_deep_path(v)
                } else {
                    normalize_value(v)
                };
                out.insert(key, value);
            }
            Value::Object(out)
        }
    }
}

/// Normalize a value as path-shaped (strings through the path folder,
/// arrays/objects recursed with the same shape).
fn normalize_value_deep_path(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(normalize_path(s)),
        Value::Array(items) => Value::Array(items.iter().map(normalize_value_deep_path).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, item) in map {
                out.insert(normalize_string(k), normalize_value_deep_path(item));
            }
            Value::Object(out)
        }
        other => normalize_value(other),
    }
}

/// Field names whose string values are treated as paths by the kernel's
/// pure lexical folding (host `realpath` facts ride alongside as
/// `resolved_paths`; the kernel still folds the lexical form).
fn is_path_field(key: &str) -> bool {
    matches!(
        key,
        "path" | "file" | "dir" | "directory" | "resolved" | "target"
    )
}
