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

/// Compatibility fold for security matching (honeypots, resource globs):
/// NFKC folds visually equivalent confusables (fullwidth letters,
/// halfwidth forms, superscripts) and invisible zero-width joiners are
/// stripped, so `/x／．ｅｎｖ` and `.e\u{200b}nv` cannot smuggle a
/// honeypot path past a glob. Only ever tightens matching — an allow
/// decision that relied on an unfolded string keeps working because the
/// folded form matches strictly more honeypot shapes.
pub fn normalize_compat(s: &str) -> String {
    let stripped: String = s
        .chars()
        .filter(|&c| !matches!(c, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}'))
        .collect();
    stripped.nfkc().collect()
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
                let value = if is_url_field(&key) {
                    normalize_value_deep(v, ValueKind::Url)
                } else if is_path_field(&key) {
                    normalize_value_deep(v, ValueKind::Path)
                } else {
                    normalize_value(v)
                };
                out.insert(key, value);
            }
            Value::Object(out)
        }
    }
}

/// Shape applied to a string value during deep normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    Path,
    Url,
}

/// Normalize a value under the given shape (strings through the matching
/// folder, arrays/objects recursed with the same shape).
fn normalize_value_deep(v: &Value, kind: ValueKind) -> Value {
    match v {
        Value::String(s) => Value::String(match kind {
            ValueKind::Path => normalize_path(s),
            ValueKind::Url => normalize_url(s),
        }),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| normalize_value_deep(item, kind))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, item) in map {
                out.insert(normalize_string(k), normalize_value_deep(item, kind));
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

/// Field names whose string values are URLs: percent escapes are decoded,
/// then path segments are lexically folded while `scheme://host` is kept.
fn is_url_field(key: &str) -> bool {
    matches!(key, "url" | "href" | "origin")
}

/// Normalize a URL-shaped string: percent-decode `%XX`, fold `.`/`..`
/// segments in the path portion, keep the `scheme://host` prefix intact
/// (NR-COMP-02 resource matching consumes this normalized form).
pub fn normalize_url(url: &str) -> String {
    let decoded = percent_decode(url);
    let Some(scheme_pos) = decoded.find("://") else {
        return normalize_path(&decoded);
    };
    let authority_start = scheme_pos + 3;
    let rest = &decoded[authority_start..];
    let Some(slash_pos) = rest.find('/') else {
        return normalize_string(&decoded);
    };
    let (host, path) = rest.split_at(slash_pos);
    let folded = fold_absolute(path);
    format!("{}{}{}", &decoded[..authority_start], host, folded)
}

/// Lexical fold for a path that starts with `/` (root clamping).
fn fold_absolute(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    format!("/{}", stack.join("/"))
}

/// Percent-decode `%XX` escapes (invalid escapes kept verbatim).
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

/// Strict variant of [`normalize_value`] used at the kernel entry: like
/// [`normalize_value`], but a **key collision after NFC normalization**
/// (e.g. `e` + combining acute and `é` normalizing to the same key) is
/// rejected instead of silently last-wins — returning
/// [`crate::WardenError::StrictParse`] so the call is denied (`GW-003`).
pub fn normalize_value_strict(val: &Value) -> Result<Value, crate::WardenError> {
    match val {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(normalize_value_strict(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let key = normalize_string(k);
                let value = if is_url_field(&key) {
                    normalize_value_deep(v, ValueKind::Url)
                } else if is_path_field(&key) {
                    normalize_value_deep(v, ValueKind::Path)
                } else {
                    normalize_value_strict(v)?
                };
                if out.insert(key.clone(), value).is_some() {
                    return Err(crate::WardenError::StrictParse(format!(
                        "duplicate key `{key}` after Unicode NFC normalization"
                    )));
                }
            }
            Ok(Value::Object(out))
        }
        other => Ok(normalize_value(other)),
    }
}
