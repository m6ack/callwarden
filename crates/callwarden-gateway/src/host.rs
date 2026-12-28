//! Host-side responsibilities the core forbids itself: filesystem
//! `realpath` resolution (FR-GATE-13) feeding immutable `ResolvedPath`
//! facts into tool-call events.

use callwarden_schema::event::ResolvedPath;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// Field names whose string values are treated as filesystem targets
/// (mirrors the kernel's `is_path_field` list).
const PATH_FIELDS: [&str; 5] = ["path", "file", "dir", "directory", "target"];

/// Resolve every path-shaped argument into an immutable
/// `ResolvedPath { path, resolved }` fact.
///
/// Leaf nodes may not exist yet (e.g. `write_file("/tmp/new/new.txt")`):
/// walk up to the longest existing ancestor, canonicalize it, then append
/// the lexically folded remainder — never touching anything outside
/// resolution (no creation, no follow of new symlinks).
pub fn resolve_path_facts(args: &Value) -> Vec<ResolvedPath> {
    let mut out = Vec::new();
    if let Value::Object(map) = args {
        for (key, value) in map {
            if !PATH_FIELDS.contains(&key.as_str()) {
                continue;
            }
            collect_value(value, &mut out);
        }
    }
    out
}

fn collect_value(value: &Value, out: &mut Vec<ResolvedPath>) {
    match value {
        Value::String(s) => {
            if let Some(resolved) = resolve_one(s) {
                out.push(ResolvedPath {
                    path: s.clone(),
                    resolved,
                });
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_value(item, out);
            }
        }
        _ => {}
    }
}

/// Resolve one path string: expand a leading `~`, lexically fold `..`/`.`,
/// canonicalize the longest existing ancestor, rejoin the remainder.
pub fn resolve_one(raw: &str) -> Option<String> {
    let expanded = expand_tilde(raw);
    let folded = lexically_fold(&expanded);
    let path = Path::new(&folded);
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };

    // Longest existing ancestor.
    let mut ancestor = abs.clone();
    let mut suffix: Vec<String> = Vec::new();
    loop {
        if ancestor.exists() {
            break;
        }
        let last = ancestor.file_name()?.to_string_lossy().into_owned();
        suffix.push(last);
        let parent = match ancestor.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("/"),
        };
        if parent == ancestor {
            return None; // reached root without finding anything existing
        }
        ancestor = parent;
    }

    let real = std::fs::canonicalize(&ancestor).ok()?;
    let mut resolved = normalize_canonical_display(&real.to_string_lossy());
    // A filesystem root already ends with a separator: don't double it.
    let mut needs_separator = !resolved.ends_with(std::path::MAIN_SEPARATOR);
    for part in suffix.iter().rev() {
        if needs_separator {
            resolved.push(std::path::MAIN_SEPARATOR);
        }
        needs_separator = true;
        resolved.push_str(part);
    }
    Some(resolved)
}

/// Normalize the display form of a canonicalized path. On Windows
/// `std::fs::canonicalize` returns an extended-length `\\?\` verbatim
/// path; exposing those to policy globs makes ordinary `C:\...` calls
/// miss learned `match.resource` rules, so strip the marker here (the
/// `UNC` form maps back to `\\server\share`).
fn normalize_canonical_display(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    raw.to_string()
}

/// Expand a leading `~` (alone or followed by `/`) via $HOME / $USERPROFILE.
fn expand_tilde(raw: &str) -> String {
    if raw == "~" || raw.starts_with("~/") {
        if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
            return format!("{home}{}", &raw[1..]);
        }
    }
    raw.to_string()
}

/// Lexically fold `.`/`..`/repeated separators on a raw path string
/// (host-side mirror of the kernel's pure folding; keeps leading `..`).
fn lexically_fold(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if stack.last().is_some_and(|top| *top != "..") {
                    stack.pop();
                } else if !absolute {
                    stack.push("..");
                }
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

/// True when any candidate string in the arguments contains an explicit URL
/// pointing at the loopback confirmer (anti-SSRF self-approval guard,
/// DESIGN-CONFIRM-MCP §3). Hard-coded, not policy-configurable.
pub fn contains_confirmer_url(args: &Value, port: u16) -> bool {
    let needles = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
        format!("0.0.0.0:{port}"),
    ];
    let mut found = false;
    walk_strings(args, &mut |s| {
        let lowered = s.to_lowercase();
        if needles.iter().any(|n| lowered.contains(n)) {
            found = true;
        }
    });
    found
}

fn walk_strings(value: &Value, visit: &mut dyn FnMut(&str)) {
    match value {
        Value::String(s) => visit(s),
        Value::Array(items) => {
            for item in items {
                walk_strings(item, visit);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                walk_strings(v, visit);
            }
        }
        _ => {}
    }
}

/// Helper used by the proxy to merge resolved path facts back into the
/// canonical re-serialized payload under `resolved_paths` (harness-visible
/// provenance; the core consumes the matching `Event` field).
pub fn attach_resolved_paths(payload: &mut Map<String, Value>, facts: &[ResolvedPath]) {
    if facts.is_empty() {
        return;
    }
    let array: Vec<Value> = facts
        .iter()
        .map(|f| serde_json::json!({"path": f.path, "resolved": f.resolved}))
        .collect();
    payload.insert(String::from("resolved_paths"), Value::Array(array));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(unix)]
    #[test]
    fn missing_absolute_path_does_not_double_the_root_separator() {
        let resolved = resolve_one("/callwarden-nonexistent-9f3a/notes/today.md")
            .expect("path resolves via the root ancestor");
        assert!(resolved.starts_with('/'));
        assert!(!resolved.contains("//"), "double slash in {resolved}");
        assert!(resolved.ends_with("/callwarden-nonexistent-9f3a/notes/today.md"));
    }

    #[test]
    fn verbatim_windows_prefix_is_stripped_for_policy_globs() {
        assert_eq!(
            normalize_canonical_display(r"\\?\C:\Users\alice\notes"),
            r"C:\Users\alice\notes"
        );
        assert_eq!(
            normalize_canonical_display(r"\\?\UNC\server\share\x"),
            r"\\server\share\x"
        );
        assert_eq!(
            normalize_canonical_display("/Users/alice/notes"),
            "/Users/alice/notes"
        );
    }

    #[test]
    fn detects_all_loopback_aliases() {
        let port = 45678u16;
        for url in [
            format!("http://127.0.0.1:{port}/api/pending"),
            format!("http://localhost:{port}/confirm"),
            format!("http://[::1]:{port}/x"),
            format!("http://0.0.0.0:{port}"),
        ] {
            let args = json!({"nested": [{"url": url}]});
            assert!(contains_confirmer_url(&args, port), "missing alias: {url}");
        }
        assert!(!contains_confirmer_url(
            &json!({"url": "https://example.com"}),
            port
        ));
        assert!(!contains_confirmer_url(
            &json!({"url": format!("http://127.0.0.1:{}", port + 1)}),
            port
        ));
    }
}
