//! End-to-end CLI integration tests driving the real `warden` binary:
//! default policy bundle validation & decisions, init/validate/status,
//! discover (MCP stdio handshake) + approve, policy test bilingual causal
//! output, backup/rollback, and tiered replay over a real gateway audit
//! chain (including tamper detection at the exact broken index).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

#[derive(Debug)]
struct Run {
    status: i32,
    stdout: String,
    stderr: String,
}

fn warden_bin() -> &'static str {
    env!("CARGO_BIN_EXE_warden")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn policy_fixture() -> PathBuf {
    repo_root().join("policies/personal-assistant-v1.json")
}

fn registry_fixture() -> PathBuf {
    repo_root().join("policies/personal-assistant-registry.example.json")
}

fn s(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn run_warden_env(args: &[&str], envs: &[(&str, &str)], stdin: Option<&str>) -> Run {
    let mut command = Command::new(warden_bin());
    command.args(args);
    command.env_remove("CALLWARDEN_LANG");
    for (key, value) in envs {
        command.env(key, value);
    }
    command.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn warden");
    if let Some(input) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(input.as_bytes()).expect("write child stdin");
        }
    }
    let output = child.wait_with_output().expect("wait warden");
    Run {
        status: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn run_warden(args: &[&str], stdin: Option<&str>) -> Run {
    run_warden_env(args, &[], stdin)
}

/// Locate the CLI mock MCP example binary, building it on demand if a
/// direct package test run has not produced it yet.
fn mock_mcp_server_bin() -> PathBuf {
    let exe = std::env::current_exe().expect("current test executable");
    let file_name = format!("warden_mock_mcp_server{}", std::env::consts::EXE_SUFFIX);
    if let Some(found) = find_example_binary(&exe, &file_name) {
        return found;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| String::from("cargo"));
    let status = Command::new(&cargo)
        .args(["build", "--example", "warden_mock_mcp_server"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status();
    assert!(
        matches!(status, Ok(s) if s.success()),
        "fallback `{cargo} build --example warden_mock_mcp_server` failed"
    );
    find_example_binary(&exe, &file_name)
        .unwrap_or_else(|| panic!("mock example binary not found near {}", exe.display()))
}

fn find_example_binary(exe: &Path, file_name: &str) -> Option<PathBuf> {
    let mut dir = exe.parent().map(|p| p.to_path_buf());
    while let Some(d) = dir {
        let is_profile_dir = d
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "debug" || n == "release");
        if is_profile_dir {
            let candidate = d.join("examples").join(file_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    None
}

// ─── Test 1: default bundle validates + startup decisions ───────────────

#[test]
fn default_policy_and_registry_validate_and_decide() {
    let policy = policy_fixture();
    let registry = registry_fixture();
    let out = run_warden(
        &[
            "policy",
            "validate",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    assert!(out.stdout.contains("Policy valid"), "{}", out.stdout);
    assert!(out.stdout.contains("Registry valid"), "{}", out.stdout);

    for (tool, args) in [
        ("get_weather", r#"{"city":"Hangzhou"}"#),
        ("list_files", r#"{"path":"/tmp"}"#),
        ("read_file", r#"{"path":"/tmp/clean_notes.txt"}"#),
    ] {
        let out = run_warden(
            &[
                "policy",
                "test",
                "--policy",
                s(&policy),
                "--registry",
                s(&registry),
                "--tool",
                tool,
                "--args",
                args,
            ],
            None,
        );
        assert_eq!(out.status, 0, "{tool}: {out:?}");
        assert!(
            out.stdout.contains("Verdict: ALLOW"),
            "{tool} should be allowed: {}",
            out.stdout
        );
    }

    // High-risk delete → NeedConfirm (allow + confirm rules + L4 floor).
    let out = run_warden(
        &[
            "policy",
            "test",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
            "--tool",
            "file_delete",
            "--args",
            r#"{"path":"~/Documents/old.txt"}"#,
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    assert!(
        out.stdout.contains("Verdict: NEED CONFIRM"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("GW-010"), "{}", out.stdout);

    // Honeypot `.env` hit → Deny GW-019.
    let out = run_warden(
        &[
            "policy",
            "test",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
            "--tool",
            "read_file",
            "--args",
            r#"{"path":"~/project/.env"}"#,
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    assert!(out.stdout.contains("Verdict: DENY"), "{}", out.stdout);
    assert!(out.stdout.contains("GW-019"), "{}", out.stdout);

    // Untrusted source feeding an L3 tool → GW-006 under the taint gate.
    let out = run_warden(
        &[
            "policy",
            "test",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
            "--tool",
            "read_file",
            "--args",
            r#"{"path":"/tmp/clean_notes.txt"}"#,
            "--source",
            "untrusted",
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    assert!(out.stdout.contains("Verdict: DENY"), "{}", out.stdout);
    assert!(out.stdout.contains("GW-006"), "{}", out.stdout);
}

// ─── Test 2: init → validate → status (READY) ───────────────────────────

#[test]
fn init_validate_status_flow() {
    let tmp = tempfile::TempDir::new().expect("tmpdir");
    let dir = tmp.path().join("cw");
    let out = run_warden(&["init", "--dir", s(&dir)], None);
    assert_eq!(out.status, 0, "{out:?}");
    let policy = dir.join("policy.json");
    let registry = dir.join("registry.json");
    assert!(policy.is_file());
    assert!(registry.is_file());
    assert!(dir.join("backups").is_dir());
    assert!(out.stdout.contains("callwarden-gateway"), "{}", out.stdout);
    assert!(out.stdout.contains("--policy"), "{}", out.stdout);

    let out = run_warden(
        &[
            "policy",
            "validate",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");

    let out = run_warden(
        &["status", "--policy", s(&policy), "--registry", s(&registry)],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    assert!(out.stdout.contains("READY"), "{}", out.stdout);
    assert!(!out.stdout.contains("NOT READY"), "{}", out.stdout);

    let out = run_warden(
        &[
            "status",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
            "--json",
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    let status: Value = serde_json::from_str(&out.stdout).expect("status JSON");
    assert_eq!(status["ready"], true);
    assert_eq!(status["policy"]["valid"], true);
    assert_eq!(status["policy"]["policy_id"], "personal-assistant-v1");
    assert_eq!(status["registry"]["valid"], true);
    assert_eq!(status["registry"]["active"], 0);

    // Second init without --force refuses; --force overwrites.
    let out = run_warden(&["init", "--dir", s(&dir)], None);
    assert_eq!(out.status, 1, "overwrite must be refused: {out:?}");
    let out = run_warden(&["init", "--dir", s(&dir), "--force"], None);
    assert_eq!(out.status, 0, "{out:?}");

    // Example registry option copies all seven sample tools.
    let dir2 = tmp.path().join("cw2");
    let out = run_warden(
        &["init", "--dir", s(&dir2), "--with-example-registry"],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    let reg: Value =
        serde_json::from_str(&std::fs::read_to_string(dir2.join("registry.json")).expect("read"))
            .expect("registry JSON");
    assert_eq!(reg["active"].as_array().expect("active").len(), 7);

    // Invalid policy → status reports NOT READY and exit code 1.
    let bad_policy = tmp.path().join("bad-policy.json");
    let bad_text = std::fs::read_to_string(&policy)
        .expect("read policy")
        .replace("\"L4\": \"confirm\"", "\"L4\": \"allow\"");
    std::fs::write(&bad_policy, bad_text).expect("write bad policy");
    let out = run_warden(
        &[
            "status",
            "--policy",
            s(&bad_policy),
            "--registry",
            s(&registry),
        ],
        None,
    );
    assert_eq!(out.status, 1, "{out:?}");
    assert!(out.stdout.contains("NOT READY"), "{}", out.stdout);
}

// ─── Test 3: discover (MCP handshake) + approve ─────────────────────────

#[test]
fn discover_and_approve_registry() {
    let mock = mock_mcp_server_bin();
    let tmp = tempfile::TempDir::new().expect("tmpdir");
    let draft = tmp.path().join("discover-draft.json");
    let registry = tmp.path().join("registry.json");
    let out = run_warden(&["discover", "--out", s(&draft), "--", s(&mock)], None);
    assert_eq!(out.status, 0, "{out:?}");
    for tool in [
        "get_weather",
        "list_files",
        "update_note",
        "delete_file",
        "send_message",
        "format_note",
        "remove_cache",
    ] {
        assert!(
            out.stdout.contains(tool),
            "table lists {tool}: {}",
            out.stdout
        );
    }
    let draft_value: Value =
        serde_json::from_str(&std::fs::read_to_string(&draft).expect("read draft"))
            .expect("draft JSON");
    let entries = draft_value.as_array().expect("draft is an array");
    assert_eq!(entries.len(), 7);
    let find = |name: &str| {
        entries
            .iter()
            .find(|entry| entry["tool"] == name)
            .unwrap_or_else(|| panic!("tool {name} in draft"))
    };
    assert_eq!(find("get_weather")["risk_level"], "L1");
    assert_eq!(find("get_weather")["access"], "read-only");
    assert_eq!(find("get_weather")["data_level"], "public");
    assert_eq!(find("get_weather")["params"]["city"]["required"], true);
    assert_eq!(find("get_weather")["params"]["city"]["type"], "string");
    assert_eq!(find("get_weather")["params"]["city"]["max_length"], 4096);
    assert_eq!(find("list_files")["risk_level"], "L1");
    assert_eq!(find("update_note")["risk_level"], "L3");
    assert_eq!(find("update_note")["access"], "write");
    assert_eq!(
        find("update_note")["mcp_annotations"]["readOnlyHint"],
        false
    );
    assert_eq!(find("delete_file")["risk_level"], "L4");
    assert_eq!(find("delete_file")["access"], "write-irreversible");
    assert_eq!(
        find("delete_file")["mcp_annotations"]["destructiveHint"],
        true
    );
    assert_eq!(find("send_message")["risk_level"], "L4");
    assert_eq!(
        find("send_message")["mcp_annotations"]["openWorldHint"],
        true
    );
    // `format` contains the letters `rm` but is one token: stays L1.
    assert_eq!(find("format_note")["risk_level"], "L1");
    assert_eq!(find("format_note")["access"], "read-only");
    // A lying readOnlyHint=true on a risky keyword name must not downgrade.
    assert_eq!(find("remove_cache")["risk_level"], "L4");
    assert_eq!(find("remove_cache")["access"], "write-irreversible");
    assert_eq!(
        find("remove_cache")["mcp_annotations"]["readOnlyHint"],
        true
    );

    let mut hashes = std::collections::BTreeSet::new();
    for entry in entries {
        assert_eq!(entry["registered_by"], "discover-draft");
        let hash = entry["description_sha256"].as_str().expect("hash string");
        assert_eq!(hash.len(), 64, "64-hex sha256: {hash}");
        assert!(
            hash.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "lowercase hex: {hash}"
        );
        hashes.insert(hash.to_string());
        let bytes = serde_json::to_vec(entry).expect("serialize draft entry");
        callwarden_schema::parse_and_validate_capability(&bytes)
            .expect("draft entry must be a valid capability-v1");
    }
    assert_eq!(hashes.len(), entries.len(), "distinct description hashes");

    let out = run_warden(
        &[
            "discover",
            "approve",
            "--draft",
            s(&draft),
            "--out",
            s(&registry),
            "--yes",
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    let reg: Value =
        serde_json::from_str(&std::fs::read_to_string(&registry).expect("read registry"))
            .expect("registry JSON");
    let active = reg["active"].as_array().expect("active array");
    assert_eq!(active.len(), 7);
    for entry in active {
        assert_eq!(entry["registered_by"], "discover-confirmed");
        let bytes = serde_json::to_vec(entry).expect("serialize");
        callwarden_schema::parse_and_validate_capability(&bytes)
            .expect("approved entry must be valid");
    }

    // Interactive approve: an empty line (plain Enter) rejects ONLY the
    // current tool and keeps prompting the rest (first tool skipped here).
    let registry_interactive = tmp.path().join("registry-interactive.json");
    let out = run_warden(
        &[
            "discover",
            "approve",
            "--draft",
            s(&draft),
            "--out",
            s(&registry_interactive),
        ],
        Some("\ny\ny\ny\ny\ny\ny\ny\n"),
    );
    assert_eq!(out.status, 0, "{out:?}");
    let interactive: Value = serde_json::from_str(
        &std::fs::read_to_string(&registry_interactive).expect("read interactive registry"),
    )
    .expect("interactive registry JSON");
    let interactive_active = interactive["active"].as_array().expect("active array");
    assert_eq!(
        interactive_active.len(),
        6,
        "empty line skips one tool only"
    );
    assert!(interactive_active
        .iter()
        .all(|entry| entry["tool"] != "get_weather"));
    // The draft file itself is not promoted in place.
    let draft_again: Value =
        serde_json::from_str(&std::fs::read_to_string(&draft).expect("reread draft"))
            .expect("draft JSON");
    assert!(draft_again
        .as_array()
        .expect("array")
        .iter()
        .all(|entry| entry["registered_by"] == "discover-draft"));

    // The approved registry works with the bundled policy.
    let out = run_warden(
        &[
            "policy",
            "validate",
            "--policy",
            s(&policy_fixture()),
            "--registry",
            s(&registry),
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
}

// ─── Test 4: policy test tainted causal warning (EN + ZH) + JSON ────────

#[test]
fn policy_test_tainted_bilingual_and_json() {
    let policy = policy_fixture();
    let registry = registry_fixture();
    let common = [
        "policy",
        "test",
        "--policy",
        s(&policy),
        "--registry",
        s(&registry),
        "--tool",
        "file_delete",
        "--args",
        r#"{"path":"~/Documents/old.txt"}"#,
        "--tainted",
    ];
    let out = run_warden(&common, None);
    assert_eq!(out.status, 0, "{out:?}");
    assert!(out.stdout.contains("NEED CONFIRM"), "{}", out.stdout);
    assert!(out.stdout.contains("GW-010"), "{}", out.stdout);
    assert!(out.stdout.contains("Causal warning:"), "{}", out.stdout);
    assert!(out.stdout.contains("step(s) ago"), "{}", out.stdout);
    assert!(out.stdout.contains("How to fix:"), "{}", out.stdout);
    assert!(
        out.stdout.contains("Human confirmation required"),
        "{}",
        out.stdout
    );

    let mut zh_args = vec!["--lang", "zh"];
    zh_args.extend_from_slice(&common);
    let out = run_warden(&zh_args, None);
    assert_eq!(out.status, 0, "{out:?}");
    assert!(out.stdout.contains("需人工确认"), "{}", out.stdout);
    assert!(out.stdout.contains("GW-010"), "{}", out.stdout);
    assert!(out.stdout.contains("防骗因果警报"), "{}", out.stdout);
    assert!(out.stdout.contains("步之前"), "{}", out.stdout);
    assert!(out.stdout.contains("需要人工确认"), "{}", out.stdout);

    // CALLWARDEN_LANG=zh selects Chinese without the --lang flag.
    let out = run_warden_env(&common, &[("CALLWARDEN_LANG", "zh")], None);
    assert_eq!(out.status, 0, "{out:?}");
    assert!(out.stdout.contains("需人工确认"), "{}", out.stdout);

    // Machine-readable JSON output for a benign allow.
    let out = run_warden(
        &[
            "policy",
            "test",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
            "--tool",
            "get_weather",
            "--args",
            r#"{"city":"Hangzhou"}"#,
            "--json",
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    let value: Value = serde_json::from_str(&out.stdout).expect("policy test JSON");
    assert_eq!(value["verdict"], "allow");
    assert_eq!(value["executed"], false);
    assert_eq!(value["audit_written"], false);

    // Argument errors exit with code 2.
    let out = run_warden(&["policy", "test", "--policy", s(&policy)], None);
    assert_eq!(out.status, 2, "{out:?}");
}

// ─── Test 5: policy backup + rollback (+ negative) ──────────────────────

fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[test]
fn policy_backup_and_rollback() {
    let tmp = tempfile::TempDir::new().expect("tmpdir");
    let policy = tmp.path().join("policy.json");
    let backups = tmp.path().join("backups-dir");
    std::fs::copy(policy_fixture(), &policy).expect("copy policy");
    let original = std::fs::read(&policy).expect("read original");
    let original_sha = hex_sha256(&original);

    let out = run_warden(
        &[
            "policy",
            "backup",
            "--policy",
            s(&policy),
            "--backup-dir",
            s(&backups),
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    let files: Vec<PathBuf> = std::fs::read_dir(&backups)
        .expect("read backups dir")
        .map(|entry| entry.expect("entry").path())
        .collect();
    assert_eq!(files.len(), 1, "exactly one backup file");
    let backup = files[0].clone();
    assert_eq!(std::fs::read(&backup).expect("read backup"), original);
    let name = backup
        .file_name()
        .and_then(|n| n.to_str())
        .expect("backup filename");
    assert!(
        name.contains(&original_sha[..12]),
        "backup name carries sha256 prefix: {name}"
    );
    assert!(name.ends_with(".json"), "backup name: {name}");

    // Mutate the live policy (valid revision bump), then roll back.
    let modified = std::fs::read_to_string(&policy)
        .expect("read policy")
        .replace("\"revision\": 1", "\"revision\": 2");
    std::fs::write(&policy, modified.as_bytes()).expect("write revision 2");
    assert_ne!(std::fs::read(&policy).expect("read"), original);
    let out = run_warden(
        &[
            "policy",
            "rollback",
            "--policy",
            s(&policy),
            "--from",
            s(&backup),
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    assert_eq!(
        std::fs::read(&policy).expect("read after rollback"),
        original
    );

    // Negative: an invalid policy cannot be backed up nor rolled back to.
    let bad = tmp.path().join("bad.json");
    let bad_text = std::fs::read_to_string(&policy)
        .expect("read policy")
        .replace("\"L4\": \"confirm\"", "\"L4\": \"allow\"");
    std::fs::write(&bad, bad_text.as_bytes()).expect("write bad policy");
    let out = run_warden(
        &[
            "policy",
            "backup",
            "--policy",
            s(&bad),
            "--backup-dir",
            s(&backups),
        ],
        None,
    );
    assert_eq!(out.status, 1, "{out:?}");
    assert!(out.stderr.contains("GW-013"), "{}", out.stderr);
    assert_eq!(
        std::fs::read_dir(&backups).expect("read backups").count(),
        1,
        "invalid policy must not create a backup"
    );

    std::fs::write(&policy, modified.as_bytes()).expect("write revision 2");
    let before = std::fs::read(&policy).expect("read before bad rollback");
    let out = run_warden(
        &[
            "policy",
            "rollback",
            "--policy",
            s(&policy),
            "--from",
            s(&bad),
        ],
        None,
    );
    assert_eq!(out.status, 1, "{out:?}");
    assert!(out.stderr.contains("GW-013"), "{}", out.stderr);
    assert_eq!(
        std::fs::read(&policy).expect("policy untouched"),
        before,
        "failed rollback must leave the target policy unchanged"
    );
}

// ─── Test 6: replay over a real gateway-generated audit chain ───────────

#[test]
fn replay_real_gateway_audit_chain_and_tamper_detection() {
    let mock = mock_mcp_server_bin();
    let tmp = tempfile::TempDir::new().expect("tmpdir");
    let audit = tmp.path().join("audit.jsonl");
    let policy = policy_fixture();
    let registry = registry_fixture();

    // Produce a real audit chain through the gateway's library entry point
    // (same code path the `callwarden-gateway` binary runs).
    let config = callwarden_gateway::GatewayConfig {
        policy_path: policy.clone(),
        registry_path: registry.clone(),
        audit_log: Some(audit.clone()),
        confirm_mode: callwarden_gateway::ConfirmMode::Cli,
        confirm_timeout_s: 60,
        fsync: callwarden_gateway::FsyncMode::Batch,
        lang: callwarden_gateway::mcp::Lang::En,
        principal: String::from("device-owner"),
        max_holds: 8,
        downstream: vec![mock.to_string_lossy().into_owned()],
    };
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Hangzhou"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Paris"}}}"#,
        "\n"
    );
    let streams = callwarden_gateway::mcp::GatewayStreams {
        client_in: Box::new(std::io::Cursor::new(input.as_bytes().to_vec())),
        client_out: Box::new(std::io::sink()),
        stderr: Box::new(std::io::sink()),
    };
    callwarden_gateway::mcp::run_gateway(&config, streams).expect("gateway run");

    let audit_text = std::fs::read_to_string(&audit).expect("read audit log");
    let entries: Vec<callwarden_schema::audit::AuditEntry> = audit_text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(serde_json::from_str::<callwarden_schema::audit::AuditEntry>)
        .collect::<Result<_, _>>()
        .expect("audit entries parse");
    assert_eq!(
        entries.len(),
        4,
        "two tool calls → ToolCall + ToolResult each"
    );
    assert_eq!(
        callwarden_audit::chain::verify_chain(&entries),
        callwarden_audit::chain::ChainVerification::Valid
    );

    // Human replay: exit 0 + explicit honest Tier 1 statement.
    let out = run_warden(
        &["replay", "--audit-log", s(&audit), "--policy", s(&policy)],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    assert!(out.stdout.contains("Tier 1"), "{}", out.stdout);
    assert!(
        out.stdout.contains("NOT executed"),
        "honest summary-mode statement: {}",
        out.stdout
    );
    assert!(out.stdout.contains("Chain: Valid"), "{}", out.stdout);
    assert!(out.stdout.contains("Current policy hash"), "{}", out.stdout);

    // JSON replay: structured Tier 1 + Tier 2 cross-check.
    let out = run_warden(
        &[
            "replay",
            "--audit-log",
            s(&audit),
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
            "--json",
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    let replay: Value = serde_json::from_str(&out.stdout).expect("replay JSON");
    assert_eq!(replay["chain"], "valid");
    assert_eq!(replay["entries_total"], 4);
    assert_eq!(replay["tier1_only"], true);
    assert!(replay["tier1_statement"]
        .as_str()
        .expect("statement")
        .contains("NOT executed"));
    assert_eq!(replay["decisions"]["allow"], 4);
    assert_eq!(replay["tier2"]["policy_checked"], true);
    assert_eq!(replay["tier2"]["policy_matches"], true);
    assert_eq!(
        replay["tier2"]["boundaries"]
            .as_array()
            .expect("boundaries")
            .len(),
        0
    );

    // Status picks up the same audit log (7-day window, chain valid).
    let out = run_warden(
        &[
            "status",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
            "--audit-log",
            s(&audit),
            "--json",
        ],
        None,
    );
    assert_eq!(out.status, 0, "{out:?}");
    let status: Value = serde_json::from_str(&out.stdout).expect("status JSON");
    assert_eq!(status["ready"], true);
    assert_eq!(status["audit"]["chain"], "valid");
    assert_eq!(status["audit"]["entries_total"], 4);
    assert_eq!(status["audit"]["allow"], 4);

    // Tamper entry index 2 (0-based): replay must exit 1 and name index 2.
    let mut lines: Vec<String> = audit_text.lines().map(String::from).collect();
    let mut tampered: Value = serde_json::from_str(&lines[2]).expect("line JSON");
    tampered["decision"] = json!("deny");
    lines[2] = serde_json::to_string(&tampered).expect("serialize tampered");
    std::fs::write(&audit, format!("{}\n", lines.join("\n"))).expect("write tampered");

    let out = run_warden(&["replay", "--audit-log", s(&audit)], None);
    assert_eq!(out.status, 1, "{out:?}");
    assert!(
        out.stdout.contains("#2"),
        "broken index named: {}",
        out.stdout
    );
    assert!(out.stdout.contains("BROKEN"), "{}", out.stdout);

    let out = run_warden(&["replay", "--audit-log", s(&audit), "--json"], None);
    assert_eq!(out.status, 1, "{out:?}");
    let broken: Value = serde_json::from_str(&out.stdout).expect("broken JSON");
    assert_eq!(broken["chain"], "broken");
    assert_eq!(broken["broken_index"], 2);

    // A non-empty unparseable line is a hard error (exit 1).
    let corrupt = tmp.path().join("corrupt.jsonl");
    std::fs::write(&corrupt, "not json at all\n").expect("write corrupt");
    let out = run_warden(&["replay", "--audit-log", s(&corrupt)], None);
    assert_eq!(out.status, 1, "{out:?}");
    assert!(out.stderr.contains("line 1"), "{}", out.stderr);
}

// ─── Test 7: warden eval-pipe NDJSON bridge ─────────────────────────────

#[test]
fn eval_pipe_allow_honeypot_state_and_audit_log() {
    let tmp = tempfile::TempDir::new().expect("tmpdir");
    let policy = policy_fixture();
    let registry = registry_fixture();
    let audit = tmp.path().join("pipe-audit.jsonl");
    let ctx = json!({
        "now_ms": 1796000000000u64,
        "nonce_hex": "11".repeat(16),
        "session_key_hex": "22".repeat(32),
    });
    let tool_call = |tool: &str, args: Value| {
        json!({
            "type": "tool_call",
            "session": "pipe-e2e",
            "principal": "device-owner",
            "tool": tool,
            "args": args,
            "source": "trusted",
            "channel": "LocalUser",
        })
    };
    let eval_line = |event: &Value| {
        serde_json::to_string(&json!({ "action": "evaluate", "ctx": ctx, "event": event }))
            .expect("serialize evaluate")
    };
    let run_pipe = |lines: &[String], with_audit: bool| -> Vec<Value> {
        let mut args: Vec<&str> = vec![
            "eval-pipe",
            "--policy",
            s(&policy),
            "--registry",
            s(&registry),
        ];
        if with_audit {
            args.push("--audit-log");
            args.push(s(&audit));
        }
        let input = format!("{}\n", lines.join("\n"));
        let out = run_warden(&args, Some(&input));
        assert_eq!(out.status, 0, "{out:?}");
        out.stdout
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("response JSON"))
            .collect()
    };

    let allow_event = tool_call("get_weather", json!({ "city": "Hangzhou" }));
    let allow2_event = tool_call("get_weather", json!({ "city": "Paris" }));
    let allow3_event = tool_call("get_weather", json!({ "city": "Tokyo" }));
    let honeypot_event = tool_call("read_file", json!({ "path": "/home/alice/project/.env" }));

    // Pass 1 (with audit log): version, allow, export, allow, honeypot,
    // duplicate-key strict rejection. The honeypot quarantines the session
    // from that point on, so it runs after the benign export/allow pair.
    let first = vec![
        r#"{"action":"version"}"#.to_string(),
        eval_line(&allow_event),
        r#"{"action":"export_state"}"#.to_string(),
        eval_line(&allow2_event),
        eval_line(&honeypot_event),
        r#"{"action":"version","action":"version"}"#.to_string(),
    ];
    let responses = run_pipe(&first, true);
    assert_eq!(responses.len(), first.len(), "{responses:?}");
    assert_eq!(responses[0]["ok"], true);
    assert_eq!(responses[0]["version"], env!("CARGO_PKG_VERSION"));

    assert_eq!(responses[1]["ok"], true, "{:?}", responses[1]);
    assert_eq!(responses[1]["decision"]["verdict"], "allow");
    assert!(responses[1]["audit_entry"]["hash"].is_string());
    let entry_allow = responses[1]["audit_entry"].clone();

    let saved_state = responses[2]["state"].clone();
    assert_eq!(responses[2]["ok"], true);
    assert_eq!(saved_state["version"], 1);
    assert_eq!(saved_state["quarantined"], false);

    assert_eq!(responses[3]["ok"], true);
    assert_eq!(responses[3]["decision"]["verdict"], "allow");
    let entry_second_allow = responses[3]["audit_entry"].clone();

    assert_eq!(responses[4]["ok"], true, "{:?}", responses[4]);
    assert_eq!(responses[4]["decision"]["verdict"], "deny");
    assert_eq!(responses[4]["decision"]["reason"]["code"], "GW-019");
    let entry_honeypot = responses[4]["audit_entry"].clone();

    assert_eq!(responses[5]["ok"], false, "duplicate keys rejected");
    assert_eq!(responses[5]["error"]["reason_code"], "GW-003");

    // Pass 2 (no audit log): import the pre-quarantine state → export shows
    // version 1 again, and a further evaluation is allowed (quarantine gone).
    let import_line = serde_json::to_string(&json!({
        "action": "import_state",
        "state": saved_state,
    }))
    .expect("serialize import_state");
    let responses = run_pipe(
        &[
            import_line,
            r#"{"action":"export_state"}"#.to_string(),
            eval_line(&allow3_event),
        ],
        false,
    );
    assert_eq!(responses.len(), 3, "{responses:?}");
    assert_eq!(responses[0]["ok"], true);
    assert_eq!(responses[1]["state"]["version"], 1);
    assert_eq!(responses[2]["ok"], true);
    assert_eq!(responses[2]["decision"]["verdict"], "allow");

    // Pass 3 (no audit log): verify_chain valid, then tampered → index 1.
    let valid_verify = serde_json::to_string(&json!({
        "action": "verify_chain",
        "entries": [entry_allow.clone(), entry_second_allow.clone(), entry_honeypot.clone()],
    }))
    .expect("serialize verify_chain");
    let responses = run_pipe(&[valid_verify], false);
    assert_eq!(responses[0]["ok"], true);
    assert_eq!(responses[0]["chain_valid"], true);

    let mut tampered = entry_second_allow.clone();
    tampered["decision"] = json!("deny");
    let tampered_verify = serde_json::to_string(&json!({
        "action": "verify_chain",
        "entries": [entry_allow, tampered, entry_honeypot],
    }))
    .expect("serialize verify_chain");
    let responses = run_pipe(&[tampered_verify], false);
    assert_eq!(responses[0]["ok"], true);
    assert_eq!(responses[0]["chain_valid"], false);
    assert_eq!(responses[0]["broken_at"], 1);

    // The audit log written by pass 1 has exactly 3 chained entries.
    let audit_entries: Vec<callwarden_schema::audit::AuditEntry> = std::fs::read_to_string(&audit)
        .expect("read pipe audit")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(serde_json::from_str::<callwarden_schema::audit::AuditEntry>)
        .collect::<Result<_, _>>()
        .expect("pipe audit entries parse");
    assert_eq!(audit_entries.len(), 3);
    assert_eq!(
        callwarden_audit::chain::verify_chain(&audit_entries),
        callwarden_audit::chain::ChainVerification::Valid
    );
}
