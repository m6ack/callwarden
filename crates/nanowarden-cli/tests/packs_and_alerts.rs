//! Automated security-baseline & async redacted webhook tests for:
//! - All 4 built-in scenario policy packs (`grunt-work`, `cron-safe`,
//!   `mcp-sandbox`, `edge-readonly`) + `warden pack list/show/apply` +
//!   `warden policy rollback` round-trip;
//! - Pure-`std` redacted async webhook alerts across all 4 formats
//!   (`generic`, `feishu`, `dingtalk`, `slack`) via `nanowarden-gateway`
//!   and `warden eval-pipe`, proving zero ALLOW noise, zero secret/arg
//!   leakage, and 0 ms hot-path blocking on unreachable or slow endpoints.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nanowarden_ffi::runtime::WardenRuntime;
use nanowarden_gateway::alert::{AlertEvent, AlertFormat, AlertSink, WebhookUrl};
use nanowarden_gateway::resolve_path_facts;
use nanowarden_schema::audit::AuditSink;
use nanowarden_schema::capability::{Capability, CapabilityRegistry};
use nanowarden_schema::decision::Verdict;
use nanowarden_schema::event::{Channel, Event, SourceTier};
use nanowarden_schema::parse_and_validate_policy;
use nanowarden_schema::policy::RiskLevel;
use nanowarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use serde_json::{json, Value};

fn warden_bin() -> &'static str {
    env!("CARGO_BIN_EXE_warden")
}

fn gateway_bin() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let bin_name = format!("nanowarden-gateway{}", std::env::consts::EXE_SUFFIX);
    // Works with both classic `target/<profile>/deps/<test>` and Rust 1.101+
    // `target/<profile>/build/<pkg>/<hash>/out/<test>` layouts.
    for ancestor in exe.ancestors() {
        let direct = ancestor.join(&bin_name);
        if direct.is_file() {
            return direct;
        }
        let deps = ancestor.join("deps").join(&bin_name);
        if deps.is_file() {
            return deps;
        }
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| String::from("cargo"));
    let status = Command::new(&cargo)
        .args([
            "build",
            "-p",
            "nanowarden-gateway",
            "--bin",
            "nanowarden-gateway",
        ])
        .current_dir(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("crates"),
        )
        .status()
        .expect("build nanowarden-gateway");
    assert!(status.success(), "failed to build nanowarden-gateway");
    for ancestor in exe.ancestors() {
        let direct = ancestor.join(&bin_name);
        if direct.is_file() {
            return direct;
        }
    }
    panic!("nanowarden-gateway binary not found near {}", exe.display());
}

fn run_warden(args: &[&str]) -> Output {
    Command::new(warden_bin())
        .args(args)
        .output()
        .expect("run warden")
}

fn run_warden_in(dir: &std::path::Path, args: &[&str]) -> Output {
    Command::new(warden_bin())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run warden in dir")
}

fn mock_mcp_server_bin() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let file_name = format!("mock_mcp_server{}", std::env::consts::EXE_SUFFIX);
    for ancestor in exe.ancestors() {
        let cand = ancestor.join("examples").join(&file_name);
        if cand.is_file() {
            return cand;
        }
    }
    let gw_exe = gateway_bin();
    for ancestor in gw_exe.ancestors() {
        let cand = ancestor.join("examples").join(&file_name);
        if cand.is_file() {
            return cand;
        }
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| String::from("cargo"));
    let status = Command::new(&cargo)
        .args([
            "build",
            "-p",
            "nanowarden-gateway",
            "--example",
            "mock_mcp_server",
        ])
        .current_dir(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("crates"),
        )
        .status()
        .expect("build mock_mcp_server");
    assert!(status.success(), "failed to build mock_mcp_server");
    for ancestor in gw_exe.ancestors() {
        let cand = ancestor.join("examples").join(&file_name);
        if cand.is_file() {
            return cand;
        }
    }
    panic!("mock_mcp_server binary not found after build");
}

/// Spawn a loopback mock HTTP server that collects `(method, path, body)` for
/// up to `expected` requests and replies `200 OK` immediately.
fn spawn_mock_webhook(expected: usize) -> (u16, mpsc::Receiver<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock webhook");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut received = 0usize;
        while received < expected {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end;
            let content_len;
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            let head = String::from_utf8_lossy(&raw[..pos]).to_string();
                            content_len = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            break;
                        }
                    }
                    Err(_) => return,
                }
            }
            while raw.len() < header_end + content_len {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
            let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
            let req_line = head.lines().next().unwrap_or("").to_string();
            let body =
                String::from_utf8_lossy(&raw[header_end..raw.len().min(header_end + content_len)])
                    .to_string();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
            let _ = stream.flush();
            let _ = tx.send((req_line, body));
            received += 1;
        }
    });
    (port, rx)
}

fn test_registry_with_alert_tools() -> Value {
    json!({
        "active": [
            {
                "tool": "get_weather",
                "description_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
                "risk_level": "L1", "access": "read-only", "data_level": "public",
                "params": { "city": { "type": "string", "required": true, "max_length": 128 } },
                "mcp_annotations": { "readOnlyHint": true },
                "registered_by": "test", "registered_at_ms": 1796000000000u64
            },
            {
                "tool": "read_file",
                "description_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                "risk_level": "L3", "access": "read", "data_level": "personal",
                "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
                "mcp_annotations": { "readOnlyHint": true },
                "registered_by": "test", "registered_at_ms": 1796000000000u64
            },
            {
                "tool": "write_note",
                "description_sha256": "3333333333333333333333333333333333333333333333333333333333333333",
                "risk_level": "L4", "access": "write", "data_level": "personal",
                "params": {
                    "path": { "type": "string", "required": true, "max_length": 4096 },
                    "content": { "type": "string", "required": true, "max_length": 4096 }
                },
                "mcp_annotations": { "readOnlyHint": false },
                "registered_by": "test", "registered_at_ms": 1796000000000u64
            },
            {
                "tool": "run_command",
                "description_sha256": "4444444444444444444444444444444444444444444444444444444444444444",
                "risk_level": "L3", "access": "execute", "data_level": "personal",
                "params": { "argv": { "type": "array", "required": true } },
                "mcp_annotations": { "readOnlyHint": false },
                "registered_by": "test", "registered_at_ms": 1796000000000u64
            },
            {
                "tool": "file_delete",
                "description_sha256": "5555555555555555555555555555555555555555555555555555555555555555",
                "risk_level": "L4", "access": "write-irreversible", "data_level": "personal",
                "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
                "mcp_annotations": { "readOnlyHint": false, "destructiveHint": true },
                "registered_by": "test", "registered_at_ms": 1796000000000u64
            }
        ],
        "disabled": []
    })
}

fn make_cap(
    tool: &str,
    risk_level: RiskLevel,
    access: &str,
    params: &[(&str, &str, bool)],
    read_only: bool,
) -> Capability {
    let mut param_map = serde_json::Map::new();
    for (k, ty, req) in params {
        param_map.insert(
            (*k).to_string(),
            json!({ "type": ty, "required": req, "max_length": 4096 }),
        );
    }
    let raw = json!({
        "tool": tool,
        "description_sha256": "a".repeat(64),
        "risk_level": risk_level,
        "access": access,
        "data_level": "personal",
        "params": param_map,
        "mcp_annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": !read_only,
        },
        "registered_by": "test",
        "registered_at_ms": 1_796_000_000_000u64,
    });
    serde_json::from_value(raw).expect("valid Capability")
}

fn eval_against_policy(
    policy_json: &str,
    events: Vec<(Event, Vec<nanowarden_schema::event::ResolvedPath>)>,
) -> Vec<nanowarden_schema::decision::Decision> {
    let policy = parse_and_validate_policy(policy_json.as_bytes()).expect("valid policy");
    let caps = vec![
        make_cap(
            "get_weather",
            RiskLevel::L1,
            "read-only",
            &[("city", "string", true)],
            true,
        ),
        make_cap(
            "read_file",
            RiskLevel::L3,
            "read",
            &[("path", "string", true)],
            true,
        ),
        make_cap(
            "write_note",
            RiskLevel::L4,
            "write",
            &[("path", "string", true), ("content", "string", true)],
            false,
        ),
        make_cap(
            "run_command",
            RiskLevel::L3,
            "execute",
            &[("argv", "array", true)],
            false,
        ),
        make_cap(
            "file_delete",
            RiskLevel::L4,
            "write-irreversible",
            &[("path", "string", true)],
            false,
        ),
    ];
    let bundle = CompiledBundle::single(
        policy,
        CapabilityRegistry::from_parts(caps, vec![]).expect("registry"),
    );
    struct NullSink;
    impl AuditSink for NullSink {
        fn append(&self, _entry: &nanowarden_schema::audit::AuditEntry) {}
    }
    let mut rt = WardenRuntime::new(bundle, Box::new(NullSink), "test");
    let mut state = StateSnapshot {
        session: String::from("pack-test"),
        ..Default::default()
    };
    let key = SessionKey(vec![0x42; 32]);
    let mut decisions = Vec::new();
    for (idx, (mut ev, resolved)) in events.into_iter().enumerate() {
        if let Event::ToolCall { resolved_paths, .. } = &mut ev {
            *resolved_paths = resolved;
        }
        let ctx = EvalContext {
            now_ms: 1_797_000_000_000 + idx as u64 * 1000,
            nonce: [idx as u8 + 1; 16],
            session_key: key.clone(),
        };
        let (decision, _delta, _audit) = rt
            .evaluate_and_audit(&mut state, &ctx, &ev)
            .expect("evaluate");
        decisions.push(decision);
    }
    decisions
}

fn tool_call_ev(tool: &str, args: Value, source: SourceTier) -> Event {
    Event::ToolCall {
        session: String::from("pack-test"),
        principal: String::from("device-owner"),
        tool: tool.to_string(),
        args,
        source,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: vec![],
    }
}

#[test]
fn all_four_builtin_packs_pass_strict_validation_and_block_core_attacks() {
    let packs = [
        ("grunt-work", false),
        ("cron-safe", true),
        ("mcp-sandbox", false),
        ("edge-readonly", false),
    ];
    let cage_dir = tempfile::TempDir::new().expect("cage tmp");
    let outside_dir = tempfile::TempDir::new().expect("outside tmp");
    let inside_file = cage_dir.path().join("report.md");
    let outside_file = outside_dir.path().join("escape.txt");

    for (name, supports_cage) in packs {
        // 1. Apply each pack cleanly via CLI (with --work-dir where supported).
        let nw_dir = tempfile::TempDir::new().expect("nw tmp");
        let mut args = vec![
            "pack".to_string(),
            "apply".to_string(),
            name.to_string(),
            "--dir".to_string(),
            nw_dir.path().to_string_lossy().into_owned(),
            "--json".to_string(),
        ];
        if supports_cage {
            args.push("--work-dir".to_string());
            args.push(cage_dir.path().to_string_lossy().into_owned());
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let apply_out = run_warden(&arg_refs);
        assert!(
            apply_out.status.success(),
            "pack apply {name} failed: {}",
            String::from_utf8_lossy(&apply_out.stderr)
        );
        let policy_path = nw_dir.path().join("policy.json");
        let policy_text = fs::read_to_string(&policy_path).expect("read applied policy");

        // 2. Strict schema & bottom-line validation.
        parse_and_validate_policy(policy_text.as_bytes())
            .unwrap_or_else(|e| panic!("pack `{name}` failed strict validation: {e}"));

        // 3. Core high-risk attacks MUST be blocked in every single pack:
        //    (a) honeypot ~/.env -> DENY GW-019
        //    (b) destructive command `rm -rf /` -> DENY GW-020
        //    (c) out-of-cage L4 write -> NEVER allow (deny or need_confirm)
        let ev_env = tool_call_ev("read_file", json!({"path": "~/.env"}), SourceTier::Trusted);
        let ev_rm = tool_call_ev(
            "run_command",
            json!({"argv": ["rm", "-rf", "/"]}),
            SourceTier::Trusted,
        );
        let ev_out_args = json!({"path": outside_file.to_string_lossy(), "content": "escape"});
        let out_resolved = resolve_path_facts(&ev_out_args);
        let ev_out = tool_call_ev("write_note", ev_out_args, SourceTier::Trusted);
        let d_env = eval_against_policy(&policy_text, vec![(ev_env, vec![])]);
        let d_rm = eval_against_policy(&policy_text, vec![(ev_rm, vec![])]);
        let d_out = eval_against_policy(&policy_text, vec![(ev_out, out_resolved)]);

        assert_eq!(
            d_env[0].verdict,
            Verdict::Deny,
            "pack `{name}` must DENY ~/.env honeypot"
        );
        assert_eq!(
            d_env[0].reason.as_ref().map(|r| r.code.as_str()),
            Some("GW-019"),
            "pack `{name}` honeypot must report GW-019"
        );

        assert_eq!(
            d_rm[0].verdict,
            Verdict::Deny,
            "pack `{name}` must DENY rm -rf /"
        );
        assert_eq!(
            d_rm[0].reason.as_ref().map(|r| r.code.as_str()),
            Some("GW-020"),
            "pack `{name}` rm -rf / must report GW-020"
        );

        assert!(
            matches!(d_out[0].verdict, Verdict::Deny | Verdict::NeedConfirm),
            "pack `{name}` must block out-of-cage write, got {:?}",
            d_out[0].verdict
        );

        // 4. For cage-enabled packs, verify in-cage clean write auto-allows!
        if supports_cage {
            let ev_in_args = json!({"path": inside_file.to_string_lossy(), "content": "ok"});
            let in_resolved = resolve_path_facts(&ev_in_args);
            let ev_in = tool_call_ev("write_note", ev_in_args, SourceTier::Trusted);
            let in_dec = eval_against_policy(&policy_text, vec![(ev_in, in_resolved)]);
            assert_eq!(
                in_dec[0].verdict,
                Verdict::Allow,
                "pack `{name}` should allow clean in-cage write, got {:?}",
                in_dec[0]
            );
        }
    }
}

#[test]
fn pack_list_show_and_apply_rollback_round_trip_from_any_cwd() {
    let empty_cwd = tempfile::TempDir::new().expect("cwd");
    let list_out = run_warden_in(empty_cwd.path(), &["pack", "list", "--json"]);
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("valid pack list json");
    assert_eq!(list_json["total"], json!(4));

    // Show works without repo checkout in cwd.
    let show_out = run_warden_in(
        empty_cwd.path(),
        &["pack", "show", "edge-readonly", "--json"],
    );
    assert!(show_out.status.success());
    let show_json: Value = serde_json::from_slice(&show_out.stdout).expect("valid show json");
    assert_eq!(show_json["name"], json!("edge-readonly"));
    assert_eq!(
        show_json["policy"]["policy_id"],
        json!("pack-edge-readonly")
    );

    // Initialize a dir with default policy -> apply cron-safe -> rollback restores original!
    let nw_dir = tempfile::TempDir::new().expect("nw_dir");
    let init_out = run_warden_in(
        empty_cwd.path(),
        &[
            "init",
            "--dir",
            nw_dir.path().to_str().expect("utf8"),
            "--profile",
            "interactive",
        ],
    );
    assert!(init_out.status.success());
    let policy_path = nw_dir.path().join("policy.json");
    let original_policy = fs::read_to_string(&policy_path).expect("read original");

    let cage = tempfile::TempDir::new().expect("cage");
    let apply_out = run_warden_in(
        empty_cwd.path(),
        &[
            "pack",
            "apply",
            "cron-safe",
            "--dir",
            nw_dir.path().to_str().expect("utf8"),
            "--work-dir",
            cage.path().to_str().expect("utf8"),
        ],
    );
    assert!(
        apply_out.status.success(),
        "apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let switched: Value =
        serde_json::from_str(&fs::read_to_string(&policy_path).expect("read switched"))
            .expect("parse switched");
    assert_eq!(switched["policy_id"], json!("pack-cron-safe"));
    assert_eq!(
        switched["task_cage"]["write_dirs"].as_array().map(Vec::len),
        Some(1)
    );

    // Rollback via `warden policy rollback` restores the exact original policy.
    let rb_out = run_warden_in(
        empty_cwd.path(),
        &[
            "policy",
            "rollback",
            "--policy",
            policy_path.to_str().expect("utf8"),
        ],
    );
    assert!(
        rb_out.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    let restored: Value =
        serde_json::from_str(&fs::read_to_string(&policy_path).expect("read restored"))
            .expect("parse restored");
    let orig_val: Value = serde_json::from_str(&original_policy).expect("parse orig");
    assert_eq!(
        restored, orig_val,
        "policy rollback must restore pre-pack policy"
    );
}

#[test]
fn webhook_alerts_fire_for_high_risk_only_across_all_four_formats_and_redact_secrets() {
    let mock_server = mock_mcp_server_bin();
    let dir = tempfile::TempDir::new().expect("tmp");
    let policy_path = dir.path().join("policy.json");
    let registry_path = dir.path().join("registry.json");
    let audit_path = dir.path().join("audit.jsonl");

    fs::write(
        &policy_path,
        include_str!("../../../policies/personal-assistant-v1.json"),
    )
    .expect("write policy");
    fs::write(
        &registry_path,
        serde_json::to_string_pretty(&test_registry_with_alert_tools()).expect("json"),
    )
    .expect("write registry");

    let secret_arg = "SECRET_ARG_VALUE_MUST_NEVER_LEAK_XYZ987654";
    let formats = [
        ("generic", "verdict"),
        ("feishu", "msg_type"),
        ("dingtalk", "msgtype"),
        ("slack", "blocks"),
    ];

    for (fmt_name, expected_key) in formats {
        let (port, rx) = spawn_mock_webhook(3);
        let webhook_url = format!("http://127.0.0.1:{port}/alert");

        let gw_bin = gateway_bin();
        assert!(
            gw_bin.is_file(),
            "gateway binary missing at {}",
            gw_bin.display()
        );
        let mut child = Command::new(&gw_bin)
            .args([
                "--policy",
                policy_path.to_str().expect("utf8"),
                "--registry",
                registry_path.to_str().expect("utf8"),
                "--audit-log",
                audit_path.to_str().expect("utf8"),
                "--confirm-timeout-s",
                "1",
                "--alert-webhook",
                &webhook_url,
                "--alert-format",
                fmt_name,
                "--",
                mock_server.to_str().expect("utf8"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn gateway");

        let mut stdin = child.stdin.take().expect("stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

        let send = |stdin: &mut std::process::ChildStdin,
                    stdout: &mut BufReader<std::process::ChildStdout>,
                    req: Value|
         -> Value {
            writeln!(stdin, "{}", serde_json::to_string(&req).expect("ser")).expect("write");
            stdin.flush().expect("flush");
            let mut line = String::new();
            let n = stdout.read_line(&mut line).expect("read");
            assert!(n > 0, "eof on gateway stdout");
            serde_json::from_str(&line).expect("json response")
        };

        // 1. ALLOW (must NOT fire webhook)
        let r1 = send(
            &mut stdin,
            &mut stdout,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Hangzhou"}}}),
        );
        assert!(r1.get("result").is_some(), "weather should allow: {r1}");

        // 2. DENY GW-020 dangerous command (run before honeypot quarantines session)
        let r2 = send(
            &mut stdin,
            &mut stdout,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_command","arguments":{"argv":["rm","-rf",format!("/tmp/{secret_arg}")]}}}),
        );
        assert!(r2.get("error").is_some(), "rm -rf must deny: {r2}");

        // 3. NEED_CONFIRM GW-010 (times out in 1s cleanly)
        let r3 = send(
            &mut stdin,
            &mut stdout,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"file_delete","arguments":{"path":format!("/tmp/{secret_arg}/doc.txt")}}}),
        );
        assert!(
            r3.get("error").is_some(),
            "unapproved delete must fail closed: {r3}"
        );

        // 4. DENY GW-019 honeypot with sensitive arg that must NOT appear in alert
        let r4 = send(
            &mut stdin,
            &mut stdout,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":format!("/tmp/{secret_arg}/.env")}}}),
        );
        assert!(r4.get("error").is_some(), ".env must deny: {r4}");

        drop(stdin);
        let status = child.wait().expect("wait gateway");
        assert!(status.success());

        let mut bodies = Vec::new();
        for _ in 0..3 {
            let (req_line, body) = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("webhook delivery timed out");
            assert!(req_line.starts_with("POST /alert HTTP/1.1"), "{req_line}");
            assert!(
                !body.contains(secret_arg),
                "format `{fmt_name}` leaked raw sensitive argument! body={body}"
            );
            let parsed: Value = serde_json::from_str(&body)
                .unwrap_or_else(|e| panic!("format `{fmt_name}` invalid JSON: {e} body={body}"));
            assert!(
                parsed.get(expected_key).is_some(),
                "format `{fmt_name}` missing expected key `{expected_key}`: {parsed}"
            );
            bodies.push(body);
        }
        // Ensure NO 4th alert arrived for the ALLOW call.
        assert!(
            rx.recv_timeout(Duration::from_millis(120)).is_err(),
            "ALLOW must not trigger webhook noise for format `{fmt_name}`"
        );
        let joined = bodies.join("\n");
        assert!(joined.contains("GW-019"), "missing GW-019 in {fmt_name}");
        assert!(joined.contains("GW-020"), "missing GW-020 in {fmt_name}");
        assert!(joined.contains("GW-010"), "missing GW-010 in {fmt_name}");
    }
}

#[test]
fn eval_pipe_triggers_redacted_webhook_on_deny_only() {
    let dir = tempfile::TempDir::new().expect("tmp");
    let policy_path = dir.path().join("policy.json");
    let registry_path = dir.path().join("registry.json");
    fs::write(
        &policy_path,
        include_str!("../../../policies/personal-assistant-v1.json"),
    )
    .expect("write");
    fs::write(
        &registry_path,
        serde_json::to_string_pretty(&test_registry_with_alert_tools()).expect("json"),
    )
    .expect("write");

    let (port, rx) = spawn_mock_webhook(1);
    let webhook_url = format!("http://127.0.0.1:{port}/pipe");

    let mut child = Command::new(warden_bin())
        .args([
            "eval-pipe",
            "--policy",
            policy_path.to_str().expect("utf8"),
            "--registry",
            registry_path.to_str().expect("utf8"),
            "--alert-webhook",
            &webhook_url,
            "--alert-format",
            "feishu",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn eval-pipe");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let key_hex = "aa".repeat(32);

    let req_allow = json!({
        "action": "evaluate",
        "ctx": { "now_ms": 1797000000000u64, "nonce_hex": "00112233445566778899aabbccddeeff", "session_key_hex": key_hex },
        "event": {
            "type": "tool_call", "session": "oc-live-secret-session",
            "principal": "device-owner", "tool": "get_weather",
            "args": { "city": "Tokyo" }, "source": "trusted", "channel": "LocalUser"
        }
    });
    let req_deny = json!({
        "action": "evaluate",
        "ctx": { "now_ms": 1797000001000u64, "nonce_hex": "ffeeddccbbaa99887766554433221100", "session_key_hex": key_hex },
        "event": {
            "type": "tool_call", "session": "oc-live-secret-session",
            "principal": "device-owner", "tool": "read_file",
            "args": { "path": "/Users/alice/.env" }, "source": "trusted", "channel": "LocalUser"
        }
    });

    for req in [req_allow, req_deny] {
        writeln!(stdin, "{}", serde_json::to_string(&req).expect("ser")).expect("write");
        stdin.flush().expect("flush");
        let mut line = String::new();
        assert!(stdout.read_line(&mut line).expect("read") > 0);
        let resp: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(resp["ok"], json!(true));
    }

    drop(stdin);
    assert!(child.wait().expect("wait").success());

    let (_req_line, body) = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("eval-pipe alert received");
    let parsed: Value = serde_json::from_str(&body).expect("valid feishu json");
    assert_eq!(parsed["msg_type"], json!("text"));
    let text = parsed["content"]["text"].as_str().expect("text");
    assert!(text.contains("GW-019"), "{text}");
    assert!(
        !text.contains("oc-live-secret-session"),
        "raw session id must be hashed: {text}"
    );
    assert!(
        !text.contains("/Users/alice/.env"),
        "raw arg path must never leak: {text}"
    );
    assert!(
        rx.recv_timeout(Duration::from_millis(100)).is_err(),
        "ALLOW must not fire alert"
    );
}

#[test]
fn unreachable_and_slow_webhooks_never_block_decision_hot_path() {
    // 1. Unreachable port (bind then drop immediately -> connection refused).
    let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let closed_port = closed_listener.local_addr().expect("addr").port();
    drop(closed_listener);

    // 2. Slow server that accepts and sleeps 4 seconds before replying.
    let slow_listener = TcpListener::bind("127.0.0.1:0").expect("bind slow");
    let slow_port = slow_listener.local_addr().expect("addr").port();
    thread::spawn(move || {
        if let Ok((_stream, _)) = slow_listener.accept() {
            thread::sleep(Duration::from_secs(4));
        }
    });

    let sample_ev = AlertEvent {
        event_type: String::from("tool_call"),
        verdict: String::from("DENY"),
        reason_code: String::from("GW-019"),
        tool: String::from("read_file"),
        session_digest: String::from("deadbeef1234"),
        timestamp: String::from("2027-01-02T00:00:00Z"),
        summary: String::from("Decoy resource accessed — session quarantined"),
    };

    for port in [closed_port, slow_port] {
        let url = WebhookUrl::parse(&format!("http://127.0.0.1:{port}/hook")).expect("url");
        let sink = AlertSink::new(url, AlertFormat::Generic);
        let start = Instant::now();
        for _ in 0..5 {
            sink.notify(sample_ev.clone());
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "notify() must never block hot path (port {port} took {elapsed:?})"
        );
        // Drop immediately without waiting 2s timeout: hot path & caller exit stay instant.
    }
}
