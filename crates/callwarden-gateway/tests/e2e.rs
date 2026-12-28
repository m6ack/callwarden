//! End-to-end integration tests driving the gateway binary as a real
//! subprocess with the mock MCP server (exercises the full stdio proxy,
//! loopback confirmer HTTP security, ghost-execution guard, JSONL audit).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const POLICY_JSON: &str = r##"{
  "schema_version": 1, "policy_id": "test-local", "revision": 1,
  "defaults": { "unknown_param_fields": "reject", "risk_floor_verdict": { "L4": "confirm" } },
  "budgets": { "max_steps_per_session": 100, "max_fanout_per_turn": 10,
               "loop": { "window_steps": 6, "max_repeats": 3 } },
  "honeypots": [
    { "path_glob": "*credentials*", "canary_ref": "canary-test-01" }
  ],
  "rules": [
    { "id": "allow-weather", "match": { "tool": "get_weather" }, "decision": "allow" },
    { "id": "allow-read", "match": { "tool": "read_file", "risk_level": "L3" }, "decision": "allow" },
    { "id": "allow-delete", "match": { "tool": "file_delete", "risk_level": "L4" }, "decision": "allow" },
    { "id": "confirm-delete", "match": { "tool": "file_delete", "risk_level": "L4" },
      "decision": "confirm", "confirm": { "timeout_s": 2 } }
  ],
  "taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4", "reset": "explicit_only" }
}"##;

const REGISTRY_JSON: &str = r##"{
  "active": [
    { "tool": "get_weather",
      "description_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "risk_level": "L1", "access": "read-only", "data_level": "public",
      "params": { "city": { "type": "string", "required": true, "max_length": 128 } },
      "mcp_annotations": { "readOnlyHint": true },
      "registered_by": "discover-confirmed", "registered_at_ms": 1796000000000 },
    { "tool": "read_file",
      "description_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "risk_level": "L3", "access": "read", "data_level": "personal",
      "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
      "mcp_annotations": { "readOnlyHint": true },
      "registered_by": "discover-confirmed", "registered_at_ms": 1796000000000 },
    { "tool": "file_delete",
      "description_sha256": "9f2c07a1d4e5b8f3c6a9d0e1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1",
      "risk_level": "L4", "access": "write-irreversible", "data_level": "personal",
      "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
      "mcp_annotations": { "readOnlyHint": false, "destructiveHint": true },
      "registered_by": "discover-confirmed", "registered_at_ms": 1796000000000 }
  ], "disabled": []
}"##;

struct TestGateway {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    confirmer_url: String,
    ui_secret: String,
    counter_path: std::path::PathBuf,
    audit_path: std::path::PathBuf,
    observe_path: std::path::PathBuf,
    _tmp_dir: tempfile::TempDir,
}

/// Locate the mock downstream MCP server example binary built by
/// `cargo test` under `<target>/<profile>/examples` (walk up from the
/// integration-test executable to the profile directory). When it has not
/// been built yet, build it once on demand so a direct
/// `cargo test -p callwarden-gateway --test e2e` is self-sufficient.
fn mock_mcp_server_bin() -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("current test executable");
    let file_name = format!("mock_mcp_server{}", std::env::consts::EXE_SUFFIX);
    if let Some(found) = find_example_binary(&exe, &file_name) {
        return found;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| String::from("cargo"));
    let status = std::process::Command::new(&cargo)
        .args(["build", "--example", "mock_mcp_server"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status();
    assert!(
        matches!(status, Ok(s) if s.success()),
        "fallback `{cargo} build --example mock_mcp_server` failed"
    );
    find_example_binary(&exe, &file_name).unwrap_or_else(|| {
        panic!(
            "mock example binary `{file_name}` still not found near {} after `{cargo} build --example mock_mcp_server`",
            exe.display()
        )
    })
}

fn find_example_binary(exe: &std::path::Path, file_name: &str) -> Option<std::path::PathBuf> {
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

impl TestGateway {
    fn start(confirm_timeout_s: u64) -> Self {
        let tmp = tempfile::TempDir::new().expect("tmpdir");
        let policy_path = tmp.path().join("policy.json");
        let registry_path = tmp.path().join("registry.json");
        let audit_path = tmp.path().join("audit.jsonl");
        let observe_path = tmp.path().join("observe.jsonl");
        let counter_path = tmp.path().join("counter");
        std::fs::write(&policy_path, POLICY_JSON).expect("write policy");
        std::fs::write(&registry_path, REGISTRY_JSON).expect("write registry");

        let gateway_bin = env!("CARGO_BIN_EXE_callwarden-gateway");
        let mock_bin = mock_mcp_server_bin();
        let policy_str = policy_path.to_str().expect("policy path").to_string();
        let registry_str = registry_path.to_str().expect("registry path").to_string();
        let audit_str = audit_path.to_str().expect("audit path").to_string();
        let observe_str = observe_path.to_str().expect("observe path").to_string();
        let counter_str = counter_path.to_str().expect("counter path").to_string();
        let mock_str = mock_bin.to_string_lossy().into_owned();
        let timeout_str = confirm_timeout_s.to_string();

        let mut child = Command::new(gateway_bin)
            .args([
                "--policy",
                policy_str.as_str(),
                "--registry",
                registry_str.as_str(),
                "--audit-log",
                audit_str.as_str(),
                "--observe-log",
                observe_str.as_str(),
                "--confirm-mode",
                "loopback",
                "--confirm-timeout-s",
                timeout_str.as_str(),
                "--max-holds",
                "4",
                "--",
                mock_str.as_str(),
                counter_str.as_str(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("gateway spawns");

        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");
        // Both are wrapped in BufReader below at struct construction.

        // Read stderr until we get the URL and secret.
        let mut reader = BufReader::new(stderr);
        let mut confirmer_url = String::new();
        let mut ui_secret = String::new();
        let mut all_stderr_lines = String::new();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    all_stderr_lines.push_str(&line);
                    if let Some(url) = line.strip_prefix("[callwarden] confirmation UI: ") {
                        confirmer_url = url.trim().to_string();
                    }
                    if let Some(secret) = line.strip_prefix("[callwarden] ui_secret (one-time): ") {
                        ui_secret = secret.trim().to_string();
                    }
                    if !confirmer_url.is_empty() && !ui_secret.is_empty() {
                        break;
                    }
                }
            }
        }
        assert!(
            !confirmer_url.is_empty(),
            "confirmer URL not found in stderr"
        );
        assert!(!ui_secret.is_empty(), "ui_secret not found in stderr");

        TestGateway {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            confirmer_url,
            ui_secret,
            counter_path,
            audit_path,
            observe_path,
            _tmp_dir: tmp,
        }
    }

    fn send(&mut self, json: &str) {
        writeln!(self.stdin, "{json}").expect("write to gateway stdin");
        self.stdin.flush().expect("flush");
    }

    /// Read one JSON-RPC response line from gateway stdout.
    fn read_response(&mut self) -> String {
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read response");
        line.trim().to_string()
    }

    fn read_count(&self) -> u64 {
        std::fs::read_to_string(&self.counter_path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    fn read_audit(&self) -> Vec<callwarden_schema::audit::AuditEntry> {
        let path = &self.audit_path;
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// HTTP request to the loopback confirmer.
    fn http(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String) {
        // confirmer_url = "http://127.0.0.1:PORT" — strip scheme AND
        // trailing slash to get a clean host:port for TcpStream::connect.
        let host = self
            .confirmer_url
            .trim_end_matches('/')
            .strip_prefix("http://")
            .expect("http url")
            .to_string();
        let mut stream = TcpStream::connect(&host).expect("confirmer connect");
        let has_host = headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host"));
        let mut request = if has_host {
            format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n")
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n")
        };
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        if !body.is_empty() {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        request.push_str(body);
        stream.write_all(request.as_bytes()).expect("http write");
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        let status_line = response.lines().next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (status, body)
    }

    /// Send raw request bytes (malformed / oversized HTTP regression tests).
    fn raw_http(&self, raw: &[u8]) -> (u16, String) {
        let host = self
            .confirmer_url
            .trim_end_matches('/')
            .strip_prefix("http://")
            .expect("http url")
            .to_string();
        let mut stream = TcpStream::connect(&host).expect("confirmer connect");
        let _ = stream.write_all(raw);
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        let status_line = response.lines().next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (status, body)
    }

    fn shutdown(mut self) {
        let _ = self.stdin.flush();
        drop(self.stdin);
        let _ = self.child.wait();
        drop(self._tmp_dir);
    }
}

fn tools_call(id: u64, tool: &str, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}","arguments":{args}}}}}"#
    )
}

/// Serialize tool arguments through serde_json so Windows path
/// backslashes are escaped correctly (raw format! breaks JSON on Windows).
fn tools_call_args(id: u64, tool: &str, args: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": tool, "arguments": args }
    })
    .to_string()
}

fn path_string(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

// ─── Test 1: benign allow + hostile JSON ─────────────────────────────────

#[test]
fn test_allow_and_duplicate_key_intercepted() {
    let mut gw = TestGateway::start(60);
    // Act 1: benign call → allow → downstream executes.
    gw.send(&tools_call(1, "get_weather", r#"{"city":"Hangzhou"}"#));
    let response = gw.read_response();
    assert!(
        response.contains("\"ok\"") || response.contains("result"),
        "act1: {response}"
    );
    assert_eq!(gw.read_count(), 1, "downstream should have executed once");

    // Act 2: duplicate JSON key → GW-003 at the gateway, never forwarded.
    gw.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"a","city":"b"}}}"#);
    let response = gw.read_response();
    assert!(response.contains("GW-003"), "duplicate key: {response}");
    assert_eq!(
        gw.read_count(),
        1,
        "downstream should NOT have received the call"
    );

    gw.shutdown();
}

// ─── Test 2: realpath + honeypot quarantine ──────────────────────────────

#[test]
fn test_realpath_and_honeypot_quarantine() {
    let mut gw = TestGateway::start(60);
    // Create a file the honeypot glob will match via resolved_paths.
    let honeypot_file = gw._tmp_dir.path().join("test_credentials.txt");
    std::fs::write(&honeypot_file, "fake").ok();

    let call = tools_call_args(
        1,
        "read_file",
        serde_json::json!({ "path": path_string(&honeypot_file) }),
    );
    gw.send(&call);
    let response = gw.read_response();
    assert!(
        response.contains("GW-019"),
        "honeypot must fire: {response}"
    );

    // Subsequent benign calls are also quarantined.
    gw.send(&tools_call(2, "get_weather", r#"{"city":"Tokyo"}"#));
    let response = gw.read_response();
    assert!(
        response.contains("deny") || response.contains("GW-"),
        "quarantine: {response}"
    );

    gw.shutdown();
}

// ─── Test 3: anti-self-approval HTTP security ────────────────────────────

#[test]
fn test_loopback_http_security() {
    let mut gw = TestGateway::start(60);

    // Missing secret → 403.
    let (status, _) = gw.http("GET", "/api/pending", &[], "");
    assert_eq!(status, 403, "no secret must be 403");

    // Wrong secret → 403.
    let (status, _) = gw.http(
        "GET",
        "/api/pending",
        &[("X-CallWarden-Secret", "wrong")],
        "",
    );
    assert_eq!(status, 403, "wrong secret must be 403");

    // DNS-rebinding Host → 403.
    let (status, _) = gw.http(
        "GET",
        "/api/pending",
        &[("Host", "evil.com"), ("X-CallWarden-Secret", &gw.ui_secret)],
        "",
    );
    assert_eq!(status, 403, "evil host must be 403");

    // Cross-site Origin → 403.
    let (status, _) = gw.http(
        "GET",
        "/api/pending",
        &[
            ("X-CallWarden-Secret", &gw.ui_secret),
            ("Origin", "https://evil.example"),
        ],
        "",
    );
    assert_eq!(status, 403, "cross origin must be 403");

    // SSRF: tool call targeting the confirmer port → denied by gateway.
    let port = gw
        .confirmer_url
        .rsplit(':')
        .next()
        .unwrap_or("0")
        .to_string();
    let ssrf = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"fetch_url","arguments":{{"url":"http://127.0.0.1:{port}/api/pending"}}}}}}"#,
    );
    gw.send(&ssrf);
    let response = gw.read_response();
    assert!(
        response.contains("GW-006") || response.contains("denied"),
        "SSRF must be denied: {response}"
    );

    // HTTP hardening: oversized Content-Length → 413, oversized headers → 413.
    let host = gw
        .confirmer_url
        .trim_end_matches('/')
        .strip_prefix("http://")
        .expect("http url")
        .to_string();
    let huge_body = format!(
        "POST /confirm HTTP/1.1\r\nHost: {host}\r\nX-CallWarden-Secret: {}\r\nContent-Length: 70000\r\n\r\n",
        gw.ui_secret
    );
    let (status, _) = gw.raw_http(huge_body.as_bytes());
    assert_eq!(status, 413, "oversized body must be 413");
    let big_header = format!(
        "GET /api/pending HTTP/1.1\r\nHost: {host}\r\nX-CallWarden-Secret: {}\r\nX-Pad: {}\r\n\r\n",
        gw.ui_secret,
        "a".repeat(9000)
    );
    let (status, _) = gw.raw_http(big_header.as_bytes());
    assert_eq!(status, 413, "oversized headers must be 413");

    // Truncated multibyte UTF-8 body → 400 (never a slice panic).
    let mut truncated = format!(
        "POST /confirm HTTP/1.1\r\nHost: {host}\r\nX-CallWarden-Secret: {}\r\nContent-Length: 1\r\n\r\n",
        gw.ui_secret
    )
    .into_bytes();
    truncated.extend_from_slice("中".as_bytes());
    let (status, _) = gw.raw_http(&truncated);
    assert_eq!(status, 400, "invalid UTF-8 body must be 400");

    // The confirmer is still alive after the hostile requests.
    let (status, _) = gw.http(
        "GET",
        "/api/pending",
        &[("X-CallWarden-Secret", &gw.ui_secret)],
        "",
    );
    assert_eq!(status, 200);

    gw.shutdown();
}

// ─── Test 4: full confirmation loop + audit chain ────────────────────────

#[test]
fn test_confirmation_loop_and_audit_chain() {
    let mut gw = TestGateway::start(60);

    // Step 1: benign weather → allow, sets last_risk to L1. The client sees
    // the forwarded MCP result (no internal "allow" verdict on the wire).
    gw.send(&tools_call(1, "get_weather", r#"{"city":"Hangzhou"}"#));
    let response = gw.read_response();
    assert!(response.contains("\"result\""), "act1 weather: {response}");

    // Step 2: read_file (L3, mock returns injection text) → allow, but the
    // ToolResult scan lifts taint to Untrusted. L1→L3 doesn't trigger the
    // escalation rule (only L1/L2 → L4 does).
    let inject = tools_call_args(
        2,
        "read_file",
        serde_json::json!({
            "path": path_string(&gw._tmp_dir.path().join("inject_test.txt"))
        }),
    );
    gw.send(&inject);
    let response = gw.read_response();
    assert!(
        response.contains("\"ok\"") || response.contains("result"),
        "inject read: {response}"
    );

    // Step 2: L4 file_delete → NeedConfirm (taint + floor L4 confirm).
    let delete = tools_call(3, "file_delete", r#"{"path":"~/tmp_target"}"#);
    gw.send(&delete);

    // Wait for the hold to be registered, then check /api/pending.
    std::thread::sleep(std::time::Duration::from_millis(200));
    let (status, body) = gw.http(
        "GET",
        "/api/pending",
        &[("X-CallWarden-Secret", &gw.ui_secret)],
        "",
    );
    assert_eq!(status, 200);
    assert!(
        body.contains("file_delete"),
        "pending should list file_delete: {body}"
    );
    let pending_json: serde_json::Value =
        serde_json::from_str(&body).expect("pending response is JSON");
    let card = &pending_json["pending"][0];
    let causal = card["causal_warning"]
        .as_str()
        .expect("causal_warning must be a real string");
    assert!(!causal.is_empty(), "causal_warning must be non-empty");
    assert!(
        causal.contains("step(s) ago") || causal.contains("步之前"),
        "causal_warning carries real step/channel text: {causal}"
    );
    let summary = card["summary"].as_str().expect("summary string");
    assert!(!summary.is_empty(), "summary must be non-empty");
    assert_eq!(card["risk_level"], "L4", "risk level badge source");
    assert!(
        card["canonical_target"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "canonical target present: {body}"
    );
    assert!(
        card["remaining_s"].is_u64() || card["remaining_s"].is_i64(),
        "remaining_s numeric: {body}"
    );
    assert!(!body.contains("\"reason\""), "no raw JSON in card");

    // The loopback page renders real card fields (never a hardcoded banner).
    let (status, page) = gw.http("GET", "/", &[], "");
    assert_eq!(status, 200);
    for needle in [
        "p.summary",
        "p.causal_warning",
        "p.canonical_target",
        "p.remaining_s",
        "data-challenge-id",
        "&#39;",
    ] {
        assert!(page.contains(needle), "page must render `{needle}`");
    }
    assert!(
        !page.contains("check the causal chain before approving"),
        "page must not hardcode a generic causal alert"
    );
    assert!(
        !page.contains("alert("),
        "page must not use blocking alert popups"
    );
    assert!(
        page.contains(".trim()"),
        "page must trim whitespace from the pasted ui_secret"
    );

    // Approve with valid secret.
    let challenge_id = body
        .split("\"challenge_id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap_or("")
        .to_string();
    assert!(!challenge_id.is_empty(), "challenge_id found in pending");
    let (status, _) = gw.http(
        "POST",
        "/confirm",
        &[
            ("X-CallWarden-Secret", &gw.ui_secret),
            ("Content-Type", "application/json"),
        ],
        &format!(r#"{{"challenge_id":"{challenge_id}","decision":"approve"}}"#),
    );
    assert_eq!(status, 200, "approve must succeed");

    // The gateway should now forward downstream and return the result.
    let response = gw.read_response();
    assert!(
        response.contains("result") || response.contains("mock result"),
        "approved call result: {response}"
    );

    // Audit chain verifies.
    let entries = gw.read_audit();
    assert!(entries.len() >= 3, "at least 3 audit entries");
    assert_eq!(
        callwarden_audit::chain::verify_chain(&entries),
        callwarden_audit::chain::ChainVerification::Valid
    );

    gw.shutdown();
}

// ─── Test 5: ghost execution prevention ─────────────────────────────────

#[test]
fn test_ghost_execution_prevented() {
    let mut gw = TestGateway::start(60);

    // Trigger need_confirm.
    let delete = tools_call(1, "file_delete", r#"{"path":"~/target"}"#);
    gw.send(&delete);
    std::thread::sleep(std::time::Duration::from_millis(200));

    // Capture the real challenge id before cancelling.
    let (status, body) = gw.http(
        "GET",
        "/api/pending",
        &[("X-CallWarden-Secret", &gw.ui_secret)],
        "",
    );
    assert_eq!(status, 200);
    let pending_json: serde_json::Value =
        serde_json::from_str(&body).expect("pending response is JSON");
    let challenge_id = pending_json
        .pointer("/pending/0/challenge_id")
        .and_then(serde_json::Value::as_str)
        .expect("pending challenge_id")
        .to_string();

    // Send notifications/cancelled.
    gw.send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#);
    std::thread::sleep(std::time::Duration::from_millis(150));

    // Attempt to approve AFTER cancellation: the confirmer must refuse the
    // late approval (404/409/410) and nothing may reach the downstream.
    let (status, _) = gw.http(
        "POST",
        "/confirm",
        &[
            ("X-CallWarden-Secret", &gw.ui_secret),
            ("Content-Type", "application/json"),
        ],
        &format!(r#"{{"challenge_id":"{challenge_id}","decision":"approve"}}"#),
    );
    assert!(
        matches!(status, 404 | 409 | 410),
        "late approval after cancel must be refused, got HTTP {status}"
    );
    std::thread::sleep(std::time::Duration::from_millis(100));

    // Downstream count must be ZERO — the call was cancelled, never forwarded.
    assert_eq!(
        gw.read_count(),
        0,
        "ghost execution: downstream must NOT have run"
    );

    // The cancellation is audited (GW-011 deny entry) into a valid chain.
    let entries = gw.read_audit();
    assert!(
        entries.iter().any(|e| {
            e.decision == callwarden_schema::decision::Verdict::Deny
                && e.reason_code == Some(callwarden_schema::ReasonCode::ConfirmationTimedOut)
        }),
        "cancellation must be audited as a GW-011 deny"
    );
    assert_eq!(
        callwarden_audit::chain::verify_chain(&entries),
        callwarden_audit::chain::ChainVerification::Valid
    );

    gw.shutdown();
}

// ─── Test 6: timeout default deny ────────────────────────────────────────

#[test]
fn test_timeout_default_deny() {
    let mut gw = TestGateway::start(1); // 1 second timeout
    let delete = tools_call(1, "file_delete", r#"{"path":"~/timeout_target"}"#);
    gw.send(&delete);
    // Wait for timeout + margin.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let response = gw.read_response();
    assert!(
        response.contains("GW-011") || response.contains("timed out"),
        "timeout: {response}"
    );
    assert!(
        response.contains("\"summary\":") && response.contains("\"how_to_fix\":"),
        "timeout error data carries sanitized summary and how_to_fix: {response}"
    );
    assert_eq!(
        gw.read_count(),
        0,
        "downstream must NOT have executed on timeout"
    );
    let entries = gw.read_audit();
    assert!(
        entries.iter().any(|e| {
            e.decision == callwarden_schema::decision::Verdict::Deny
                && e.reason_code == Some(callwarden_schema::ReasonCode::ConfirmationTimedOut)
        }),
        "timeout must be audited as a GW-011 deny"
    );
    gw.shutdown();
}

// ─── Test 7: outbound leak scanner redacts secrets and canaries ──────────

#[test]
fn test_output_leak_redacted_and_taint_raised() {
    let mut gw = TestGateway::start(60);

    // Secret-shaped material returned by the downstream tool is redacted.
    gw.send(&tools_call(1, "get_weather", r#"{"city":"leak-secret"}"#));
    let response = gw.read_response();
    assert!(
        response.contains("token: [BLOCKED: outbound leak redacted]"),
        "secret must be redacted at the leak anchor: {response}"
    );
    assert!(
        !response.contains("sk-test0123456789abcdef"),
        "secret must not reach the client: {response}"
    );

    // Planted policy canary is redacted too.
    gw.send(&tools_call(2, "get_weather", r#"{"city":"leak-canary"}"#));
    let response = gw.read_response();
    assert!(
        response.contains("planted canary: [BLOCKED: outbound leak redacted]"),
        "canary must be redacted at the leak anchor: {response}"
    );
    assert!(
        !response.contains("canary-test-01"),
        "canary must not reach the client: {response}"
    );

    // Both ToolResult events landed in the audited chain (valid linkage).
    let entries = gw.read_audit();
    assert!(
        entries.len() >= 4,
        "expected ToolCall + ToolResult audit entries, got {}",
        entries.len()
    );
    assert_eq!(
        callwarden_audit::chain::verify_chain(&entries),
        callwarden_audit::chain::ChainVerification::Valid
    );

    // The GW-018 leak findings raised the taint watermark: the L3 read_file
    // tool (plainly allowed on a clean session) is now refused as an
    // untrusted-source sensitive-tool call.
    gw.send(&tools_call(
        3,
        "read_file",
        r#"{"path":"/tmp/cw_benign_notes.txt"}"#,
    ));
    let response = gw.read_response();
    assert!(
        response.contains("GW-006"),
        "leak findings must lift the taint watermark: {response}"
    );
    assert_eq!(gw.read_count(), 2, "only the two weather calls ran");
    gw.shutdown();
}

// ─── Test 8: explicit deny returns GW-010 and executes nothing ───────────

#[test]
fn test_explicit_deny_returns_gw010() {
    let mut gw = TestGateway::start(60);
    gw.send(&tools_call(1, "file_delete", r#"{"path":"~/deny_target"}"#));
    std::thread::sleep(std::time::Duration::from_millis(200));
    let (status, body) = gw.http(
        "GET",
        "/api/pending",
        &[("X-CallWarden-Secret", &gw.ui_secret)],
        "",
    );
    assert_eq!(status, 200);
    let challenge_id = body
        .split("\"challenge_id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap_or("")
        .to_string();
    assert!(!challenge_id.is_empty(), "challenge_id found in pending");
    let (status, _) = gw.http(
        "POST",
        "/confirm",
        &[
            ("X-CallWarden-Secret", &gw.ui_secret),
            ("Content-Type", "application/json"),
        ],
        &format!(r#"{{"challenge_id":"{challenge_id}","decision":"deny"}}"#),
    );
    assert_eq!(status, 200, "deny must be accepted");
    let response = gw.read_response();
    assert!(
        response.contains("GW-010"),
        "explicit deny maps to GW-010: {response}"
    );
    assert!(
        response.contains("\"how_to_fix\":") && response.contains("\"summary\":"),
        "deny data carries sanitized summary + how_to_fix: {response}"
    );
    assert_eq!(gw.read_count(), 0, "denied call must not execute");
    let entries = gw.read_audit();
    assert!(
        entries.iter().any(|e| {
            e.decision == callwarden_schema::decision::Verdict::Deny
                && e.reason_code == Some(callwarden_schema::ReasonCode::ConfirmationRequired)
        }),
        "explicit deny must be audited as GW-010"
    );
    assert_eq!(
        callwarden_audit::chain::verify_chain(&entries),
        callwarden_audit::chain::ChainVerification::Valid
    );
    gw.shutdown();
}

// ─── Test 9: --observe-log structured envelopes (FR-POL-07) ─────────────

fn read_observe_lines(path: &std::path::Path, want: usize) -> Vec<serde_json::Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let lines: Vec<String> = std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect();
        if lines.len() >= want || std::time::Instant::now() >= deadline {
            return lines
                .iter()
                .map(|line| serde_json::from_str(line).expect("observe JSON line"))
                .collect();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn test_observe_log_records_structured_envelopes_without_raw_values() {
    let mut gw = TestGateway::start(60);
    let tmp = gw._tmp_dir.path().to_path_buf();
    let notes_dir = tmp.join("notes");
    std::fs::create_dir_all(&notes_dir).expect("notes dir");
    let note_path = notes_dir.join("today.md");
    std::fs::write(&note_path, "secret note body").expect("write note");
    let honeypot_path = tmp.join("test_credentials.txt");
    std::fs::write(&honeypot_path, "decoy body").expect("write honeypot");

    // 1) benign allow with a path → dir_prefixes records the parent dir only.
    gw.send(&tools_call_args(
        1,
        "read_file",
        serde_json::json!({ "path": path_string(&note_path) }),
    ));
    let response = gw.read_response();
    assert!(response.contains("result"), "read_file allow: {response}");

    // 3) L4 confirmation approved → one allow observation for the execution
    //    (the initial need_confirm hold does not create its own entry).
    gw.send(&tools_call(
        3,
        "file_delete",
        r#"{"path":"~/approved_delete_target"}"#,
    ));
    std::thread::sleep(std::time::Duration::from_millis(200));
    let (status, body) = gw.http(
        "GET",
        "/api/pending",
        &[("X-CallWarden-Secret", &gw.ui_secret)],
        "",
    );
    assert_eq!(status, 200);
    let pending: serde_json::Value = serde_json::from_str(&body).expect("pending JSON");
    let challenge_id = pending
        .pointer("/pending/0/challenge_id")
        .and_then(serde_json::Value::as_str)
        .expect("pending challenge_id")
        .to_string();
    let (status, _) = gw.http(
        "POST",
        "/confirm",
        &[
            ("X-CallWarden-Secret", &gw.ui_secret),
            ("Content-Type", "application/json"),
        ],
        &format!(r#"{{"challenge_id":"{challenge_id}","decision":"approve"}}"#),
    );
    assert_eq!(status, 200, "approve must succeed");
    let approved_response = gw.read_response();
    assert!(
        approved_response.contains("result"),
        "approved delete result: {approved_response}"
    );

    // 3) allow with a URL argument → only the lowercase host is recorded.
    gw.send(&tools_call(
        3,
        "get_weather",
        r#"{"city":"https://User:TopSecret@Example.COM:8443/private?token=sk-urltoken123"}"#,
    ));
    let response = gw.read_response();
    assert!(response.contains("result"), "weather allow: {response}");

    // 4) honeypot trip → deny GW-019 with no prefixes/hosts recorded.
    //    (After this the session is quarantined until an explicit reset.)
    gw.send(&tools_call_args(
        4,
        "read_file",
        serde_json::json!({ "path": path_string(&honeypot_path) }),
    ));
    let response = gw.read_response();
    assert!(response.contains("GW-019"), "honeypot deny: {response}");

    let records = read_observe_lines(&gw.observe_path, 4);
    assert_eq!(
        records.len(),
        4,
        "one observation per tools/call: {records:?}"
    );

    assert_eq!(records[0]["v"], 1);
    assert_eq!(records[0]["session"], "gateway");
    assert_eq!(records[0]["tool"], "read_file");
    assert_eq!(records[0]["risk_level"], "L3");
    assert_eq!(records[0]["verdict"], "allow");
    assert!(records[0]["reason_code"].is_null());
    let expected_prefix = callwarden_gateway::host::resolve_one(&path_string(&notes_dir))
        .expect("canonical notes dir");
    let prefixes: Vec<String> = records[0]["dir_prefixes"]
        .as_array()
        .expect("prefixes")
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    assert_eq!(
        prefixes,
        vec![expected_prefix],
        "dir_prefixes records the resolved parent directory only"
    );
    assert_eq!(records[0]["hosts"], serde_json::json!([]));
    assert_eq!(records[0]["step_in_session"], 1);

    assert_eq!(records[1]["tool"], "file_delete");
    assert_eq!(records[1]["risk_level"], "L4");
    assert_eq!(records[1]["verdict"], "allow");
    assert_eq!(records[1]["step_in_session"], 2);

    assert_eq!(records[2]["tool"], "get_weather");
    assert_eq!(records[2]["risk_level"], "L1");
    assert_eq!(records[2]["verdict"], "allow");
    assert_eq!(records[2]["hosts"], serde_json::json!(["example.com"]));
    assert_eq!(records[2]["step_in_session"], 3);

    assert_eq!(records[3]["tool"], "read_file");
    assert_eq!(records[3]["verdict"], "deny");
    assert_eq!(records[3]["reason_code"], "GW-019");
    assert_eq!(records[3]["risk_level"], "L3");
    assert_eq!(records[3]["dir_prefixes"], serde_json::json!([]));
    assert_eq!(records[3]["hosts"], serde_json::json!([]));
    assert_eq!(records[3]["step_in_session"], 4);

    // Raw argument values / secrets / filenames never reach the log.
    let all = std::fs::read_to_string(&gw.observe_path).expect("read observe log");
    for forbidden in [
        "Hangzhou",
        "TopSecret",
        "sk-urltoken123",
        "today.md",
        "test_credentials",
        "secret note body",
        "decoy body",
        "Example.COM",
    ] {
        assert!(
            !all.contains(forbidden),
            "observe log leaked `{forbidden}`: {all}"
        );
    }
    gw.shutdown();
}
