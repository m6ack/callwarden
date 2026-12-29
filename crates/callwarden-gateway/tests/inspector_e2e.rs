//! End-to-end tests for the optional external risk inspector client:
//! a high score tightens allow -> deny, a 0.0 score cannot relax a kernel
//! deny, and an unavailable inspector follows fail-closed-high-risk
//! without hanging the main path. All inspector traffic stays on loopback.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const POLICY_JSON: &str = r##"{
  "schema_version": 1, "policy_id": "inspector-test", "revision": 1,
  "defaults": { "unknown_param_fields": "reject" },
  "budgets": { "max_steps_per_session": 100, "max_fanout_per_turn": 10,
               "loop": { "window_steps": 6, "max_repeats": 3 } },
  "honeypots": [
    { "path_glob": "*credentials*", "canary_ref": "canary-test-01" }
  ],
  "rules": [
    { "id": "allow-weather", "match": { "tool": "get_weather" }, "decision": "allow" },
    { "id": "allow-read", "match": { "tool": "read_file", "risk_level": "L3" }, "decision": "allow" }
  ],
  "external_signal_policy": { "deny_threshold": 0.8, "confirm_threshold": 0.5, "taint_threshold": 0.4 },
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
      "registered_by": "discover-confirmed", "registered_at_ms": 1796000000000 }
  ], "disabled": []
}"##;

#[derive(Clone)]
enum InspectorMode {
    Score(f64),
    DelayMs(u64),
}

struct MockInspector {
    port: u16,
    bodies: Arc<Mutex<Vec<String>>>,
    shutdown: Arc<AtomicBool>,
}

impl Drop for MockInspector {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn start_mock_inspector(mode: InspectorMode) -> MockInspector {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock inspector");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let thread_bodies = Arc::clone(&bodies);
    let thread_shutdown = Arc::clone(&shutdown);
    std::thread::spawn(move || {
        while !thread_shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let mode = mode.clone();
                    let bodies = Arc::clone(&thread_bodies);
                    std::thread::spawn(move || serve_inspector(stream, mode, bodies));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    MockInspector {
        port,
        bodies,
        shutdown,
    }
}

fn serve_inspector(mut stream: TcpStream, mode: InspectorMode, bodies: Arc<Mutex<Vec<String>>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    let mut expected_total: Option<usize> = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if expected_total.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let content_length = head
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + content_length);
                    }
                }
                if let Some(total) = expected_total {
                    if raw.len() >= total {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    let body = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| String::from_utf8_lossy(&raw[pos + 4..]).to_string())
        .unwrap_or_default();
    bodies.lock().expect("bodies").push(body);
    let (score, label) = match mode {
        InspectorMode::Score(score) => (score, "test_label"),
        InspectorMode::DelayMs(ms) => {
            std::thread::sleep(Duration::from_millis(ms));
            (0.0, "delayed")
        }
    };
    let response_body = serde_json::json!({
        "risk_score": score,
        "label": label,
        "source": "mock-inspector"
    })
    .to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response_body.len(),
        response_body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn mock_mcp_server_bin() -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("current test executable");
    let file_name = format!("mock_mcp_server{}", std::env::consts::EXE_SUFFIX);
    if let Some(found) = find_example_binary(&exe, &file_name) {
        return found;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| String::from("cargo"));
    let status = Command::new(&cargo)
        .args(["build", "--example", "mock_mcp_server"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status();
    assert!(matches!(status, Ok(s) if s.success()), "build mock server");
    find_example_binary(&exe, &file_name).expect("mock server binary")
}

fn find_example_binary(exe: &std::path::Path, file_name: &str) -> Option<std::path::PathBuf> {
    let mut dir = exe.parent().map(|p| p.to_path_buf());
    while let Some(d) = dir {
        if d.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "debug" || n == "release")
        {
            let candidate = d.join("examples").join(file_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    None
}

struct GatewayProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    counter_path: std::path::PathBuf,
    _tmp: tempfile::TempDir,
}

impl GatewayProcess {
    fn start(inspector_port: u16, timeout_ms: u64, fail_mode: Option<&str>) -> Self {
        let tmp = tempfile::TempDir::new().expect("tmpdir");
        let policy_path = tmp.path().join("policy.json");
        let registry_path = tmp.path().join("registry.json");
        let audit_path = tmp.path().join("audit.jsonl");
        let counter_path = tmp.path().join("counter");
        std::fs::write(&policy_path, POLICY_JSON).expect("write policy");
        std::fs::write(&registry_path, REGISTRY_JSON).expect("write registry");
        let mock = mock_mcp_server_bin();
        let mut args: Vec<String> = vec![
            "--policy".into(),
            policy_path.to_string_lossy().into_owned(),
            "--registry".into(),
            registry_path.to_string_lossy().into_owned(),
            "--audit-log".into(),
            audit_path.to_string_lossy().into_owned(),
            "--confirm-mode".into(),
            "cli".into(),
            "--inspector-url".into(),
            format!("http://127.0.0.1:{inspector_port}/inspect"),
            "--inspector-timeout-ms".into(),
            timeout_ms.to_string(),
        ];
        if let Some(mode) = fail_mode {
            args.push("--inspector-fail-mode".into());
            args.push(mode.into());
        }
        args.push("--".into());
        args.push(mock.to_string_lossy().into_owned());
        args.push(counter_path.to_string_lossy().into_owned());
        let mut child = Command::new(env!("CARGO_BIN_EXE_callwarden-gateway"))
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("gateway spawns");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        GatewayProcess {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            counter_path,
            _tmp: tmp,
        }
    }

    fn call(&mut self, id: u64, tool: &str, args: serde_json::Value) -> serde_json::Value {
        let line = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        })
        .to_string();
        writeln!(self.stdin, "{line}").expect("write request");
        self.stdin.flush().expect("flush");
        let mut response = String::new();
        self.stdout.read_line(&mut response).expect("read response");
        serde_json::from_str(response.trim()).expect("response json")
    }

    fn count(&self) -> u64 {
        std::fs::read_to_string(&self.counter_path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    fn shutdown(mut self) {
        drop(self.stdin);
        let _ = self.child.wait();
    }
}

#[test]
fn high_risk_score_tightens_allow_to_deny_and_request_is_redacted() {
    let inspector = start_mock_inspector(InspectorMode::Score(0.95));
    let mut gw = GatewayProcess::start(inspector.port, 500, None);
    let response = gw.call(1, "get_weather", serde_json::json!({"city": "Hangzhou"}));
    assert_eq!(
        response["error"]["data"]["reason_code"], "GW-021",
        "{response}"
    );
    assert_eq!(gw.count(), 0, "denied call must never reach downstream");
    gw.shutdown();

    let bodies = inspector.bodies.lock().expect("bodies").clone();
    assert_eq!(bodies.len(), 1);
    let body = &bodies[0];
    assert!(body.contains("\"tool\":\"get_weather\""), "{body}");
    assert!(body.contains("\"args_summary\""), "{body}");
    assert!(
        !body.contains("Hangzhou"),
        "raw args must not leave host: {body}"
    );
}

#[test]
fn zero_score_cannot_relax_kernel_deny() {
    let inspector = start_mock_inspector(InspectorMode::Score(0.0));
    let mut gw = GatewayProcess::start(inspector.port, 500, None);
    let response = gw.call(
        1,
        "read_file",
        serde_json::json!({"path": "/home/alice/credentials.txt"}),
    );
    assert_eq!(
        response["error"]["data"]["reason_code"], "GW-019",
        "{response}"
    );
    assert_eq!(gw.count(), 0, "denied call must never reach downstream");
    gw.shutdown();
}

#[test]
fn inspector_timeout_blocks_high_risk_and_allows_low_risk_without_hanging() {
    let inspector = start_mock_inspector(InspectorMode::DelayMs(400));
    let mut gw = GatewayProcess::start(inspector.port, 80, None);
    let started = Instant::now();

    let high = gw.call(
        1,
        "read_file",
        serde_json::json!({"path": "/tmp/notes.txt"}),
    );
    assert_eq!(high["error"]["data"]["reason_code"], "GW-016", "{high}");
    assert_eq!(gw.count(), 0, "high-risk call must fail closed on timeout");

    let low = gw.call(2, "get_weather", serde_json::json!({"city": "Hangzhou"}));
    assert!(
        low.get("result").is_some(),
        "low-risk call should proceed: {low}"
    );
    assert_eq!(gw.count(), 1, "low-risk call reaches downstream");

    assert!(
        started.elapsed() < Duration::from_secs(3),
        "inspector timeout must not hang the main path: {:?}",
        started.elapsed()
    );
    gw.shutdown();
}
