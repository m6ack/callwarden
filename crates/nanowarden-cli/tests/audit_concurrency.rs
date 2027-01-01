//! T052 cross-process audit-append concurrency regression (T051 §3.3):
//! eight parallel `warden eval-pipe` processes append to ONE audit file at
//! the same time. The per-append `<audit_log>.lock` + live-tail re-chain
//! must yield exactly one complete JSONL line per decision, no glued
//! lines, and a fully valid hash chain (`warden replay` Tier-1).

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use nanowarden_audit::chain::{verify_chain, ChainVerification};
use nanowarden_schema::audit::AuditEntry;

const PROCESSES: usize = 8;
const ENTRIES_PER_PROCESS: usize = 6;

fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn evaluate_request(session: &str, ts_step: usize) -> String {
    // Deterministic L1 low-risk call: allowed, audited, no challenge.
    serde_json::json!({
        "action": "evaluate",
        "ctx": {
            "now_ms": 1_797_000_000_000u64 + ts_step as u64,
            "nonce_hex": "11".repeat(16),
            "session_key_hex": "22".repeat(32),
        },
        "event": {
            "type": "tool_call",
            "session": session,
            "principal": "device-owner",
            "tool": "get_weather",
            "args": { "city": "Hangzhou" },
            "source": "trusted",
            "channel": "LocalUser",
        }
    })
    .to_string()
}

#[test]
fn eight_parallel_processes_keep_one_valid_chain() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let audit_log = dir.path().join("audit.jsonl");
    let root = repo_root();

    let mut children = Vec::new();
    for worker in 0..PROCESSES {
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden"))
            .args([
                "eval-pipe",
                "--policy",
                root.join("policies/personal-assistant-v1.json")
                    .to_str()
                    .expect("utf8 policy path"),
                "--registry",
                root.join("policies/personal-assistant-registry.example.json")
                    .to_str()
                    .expect("utf8 registry path"),
                "--audit-log",
                audit_log.to_str().expect("utf8 audit path"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn eval-pipe child");
        let stdin = child.stdin.take().expect("child stdin");
        let mut stdin = stdin;
        for step in 0..ENTRIES_PER_PROCESS {
            writeln!(
                stdin,
                "{}",
                evaluate_request(&format!("conc-{worker}"), step)
            )
            .expect("write request");
        }
        drop(stdin);
        children.push(child);
    }

    let mut failures = Vec::new();
    for (worker, child) in children.into_iter().enumerate() {
        let output = child.wait_with_output().expect("wait child");
        if !output.status.success() {
            failures.push(format!(
                "worker {worker} exited {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "eval-pipe children failed: {failures:?}"
    );

    // One decision per request: exactly PROCESSES × ENTRIES_PER_PROCESS
    // physical lines — a glued line would collapse two entries into one
    // physical line and break this count.
    let content = std::fs::read_to_string(&audit_log).expect("read audit log");
    let physical_lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        physical_lines.len(),
        PROCESSES * ENTRIES_PER_PROCESS,
        "exact line count required (glued lines collapse entries)"
    );
    let entries: Vec<AuditEntry> = physical_lines
        .iter()
        .map(|l| {
            serde_json::from_str(l).unwrap_or_else(|e| {
                panic!("every physical line must be one complete entry: {e} :: {l}")
            })
        })
        .collect();
    // Every entry chains onto some real predecessor: whichever processes
    // opened the file before any append chain from genesis, the rest chain
    // onto the live tail at their first append — the full-chain
    // verification is the invariant (no fork, no gap).
    let genesis = entries
        .iter()
        .filter(|e| e.prev_hash == nanowarden_audit::chain::GENESIS_PREV_HASH)
        .count();
    assert!(
        (1..=PROCESSES).contains(&genesis),
        "first opener(s) must chain from genesis, got {genesis}"
    );
    assert_eq!(
        verify_chain(&entries),
        ChainVerification::Valid,
        "cross-process interleaved appends must keep the hash chain valid"
    );

    // Tier-1 replay through the real binary agrees (same command the
    // operator runs).
    let replay = Command::new(env!("CARGO_BIN_EXE_warden"))
        .args(["replay", "--audit-log", audit_log.to_str().expect("utf8")])
        .output()
        .expect("run warden replay");
    let stdout = String::from_utf8_lossy(&replay.stdout);
    assert!(
        stdout.contains("Chain: Valid"),
        "warden replay must report a valid chain, got: {stdout}"
    );
}
