//! `warden eval-pipe` — persistent single-process NDJSON bridge for
//! zero-dependency hosts (Node binding, arbitrary languages). Newline-delimited
//! requests on stdin, one response line per request on stdout; local
//! child-process pipes only (never listens on a network port, ADR-0005).

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use nanowarden_audit::chain::{verify_chain, ChainVerification};
use nanowarden_ffi::runtime::WardenRuntime;
use nanowarden_gateway::alert::{format_utc_iso8601, AlertEvent, AlertFormat, AlertSink};
use nanowarden_gateway::audit_store::JsonlAuditSink;
use nanowarden_gateway::FsyncMode;
use nanowarden_schema::audit::{AuditEntry, AuditSink};
use nanowarden_schema::decision::Verdict;
use nanowarden_schema::event::Event;
use nanowarden_schema::policy::RiskLevel;
use nanowarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use serde_json::{json, Value};
use std::time::Duration;

use crate::common::{load_policy, load_registry, CliError, CliResult};
use crate::i18n::Lang;

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let mut policy_path: Option<PathBuf> = None;
    let mut registry_path: Option<PathBuf> = None;
    let mut audit_log: Option<PathBuf> = None;
    let mut fsync = FsyncMode::Batch;
    let mut alert_webhook: Option<String> = None;
    let mut alert_format = AlertFormat::Generic;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HELP_EN, HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                policy_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            "--registry" => {
                registry_path =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--registry requires a value")
                    })?));
                i += 1;
            }
            "--audit-log" => {
                audit_log =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--audit-log requires a value")
                    })?));
                i += 1;
            }
            "--fsync" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--fsync requires batch|always"))?;
                fsync = match value.as_str() {
                    "batch" => FsyncMode::Batch,
                    "always" => FsyncMode::Always,
                    other => {
                        return Err(CliError::arg(format!(
                            "unknown --fsync `{other}` (batch|always)"
                        )))
                    }
                };
                i += 1;
            }
            "--alert-webhook" => {
                alert_webhook = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--alert-webhook requires a URL"))?
                        .clone(),
                );
                i += 1;
            }
            "--alert-format" => {
                let value = args.get(i + 1).ok_or_else(|| {
                    CliError::arg("--alert-format requires generic|feishu|dingtalk|slack")
                })?;
                alert_format = AlertFormat::parse(value).map_err(CliError::arg)?;
                i += 1;
            }
            other if other.starts_with("--alert-webhook=") => {
                alert_webhook = Some(other.trim_start_matches("--alert-webhook=").to_string());
            }
            other if other.starts_with("--alert-format=") => {
                alert_format = AlertFormat::parse(other.trim_start_matches("--alert-format="))
                    .map_err(CliError::arg)?;
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden eval-pipe --help`)"
                )))
            }
        }
        i += 1;
    }
    let alerter = AlertSink::from_flag_or_env(alert_webhook.as_deref(), alert_format)
        .map_err(CliError::arg)?;
    let policy_path = policy_path.ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    let registry_path =
        registry_path.ok_or_else(|| CliError::arg("--registry <path> is required"))?;
    let policy = load_policy(&policy_path).map_err(CliError::fail)?;
    let registry = load_registry(&registry_path).map_err(CliError::fail)?;
    let bundle = CompiledBundle::single(policy, registry.registry);

    // Bottom line 4: share the audit sink fault flag with the request
    // handler so high-risk / confirmation decisions fail closed (GW-016)
    // exactly like the gateway when the JSONL sink cannot be written.
    let (sink, tail, audit_faulted): (Box<dyn AuditSink + Send>, Option<String>, Arc<AtomicBool>) =
        match &audit_log {
            Some(path) => {
                let (sink, tail) = JsonlAuditSink::open(path, fsync).map_err(CliError::fail)?;
                let faulted = sink.fault_flag();
                (Box::new(sink), tail, faulted)
            }
            None => (Box::new(NullSink), None, Arc::new(AtomicBool::new(false))),
        };
    let mut runtime = WardenRuntime::new(bundle, sink, env!("CARGO_PKG_VERSION"));
    if let Some(tail) = tail {
        runtime.set_chain_tail(tail);
    }
    let mut state = StateSnapshot {
        session: String::from("eval-pipe"),
        ..Default::default()
    };

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let response = handle_line_with_alert(
            &line,
            &mut runtime,
            &mut state,
            &audit_faulted,
            alerter.as_ref(),
        );
        let rendered =
            serde_json::to_string(&response).unwrap_or_else(|_| String::from("{\"ok\":false}"));
        if writeln!(stdout, "{rendered}").is_err() || stdout.flush().is_err() {
            break;
        }
    }
    if let Some(sink) = &alerter {
        // Bounded flush at process exit only (never on the decision hot path).
        sink.wait_idle(Duration::from_millis(250));
    }
    Ok(0)
}

#[cfg(test)]
fn handle_line(
    line: &str,
    runtime: &mut WardenRuntime,
    state: &mut StateSnapshot,
    audit_faulted: &AtomicBool,
) -> Value {
    handle_line_with_alert(line, runtime, state, audit_faulted, None)
}

fn handle_line_with_alert(
    line: &str,
    runtime: &mut WardenRuntime,
    state: &mut StateSnapshot,
    audit_faulted: &AtomicBool,
    alerter: Option<&AlertSink>,
) -> Value {
    let request = match nanowarden_schema::parse_strict_json(line.as_bytes()) {
        Ok(value) => value,
        Err(error) => {
            return error_value(1, "GW-003", &format!("strict JSON: {error}"));
        }
    };
    let Some(action) = request.get("action").and_then(Value::as_str) else {
        return error_value(1, "GW-003", "request requires an `action` field");
    };
    match action {
        "version" => json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
        }),
        "evaluate" => {
            let Some(ctx_value) = request.get("ctx") else {
                return error_value(1, "GW-003", "evaluate requires `ctx`");
            };
            let Some(event_value) = request.get("event") else {
                return error_value(1, "GW-003", "evaluate requires `event`");
            };
            let ctx: EvalContext = match serde_json::from_value(ctx_value.clone()) {
                Ok(ctx) => ctx,
                Err(error) => {
                    return error_value(1, "GW-003", &format!("ctx shape: {error}"));
                }
            };
            let event: Event = match serde_json::from_value(event_value.clone()) {
                Ok(event) => event,
                Err(error) => {
                    return error_value(1, "GW-003", &format!("event shape: {error}"));
                }
            };
            match runtime.evaluate_and_audit(state, &ctx, &event) {
                Ok((decision, _delta, entry)) => {
                    // Bottom line 4: an audit-sink fault routes high-risk
                    // (L3/L4) and confirmation calls to fail-closed GW-016 —
                    // the same policy the gateway enforces. Low-risk calls
                    // may still pass.
                    if audit_faulted.load(Ordering::SeqCst) {
                        let high_risk = matches!(
                            decision.summary_facts.risk_level,
                            Some(RiskLevel::L3 | RiskLevel::L4)
                        );
                        if high_risk || decision.verdict == Verdict::NeedConfirm {
                            return error_value(
                                nanowarden_schema::error::codes::INTERNAL,
                                "GW-016",
                                "audit sink fault — high-risk decision fails closed",
                            );
                        }
                    }
                    if let Some(sink) = alerter {
                        let tool_name = match &event {
                            Event::ToolCall { tool, .. } => tool.as_str(),
                            _ => "event",
                        };
                        let ts = format_utc_iso8601(crate::common::now_ms());
                        if let Some(alert_ev) = AlertEvent::from_decision(
                            "eval_pipe",
                            tool_name,
                            &state.session,
                            ts,
                            &decision,
                        ) {
                            sink.notify(alert_ev);
                        }
                    }
                    json!({
                        "ok": true,
                        "decision": decision,
                        "audit_entry": entry,
                    })
                }
                Err(error) => error_value(
                    error.code_u32(),
                    error.reason_code().as_str(),
                    &error.to_string(),
                ),
            }
        }
        "export_state" => json!({
            "ok": true,
            "state": state,
        }),
        "import_state" => {
            let Some(state_value) = request.get("state") else {
                return error_value(1, "GW-003", "import_state requires `state`");
            };
            match serde_json::from_value::<StateSnapshot>(state_value.clone()) {
                Ok(imported) => {
                    *state = imported;
                    json!({ "ok": true })
                }
                Err(error) => error_value(1, "GW-003", &format!("state shape: {error}")),
            }
        }
        "verify_chain" => {
            let Some(entries_value) = request.get("entries") else {
                return error_value(1, "GW-003", "verify_chain requires `entries`");
            };
            let entries: Vec<AuditEntry> = match serde_json::from_value(entries_value.clone()) {
                Ok(entries) => entries,
                Err(error) => {
                    return error_value(1, "GW-003", &format!("entries shape: {error}"));
                }
            };
            match verify_chain(&entries) {
                ChainVerification::Valid => json!({ "ok": true, "chain_valid": true }),
                ChainVerification::Broken { index } => json!({
                    "ok": true,
                    "chain_valid": false,
                    "broken_at": index,
                }),
            }
        }
        other => error_value(1, "GW-003", &format!("unknown action `{other}`")),
    }
}

fn error_value(code: u32, reason_code: &str, message: &str) -> Value {
    json!({
        "ok": false,
        "error": {
            "code": code,
            "reason_code": reason_code,
            "message": message,
        }
    })
}

struct NullSink;

impl AuditSink for NullSink {
    fn append(&self, _entry: &AuditEntry) {}
}

const HELP_EN: &str = "\
warden eval-pipe — local NDJSON bridge for zero-dependency hosts (advanced)

USAGE:
    warden eval-pipe --policy <path> --registry <path> [--audit-log <path>]
                     [--fsync batch|always] [--alert-webhook <url>]
                     [--alert-format generic|feishu|dingtalk|slack]

Reads one request JSON per line on stdin and writes one response JSON per
line on stdout. Local child-process pipes only — never listens on a port.
ACTIONS:
    {\"action\":\"evaluate\",\"ctx\":{...},\"event\":{...}}
    {\"action\":\"export_state\"} · {\"action\":\"import_state\",\"state\":{...}}
    {\"action\":\"verify_chain\",\"entries\":[...]} · {\"action\":\"version\"}";

const HELP_ZH: &str = "\
warden eval-pipe — 面向零依赖宿主的本地 NDJSON 管道桥（高级）

用法:
    warden eval-pipe --policy <路径> --registry <路径> [--audit-log <路径>]
                     [--fsync batch|always] [--alert-webhook <url>]
                     [--alert-format generic|feishu|dingtalk|slack]

stdin 每行一条请求 JSON，stdout 每行返回一条响应 JSON。
仅限本机子进程 stdin/stdout 管道，绝不监听任何网络端口。
动作:
    {\"action\":\"evaluate\",\"ctx\":{...},\"event\":{...}}
    {\"action\":\"export_state\"} · {\"action\":\"import_state\",\"state\":{...}}
    {\"action\":\"verify_chain\",\"entries\":[...]} · {\"action\":\"version\"}";

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use nanowarden_schema::audit::{AuditEntry, AuditSink};
    use nanowarden_schema::state::CompiledBundle;
    use serde_json::json;

    use crate::common::{load_policy, load_registry};

    /// Test sink that latches the shared fault flag on append, mirroring a
    /// JSONL write failure observed by `JsonlAuditSink`.
    struct FaultFlagSink {
        faulted: Arc<AtomicBool>,
        fail: bool,
    }

    impl AuditSink for FaultFlagSink {
        fn append(&self, _entry: &AuditEntry) {
            if self.fail {
                self.faulted.store(true, Ordering::SeqCst);
            }
        }
    }

    fn runtime_with_sink(faulted: Arc<AtomicBool>, fail: bool) -> WardenRuntime {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let policy = load_policy(&root.join("policies/personal-assistant-v1.json"))
            .expect("default policy loads");
        let registry =
            load_registry(&root.join("policies/personal-assistant-registry.example.json"))
                .expect("default registry loads");
        let bundle = CompiledBundle::single(policy, registry.registry);
        WardenRuntime::new(
            bundle,
            Box::new(FaultFlagSink { faulted, fail }),
            "test-version",
        )
    }

    fn evaluate_request(tool: &str, args: Value) -> String {
        json!({
            "action": "evaluate",
            "ctx": {
                "now_ms": 1796000000000u64,
                "nonce_hex": "11".repeat(16),
                "session_key_hex": "22".repeat(32),
            },
            "event": {
                "type": "tool_call",
                "session": "eval-pipe-fault-test",
                "principal": "device-owner",
                "tool": tool,
                "args": args,
                "source": "trusted",
                "channel": "LocalUser",
            }
        })
        .to_string()
    }

    #[test]
    fn audit_fault_fails_closed_for_high_risk_but_allows_low_risk() {
        // Faulty sink: the first evaluate latches the audit fault flag
        // during append, so high-risk calls must fail closed with GW-016.
        let read_notes = evaluate_request("read_file", json!({ "path": "/tmp/clean_notes.txt" }));
        let faulted = Arc::new(AtomicBool::new(false));
        let mut runtime = runtime_with_sink(Arc::clone(&faulted), true);
        let mut state = StateSnapshot::default();
        let response = handle_line(&read_notes, &mut runtime, &mut state, &faulted);
        assert!(
            faulted.load(Ordering::SeqCst),
            "sink fault flag must be latched"
        );
        assert_eq!(response["ok"], false, "L3 must fail closed: {response}");
        assert_eq!(response["error"]["reason_code"], "GW-016", "{response}");
        assert!(
            response.get("decision").is_none(),
            "fail-closed response carries no decision: {response}"
        );

        // L1 read-only calls may still pass during an audit fault.
        let faulted = Arc::new(AtomicBool::new(false));
        let mut runtime = runtime_with_sink(Arc::clone(&faulted), true);
        let mut state = StateSnapshot::default();
        let weather = evaluate_request("get_weather", json!({ "city": "Hangzhou" }));
        let response = handle_line(&weather, &mut runtime, &mut state, &faulted);
        assert!(faulted.load(Ordering::SeqCst));
        assert_eq!(response["ok"], true, "L1 may pass: {response}");
        assert_eq!(response["decision"]["verdict"], "allow", "{response}");

        // NeedConfirm (L4 delete) fails closed with GW-016, no challenge.
        let faulted = Arc::new(AtomicBool::new(false));
        let mut runtime = runtime_with_sink(Arc::clone(&faulted), true);
        let mut state = StateSnapshot::default();
        let delete = evaluate_request("file_delete", json!({ "path": "~/old.txt" }));
        let response = handle_line(&delete, &mut runtime, &mut state, &faulted);
        assert!(faulted.load(Ordering::SeqCst));
        assert_eq!(response["ok"], false, "{response}");
        assert_eq!(response["error"]["reason_code"], "GW-016", "{response}");
        assert!(
            response.get("decision").is_none(),
            "no confirmation challenge during audit fault: {response}"
        );

        // Healthy sink: the same L3 call is delivered normally.
        let healthy = Arc::new(AtomicBool::new(false));
        let mut runtime = runtime_with_sink(Arc::clone(&healthy), false);
        let mut state = StateSnapshot::default();
        let response = handle_line(&read_notes, &mut runtime, &mut state, &healthy);
        assert_eq!(response["ok"], true, "{response}");
        assert_eq!(response["decision"]["verdict"], "allow", "{response}");
        assert!(!healthy.load(Ordering::SeqCst));
    }
}
