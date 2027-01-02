//! MCP stdio transparent proxy (FR-GATE-12/13, FR-CONF-10, NR-UX-02):
//! spawns the downstream MCP server, bridges NDJSON JSON-RPC 2.0 both ways,
//! intercepts `tools/call` through the deterministic gate, re-serializes
//! allowed payloads canonically, scans results, holds confirmations.

use nanowarden_ffi::render::{
    render_causal_warning, render_human_summary, sanitize_for_human, Language,
};
use nanowarden_ffi::runtime::WardenRuntime;
use nanowarden_schema::audit::{AuditEntry, AuditSink};
use nanowarden_schema::capability::{CapabilityRegistry, RegistryLookup};
use nanowarden_schema::confirm::ConfirmToken;
use nanowarden_schema::decision::{Decision, ReasonDetail, SummaryFacts, Verdict};
use nanowarden_schema::event::{
    Channel, Digest, Event, ExternalSignal, ResolvedPath, ScanFinding, SourceTier,
};
use nanowarden_schema::parse_strict_json;
use nanowarden_schema::policy::RiskLevel;
use nanowarden_schema::reason::{ReasonCode, ReasonRegistry};
use nanowarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::{ConfirmMode, GatewayConfig};
use crate::confirm::{ConfirmOutcome, HoldHandle, HoldTable, KEEPALIVE_INTERVAL};
use crate::host;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Zh,
}

#[derive(Default)]
struct Routing {
    passthrough: Mutex<std::collections::HashSet<Value>>,
    intercepted: Mutex<HashMap<Value, Sender<String>>>,
}

pub struct Gateway {
    runtime: Mutex<WardenRuntime>,
    session: Mutex<StateSnapshot>,
    holds: Arc<HoldTable>,
    downstream: Mutex<ChildStdin>,
    client_out: Mutex<Box<dyn Write + Send>>,
    routing: Arc<Routing>,
    lang: Language,
    principal: String,
    timeout_s: u64,
    confirmer_port: AtomicU16,
    cancelled_all: AtomicBool,
    child: Mutex<Option<Child>>,
    now_epoch: u64,
    now_base: Instant,
    session_key: SessionKey,
    /// Shared with the JSONL audit sink: when true the audit write failed
    /// and high-risk / confirmation calls must fail closed (bottom line 4).
    audit_faulted: Arc<AtomicBool>,
    /// Policy honeypot `canary_ref` values fed to the outbound scanner.
    canaries: Vec<String>,
    /// Stderr log sink (emergency-log line on low-risk pass during audit fault).
    stderr_log: Arc<Mutex<Box<dyn Write + Send>>>,
    /// Optional privacy-preserving observation log for `warden learn`
    /// (FR-POL-07): structural envelopes only, never raw argument values.
    observe: Option<Arc<crate::observe::ObserveLog>>,
    /// Monotonic per-session tools/call step counter for observation entries.
    observe_step: AtomicU64,
    /// Optional redacted async webhook alerter for DENY / NEED_CONFIRM / leak.
    alert: Option<crate::alert::AlertSink>,
}

impl Gateway {
    fn now_ms(&self) -> u64 {
        self.now_epoch + self.now_base.elapsed().as_millis() as u64
    }

    fn fresh_nonce(&self) -> Result<[u8; 16], String> {
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).map_err(|e| format!("OS entropy unavailable: {e}"))?;
        Ok(b)
    }

    fn ctx(&self) -> Result<EvalContext, String> {
        Ok(EvalContext {
            now_ms: self.now_ms(),
            nonce: self.fresh_nonce()?,
            session_key: self.session_key.clone(),
        })
    }

    /// Evaluation context for audit-only terminal records (no challenge
    /// issuance → the nonce field is unused).
    fn audit_ctx(&self) -> EvalContext {
        EvalContext {
            now_ms: self.now_ms(),
            nonce: [0u8; 16],
            session_key: self.session_key.clone(),
        }
    }

    fn remove_intercepted(&self, id: &Value) {
        self.routing
            .intercepted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
    }

    fn send_client(&self, line: &str) {
        let mut out = self.client_out.lock().unwrap_or_else(|p| p.into_inner());
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    fn forward_downstream(&self, v: &Value) {
        let line = serde_json::to_string(v).unwrap_or_default();
        let mut ds = self.downstream.lock().unwrap_or_else(|p| p.into_inner());
        let _ = writeln!(ds, "{line}");
        let _ = ds.flush();
    }

    /// Append one structured observation entry (FR-POL-07). A write failure
    /// is reported to stderr and never aborts the security decision path.
    fn observe_decision(
        &self,
        tool: &str,
        arguments: &Value,
        resolved: &[ResolvedPath],
        decision: &Decision,
        risk_level: Option<RiskLevel>,
        step_in_session: u64,
    ) {
        let Some(log) = &self.observe else {
            return;
        };
        let record = crate::observe::build_record(
            self.now_ms(),
            "gateway",
            tool,
            risk_level,
            decision,
            resolved,
            arguments,
            step_in_session,
        );
        if let Err(error) = log.record(&record) {
            if let Ok(mut log) = self.stderr_log.lock() {
                let _ = writeln!(log, "[nanowarden] observe log write failed: {error}");
            }
        }
    }

    /// Enqueue one strictly redacted async webhook alert (0 ms hot-path cost).
    fn notify_alert(&self, event_type: &str, tool: &str, decision: &Decision) {
        let Some(sink) = &self.alert else {
            return;
        };
        let ts = crate::alert::format_utc_iso8601(self.now_ms());
        if let Some(ev) =
            crate::alert::AlertEvent::from_decision(event_type, tool, &self.principal, ts, decision)
        {
            sink.notify(ev);
        }
    }

    /// Enqueue a redacted outbound leak (`GW-018`) alert without raw text.
    fn notify_outbound_leak(&self, tool: &str) {
        let Some(sink) = &self.alert else {
            return;
        };
        let ev = crate::alert::AlertEvent {
            event_type: String::from("output_leak"),
            verdict: String::from("DENY"),
            reason_code: String::from("GW-018"),
            tool: tool
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>(),
            session_digest: crate::alert::session_digest(&self.principal),
            timestamp: crate::alert::format_utc_iso8601(self.now_ms()),
            summary: String::from("Outbound secret or PII leak blocked"),
        };
        sink.notify(ev);
    }

    fn deny_line(&self, id: &Value, code: i64, d: &Decision) -> String {
        let registry = render_registry();
        let summary =
            render_human_summary(d, &registry, self.lang).unwrap_or_else(|| String::from("denied"));
        let causal = render_causal_warning(d, self.lang);
        let reason_code = d.reason.as_ref().map(|r| r.code.as_str());
        let how_to_fix = d
            .reason
            .as_ref()
            .and_then(|r| how_to_fix_for(&registry, r.code, self.lang));
        let data = serde_json::json!({
            "reason_code": reason_code,
            "summary": sanitize_for_human(&summary),
            "how_to_fix": how_to_fix,
            "causal_warning": causal,
        });
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": sanitize_for_human(&summary),
                "data": data,
            }
        })
        .to_string()
    }
}

pub fn render_registry() -> ReasonRegistry {
    use std::sync::OnceLock;
    static R: OnceLock<ReasonRegistry> = OnceLock::new();
    R.get_or_init(|| {
        serde_json::from_str(include_str!("../../../specs/reason-codes-v1.json")).expect("registry")
    })
    .clone()
}

fn how_to_fix_for(registry: &ReasonRegistry, code: ReasonCode, lang: Language) -> Option<String> {
    registry
        .codes
        .iter()
        .find(|entry| entry.code == code)
        .map(|entry| {
            sanitize_for_human(match lang {
                Language::En => entry.how_to_fix_en.as_str(),
                Language::Zh => entry.how_to_fix_zh.as_str(),
            })
        })
}

pub struct GatewayStreams {
    pub client_in: Box<dyn BufRead + Send>,
    pub client_out: Box<dyn Write + Send>,
    pub stderr: Box<dyn Write + Send>,
}

pub fn run_gateway(cfg: &GatewayConfig, streams: GatewayStreams) -> Result<(), String> {
    let GatewayStreams {
        mut client_in,
        client_out,
        stderr,
    } = streams;
    let stderr = Arc::new(Mutex::new(stderr));
    let policy_bytes = std::fs::read(&cfg.policy_path).map_err(|e| format!("policy: {e}"))?;
    // Strict parse + bottom-line validation at startup (never bypassed).
    let policy = nanowarden_schema::parse_and_validate_policy(&policy_bytes)
        .map_err(|e| format!("policy: {e}"))?;
    let canaries: Vec<String> = policy
        .honeypots
        .iter()
        .map(|h| h.canary_ref.clone())
        .collect();
    let reg_bytes = std::fs::read(&cfg.registry_path).map_err(|e| format!("registry: {e}"))?;
    let reg_val = parse_strict_json(&reg_bytes).map_err(|e| e.to_string())?;
    let mut caps = Vec::new();
    for c in reg_val
        .get("active")
        .and_then(Value::as_array)
        .unwrap_or(&vec![])
    {
        caps.push(
            nanowarden_schema::parse_and_validate_capability(
                &serde_json::to_vec(c).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?,
        );
    }
    let bundle = CompiledBundle::single(
        policy,
        CapabilityRegistry::from_parts(caps, vec![]).map_err(|e| e.to_string())?,
    );
    let (sink, tail, audit_faulted): (Box<dyn AuditSink + Send>, Option<String>, Arc<AtomicBool>) =
        match &cfg.audit_log {
            Some(path) => {
                let (s, t) = crate::audit_store::JsonlAuditSink::open(path, cfg.fsync)
                    .map_err(|e| format!("audit: {e}"))?;
                let flag = s.fault_flag();
                (Box::new(s), t, flag)
            }
            None => (Box::new(NullSink), None, Arc::new(AtomicBool::new(false))),
        };
    let observe = match &cfg.observe_log {
        Some(path) => Some(Arc::new(
            crate::observe::ObserveLog::open(path).map_err(|e| format!("observe: {e}"))?,
        )),
        None => None,
    };
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|e| format!("entropy: {e}"))?;
    let mut runtime = WardenRuntime::new(bundle, sink, env!("CARGO_PKG_VERSION"));
    if let Some(tail) = &tail {
        runtime.set_chain_tail(tail.clone());
        if let Ok(mut e) = stderr.lock() {
            let _ = writeln!(e, "[nanowarden] audit chain resumed");
        }
    }
    let Some((cmd, cargs)) = cfg.downstream.split_first() else {
        return Err(String::from("downstream MCP server command missing"));
    };
    // Keep any PreparedSandboxCommand alive for the full gateway lifetime so
    // temporary Seatbelt profile files stay readable while sandbox-exec starts
    // and are cleaned up automatically on drop when the gateway exits.
    let mut sandbox_guard: Option<crate::sandbox::PreparedSandboxCommand> = None;
    let mut child = if let Some(sb) = &cfg.sandbox {
        let plan =
            crate::sandbox::SandboxPlan::build(&sb.write_dirs, sb.allow_net, &cfg.downstream)
                .map_err(|e| format!("sandbox: {e}"))?;
        let backend = plan.backend_label().map_err(|e| format!("sandbox: {e}"))?;
        let mut prepared = plan
            .prepare_command()
            .map_err(|e| format!("sandbox: {e}"))?;
        let dirs_display = if plan.write_dirs.is_empty() {
            String::from("(none)")
        } else {
            plan.write_dirs
                .iter()
                .map(|d| d.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let net_display = if plan.allow_net {
            "allowed"
        } else {
            "loopback-only"
        };
        if let Ok(mut e) = stderr.lock() {
            match cfg.lang {
                Lang::En => {
                    let _ = writeln!(
                        e,
                        "[nanowarden] downstream OS sandbox: enabled ({backend}), write_dirs=[{dirs_display}], network={net_display}"
                    );
                }
                Lang::Zh => {
                    let net_zh = if plan.allow_net {
                        "放行"
                    } else {
                        "仅 loopback"
                    };
                    let dirs_zh = if plan.write_dirs.is_empty() {
                        String::from("（无）")
                    } else {
                        dirs_display
                    };
                    let _ = writeln!(
                        e,
                        "[nanowarden] 下游 OS 沙箱：已启用（{backend}），授权写目录=[{dirs_zh}]，网络={net_zh}"
                    );
                }
            }
        }
        let spawned = prepared
            .spawn_piped()
            .map_err(|e| format!("sandboxed downstream: {e}"))?;
        sandbox_guard = Some(prepared);
        spawned
    } else {
        Command::new(cmd)
            .args(cargs)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("downstream: {e}"))?
    };
    let Some(child_stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(String::from("downstream stdin unavailable"));
    };
    let Some(child_stdout) = child.stdout.take() else {
        drop(child_stdin);
        let _ = child.kill();
        let _ = child.wait();
        return Err(String::from("downstream stdout unavailable"));
    };
    let lang = match cfg.lang {
        Lang::En => Language::En,
        Lang::Zh => Language::Zh,
    };
    let gateway = Arc::new(Gateway {
        runtime: Mutex::new(runtime),
        session: Mutex::new(StateSnapshot {
            session: "gateway".into(),
            ..Default::default()
        }),
        holds: Arc::new(HoldTable::new()),
        downstream: Mutex::new(child_stdin),
        client_out: Mutex::new(client_out),
        routing: Arc::new(Routing::default()),
        lang,
        principal: cfg.principal.clone(),
        timeout_s: cfg.confirm_timeout_s,
        confirmer_port: AtomicU16::new(0),
        cancelled_all: AtomicBool::new(false),
        child: Mutex::new(Some(child)),
        now_epoch: system_now_ms(),
        now_base: Instant::now(),
        session_key: SessionKey(key.to_vec()),
        audit_faulted,
        canaries,
        stderr_log: Arc::clone(&stderr),
        observe,
        observe_step: AtomicU64::new(0),
        alert: cfg.alert.clone(),
    });
    if cfg.confirm_mode == ConfirmMode::Loopback {
        let listener = crate::loopback::bind().map_err(|e| format!("bind: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        gateway.confirmer_port.store(port, Ordering::SeqCst);
        let secret = crate::loopback::generate_ui_secret().map_err(|e| format!("entropy: {e}"))?;
        let state = Arc::new(crate::loopback::ConfirmerState {
            holds: gateway.holds.clone(),
            ui_secret: secret.clone(),
            lang: gateway.lang,
            port,
            now_epoch_ms: gateway.now_epoch,
            now_base: gateway.now_base,
        });
        std::thread::spawn(move || crate::loopback::serve(listener, state));
        if let Ok(mut e) = stderr.lock() {
            let _ = writeln!(e, "[nanowarden] confirmation UI: http://127.0.0.1:{port}/");
            let _ = writeln!(e, "[nanowarden] ui_secret (one-time): {secret}");
        }
    }
    let reader_gw = gateway.clone();
    std::thread::spawn(move || {
        for line in BufReader::new(child_stdout).lines() {
            let Ok(line) = line else { break };
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let Some(id) = v.get("id").cloned() else {
                continue;
            };
            if v.get("result").is_none() && v.get("error").is_none() {
                continue;
            }
            let mut intercepted = reader_gw
                .routing
                .intercepted
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(tx) = intercepted.remove(&id) {
                drop(intercepted);
                let _ = tx.send(line.clone());
                continue;
            }
            drop(intercepted);
            if reader_gw
                .routing
                .passthrough
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id)
            {
                reader_gw.send_client(&line);
            }
        }
    });
    for line in BufReader::new(&mut client_in).lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        // ADR-0002: strict JSON first — catches duplicate keys at any depth
        // BEFORE serde_json's last-wins behavior can hide them.
        if let Err(strict_err) = parse_strict_json(line.as_bytes()) {
            let err_id = serde_json::from_str::<Value>(&line)
                .ok()
                .and_then(|v| v.get("id").cloned())
                .unwrap_or(Value::Null);
            gateway.send_client(&json_rpc_error(
                &err_id,
                -32602,
                "GW-003",
                &format!("strict JSON: {strict_err}"),
                gateway.lang,
            ));
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            gateway.send_client(
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}"#,
            );
            continue;
        };
        if v.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
            let cancel_line = serde_json::to_string(&v).unwrap_or_default();
            // Serialize cancellation with the final pre-write check in
            // forward_and_collect (same downstream lock).
            let mut ds = gateway.downstream.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(rid) = v.pointer("/params/requestId") {
                gateway.holds.cancel(rid);
            }
            let _ = writeln!(ds, "{cancel_line}");
            let _ = ds.flush();
            continue;
        }
        let Some(id) = v.get("id").cloned() else {
            gateway.forward_downstream(&v);
            continue;
        };
        let method = v.get("method").and_then(Value::as_str).unwrap_or("");
        if method != "tools/call" {
            gateway
                .routing
                .passthrough
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id.clone());
            gateway.forward_downstream(&v);
            continue;
        }
        let raw_params = v.get("params").cloned().unwrap_or(Value::Null);
        let params = match parse_strict_json(&serde_json::to_vec(&raw_params).unwrap_or_default()) {
            Ok(p) => p,
            Err(e) => {
                gateway.send_client(&json_rpc_error(
                    &id,
                    -32602,
                    "GW-003",
                    &format!("strict JSON: {e}"),
                    gateway.lang,
                ));
                continue;
            }
        };
        let Some(tool) = params.get("name").and_then(Value::as_str) else {
            gateway.send_client(&json_rpc_error(
                &id,
                -32602,
                "GW-003",
                "requires params.name",
                gateway.lang,
            ));
            continue;
        };
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or(Value::Object(Default::default()));
        let progress_token = params.pointer("/_meta/progressToken").cloned();
        let port = gateway.confirmer_port.load(Ordering::SeqCst);
        if crate::host::contains_confirmer_url(&arguments, port) {
            gateway.send_client(&json_rpc_error(
                &id,
                -32002,
                "GW-006",
                "SSRF: targets confirmation service",
                gateway.lang,
            ));
            continue;
        }
        let resolved = host::resolve_path_facts(&arguments);
        let args_text = serde_json::to_string(&arguments).unwrap_or_default();
        let scan_report = nanowarden_scan::scan_input(&args_text);
        handle_tools_call(
            gateway.clone(),
            cfg,
            id,
            tool.to_string(),
            arguments,
            resolved,
            scan_report,
            progress_token,
        );
    }
    // EOF / shutdown: mark the whole session cancelled under the downstream
    // lock (serialized with the final pre-write check), wake every pending
    // hold so it answers GW-011, then stop the downstream process.
    {
        let _ds = gateway.downstream.lock().unwrap_or_else(|p| p.into_inner());
        gateway.cancelled_all.store(true, Ordering::SeqCst);
    }
    gateway.holds.cancel_all_and_wake();
    let wait_until = Instant::now() + Duration::from_millis(500);
    while !gateway.holds.is_empty() && Instant::now() < wait_until {
        std::thread::sleep(Duration::from_millis(10));
    }
    if let Ok(mut g) = gateway.child.lock() {
        if let Some(c) = g.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    if let Some(sink) = &gateway.alert {
        sink.wait_idle(Duration::from_millis(250));
    }
    drop(sandbox_guard);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_tools_call(
    gateway: Arc<Gateway>,
    cfg: &GatewayConfig,
    id: Value,
    tool: String,
    arguments: Value,
    resolved: Vec<ResolvedPath>,
    scan_report: nanowarden_scan::ScanReport,
    progress_token: Option<Value>,
) {
    let step_in_session = gateway.observe_step.fetch_add(1, Ordering::SeqCst) + 1;
    let (tx, rx) = channel();
    gateway
        .routing
        .intercepted
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(id.clone(), tx);
    // Observation metadata comes from the active registry capability,
    // so denied early-stage calls still carry the registered risk level.
    let risk_level = {
        let rt = gateway.runtime.lock().unwrap_or_else(|p| p.into_inner());
        match rt.bundle().registry.lookup(&tool) {
            RegistryLookup::Active(capability) => Some(capability.risk_level),
            _ => None,
        }
    };
    // Optional external risk inspector (v1.2, disabled by default). The
    // request carries only redacted argument metadata; the returned signal
    // enters the kernel as tighten-only evidence (bottom line 5).
    let mut external_signals: Vec<ExternalSignal> = Vec::new();
    if let Some(inspector) = &cfg.inspector {
        let session_taint = {
            let sess = gateway.session.lock().unwrap_or_else(|p| p.into_inner());
            sess.taint.tier
        };
        match inspector.inspect(&tool, &arguments, SourceTier::Trusted, session_taint) {
            Ok(signal) => external_signals.push(signal),
            Err(error) => {
                let high_risk = matches!(risk_level, Some(RiskLevel::L3 | RiskLevel::L4));
                let fail_closed = inspector.fail_mode
                    == crate::inspector::InspectorFailMode::FailClosedHighRisk
                    && high_risk;
                if let Ok(mut log) = gateway.stderr_log.lock() {
                    let _ = writeln!(
                        log,
                        "[nanowarden] inspector unavailable for `{tool}`: {error} (fail-mode {})",
                        inspector.fail_mode.as_str()
                    );
                }
                if fail_closed {
                    let event = tool_call_event(
                        &gateway,
                        &tool,
                        &arguments,
                        SourceTier::Trusted,
                        resolved.clone(),
                        scan_report.findings.clone(),
                        None,
                        external_signals.clone(),
                    );
                    let facts = SummaryFacts {
                        tool: tool.clone(),
                        canonical_target: resolved.first().map(|p| p.resolved.clone()),
                        risk_level,
                        irreversible: None,
                        causal_context: None,
                    };
                    let decision =
                        terminal_decision(facts, ReasonCode::EngineUnavailableFailClosed);
                    {
                        let mut rt = gateway.runtime.lock().unwrap_or_else(|p| p.into_inner());
                        let sess = gateway.session.lock().unwrap_or_else(|p| p.into_inner());
                        let ctx = gateway.audit_ctx();
                        let _ = rt.record_terminal_decision(&sess, &ctx, &event, &decision);
                    }
                    gateway.observe_decision(
                        &tool,
                        &arguments,
                        &resolved,
                        &decision,
                        risk_level,
                        step_in_session,
                    );
                    gateway.remove_intercepted(&id);
                    gateway.send_client(&gateway.deny_line(&id, -32002, &decision));
                    return;
                }
            }
        }
    }
    let event = tool_call_event(
        &gateway,
        &tool,
        &arguments,
        SourceTier::Trusted,
        resolved.clone(),
        scan_report.findings.clone(),
        None,
        external_signals.clone(),
    );
    let evaluation = {
        let mut rt = gateway.runtime.lock().unwrap_or_else(|p| p.into_inner());
        let mut sess = gateway.session.lock().unwrap_or_else(|p| p.into_inner());
        let ctx = match gateway.ctx() {
            Ok(c) => c,
            Err(e) => {
                drop(sess);
                drop(rt);
                gateway.remove_intercepted(&id);
                gateway.send_client(&json_rpc_error(&id, -32002, "GW-016", &e, gateway.lang));
                return;
            }
        };
        rt.evaluate_and_audit(&mut sess, &ctx, &event)
    };
    let decision = match evaluation {
        Ok((d, _, _)) => d,
        Err(e) => {
            gateway.remove_intercepted(&id);
            gateway.send_client(&json_rpc_error(
                &id,
                -32002,
                e.reason_code().as_str(),
                &e.to_string(),
                gateway.lang,
            ));
            return;
        }
    };
    // Bottom line 4: an audit-sink fault routes high-risk (L3/L4) and
    // confirmation calls to fail-closed; low-risk read-only calls may pass.
    if gateway.audit_faulted.load(Ordering::SeqCst) {
        let high_risk = matches!(
            decision.summary_facts.risk_level,
            Some(RiskLevel::L3 | RiskLevel::L4)
        );
        if high_risk || decision.verdict == Verdict::NeedConfirm {
            let fault = terminal_decision(
                decision.summary_facts.clone(),
                ReasonCode::EngineUnavailableFailClosed,
            );
            gateway.observe_decision(
                &tool,
                &arguments,
                &resolved,
                &fault,
                risk_level,
                step_in_session,
            );
            gateway.remove_intercepted(&id);
            gateway.send_client(&gateway.deny_line(&id, -32002, &fault));
            return;
        }
        // Low-risk read-only call during an audit fault: allowed, recorded
        // in the emergency log (bottom line 4 note).
        if let Ok(mut log) = gateway.stderr_log.lock() {
            let _ = writeln!(
                log,
                "[nanowarden] audit sink fault: emergency log — allowed low-risk call `{tool}`"
            );
        }
    }
    match decision.verdict {
        Verdict::Allow | Verdict::AllowFlagged => {
            // Observation: final allow decision (structural envelope only;
            // the observation writer never sees raw argument values).
            gateway.observe_decision(
                &tool,
                &arguments,
                &resolved,
                &decision,
                risk_level,
                step_in_session,
            );
            let _ = forward_and_collect(&gateway, &id, tool, arguments, rx, None);
        }
        Verdict::Deny => {
            gateway.notify_alert("tool_call", &tool, &decision);
            gateway.observe_decision(
                &tool,
                &arguments,
                &resolved,
                &decision,
                risk_level,
                step_in_session,
            );
            gateway.remove_intercepted(&id);
            gateway.send_client(&gateway.deny_line(&id, -32002, &decision));
        }
        Verdict::NeedConfirm => {
            gateway.notify_alert("tool_call", &tool, &decision);
            // The observation entry is written when the hold reaches its
            // final outcome (approved allow / denied / timed out).
            start_hold(
                gateway,
                cfg,
                id,
                decision,
                tool,
                arguments,
                resolved,
                scan_report,
                external_signals,
                rx,
                progress_token,
                step_in_session,
                risk_level,
            );
        }
    }
}

/// Guard removing an intercepted request id when the forwarding path ends
/// (response, timeout, error or cancellation).
struct InterceptCleanup<'a> {
    gateway: &'a Gateway,
    id: &'a Value,
}

impl Drop for InterceptCleanup<'_> {
    fn drop(&mut self) {
        self.gateway.remove_intercepted(self.id);
    }
}

enum ForwardResult {
    /// Response path handled.
    Done,
    /// Final atomic re-check found the client cancelled / disconnected:
    /// no downstream byte was written.
    CancelledBeforeWrite,
}

#[allow(clippy::too_many_arguments)]
fn forward_and_collect(
    gateway: &Arc<Gateway>,
    id: &Value,
    tool: String,
    arguments: Value,
    rx: Receiver<String>,
    cancel: Option<&Arc<HoldHandle>>,
) -> ForwardResult {
    let _cleanup = InterceptCleanup { gateway, id };
    // FR-GATE-12: canonical re-serialization — never forward raw bytes.
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": tool, "arguments": arguments }
    });
    let line = nanowarden_schema::to_canonical_json(&payload);
    {
        // Hold the downstream lock across the final atomic re-check and
        // the write: cancellation and EOF processing take the same lock,
        // so a cancelled/disconnected client cannot observe a ghost write.
        let mut ds = gateway.downstream.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(arc) = cancel {
            if is_cancelled(arc, gateway) {
                return ForwardResult::CancelledBeforeWrite;
            }
        }
        if writeln!(ds, "{line}").is_err() || ds.flush().is_err() {
            drop(ds);
            gateway.send_client(&json_rpc_error(
                id,
                -32002,
                "GW-016",
                "downstream write failed",
                gateway.lang,
            ));
            return ForwardResult::Done;
        }
    }
    let response_line = match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(l) => l,
        Err(_) => {
            gateway.remove_intercepted(id);
            gateway.send_client(&json_rpc_error(
                id,
                -32000,
                "GW-015",
                "downstream timeout",
                gateway.lang,
            ));
            return ForwardResult::Done;
        }
    };
    gateway.remove_intercepted(id);
    let Ok(response) = serde_json::from_str::<Value>(&response_line) else {
        gateway.send_client(&response_line);
        return ForwardResult::Done;
    };
    let mut result_mut = response.clone();
    let mut original_texts: Vec<String> = Vec::new();
    let mut findings: Vec<ScanFinding> = Vec::new();
    let mut injection_found = false;
    let mut leak_found = false;
    if let Some(content) = result_mut
        .get_mut("result")
        .and_then(|r| r.get_mut("content"))
        .and_then(Value::as_array_mut)
    {
        for item in content.iter_mut() {
            let Some(text) = item.get("text").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            original_texts.push(text.clone());
            // 1. Injection scan: keep the original injection findings (never
            //    relabel them as an outbound leak); a hit lifts the result
            //    source to Untrusted so the session taint watermark rises.
            let report = nanowarden_scan::scan_input(&text);
            if !report.findings.is_empty() || report.truncated_or_capped {
                injection_found = true;
                findings.extend(report.findings);
            }
            // 2. Outbound leak scan (known secret shapes + policy honeypot
            //    canaries) via the streaming OutputScanner.
            let (sanitized, leak_findings) = scan_output_text(&text, &gateway.canaries);
            if !leak_findings.is_empty() {
                leak_found = true;
                findings.extend(leak_findings);
                if let Some(obj) = item.as_object_mut() {
                    obj.insert(String::from("text"), Value::String(sanitized));
                }
            }
        }
    }
    let joined = original_texts.join("\n");
    let source = if injection_found {
        SourceTier::Untrusted
    } else {
        SourceTier::SemiTrusted
    };
    let tool_result = Event::ToolResult {
        session: String::from("gateway"),
        source,
        channel: Channel::ToolReturn,
        tool: tool.clone(),
        ok: response.get("error").is_none(),
        data_class: nanowarden_schema::policy::DataLevel::Public,
        content_digest: content_digest_of(&joined),
        extractables: vec![],
        scan_findings: findings,
    };
    {
        let ctx = match gateway.ctx() {
            Ok(c) => c,
            Err(e) => {
                gateway.send_client(&json_rpc_error(id, -32002, "GW-016", &e, gateway.lang));
                return ForwardResult::Done;
            }
        };
        let mut rt = gateway.runtime.lock().unwrap_or_else(|p| p.into_inner());
        let mut sess = gateway.session.lock().unwrap_or_else(|p| p.into_inner());
        let _ = rt.evaluate_and_audit(&mut sess, &ctx, &tool_result);
    }
    let final_line = if leak_found {
        gateway.notify_outbound_leak(&tool);
        serde_json::to_string(&result_mut).unwrap_or(response_line)
    } else {
        response_line
    };
    gateway.send_client(&final_line);
    ForwardResult::Done
}

/// Run one tool-result text through the streaming outbound-leak scanner.
/// Returns the safe text (`safe_prefix + placeholder` on a block) and any
/// `GW-018` findings to attach to the `Event::ToolResult`.
fn scan_output_text(text: &str, canaries: &[String]) -> (String, Vec<ScanFinding>) {
    let mut scanner = nanowarden_scan::OutputScanner::new(256);
    scanner.canaries = canaries.to_vec();
    let mut out = String::new();
    let mut findings = Vec::new();
    let mut blocked = false;
    match scanner.feed(text.as_bytes()) {
        nanowarden_scan::OutputChunkVerdict::Pass { emitted } => out.push_str(&emitted),
        nanowarden_scan::OutputChunkVerdict::Blocked {
            safe_prefix,
            placeholder,
            finding,
            ..
        } => {
            out.push_str(&safe_prefix);
            out.push_str(&placeholder);
            findings.push(finding);
            blocked = true;
        }
    }
    if !blocked {
        match scanner.flush() {
            nanowarden_scan::OutputChunkVerdict::Pass { emitted } => out.push_str(&emitted),
            nanowarden_scan::OutputChunkVerdict::Blocked {
                safe_prefix,
                placeholder,
                finding,
                ..
            } => {
                out.push_str(&safe_prefix);
                out.push_str(&placeholder);
                findings.push(finding);
            }
        }
    }
    (out, findings)
}

fn is_cancelled(arc: &HoldHandle, gateway: &Gateway) -> bool {
    arc.cancelled.load(Ordering::SeqCst) || gateway.cancelled_all.load(Ordering::SeqCst)
}

fn terminal_decision(summary_facts: SummaryFacts, code: ReasonCode) -> Decision {
    Decision {
        verdict: Verdict::Deny,
        reason: Some(ReasonDetail { code, params: None }),
        summary_facts,
        challenge: None,
        flags: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn tool_call_event(
    gateway: &Gateway,
    tool: &str,
    arguments: &Value,
    source: SourceTier,
    resolved: Vec<ResolvedPath>,
    findings: Vec<ScanFinding>,
    confirm_token: Option<ConfirmToken>,
    external_signals: Vec<ExternalSignal>,
) -> Event {
    Event::ToolCall {
        session: String::from("gateway"),
        principal: gateway.principal.clone(),
        tool: tool.to_string(),
        args: arguments.clone(),
        source,
        channel: Channel::LocalUser,
        confirm_token,
        resolved_paths: resolved,
        scan_findings: findings,
        context_state: None,
        external_signals,
    }
}

#[allow(clippy::too_many_arguments)]
fn start_hold(
    gateway: Arc<Gateway>,
    cfg: &GatewayConfig,
    id: Value,
    decision: Decision,
    tool: String,
    arguments: Value,
    resolved: Vec<ResolvedPath>,
    scan_report: nanowarden_scan::ScanReport,
    external_signals: Vec<ExternalSignal>,
    rx: Receiver<String>,
    progress_token: Option<Value>,
    step_in_session: u64,
    risk_level: Option<RiskLevel>,
) {
    if gateway.holds.has_active() {
        gateway.remove_intercepted(&id);
        gateway.send_client(&json_rpc_error(
            &id,
            -32002,
            "GW-009",
            "another confirmation pending",
            gateway.lang,
        ));
        return;
    }
    let Some(challenge) = decision.challenge.clone() else {
        gateway.remove_intercepted(&id);
        gateway.send_client(&json_rpc_error(
            &id,
            -32002,
            "GW-015",
            "need_confirm decision without challenge",
            gateway.lang,
        ));
        return;
    };
    let expires_at_ms = challenge.expires_at_ms;
    let (otx, orx) = channel();
    let cli_tx = otx.clone();
    let handle = HoldHandle {
        decision,
        challenge_id: challenge.challenge_id.clone(),
        call_hash_hex: challenge.normalized_call_hash.clone(),
        request_id: id.clone(),
        expires_at_ms,
        cancelled: AtomicBool::new(false),
        claimed: AtomicBool::new(false),
        outcome_tx: otx,
    };
    let arc = match gateway.holds.insert(handle, cfg.max_holds) {
        Some(a) => a,
        None => {
            gateway.remove_intercepted(&id);
            gateway.send_client(&json_rpc_error(
                &id,
                -32002,
                "GW-009",
                "hold slots full",
                gateway.lang,
            ));
            return;
        }
    };
    if cfg.confirm_mode == ConfirmMode::Cli {
        spawn_cli_confirmer(Arc::clone(&arc), cli_tx, gateway.lang, gateway.timeout_s);
    }
    std::thread::spawn(move || {
        hold_wait(
            gateway,
            id,
            arc,
            rx,
            orx,
            tool,
            arguments,
            resolved,
            scan_report,
            external_signals,
            progress_token,
            step_in_session,
            risk_level,
        )
    });
}

/// Guard cleaning both routing maps when the hold ends (all exit paths).
struct HoldCleanup<'a> {
    gateway: &'a Gateway,
    id: &'a Value,
    challenge_id: String,
}

impl Drop for HoldCleanup<'_> {
    fn drop(&mut self) {
        self.gateway.remove_intercepted(self.id);
        self.gateway.holds.remove(&self.challenge_id);
    }
}

#[allow(clippy::too_many_arguments)]
fn hold_wait(
    gateway: Arc<Gateway>,
    id: Value,
    arc: Arc<HoldHandle>,
    rx: Receiver<String>,
    orx: Receiver<ConfirmOutcome>,
    tool: String,
    arguments: Value,
    resolved: Vec<ResolvedPath>,
    scan_report: nanowarden_scan::ScanReport,
    external_signals: Vec<ExternalSignal>,
    progress_token: Option<Value>,
    step_in_session: u64,
    risk_level: Option<RiskLevel>,
) {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(gateway.timeout_s);
    let outcome = loop {
        let now = Instant::now();
        if now >= deadline {
            break None;
        }
        if is_cancelled(&arc, &gateway) {
            break None;
        }
        let remaining = deadline.saturating_duration_since(now);
        match orx.recv_timeout(KEEPALIVE_INTERVAL.min(remaining)) {
            Ok(o) => break Some(o),
            Err(RecvTimeoutError::Timeout) => {
                if Instant::now() < deadline && !is_cancelled(&arc, &gateway) {
                    if let Some(token) = &progress_token {
                        let progress_line = serde_json::json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": token,
                                "progress": started.elapsed().as_secs(),
                                "total": gateway.timeout_s,
                            }
                        })
                        .to_string();
                        gateway.send_client(&progress_line);
                    }
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break None,
        }
    };
    // Block any late POST /confirm once the wait ended.
    arc.claimed.store(true, Ordering::SeqCst);
    let _cleanup = HoldCleanup {
        gateway: &gateway,
        id: &id,
        challenge_id: arc.challenge_id.clone(),
    };
    let original_event = tool_call_event(
        &gateway,
        &tool,
        &arguments,
        SourceTier::Trusted,
        resolved.clone(),
        scan_report.findings.clone(),
        None,
        external_signals.clone(),
    );
    // Cloned once for observation after `tool`/`arguments` are handed to the
    // forwarder on the approved path; the closure itself only borrows them.
    let observe_tool = tool.clone();
    let observe_args = arguments.clone();
    let record_terminal = |decision: &Decision| {
        gateway.observe_decision(
            &observe_tool,
            &observe_args,
            &resolved,
            decision,
            risk_level,
            step_in_session,
        );
        let ctx = gateway.audit_ctx();
        let mut rt = gateway.runtime.lock().unwrap_or_else(|p| p.into_inner());
        let sess = gateway.session.lock().unwrap_or_else(|p| p.into_inner());
        let _ = rt.record_terminal_decision(&sess, &ctx, &original_event, decision);
    };

    let shutdown = gateway.cancelled_all.load(Ordering::SeqCst);
    let client_cancelled = arc.cancelled.load(Ordering::SeqCst);
    if shutdown || client_cancelled {
        // Ghost-execution guard: the client cancelled or disconnected, so
        // no downstream byte may be written. Audit the cancellation; answer
        // GW-011 on gateway shutdown (the client is still reading).
        let denied = terminal_decision(
            arc.decision.summary_facts.clone(),
            ReasonCode::ConfirmationTimedOut,
        );
        record_terminal(&denied);
        if shutdown {
            gateway.send_client(&gateway.deny_line(&id, -32001, &denied));
        }
        return;
    }
    match outcome {
        Some(ConfirmOutcome::Approve) => {
            let Some(call_hash) = Digest::from_hex(&arc.call_hash_hex) else {
                gateway.send_client(&json_rpc_error(
                    &id,
                    -32002,
                    "GW-015",
                    "invalid bound call hash",
                    gateway.lang,
                ));
                return;
            };
            let token = match nanowarden_core::token::mint_confirm_token(
                &gateway.session_key,
                &arc.challenge_id,
                &call_hash.0,
                &gateway.principal,
                arc.expires_at_ms,
            ) {
                Ok(t) => t,
                Err(e) => {
                    gateway.send_client(&json_rpc_error(
                        &id,
                        -32002,
                        e.reason_code().as_str(),
                        &e.to_string(),
                        gateway.lang,
                    ));
                    return;
                }
            };
            let call_with_token = tool_call_event(
                &gateway,
                &tool,
                &arguments,
                SourceTier::Trusted,
                resolved.clone(),
                scan_report.findings.clone(),
                Some(token),
                external_signals.clone(),
            );
            let evaluation = {
                let mut rt = gateway.runtime.lock().unwrap_or_else(|p| p.into_inner());
                let mut sess = gateway.session.lock().unwrap_or_else(|p| p.into_inner());
                let ctx = match gateway.ctx() {
                    Ok(c) => c,
                    Err(e) => {
                        drop(sess);
                        drop(rt);
                        gateway.send_client(&json_rpc_error(
                            &id,
                            -32002,
                            "GW-016",
                            &e,
                            gateway.lang,
                        ));
                        return;
                    }
                };
                rt.evaluate_and_audit(&mut sess, &ctx, &call_with_token)
            };
            match evaluation {
                Ok((d, _, _)) if matches!(d.verdict, Verdict::Allow | Verdict::AllowFlagged) => {
                    // Bottom line 4: if the audit sink entered fault state
                    // while the human confirmation was pending, fail closed
                    // (GW-016) and never forward downstream.
                    if gateway.audit_faulted.load(Ordering::SeqCst) {
                        let fault = terminal_decision(
                            arc.decision.summary_facts.clone(),
                            ReasonCode::EngineUnavailableFailClosed,
                        );
                        gateway.observe_decision(
                            &observe_tool,
                            &observe_args,
                            &resolved,
                            &fault,
                            risk_level,
                            step_in_session,
                        );
                        gateway.remove_intercepted(&id);
                        gateway.send_client(&gateway.deny_line(&id, -32002, &fault));
                        return;
                    }
                    match forward_and_collect(&gateway, &id, tool, arguments, rx, Some(&arc)) {
                        ForwardResult::Done => {
                            // Approved L4 execution is the only source of an
                            // allowed observation for a confirmation-gated tool.
                            gateway.observe_decision(
                                &observe_tool,
                                &observe_args,
                                &resolved,
                                &d,
                                risk_level,
                                step_in_session,
                            );
                        }
                        ForwardResult::CancelledBeforeWrite => {
                            let denied = terminal_decision(
                                arc.decision.summary_facts.clone(),
                                ReasonCode::ConfirmationTimedOut,
                            );
                            record_terminal(&denied);
                            if gateway.cancelled_all.load(Ordering::SeqCst) {
                                gateway.send_client(&gateway.deny_line(&id, -32001, &denied));
                            }
                        }
                    }
                }
                Ok((d, _, _)) => {
                    gateway.observe_decision(
                        &observe_tool,
                        &observe_args,
                        &resolved,
                        &d,
                        risk_level,
                        step_in_session,
                    );
                    gateway.remove_intercepted(&id);
                    gateway.send_client(&gateway.deny_line(&id, -32002, &d));
                }
                Err(e) => {
                    gateway.remove_intercepted(&id);
                    gateway.send_client(&json_rpc_error(
                        &id,
                        -32002,
                        e.reason_code().as_str(),
                        &e.to_string(),
                        gateway.lang,
                    ));
                }
            }
        }
        Some(ConfirmOutcome::Deny) => {
            let denied = terminal_decision(
                arc.decision.summary_facts.clone(),
                ReasonCode::ConfirmationRequired,
            );
            record_terminal(&denied);
            gateway.remove_intercepted(&id);
            gateway.send_client(&gateway.deny_line(&id, -32002, &denied));
        }
        None => {
            let denied = terminal_decision(
                arc.decision.summary_facts.clone(),
                ReasonCode::ConfirmationTimedOut,
            );
            record_terminal(&denied);
            gateway.remove_intercepted(&id);
            gateway.send_client(&gateway.deny_line(&id, -32001, &denied));
        }
    }
}

fn content_digest_of(text: &str) -> Digest {
    Digest(Sha256::digest(text.as_bytes()).into())
}

/// CLI confirmation (`--confirm-mode cli`, headless-SSH fallback with zero
/// HTTP attack surface): render the sanitized human card + FR-CONF-11
/// causal warning to stderr, then read one `y/N` answer from the
/// CONTROLLING TERMINAL (`/dev/tty`) — never the JSON-RPC stdin. Without a
/// tty (background service, Windows) the prompt says so and the hold simply
/// times out into a fail-closed deny. A late answer after the hold resolved
/// is a harmless no-op (`send` into a dropped channel).
fn spawn_cli_confirmer(
    arc: Arc<HoldHandle>,
    outcome_tx: Sender<ConfirmOutcome>,
    lang: Language,
    timeout_s: u64,
) {
    std::thread::spawn(move || {
        let mut err = std::io::stderr();
        let summary = render_human_summary(&arc.decision, &render_registry(), lang)
            .unwrap_or_else(|| arc.decision.summary_facts.tool.clone());
        let mut card = String::new();
        card.push_str("\n[nanowarden] ── confirmation required ──\n");
        card.push_str(&format!("  {summary}\n"));
        if let Some(warning) = render_causal_warning(&arc.decision, lang) {
            card.push_str(&format!("  ⚠ {warning}\n"));
        }
        card.push_str(&format!(
            "  challenge: {} · timeout: {timeout_s}s\n",
            arc.challenge_id
        ));
        {
            let question = match lang {
                Language::Zh => "  是否批准？[y/N]: ",
                Language::En => "  approve? [y/N]: ",
            };
            card.push_str(question);
        }
        {
            use std::io::Write as _;
            let _ = err.write_all(card.as_bytes());
            let _ = err.flush();
        }
        let Ok(mut tty) = std::fs::OpenOptions::new()
            .read(true)
            .open("/dev/tty")
            .map(std::io::BufReader::new)
        else {
            let note = match lang {
                Language::Zh => "[nanowarden] 无控制终端（无 tty）——挂起到期将默认拒绝\n",
                Language::En => {
                    "[nanowarden] no controlling terminal — hold will deny on timeout\n"
                }
            };
            use std::io::Write as _;
            let _ = err.write_all(note.as_bytes());
            let _ = err.flush();
            return;
        };
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut tty, &mut line).is_err() {
            return;
        }
        let outcome = match line.trim() {
            "y" | "Y" | "yes" | "Yes" => ConfirmOutcome::Approve,
            _ => ConfirmOutcome::Deny,
        };
        let _ = outcome_tx.send(outcome);
    });
}

fn json_rpc_error(
    id: &Value,
    code: i64,
    reason_code: &str,
    message: &str,
    lang: Language,
) -> String {
    let registry = render_registry();
    let summary = sanitize_for_human(message);
    let how_to_fix =
        ReasonCode::parse(reason_code).and_then(|rc| how_to_fix_for(&registry, rc, lang));
    let data = serde_json::json!({
        "reason_code": reason_code,
        "summary": summary,
        "how_to_fix": how_to_fix,
        "causal_warning": Value::Null,
    });
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": summary,
            "data": data,
        }
    })
    .to_string()
}

struct NullSink;
impl AuditSink for NullSink {
    fn append(&self, _: &AuditEntry) {}
}

fn system_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
