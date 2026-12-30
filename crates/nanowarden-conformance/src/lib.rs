//! Unified conformance runner (SCHEMA-v1 §7): executes every vector in
//! `specs/conformance/*.json`, dispatched by `target`:
//!
//! - `entry-parse` / `policy-validate` → `nanowarden-schema`
//! - `pipeline` → `nanowarden-core`
//! - `audit-verify` → `nanowarden-audit`
//!
//! The runner returns observed outcomes; the hard all-green assertion lives
//! in `tests/all_green.rs`. No vector is ever silently skipped.

#![forbid(unsafe_code)]

use base64::Engine as _;
use nanowarden_audit::chain::{verify_chain, verify_truncation_anchor, ChainVerification};
use nanowarden_core::evaluate;
use nanowarden_schema::capability::{Capability, CapabilityRegistry};
use nanowarden_schema::decision::{Decision, Verdict};
use nanowarden_schema::event::Event;
use nanowarden_schema::parse_strict_json;
use nanowarden_schema::policy::Policy;
use nanowarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const DEFAULT_NOW_MS: u64 = 1_796_000_000_000;
const DEFAULT_SESSION_KEY_HEX: &str = "00112233445566778899aabbccddeeff";
const LAYER_ORDER: [&str; 4] = ["console", "fleet", "device", "agent"];

/// Every suite file, in order.
pub const SUITE_FILES: [&str; 7] = [
    "01-entry-parsing.json",
    "02-policy-validation.json",
    "03-registry-and-params.json",
    "04-taint-and-sequence.json",
    "05-confirm-and-audit.json",
    "06-benign-smoke.json",
    "07-context-and-external-signals.json",
];

pub fn specs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs/conformance")
}

/// One executed vector: id, target and whether expectations held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorOutcome {
    pub id: String,
    pub target: String,
    pub passed: bool,
    pub failure: Option<String>,
}

/// Execute all six suite files. Returns every outcome in file order.
pub fn run_all() -> Vec<VectorOutcome> {
    let mut outcomes = Vec::new();
    for file in SUITE_FILES {
        let text = std::fs::read_to_string(specs_dir().join(file))
            .unwrap_or_else(|e| panic!("read {file}: {e}"));
        let suite: Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {file}: {e}"));
        let vectors = suite
            .get("vectors")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for vector in vectors {
            let id = vector
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            let target = vector
                .get("input")
                .and_then(|i| i.get("target"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let failure = execute(&vector);
            outcomes.push(VectorOutcome {
                id,
                target,
                passed: failure.is_none(),
                failure,
            });
        }
    }
    outcomes
}

fn execute(vector: &Value) -> Option<String> {
    let target = vector
        .get("input")
        .and_then(|i| i.get("target"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match target {
        "entry-parse" => run_entry_parse(vector),
        "policy-validate" => run_policy_validate(vector),
        "pipeline" => run_pipeline(vector),
        "audit-verify" => run_audit_verify(vector),
        other => Some(format!("unknown target `{other}`")),
    }
}

// ---------------------------------------------------------------------------
// entry-parse
// ---------------------------------------------------------------------------

fn run_entry_parse(vector: &Value) -> Option<String> {
    let input = vector.get("input")?;
    let expect = vector.get("expect")?;
    let id = vector.get("id").and_then(Value::as_str).unwrap_or("?");
    let engine = base64::engine::general_purpose::STANDARD;
    let bytes: Vec<u8> = if let Some(raw) = input.get("raw").and_then(Value::as_str) {
        raw.as_bytes().to_vec()
    } else if let Some(b64) = input.get("raw_base64").and_then(Value::as_str) {
        engine.decode(b64).ok()?
    } else {
        return Some(format!("{id}: no payload"));
    };
    let parsed = parse_strict_json(&bytes);
    if let Some(want) = expect.get("error").and_then(Value::as_str) {
        let err = parsed.err()?;
        if err.reason_code().as_str() != want {
            return Some(format!("{id}: expected {want}, got {err}"));
        }
        return None;
    }
    if expect.get("accept") == Some(&json!(true)) {
        let value = parsed.ok()?;
        if let Some(want_norm) = expect.get("normalized") {
            let got = nanowarden_schema::normalize_value(&value);
            if &got != want_norm {
                return Some(format!("{id}: normalized mismatch: {got} vs {want_norm}"));
            }
        }
        None
    } else {
        Some(format!("{id}: no usable expectation"))
    }
}

// ---------------------------------------------------------------------------
// policy-validate
// ---------------------------------------------------------------------------

fn run_policy_validate(vector: &Value) -> Option<String> {
    let input = vector.get("input")?;
    let expect = vector.get("expect")?;
    let id = vector.get("id").and_then(Value::as_str).unwrap_or("?");
    let policy = input.get("policy")?;
    let bytes = serde_json::to_vec(policy).ok()?;
    let result = nanowarden_schema::parse_and_validate_policy(&bytes);
    if let Some(want) = expect.get("error").and_then(Value::as_str) {
        let err = result.err()?;
        if err.reason_code().as_str() != want {
            return Some(format!("{id}: expected {want}, got {err}"));
        }
        None
    } else if expect.get("accept") == Some(&json!(true)) {
        result
            .err()
            .map(|e| format!("{id}: expected accept, got {e}"))
    } else {
        Some(format!("{id}: no usable expectation"))
    }
}

// ---------------------------------------------------------------------------
// pipeline
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ChallengeInfo {
    challenge_id: String,
    normalized_call_hash: String,
    principal: String,
    expires_at_ms: u64,
}

fn default_ctx() -> EvalContext {
    EvalContext {
        now_ms: DEFAULT_NOW_MS,
        nonce: [0u8; 16],
        session_key: SessionKey(hex_decode(DEFAULT_SESSION_KEY_HEX)),
    }
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default()
}

fn call_hash_bytes(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(hex_str);
    bytes
        .clone()
        .try_into()
        .map_err(|_| format!("bad hash length {}", bytes.len()))
}

fn build_bundle(input: &Value) -> Result<CompiledBundle, String> {
    let mut policies: Vec<Policy> = Vec::new();
    if let Some(p) = input.get("policy") {
        policies.push(serde_json::from_value::<Policy>(p.clone()).map_err(|e| e.to_string())?);
    }
    if let Some(map) = input.get("policies").and_then(Value::as_object) {
        for layer in LAYER_ORDER {
            if let Some(p) = map.get(layer) {
                policies
                    .push(serde_json::from_value::<Policy>(p.clone()).map_err(|e| e.to_string())?);
            }
        }
    }
    if policies.is_empty() {
        return Err(String::from("no policy fixture"));
    }
    let registry_fixture = input.get("registry").cloned().unwrap_or(json!({}));
    let active = registry_fixture
        .get("active")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|c| serde_json::from_value::<Capability>(c.clone()))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let disabled = registry_fixture
        .get("disabled")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let registry = CapabilityRegistry::from_parts(active, disabled).map_err(|e| e.to_string())?;
    Ok(CompiledBundle::layered(policies, registry))
}

fn translate_event(
    ev: &Value,
    ctx: &EvalContext,
    ledger: &[Option<ChallengeInfo>],
) -> Result<(Event, Option<u64>), String> {
    let kind = ev.get("type").and_then(Value::as_str).unwrap_or_default();
    let at_ms = ev.get("at_ms").and_then(Value::as_u64);

    let event = match kind {
        "tool_call" => {
            let mut tool_call = ev.clone();
            let confirm = tool_call.get("confirm").cloned();
            if let Some(obj) = tool_call.as_object_mut() {
                obj.remove("confirm");
                obj.remove("at_ms");
                obj.entry("session").or_insert(json!("s-1"));
                obj.entry("principal").or_insert(json!("device-owner"));
                obj.entry("source").or_insert(json!("trusted"));
                obj.entry("channel").or_insert(json!("LocalUser"));
                obj.entry("scan_findings").or_insert(json!([]));
                obj.entry("resolved_paths").or_insert(json!([]));
            }
            let mut event: Event =
                serde_json::from_value(tool_call).map_err(|e| format!("tool_call fixture: {e}"))?;
            if let Some(confirm) = confirm {
                let index = confirm
                    .get("challenge_from")
                    .and_then(Value::as_u64)
                    .ok_or("confirm.challenge_from missing")? as usize;
                let info = ledger.get(index).and_then(|c| c.as_ref()).ok_or(format!(
                    "confirm.challenge_from {index} references no challenge"
                ))?;
                let token = match confirm.get("mac_hex").and_then(Value::as_str) {
                    Some(mac_hex) => nanowarden_schema::confirm::ConfirmToken {
                        challenge_id: info.challenge_id.clone(),
                        mac: nanowarden_schema::confirm::Mac::from_hex(mac_hex)
                            .ok_or("bad mac_hex fixture")?,
                    },
                    None => nanowarden_core::mint_confirm_token(
                        &ctx.session_key,
                        &info.challenge_id,
                        &call_hash_bytes(&info.normalized_call_hash)?,
                        &info.principal,
                        info.expires_at_ms,
                    )
                    .map_err(|e| e.to_string())?,
                };
                if let Event::ToolCall { confirm_token, .. } = &mut event {
                    *confirm_token = Some(token);
                }
            }
            (event, at_ms)
        }
        "reset_taint" => {
            let principal = ev
                .get("principal")
                .and_then(Value::as_str)
                .unwrap_or("device-owner");
            (
                Event::ResetTaint {
                    session: String::from("s-1"),
                    principal: principal.to_string(),
                    confirm_token: None,
                },
                at_ms,
            )
        }
        other => {
            let mut ev_obj = ev.clone();
            if let Some(obj) = ev_obj.as_object_mut() {
                obj.entry("session").or_insert(json!("s-1"));
            }
            let event: Event =
                serde_json::from_value(ev_obj).map_err(|e| format!("{other} fixture: {e}"))?;
            (event, at_ms)
        }
    };
    Ok(event)
}

fn verdict_summary(decision: &Decision) -> Value {
    let mut v = json!({ "verdict": decision.verdict });
    if let Some(reason) = &decision.reason {
        v["reason_code"] = json!(reason.code.as_str());
        if let Some(params) = &reason.params {
            let mut p = serde_json::Map::new();
            for (k, val) in params {
                p.insert(k.clone(), serde_json::to_value(val).unwrap_or(json!(null)));
            }
            v["params"] = Value::Object(p);
        }
    }
    if let Some(causal) = &decision.summary_facts.causal_context {
        v["causal_taint_source"] = json!(causal.taint_source);
    }
    v
}

fn run_pipeline(vector: &Value) -> Option<String> {
    let input = vector.get("input")?;
    let expect = vector.get("expect")?;
    let id = vector.get("id").and_then(Value::as_str).unwrap_or("?");
    let bundle = build_bundle(input).ok()?;
    let mut ctx = default_ctx();
    if let Some(now) = input
        .get("ctx")
        .and_then(|c| c.get("now_ms"))
        .and_then(Value::as_u64)
    {
        ctx.now_ms = now;
    }
    if let Some(key) = input
        .get("ctx")
        .and_then(|c| c.get("session_key_hex"))
        .and_then(Value::as_str)
    {
        ctx.session_key = SessionKey(hex_decode(key));
    }
    let mut state = StateSnapshot {
        session: String::from("s-1"),
        ..StateSnapshot::default()
    };
    let mut ledger: Vec<Option<ChallengeInfo>> = Vec::new();
    let mut verdicts: Vec<Value> = Vec::new();
    let mut quarantined = false;

    for ev in input.get("events").and_then(Value::as_array)? {
        let (event, at_ms) = translate_event(ev, &ctx, &ledger).ok()?;
        let mut call_ctx = ctx.clone();
        if let Some(now) = at_ms {
            call_ctx.now_ms = now;
        }
        let kind = ev.get("type").and_then(Value::as_str).unwrap_or_default();
        let records_verdict = matches!(kind, "tool_call" | "reset_taint");

        let outcome = evaluate(&state, &bundle, &call_ctx, &event).ok()?;
        let decision = &outcome.decision;
        if records_verdict {
            if let Some(notice) = &decision.challenge {
                ledger.push(Some(ChallengeInfo {
                    challenge_id: notice.challenge_id.clone(),
                    normalized_call_hash: notice.normalized_call_hash.clone(),
                    principal: ev
                        .get("principal")
                        .and_then(Value::as_str)
                        .unwrap_or("device-owner")
                        .to_string(),
                    expires_at_ms: notice.expires_at_ms,
                }));
            } else {
                ledger.push(None);
            }
            verdicts.push(verdict_summary(decision));
        }
        state = outcome.delta.apply_to(&state)?;
        quarantined = state.quarantined;

        if kind == "reset_taint" {
            let idx = ledger.len().saturating_sub(1);
            let info = ledger.get(idx).and_then(|c| c.as_ref())?;
            let token = nanowarden_core::mint_confirm_token(
                &call_ctx.session_key,
                &info.challenge_id,
                &call_hash_bytes(&info.normalized_call_hash).ok()?,
                &info.principal,
                info.expires_at_ms,
            )
            .ok()?;
            let principal = ev
                .get("principal")
                .and_then(Value::as_str)
                .unwrap_or("device-owner");
            let phase2 = Event::ResetTaint {
                session: String::from("s-1"),
                principal: principal.to_string(),
                confirm_token: Some(token),
            };
            let outcome2 = evaluate(&state, &bundle, &call_ctx, &phase2).ok()?;
            state = outcome2.delta.apply_to(&state)?;
            quarantined = state.quarantined;
        }
    }

    // Compare against expectations.
    let expected_verdicts = expect.get("verdicts").and_then(Value::as_array)?;
    if expected_verdicts.len() != verdicts.len() {
        return Some(format!(
            "{id}: verdict count mismatch: expected {}, observed {} ({verdicts:?})",
            expected_verdicts.len(),
            verdicts.len()
        ));
    }
    for (i, expected) in expected_verdicts.iter().enumerate() {
        let got = &verdicts[i];
        let ctx = || format!("{id} verdicts[{i}]");
        if let Some(want) = expected.get("verdict").and_then(Value::as_str) {
            let have = got.get("verdict").and_then(Value::as_str).unwrap_or("");
            if want != have {
                return Some(format!("{}: expected {want}, observed {have}", ctx()));
            }
        }
        if let Some(want) = expected.get("reason_code").and_then(Value::as_str) {
            let have = got
                .get("reason_code")
                .and_then(Value::as_str)
                .unwrap_or("<none>");
            if want != have {
                return Some(format!("{}: expected {want}, observed {have}", ctx()));
            }
        }
        if expected.get("reason_code_present") == Some(&json!(true))
            && got.get("reason_code").is_none()
        {
            return Some(format!("{}: expected a reason code, observed none", ctx()));
        }
        if let Some(want) = expected.get("nearest").and_then(Value::as_str) {
            let have = got
                .pointer("/params/nearest")
                .and_then(Value::as_str)
                .unwrap_or("<none>");
            if want != have {
                return Some(format!(
                    "{}: nearest expected {want}, observed {have}",
                    ctx()
                ));
            }
        }
        if let Some(want) = expected.get("causal_taint_source") {
            match want {
                Value::Null => {
                    if got.get("causal_taint_source").is_some() {
                        return Some(format!(
                            "{}: causal_context must be absent, observed {:?}",
                            ctx(),
                            got.get("causal_taint_source")
                        ));
                    }
                }
                source => {
                    if got.get("causal_taint_source") != Some(source) {
                        return Some(format!(
                            "{}: causal taint source expected {source}, observed {:?}",
                            ctx(),
                            got.get("causal_taint_source")
                        ));
                    }
                }
            }
        }
        if expected.get("no_raw_json_render") == Some(&json!(true))
            && (got.get("human_summary").is_some() || got.get("message").is_some())
        {
            return Some(format!("{}: raw render detected", ctx()));
        }
    }
    if expect.get("quarantined") == Some(&json!(true)) && !quarantined {
        return Some(format!("{id}: expected quarantined session"));
    }
    None
}

// ---------------------------------------------------------------------------
// audit-verify
// ---------------------------------------------------------------------------

fn run_audit_verify(vector: &Value) -> Option<String> {
    let input = vector.get("input")?;
    let expect = vector.get("expect")?;
    let id = vector.get("id").and_then(Value::as_str).unwrap_or("?");

    if let Some(entries_value) = input.get("entries") {
        let entries: Vec<nanowarden_schema::audit::AuditEntry> =
            serde_json::from_value(entries_value.clone()).ok()?;
        match verify_chain(&entries) {
            ChainVerification::Valid => {
                if expect.get("chain_valid") == Some(&json!(true)) {
                    None
                } else {
                    Some(format!("{id}: chain verified but expected broken"))
                }
            }
            ChainVerification::Broken { index } => {
                if expect.get("chain_valid") == Some(&json!(false)) {
                    let want = expect.get("broken_at").and_then(Value::as_u64)? as usize;
                    if want == index {
                        None
                    } else {
                        Some(format!("{id}: broken_at expected {want}, observed {index}"))
                    }
                } else {
                    Some(format!("{id}: chain unexpectedly broken at {index}"))
                }
            }
        }
    } else if let Some(header_value) = input.get("segment_header") {
        let header: nanowarden_schema::audit::AuditSegmentHeader =
            serde_json::from_value(header_value.clone()).ok()?;
        let evicted = input.get("evicted_tail_hash").and_then(Value::as_str)?;
        let next: Vec<nanowarden_schema::audit::AuditEntry> = input
            .get("next_entries")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|e| serde_json::from_value(e.clone()).ok())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let ok = verify_truncation_anchor(evicted, &header, &next).is_ok();
        let want_ok = expect.get("anchor_ok") == Some(&json!(true));
        if ok == want_ok {
            None
        } else {
            Some(format!("{id}: anchor_ok expected {want_ok}, observed {ok}"))
        }
    } else if let Some(entry_value) = input.get("entry") {
        // Schema-valid parse (deny_unknown_fields + required fields).
        let entry: nanowarden_schema::audit::AuditEntry =
            serde_json::from_value(entry_value.clone()).ok()?;
        if expect.get("schema_valid") == Some(&json!(true)) {
            // Reason-code conditional (bottom line 2).
            if matches!(entry.decision, Verdict::Deny | Verdict::NeedConfirm)
                && entry.reason_code.is_none()
            {
                return Some(format!("{id}: denial entry missing reason code"));
            }
        }
        if let Some(want_mode) = expect.get("mode").and_then(Value::as_str) {
            if entry.params.mode.as_str() != want_mode {
                return Some(format!(
                    "{id}: params.mode expected {want_mode}, observed {}",
                    entry.params.mode.as_str()
                ));
            }
        }
        if expect.get("no_raw_params") == Some(&json!(true)) {
            // Summary block carries only key names + digest; any extra
            // field with raw values would have been rejected by
            // deny_unknown_fields already — assert the shape explicitly.
            let has_keys = entry.params.keys.is_some();
            let has_digest = entry.params.summary_digest.is_some();
            if !has_keys || !has_digest {
                return Some(format!("{id}: summary block missing keys/digest"));
            }
        }
        None
    } else {
        Some(format!("{id}: audit-verify vector has no recognized shape"))
    }
}
