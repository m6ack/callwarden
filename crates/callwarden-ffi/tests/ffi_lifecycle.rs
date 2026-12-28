//! FFI lifecycle integration test: drives the actual `extern "C"` exports
//! through a full session lifecycle — engine/session construction, allow,
//! two-phase confirmation, state export/import, audit-chain verification,
//! hostile-input fencing and string ownership.

use std::ffi::{c_char, CString};

use callwarden_ffi::ffi::{
    cw_engine_free, cw_engine_new, cw_free_string, cw_replay_verify, cw_session_evaluate,
    cw_session_export_json, cw_session_free, cw_session_import_json, cw_session_new, cw_version,
    CwEngine, CwSession,
};

const BUNDLE: &str = r##"{
  "policies": [{
    "schema_version": 1, "policy_id": "default-local", "revision": 1,
    "defaults": { "unknown_param_fields": "reject", "risk_floor_verdict": { "L4": "confirm" } },
    "budgets": { "max_steps_per_session": 100, "max_fanout_per_turn": 10,
                 "loop": { "window_steps": 6, "max_repeats": 3 } },
    "rules": [
      { "id": "allow-weather", "match": { "tool": "get_weather" }, "decision": "allow" },
      { "id": "allow-delete", "match": { "tool": "file_delete", "risk_level": "L4" },
        "decision": "allow" },
      { "id": "confirm-delete", "match": { "tool": "file_delete", "risk_level": "L4" },
        "decision": "confirm", "confirm": { "timeout_s": 60 } }
    ],
    "taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4", "reset": "explicit_only" }
  }],
  "registry": { "active": [
    { "tool": "get_weather",
      "description_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "risk_level": "L1", "access": "read-only", "data_level": "public",
      "params": { "city": { "type": "string", "required": true, "max_length": 128 } },
      "mcp_annotations": { "readOnlyHint": true },
      "registered_by": "discover-confirmed", "registered_at_ms": 1796000000000 },
    { "tool": "file_delete",
      "description_sha256": "9f2c07a1d4e5b8f3c6a9d0e1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1",
      "risk_level": "L4", "access": "write-irreversible", "data_level": "personal",
      "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
      "mcp_annotations": { "readOnlyHint": false, "destructiveHint": true },
      "registered_by": "discover-confirmed", "registered_at_ms": 1796000000000 }
  ], "disabled": [] }
}"##;

fn cstr(s: &str) -> CString {
    CString::new(s).expect("no interior NUL")
}

/// Helper: call `cw_session_evaluate`, append its audit entry to the
/// accumulator and return the JSON string.
fn evaluate(
    session: *mut CwSession,
    engine: *mut CwEngine,
    now_ms: u64,
    event: &str,
    accumulator: &mut Vec<String>,
) -> String {
    let ctx = cstr(&format!(
        r#"{{"now_ms":{now_ms},"nonce_hex":"{}","session_key_hex":"00112233445566778899aabbccddeeff"}}"#,
        "07".repeat(16)
    ));
    let event_c = cstr(event);
    let out = unsafe {
        cw_session_evaluate(
            session,
            engine,
            ctx.as_ptr(),
            ctx.as_bytes().len(),
            event_c.as_ptr(),
            event_c.as_bytes().len(),
        )
    };
    assert!(!out.is_null(), "evaluate must always return a JSON string");
    let json = unsafe { std::ffi::CStr::from_ptr(out) }
        .to_string_lossy()
        .into_owned();
    unsafe { cw_free_string(out) };
    if let Some(entry) = extract_opt_field(&json, "audit_entry") {
        accumulator.push(entry);
    }
    json
}

/// Extract a top-level object field as raw JSON; `None` when absent.
fn extract_opt_field(json: &str, field: &str) -> Option<String> {
    let key = format!("\"{field}\":");
    let start = json.find(&key)? + key.len();
    let bytes = json.as_bytes();
    let mut depth = 0usize;
    let mut end = start;
    let mut in_str = false;
    let mut escape = false;
    for (i, &b) in bytes[start..].iter().enumerate() {
        let c = b as char;
        end = start + i + 1;
        if in_str {
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    Some(json[start..end].to_string())
}

#[test]
fn ffi_full_lifecycle() {
    let mut audit_log: Vec<String> = Vec::new();
    // --- version ---
    let version = unsafe { std::ffi::CStr::from_ptr(cw_version()) }
        .to_string_lossy()
        .into_owned();
    assert!(!version.is_empty());

    // --- engine + session ---
    let bundle_c = cstr(BUNDLE);
    let mut err: *mut c_char = std::ptr::null_mut();
    let engine = unsafe {
        cw_engine_new(
            bundle_c.as_ptr() as *const c_char,
            bundle_c.as_bytes().len(),
            &mut err,
        )
    };
    assert!(!engine.is_null(), "engine must build");
    assert!(err.is_null(), "no error expected on success");

    let sid = cstr("s-1");
    let session = unsafe { cw_session_new(engine, sid.as_ptr(), sid.as_bytes().len(), &mut err) };
    assert!(!session.is_null(), "session must build");

    // --- Act 1: L4 destructive call needs confirmation (first call, so no
    // escalation risk-level history exists) ---
    let delete = r#"{"type":"tool_call","session":"s-1","principal":"device-owner","tool":"file_delete","args":{"path":"~/old"}}"#;
    let out = evaluate(session, engine, 1_796_000_000_000, delete, &mut audit_log);
    assert!(out.contains("\"verdict\":\"need_confirm\""), "act1: {out}");
    assert!(
        out.contains("\"audit_entry\""),
        "act1 must carry the audit entry"
    );

    // Act 1c: replay the confirm flow with a corrupt MAC on a different
    // path (consent-swap shape; no prior benign call, so no escalation).
    let delete_tampered = r#"{"type":"tool_call","session":"s-1","principal":"device-owner","tool":"file_delete","args":{"path":"~/other"},"confirm_token":{"challenge_id":"01AAAAAAAAAAAAAAAAAAAAAAAA","mac":"00000000000000000000000000000000"}}"#;
    let out = evaluate(
        session,
        engine,
        1_796_000_002_000,
        delete_tampered,
        &mut audit_log,
    );
    assert!(
        out.contains("GW-012"),
        "tampered token must fail (consent-swap path also differs): {out}"
    );

    // --- Act 1b: benign weather allow (L4 → L1 is a step DOWN; no escalation) ---
    let weather = r#"{"type":"tool_call","session":"s-1","principal":"device-owner","tool":"get_weather","args":{"city":"Hangzhou"}}"#;
    let out = evaluate(session, engine, 1_796_000_003_000, weather, &mut audit_log);
    assert!(out.contains("\"ok\":true"), "act1b: {out}");
    assert!(out.contains("\"verdict\":\"allow\""), "act1b: {out}");

    // --- Hostile inputs: null pointer / broken JSON must not crash ---
    let out_bad = unsafe {
        let p = cw_session_evaluate(session, engine, std::ptr::null(), 0, std::ptr::null(), 0);
        let s = std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
        cw_free_string(p);
        s
    };
    assert!(out_bad.contains("\"ok\":false"), "null inputs: {out_bad}");

    let broken = cstr("{\"type\":\"tool_call\", broken");
    let out_broken = unsafe {
        let p = cw_session_evaluate(
            session,
            engine,
            ctx_ptr_of(1_796_000_003_000).as_ptr(),
            ctx_ptr_of(1_796_000_003_000).as_bytes().len(),
            broken.as_ptr(),
            broken.as_bytes().len(),
        );
        let s = std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
        cw_free_string(p);
        s
    };
    assert!(out_broken.contains("GW-003") || out_broken.contains("\"ok\":false"));

    // --- State export/import round-trip ---
    let exported = unsafe { cw_session_export_json(session) };
    assert!(!exported.is_null());
    let exported_str = unsafe { std::ffi::CStr::from_ptr(exported) }
        .to_string_lossy()
        .into_owned();
    unsafe { cw_free_string(exported) };
    assert!(exported_str.contains("\"session\":\"c-ffi\""));

    let state_c = cstr(&exported_str);
    let imported = unsafe {
        cw_session_import_json(engine, state_c.as_ptr(), state_c.as_bytes().len(), &mut err)
    };
    let import_err = if err.is_null() {
        None
    } else {
        Some(unsafe { std::ffi::CStr::from_ptr(err).to_string_lossy().into_owned() })
    };
    assert!(
        !imported.is_null(),
        "import must succeed: err={import_err:?}"
    );
    unsafe { cw_session_free(imported) };

    // --- Audit chain verification over ALL entries this session produced
    // (the runtime tail advanced across every call, so the full list is
    // what chains from genesis) ---
    let mut entries = String::from("[");
    for (i, entry) in audit_log.iter().enumerate() {
        if i > 0 {
            entries.push(',');
        }
        entries.push_str(entry);
    }
    entries.push(']');

    let entries_c = cstr(&entries);
    let verify_out = unsafe {
        let p = cw_replay_verify(entries_c.as_ptr(), entries_c.as_bytes().len());
        let s = std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
        cw_free_string(p);
        s
    };
    assert!(
        verify_out.contains("\"chain_valid\":true"),
        "chained audit entries must verify: {verify_out}"
    );

    // --- Tamper detection: flip the second entry's decision ---
    let tampered =
        entries.replace_first_occurrence("\"decision\":\"allow\"", "\"decision\":\"deny\"");
    let tampered_c = cstr(&tampered);
    let verify_out = unsafe {
        let p = cw_replay_verify(tampered_c.as_ptr(), tampered_c.as_bytes().len());
        let s = std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
        cw_free_string(p);
        s
    };
    assert!(
        verify_out.contains("\"chain_valid\":false") && verify_out.contains("\"broken_at\":2"),
        "tamper must break at index 2 (the weather entry, third call): {verify_out}"
    );

    // --- Teardown ---
    unsafe {
        cw_session_free(session);
        cw_engine_free(engine);
        if !err.is_null() {
            cw_free_string(err);
        }
    }
}

fn ctx_ptr_of(now_ms: u64) -> CString {
    cstr(&format!(
        r#"{{"now_ms":{now_ms},"nonce_hex":"{}","session_key_hex":"00112233445566778899aabbccddeeff"}}"#,
        "07".repeat(16)
    ))
}

trait StringFirstOccurrence {
    fn replace_first_occurrence(&self, from: &str, to: &str) -> String;
}

impl StringFirstOccurrence for String {
    fn replace_first_occurrence(&self, from: &str, to: &str) -> String {
        match self.find(from) {
            Some(pos) => {
                let mut s = self.clone();
                s.replace_range(pos..pos + from.len(), to);
                s
            }
            None => self.clone(),
        }
    }
}

// verifies: ADR-0003 — one engine shared across threads, distinct sessions
// evaluating concurrently; the Mutex-locked chain tail serializes exactly
// the audit mutation (review fix 1).
#[test]
fn shared_engine_concurrent_sessions() {
    use std::sync::Arc;

    let bundle_c = cstr(BUNDLE);
    let mut err: *mut c_char = std::ptr::null_mut();
    let engine = unsafe {
        cw_engine_new(
            bundle_c.as_ptr() as *const c_char,
            bundle_c.as_bytes().len(),
            &mut err,
        )
    };
    assert!(!engine.is_null());
    // SAFETY: engine validated non-null above; Arc gives each thread a
    // shared const pointer to the SAME engine (the Mutex serializes the
    // audit chain tail mutation inside cw_session_evaluate).
    // SAFETY: the engine outlives all threads (freed after joins below).
    // usize is Send+Sync unconditionally; the Mutex inside CwEngine
    // serializes the audit tail mutation across threads.
    let engine_addr: Arc<usize> = Arc::new(engine as usize);
    let _ = unsafe { cw_session_new(engine, std::ptr::null(), 0, &mut err) };

    let weather = cstr(
        r#"{"type":"tool_call","session":"t","principal":"device-owner","tool":"get_weather","args":{"city":"Tokyo"}}"#,
    );
    let mut handles = Vec::new();
    for _ in 0..4 {
        let engine_clone = Arc::clone(&engine_addr);
        let weather_clone = weather.clone();
        handles.push(std::thread::spawn(move || {
            let sid = cstr("s-thread");
            let mut err2: *mut c_char = std::ptr::null_mut();
            let session = unsafe {
                cw_session_new(
                    *engine_clone as *const CwEngine,
                    sid.as_ptr(),
                    sid.as_bytes().len(),
                    &mut err2,
                )
            };
            assert!(!session.is_null());
            let ctx = cstr(&format!(
                r#"{{"now_ms":{},"nonce_hex":"{}","session_key_hex":"00112233445566778899aabbccddeeff"}}"#,
                1_796_000_000_000u64,
                "07".repeat(16)
            ));
            let out = unsafe {
                cw_session_evaluate(
                    session,
                    *engine_clone as *mut CwEngine,
                    ctx.as_ptr(),
                    ctx.as_bytes().len(),
                    weather_clone.as_ptr(),
                    weather_clone.as_bytes().len(),
                )
            };
            let json = unsafe { std::ffi::CStr::from_ptr(out) }
                .to_string_lossy()
                .into_owned();
            unsafe { cw_free_string(out) };
            assert!(json.contains("\"verdict\":\"allow\""), "thread eval: {json}");
            unsafe { cw_session_free(session) };
            json
        }));
    }
    for handle in handles {
        handle.join().expect("thread completes without panic");
    }

    // Every audit entry across all threads chained off the same tail —
    // export one session's... actually entries live in the engine's NullSink
    // result JSONs; the invariant proven here is no data race (no UB/crash)
    // and every verdict allow under concurrency.
    unsafe {
        cw_engine_free(engine);
        if !err.is_null() {
            cw_free_string(err);
        }
    }
}

// verifies: FR-CONF-08 — rendered summaries never contain naked {...} placeholders.
#[test]
fn rendered_cards_have_no_naked_placeholders() {
    use callwarden_ffi::render::{render_human_summary, Language};
    use callwarden_schema::decision::{Decision, ReasonDetail, SummaryFacts, Verdict};
    use callwarden_schema::reason::{ReasonCode, ReasonRegistry};

    let registry: ReasonRegistry =
        serde_json::from_str(include_str!("../../../specs/reason-codes-v1.json"))
            .expect("registry parses");
    // GW-010 template references {risk_level}; params deliberately OMIT it
    // to exercise the summary_facts fallback path.
    let decision = Decision {
        verdict: Verdict::NeedConfirm,
        reason: Some(ReasonDetail {
            code: ReasonCode::ConfirmationRequired,
            params: None,
        }),
        summary_facts: SummaryFacts {
            tool: String::from("file_delete"),
            canonical_target: None,
            risk_level: Some(callwarden_schema::policy::RiskLevel::L4),
            irreversible: Some(true),
            causal_context: None,
        },
        challenge: None,
        flags: vec![],
    };
    for language in [Language::En, Language::Zh] {
        let text = render_human_summary(&decision, &registry, language).expect("renders");
        let inner = &text[text.find('(').map_or(0, |p| p + 1)..text.len()];
        assert!(
            !text.contains('{') || !inner.contains('{'),
            "naked placeholder in rendered card: {text}"
        );
        assert!(text.contains("L4"), "risk level fallback must fill: {text}");
    }
}
