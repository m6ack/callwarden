//! Criterion benchmarks (NR-PERF-03): in-process core evaluate vs the
//! full runtime facade vs the JSON-in/JSON-out C ABI round-trip, at 1 KB
//! and 8 KB argument payloads (8 KB aligns with the M1 in-process budget:
//! P99 <= 2 ms, artifact <= 5 MB).

use callwarden_audit::chain::GENESIS_PREV_HASH;
use callwarden_core::evaluate;
use callwarden_ffi::runtime::WardenRuntime;
use callwarden_schema::audit::InMemoryAuditStore;
use callwarden_schema::capability::{Capability, CapabilityRegistry};
use callwarden_schema::policy::Policy;
use callwarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use serde_json::json;

fn bundle() -> CompiledBundle {
    let policy: Policy = serde_json::from_value(json!({
        "schema_version": 1, "policy_id": "bench", "revision": 1,
        "defaults": { "unknown_param_fields": "reject",
                      "risk_floor_verdict": { "L4": "confirm" } },
        "budgets": { "max_steps_per_session": 10_000, "max_fanout_per_turn": 1_000,
                     "loop": { "window_steps": 500, "max_repeats": 3 } },
        "rules": [
            { "id": "allow-read", "match": { "tool": "read_notes" }, "decision": "allow" }
        ],
        "taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4", "reset": "explicit_only" }
    }))
    .expect("bench policy");
    let cap: Capability = serde_json::from_value(json!({
        "tool": "read_notes",
        "description_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "risk_level": "L2",
        "access": "read",
        "data_level": "personal",
        "params": { "path": { "type": "string", "required": true, "max_length": 8192 } },
        "mcp_annotations": { "readOnlyHint": true },
        "registered_by": "discover-confirmed",
        "registered_at_ms": 1_796_000_000_000u64
    }))
    .expect("bench capability");
    let registry = CapabilityRegistry::from_parts(vec![cap], vec![]).expect("registry");
    CompiledBundle::single(policy, registry)
}

fn ctx() -> EvalContext {
    EvalContext {
        now_ms: 1_796_000_000_000,
        nonce: [7u8; 16],
        session_key: SessionKey(vec![1, 2, 3, 4]),
    }
}

fn event_1kb() -> callwarden_schema::event::Event {
    let path = format!("~/notes/{}.md", "x".repeat(980));
    callwarden_schema::event::Event::ToolCall {
        session: String::from("bench"),
        principal: String::from("device-owner"),
        tool: String::from("read_notes"),
        args: json!({ "path": path }),
        source: callwarden_schema::event::SourceTier::Trusted,
        channel: callwarden_schema::event::Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    }
}

fn event_8kb() -> callwarden_schema::event::Event {
    let path = format!("~/notes/{}.md", "y".repeat(8_000));
    callwarden_schema::event::Event::ToolCall {
        session: String::from("bench"),
        principal: String::from("device-owner"),
        tool: String::from("read_notes"),
        args: json!({ "path": path }),
        source: callwarden_schema::event::SourceTier::Trusted,
        channel: callwarden_schema::event::Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    }
}

fn fresh_state() -> StateSnapshot {
    StateSnapshot {
        session: String::from("bench"),
        ..StateSnapshot::default()
    }
}

fn bench_core(c: &mut Criterion) {
    let bundle = bundle();
    let ctx = ctx();
    let e1 = event_1kb();
    let e8 = event_8kb();

    c.bench_function("core_evaluate_1kb", |b| {
        b.iter(|| {
            let state = fresh_state();
            let _ = evaluate(
                black_box(&state),
                black_box(&bundle),
                black_box(&ctx),
                black_box(&e1),
            );
        })
    });
    c.bench_function("core_evaluate_8kb", |b| {
        b.iter(|| {
            let state = fresh_state();
            let _ = evaluate(
                black_box(&state),
                black_box(&bundle),
                black_box(&ctx),
                black_box(&e8),
            );
        })
    });
}

fn bench_runtime(c: &mut Criterion) {
    let e8 = event_8kb();
    c.bench_function("runtime_eval_and_audit_8kb", |b| {
        b.iter_batched(
            || {
                let store = InMemoryAuditStore::new();
                WardenRuntime::new(bundle(), Box::new(store), GENESIS_PREV_HASH)
            },
            |mut runtime| {
                let mut state = fresh_state();
                let _ = runtime.evaluate_and_audit(
                    black_box(&mut state),
                    black_box(&ctx()),
                    black_box(&e8),
                );
            },
            criterion::BatchSize::SmallInput,
        )
    });
}

fn bench_ffi(c: &mut Criterion) {
    use std::ffi::CString;
    let bundle_json = serde_json::to_string(&json!({
        "policies": [{
            "schema_version": 1, "policy_id": "bench", "revision": 1,
            "defaults": { "unknown_param_fields": "reject",
                          "risk_floor_verdict": { "L4": "confirm" } },
            "budgets": { "max_steps_per_session": 10_000, "max_fanout_per_turn": 1_000,
                         "loop": { "window_steps": 500, "max_repeats": 3 } },
            "rules": [
                { "id": "allow-read", "match": { "tool": "read_notes" }, "decision": "allow" }
            ],
            "taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4",
                       "reset": "explicit_only" }
        }],
        "registry": { "active": [{
            "tool": "read_notes",
            "description_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "risk_level": "L2",
            "access": "read",
            "data_level": "personal",
            "params": { "path": { "type": "string", "required": true, "max_length": 8192 } },
            "mcp_annotations": { "readOnlyHint": true },
            "registered_by": "discover-confirmed",
            "registered_at_ms": 1_796_000_000_000u64
        }], "disabled": [] }
    }))
    .expect("bundle json");
    let bundle_c = CString::new(bundle_json).expect("bundle cstring");
    let mut err: *mut std::ffi::c_char = std::ptr::null_mut();
    let engine = unsafe {
        callwarden_ffi::ffi::cw_engine_new(
            bundle_c.as_ptr() as *const _,
            bundle_c.as_bytes().len(),
            &mut err,
        )
    };
    assert!(!engine.is_null(), "engine build failed");
    let session_id = CString::new("bench-session").expect("sid");
    let session = unsafe {
        callwarden_ffi::ffi::cw_session_new(
            engine,
            session_id.as_ptr(),
            session_id.as_bytes().len(),
            &mut err,
        )
    };
    assert!(!session.is_null(), "session build failed");

    let event8 = serde_json::to_string(&event_8kb()).expect("event json");
    let ctx_json = serde_json::to_string(&json!({
        "now_ms": 1_796_000_000_000u64,
        "nonce_hex": "07070707070707070707070707070707",
        "session_key_hex": "01020304"
    }))
    .expect("ctx json");
    let event_c = CString::new(event8).expect("event cstring");
    let ctx_c = CString::new(ctx_json).expect("ctx cstring");

    c.bench_function("ffi_session_evaluate_8kb", |b| {
        b.iter(|| {
            let out = unsafe {
                callwarden_ffi::ffi::cw_session_evaluate(
                    session,
                    engine,
                    ctx_c.as_ptr(),
                    ctx_c.as_bytes().len(),
                    event_c.as_ptr(),
                    event_c.as_bytes().len(),
                )
            };
            assert!(!out.is_null());
            unsafe { callwarden_ffi::ffi::cw_free_string(out) };
        })
    });

    unsafe {
        callwarden_ffi::ffi::cw_session_free(session);
        callwarden_ffi::ffi::cw_engine_free(engine);
        if !err.is_null() {
            callwarden_ffi::ffi::cw_free_string(err);
        }
    }
}

criterion_group!(benches, bench_core, bench_runtime, bench_ffi);
criterion_main!(benches);
