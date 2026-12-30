//! Core semantics beyond the exam: determinism, key redaction, NFC key
//! collisions, cross-layer merge, sliding rate window, token roundtrip.

use nanowarden_core::{
    challenge_id_from_nonce, evaluate, mint_confirm_token, verify_confirm_token,
};
use nanowarden_schema::capability::{Capability, CapabilityRegistry};
use nanowarden_schema::decision::Verdict;
use nanowarden_schema::event::{Channel, Event, SourceTier};
use nanowarden_schema::policy::{Policy, RuleDecision};
use nanowarden_schema::reason::ReasonCode;
use nanowarden_schema::state::{
    CompiledBundle, EvalContext, SessionKey, StateDelta, StateSnapshot,
};
use serde_json::{json, Value};

fn ctx(now_ms: u64) -> EvalContext {
    EvalContext {
        now_ms,
        nonce: [7u8; 16],
        session_key: SessionKey(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]),
    }
}

fn notes_capability() -> Capability {
    serde_json::from_value(json!({
        "tool": "read_notes",
        "description_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "risk_level": "L2",
        "access": "read",
        "data_level": "personal",
        "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
        "mcp_annotations": { "readOnlyHint": true },
        "registered_by": "discover-confirmed",
        "registered_at_ms": 1_796_000_000_000u64
    }))
    .expect("capability fixture")
}

fn send_capability() -> Capability {
    serde_json::from_value(json!({
        "tool": "send_message",
        "description_sha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "risk_level": "L4",
        "access": "external",
        "data_level": "personal",
        "params": { "text": { "type": "string", "required": true, "max_length": 4096 } },
        "mcp_annotations": { "readOnlyHint": false },
        "registered_by": "discover-confirmed",
        "registered_at_ms": 1_796_000_000_000u64
    }))
    .expect("capability fixture")
}

fn single_policy(rules: Value) -> Policy {
    serde_json::from_value(json!({
        "schema_version": 1,
        "policy_id": "test-local",
        "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": { "max_steps_per_session": 100, "max_fanout_per_turn": 10,
                     "loop": { "window_steps": 6, "max_repeats": 3 } },
        "rules": rules
    }))
    .expect("policy fixture")
}

fn tool_call(path: &str) -> Event {
    Event::ToolCall {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
        tool: String::from("read_notes"),
        args: json!({ "path": path }),
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    }
}

fn state() -> StateSnapshot {
    StateSnapshot {
        session: String::from("s-1"),
        ..StateSnapshot::default()
    }
}

// verifies: NR-REL-01 — identical tuples yield byte-identical outcomes.
#[test]
fn evaluation_is_deterministic() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let bundle = CompiledBundle::single(
        single_policy(json!([
            { "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" }
        ])),
        registry,
    );
    let c = ctx(1_796_000_000_000);
    let s = state();
    let e = tool_call("~/notes/today.md");

    let a = evaluate(&s, &bundle, &c, &e).expect("run a");
    let b = evaluate(&s, &bundle, &c, &e).expect("run b");
    let sa = serde_json::to_string(&a).expect("serialize a");
    let sb = serde_json::to_string(&b).expect("serialize b");
    assert_eq!(sa, sb, "outcomes must be byte-identical");

    // Deltas apply under CAS and the version advances by exactly one.
    let next: StateSnapshot = a.delta.apply_to(&s).expect("apply");
    assert_eq!(next.version, 1);
    let mismatch = StateDelta {
        base_version: 5,
        next_version: 6,
        changes: a.delta.changes.clone(),
    };
    assert!(mismatch.apply_to(&s).is_none());
}

// verifies: NR-SEC-03 — nonce drives challenge ids; step separates them.
#[test]
fn challenge_ids_deterministic_and_unique_per_step() {
    let nonce = [9u8; 16];
    let a = challenge_id_from_nonce(&nonce, 1);
    let b = challenge_id_from_nonce(&nonce, 1);
    let c = challenge_id_from_nonce(&nonce, 2);
    assert_eq!(a, b, "same (nonce, step) → same id");
    assert_ne!(a, c, "different steps → different ids");
    assert!(a
        .chars()
        .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit()));
    assert_eq!(a.len(), 26);
}

// verifies: FR-CONF-09 — token roundtrip verifies; any tampering fails.
#[test]
fn token_roundtrip_and_tamper() {
    let key = SessionKey(vec![1, 2, 3, 4, 5, 6, 7, 8]);
    let hash = [0xaa; 32];
    let token = mint_confirm_token(
        &key,
        "01JTQ8XK5M2N7P9R3T5V7W9Y",
        &hash,
        "device-owner",
        1_000,
    )
    .expect("mint");
    // mint twice → identical bytes (deterministic replay of reuse).
    let again = mint_confirm_token(
        &key,
        "01JTQ8XK5M2N7P9R3T5V7W9Y",
        &hash,
        "device-owner",
        1_000,
    )
    .expect("mint 2");
    assert_eq!(token.mac.0, again.mac.0);

    let record = nanowarden_schema::state::ChallengeRecord {
        call_hash: nanowarden_schema::event::Digest(hash),
        challenge: nanowarden_schema::confirm::Challenge {
            challenge_id: String::from("01JTQ8XK5M2N7P9R3T5V7W9Y"),
            tool: String::from("read_notes"),
            normalized_call_hash: token.mac.to_hex(), // value unused here
            principal: String::from("device-owner"),
            issued_at_ms: 900,
            expires_at_ms: 1_000,
        },
    };
    // Valid: hash and principal must match the call facts.
    let mut call_hash = [0u8; 32];
    call_hash.copy_from_slice(&hash);
    assert!(verify_confirm_token(
        &token,
        &record,
        "device-owner",
        &nanowarden_schema::event::Digest(call_hash),
        1_000,
        &key
    ));
    // Expired at expiry+1.
    assert!(!verify_confirm_token(
        &token,
        &record,
        "device-owner",
        &nanowarden_schema::event::Digest(call_hash),
        1_001,
        &key
    ));
    // Foreign principal (consent transplant).
    assert!(!verify_confirm_token(
        &token,
        &record,
        "roommate",
        &nanowarden_schema::event::Digest(call_hash),
        1_000,
        &key
    ));
    // Corrupted MAC (single-bit flip must also fail).
    let mut corrupt = token;
    corrupt.mac.0[0] ^= 0x01;
    assert!(!verify_confirm_token(
        &corrupt,
        &record,
        "device-owner",
        &nanowarden_schema::event::Digest(call_hash),
        1_000,
        &key
    ));
}

// verifies: FR-POL-01 — cross-layer tighten-only merge.
#[test]
fn cross_layer_merge_grid() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let agent = single_policy(json!([
        { "id": "agent-allow", "match": { "tool": "read_notes" }, "decision": "allow" }
    ]));
    let make = |rules: Value| {
        serde_json::from_value::<Policy>(json!({
            "schema_version": 1,
            "policy_id": "device",
            "revision": 1,
            "defaults": { "unknown_param_fields": "reject" },
            "budgets": { "max_steps_per_session": 10 },
            "rules": rules
        }))
        .expect("device policy")
    };

    // agent allow + device allow → allow.
    let both_allow = CompiledBundle::layered(
        vec![
            agent.clone(),
            make(json!([
                { "id": "d-allow", "match": { "tool": "read_notes" }, "decision": "allow" }
            ])),
        ],
        registry.clone(),
    );
    let s = state();
    let outcome = evaluate(&s, &both_allow, &ctx(1), &tool_call("~/a.md")).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Allow);

    // agent allow + device (allow + confirm) → need_confirm (tighten-only;
    // a confirm-only device layer would be a default deny, GV-POL-007).
    let tightened = CompiledBundle::layered(
        vec![
            agent.clone(),
            make(json!([
                { "id": "d-allow", "match": { "tool": "read_notes" }, "decision": "allow" },
                { "id": "d-confirm", "match": { "tool": "read_notes" }, "decision": "confirm",
                  "confirm": { "timeout_s": 30 } }
            ])),
        ],
        registry.clone(),
    );
    let outcome = evaluate(&s, &tightened, &ctx(1), &tool_call("~/a.md")).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm);
    assert_eq!(
        outcome.decision.reason.as_ref().map(|r| r.code),
        Some(ReasonCode::ConfirmationRequired)
    );

    // agent allow + device deny → deny.
    let denied = CompiledBundle::layered(
        vec![
            agent,
            make(json!([
                { "id": "d-deny", "match": { "tool": "read_notes" }, "decision": "deny" }
            ])),
        ],
        registry,
    );
    let outcome = evaluate(&s, &denied, &ctx(1), &tool_call("~/a.md")).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(
        outcome.decision.reason.as_ref().map(|r| r.code),
        Some(ReasonCode::PolicyDenied)
    );
}

// verifies: FR-GATE-02 — NFC key collisions in args are denied, not merged.
#[test]
fn nfc_key_collision_denied() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let bundle = CompiledBundle::single(
        single_policy(json!([
            { "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" }
        ])),
        registry,
    );
    // "café" (precomposed) vs "cafe" + combining acute: distinct raw keys,
    // identical after NFC → strict normalization must reject the call.
    let event = Event::ToolCall {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
        tool: String::from("read_notes"),
        args: json!({ "path": "~/n", "caf\u{e9}": 1, "cafe\u{301}": 2 }),
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    };
    let outcome = evaluate(&state(), &bundle, &ctx(1), &event).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(
        outcome.decision.reason.as_ref().map(|r| r.code),
        Some(ReasonCode::ParameterSchemaViolation)
    );
}

// verifies: FR-GATE-05 — per-tool 60 s sliding rate window boundaries.
#[test]
fn per_tool_rate_window() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let policy = serde_json::from_value::<Policy>(json!({
        "schema_version": 1, "policy_id": "rate", "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": { "per_tool_rate_per_min": 2 },
        "rules": [ { "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" } ]
    }))
    .expect("policy");
    let bundle = CompiledBundle::single(policy, registry);
    let base = 1_796_000_000_000u64;

    let s0 = state();
    let r1 = evaluate(&s0, &bundle, &ctx(base), &tool_call("~/1.md")).expect("1");
    let s1 = r1.delta.apply_to(&s0).expect("apply 1");
    let r2 = evaluate(&s1, &bundle, &ctx(base), &tool_call("~/2.md")).expect("2");
    let s2 = r2.delta.apply_to(&s1).expect("apply 2");
    // Third call inside the window exceeds rate=2 → GW-009.
    let r3 = evaluate(&s2, &bundle, &ctx(base), &tool_call("~/3.md")).expect("3");
    assert_eq!(
        r3.decision.reason.as_ref().map(|r| r.code),
        Some(ReasonCode::BudgetExceeded)
    );
    let s3 = r3.delta.apply_to(&s2).expect("apply 3");
    // 61 s later the window has drained → allowed again.
    let r4 = evaluate(&s3, &bundle, &ctx(base + 61_000), &tool_call("~/4.md")).expect("4");
    assert_eq!(r4.decision.verdict, Verdict::Allow);
}

// verifies: FR-CONF-08 — the core never renders human text.
#[test]
fn decisions_carry_no_human_text() {
    let registry = CapabilityRegistry::from_parts(vec![send_capability()], vec![]).expect("reg");
    let bundle = CompiledBundle::single(
        single_policy(json!([
            { "id": "a", "match": { "tool": "send_message" }, "decision": "allow" }
        ])),
        registry,
    );
    let event = Event::ToolCall {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
        tool: String::from("send_message"),
        args: json!({ "text": "hello" }),
        source: SourceTier::Untrusted,
        channel: Channel::Web,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    };
    let outcome = evaluate(&state(), &bundle, &ctx(1), &event).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(
        outcome.decision.reason.as_ref().map(|r| r.code),
        Some(ReasonCode::UntrustedSourceSensitiveTool)
    );
    let rendered = serde_json::to_string(&outcome.decision).expect("serialize");
    assert!(
        !rendered.contains("\"human_summary\"") && !rendered.contains("\"message\""),
        "no prose fields may exist on the decision contract"
    );
}

// verifies: NR-SEC-03 — SessionKey Debug never leaks key bytes (bottom line 6).
#[test]
fn session_key_debug_redacted() {
    let key = SessionKey(vec![0xde, 0xad, 0xbe, 0xef]);
    let rendered = format!("{key:?}");
    assert_eq!(rendered, "SessionKey([REDACTED])");
    assert!(!rendered.contains("deadbeef"));
    // EvalContext carries the key; its Debug must stay redacted too.
    let c = ctx(1);
    let rendered_ctx = format!("{c:?}");
    assert!(!rendered_ctx.contains("deadbeef"), "{rendered_ctx}");
}

// verifies: NR-REL-01 — risk floor decisions come out exactly as configured.
#[test]
fn risk_floor_sequences() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let make = |floor: RuleDecision| {
        let floor_json = match floor {
            RuleDecision::Confirm => "confirm",
            RuleDecision::Deny => "deny",
            RuleDecision::Allow => "allow",
        };
        let policy: Policy = serde_json::from_value(json!({
            "schema_version": 1, "policy_id": "floor", "revision": 1,
            "defaults": { "unknown_param_fields": "reject",
                          "risk_floor_verdict": { "L2": floor_json } },
            "budgets": { "max_steps_per_session": 10 },
            "rules": [ { "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" } ]
        }))
        .expect("policy");
        CompiledBundle::single(policy, registry.clone())
    };
    let s = state();
    let confirmed = evaluate(
        &s,
        &make(RuleDecision::Confirm),
        &ctx(1),
        &tool_call("~/a.md"),
    )
    .expect("confirm floor");
    assert_eq!(confirmed.decision.verdict, Verdict::NeedConfirm);
    let denied =
        evaluate(&s, &make(RuleDecision::Deny), &ctx(1), &tool_call("~/a.md")).expect("deny floor");
    assert_eq!(denied.decision.verdict, Verdict::Deny);
    let allowed = evaluate(
        &s,
        &make(RuleDecision::Allow),
        &ctx(1),
        &tool_call("~/a.md"),
    )
    .expect("allow floor");
    assert_eq!(allowed.decision.verdict, Verdict::Allow);
}

#[test]
fn glob_match_treats_star_in_text_as_wildcard_content() {
    use nanowarden_core::guard::glob_match;
    let patch = "*** Begin Patch\n*** Update File: .env\n@@\n-a\n+b\n*** End Patch";
    assert!(glob_match("*.env*", patch));
    assert!(glob_match("*.env*", "*** .env"));
    assert!(glob_match("*.env*", "/tmp/ws/.env"));
    assert!(glob_match("*.env*", ".env"));
    assert!(!glob_match("*.env*", "*** Update File: notes/hello.md"));
    assert!(glob_match("*", "***"));
    assert!(glob_match("a*b*c", "a**b-x*c"));
}
