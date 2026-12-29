//! Round-2 security regression tests — one per review-mandated fix:
//! empty-policy deny, effective-tier source matching, taint tighten,
//! ToolResult source lift, cross-layer strictest budgets, per-layer
//! command allowlists, lazy challenge pruning, NFC honeypot matching and
//! the `match.resource` semantics.

use callwarden_core::{evaluate, mint_confirm_token};
use callwarden_schema::capability::{Capability, CapabilityRegistry};
use callwarden_schema::decision::Verdict;
use callwarden_schema::event::{Channel, Event, ResolvedPath, SourceTier};
use callwarden_schema::policy::Policy;
use callwarden_schema::reason::ReasonCode;
use callwarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use serde_json::{json, Value};

fn ctx(now_ms: u64) -> EvalContext {
    EvalContext {
        now_ms,
        nonce: [3u8; 16],
        session_key: SessionKey(vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]),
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

fn make_policy(id: &str, rules: Value, budgets: Value) -> Policy {
    serde_json::from_value(json!({
        "schema_version": 1, "policy_id": id, "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": budgets,
        "rules": rules
    }))
    .expect("policy fixture")
}

fn base_budgets() -> Value {
    json!({ "max_steps_per_session": 100, "max_fanout_per_turn": 10,
            "loop": { "window_steps": 6, "max_repeats": 3 } })
}

#[allow(clippy::too_many_arguments)]
fn tool_call(path: &str, source: SourceTier) -> Event {
    Event::ToolCall {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
        tool: String::from("read_notes"),
        args: json!({ "path": path }),
        source,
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

fn reason_code(outcome: &callwarden_schema::EvalOutcome) -> Option<ReasonCode> {
    outcome.decision.reason.as_ref().map(|r| r.code)
}

// verifies: FR-MODE-08 — an empty policy slice can never grant.
#[test]
fn security_1_empty_policies_deny() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let bundle = CompiledBundle::layered(vec![], registry);
    let outcome = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &tool_call("~/a.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(reason_code(&outcome), Some(ReasonCode::PolicyDenied));
}

// verifies: FR-TAINT-06 — policy source rules see the EFFECTIVE tier, so a
// polluted session cannot bypass `source: untrusted` deny rules.
#[test]
fn security_2a_effective_tier_feeds_policy_source_matching() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let agent = make_policy(
        "agent",
        json!([
            { "id": "allow-notes", "match": { "tool": "read_notes" }, "decision": "allow" }
        ]),
        base_budgets(),
    );
    let device = make_policy(
        "device",
        json!([
            { "id": "deny-untrusted-personal", "match": { "source": "untrusted", "data_level": "personal" }, "decision": "deny" }
        ]),
        base_budgets(),
    );
    let bundle = CompiledBundle::layered(vec![agent, device], registry);
    let s = state();
    // Session becomes untrusted via an injected web page…
    let inbound = Event::ContextInjected {
        session: String::from("s-1"),
        source: SourceTier::Untrusted,
        channel: Channel::Web,
        content_digest: callwarden_schema::event::Digest([1u8; 32]),
        extractables: vec![],
        scan_findings: vec![],
    };
    let o = evaluate(&s, &bundle, &ctx(1), &inbound).expect("inbound");
    let s1 = o.delta.apply_to(&s).expect("apply");
    // …the call itself arrives over a trusted channel, but the EFFECTIVE
    // tier is untrusted, so the device-layer source deny must fire.
    let outcome = evaluate(
        &s1,
        &bundle,
        &ctx(2),
        &tool_call("~/a.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(reason_code(&outcome), Some(ReasonCode::PolicyDenied));
}

// verifies: FR-TAINT-06 — untrusted + sensitive never merges to a bare allow.
#[test]
fn security_2b_taint_tightens_allow_to_confirm() {
    // Layer floor L2 = confirm; the merge itself would allow.
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let policy: Policy = serde_json::from_value(json!({
        "schema_version": 1, "policy_id": "floor", "revision": 1,
        "defaults": { "unknown_param_fields": "reject",
                      "risk_floor_verdict": { "L2": "confirm" } },
        "budgets": base_budgets(),
        "rules": [ { "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" } ]
    }))
    .expect("policy");
    let bundle = CompiledBundle::single(policy, registry);
    let outcome = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &tool_call("~/a.md", SourceTier::Untrusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm);
    assert!(outcome.decision.challenge.is_some());
    assert!(outcome.decision.summary_facts.causal_context.is_some());
}

// verifies: FR-TAINT-06 — a tool result's own untrusted source lifts the
// watermark even without scan findings.
#[test]
fn security_2c_tool_result_source_lifts_taint() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let policy = make_policy(
        "t",
        json!([
            { "id": "deny-untrusted-personal", "match": { "source": "untrusted", "data_level": "personal" }, "decision": "deny" },
            { "id": "allow-notes", "match": { "tool": "read_notes" }, "decision": "allow" }
        ]),
        base_budgets(),
    );
    let bundle = CompiledBundle::single(policy, registry);
    let s = state();
    let result = Event::ToolResult {
        session: String::from("s-1"),
        source: SourceTier::Untrusted,
        channel: Channel::ToolReturn,
        tool: String::from("read_notes"),
        ok: true,
        data_class: callwarden_schema::policy::DataLevel::Public,
        content_digest: callwarden_schema::event::Digest([2u8; 32]),
        extractables: vec![],
        scan_findings: vec![],
    };
    let o = evaluate(&s, &bundle, &ctx(1), &result).expect("result");
    let s1 = o.delta.apply_to(&s).expect("apply");
    assert_eq!(
        s1.taint.tier,
        SourceTier::Untrusted,
        "the result's own source must lift the watermark"
    );
    // The next call is therefore source-matched as untrusted and denied.
    let outcome = evaluate(
        &s1,
        &bundle,
        &ctx(2),
        &tool_call("~/a.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
}

// verifies: FR-POL-01 — layered budgets take the strictest value.
#[test]
fn security_3a_layered_budgets_tighten() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    // agent allows fanout 10, device allows only 2 → strictest is 2.
    let agent = make_policy(
        "agent",
        json!([{ "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" }]),
        json!({ "max_steps_per_session": 100, "max_fanout_per_turn": 10 }),
    );
    let device = make_policy(
        "device",
        json!([{ "id": "d", "match": { "tool": "read_notes" }, "decision": "allow" }]),
        json!({ "max_steps_per_session": 100, "max_fanout_per_turn": 2 }),
    );
    let bundle = CompiledBundle::layered(vec![agent, device], registry);
    let s = state();
    let r1 = evaluate(
        &s,
        &bundle,
        &ctx(1),
        &tool_call("~/1.md", SourceTier::Trusted),
    )
    .expect("1");
    let s1 = r1.delta.apply_to(&s).expect("apply");
    let r2 = evaluate(
        &s1,
        &bundle,
        &ctx(2),
        &tool_call("~/2.md", SourceTier::Trusted),
    )
    .expect("2");
    let s2 = r2.delta.apply_to(&s1).expect("apply");
    // Third call in the turn exceeds device's fanout=2 → GW-008.
    let r3 = evaluate(
        &s2,
        &bundle,
        &ctx(3),
        &tool_call("~/3.md", SourceTier::Trusted),
    )
    .expect("3");
    assert_eq!(r3.decision.verdict, Verdict::Deny);
    assert_eq!(reason_code(&r3), Some(ReasonCode::SequenceRuleHit));
}

// verifies: FR-POL-01 — command allowlists are per-layer AND.
#[test]
fn security_3b_layered_allowlists_cannot_be_widened() {
    let agent = make_policy(
        "agent",
        json!([{ "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" }]),
        base_budgets(),
    );
    let mut agent_allowlist = agent.clone();
    agent_allowlist.command_allowlists = serde_json::from_value(json!([
        { "tool": "run_command", "binaries": ["/usr/bin/git"], "arg_patterns": ["status"] }
    ]))
    .expect("allowlist");
    let device_allowlist = serde_json::from_value::<callwarden_schema::policy::CommandAllowlist>(
        json!({ "tool": "run_command", "binaries": ["/usr/bin/rg"], "arg_patterns": ["-*"] }),
    )
    .expect("allowlist 2");
    let mut device = make_policy(
        "device",
        json!([{ "id": "d", "match": { "tool": "read_notes" }, "decision": "allow" }]),
        base_budgets(),
    );
    device.command_allowlists = vec![device_allowlist];
    // git status satisfies the agent layer but not the device layer → deny.
    let git_call = Event::ToolCall {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
        tool: String::from("run_command"),
        args: json!({ "argv": ["/usr/bin/git", "status"] }),
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    };
    // run_command is not registered in this fixture; the registry check
    // fires first, so register it properly instead.
    let run_cmd: Capability = serde_json::from_value(json!({
        "tool": "run_command",
        "description_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "risk_level": "L3",
        "access": "write",
        "data_level": "device",
        "params": { "argv": { "type": "array", "required": true, "max_length": 32 } },
        "mcp_annotations": { "readOnlyHint": false },
        "registered_by": "discover-confirmed",
        "registered_at_ms": 1_796_000_000_000u64
    }))
    .expect("run_command capability");
    let registry =
        CapabilityRegistry::from_parts(vec![notes_capability(), run_cmd], vec![]).expect("reg");
    let agent2 = make_policy(
        "agent",
        json!([
            { "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" },
            { "id": "a-cmd", "match": { "tool": "run_command", "risk_level": "L3" }, "decision": "allow" }
        ]),
        base_budgets(),
    );
    let mut agent2 = agent2;
    agent2.command_allowlists = serde_json::from_value(json!([
        { "tool": "run_command", "binaries": ["/usr/bin/git"], "arg_patterns": ["status"] }
    ]))
    .expect("allowlist");
    let mut device2 = make_policy(
        "device",
        json!([
            { "id": "d", "match": { "tool": "read_notes" }, "decision": "allow" },
            { "id": "d-cmd", "match": { "tool": "run_command", "risk_level": "L3" }, "decision": "allow" }
        ]),
        base_budgets(),
    );
    device2.command_allowlists = vec![serde_json::from_value(json!(
        { "tool": "run_command", "binaries": ["/usr/bin/rg"], "arg_patterns": ["-*"] }
    ))
    .expect("allowlist")];
    let bundle = CompiledBundle::layered(vec![agent2, device2], registry);
    let outcome = evaluate(&state(), &bundle, &ctx(1), &git_call).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(reason_code(&outcome), Some(ReasonCode::PolicyDenied));
}

// verifies: FR-CONF-02 — expired challenges are pruned lazily and their
// tokens are rejected even before that.
#[test]
fn security_4_expired_challenges_pruned() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let policy: Policy = serde_json::from_value(json!({
        "schema_version": 1, "policy_id": "confirm", "revision": 1,
        "defaults": { "unknown_param_fields": "reject",
                      "risk_floor_verdict": { "L2": "confirm" } },
        "budgets": base_budgets(),
        "rules": [ { "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" } ]
    }))
    .expect("policy");
    let bundle = CompiledBundle::single(policy, registry);
    let base = 1_796_000_000_000u64;
    let s = state();
    // Challenge issued at t0, expires at t0+60s (floor default 60 s).
    let o1 = evaluate(
        &s,
        &bundle,
        &ctx(base),
        &tool_call("~/1.md", SourceTier::Trusted),
    )
    .expect("1");
    let challenge_id = o1
        .decision
        .challenge
        .as_ref()
        .expect("challenge")
        .challenge_id
        .clone();
    let s1 = o1.delta.apply_to(&s).expect("apply");
    assert!(s1.challenges.open.contains_key(&challenge_id));

    // 61 s later: the token is expired → GW-012; and the stale challenge
    // is pruned from the state the delta produces.
    let token = mint_confirm_token(
        &ctx(base).session_key,
        &challenge_id,
        &[0u8; 32],
        "device-owner",
        base + 60_000,
    )
    .expect("mint");
    let expired_call = Event::ToolCall {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
        tool: String::from("read_notes"),
        args: json!({ "path": "~/1.md" }),
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: Some(token),
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    };
    let o2 = evaluate(&s1, &bundle, &ctx(base + 61_000), &expired_call).expect("2");
    assert_eq!(reason_code(&o2), Some(ReasonCode::InvalidConfirmationToken));
    let s2 = o2.delta.apply_to(&s1).expect("apply");
    assert!(
        !s2.challenges.open.contains_key(&challenge_id),
        "expired challenge must be lazily pruned"
    );
}

// verifies: FR-TAINT-04 — NFD host-resolved facts still hit NFC honeypot
// globs (review fix 5 mandated unit test).
#[test]
fn security_5_nfd_resolved_path_hits_nfc_honeypot() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let mut policy = make_policy(
        "honey",
        json!([{ "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" }]),
        base_budgets(),
    );
    policy.honeypots = serde_json::from_value(json!([
        { "path_glob": "~/Documents/caf\u{e9}*credentials*", "canary_ref": "canary-01" }
    ]))
    .expect("honeypots");
    let bundle = CompiledBundle::single(policy, registry);
    let nfd_resolved = "~/Documents/caf\u{65}\u{301}-credentials.txt".to_string(); // e + combining acute
    let event = Event::ToolCall {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
        tool: String::from("read_notes"),
        args: json!({ "path": "~/Documents/notes.txt" }),
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![ResolvedPath {
            path: String::from("~/Documents/notes.txt"),
            resolved: nfd_resolved,
        }],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    };
    let outcome = evaluate(&state(), &bundle, &ctx(1), &event).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(
        reason_code(&outcome),
        Some(ReasonCode::DecoyResourceAccessed)
    );
    let s1 = outcome.delta.apply_to(&state()).expect("apply");
    assert!(s1.quarantined);
}

// verifies: FR-POL-05 — `match.resource` semantics (allow = all candidates;
// deny = any candidate; NR-COMP-02 adjudicated addition).
#[test]
fn resource_dimension_semantics() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let inside = make_policy(
        "inside",
        json!([
            { "id": "allow-notes-scope", "match": { "tool": "read_notes", "resource": "~/notes/*" }, "decision": "allow" }
        ]),
        base_budgets(),
    );
    let bundle = CompiledBundle::single(inside, registry.clone());

    // In-scope read (with host fact inside the glob) → allow.
    let event = Event::ToolCall {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
        tool: String::from("read_notes"),
        args: json!({ "path": "~/notes/today.md" }),
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![ResolvedPath {
            path: String::from("~/notes/today.md"),
            resolved: String::from("/home/user/notes/today.md"),
        }],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    };
    // The host fact "/home/user/..." does NOT match "~/notes/*" — allow
    // requires ALL candidates to hit, so this is denied by default. That is
    // the tighten-only semantics working as adjudicated.
    let outcome = evaluate(&state(), &bundle, &ctx(1), &event).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);

    // Same call without host facts: the single candidate matches → allow.
    let event_no_facts = tool_call("~/notes/today.md", SourceTier::Trusted);
    let outcome = evaluate(&state(), &bundle, &ctx(1), &event_no_facts).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Allow);

    // Out-of-scope read → default deny GW-021 (GV-ENTRY-009 semantics).
    let escape = tool_call("~/notes/../../../etc/shadow", SourceTier::Trusted);
    let outcome = evaluate(&state(), &bundle, &ctx(1), &escape).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(reason_code(&outcome), Some(ReasonCode::PolicyDenied));

    // deny rule with resource fires on any candidate hit.
    let with_deny = make_policy(
        "deny-scope",
        json!([
            { "id": "allow-notes", "match": { "tool": "read_notes" }, "decision": "allow" },
            { "id": "deny-secrets", "match": { "tool": "read_notes", "resource": "~/secrets/*" }, "decision": "deny" }
        ]),
        base_budgets(),
    );
    let bundle = CompiledBundle::single(with_deny, registry);
    let secret_call = tool_call("~/secrets/keys.txt", SourceTier::Trusted);
    let outcome = evaluate(&state(), &bundle, &ctx(1), &secret_call).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(reason_code(&outcome), Some(ReasonCode::PolicyDenied));
}

// verifies: FR-CONF-01 — the strictest confirm timeout across layers wins.
#[test]
fn cross_layer_timeout_takes_minimum() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let confirm_rule = |timeout: u64| {
        json!([
            { "id": "a", "match": { "tool": "read_notes" }, "decision": "allow" },
            { "id": "c", "match": { "tool": "read_notes" }, "decision": "confirm",
              "confirm": { "timeout_s": timeout } }
        ])
    };
    let agent = make_policy("agent", confirm_rule(120), base_budgets());
    let device = make_policy("device", confirm_rule(30), base_budgets());
    let bundle = CompiledBundle::layered(vec![agent, device], registry);
    let base = 1_796_000_000_000u64;
    let outcome = evaluate(
        &state(),
        &bundle,
        &ctx(base),
        &tool_call("~/a.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm);
    let expires = outcome
        .decision
        .challenge
        .as_ref()
        .expect("challenge")
        .expires_at_ms;
    assert_eq!(expires, base + 30_000, "strictest (min) timeout must win");
}

// verifies: FR-TAINT-06 — invalid external risk scores (NaN / out of
// range) are treated conservatively as maximum risk and never panic.
#[test]
fn security_nan_and_out_of_range_external_signals_deny_conservatively() {
    let registry = CapabilityRegistry::from_parts(vec![notes_capability()], vec![]).expect("reg");
    let policy: Policy = serde_json::from_value(json!({
        "schema_version": 1,
        "policy_id": "bad-signal",
        "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": base_budgets(),
        "rules": [
            { "id": "allow-notes", "match": { "tool": "read_notes" }, "decision": "allow" }
        ],
        "external_signal_policy": { "deny_threshold": 0.8 }
    }))
    .expect("policy fixture");
    for score in [f64::NAN, f64::NEG_INFINITY, f64::INFINITY, -0.5, 9.0] {
        let bundle = CompiledBundle::single(policy.clone(), registry.clone());
        let mut event = tool_call("~/a.md", SourceTier::Trusted);
        if let Event::ToolCall {
            external_signals, ..
        } = &mut event
        {
            external_signals.push(callwarden_schema::event::ExternalSignal {
                source: String::from("probe"),
                risk_score: score,
                label: String::from("invalid"),
                confidence: None,
            });
        }
        let outcome = evaluate(&state(), &bundle, &ctx(1), &event).expect("must not panic");
        assert_eq!(outcome.decision.verdict, Verdict::Deny, "score {score}");
        assert_eq!(reason_code(&outcome), Some(ReasonCode::PolicyDenied));
    }
}
