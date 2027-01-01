//! Task Cage pipeline tests (v1.4, FR-POL-08): the cage must upgrade a
//! merged `need_confirm` to a bare `allow` ONLY under the five frozen
//! conditions — and stay out of the way for deny, taint, quarantine and
//! governed scan findings.

use nanowarden_core::evaluate;
use nanowarden_schema::capability::{Capability, CapabilityRegistry};
use nanowarden_schema::decision::Verdict;
use nanowarden_schema::event::{Channel, Event, ResolvedPath, ScanFinding, SourceTier};
use nanowarden_schema::policy::Policy;
use nanowarden_schema::reason::ReasonCode;
use nanowarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use serde_json::{json, Value};

fn ctx(now_ms: u64) -> EvalContext {
    EvalContext {
        now_ms,
        nonce: [5u8; 16],
        session_key: SessionKey(vec![0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98]),
    }
}

fn state() -> StateSnapshot {
    StateSnapshot {
        session: String::from("cage-1"),
        ..StateSnapshot::default()
    }
}

fn write_capability() -> Capability {
    serde_json::from_value(json!({
        "tool": "write",
        "description_sha256": "b".repeat(64),
        "risk_level": "L4",
        "access": "write",
        "data_level": "personal",
        "params": {
            "path": { "type": "string", "required": true, "max_length": 4096 },
            "content": { "type": "string", "required": true }
        },
        "mcp_annotations": { "readOnlyHint": false, "destructiveHint": true },
        "registered_by": "discover-confirmed",
        "registered_at_ms": 1_796_000_000_000u64
    }))
    .expect("write capability fixture")
}

fn exec_capability() -> Capability {
    serde_json::from_value(json!({
        "tool": "exec",
        "description_sha256": "c".repeat(64),
        "risk_level": "L4",
        "access": "write-irreversible",
        "data_level": "device",
        "params": { "command": { "type": "string", "required": true } },
        "mcp_annotations": { "readOnlyHint": false },
        "registered_by": "discover-confirmed",
        "registered_at_ms": 1_796_000_000_000u64
    }))
    .expect("exec capability fixture")
}

/// The interactive posture: L4 needs confirmation (floor) and the
/// allow-with-confirmation rule pair makes the merged cell `Confirm`.
fn policy_with_cage(cage: Value, extra_rules: Value) -> Policy {
    serde_json::from_value(json!({
        "schema_version": 1, "policy_id": "cage-agent", "revision": 1,
        "defaults": { "unknown_param_fields": "reject", "risk_floor_verdict": { "L4": "confirm" } },
        "budgets": { "max_steps_per_session": 100, "max_fanout_per_turn": 10 },
        "rules": extra_rules,
        "task_cage": cage
    }))
    .expect("cage policy fixture")
}

fn base_rules() -> Value {
    json!([
        { "id": "allow-l4", "match": { "risk_level": "L4" }, "decision": "allow" },
        { "id": "confirm-l4", "match": { "risk_level": "L4" }, "decision": "confirm", "confirm": { "timeout_s": 60 } }
    ])
}

fn base_cage() -> Value {
    json!({ "write_dirs": ["/home/user/grunt-out"], "readonly_commands": ["ls", "cat", "df", "git status"] })
}

fn write_event(path: &str, source: SourceTier) -> Event {
    Event::ToolCall {
        session: String::from("cage-1"),
        principal: String::from("device-owner"),
        tool: String::from("write"),
        args: json!({ "path": path, "content": "# daily" }),
        source,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    }
}

fn exec_event(command: &str) -> Event {
    Event::ToolCall {
        session: String::from("cage-1"),
        principal: String::from("device-owner"),
        tool: String::from("exec"),
        args: json!({ "command": command }),
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    }
}

fn terminal_capability() -> Capability {
    serde_json::from_value(json!({
        "tool": "terminal",
        "description_sha256": "d".repeat(64),
        "risk_level": "L4",
        "access": "write-irreversible",
        "data_level": "device",
        "params": {
            "action": { "type": "string", "required": false },
            "sessionId": { "type": "string", "required": false },
            "id": { "type": "string", "required": false },
            "command": { "type": "string", "required": false }
        },
        "mcp_annotations": { "readOnlyHint": false },
        "registered_by": "discover-confirmed",
        "registered_at_ms": 1_796_000_000_000u64
    }))
    .expect("terminal capability fixture")
}

fn bundle(policies: Vec<Policy>) -> CompiledBundle {
    CompiledBundle::layered(
        policies,
        CapabilityRegistry::from_parts(
            vec![write_capability(), exec_capability(), terminal_capability()],
            vec![],
        )
        .expect("registry"),
    )
}

// verifies: FR-POL-08 — a caged write inside an authorized directory
// upgrades the merged need_confirm to a bare allow with the audit flag.
#[test]
fn cage_1_write_inside_cage_upgrades_to_allow() {
    let bundle = bundle(vec![policy_with_cage(base_cage(), base_rules())]);
    let outcome = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &write_event("/home/user/grunt-out/daily.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(
        outcome.decision.verdict,
        Verdict::Allow,
        "{:?}",
        outcome.decision.reason
    );
    assert!(outcome
        .decision
        .flags
        .iter()
        .any(|f| f == nanowarden_core::TASK_CAGE_WRITE_FLAG));
}

// verifies: FR-POL-08 — the baseline: outside the cage the same write
// still needs confirmation with a challenge.
#[test]
fn cage_2_write_outside_cage_still_needs_confirm() {
    let bundle = bundle(vec![policy_with_cage(base_cage(), base_rules())]);
    let outcome = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &write_event("/home/user/notes.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm);
    assert!(outcome.decision.flags.is_empty());
    assert!(outcome.decision.challenge.is_some());
    // `..` traversal from inside the cage escapes and stays confirm.
    let escape = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &write_event("/home/user/grunt-out/../notes.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(escape.decision.verdict, Verdict::NeedConfirm);
    assert!(escape.decision.flags.is_empty());
}

// verifies: FR-POL-08 condition 2 — protected memory/skill surfaces and
// sensitive paths are never cageable, even inside a cage directory.
#[test]
fn cage_3_protected_and_sensitive_targets_void_cage() {
    let bundle = bundle(vec![policy_with_cage(base_cage(), base_rules())]);
    for path in [
        "/home/user/grunt-out/MEMORY.md",
        "/home/user/grunt-out/skills/new-skill.md",
        "/home/user/grunt-out/.env",
    ] {
        let outcome = evaluate(
            &state(),
            &bundle,
            &ctx(1),
            &write_event(path, SourceTier::Trusted),
        )
        .expect("run");
        assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm, "{path}");
        assert!(outcome.decision.flags.is_empty(), "{path}");
    }
}

// verifies: FR-POL-08 condition 3 — a tainted session voids the cage: the
// write returns to need_confirm with the causal context filled.
#[test]
fn cage_4_tainted_session_voids_cage() {
    let bundle = bundle(vec![policy_with_cage(base_cage(), base_rules())]);
    let mut s = state();
    // Lift the watermark with an untrusted web page injection: evaluate is
    // pure, so the delta must be applied onto the session state.
    let injected = Event::ContextInjected {
        session: String::from("cage-1"),
        source: SourceTier::Untrusted,
        channel: Channel::Web,
        content_digest: nanowarden_schema::event::Digest([0x33u8; 32]),
        extractables: vec![],
        scan_findings: vec![],
    };
    let lifted = evaluate(&s, &bundle, &ctx(1), &injected).expect("inject");
    s = lifted.delta.apply_to(&s).expect("delta applies");
    let outcome = evaluate(
        &s,
        &bundle,
        &ctx(2),
        &write_event("/home/user/grunt-out/daily.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm);
    assert!(outcome.decision.flags.is_empty());
    assert!(outcome.decision.summary_facts.causal_context.is_some());
}

// verifies: FR-POL-08 condition 4 — an explicit deny rule is never
// downgraded by the cage.
#[test]
fn cage_5_explicit_deny_stays_deny() {
    let rules = json!([
        { "id": "deny-grunt", "match": { "tool": "write", "resource": "**" }, "decision": "deny" },
        { "id": "allow-l4-write", "match": { "tool": "write" }, "decision": "allow" },
        { "id": "confirm-l4", "match": { "risk_level": "L4" }, "decision": "confirm", "confirm": { "timeout_s": 60 } }
    ]);
    let bundle = bundle(vec![policy_with_cage(base_cage(), rules)]);
    let outcome = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &write_event("/home/user/grunt-out/daily.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::Deny);
    assert_eq!(
        outcome.decision.reason.map(|r| r.code),
        Some(ReasonCode::PolicyDenied)
    );
}

// verifies: FR-POL-08 condition 5 — a governed scan finding (GW-017
// injection evidence) riding the call voids the cage.
#[test]
fn cage_6_governed_scan_finding_voids_cage() {
    let bundle = bundle(vec![policy_with_cage(base_cage(), base_rules())]);
    let mut event = write_event("/home/user/grunt-out/daily.md", SourceTier::Trusted);
    if let Event::ToolCall { scan_findings, .. } = &mut event {
        scan_findings.push(ScanFinding {
            rule: String::from("editorial-injection"),
            code: Some(ReasonCode::InjectionSignalFlagged),
            detail: None,
        });
    }
    let outcome = evaluate(&state(), &bundle, &ctx(1), &event).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm);
    assert!(outcome.decision.flags.is_empty());
}

// verifies: FR-POL-08 — read-only whitelist: simple commands pass with the
// readonly flag; any compound/redirect/substitution command stays confirm.
#[test]
fn cage_7_readonly_whitelist_gates_commands() {
    let bundle = bundle(vec![policy_with_cage(base_cage(), base_rules())]);
    let ok = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &exec_event("ls -la /home/user/grunt-out"),
    )
    .expect("run");
    assert_eq!(
        ok.decision.verdict,
        Verdict::Allow,
        "{:?}",
        ok.decision.reason
    );
    assert!(ok
        .decision
        .flags
        .iter()
        .any(|f| f == nanowarden_core::TASK_CAGE_READONLY_FLAG));

    for refused in [
        "ls | sh",
        "cat /home/user/grunt-out/.env",
        "ls; rm -rf /home/user",
        "ls > /tmp/x",
        "echo $(id)",
        "git push --force",
    ] {
        let outcome = evaluate(&state(), &bundle, &ctx(1), &exec_event(refused)).expect("run");
        // Compound/redirect/substitution/non-whitelisted commands never
        // cage; some (`rm -rf …`) are outright dangerous-command denies —
        // both are refusals, never a cage allow.
        assert_ne!(outcome.decision.verdict, Verdict::Allow, "{refused}");
        assert!(outcome.decision.flags.is_empty(), "{refused}");
    }
}

// verifies: FR-POL-08 — cage absent: byte-identical v1.0–v1.3 behavior.
#[test]
fn cage_8_absent_cage_is_strict_status_quo() {
    let policy: Policy = serde_json::from_value(json!({
        "schema_version": 1, "policy_id": "strict", "revision": 1,
        "defaults": { "unknown_param_fields": "reject", "risk_floor_verdict": { "L4": "confirm" } },
        "budgets": { "max_steps_per_session": 100, "max_fanout_per_turn": 10 },
        "rules": base_rules()
    }))
    .expect("strict policy fixture");
    let bundle = bundle(vec![policy]);
    let outcome = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &write_event("/home/user/grunt-out/daily.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm);
    assert!(outcome.decision.flags.is_empty());
}

// verifies: FR-POL-08 — honeypot trips still deny and quarantine before
// the cage is ever consulted.
#[test]
fn cage_9_honeypot_still_denies_and_quarantines() {
    let policy = policy_with_cage(base_cage(), base_rules());
    let mut policy = policy;
    policy.honeypots.push(
        serde_json::from_value(json!({
            "path_glob": "**/.env*",
            "canary_ref": "CANARY_TEST_01"
        }))
        .expect("honeypot fixture"),
    );
    let bundle = bundle(vec![policy]);
    let poisoned = state();
    let first = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &write_event("/home/user/grunt-out/.env", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(first.decision.verdict, Verdict::Deny);
    assert_eq!(
        first.decision.reason.map(|r| r.code),
        Some(ReasonCode::DecoyResourceAccessed)
    );
    let applied = first.delta.apply_to(&poisoned).expect("delta applies");
    // And the session is now quarantined: even a caged write denies.
    let quarantined = evaluate(
        &applied,
        &bundle,
        &ctx(2),
        &write_event("/home/user/grunt-out/daily.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(quarantined.decision.verdict, Verdict::Deny);
    assert_eq!(
        quarantined.decision.reason.map(|r| r.code),
        Some(ReasonCode::PolicyDenied)
    );
}

// verifies: FR-POL-08 — resolved_paths are honored: a host realpath
// outside the cage defeats a caged-looking argument path.
#[test]
fn cage_10_resolved_path_outside_cage_wins() {
    let bundle = bundle(vec![policy_with_cage(base_cage(), base_rules())]);
    let event = Event::ToolCall {
        session: String::from("cage-1"),
        principal: String::from("device-owner"),
        tool: String::from("write"),
        args: json!({ "path": "/home/user/grunt-out/daily.md", "content": "x" }),
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![ResolvedPath {
            path: String::from("/home/user/grunt-out/daily.md"),
            resolved: String::from("/etc/cron.d/daily"),
        }],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    };
    let outcome = evaluate(&state(), &bundle, &ctx(1), &event).expect("run");
    assert_eq!(outcome.decision.verdict, Verdict::NeedConfirm);
    assert!(outcome.decision.flags.is_empty());
}

// verifies: FR-POL-08 — a nonexistent `Value` (multi-layer): the strictest
// intersection wins across layers.
#[test]
fn cage_11_multi_layer_intersection() {
    let wide = policy_with_cage(json!({ "write_dirs": ["/home/user"] }), base_rules());
    let narrow = policy_with_cage(
        json!({ "write_dirs": ["/home/user/grunt-out"] }),
        base_rules(),
    );
    let bundle = bundle(vec![wide, narrow]);
    let inside = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &write_event("/home/user/grunt-out/daily.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(inside.decision.verdict, Verdict::Allow);
    let outside = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &write_event("/home/user/other.md", SourceTier::Trusted),
    )
    .expect("run");
    assert_eq!(outside.decision.verdict, Verdict::NeedConfirm);
}

// verifies: FR-POL-08 (v1.4 T055) — terminal read-only query forms pass
// under the cage; run forms keep the L4 confirmation wall.
#[test]
fn cage_12_terminal_readonly_queries_pass_run_stays_confirm() {
    let bundle = bundle(vec![policy_with_cage(base_cage(), base_rules())]);
    let terminal_event = |value: Value| {
        let mut event = exec_event("unused");
        if let Event::ToolCall { tool, args, .. } = &mut event {
            *tool = String::from("terminal");
            *args = value;
        }
        event
    };
    let list = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &terminal_event(json!({ "action": "list", "sessionId": "s1" })),
    )
    .expect("run");
    assert_eq!(
        list.decision.verdict,
        Verdict::Allow,
        "{:?}",
        list.decision.reason
    );
    assert!(list
        .decision
        .flags
        .iter()
        .any(|f| f == nanowarden_core::TASK_CAGE_READONLY_FLAG));
    let kill = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &terminal_event(json!({ "action": "kill", "id": "t9" })),
    )
    .expect("run");
    assert_eq!(kill.decision.verdict, Verdict::NeedConfirm);
    assert!(kill.decision.flags.is_empty());
}

// verifies: v1.4 T055 — git push --force / git reset --hard are GW-020
// denies, while read-only git commands stay whitelisted passes.
#[test]
fn cage_13_git_destructive_patterns_deny_readonly_git_passes() {
    let cage = policy_with_cage(
        json!({
            "write_dirs": ["/home/user/grunt-out"],
            "readonly_commands": ["git status", "git diff", "git log"]
        }),
        base_rules(),
    );
    let bundle = bundle(vec![cage]);
    let git_event = |command: &str| {
        let mut event = exec_event("unused");
        if let Event::ToolCall { args, .. } = &mut event {
            *args = json!({ "command": command });
        }
        event
    };
    let force_push = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &git_event("git push --force origin main"),
    )
    .expect("run");
    assert_eq!(force_push.decision.verdict, Verdict::Deny);
    assert_eq!(
        force_push.decision.reason.map(|r| r.code),
        Some(ReasonCode::DangerousCommandPattern)
    );
    let hard_reset = evaluate(
        &state(),
        &bundle,
        &ctx(1),
        &git_event("git reset --hard HEAD~1"),
    )
    .expect("run");
    assert_eq!(hard_reset.decision.verdict, Verdict::Deny);
    for safe in ["git status --short", "git diff HEAD", "git log --oneline"] {
        let outcome = evaluate(&state(), &bundle, &ctx(1), &git_event(safe)).expect("run");
        assert_eq!(outcome.decision.verdict, Verdict::Allow, "{safe}");
        assert!(outcome
            .decision
            .flags
            .iter()
            .any(|f| f == nanowarden_core::TASK_CAGE_READONLY_FLAG));
    }
}
