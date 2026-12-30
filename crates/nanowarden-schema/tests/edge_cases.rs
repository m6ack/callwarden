//! Boundary unit tests beyond the shipped conformance vectors: deep
//! duplicate keys, trailing-content tolerance, truncated UTF-8, NFC and
//! path folding, timeout bounds, decision invariants, registry lookup,
//! delta CAS and the in-memory audit seam.

use nanowarden_schema::audit::{
    AuditEntry, AuditMode, AuditParams, AuditReader, AuditSink, InMemoryAuditStore,
};
use nanowarden_schema::capability::{Capability, CapabilityRegistry, McpAnnotations};
use nanowarden_schema::decision::{ChallengeNotice, Decision, ReasonDetail, SummaryFacts, Verdict};
use nanowarden_schema::parser::{parse_strict_json, to_canonical_json};
use nanowarden_schema::validate::{parse_and_validate_capability, parse_and_validate_policy};
use nanowarden_schema::WardenError;
use serde_json::{json, Value};

fn policy_json(json: Value) -> Result<nanowarden_schema::policy::Policy, WardenError> {
    parse_and_validate_policy(json.to_string().as_bytes())
}

fn base_policy(rules: Value) -> Value {
    json!({
        "schema_version": 1,
        "policy_id": "test-local",
        "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": { "max_steps_per_session": 40, "max_fanout_per_turn": 6,
                     "loop": { "window_steps": 6, "max_repeats": 3 } },
        "rules": rules
    })
}

// verifies: FR-GATE-02 — duplicate keys are caught at arbitrary depth.
#[test]
fn duplicate_key_at_depth_is_rejected() {
    let mut doc = String::from(r#"{"l1":{"l2":{"l3":{"l4":{"l5":{"k":1,"k":2}}}}}}"#);
    assert!(matches!(
        parse_strict_json(doc.as_bytes()),
        Err(WardenError::StrictParse(_))
    ));
    // The same document without the duplicate parses fine.
    doc = String::from(r#"{"l1":{"l2":{"l3":{"l4":{"l5":{"k":1,"j":2}}}}}}"#);
    assert!(parse_strict_json(doc.as_bytes()).is_ok());
}

// verifies: FR-GATE-02 — trailing whitespace is fine, trailing content is not.
#[test]
fn trailing_whitespace_ok_content_rejected() {
    assert!(parse_strict_json(b"{\"a\":1} \n\t ").is_ok());
    assert!(matches!(
        parse_strict_json(b"{\"a\":1} {}"),
        Err(WardenError::StrictParse(_))
    ));
    assert!(matches!(
        parse_strict_json(b"{\"a\":1}x"),
        Err(WardenError::StrictParse(_))
    ));
}

// verifies: FR-GATE-02 — truncated multi-byte UTF-8 never parses.
#[test]
fn truncated_utf8_rejected() {
    let s = "中文/path";
    // Keep only the first 2 bytes of 文 (3-byte codepoint) → incomplete sequence.
    let bytes = &s.as_bytes()[..2];
    assert!(matches!(
        parse_strict_json(bytes),
        Err(WardenError::StrictParse(msg)) if msg.contains("UTF-8")
    ));
}

// verifies: FR-GATE-13 — lexical folding stays pure and never touches the filesystem.
#[test]
fn path_folding_rules() {
    use nanowarden_schema::normalize::normalize_path;
    assert_eq!(
        normalize_path("~/notes/../../../etc/shadow"),
        "../etc/shadow"
    );
    assert_eq!(normalize_path("/a/../../b"), "/b");
    assert_eq!(normalize_path("a/./b//c/"), "a/b/c");
    assert_eq!(normalize_path("../../../keep"), "../../../keep");
    assert_eq!(normalize_path("/"), "/");
}

// verifies: FR-GATE-13 — NUL stripping + NFC (GV-ENTRY-007/010 classes).
#[test]
fn string_normalization_nul_and_nfc() {
    use nanowarden_schema::normalize::normalize_string;
    assert_eq!(normalize_string("a\0b\0"), "ab");
    assert_eq!(normalize_string("cafe\u{0301}"), "café");
    assert_eq!(normalize_string("中文"), "中文");
}

// verifies: FR-MODE-08 (bottom line 8) — L4 floor can never be `allow`.
#[test]
fn l4_risk_floor_allow_rejected_but_confirm_ok() {
    let bad = json!({
        "schema_version": 1, "policy_id": "t", "revision": 1,
        "defaults": { "risk_floor_verdict": { "L4": "allow" } },
        "budgets": { "max_steps_per_session": 5 },
        "rules": []
    });
    assert!(matches!(
        policy_json(bad),
        Err(WardenError::PolicyInvalid(msg)) if msg.contains("bottom line 8")
    ));

    let good = json!({
        "schema_version": 1, "policy_id": "t", "revision": 1,
        "defaults": { "risk_floor_verdict": { "L4": "confirm", "L1": "allow" } },
        "budgets": { "max_steps_per_session": 5 },
        "rules": []
    });
    assert!(policy_json(good).is_ok());
}

// verifies: FR-CONF-01 — confirm timeout bounds per the policy schema.
#[test]
fn confirm_timeout_bounds() {
    let make = |timeout: u64| {
        json!({
            "schema_version": 1, "policy_id": "t", "revision": 1,
            "defaults": { "unknown_param_fields": "reject" },
            "budgets": { "max_steps_per_session": 5 },
            "rules": [
                { "id": "c", "match": { "tool": "x" }, "decision": "confirm",
                  "confirm": { "timeout_s": timeout } }
            ]
        })
    };
    assert!(policy_json(make(1)).is_ok());
    assert!(policy_json(make(86_400)).is_ok());
    assert!(policy_json(make(0)).is_err());
    assert!(policy_json(make(86_401)).is_err());

    // A confirm rule without the confirm block is invalid…
    let missing = json!({
        "schema_version": 1, "policy_id": "t", "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": { "max_steps_per_session": 5 },
        "rules": [ { "id": "c", "match": { "tool": "x" }, "decision": "confirm" } ]
    });
    assert!(policy_json(missing).is_err());

    // …and a non-confirm rule must not carry a confirm block.
    let extra = json!({
        "schema_version": 1, "policy_id": "t", "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": { "max_steps_per_session": 5 },
        "rules": [
            { "id": "a", "match": { "tool": "x" }, "decision": "allow",
              "confirm": { "timeout_s": 30 } }
        ]
    });
    assert!(policy_json(extra).is_err());
}

// verifies: FR-CONF-02/09 — decision invariants hold at construction.
#[test]
fn decision_invariants() {
    let facts = SummaryFacts {
        tool: "file_delete".to_string(),
        canonical_target: None,
        risk_level: None,
        irreversible: None,
        causal_context: None,
    };
    let reason = ReasonDetail {
        code: nanowarden_schema::ReasonCode::ConfirmationRequired,
        params: None,
    };
    // deny without reason → error; deny with reason → ok.
    assert!(Decision::new(Verdict::Deny, None, facts.clone(), None, vec![]).is_err());
    let deny = Decision::new(
        Verdict::Deny,
        Some(reason.clone()),
        facts.clone(),
        None,
        vec![],
    )
    .expect("deny with reason");
    assert!(deny.verdict.requires_reason());

    // need_confirm requires the challenge; others must not carry one.
    let challenge = ChallengeNotice {
        challenge_id: "01JTQ8XK5M2N7P9R3T5V7W9Y".to_string(),
        normalized_call_hash: "b1946ac92492d2347c6235b4d2611184e0a4c7e2b5c1a3d4e5f6a7b8c9d0e1f2"
            .to_string(),
        expires_at_ms: 1_796_000_300_000,
    };
    assert!(Decision::new(
        Verdict::NeedConfirm,
        Some(reason),
        facts.clone(),
        None,
        vec![]
    )
    .is_err());
    assert!(
        Decision::new(
            Verdict::NeedConfirm,
            None,
            facts.clone(),
            Some(challenge.clone()),
            vec![]
        )
        .is_err(),
        "need_confirm needs BOTH reason and challenge"
    );
    assert!(Decision::new(
        Verdict::NeedConfirm,
        Some(ReasonDetail {
            code: nanowarden_schema::ReasonCode::ConfirmationRequired,
            params: None
        }),
        facts,
        Some(challenge),
        vec![]
    )
    .is_ok());

    // allow must not carry a reason (it is not a denial).
    assert!(Decision::new(
        Verdict::Allow,
        None,
        SummaryFacts {
            tool: "t".into(),
            canonical_target: None,
            risk_level: None,
            irreversible: None,
            causal_context: None
        },
        None,
        vec![]
    )
    .is_ok());
}

// verifies: FR-GATE-01/10 — registry lookup + nearest-name hint.
#[test]
fn registry_lookup_and_nearest() {
    let cap: Capability = serde_json::from_value(json!({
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
    .expect("capability fixture");
    let registry = CapabilityRegistry::from_parts(vec![cap.clone()], vec!["old_tool".to_string()])
        .expect("registry");

    assert!(matches!(
        registry.lookup("read_notes"),
        nanowarden_schema::capability::RegistryLookup::Active(_)
    ));
    assert_eq!(
        registry.lookup("old_tool"),
        nanowarden_schema::capability::RegistryLookup::Disabled
    );
    assert_eq!(
        registry.lookup("notes_red"),
        nanowarden_schema::capability::RegistryLookup::Missing
    );
    assert_eq!(registry.nearest_tool("notes_red"), Some("read_notes"));

    // Active + disabled for the same tool is an invalid registry state.
    assert!(CapabilityRegistry::from_parts(vec![cap], vec!["read_notes".to_string()]).is_err());
}

// verifies: FR-GATE-02 — capability validation rejects contract violations.
#[test]
fn capability_validation_rejections() {
    let good = json!({
        "tool": "read_notes",
        "description_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "risk_level": "L2",
        "access": "read",
        "data_level": "personal",
        "params": {},
        "mcp_annotations": { "readOnlyHint": true },
        "registered_by": "discover-confirmed",
        "registered_at_ms": 1_796_000_000_000u64
    });
    assert!(parse_and_validate_capability(good.to_string().as_bytes()).is_ok());

    let mut bad_hash = good.clone();
    bad_hash["description_sha256"] = json!("SHORT");
    assert!(parse_and_validate_capability(bad_hash.to_string().as_bytes()).is_err());

    let mut bad_level = good.clone();
    bad_level["data_level"] = json!("any"); // `any` is match-only vocabulary
    assert!(parse_and_validate_capability(bad_level.to_string().as_bytes()).is_err());

    let mut no_annotations = good.clone();
    no_annotations["mcp_annotations"] = json!({});
    assert!(parse_and_validate_capability(no_annotations.to_string().as_bytes()).is_err());

    // Unknown fields are rejected on capability documents too.
    let mut unknown = good.clone();
    unknown["surprise"] = json!(true);
    assert!(parse_and_validate_capability(unknown.to_string().as_bytes()).is_err());
}

// verifies: NR-PORT-04 — delta application follows the CAS version contract.
#[test]
fn state_delta_cas_contract() {
    use nanowarden_schema::state::{StateChanges, StateDelta, StateSnapshot};
    let snap = StateSnapshot {
        session: "s-1".to_string(),
        ..Default::default()
    };
    let delta = StateDelta {
        base_version: 0,
        next_version: 1,
        changes: StateChanges {
            quarantined: Some(true),
            ..Default::default()
        },
    };
    let applied = delta.apply_to(&snap).expect("apply");
    assert_eq!(applied.version, 1);
    assert!(applied.quarantined);

    let stale = StateDelta {
        base_version: 5,
        next_version: 6,
        changes: StateChanges::default(),
    };
    assert!(
        stale.apply_to(&applied).is_none(),
        "version mismatch must be rejected"
    );
    let bad_step = StateDelta {
        base_version: 1,
        next_version: 3,
        changes: StateChanges::default(),
    };
    assert!(
        bad_step.apply_to(&applied).is_none(),
        "next_version must be base+1"
    );
}

// verifies: FR-AUDIT-01 — the injected seam appends and reads in order.
#[test]
fn in_memory_audit_store_roundtrip() {
    use nanowarden_schema::decision::Verdict;
    let store = InMemoryAuditStore::new();
    let entry = AuditEntry {
        v: 1,
        ts_ms: 1_796_000_000_123,
        engine_version: "0.1.0".to_string(),
        policy_hash: "a".repeat(64),
        rule_version: "reason-codes@1, policy@test#1".to_string(),
        event_digest: "b".repeat(64),
        decision: Verdict::Deny,
        reason_code: Some(nanowarden_schema::ReasonCode::PolicyDenied),
        state_fingerprint: "c".repeat(64),
        params: AuditParams {
            mode: AuditMode::Summary,
            keys: Some(vec!["path".to_string()]),
            summary_digest: Some("d".repeat(64)),
        },
        flags: vec![],
        prev_hash: "0".repeat(64),
        hash: "e".repeat(64),
    };
    store.append(&entry);
    store.set_anchor("seg-0002", "f".repeat(64).as_str());
    assert_eq!(store.len(), 1);
    assert_eq!(store.tail(10).len(), 1);
    assert_eq!(
        store.tail(10)[0].reason_code,
        Some(nanowarden_schema::ReasonCode::PolicyDenied)
    );
    assert_eq!(
        store.truncation_anchor("seg-0002").as_deref(),
        Some("f".repeat(64).as_str())
    );
    assert!(store.truncation_anchor("missing").is_none());
}

// verifies: FR-GATE-02 — unknown fields at every level of a policy document.
#[test]
fn unknown_fields_rejected_at_all_levels() {
    let mut top = base_policy(json!([]));
    top["extra"] = json!(1);
    assert!(policy_json(top).is_err());

    let mut rules = json!([
        { "id": "a", "match": { "tool": "x" }, "decision": "allow", "note": "hi" }
    ]);
    assert!(
        policy_json(base_policy(rules.clone())).is_err(),
        "unknown rule-level field"
    );
    rules[0].as_object_mut().unwrap().remove("note");
    assert!(
        policy_json(base_policy(rules.clone())).is_ok(),
        "clean rule loads"
    );
    rules[0]["match"]["weather"] = json!("sunny");
    assert!(
        policy_json(base_policy(rules)).is_err(),
        "unknown match dimension"
    );
}

// verifies: FR-GATE-02 — empty budgets object and defaults object rejected.
#[test]
fn empty_defaults_or_budgets_rejected() {
    let empty_defaults = json!({
        "schema_version": 1, "policy_id": "t", "revision": 1,
        "defaults": {}, "budgets": { "max_steps_per_session": 1 }, "rules": []
    });
    assert!(policy_json(empty_defaults).is_err());

    let empty_budgets = json!({
        "schema_version": 1, "policy_id": "t", "revision": 1,
        "defaults": { "unknown_param_fields": "reject" }, "budgets": {}, "rules": []
    });
    assert!(policy_json(empty_budgets).is_err());
}

// verifies: FR-AUDIT-10 — canonical JSON is the digest input for audit records.
#[test]
fn canonical_roundtrip_via_strict_parse() {
    let raw = br#"{"ts_ms":1796000000123,"decision":"deny","params":{"mode":"summary","keys":["path"],"x":null}}"#;
    let v = parse_strict_json(raw).expect("parse");
    let canonical = to_canonical_json(&v);
    assert_eq!(
        canonical,
        r#"{"decision":"deny","params":{"keys":["path"],"mode":"summary"},"ts_ms":1796000000123}"#
    );
    // Canonical output reparses to the same logical value (minus dropped nulls).
    let re = parse_strict_json(canonical.as_bytes()).expect("reparse canonical");
    assert_eq!(to_canonical_json(&re), canonical);
}

// verifies: NR-REL-01 — MCP annotation roundtrip keeps frozen camelCase keys.
#[test]
fn mcp_annotations_serde_roundtrip() {
    let annotations: McpAnnotations = serde_json::from_value(json!({
        "readOnlyHint": false, "destructiveHint": true
    }))
    .expect("deserialize annotations");
    assert_eq!(annotations.read_only_hint, Some(false));
    assert_eq!(annotations.destructive_hint, Some(true));
    let back = serde_json::to_value(&annotations).expect("serialize annotations");
    assert!(
        back.get("readOnlyHint").is_some(),
        "frozen camelCase preserved"
    );
}
