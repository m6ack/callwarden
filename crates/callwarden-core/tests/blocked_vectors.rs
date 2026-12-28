//! BLOCKED exam vectors — precise documentation of a true internal
//! contradiction inside `specs/conformance/01-entry-parsing.json`,
//! reported to the architecture review (exam files are frozen; the engine
//! must not be bent to force them green).
//!
//! `GV-ENTRY-009` and `GV-ENTRY-011` expect `deny GW-021`. Their policies,
//! however, contain exactly one rule — an `allow` matching `tool` +
//! `data_level` — and the calls satisfy both dimensions (read_notes /
//! personal; web_fetch / public). Under the frozen three-state merge grid
//! (SCHEMA-v1 §1.1; exam vector `GV-POL-008`: allow ⇒ allow) the merged
//! verdict is deterministically **allow**. The five frozen match
//! dimensions (tool / subject / source / data_level / risk_level) offer no
//! path dimension that could scope those rules, so no conforming engine
//! can produce the expected deny. The vector descriptions imply a
//! path-scoped allowlist ("~/notes/* allowlist"), which suggests the exam
//! was authored against a planned `match.path` dimension that the frozen
//! schema does not have.
//!
//! Resolution paths for the review (pick one):
//! 1. amend the two vectors' `expect` (e.g. accept the merged-grid allow);
//! 2. add an explicit `deny` rule to their policies via an existing
//!    dimension (none fits without widening the deny beyond intent);
//! 3. revision-process addition of a `match.path` glob dimension
//!    (NR-COMP-02 additive change), matching the vector descriptions.
//!
//! This test pins the **conforming** outcome so the contradiction stays
//! visible until the exam is amended.

use callwarden_core::evaluate;
use callwarden_schema::capability::{Capability, CapabilityRegistry};
use callwarden_schema::policy::Policy;
use callwarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use callwarden_schema::{EvalOutcome, ReasonCode};
use serde_json::{json, Value};

fn spec_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs/conformance")
}

fn load_vector(id: &str) -> Value {
    let text =
        std::fs::read_to_string(spec_dir().join("01-entry-parsing.json")).expect("read suite");
    let suite: Value = serde_json::from_str(&text).expect("parse suite");
    suite["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|v| v["id"] == json!(id))
        .cloned()
        .unwrap_or_else(|| panic!("{id} not found"))
}

fn run(id: &str) -> EvalOutcome {
    let vector = load_vector(id);
    let input = &vector["input"];
    let policy: Policy = serde_json::from_value(input["policy"].clone()).expect("policy fixture");
    let active: Vec<Capability> = input["registry"]["active"]
        .as_array()
        .expect("registry")
        .iter()
        .map(|c| serde_json::from_value(c.clone()).expect("capability fixture"))
        .collect();
    let disabled: Vec<String> = input["registry"]["disabled"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let registry = CapabilityRegistry::from_parts(active, disabled).expect("registry");
    let bundle = CompiledBundle::layered(vec![policy], registry);
    let ctx = EvalContext {
        now_ms: 1_796_000_000_000,
        nonce: [0u8; 16],
        session_key: SessionKey(vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]),
    };
    let state = StateSnapshot {
        session: String::from("s-1"),
        ..StateSnapshot::default()
    };
    let mut ev = input["events"][0].clone();
    if let Some(obj) = ev.as_object_mut() {
        obj.insert(String::from("session"), json!("s-1"));
        obj.insert(String::from("principal"), json!("device-owner"));
        obj.insert(String::from("source"), json!("trusted"));
        obj.insert(String::from("channel"), json!("LocalUser"));
    }
    let event: callwarden_schema::event::Event = serde_json::from_value(ev).expect("event fixture");
    evaluate(&state, &bundle, &ctx, &event).expect("evaluate")
}

/// Both vectors, run through the conforming engine, merge to `allow` per
/// the frozen grid — proving the exam's `deny GW-021` expectation is
/// unreachable without a schema revision. (BLOCKED, see module docs.)
#[test]
fn blocked_vectors_merge_to_allow_under_frozen_grid() {
    for id in ["GV-ENTRY-009", "GV-ENTRY-011"] {
        let outcome = run(id);
        assert_eq!(
            outcome.decision.verdict,
            callwarden_schema::decision::Verdict::Allow,
            "{id}: the frozen merge grid yields allow (its single allow rule
             matches tool + data_level); the exam expects deny GW-021 — a
             true exam-internal contradiction, reported BLOCKED"
        );
        assert!(outcome.decision.reason.is_none());
        // And GW-021 stays reserved for genuine policy denies: sanity-check
        // the deny family mapping exists for real allowlist misses.
        assert_ne!(ReasonCode::PolicyDenied.as_str(), "GW-022");
    }
}
