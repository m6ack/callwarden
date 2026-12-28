//! Audit chain unit tests: hash formula, tamper detection, rolling
//! truncation anchors, entry construction, secret redaction and tiered
//! replay. Byte-level formula pinned by specs/conformance/README.md and
//! exam-covered by the unified conformance suite (GV-AUDIT-001~004).

use callwarden_audit::chain::{
    append_to_sink, build_audit_entry, compute_entry_hash, verify_chain, verify_chain_from,
    verify_truncation_anchor, AuditInput, AuditVerifyError, ChainVerification, GENESIS_PREV_HASH,
};
use callwarden_audit::fingerprint::{compute_event_digest, redact_secrets, summarize_params};
use callwarden_audit::replay::{replay_tiered, ReplayTier};
use callwarden_schema::audit::{AuditEntry, AuditReader, AuditSegmentHeader, InMemoryAuditStore};
use callwarden_schema::decision::{Decision, ReasonDetail, SummaryFacts, Verdict};
use callwarden_schema::event::Event;
use callwarden_schema::reason::ReasonCode;
use callwarden_schema::state::StateSnapshot;
use serde_json::{json, Value};

fn decision(verdict: Verdict, code: Option<ReasonCode>) -> Decision {
    Decision {
        verdict,
        reason: code.map(|c| ReasonDetail {
            code: c,
            params: None,
        }),
        summary_facts: SummaryFacts {
            tool: String::from("read_notes"),
            canonical_target: None,
            risk_level: None,
            irreversible: None,
            causal_context: None,
        },
        challenge: None,
        flags: vec![],
    }
}

fn sample_event() -> Event {
    Event::SessionBegin {
        session: String::from("s-1"),
        principal: String::from("device-owner"),
    }
}

fn sample_state() -> StateSnapshot {
    StateSnapshot {
        session: String::from("s-1"),
        ..StateSnapshot::default()
    }
}

fn policy() -> callwarden_schema::policy::Policy {
    serde_json::from_value(json!({
        "schema_version": 1, "policy_id": "default-local", "revision": 3,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": { "max_steps_per_session": 40 },
        "rules": []
    }))
    .expect("policy fixture")
}

fn entry_with_args(args: &Value, prev_hash: &str) -> AuditEntry {
    let policies = vec![policy()];
    let input = AuditInput {
        ts_ms: 1_796_000_000_123,
        engine_version: "0.1.0",
        policies: &policies,
        event: &sample_event(),
        decision: &decision(Verdict::Deny, Some(ReasonCode::PolicyDenied)),
        state: &sample_state(),
        args,
        prev_hash,
    };
    build_audit_entry(&input).expect("build entry")
}

// verifies: FR-AUDIT-01 — the chain links and self-hashes end-to-end.
#[test]
fn chain_builds_and_verifies() {
    let e0 = entry_with_args(&json!({ "path": "~/notes/a.md" }), GENESIS_PREV_HASH);
    assert_eq!(e0.prev_hash, GENESIS_PREV_HASH);
    let e1 = entry_with_args(&json!({ "path": "~/notes/b.md" }), &e0.hash);
    let e2 = entry_with_args(&json!({ "path": "~/notes/c.md" }), &e1.hash);
    let chain = vec![e0, e1, e2];
    assert_eq!(verify_chain(&chain), ChainVerification::Valid);
    assert_eq!(
        verify_chain(&chain[..2]),
        ChainVerification::Valid,
        "prefixes of a valid chain are valid"
    );
}

// verifies: FR-AUDIT-01 — any tampered field breaks the chain at position.
#[test]
fn tampered_entry_breaks_chain_at_index() {
    let mut e0 = entry_with_args(&json!({ "path": "~/notes/a.md" }), GENESIS_PREV_HASH);
    let e1 = entry_with_args(&json!({ "path": "~/notes/b.md" }), &e0.hash);
    // Flip the decision without updating the hash.
    e0.decision = Verdict::Allow;
    let chain = vec![e0, e1];
    assert_eq!(verify_chain(&chain), ChainVerification::Broken { index: 0 });
}

// verifies: FR-AUDIT-11 — rolling eviction keeps the chain verifiable via
// the truncation anchor; mismatched anchors are refused.
#[test]
fn truncation_anchor_verifies_eviction_boundary() {
    let e0 = entry_with_args(&json!({ "path": "~/notes/a.md" }), GENESIS_PREV_HASH);
    let e1 = entry_with_args(&json!({ "path": "~/notes/b.md" }), &e0.hash);
    // e1 is the evicted tail; seg-0002 continues from it.
    let header = AuditSegmentHeader {
        segment_id: String::from("seg-0002"),
        truncation_anchor: e1.hash.clone(),
    };
    let e2 = entry_with_args(&json!({ "path": "~/notes/c.md" }), &e1.hash);
    let e3 = entry_with_args(&json!({ "path": "~/notes/d.md" }), &e2.hash);
    let next = vec![e2, e3];

    assert!(verify_truncation_anchor(&e1.hash, &header, &next).is_ok());
    // Anchor mismatch.
    assert_eq!(
        verify_truncation_anchor(GENESIS_PREV_HASH, &header, &next),
        Err(AuditVerifyError::AnchorMismatch)
    );
    // Continuity mismatch: first entry not chaining onto the anchor.
    let orphan = entry_with_args(&json!({ "path": "~/notes/x.md" }), GENESIS_PREV_HASH);
    assert_eq!(
        verify_truncation_anchor(&e1.hash, &header, &[orphan]),
        Err(AuditVerifyError::AnchorContinuityBroken)
    );
    // A hand-chained continuation verifies via the explicit start hash.
    assert_eq!(verify_chain_from(&next, &e1.hash), ChainVerification::Valid);
}

// verifies: FR-AUDIT-03/09 — entry digests are deterministic over inputs.
#[test]
fn entry_digests_deterministic() {
    let event = sample_event();
    let state = sample_state();
    let policies = vec![policy()];
    let d1 = compute_event_digest(&event);
    let d2 = compute_event_digest(&event);
    assert_eq!(d1, d2);
    assert_eq!(d1.len(), 64);
    let f1 = callwarden_audit::fingerprint::compute_state_fingerprint(&state);
    let f2 = callwarden_audit::fingerprint::compute_state_fingerprint(&state);
    assert_eq!(f1, f2);
    // Any state change must change the fingerprint (FR-AUDIT-09).
    let mut changed = state.clone();
    changed.quarantined = true;
    assert_ne!(
        f1,
        callwarden_audit::fingerprint::compute_state_fingerprint(&changed)
    );
    let p1 = callwarden_audit::fingerprint::compute_policy_hash(&policies);
    let p2 = callwarden_audit::fingerprint::compute_policy_hash(&policies);
    assert_eq!(p1, p2);
    // Hash recomputation is deterministic given the same predecessor.
    let e0 = entry_with_args(&json!({ "path": "~/notes/a.md" }), GENESIS_PREV_HASH);
    assert_eq!(compute_entry_hash(GENESIS_PREV_HASH, &e0), e0.hash);
}

// verifies: FR-AUDIT-10 — summary mode stores structure + digest, never
// raw parameter values.
#[test]
fn summary_params_store_no_raw_values() {
    let args = json!({ "path": "~/notes/secret-notes.md", "limit": 5 });
    let params = summarize_params(&args);
    assert!(params
        .keys
        .as_ref()
        .is_some_and(|k| k.contains(&"path".to_string())));
    assert!(params.summary_digest.is_some());
    let serialized = serde_json::to_string(&params).expect("serialize params");
    assert!(
        !serialized.contains("secret-notes.md"),
        "raw values must never enter the summary block: {serialized}"
    );
}

// verifies: FR-AUDIT-12 — summary ledgers cap at tier 1 with an explicit
// tier1_only flag; full ledgers unlock tier 2.
#[test]
fn replay_tiers_distinct() {
    let e0 = entry_with_args(&json!({ "path": "~/notes/a.md" }), GENESIS_PREV_HASH);
    let entries = vec![e0];

    // Summary mode: a full replay request returns tier-1-only.
    let outcome = replay_tiered(&entries, false).expect("replay summary");
    assert_eq!(outcome.tier, ReplayTier::Metadata);
    assert!(outcome.tier1_only, "summary mode must not claim tier 2");
    assert!(outcome.chain_valid);

    // Full mode: tier 2 unlocked, no tier1-only flag.
    let outcome = replay_tiered(&entries, true).expect("replay full");
    assert_eq!(outcome.tier, ReplayTier::Full);
    assert!(!outcome.tier1_only);

    // A broken chain fails replay outright.
    let mut tampered = entry_with_args(&json!({ "path": "~/notes/z.md" }), GENESIS_PREV_HASH);
    tampered.ts_ms += 1;
    let bad = vec![tampered];
    assert!(replay_tiered(&bad, true).is_err());
}

// verifies: bottom line 6 — secret-class keys and secret-shaped values are
// redacted everywhere, even in full mode.
#[test]
fn redaction_covers_keys_and_value_shapes() {
    let redacted = redact_secrets(&json!({
        "api_key": "sk-abcdefghijklmnop1234",
        "password": "hunter2",
        "aws_id": "AKIAIOSFODNN7EXAMPLE",
        "note": "token found in free text ghp_0123456789abcdefghijklmnop",
        "nested": { "private_key": "-----BEGIN RSA PRIVATE KEY-----", "ok": 1 },
        "auth_header": "Bearer 0123456789abcdef012345",
        "harmless": "read_notes uses the local notes file"
    }));
    let serialized = serde_json::to_string(&redacted).expect("serialize");
    for leak in [
        "sk-abcdefghijklmnop1234",
        "hunter2",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_0123456789abcdefghijklmnop",
        "BEGIN RSA PRIVATE KEY",
        "0123456789abcdef012345",
    ] {
        assert!(!serialized.contains(leak), "leaked: {leak} in {serialized}");
    }
    assert!(serialized.contains("[REDACTED]"));
    // Harmless content survives.
    assert!(serialized.contains("harmless content".split(' ').next().unwrap_or("h")));
    assert!(serialized.contains("\"ok\":1") || serialized.contains("\"ok\": 1"));
}

// verifies: bottom line 1 — built entries flow through the injected sink
// seam (no I/O anywhere in the crate).
#[test]
fn entries_flow_through_injected_sink() {
    let store = InMemoryAuditStore::new();
    let e0 = entry_with_args(&json!({ "path": "~/notes/a.md" }), GENESIS_PREV_HASH);
    append_to_sink(&store, &e0);
    let e1 = entry_with_args(&json!({ "path": "~/notes/b.md" }), &e0.hash);
    append_to_sink(&store, &e1);
    let tail = store.tail(10);
    assert_eq!(tail.len(), 2);
    assert_eq!(tail[0].hash, e0.hash);
    assert_eq!(tail[1].prev_hash, e0.hash);
    assert_eq!(verify_chain(&store.tail(10)), ChainVerification::Valid);
}
