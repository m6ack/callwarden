//! Registry 1:1 checks (specs/reason-codes-v1.json ↔ `ReasonCode`) and
//! Canonical JSON determinism tests.

use nanowarden_schema::parser::{parse_strict_json, to_canonical_json};
use nanowarden_schema::reason::{Severity, ALL_REASON_CODES};
use nanowarden_schema::{ReasonCode, ReasonRegistry};
use std::collections::BTreeSet;
use std::str::FromStr;

fn specs_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs")
}

// verifies: NR-COMP-01, NR-I18N-01 — registry and enum must agree 1:1.
#[test]
fn reason_registry_matches_enum_both_directions() {
    let path = specs_dir().join("reason-codes-v1.json");
    let text = std::fs::read_to_string(&path).expect("read reason-codes-v1.json");
    let registry: ReasonRegistry =
        serde_json::from_str(&text).expect("deserialize reason registry");

    assert_eq!(registry.schema_version, 1, "registry schema_version");
    assert_eq!(registry.registry, "reason-codes-v1", "registry name");
    assert_eq!(
        registry.codes.len(),
        ALL_REASON_CODES.len(),
        "registry size must equal enum size (append-only, GW-001..GW-021)"
    );

    // Forward: every registry code parses, and severity/name fields are sane.
    let mut severity_seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    for entry in &registry.codes {
        let parsed = ReasonCode::from_str(entry.code.as_str())
            .unwrap_or_else(|_| panic!("registry code {} missing from enum", entry.code));
        assert_eq!(
            parsed.as_str(),
            entry.code.as_str(),
            "roundtrip {}",
            entry.code
        );
        assert!(!entry.name.is_empty());
        assert!(
            names.insert(entry.name.clone()),
            "duplicate slug {}",
            entry.name
        );
        severity_seen.insert(entry.severity);
    }
    assert!(severity_seen.contains(&Severity::Critical));
    assert!(severity_seen.contains(&Severity::Medium));

    // Reverse: every enum variant appears in the registry, and as_str forms
    // are unique and contiguous GW-001..GW-021.
    let registry_set: BTreeSet<&str> = registry.codes.iter().map(|e| e.code.as_str()).collect();
    for (index, code) in ALL_REASON_CODES.iter().enumerate() {
        let s = code.as_str();
        assert!(
            registry_set.contains(s),
            "enum code {s} missing from registry"
        );
        let expected = format!("GW-{:03}", index + 1);
        assert_eq!(s, expected, "codes must be contiguous");
    }
}

// verifies: FR-AUDIT-01 — canonical form is deterministic (audit chain input).
#[test]
fn canonical_json_is_deterministic_and_sorted() {
    // Same document, different key order in the raw text → identical bytes.
    let a = br#"{"b":1,"a":{"y":2,"x":3}}"#;
    let b = br#"{"a":{"x":3,"y":2},"b":1}"#;
    let va = parse_strict_json(a).expect("parse a");
    let vb = parse_strict_json(b).expect("parse b");
    assert_eq!(to_canonical_json(&va), to_canonical_json(&vb));
    assert_eq!(to_canonical_json(&va), r#"{"a":{"x":3,"y":2},"b":1}"#);

    // Repeated serialization is byte-identical.
    assert_eq!(to_canonical_json(&va), to_canonical_json(&va));
}

// verifies: FR-AUDIT-10 — null-valued keys are omitted in canonical form.
#[test]
fn canonical_json_omits_null_valued_keys() {
    let v = parse_strict_json(br#"{"a":null,"b":1,"c":{"d":null,"e":[null,1]}}"#).expect("parse");
    assert_eq!(
        to_canonical_json(&v),
        r#"{"b":1,"c":{"e":[null,1]}}"#,
        "null-valued object keys dropped at every depth; array nulls kept"
    );
}

// verifies: NR-I18N-01 — non-ASCII characters stay raw in canonical form.
#[test]
fn canonical_json_keeps_non_ascii_raw() {
    let text = "{\"p\":\"中文café\"}";
    let v = parse_strict_json(text.as_bytes()).expect("parse");
    let out = to_canonical_json(&v);
    assert_eq!(out, text);
    assert!(out.contains('中'));
}

// verifies: FR-AUDIT-11 — canonical form feeds chain hashes; compact separators.
#[test]
fn canonical_json_compact_and_nested() {
    let v = parse_strict_json(br#"{"z" : [ 1 , 2 ] , "a" : { } }"#).expect("parse");
    assert_eq!(to_canonical_json(&v), r#"{"a":{},"z":[1,2]}"#);
}
