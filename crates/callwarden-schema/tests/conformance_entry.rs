//! Conformance runner: `entry-parse` vectors from
//! `specs/conformance/01-entry-parsing.json` (callwarden-schema tests
//! execute entry-parsing and policy-validation vectors only, per
//! SCHEMA-v1 §7 / conformance README).

use base64::Engine as _;
use callwarden_schema::{normalize_value, parse_strict_json, WardenError};
use serde_json::Value;

fn spec_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs/conformance")
}

#[derive(serde::Deserialize)]
struct Suite {
    vectors: Vec<Vector>,
}

#[derive(serde::Deserialize)]
struct Vector {
    id: String,
    #[allow(dead_code)]
    verifies: Vec<String>,
    #[allow(dead_code)]
    desc: String,
    input: Value,
    expect: Value,
}

// verifies: FR-GATE-02 — strict JSON entry profile is the acceptance exam.
#[test]
fn entry_parsing_vectors_all_pass() {
    let path = spec_dir().join("01-entry-parsing.json");
    let text = std::fs::read_to_string(&path).expect("read 01-entry-parsing.json");
    let suite: Suite = serde_json::from_str(&text).expect("parse suite");
    let engine = base64::engine::general_purpose::STANDARD;

    let mut ran = 0;
    for vector in &suite.vectors {
        if vector.input.get("target").and_then(Value::as_str) != Some("entry-parse") {
            continue;
        }
        ran += 1;
        let ctx = || format!("{}: {}", vector.id, vector.desc);

        let bytes: Vec<u8> = if let Some(raw) = vector.input.get("raw").and_then(Value::as_str) {
            raw.as_bytes().to_vec()
        } else if let Some(b64) = vector.input.get("raw_base64").and_then(Value::as_str) {
            engine
                .decode(b64)
                .unwrap_or_else(|e| panic!("{}: bad raw_base64 fixture: {e}", ctx()))
        } else {
            panic!("{}: entry-parse vector carries no payload", ctx())
        };

        let result = parse_strict_json(&bytes);

        if let Some(expected_code) = vector.expect.get("error").and_then(Value::as_str) {
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{}: expected {expected_code}, got Ok", ctx()));
            assert_eq!(
                err.reason_code().as_str(),
                expected_code,
                "{}: wrong reason code (got {})",
                ctx(),
                err
            );
            assert!(
                matches!(err, WardenError::StrictParse(_)),
                "{}: expected StrictParse variant, got {err:?}",
                ctx()
            );
        } else if vector.expect.get("accept").and_then(Value::as_bool) == Some(true) {
            let parsed = result.unwrap_or_else(|e| panic!("{}: expected accept, got {e}", ctx()));
            if let Some(expected_norm) = vector.expect.get("normalized") {
                let got = normalize_value(&parsed);
                assert_eq!(&got, expected_norm, "{}: normalized value mismatch", ctx());
            }
        } else {
            panic!("{}: entry-parse vector has no usable expectation", ctx());
        }
    }

    assert!(
        ran >= 7,
        "expected at least 7 entry-parse vectors, ran {ran}"
    );
}
