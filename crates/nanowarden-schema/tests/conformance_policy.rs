//! Conformance runner: `policy-validate` vectors from
//! `specs/conformance/02-policy-validation.json`. Every invalid policy —
//! including raw JSON failures — must surface as `GW-013 policy_invalid`.

use nanowarden_schema::validate::parse_and_validate_policy;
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

// verifies: FR-POL-03, FR-MODE-08 — policy validation incl. bottom-line rejections.
#[test]
fn policy_validation_vectors_all_pass() {
    let path = spec_dir().join("02-policy-validation.json");
    let text = std::fs::read_to_string(&path).expect("read 02-policy-validation.json");
    let suite: Suite = serde_json::from_str(&text).expect("parse suite");

    let mut ran = 0;
    for vector in &suite.vectors {
        if vector.input.get("target").and_then(Value::as_str) != Some("policy-validate") {
            continue;
        }
        ran += 1;
        let ctx = || format!("{}: {}", vector.id, vector.desc);
        let policy = vector
            .input
            .get("policy")
            .unwrap_or_else(|| panic!("{}: missing policy fixture", ctx()));
        let bytes = serde_json::to_vec(policy).expect("serialize policy fixture");
        let result = parse_and_validate_policy(&bytes);

        if let Some(expected_code) = vector.expect.get("error").and_then(Value::as_str) {
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{}: expected {expected_code}, got Ok", ctx()));
            assert_eq!(
                err.reason_code().as_str(),
                expected_code,
                "{}: wrong reason code (got {err})",
                ctx()
            );
        } else if vector.expect.get("accept").and_then(Value::as_bool) == Some(true) {
            result.unwrap_or_else(|e| panic!("{}: expected accept, got {e}", ctx()));
        } else {
            panic!("{}: policy vector has no usable expectation", ctx());
        }
    }

    assert!(
        ran >= 6,
        "expected at least 6 policy-validate vectors, ran {ran}"
    );
}
