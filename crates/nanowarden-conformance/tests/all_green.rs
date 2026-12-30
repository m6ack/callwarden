//! The hard gate: every vector in `specs/conformance` executes and passes.
//! 71/71 — no vector may ever be silently skipped (SCHEMA-v1 §7).

use nanowarden_conformance::{run_all, SUITE_FILES};

// verifies: PR-TEST-01 — the generated requirements→tests matrix is the
// acceptance exam for the whole workspace.
#[test]
fn full_conformance_exam_71_of_71() {
    let outcomes = run_all();
    let total = outcomes.len();
    let passed = outcomes.iter().filter(|o| o.passed).count();
    let failures: Vec<String> = outcomes
        .iter()
        .filter(|o| !o.passed)
        .map(|o| {
            format!(
                "{} ({}): {}",
                o.id,
                o.target,
                o.failure.clone().unwrap_or_default()
            )
        })
        .collect();

    eprintln!(
        "conformance exam: {}/{} green across {} suite files",
        passed,
        total,
        SUITE_FILES.len()
    );
    assert_eq!(
        total, 71,
        "expected exactly 71 vectors across the 7 suite files (found {total})"
    );
    assert!(
        failures.is_empty(),
        "failing vectors ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(passed, 71, "all 71 vectors must pass");
}
