//! Task Cage validator tests (v1.4, FR-POL-08): the operator
//! pre-authorization surface is the highest-value attack target in a
//! policy document, so every over-broad or dangerous entry must be
//! rejected as `GW-013 policy_invalid`.

use nanowarden_schema::validate::{cage_command_ok, cage_write_dir_ok, parse_and_validate_policy};
use nanowarden_schema::WardenError;
use serde_json::{json, Value};

fn policy_json(json: Value) -> Result<nanowarden_schema::policy::Policy, WardenError> {
    parse_and_validate_policy(json.to_string().as_bytes())
}

fn base_policy(cage: Value) -> Value {
    json!({
        "schema_version": 1,
        "policy_id": "cage-test",
        "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": { "max_steps_per_session": 40 },
        "rules": [],
        "task_cage": cage
    })
}

fn cage_policy_ok(cage: Value) -> bool {
    policy_json(base_policy(cage)).is_ok()
}

#[test]
fn valid_cage_documents_pass() {
    assert!(cage_policy_ok(json!({
        "write_dirs": ["/home/user/grunt-out", "work/out"],
        "readonly_commands": ["ls", "df", "du", "pwd", "wc", "head", "tail", "grep", "cat", "git status", "git diff", "git log"]
    })));
    // A cage block with both lists empty is valid (cage inert).
    assert!(cage_policy_ok(
        json!({ "write_dirs": [], "readonly_commands": [] })
    ));
    // Absent cage stays the strict status quo.
    assert!(policy_json(json!({
        "schema_version": 1, "policy_id": "cage-test", "revision": 1,
        "defaults": { "unknown_param_fields": "reject" },
        "budgets": { "max_steps_per_session": 40 },
        "rules": []
    }))
    .is_ok());
}

#[test]
fn over_broad_write_dirs_are_rejected() {
    for bad in [
        "/",
        "//",
        "~",
        "~/",
        "~/work",
        "C:/",
        "C:\\",
        "*",
        "/tmp/*",
        "../escape",
        "/home/user/../..",
        "",
        "work/.env",
        "/home/user/.ssh",
        "/home/user/.aws",
        "/home/user/.gnupg",
        ".env",
    ] {
        let cage = json!({ "write_dirs": [bad] });
        let result = policy_json(base_policy(cage));
        assert!(result.is_err(), "must reject write_dir `{bad}`");
        match result.unwrap_err() {
            WardenError::PolicyInvalid(detail) => {
                assert!(detail.contains("task_cage.write_dirs"), "{detail}");
            }
            other => panic!("expected policy_invalid for `{bad}`, got {other:?}"),
        }
    }
    // The validator helper agrees with the document-level result.
    assert!(cage_write_dir_ok("/home/user/grunt-out").is_ok());
    assert!(cage_write_dir_ok("/").is_err());
    assert!(cage_write_dir_ok("~/x").is_err());
}

#[test]
fn dangerous_readonly_commands_are_rejected() {
    for bad in [
        "ls | sh",
        "cat > /tmp/x",
        "ls; rm",
        "a && b",
        "echo $(id)",
        "grep x `cat f`",
        "cat .env",
        "cat ~/.ssh/config",
        "",
    ] {
        let cage = json!({ "readonly_commands": [bad] });
        assert!(
            policy_json(base_policy(cage)).is_err(),
            "must reject `{bad}`"
        );
    }
    // >8 tokens is over-shaped for a prefix whitelist.
    let too_many = json!({ "readonly_commands": ["a b c d e f g h i"] });
    assert!(policy_json(base_policy(too_many)).is_err());
    assert!(cage_command_ok("git status").is_ok());
    assert!(cage_command_ok("ls | less").is_err());
}

#[test]
fn unknown_task_cage_fields_are_rejected() {
    assert!(policy_json(base_policy(json!({ "write_dirs": [], "wildcard": true }))).is_err());
}
