//! Policy / bottom-line validator and capability validator.
//!
//! Independent re-check of every invariant from `specs/policy-v1.schema.json`
//! plus the eight bottom lines (REQUIREMENTS §4.13) on every loaded
//! document. Any invalid document is rejected as `GW-013 policy_invalid`
//! (SCHEMA-v1 §1.2 validation rules; the `policy-validate` conformance
//! vectors pin that all invalid policies map to `GW-013`).

use serde_json::Value;

use crate::capability::{Capability, McpAnnotations, ParamSchema, ParamType};
use crate::error::WardenError;
use crate::parser::parse_strict_json;
use crate::policy::{
    id_format, Budgets, CommandAllowlist, Policy, PolicyDefaults, PolicyRule, RiskFloorVerdict,
    RiskLevel, RuleDecision, TaskCage,
};

const CONFIRM_TIMEOUT_MIN_S: u64 = 1;
const CONFIRM_TIMEOUT_MAX_S: u64 = 86_400;

/// Path fragments a Task Cage entry may never name (credentials, shell
/// config and honeypot-adjacent surfaces). Substring-matched on the
/// normalized path so `work/.env`, `~/.ssh/config`, `id_rsa.bak` all hit.
const CAGE_SENSITIVE_FRAGMENTS: [&str; 5] = [".env", ".ssh", ".aws", ".gnupg", "id_rsa"];

/// Shell metacharacters forbidden anywhere in a `readonly_commands` entry
/// (same frozen set the kernel token parser rejects — an entry containing
/// one can never match, so it is rejected up front).
const CAGE_COMMAND_FORBIDDEN: &[char] = &['|', '<', '>', ';', '&', '$', '`', '\n', '\r'];

/// Strictly parse bytes and validate them as a `policy-v1` document.
/// Every failure — raw JSON errors included — maps to
/// [`WardenError::PolicyInvalid`] (`GW-013`).
pub fn parse_and_validate_policy(input: &[u8]) -> Result<Policy, WardenError> {
    let value = parse_strict_json(input).map_err(|e| {
        WardenError::PolicyInvalid(format!("not valid JSON under the strict profile: {e}"))
    })?;
    let policy: Policy = serde_json::from_value(value)
        .map_err(|e| WardenError::PolicyInvalid(format!("schema violation: {e}")))?;
    validate_policy(&policy)?;
    Ok(policy)
}

/// Validate an already-deserialized [`Policy`] against the schema
/// constraints and the hard-coded bottom lines.
pub fn validate_policy(policy: &Policy) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));

    if policy.schema_version != 1 {
        return invalid(format!(
            "schema_version must be 1, got {}",
            policy.schema_version
        ));
    }
    if !id_format::is_valid_policy_id(&policy.policy_id) {
        return invalid(format!("invalid policy_id `{}`", policy.policy_id));
    }
    if policy.revision < 1 {
        return invalid("revision must be >= 1".to_string());
    }
    validate_defaults(&policy.defaults)?;
    validate_budgets(&policy.budgets)?;
    for allowlist in &policy.command_allowlists {
        validate_command_allowlist(allowlist)?;
    }
    for honeypot in &policy.honeypots {
        if honeypot.path_glob.is_empty() || honeypot.canary_ref.is_empty() {
            return invalid("honeypot path_glob and canary_ref must be non-empty".to_string());
        }
    }
    for rule in &policy.rules {
        validate_rule(rule)?;
    }
    for guard in &policy.context_guards {
        validate_context_guard(guard)?;
    }
    if let Some(external) = &policy.external_signal_policy {
        validate_external_signal_policy(external)?;
    }
    if let Some(cage) = &policy.task_cage {
        validate_task_cage(cage)?;
    }
    // Taint posture is enum-constrained by the type itself; presence is
    // optional (engine defaults apply, FR-TAINT-06).
    Ok(())
}

/// Task Cage entries are operator pre-authorizations — the highest-value
/// attack surface in a policy document — so every entry is validated
/// aggressively. A rejected document maps to `GW-013` like every other
/// invalid policy.
pub fn validate_task_cage(cage: &TaskCage) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));
    for dir in &cage.write_dirs {
        if let Err(reason) = cage_write_dir_ok(dir) {
            return invalid(format!("task_cage.write_dirs entry `{dir}`: {reason}"));
        }
    }
    for command in &cage.readonly_commands {
        if let Err(reason) = cage_command_ok(command) {
            return invalid(format!(
                "task_cage.readonly_commands entry `{command}`: {reason}"
            ));
        }
    }
    Ok(())
}

/// One safe write-directory check. Public so shells (e.g. `warden cage
/// add-dir`) reuse the exact same rules the validator enforces.
pub fn cage_write_dir_ok(dir: &str) -> Result<(), String> {
    if dir.is_empty() {
        return Err(String::from("must not be empty"));
    }
    if dir.len() > 512 {
        return Err(String::from("must be at most 512 characters"));
    }
    let normalized = dir.replace('\\', "/");
    if normalized == "/" {
        return Err(String::from("must not be the filesystem root `/`"));
    }
    if normalized.starts_with('~') {
        return Err(String::from(
            "must not start with `~` (home paths are too broad)",
        ));
    }
    // Windows drive roots (`C:/`, `C:\`) are as broad as `/`.
    let ascii = normalized.to_ascii_lowercase();
    if ascii.len() >= 2 && ascii.as_bytes()[1] == b':' && drive_root_only(&normalized) {
        return Err(String::from("must not be a drive root (e.g. `C:/`)"));
    }
    if normalized.contains('*') || normalized.contains('?') || normalized.contains('[') {
        return Err(String::from(
            "must not contain glob wildcards (explicit directories only)",
        ));
    }
    if normalized.split('/').any(|segment| segment == "..") {
        return Err(String::from("must not contain `..` path traversal"));
    }
    for fragment in CAGE_SENSITIVE_FRAGMENTS {
        if ascii.contains(fragment) {
            return Err(format!("must not target sensitive paths (`{fragment}`)"));
        }
    }
    // A directory with no component beyond the root/drive is too broad.
    let components: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if components.is_empty() {
        return Err(String::from("must name at least one directory component"));
    }
    Ok(())
}

/// True when the normalized path is nothing but a drive letter plus root
/// (`C:/`) — i.e. a Windows whole-drive grant.
fn drive_root_only(normalized: &str) -> bool {
    let rest = &normalized[2..];
    rest == "/" || rest == "\\" || rest.is_empty() || rest.trim_matches(['/', '\\']).is_empty()
}

/// One safe read-only-command check. Public so shells reuse the exact
/// rules the validator enforces.
pub fn cage_command_ok(command: &str) -> Result<(), String> {
    if command.is_empty() {
        return Err(String::from("must not be empty"));
    }
    if command.len() > 128 {
        return Err(String::from("must be at most 128 characters"));
    }
    if command.chars().any(|c| CAGE_COMMAND_FORBIDDEN.contains(&c)) {
        return Err(format!(
            "must not contain shell metacharacters ({})",
            CAGE_COMMAND_FORBIDDEN
                .iter()
                .map(|c| c.to_string())
                .collect::<String>()
        ));
    }
    if command.split_whitespace().count() > 8 {
        return Err(String::from("must have at most 8 tokens"));
    }
    for fragment in CAGE_SENSITIVE_FRAGMENTS {
        if command.contains(fragment) {
            return Err(format!("must not reference sensitive paths (`{fragment}`)"));
        }
    }
    Ok(())
}

fn validate_context_guard(guard: &crate::policy::ContextGuard) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));
    if !id_format::is_valid_rule_id(&guard.id) {
        return invalid(format!("invalid context_guard id `{}`", guard.id));
    }
    if guard.when.attribute.trim().is_empty() {
        return invalid(format!(
            "context_guard `{}` has an empty when.attribute",
            guard.id
        ));
    }
    Ok(())
}

fn validate_external_signal_policy(
    external: &crate::policy::ExternalSignalPolicy,
) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));
    let thresholds = [
        ("deny_threshold", external.deny_threshold),
        ("confirm_threshold", external.confirm_threshold),
        ("taint_threshold", external.taint_threshold),
    ];
    for (name, value) in thresholds {
        if let Some(score) = value {
            if !score.is_finite() || !(0.0..=1.0).contains(&score) {
                return invalid(format!(
                    "external_signal_policy.{name} must be within 0.0..=1.0, got {score}"
                ));
            }
        }
    }
    Ok(())
}

fn validate_defaults(defaults: &PolicyDefaults) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));
    let unknown = defaults.unknown_param_fields.is_some();
    let floor = defaults.risk_floor_verdict.is_some();
    if !unknown && !floor {
        // minProperties: 1 on the defaults object.
        return invalid("defaults must set at least one field".to_string());
    }
    if let Some(floor) = &defaults.risk_floor_verdict {
        validate_risk_floor(floor)?;
    }
    // unknown_param_fields can only deserialize to `Reject`; no further
    // check needed — the type is the bottom-line guard (FR-GATE-02).
    Ok(())
}

/// Bottom line 8: the L4 risk floor may only be `confirm` or `deny` in
/// v1.0; lowering to allow requires the v2.0 signed-exception mechanism.
fn validate_risk_floor(floor: &RiskFloorVerdict) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));
    let present = [
        floor.l1.is_some(),
        floor.l2.is_some(),
        floor.l3.is_some(),
        floor.l4.is_some(),
    ];
    if !present.iter().any(|&p| p) {
        return invalid("risk_floor_verdict must set at least one level".to_string());
    }
    if floor.l4 == Some(RuleDecision::Allow) {
        return invalid(
            "risk_floor_verdict.L4 may only be `confirm` or `deny` in v1.0 (bottom line 8)"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_budgets(budgets: &Budgets) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));
    let any = [
        budgets.max_steps_per_session.is_some(),
        budgets.per_tool_rate_per_min.is_some(),
        budgets.concurrent_calls.is_some(),
        budgets.max_fanout_per_turn.is_some(),
        budgets.r#loop.is_some(),
    ];
    if !any.iter().any(|&p| p) {
        return invalid("budgets must set at least one field".to_string());
    }
    let counters = [
        ("max_steps_per_session", budgets.max_steps_per_session),
        ("per_tool_rate_per_min", budgets.per_tool_rate_per_min),
        ("concurrent_calls", budgets.concurrent_calls),
        ("max_fanout_per_turn", budgets.max_fanout_per_turn),
    ];
    for (name, value) in counters {
        if let Some(v) = value {
            if v < 1 {
                return invalid(format!("budgets.{name} must be >= 1, got {v}"));
            }
        }
    }
    if let Some(loop_budget) = &budgets.r#loop {
        if loop_budget.window_steps < 1 {
            return invalid("budgets.loop.window_steps must be >= 1".to_string());
        }
        if loop_budget.max_repeats < 1 {
            return invalid("budgets.loop.max_repeats must be >= 1".to_string());
        }
    }
    Ok(())
}

fn validate_command_allowlist(allowlist: &CommandAllowlist) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));
    if allowlist.tool.is_empty() {
        return invalid("command_allowlists[].tool must be non-empty".to_string());
    }
    for (field, values) in [
        ("binaries", &allowlist.binaries),
        ("arg_patterns", &allowlist.arg_patterns),
    ] {
        if let Some(list) = values {
            if list.is_empty() {
                // minItems: 1 in the schema.
                return invalid(format!(
                    "command_allowlists[].{field} must not be empty when present"
                ));
            }
            if list.iter().any(String::is_empty) {
                return invalid(format!(
                    "command_allowlists[].{field} entries must be non-empty"
                ));
            }
        }
    }
    Ok(())
}

fn validate_rule(rule: &PolicyRule) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::PolicyInvalid(detail));
    if !id_format::is_valid_rule_id(&rule.id) {
        return invalid(format!("invalid rule id `{}`", rule.id));
    }
    let m = &rule.match_;
    let dimensions = [
        m.tool.as_ref().is_some_and(|t| !t.is_empty()),
        m.subject
            .as_ref()
            .is_some_and(|s| id_format::is_valid_subject(s)),
        m.source.is_some(),
        m.data_level.is_some(),
        m.risk_level.is_some(),
    ];
    // Validation rule 2: a rule must set at least one match key.
    if !dimensions.iter().any(|&p| p) {
        return invalid(format!("rule `{}` has an empty match", rule.id));
    }
    if let Some(tool) = &m.tool {
        if tool.is_empty() {
            return invalid(format!("rule `{}` matches an empty tool", rule.id));
        }
    }
    match rule.decision {
        RuleDecision::Confirm => {
            // decision == confirm must carry confirm.timeout_s in range.
            let Some(confirm) = rule.confirm else {
                return invalid(format!(
                    "rule `{}` is a confirm rule but has no confirm.timeout_s",
                    rule.id
                ));
            };
            if !(CONFIRM_TIMEOUT_MIN_S..=CONFIRM_TIMEOUT_MAX_S).contains(&confirm.timeout_s) {
                return invalid(format!(
                    "rule `{}` confirm.timeout_s must be in {}..={}, got {}",
                    rule.id, CONFIRM_TIMEOUT_MIN_S, CONFIRM_TIMEOUT_MAX_S, confirm.timeout_s
                ));
            }
        }
        RuleDecision::Allow | RuleDecision::Deny => {
            if rule.confirm.is_some() {
                return invalid(format!(
                    "rule `{}` is not a confirm rule but carries a confirm block",
                    rule.id
                ));
            }
        }
    }
    Ok(())
}

/// True when a rule is satisfiable for the given risk level (used by the
/// core's merge evaluation; provided here so the semantics live beside
/// the validator).
pub fn rule_matches_risk(rule: &PolicyRule, level: RiskLevel) -> bool {
    rule.match_.risk_level.is_none_or(|m| m.matches(level))
}

/// Strictly parse bytes and validate them as a `capability-v1` manifest.
/// Failures map to [`WardenError::CapabilityInvalid`] (`GW-014` family).
pub fn parse_and_validate_capability(input: &[u8]) -> Result<Capability, WardenError> {
    let value = parse_strict_json(input).map_err(|e| {
        WardenError::CapabilityInvalid(format!("not valid JSON under the strict profile: {e}"))
    })?;
    let capability: Capability = serde_json::from_value(value)
        .map_err(|e| WardenError::CapabilityInvalid(format!("schema violation: {e}")))?;
    validate_capability(&capability)?;
    Ok(capability)
}

/// Validate an already-deserialized [`Capability`] against the schema
/// constraints (tool name shape, hash format, enum domains, key patterns).
pub fn validate_capability(cap: &Capability) -> Result<(), WardenError> {
    let invalid = |detail: String| Err(WardenError::CapabilityInvalid(detail));

    let tool_ok = !cap.tool.is_empty()
        && cap.tool.len() <= 128
        && cap.tool.starts_with(|c: char| c.is_ascii_lowercase())
        && cap
            .tool
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !tool_ok {
        return invalid(format!("invalid tool name `{}`", cap.tool));
    }
    if cap.description_sha256.len() != 64
        || !cap
            .description_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return invalid("description_sha256 must be 64 lowercase hex chars".to_string());
    }
    let access_ok = !cap.access.is_empty()
        && cap.access.len() <= 64
        && cap.access.starts_with(|c: char| c.is_ascii_lowercase())
        && cap
            .access
            .split('-')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_lowercase()));
    if !access_ok {
        return invalid(format!("invalid access slug `{}`", cap.access));
    }
    // `data_level: any` exists only as a match dimension; a manifest must
    // declare a concrete level (capability-v1 schema enum).
    if cap.data_level == crate::policy::DataLevel::Any {
        return invalid("capability data_level must be a concrete level, not `any`".to_string());
    }
    for (name, param) in &cap.params {
        if name.is_empty()
            || !name.starts_with(|c: char| c.is_ascii_lowercase())
            || !name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return invalid(format!("invalid parameter name `{name}`"));
        }
        validate_param(param).map_err(|detail| {
            WardenError::CapabilityInvalid(format!("parameter `{name}`: {detail}"))
        })?;
    }
    validate_annotations(&cap.mcp_annotations)?;
    if cap.registered_by.is_empty() || cap.registered_by.len() > 64 {
        return invalid("registered_by must be 1..=64 chars".to_string());
    }
    Ok(())
}

fn validate_param(param: &ParamSchema) -> Result<(), String> {
    // The type is the enum itself; check numeric bound sanity here.
    if let (Some(min), Some(max)) = (param.minimum, param.maximum) {
        if min > max {
            return Err("minimum must be <= maximum".to_string());
        }
    }
    if matches!(param.type_, ParamType::Integer | ParamType::Number) && param.max_length.is_some() {
        return Err("max_length applies only to string/array parameters".to_string());
    }
    Ok(())
}

fn validate_annotations(annotations: &McpAnnotations) -> Result<(), WardenError> {
    let any = [
        annotations.read_only_hint.is_some(),
        annotations.destructive_hint.is_some(),
        annotations.idempotent_hint.is_some(),
        annotations.open_world_hint.is_some(),
    ];
    if !any.iter().any(|&p| p) {
        return Err(WardenError::CapabilityInvalid(
            "mcp_annotations must set at least one field".to_string(),
        ));
    }
    Ok(())
}

/// Validate that a parsed JSON document is the reason-code registry shape
/// (used by hosts to load `specs/reason-codes-v1.json`).
pub fn parse_and_validate_reason_registry(
    input: &[u8],
) -> Result<Vec<(String, String)>, WardenError> {
    let value: Value = parse_strict_json(input)
        .map_err(|e| WardenError::Internal(format!("reason registry is not strict JSON: {e}")))?;
    let Some(codes) = value.get("codes").and_then(Value::as_array) else {
        return Err(WardenError::Internal(
            "reason registry missing `codes` array".to_string(),
        ));
    };
    let mut out = Vec::with_capacity(codes.len());
    for entry in codes {
        let code = entry
            .get("code")
            .and_then(Value::as_str)
            .ok_or_else(|| WardenError::Internal("registry entry missing `code`".to_string()))?;
        let severity = entry
            .get("severity")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WardenError::Internal("registry entry missing `severity`".to_string())
            })?;
        out.push((code.to_string(), severity.to_string()));
    }
    Ok(out)
}
