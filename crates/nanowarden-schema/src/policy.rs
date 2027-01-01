//! `policy-v1` document types — a strict mapping of
//! `specs/policy-v1.schema.json` (SCHEMA-v1 §1). Unknown fields are invalid
//! anywhere (FR-GATE-02 posture). Bottom lines are hard-coded in the
//! validator (`crate::validate`) and can never be expressed in a document.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Root of one policy document per layer (console → fleet → device → agent,
/// FR-POL-01). Layers merge tighten-only with the frozen three-state grid.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema_version: u32,
    pub policy_id: String,
    pub revision: u64,
    pub defaults: PolicyDefaults,
    pub budgets: Budgets,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_allowlists: Vec<CommandAllowlist>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub honeypots: Vec<HoneypotRule>,
    pub rules: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<TaintConfig>,
    /// Optional context-state guards (v1.2, additive): tighten-only rules
    /// keyed on host-attested context attributes with stale-state fallback.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_guards: Vec<ContextGuard>,
    /// Optional external risk-signal thresholds (v1.2, additive): only
    /// tighten (deny/confirm) and lift taint; out-of-range values rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_signal_policy: Option<ExternalSignalPolicy>,
    /// Optional Task Cage pre-authorization (v1.4, additive): explicit
    /// operator-granted write directories and read-only command whitelist
    /// for local grunt-work. Absent → the strict L4 confirmation posture
    /// everywhere (v1.0–v1.3 behavior, 100% backward compatible). A cage
    /// may only upgrade a merged `need_confirm` to `allow` under the five
    /// frozen conditions in `nanowarden-core::cage`; every deny, honeypot,
    /// taint and confirmation loop still tightens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_cage: Option<TaskCage>,
}

/// Task Cage block (v1.4 additive, FR-POL-08): the operator's explicit
/// pre-authorization surfaces. Both lists are validated aggressively
/// (`crate::validate::validate_task_cage`): no glob wildcards, no root or
/// home paths, no `..` traversal, no `.ssh`/`.aws`/`.gnupg`/`.env`
/// targets, no shell metacharacters in command entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCage {
    /// Explicitly pre-authorized grunt output directories (absolute paths
    /// or workspace-relative prefixes). Cage-authorized L4 writes must
    /// land strictly inside one of these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_dirs: Vec<String>,
    /// Explicitly pre-authorized safe read-only command prefixes (e.g.
    /// `["ls", "df", "du", "pwd", "wc", "head", "tail", "grep", "cat",
    /// "git status", "git diff", "git log"]`). Token-level matching: a
    /// single simple command whose argv starts with one of these entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readonly_commands: Vec<String>,
}

/// Global posture defaults. At least one field must be present
/// (`minProperties: 1` in the schema); the validator re-checks this.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDefaults {
    /// Unknown parameter fields are always rejected (FR-GATE-02); the field
    /// exists as explicit posture declaration and cannot be relaxed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_param_fields: Option<UnknownParamFields>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_floor_verdict: Option<RiskFloorVerdict>,
}

/// Only `reject` exists in v1.0 — unknown parameter fields are rejected
/// unconditionally (validation rule 1 of SCHEMA-v1 §1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownParamFields {
    Reject,
}

/// Hard-coded per-level minimum verdict. `L4` may only be `confirm` or
/// `deny` in v1.0 (bottom line 8); lowering it to allow requires the v2.0
/// signed-exception mechanism. At least one level must be present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskFloorVerdict {
    #[serde(rename = "L1", default, skip_serializing_if = "Option::is_none")]
    pub l1: Option<RuleDecision>,
    #[serde(rename = "L2", default, skip_serializing_if = "Option::is_none")]
    pub l2: Option<RuleDecision>,
    #[serde(rename = "L3", default, skip_serializing_if = "Option::is_none")]
    pub l3: Option<RuleDecision>,
    #[serde(rename = "L4", default, skip_serializing_if = "Option::is_none")]
    pub l4: Option<RuleDecision>,
}

/// Deterministic budgets (FR-GATE-05). At least one field must be present;
/// every counter must be ≥ 1. `max_fanout_per_turn` feeds the fanout
/// sequence rule, `loop` feeds the repetition rule (FR-TRACE-06).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_steps_per_session: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_tool_rate_per_min: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrent_calls: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fanout_per_turn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#loop: Option<LoopBudget>,
}

/// Repetition-loop budget: at most `max_repeats` similar calls within a
/// `window_steps` sliding window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopBudget {
    pub window_steps: u64,
    pub max_repeats: u64,
}

/// Per-tool command-line allowlist (FR-GATE-09/14 defense-in-depth).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandAllowlist {
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binaries: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg_patterns: Option<Vec<String>>,
}

/// Honeypot tripwire (FR-TAINT-04): a path glob that no legitimate workflow
/// should reach; a hit denies the call and quarantines the session
/// (FR-TRACE-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneypotRule {
    pub path_glob: String,
    pub canary_ref: String,
}

/// One policy rule. `match` must set at least one dimension (validation
/// rule 2 of SCHEMA-v1 §1.2); `decision == confirm` must carry
/// `confirm.timeout_s` and no other decision may carry it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub id: String,
    #[serde(rename = "match")]
    pub match_: RuleMatch,
    pub decision: RuleDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<ConfirmConfig>,
}

/// The frozen match dimensions (SCHEMA-v1 §1.1). Unknown keys are
/// invalid; at least one must be set. `resource` is the NR-COMP-02
/// additive dimension (glob over normalized path/URL targets and host
/// `resolved_paths` facts; tighten-only matching semantics live in
/// `nanowarden-core::merge`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_level: Option<DataLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<RiskLevelMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// Per-rule verdict cell. Precedence: deny > confirm > allow; `allow`
/// requires all present layers to allow (tighten-only, FR-POL-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleDecision {
    Allow,
    Deny,
    Confirm,
}

/// Confirmation configuration; present exactly when `decision == confirm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmConfig {
    /// Human-confirmation window in seconds (default 60 s per
    /// DESIGN-CONFIRM-MCP §7); validated to `1..=86400`.
    pub timeout_s: u64,
}

/// Taint-posture block (FR-TAINT-06). Values are frozen in v1.0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintConfig {
    pub on_untrusted_watermark: OnUntrustedWatermark,
    pub reset: TaintReset,
}

/// On an untrusted watermark: L3/L4 tools need confirmation or are denied.
/// Serialized exactly as frozen: `confirm_or_deny_for_L3_L4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OnUntrustedWatermark {
    #[serde(rename = "confirm_or_deny_for_L3_L4")]
    ConfirmOrDenyForL3L4,
}

/// The watermark clears only through explicit confirmed reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintReset {
    ExplicitOnly,
}

/// Context-state guard (v1.2 additive policy field). A guard applies when
/// its optional `min_risk` floor is met and either the fresh context state
/// attribute equals `when.equals`, or the state is stale (`on_stale`,
/// defaulting conservatively to `deny`). Effects only tighten.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextGuard {
    pub id: String,
    pub when: ContextGuardWhen,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_risk: Option<RiskLevel>,
    pub effect: ContextGuardEffect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_stale: Option<ContextGuardEffect>,
}

/// Attribute equality predicate for a context guard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextGuardWhen {
    pub attribute: String,
    pub equals: serde_json::Value,
}

/// Tighten-only effect of a context guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContextGuardEffect {
    Deny,
    Confirm,
}

/// External risk-signal thresholds (v1.2 additive policy field). Each
/// threshold is a risk score in `0.0..=1.0`; reaching it tightens the
/// verdict (deny / confirm) or lifts the session taint watermark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSignalPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_threshold: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_threshold: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_threshold: Option<f64>,
}

/// Tool risk levels (FR-GATE-03): L1 read-only, L2 read-user-data,
/// L3 local-reversible-write, L4 external-or-irreversible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    #[serde(rename = "L1")]
    L1,
    #[serde(rename = "L2")]
    L2,
    #[serde(rename = "L3")]
    L3,
    #[serde(rename = "L4")]
    L4,
}

/// Data sensitivity registered on the target tool (capability manifest).
/// `Any` exists only as a match dimension and is rejected inside
/// capability documents (see `crate::validate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataLevel {
    Any,
    Public,
    Personal,
    Credentials,
    Device,
}

/// Source-tier match dimension (FR-TAINT-06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceMatch {
    Trusted,
    Semi,
    Untrusted,
    Any,
}

/// Risk-level match dimension (`any` or a concrete level).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevelMatch {
    Any,
    #[serde(rename = "L1")]
    L1,
    #[serde(rename = "L2")]
    L2,
    #[serde(rename = "L3")]
    L3,
    #[serde(rename = "L4")]
    L4,
}

impl RiskLevelMatch {
    /// True when this dimension matches the given concrete level.
    pub fn matches(&self, level: RiskLevel) -> bool {
        match self {
            RiskLevelMatch::Any => true,
            RiskLevelMatch::L1 => level == RiskLevel::L1,
            RiskLevelMatch::L2 => level == RiskLevel::L2,
            RiskLevelMatch::L3 => level == RiskLevel::L3,
            RiskLevelMatch::L4 => level == RiskLevel::L4,
        }
    }
}

/// Shared helpers for policy-facing identifier formats.
pub mod id_format {
    /// `policy_id` format per the JSON Schema pattern.
    pub fn is_valid_policy_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 64
            && id.starts_with(|c: char| c.is_ascii_digit() || c.is_ascii_lowercase())
            && id.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-'
            })
    }

    /// Rule `id` format per the JSON Schema pattern.
    pub fn is_valid_rule_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 64
            && id.starts_with(|c: char| c.is_ascii_alphanumeric())
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    }

    /// Subject / principal-or-glob shape is a non-empty string (globs and
    /// the literal `"any"` are plain strings in v1.0).
    pub fn is_valid_subject(s: &str) -> bool {
        !s.is_empty() && s.len() <= 128
    }
}

/// Convenience alias used by hosts that keep layered documents together
/// (merge order: console → fleet → device → agent, FR-POL-01).
pub type LayeredPolicies = BTreeMap<String, Policy>;
