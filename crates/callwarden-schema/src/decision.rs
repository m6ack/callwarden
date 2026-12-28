//! Language-neutral decision output (`decision-v1`, SCHEMA-v1 §3).
//!
//! The core never renders human text (FR-CONF-08): consumers build
//! `human_summary` at the edge from `specs/reason-codes-v1.json`.
//! `SummaryFacts::causal_context` carries the FR-CONF-11 trigger
//! provenance that confirmation cards render as a plain-language warning.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::confirm::Challenge as FullChallenge;
use crate::event::{Channel, SourceTier};
use crate::policy::RiskLevel;
use crate::reason::ReasonCode;

/// Final verdict of one evaluation (ARCHITECTURE.md §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    AllowFlagged,
    Deny,
    NeedConfirm,
}

impl Verdict {
    /// True when a reason code is mandatory for this verdict
    /// (bottom line 2: every deny and every need_confirm carries one).
    pub fn requires_reason(&self) -> bool {
        matches!(self, Verdict::Deny | Verdict::NeedConfirm)
    }
}

/// Interpolation value for a reason-code message template (string, number
/// or boolean only — structured values would leak implementation detail).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ReasonParam {
    Str(String),
    Num(f64),
    Bool(bool),
}

/// `reason { code, params }` — the refusal explanation contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonDetail {
    pub code: ReasonCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, ReasonParam>>,
}

/// FR-CONF-11 trigger provenance rendered on confirmation cards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalContext {
    pub taint_source: SourceTier,
    pub recent_channel: Channel,
    /// Steps between the triggering untrusted input and this call.
    pub steps_ago: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius_hint: Option<String>,
}

/// Structured facts a renderer needs; the decision itself stays neutral.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryFacts {
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<RiskLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub irreversible: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_context: Option<CausalContext>,
}

/// The narrowed challenge projection carried inside a decision output
/// (three fields per `decision-v1.schema.json`); the full six-field
/// record lives in [`crate::confirm::Challenge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeNotice {
    pub challenge_id: String,
    pub normalized_call_hash: String,
    /// Epoch milliseconds, u64; display layers convert to RFC 3339.
    pub expires_at_ms: u64,
}

impl ChallengeNotice {
    /// Project a full challenge record down to its decision-output form.
    pub fn from_challenge(c: &FullChallenge) -> Self {
        ChallengeNotice {
            challenge_id: c.challenge_id.clone(),
            normalized_call_hash: c.normalized_call_hash.clone(),
            expires_at_ms: c.expires_at_ms,
        }
    }
}

/// Decision output of one evaluation. Invariants enforced at construction
/// time by the core: `reason` present exactly when required (deny /
/// need_confirm / allow_flagged), `challenge` present exactly for
/// `need_confirm` (bottom line 2; decision-v1 schema conditionals).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ReasonDetail>,
    pub summary_facts: SummaryFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<ChallengeNotice>,
    /// Flag tier (FR-CONF-07): never blocks, rides the trace and audit;
    /// flags may only tighten, never replace a refusal.
    #[serde(default)]
    pub flags: Vec<String>,
}

impl Decision {
    /// Construct a decision, enforcing the reason/challenge invariants.
    /// Returns an error string suitable for [`crate::WardenError::Internal`]
    /// when an invariant would be violated (a programming error).
    pub fn new(
        verdict: Verdict,
        reason: Option<ReasonDetail>,
        summary_facts: SummaryFacts,
        challenge: Option<ChallengeNotice>,
        flags: Vec<String>,
    ) -> Result<Self, String> {
        if verdict.requires_reason() && reason.is_none() {
            return Err(format!("verdict {verdict:?} requires a reason code"));
        }
        if !verdict.requires_reason() && verdict != Verdict::AllowFlagged && reason.is_some() {
            return Err(format!("verdict {verdict:?} must not carry a reason code"));
        }
        let needs_challenge = verdict == Verdict::NeedConfirm;
        if needs_challenge != challenge.is_some() {
            return Err("challenge present exactly for need_confirm".to_string());
        }
        Ok(Decision {
            verdict,
            reason,
            summary_facts,
            challenge,
            flags,
        })
    }
}
