//! Per-layer rule matching and the frozen three-state merge grid
//! (SCHEMA-v1 §1.1, FR-GATE-04, FR-POL-01).
//!
//! Grid (normative): `deny > confirm > allow` across all layers; `confirm`
//! never grants by itself (a layer whose matched cell is confirm-only
//! counts as default deny); `allow` requires every present layer to allow;
//! default deny fires when no `allow` rule matched (`GW-021`).

use callwarden_schema::capability::{Capability, RegistryLookup};
use callwarden_schema::event::SourceTier;
use callwarden_schema::policy::{
    DataLevel, Policy, RiskLevel, RiskLevelMatch, RuleDecision, RuleMatch, SourceMatch,
};

use crate::guard::glob_match;

/// The call facts the five match dimensions evaluate against. `data_level`
/// and `risk_level` come from the target tool's registered capability.
#[derive(Debug, Clone, Copy)]
pub struct CallView<'a> {
    pub tool: &'a str,
    pub principal: &'a str,
    pub source: SourceTier,
    pub capability: &'a Capability,
}

impl<'a> CallView<'a> {
    pub fn risk_level(&self) -> RiskLevel {
        self.capability.risk_level
    }

    pub fn data_level(&self) -> DataLevel {
        self.capability.data_level
    }
}

/// Per-layer merged cell for one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerCell {
    /// At least one matched `allow`, none confirmed/denied.
    Allow,
    /// `allow` + `confirm` matched (confirm tightens an existing allow).
    Confirm,
    /// An explicit `deny` rule matched.
    Deny,
    /// No `allow` matched (default deny, `GW-021`) — includes the
    /// confirm-only case: `confirm` alone never grants.
    DefaultDeny,
}

/// Cross-layer merged verdict after the risk floor has been applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalVerdict {
    Allow,
    NeedConfirm,
    Deny,
}

/// Evaluate one layer's cell for the call.
pub fn layer_cell(policy: &Policy, view: &CallView<'_>) -> LayerCell {
    let mut saw_allow = false;
    let mut saw_confirm = false;
    let mut saw_deny = false;
    for rule in &policy.rules {
        if !rule_matches(&rule.match_, view) {
            continue;
        }
        match rule.decision {
            RuleDecision::Allow => saw_allow = true,
            RuleDecision::Confirm => saw_confirm = true,
            RuleDecision::Deny => saw_deny = true,
        }
    }
    if saw_deny {
        LayerCell::Deny
    } else if saw_confirm {
        if saw_allow {
            LayerCell::Confirm
        } else {
            // confirm without allow: it can only tighten, never grant.
            LayerCell::DefaultDeny
        }
    } else if saw_allow {
        LayerCell::Allow
    } else {
        LayerCell::DefaultDeny
    }
}

/// Fold all layers with the grid, then apply every layer's
/// `risk_floor_verdict` for the call's risk level. Returns the final
/// verdict and — for `NeedConfirm` — the confirmation timeout seconds of
/// the first matching `confirm` rule (default 60 s, DESIGN-CONFIRM-MCP §7).
pub fn merge_layers(policies: &[Policy], view: &CallView<'_>) -> (FinalVerdict, Option<u64>) {
    let mut confirm_needed = false;
    let mut timeout_s: Option<u64> = None;
    for policy in policies {
        match layer_cell(policy, view) {
            LayerCell::Deny | LayerCell::DefaultDeny => return (FinalVerdict::Deny, None),
            LayerCell::Allow => {}
            LayerCell::Confirm => {
                confirm_needed = true;
                if timeout_s.is_none() {
                    timeout_s = matching_confirm_timeout(policy, view);
                }
            }
        }
        // Per-layer hard-coded risk floor (bottom line 8 for L4).
        if let Some(floor) = &policy.defaults.risk_floor_verdict {
            let floor_decision = match view.risk_level() {
                RiskLevel::L1 => floor.l1,
                RiskLevel::L2 => floor.l2,
                RiskLevel::L3 => floor.l3,
                RiskLevel::L4 => floor.l4,
            };
            match floor_decision {
                Some(RuleDecision::Deny) => return (FinalVerdict::Deny, None),
                Some(RuleDecision::Confirm) => confirm_needed = true,
                Some(RuleDecision::Allow) | None => {}
            }
        }
    }
    if confirm_needed {
        (FinalVerdict::NeedConfirm, Some(timeout_s.unwrap_or(60)))
    } else {
        (FinalVerdict::Allow, None)
    }
}

/// Timeout of the first `confirm` rule that matches this call.
fn matching_confirm_timeout(policy: &Policy, view: &CallView<'_>) -> Option<u64> {
    policy
        .rules
        .iter()
        .find(|r| r.decision == RuleDecision::Confirm && rule_matches(&r.match_, view))
        .and_then(|r| r.confirm)
        .map(|c| c.timeout_s)
}

/// Five-dimension match (all present dimensions must match).
pub fn rule_matches(m: &RuleMatch, view: &CallView<'_>) -> bool {
    if let Some(tool) = &m.tool {
        if !glob_match(tool, view.tool) {
            return false;
        }
    }
    if let Some(subject) = &m.subject {
        if subject != "any" && !glob_match(subject, view.principal) {
            return false;
        }
    }
    if let Some(source) = m.source {
        if source != SourceMatch::Any && !tier_matches(source, view.source) {
            return false;
        }
    }
    if let Some(data) = m.data_level {
        if data != DataLevel::Any && data != view.data_level() {
            return false;
        }
    }
    if let Some(risk) = m.risk_level {
        if risk != RiskLevelMatch::Any && !risk.matches(view.risk_level()) {
            return false;
        }
    }
    true
}

fn tier_matches(matched: SourceMatch, actual: SourceTier) -> bool {
    matches!(
        (matched, actual),
        (SourceMatch::Trusted, SourceTier::Trusted)
            | (SourceMatch::Semi, SourceTier::SemiTrusted)
            | (SourceMatch::Untrusted, SourceTier::Untrusted)
    )
}

/// Convenience: registry lookup mapped onto the deny family of outcomes.
pub fn registry_cell(lookup: RegistryLookup<'_>) -> Option<callwarden_schema::ReasonCode> {
    use callwarden_schema::ReasonCode;
    match lookup {
        RegistryLookup::Active(_) => None,
        RegistryLookup::Disabled => Some(ReasonCode::ToolDisabled),
        RegistryLookup::Missing => Some(ReasonCode::CapabilityManifestMissing),
    }
}
