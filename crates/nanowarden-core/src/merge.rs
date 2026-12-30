//! Per-layer rule matching and the frozen three-state merge grid
//! (SCHEMA-v1 §1.1, FR-GATE-04, FR-POL-01).
//!
//! Grid (normative): `deny > confirm > allow` across all layers; `confirm`
//! never grants by itself (a layer whose matched cell is confirm-only
//! counts as default deny); `allow` requires every present layer to allow;
//! default deny fires when no `allow` rule matched (`GW-021`). With zero
//! policy layers the grid yields default deny — an empty configuration can
//! never grant (bottom line 3 posture).
//!
//! `resource` dimension (NR-COMP-02 additive): tighten-only matching —
//! `allow` rules hit only when **every** candidate target matches the glob;
//! `deny` / `confirm` rules hit when **any** candidate matches. Calls
//! without target candidates never match a `resource` rule.

use nanowarden_schema::capability::Capability;
use nanowarden_schema::event::SourceTier;
use nanowarden_schema::policy::{
    DataLevel, Policy, RiskLevel, RiskLevelMatch, RuleDecision, RuleMatch, SourceMatch,
};

use crate::guard::glob_match;

/// The call facts the match dimensions evaluate against. `data_level` and
/// `risk_level` come from the target tool's registered capability;
/// `source` is the *effective* tier (watermark ∨ event source, bottom
/// line 5) so a tainted session cannot bypass `source`-scoped rules.
#[derive(Debug, Clone, Copy)]
pub struct CallView<'a> {
    pub tool: &'a str,
    pub principal: &'a str,
    pub source: SourceTier,
    pub capability: &'a Capability,
    /// Normalized path/URL argument values plus the host `resolved_paths`
    /// facts (NUL-stripped + NFC). Empty for tools without targets.
    pub resource_candidates: &'a [String],
}

impl CallView<'_> {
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
        if !rule_matches(&rule.match_, view, rule.decision) {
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
/// verdict and — for `NeedConfirm` — the strictest confirmation timeout
/// (minimum seconds across every matching `confirm` rule, tighten-only
/// across layers; default 60 s, DESIGN-CONFIRM-MCP §7).
pub fn merge_layers(policies: &[Policy], view: &CallView<'_>) -> (FinalVerdict, Option<u64>) {
    // An empty policy slice grants nothing: default deny.
    if policies.is_empty() {
        return (FinalVerdict::Deny, None);
    }
    let mut confirm_needed = false;
    let mut timeout_s: Option<u64> = None;
    for policy in policies {
        match layer_cell(policy, view) {
            LayerCell::Deny | LayerCell::DefaultDeny => return (FinalVerdict::Deny, None),
            LayerCell::Allow => {}
            LayerCell::Confirm => {
                confirm_needed = true;
                if let Some(t) = matching_confirm_timeout(policy, view) {
                    timeout_s = Some(timeout_s.map_or(t, |current| current.min(t)));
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

/// Timeout of the strictest `confirm` rule in this layer that matches.
fn matching_confirm_timeout(policy: &Policy, view: &CallView<'_>) -> Option<u64> {
    policy
        .rules
        .iter()
        .filter(|r| {
            r.decision == RuleDecision::Confirm
                && rule_matches(&r.match_, view, RuleDecision::Confirm)
        })
        .filter_map(|r| r.confirm)
        .map(|c| c.timeout_s)
        .min()
}

/// Match-dimension evaluation. `decision` disambiguates the `resource`
/// dimension's tighten-only semantics: `allow` requires every candidate to
/// hit the glob; `deny`/`confirm` hit on any candidate. All other
/// dimensions are decision-independent (every present one must match).
pub fn rule_matches(m: &RuleMatch, view: &CallView<'_>, decision: RuleDecision) -> bool {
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
    if let Some(resource) = &m.resource {
        if view.resource_candidates.is_empty() {
            // No target parameters: a resource-scoped rule cannot match.
            return false;
        }
        // NFC-consistent with the honeypot tripwire: normalize the glob
        // before matching (candidates are pre-normalized facts).
        let glob = nanowarden_schema::normalize_string(resource);
        let hits = view
            .resource_candidates
            .iter()
            .filter(|c| glob_match(&glob, c))
            .count();
        match decision {
            RuleDecision::Allow => hits == view.resource_candidates.len(),
            RuleDecision::Confirm | RuleDecision::Deny => hits > 0,
        }
    } else {
        true
    }
}

fn tier_matches(matched: SourceMatch, actual: SourceTier) -> bool {
    matches!(
        (matched, actual),
        (SourceMatch::Trusted, SourceTier::Trusted)
            | (SourceMatch::Semi, SourceTier::SemiTrusted)
            | (SourceMatch::Untrusted, SourceTier::Untrusted)
    )
}
