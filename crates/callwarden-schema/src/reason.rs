//! Governed reason-code registry (specs/reason-codes-v1.json).
//!
//! Codes are integers prefixed `GW-`; allocation is append-only
//! (NR-COMP-01). Every deny and every need_confirm carries one of these
//! (bottom line 2). The 21 variants below are the v1 seed list plus the
//! `GW-021 policy_denied` addition accepted during the v1 contract review.

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// A governed reason code. Serialized as its stable `"GW-NNN"` string form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReasonCode {
    ToolNotRegistered,
    ToolDisabled,
    ParameterSchemaViolation,
    UnknownParameterField,
    ParameterOutOfRange,
    UntrustedSourceSensitiveTool,
    CrossChannelTransferConfirm,
    SequenceRuleHit,
    BudgetExceeded,
    ConfirmationRequired,
    ConfirmationTimedOut,
    InvalidConfirmationToken,
    PolicyInvalid,
    CapabilityManifestMissing,
    EngineInternalError,
    EngineUnavailableFailClosed,
    InjectionSignalFlagged,
    OutboundLeakBlocked,
    DecoyResourceAccessed,
    DangerousCommandPattern,
    PolicyDenied,
}

/// All registry codes in ascending order (append-only list, NR-COMP-01).
pub const ALL_REASON_CODES: &[ReasonCode] = &[
    ReasonCode::ToolNotRegistered,
    ReasonCode::ToolDisabled,
    ReasonCode::ParameterSchemaViolation,
    ReasonCode::UnknownParameterField,
    ReasonCode::ParameterOutOfRange,
    ReasonCode::UntrustedSourceSensitiveTool,
    ReasonCode::CrossChannelTransferConfirm,
    ReasonCode::SequenceRuleHit,
    ReasonCode::BudgetExceeded,
    ReasonCode::ConfirmationRequired,
    ReasonCode::ConfirmationTimedOut,
    ReasonCode::InvalidConfirmationToken,
    ReasonCode::PolicyInvalid,
    ReasonCode::CapabilityManifestMissing,
    ReasonCode::EngineInternalError,
    ReasonCode::EngineUnavailableFailClosed,
    ReasonCode::InjectionSignalFlagged,
    ReasonCode::OutboundLeakBlocked,
    ReasonCode::DecoyResourceAccessed,
    ReasonCode::DangerousCommandPattern,
    ReasonCode::PolicyDenied,
];

impl ReasonCode {
    /// Parse the stable `"GW-NNN"` string form, returning `None` for
    /// unknown codes. Also available via `std::str::FromStr`.
    pub fn parse(code: &str) -> Option<Self> {
        ALL_REASON_CODES
            .iter()
            .copied()
            .find(|c| c.as_str() == code)
    }

    /// Stable machine-readable string form, e.g. `"GW-006"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ReasonCode::ToolNotRegistered => "GW-001",
            ReasonCode::ToolDisabled => "GW-002",
            ReasonCode::ParameterSchemaViolation => "GW-003",
            ReasonCode::UnknownParameterField => "GW-004",
            ReasonCode::ParameterOutOfRange => "GW-005",
            ReasonCode::UntrustedSourceSensitiveTool => "GW-006",
            ReasonCode::CrossChannelTransferConfirm => "GW-007",
            ReasonCode::SequenceRuleHit => "GW-008",
            ReasonCode::BudgetExceeded => "GW-009",
            ReasonCode::ConfirmationRequired => "GW-010",
            ReasonCode::ConfirmationTimedOut => "GW-011",
            ReasonCode::InvalidConfirmationToken => "GW-012",
            ReasonCode::PolicyInvalid => "GW-013",
            ReasonCode::CapabilityManifestMissing => "GW-014",
            ReasonCode::EngineInternalError => "GW-015",
            ReasonCode::EngineUnavailableFailClosed => "GW-016",
            ReasonCode::InjectionSignalFlagged => "GW-017",
            ReasonCode::OutboundLeakBlocked => "GW-018",
            ReasonCode::DecoyResourceAccessed => "GW-019",
            ReasonCode::DangerousCommandPattern => "GW-020",
            ReasonCode::PolicyDenied => "GW-021",
        }
    }

    /// True for codes that must never appear on an `allow`-style outcome
    /// (they exist to explain refusals, bottom line 2).
    pub fn is_denial_code(&self) -> bool {
        !matches!(
            self,
            ReasonCode::ConfirmationRequired | ReasonCode::InjectionSignalFlagged
        )
    }
}

impl FromStr for ReasonCode {
    type Err = String;

    /// Parse the stable `"GW-NNN"` string form.
    fn from_str(code: &str) -> Result<Self, Self::Err> {
        ReasonCode::parse(code).ok_or_else(|| format!("unknown reason code `{code}`"))
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ReasonCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ReasonCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = String::deserialize(deserializer)?;
        ReasonCode::parse(&code)
            .ok_or_else(|| de::Error::custom(format!("unknown reason code `{code}`")))
    }
}

/// A single entry of `specs/reason-codes-v1.json` (bilingual registry).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonCodeEntry {
    pub code: ReasonCode,
    pub name: String,
    pub severity: Severity,
    pub en: String,
    pub zh: String,
    pub how_to_fix_en: String,
    pub how_to_fix_zh: String,
}

/// Severity of a reason-code condition (registry-governed vocabulary).
/// Ordered low → critical so comparisons are meaningful.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// The full registry document `{ schema_version, registry, codes }`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonRegistry {
    pub schema_version: u32,
    pub registry: String,
    pub codes: Vec<ReasonCodeEntry>,
}
