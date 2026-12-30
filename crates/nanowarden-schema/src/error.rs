//! Closed error contract (ARCHITECTURE.md §3.5).
//!
//! `WardenError` is a closed enum with a stable integer mapping; every
//! denial path carries a [`ReasonCode`]. Panics are fenced at the FFI /
//! gateway boundary and converted to [`ReasonCode::EngineInternalError`]
//! (ADR-0003); this crate never panics on untrusted input.

use crate::reason::ReasonCode;
use thiserror::Error;

/// Stable integer error codes for the C ABI surface (ADR-0003).
pub mod codes {
    pub const STRICT_PARSE: u32 = 1;
    pub const POLICY_INVALID: u32 = 2;
    pub const CAPABILITY_INVALID: u32 = 3;
    pub const INTERNAL: u32 = 4;
}

/// The closed error type of the schema layer (and, later, of the core).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WardenError {
    /// Strict JSON entry failure (ADR-0002): invalid UTF-8, duplicate keys
    /// at any depth, non-finite numbers, trailing content.
    #[error("strict JSON parse failed: {0}")]
    StrictParse(String),

    /// Policy document rejected by schema or bottom-line validation
    /// (`GW-013 policy_invalid`, SCHEMA-v1 §1.2).
    #[error("policy document invalid: {0}")]
    PolicyInvalid(String),

    /// Capability manifest rejected by validation (manifest-problem family,
    /// `GW-014`); a *missing* manifest is a registry state, not this error.
    #[error("capability manifest invalid: {0}")]
    CapabilityInvalid(String),

    /// Unexpected internal fault; must never be triggered by untrusted input.
    #[error("internal error: {0}")]
    Internal(String),
}

impl WardenError {
    /// Stable integer code (C ABI mapping, ADR-0003).
    pub fn code_u32(&self) -> u32 {
        match self {
            WardenError::StrictParse(_) => codes::STRICT_PARSE,
            WardenError::PolicyInvalid(_) => codes::POLICY_INVALID,
            WardenError::CapabilityInvalid(_) => codes::CAPABILITY_INVALID,
            WardenError::Internal(_) => codes::INTERNAL,
        }
    }

    /// The governed reason code explaining this error (bottom line 2).
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            WardenError::StrictParse(_) => ReasonCode::ParameterSchemaViolation,
            WardenError::PolicyInvalid(_) => ReasonCode::PolicyInvalid,
            WardenError::CapabilityInvalid(_) => ReasonCode::CapabilityManifestMissing,
            WardenError::Internal(_) => ReasonCode::EngineInternalError,
        }
    }
}
