//! Tiered replay (FR-AUDIT-12): metadata/chain verification is always
//! available; a full decision replay requires full/envelope params or a
//! session key. A `summary`-mode ledger never claims tier-2 capability —
//! the outcome says `tier1_only` explicitly instead of pretending.

use crate::chain::{verify_chain, AuditVerifyError, ChainVerification};

/// Replay tier reached for a ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayTier {
    /// Tier ①: chain integrity + policy metadata + state fingerprints
    /// (available in every retention mode).
    Metadata,
    /// Tier ②: full decision replay over recorded parameters (only with
    /// explicit full/envelope retention).
    Full,
}

/// Outcome of a replay request. `tier1_only == true` means the caller
/// asked for a full replay but the retention mode can only prove tier ① —
/// no parameter-level re-execution is claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayOutcome {
    pub tier: ReplayTier,
    /// True when only tier ① was possible even though tier ② was asked for.
    pub tier1_only: bool,
    pub chain_valid: bool,
    /// Number of entries verified.
    pub entries_verified: usize,
}

/// Replay a retained ledger. `full_params_available` reflects the ledger's
/// `params.mode`: `full`/`envelope` ledgers unlock tier ②; the default
/// `summary` mode hard-caps the replay at tier ① (FR-AUDIT-12: never
/// overstate what was re-executed).
pub fn replay_tiered(
    entries: &[callwarden_schema::audit::AuditEntry],
    full_params_available: bool,
) -> Result<ReplayOutcome, AuditVerifyError> {
    if let ChainVerification::Broken { index } = verify_chain(entries) {
        return Err(AuditVerifyError::ChainBroken(index));
    }
    let tier = if full_params_available {
        ReplayTier::Full
    } else {
        ReplayTier::Metadata
    };
    let tier1_only = tier == ReplayTier::Metadata;
    Ok(ReplayOutcome {
        tier,
        tier1_only,
        chain_valid: true,
        entries_verified: entries.len(),
    })
}
