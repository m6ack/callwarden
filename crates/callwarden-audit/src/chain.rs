//! Hash-chain construction and verification (FR-AUDIT-01/11) with the
//! byte-level formula pinned by `specs/conformance/README.md`:
//!
//! ```text
//! hash_n = SHA256( ASCII(prev_hash) ‖ canonical_json(entry without "hash") )
//! ```
//!
//! Canonical JSON: keys sorted at every depth, null-valued keys omitted,
//! compact separators, non-ASCII kept raw (`callwarden_schema::
//! to_canonical_json`). Genesis `prev_hash` is 64 ASCII zeros.

use sha2::{Digest as _, Sha256};

use callwarden_schema::audit::{
    AuditEntry, AuditParams, AuditReader, AuditSegmentHeader, AuditSink,
};
use callwarden_schema::state::StateSnapshot;
use callwarden_schema::ReasonCode;
use callwarden_schema::WardenError;

use crate::fingerprint::{
    compute_event_digest, compute_policy_hash, compute_state_fingerprint, summarize_params,
};

/// Genesis `prev_hash`: 64 ASCII `'0'`.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Result of a whole-chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerification {
    /// Every entry's `prev_hash` linkage and self-hash recompute.
    Valid,
    /// First failing entry (0-based).
    Broken { index: usize },
}

/// Audit verification failures beyond chain linkage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditVerifyError {
    #[error("chain broken at entry {0}")]
    ChainBroken(usize),
    #[error("truncation anchor does not match the evicted tail hash")]
    AnchorMismatch,
    #[error("segment continuity broken: first entry does not chain onto the anchor")]
    AnchorContinuityBroken,
    #[error("entry failed schema/hash re-verification at index {0}")]
    EntryInvalid(usize),
}

fn canonical_entry_bytes(entry_without_hash: &AuditEntry) -> Vec<u8> {
    // Reuse the schema canonicalizer through a serde round-trip: serialize
    // to Value (field order is irrelevant — canonical form sorts keys),
    // then drop the `hash` member — the formula covers everything EXCEPT
    // the hash itself.
    let mut value = serde_json::to_value(entry_without_hash).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = value.as_object_mut() {
        obj.remove("hash");
    }
    callwarden_schema::to_canonical_json(&value).into_bytes()
}

/// Recompute a single entry's chain hash over the given predecessor.
pub fn compute_entry_hash(prev_hash: &str, entry_without_hash: &AuditEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical_entry_bytes(entry_without_hash));
    hex::encode(hasher.finalize())
}

/// Verify a contiguous chain segment from the genesis hash: adjacency
/// (`prev_hash == previous hash`) and per-entry self-hash recomputation.
pub fn verify_chain(entries: &[AuditEntry]) -> ChainVerification {
    verify_chain_from(entries, GENESIS_PREV_HASH)
}

/// Same verification with an explicit starting predecessor — used for
/// segments that continue from a truncation anchor rather than genesis.
pub fn verify_chain_from(entries: &[AuditEntry], start_prev_hash: &str) -> ChainVerification {
    let mut prev_hash: Option<&str> = Some(start_prev_hash);
    for (index, entry) in entries.iter().enumerate() {
        // Linkage: the first entry sits on `start_prev_hash`, later entries
        // on the previous hash.
        let expected_prev = prev_hash.unwrap_or(GENESIS_PREV_HASH);
        if entry.prev_hash != expected_prev {
            return ChainVerification::Broken { index };
        }
        // Self-hash recomputation.
        let recomputed = compute_entry_hash(entry.prev_hash.as_str(), entry);
        if recomputed != entry.hash {
            return ChainVerification::Broken { index };
        }
        prev_hash = Some(entry.hash.as_str());
    }
    ChainVerification::Valid
}

/// Verify a rolling-eviction boundary (FR-AUDIT-11): the new segment
/// header's anchor must equal the declared evicted tail hash, and the next
/// segment's first entry must chain onto that anchor (subsequent entries
/// verified as a regular chain).
pub fn verify_truncation_anchor(
    evicted_tail_hash: &str,
    header: &AuditSegmentHeader,
    next_entries: &[AuditEntry],
) -> Result<(), AuditVerifyError> {
    if header.truncation_anchor != evicted_tail_hash {
        return Err(AuditVerifyError::AnchorMismatch);
    }
    if let Some(first) = next_entries.first() {
        if first.prev_hash != header.truncation_anchor {
            return Err(AuditVerifyError::AnchorContinuityBroken);
        }
        // Continue the chain FROM the anchor, not from genesis.
        if let ChainVerification::Broken { index } =
            verify_chain_from(next_entries, &header.truncation_anchor)
        {
            return Err(AuditVerifyError::EntryInvalid(index));
        }
    }
    Ok(())
}

/// Everything needed to build one audit entry (bottom line 1: every
/// decision enters the chain).
pub struct AuditInput<'a> {
    /// Epoch milliseconds supplied by the host shell (u64).
    pub ts_ms: u64,
    pub engine_version: &'a str,
    pub policies: &'a [callwarden_schema::policy::Policy],
    pub event: &'a callwarden_schema::event::Event,
    pub decision: &'a callwarden_schema::decision::Decision,
    pub state: &'a StateSnapshot,
    /// Call arguments for the params block (summary-redacted by default).
    pub args: &'a serde_json::Value,
    /// Chain predecessor (genesis zeros for the first entry).
    pub prev_hash: &'a str,
}

/// Build an audit entry: digests over policy/event/state, summary params
/// block (never raw values, FR-AUDIT-10) and the chain hash. The caller
/// hands the entry to the injected sink — an Allow verdict must not be
/// delivered until `append_to_sink` has accepted it (bottom line 1).
pub fn build_audit_entry(input: &AuditInput<'_>) -> Result<AuditEntry, WardenError> {
    let decision = input.decision;
    // Bottom line 2: deny / need_confirm decisions must carry a reason.
    if decision.verdict.requires_reason() && decision.reason.is_none() {
        return Err(WardenError::Internal(String::from(
            "decision requires a reason code for the audit entry",
        )));
    }
    let rule_version = format!(
        "reason-codes@1, {}",
        input
            .policies
            .iter()
            .map(|p| format!("policy@{}#{}", p.policy_id, p.revision))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let params: AuditParams = summarize_params(input.args);
    let entry = AuditEntry {
        v: 1,
        ts_ms: input.ts_ms,
        engine_version: input.engine_version.to_string(),
        policy_hash: compute_policy_hash(input.policies),
        rule_version,
        event_digest: compute_event_digest(input.event),
        decision: decision.verdict,
        reason_code: decision.reason.as_ref().map(|r| r.code),
        state_fingerprint: compute_state_fingerprint(input.state),
        params,
        flags: decision.flags.clone(),
        prev_hash: input.prev_hash.to_string(),
        hash: String::new(),
    };
    let hash = compute_entry_hash(input.prev_hash, &entry);
    Ok(AuditEntry { hash, ..entry })
}

/// Hand a built entry to the injected sink (the one persistence seam).
pub fn append_to_sink(sink: &dyn AuditSink, entry: &AuditEntry) {
    sink.append(entry);
}

/// Convenience: append and return the chain position (tail length) so
/// hosts can chain the next entry's `prev_hash`.
pub fn append_chained(store: &dyn AuditReader, sink: &dyn AuditSink, entry: &AuditEntry) -> usize {
    sink.append(entry);
    store.tail(usize::MAX).len()
}

/// Denial reason for an audit fault (fail-closed routing, NR-REL-02).
pub fn audit_fault_reason() -> ReasonCode {
    ReasonCode::EngineUnavailableFailClosed
}
