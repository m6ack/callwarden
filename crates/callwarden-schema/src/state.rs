//! Kernel state model (ARCHITECTURE.md §3.4): `StateSnapshot` /
//! `StateDelta` / `EvalContext` / `CompiledBundle`.
//!
//! The core holds no global mutable state: hosts apply the delta under
//! serialization + compare-and-swap and pass the reconstructed snapshot on
//! the next call. All values are plain serializable data — no I/O, no
//! clock, no randomness.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::capability::CapabilityRegistry;
use crate::confirm::{Challenge, ConfirmToken};
use crate::event::{Digest, SourceTier};
use crate::policy::Policy;

/// Host-supplied HMAC key material for confirmation tokens (pure data;
/// the kernel performs no key management).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKey(pub Vec<u8>);

impl Serialize for SessionKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&crate::event::encode_hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for SessionKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        crate::event::decode_hex(&s)
            .map(SessionKey)
            .map_err(|_| serde::de::Error::custom("expected hex-encoded session key"))
    }
}

/// Deterministic budget counters mirrored from the policy budgets
/// (FR-GATE-05). Sections are replaced whole by `StateDelta` so replay
/// stays deterministic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetState {
    /// Steps consumed in the current session.
    #[serde(default)]
    pub steps_used: u64,
    /// Calls issued since the last turn boundary (fanout budget).
    #[serde(default)]
    pub fanout_this_turn: u64,
    /// Calls per tool within the current rate window.
    #[serde(default)]
    pub per_tool_calls: BTreeMap<String, u64>,
    /// Currently executing calls (concurrency budget).
    #[serde(default)]
    pub concurrent: u64,
}

/// Taint watermark (FR-TAINT-06): rises monotonically, cleared only by an
/// explicit confirmed reset — ordinary messages and single confirmations
/// never clear it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintWatermark {
    /// Highest source tier that fed this session; `trusted` = clean.
    #[serde(default)]
    pub tier: SourceTier,
}

/// One normalized call record in the bounded sequence window
/// (FR-TRACE-06 sequence rules operate over this ring).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecord {
    pub tool: String,
    /// Epoch milliseconds of the call (host-supplied, u64).
    pub at_ms: u64,
    /// Turn ordinal for fanout accounting (increments at turn boundaries).
    pub turn: u64,
    pub args_digest: Digest,
}

/// Bounded ring of recent call records (sequence rules + replay).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequenceWindow {
    #[serde(default)]
    pub calls: VecDeque<CallRecord>,
}

/// Record behind an open challenge (single-use consumption state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRecord {
    pub challenge: Challenge,
    pub call_hash: Digest,
}

/// Open + consumed challenges (single-use per FR-CONF-09/10).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeTable {
    #[serde(default)]
    pub open: BTreeMap<String, ChallengeRecord>,
    #[serde(default)]
    pub consumed: BTreeSet<String>,
}

/// Complete kernel state for one session; hosts own persistence.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSnapshot {
    /// Monotonically increasing per session; `StateDelta.base_version`
    /// must equal this or the delta is rejected (no lost updates).
    #[serde(default)]
    pub version: u64,
    pub session: String,
    #[serde(default)]
    pub budget: BudgetState,
    #[serde(default)]
    pub taint: TaintWatermark,
    #[serde(default)]
    pub sequence: SequenceWindow,
    #[serde(default)]
    pub challenges: ChallengeTable,
    /// FR-TRACE-05 quarantine after a honeypot trip: all further calls
    /// stay denied until an explicit session reset.
    #[serde(default)]
    pub quarantined: bool,
}

/// Serializable diff sections of a [`StateSnapshot`]. A section present in
/// `changes` replaces that section whole (deterministic, replayable).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateChanges {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<BudgetState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<TaintWatermark>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<SequenceWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenges: Option<ChallengeTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined: Option<bool>,
}

/// Delta produced by one evaluation; hosts apply it under CAS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateDelta {
    /// Must equal the version of the snapshot the call was made against.
    pub base_version: u64,
    /// Always `base_version + 1`.
    pub next_version: u64,
    pub changes: StateChanges,
}

impl StateDelta {
    /// Apply this delta onto a snapshot (host-side helper mirroring the
    /// documented CAS contract; returns `None` on a version mismatch).
    pub fn apply_to(&self, snapshot: &StateSnapshot) -> Option<StateSnapshot> {
        if snapshot.version != self.base_version || self.next_version != self.base_version + 1 {
            return None;
        }
        let mut next = snapshot.clone();
        next.version = self.next_version;
        if let Some(v) = &self.changes.budget {
            next.budget = v.clone();
        }
        if let Some(v) = &self.changes.taint {
            next.taint = *v;
        }
        if let Some(v) = &self.changes.sequence {
            next.sequence = v.clone();
        }
        if let Some(v) = &self.changes.challenges {
            next.challenges = v.clone();
        }
        if let Some(v) = self.changes.quarantined {
            next.quarantined = v;
        }
        Some(next)
    }
}

/// Pure per-call context supplied by the host shell (A-02, NR-PORT-04):
/// time and randomness enter the kernel as plain data, never as injected
/// clock/RNG traits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalContext {
    /// Epoch milliseconds: rate budgets, challenge expiry, timestamps.
    pub now_ms: u64,
    /// Host RNG output, challenge issuance only.
    pub nonce: [u8; 16],
    /// HMAC key for confirmation tokens.
    pub session_key: SessionKey,
}

/// Policy + registry, precompiled once per policy load
/// (bottom lines re-checked by the validator at load time).
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledBundle {
    pub policy: Policy,
    pub registry: CapabilityRegistry,
}

/// A consumed token record kept for deterministic replay assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumedToken {
    pub token: ConfirmToken,
    /// Epoch milliseconds of consumption (u64).
    pub consumed_at_ms: u64,
}
