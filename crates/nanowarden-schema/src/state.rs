//! Kernel state model (ARCHITECTURE.md §3.4): `StateSnapshot` /
//! `StateDelta` / `EvalContext` / `CompiledBundle`.
//!
//! The core holds no global mutable state: hosts apply the delta under
//! serialization + compare-and-swap and pass the reconstructed snapshot on
//! the next call. All values are plain serializable data — no I/O, no
//! clock, no randomness.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use crate::capability::CapabilityRegistry;
use crate::confirm::{Challenge, ConfirmToken};
use crate::decision::Decision;
use crate::event::{Channel, Digest, SourceTier};
use crate::policy::{Policy, RiskLevel};

/// Host-supplied HMAC key material for confirmation tokens (pure data;
/// the kernel performs no key management). `Debug` is manually implemented
/// so the raw key bytes can never reach a debug log (bottom line 6:
/// secret-class fields never appear in plaintext in logs).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKey(pub Vec<u8>);

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey([REDACTED])")
    }
}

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
    /// Distinct tools called in the current turn (fanout accounting).
    #[serde(default)]
    pub tools_this_turn: BTreeSet<String>,
    /// Per-tool call timestamps (epoch ms) for the 60 s sliding rate
    /// window (`per_tool_rate_per_min`, FR-GATE-05). Ascending, pruned.
    #[serde(default)]
    pub per_tool_timestamps: BTreeMap<String, Vec<u64>>,
    /// True once a result returned L2+ user-sensitive data
    /// (drives the read-then-exfiltrate sequence rule, FR-TRACE-06).
    #[serde(default)]
    pub saw_sensitive_read: bool,
    /// Risk level of the previous evaluated call (drives the risk
    /// escalation sequence rule, FR-TRACE-06).
    #[serde(default)]
    pub last_risk_level: Option<RiskLevel>,
    /// Current turn ordinal; a trusted inbound message starts a new turn
    /// (resetting fanout counters but never the taint watermark).
    #[serde(default)]
    pub turn: u64,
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
    /// Channel of the most recent taint-raising input (FR-CONF-11
    /// causal context `recent_channel`).
    #[serde(default)]
    pub recent_channel: Option<Channel>,
    /// Kernel step number at which the watermark was raised
    /// (`steps_ago = current_step - taint_step`, FR-CONF-11).
    #[serde(default)]
    pub taint_step: Option<u64>,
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
    /// must equal this or the delta is rejected (no lost updates). It
    /// doubles as the kernel step counter and feeds the `steps_ago`
    /// field of the FR-CONF-11 causal context (`taint_step` stores the
    /// version at which the watermark was raised).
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
    /// documented CAS contract; returns `None` on a version mismatch or
    /// version overflow).
    pub fn apply_to(&self, snapshot: &StateSnapshot) -> Option<StateSnapshot> {
        let expected_next = self.base_version.checked_add(1)?;
        if snapshot.version != self.base_version || self.next_version != expected_next {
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalContext {
    /// Epoch milliseconds: rate budgets, challenge expiry, timestamps.
    pub now_ms: u64,
    /// Host RNG output, challenge issuance only. Hex-encoded in JSON
    /// (`nonce_hex`) so strict JSON keeps it printable.
    #[serde(default, with = "hex16", rename = "nonce_hex")]
    pub nonce: [u8; 16],
    /// HMAC key for confirmation tokens. Hex-encoded in JSON
    /// (`session_key_hex`).
    #[serde(with = "session_key_hex", rename = "session_key_hex")]
    pub session_key: SessionKey,
}

fn nanowarden_schema_hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn nanowarden_schema_hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

mod hex16 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::nanowarden_schema_hex_encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let s = String::deserialize(d)?;
        let bytes = super::nanowarden_schema_hex_decode(&s)
            .ok_or_else(|| serde::de::Error::custom("expected 32-char hex nonce"))?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("nonce must be exactly 16 bytes"))
    }
}

mod session_key_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &super::SessionKey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::nanowarden_schema_hex_encode(&v.0))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<super::SessionKey, D::Error> {
        super::nanowarden_schema_hex_decode(&String::deserialize(d)?)
            .map(super::SessionKey)
            .ok_or_else(|| serde::de::Error::custom("expected hex-encoded session key"))
    }
}

/// Policy + registry, precompiled once per policy load
/// (bottom lines re-checked by the validator at load time). Layered
/// documents are kept in console → fleet → device → agent order
/// (FR-POL-01); the merge grid itself is precedence-based and therefore
/// order-independent, but hosts keep the documented order for audit
/// clarity.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledBundle {
    pub policies: Vec<Policy>,
    pub registry: CapabilityRegistry,
}

impl CompiledBundle {
    /// Single-policy convenience constructor (local single-layer setups).
    pub fn single(policy: Policy, registry: CapabilityRegistry) -> Self {
        CompiledBundle {
            policies: vec![policy],
            registry,
        }
    }

    /// Layered constructor (console → fleet → device → agent).
    pub fn layered(policies: Vec<Policy>, registry: CapabilityRegistry) -> Self {
        CompiledBundle { policies, registry }
    }
}

/// Output of one evaluation (ARCHITECTURE.md §3): the decision plus the
/// serializable state delta the host must apply under CAS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalOutcome {
    pub decision: Decision,
    pub delta: StateDelta,
}

/// A consumed token record kept for deterministic replay assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumedToken {
    pub token: ConfirmToken,
    /// Epoch milliseconds of consumption (u64).
    pub consumed_at_ms: u64,
}
