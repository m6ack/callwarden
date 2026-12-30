//! Audit record types and the injected persistence seam
//! (SCHEMA-v1 §5, ARCHITECTURE.md §5). The chain itself lives in
//! `nanowarden-audit`; this module defines the shared entry format, the
//! segment header with the rolling truncation anchor (FR-AUDIT-11) and
//! the pure `AuditSink` / `AuditReader` traits — persistence stays the
//! one injected seam; an in-memory sink is provided for tests and hosts.

use serde::{Deserialize, Serialize};

use crate::decision::Verdict;
use crate::reason::ReasonCode;

/// Parameter recording tier (FR-AUDIT-10): summary by default, full only
/// on explicit opt-in, envelope when session-key encrypted. Secret-class
/// fields never appear in plaintext in any mode (bottom line 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditMode {
    Summary,
    Full,
    Envelope,
}

impl AuditMode {
    /// Stable lowercase string form (exam assertions and CLI output).
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditMode::Summary => "summary",
            AuditMode::Full => "full",
            AuditMode::Envelope => "envelope",
        }
    }
}

/// The `params` block: structure and digests by default — never raw
/// parameter values in `summary` mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditParams {
    pub mode: AuditMode,
    /// Parameter key names recorded (structure only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
    /// Digest over the summary representation (64 lowercase hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_digest: Option<String>,
}

/// One audit chain record (`audit-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// Format version; `1` for this family.
    pub v: u32,
    /// Epoch milliseconds supplied by the host shell (u64).
    pub ts_ms: u64,
    pub engine_version: String,
    /// Policy document hash (64 lowercase hex).
    pub policy_hash: String,
    /// e.g. `reason-codes@1, policy@default-local#3`.
    pub rule_version: String,
    /// Digest over the normalized event (64 lowercase hex).
    pub event_digest: String,
    pub decision: Verdict,
    /// Mandatory for deny / need_confirm decisions (bottom line 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ReasonCode>,
    /// Minimal state fingerprint the decision depended on (FR-AUDIT-09).
    pub state_fingerprint: String,
    pub params: AuditParams,
    /// Flag tier carried from the decision (FR-CONF-07).
    #[serde(default)]
    pub flags: Vec<String>,
    /// Previous entry hash (64 lowercase hex; genesis = 64 zeros).
    pub prev_hash: String,
    /// This entry's chain hash (64 lowercase hex).
    pub hash: String,
}

/// Segment header carrying the rolling truncation anchor: the evicted
/// segment's tail hash keeps the chain verifiable across rolling eviction
/// (FR-AUDIT-11). Rolling eviction never closes the audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSegmentHeader {
    pub segment_id: String,
    pub truncation_anchor: String,
}

/// Injection seam for persistence (ARCHITECTURE.md §2): hosts implement
/// this; the schema layer itself performs no I/O. The no-bypass facade
/// guarantees an Allow is never delivered unaudited (bottom line 1).
pub trait AuditSink {
    fn append(&self, entry: &AuditEntry);
}

/// Read side of the injected seam (tiered replay, FR-AUDIT-12).
pub trait AuditReader {
    /// Read up to `max` most recent entries in chain order.
    fn tail(&self, max: usize) -> Vec<AuditEntry>;
    /// Fetch the truncation anchor of a segment by id, if retained.
    fn truncation_anchor(&self, segment_id: &str) -> Option<String>;
}

/// In-memory, zero-I/O sink + reader. Single-threaded by design; host
/// shells wrap their own synchronized storage.
#[derive(Debug, Default)]
pub struct InMemoryAuditStore {
    entries: std::cell::RefCell<Vec<AuditEntry>>,
    anchors: std::cell::RefCell<std::collections::BTreeMap<String, String>>,
}

impl InMemoryAuditStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of retained entries.
    pub fn len(&self) -> usize {
        self.entries.borrow().len()
    }

    /// True when nothing has been appended.
    pub fn is_empty(&self) -> bool {
        self.entries.borrow().is_empty()
    }

    /// Register a truncation anchor (called by the audit chain on
    /// rolling eviction).
    pub fn set_anchor(&self, segment_id: &str, anchor: &str) {
        self.anchors
            .borrow_mut()
            .insert(segment_id.to_string(), anchor.to_string());
    }
}

impl AuditSink for InMemoryAuditStore {
    fn append(&self, entry: &AuditEntry) {
        self.entries.borrow_mut().push(entry.clone());
    }
}

impl AuditReader for InMemoryAuditStore {
    fn tail(&self, max: usize) -> Vec<AuditEntry> {
        let entries = self.entries.borrow();
        let start = entries.len().saturating_sub(max);
        entries[start..].to_vec()
    }

    fn truncation_anchor(&self, segment_id: &str) -> Option<String> {
        self.anchors.borrow().get(segment_id).cloned()
    }
}
