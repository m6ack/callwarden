//! Probe-facing input contract (`Event`, ARCHITECTURE.md §3.1) plus the
//! small fact types carried on events. One variant per probe mount point
//! (FR-PROBE-02). Raw content never enters the core — only digests and
//! pre-computed scan findings.

use serde::{Deserialize, Serialize};

use crate::confirm::ConfirmToken;
use crate::policy::DataLevel;

/// 32-byte digest, serialized as 64 lowercase hex characters. Only digests
/// — never raw content — cross the kernel boundary (FR-AUDIT-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    pub fn from_hex(s: &str) -> Option<Self> {
        let bytes = decode_hex(s).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Digest(arr))
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Digest::from_hex(&s).ok_or_else(|| serde::de::Error::custom("expected 64-char hex digest"))
    }
}

/// Lowercase hex encoding helper shared by digest-like fields.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strict lowercase-hex decoding helper (even length, hex digits only).
pub(crate) fn decode_hex(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = match hex_val(pair[0]) {
            Ok(v) => v,
            Err(_) => return Err(()),
        };
        let lo = match hex_val(pair[1]) {
            Ok(v) => v,
            Err(_) => return Err(()),
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, ()> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(()),
    }
}

/// Source tier of the data feeding an event (FR-TAINT-06). Serialized in
/// the short forms pinned by the conformance vectors. Default is the
/// clean tier (a fresh session starts trusted).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceTier {
    #[default]
    Trusted,
    #[serde(rename = "semi")]
    SemiTrusted,
    Untrusted,
}

/// Channel through which content arrived or leaves (FR-CONF-11 causality).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Channel {
    LocalUser,
    PeerMessage,
    Web,
    File,
    ToolReturn,
    Scheduler,
}

impl Channel {
    /// Stable serialized form (same string the JSON contract uses).
    pub fn as_str(&self) -> &'static str {
        match self {
            Channel::LocalUser => "LocalUser",
            Channel::PeerMessage => "PeerMessage",
            Channel::Web => "Web",
            Channel::File => "File",
            Channel::ToolReturn => "ToolReturn",
            Channel::Scheduler => "Scheduler",
        }
    }
}

/// Host-resolved filesystem fact (FR-GATE-13): the host performs `realpath`
/// and passes immutable facts; the kernel never touches the filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedPath {
    /// Path as requested by the caller (post kernel normalization).
    pub path: String,
    /// Absolute resolved path supplied by the host shell.
    pub resolved: String,
}

/// A scan-layer finding attached to an event (bottom line 5: findings may
/// only tighten decisions, never allow).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanFinding {
    /// Scan rule identifier that fired.
    pub rule: String,
    /// Governed reason code when the finding maps to one (e.g. `GW-017`
    /// injection signal); absent for raw scan evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<crate::reason::ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Host-injected, time-bounded context state (v1.2 optional field).
/// The kernel never reads a clock: freshness is judged against
/// `EvalContext.now_ms` (`captured_at_ms + ttl_ms < now_ms` = stale).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextState {
    /// Host-attested attributes (e.g. `screen_locked: true`).
    #[serde(default)]
    pub attributes: std::collections::BTreeMap<String, serde_json::Value>,
    pub captured_at_ms: u64,
    pub ttl_ms: u64,
}

/// External risk signal produced by a host-side inspector (v1.2 optional
/// field). Signals may only tighten decisions and lift taint (bottom line 5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSignal {
    /// Signal origin label (e.g. `local-inspector`).
    pub source: String,
    /// Risk score in `0.0..=1.0`; non-finite/out-of-range values are
    /// treated conservatively by the kernel (effective score `1.0`).
    pub risk_score: f64,
    /// Human/machine label supplied by the inspector.
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
}

/// An extractable (URL / path / canary) found inside a result or message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extractable {
    pub kind: ExtractableKind,
    pub value: String,
}

/// Kind of an extractable spotted by the scan layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtractableKind {
    Url,
    Path,
    Canary,
}

/// The single evaluation entry point's input: one variant per probe mount
/// point (ARCHITECTURE.md §3.1). Tagged by `"type"` in snake_case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    ToolCall {
        session: String,
        principal: String,
        tool: String,
        /// Strictly parsed and normalized call arguments.
        args: serde_json::Value,
        #[serde(default = "default_source")]
        source: SourceTier,
        #[serde(default = "default_channel")]
        channel: Channel,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_token: Option<ConfirmToken>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        resolved_paths: Vec<ResolvedPath>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scan_findings: Vec<ScanFinding>,
        /// Optional host-injected context state (v1.2, additive).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context_state: Option<ContextState>,
        /// Optional external inspector signals (v1.2, additive).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        external_signals: Vec<ExternalSignal>,
    },
    ToolResult {
        session: String,
        #[serde(default = "default_source")]
        source: SourceTier,
        #[serde(default = "default_channel")]
        channel: Channel,
        tool: String,
        #[serde(default = "default_true")]
        ok: bool,
        data_class: DataLevel,
        content_digest: Digest,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        extractables: Vec<Extractable>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scan_findings: Vec<ScanFinding>,
    },
    ContextInjected {
        session: String,
        #[serde(default = "default_source")]
        source: SourceTier,
        #[serde(default = "default_channel")]
        channel: Channel,
        content_digest: Digest,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        extractables: Vec<Extractable>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scan_findings: Vec<ScanFinding>,
    },
    InboundMessage {
        session: String,
        #[serde(default = "default_source")]
        source: SourceTier,
        #[serde(default = "default_channel")]
        channel: Channel,
        content_digest: Digest,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scan_findings: Vec<ScanFinding>,
        /// Optional external inspector signals (v1.2, additive).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        external_signals: Vec<ExternalSignal>,
    },
    ModelRequest {
        session: String,
        prompt_digest: Digest,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tools_offered: Vec<String>,
    },
    OutputChecked {
        session: String,
        content_digest: Digest,
        /// Post-scan verdict findings; the payload itself never enters.
        #[serde(default)]
        findings: Vec<ScanFinding>,
        final_chunk: bool,
    },
    AssetChange {
        session: String,
        principal: String,
        asset_kind: AssetKind,
        content_digest: Digest,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scan_findings: Vec<ScanFinding>,
    },
    ScheduleTrigger {
        session: String,
        job_id: String,
        /// Time the job was authorized (TOCTOU re-check, FR-TRACE-03).
        authorized_at_ms: u64,
    },
    ResetTaint {
        session: String,
        principal: String,
        /// Explicit reset is a confirmed operation (FR-TAINT-06). `None`
        /// is the request phase: the kernel replies `need_confirm` and
        /// issues a challenge for the reset op; `Some(token)` is the
        /// confirmed phase that clears the watermark.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_token: Option<ConfirmToken>,
    },
    SessionBegin {
        session: String,
        principal: String,
    },
    SessionEnd {
        session: String,
    },
}

/// Long-lived asset kinds monitored for integrity (FR-TRACE-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetKind {
    Skill,
    Memory,
    Config,
}

fn default_source() -> SourceTier {
    SourceTier::Trusted
}

fn default_channel() -> Channel {
    Channel::LocalUser
}

fn default_true() -> bool {
    true
}
