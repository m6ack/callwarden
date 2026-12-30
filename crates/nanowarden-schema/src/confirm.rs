//! Confirmation contract objects (SCHEMA-v1 §4, DESIGN-CONFIRM-MCP §1).
//!
//! The token MAC formula is normative and byte-level pinned by
//! `specs/conformance/README.md`; it domain-separates and covers
//! `challenge_id`, `normalized_call_hash`, `principal` and expiry.
//! Tokens are single-use, principal-bound and expiry-checked (FR-CONF-09).

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// 16-byte truncated HMAC-SHA256, serialized as 32 lowercase hex chars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac(pub [u8; 16]);

impl Mac {
    pub fn from_hex(s: &str) -> Option<Self> {
        let bytes = crate::event::decode_hex(s).ok()?;
        let arr: [u8; 16] = bytes.try_into().ok()?;
        Some(Mac(arr))
    }

    pub fn to_hex(&self) -> String {
        crate::event::encode_hex(&self.0)
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Mac::from_hex(&s).ok_or_else(|| serde::de::Error::custom("expected 32-char hex MAC"))
    }
}

/// Issued by the kernel on a `need_confirm` verdict; recorded in the
/// session's challenge table via the `StateDelta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    /// Opaque uppercase alphanumeric identifier (ULID-shaped).
    pub challenge_id: String,
    pub tool: String,
    /// 64 lowercase hex chars; binds the token to exactly this call
    /// (anti consent-swap, cf. CVE-2026-18733).
    pub normalized_call_hash: String,
    /// Server-bound principal (FR-CONF-09); never taken from form fields.
    pub principal: String,
    /// Epoch milliseconds from `EvalContext.now_ms` (u64).
    pub issued_at_ms: u64,
    /// Epoch milliseconds (u64); expiry checked against `now_ms`.
    pub expires_at_ms: u64,
}

/// Opaque-to-consumers token minted by the confirmer over the confirmed
/// fields; consumed exactly once via the challenge table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmToken {
    pub challenge_id: String,
    pub mac: Mac,
}
