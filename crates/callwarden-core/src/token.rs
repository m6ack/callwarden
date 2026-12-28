//! Confirmation-token HMAC and deterministic challenge identifiers
//! (SCHEMA-v1 §4, DESIGN-CONFIRM-MCP §1, byte-level contract pinned by
//! `specs/conformance/README.md`).

use hmac::{Hmac, Mac};
use sha2::Sha256;

use callwarden_schema::confirm::Mac as TokenMac;
use callwarden_schema::confirm::{Challenge, ConfirmToken};
use callwarden_schema::event::Digest;
use callwarden_schema::state::{ChallengeRecord, SessionKey};
use callwarden_schema::WardenError;

type HmacSha256 = Hmac<Sha256>;

const TOKEN_DOMAIN: &[u8] = b"callwarden-confirm-v1";
/// Crockford Base32 alphabet (no I/L/O/U) for ULID-shaped identifiers.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Deterministic 26-char ULID-shaped identifier from the host nonce and
/// the kernel step counter. Same `(nonce, step)` → same id (NR-REL-01);
/// different ids across challenges (nonce is host-random per issuance).
pub fn challenge_id_from_nonce(nonce: &[u8; 16], step: u64) -> String {
    let digest = sha256(&[nonce.as_slice(), &step.to_be_bytes()]);
    // 128 bits → 26 × 5-bit Crockford digits (ULID layout: 10-13-3-5).
    let mut bits: u128 = 0;
    for b in &digest[..16] {
        bits = (bits << 8) | u128::from(*b);
    }
    let mut out = String::with_capacity(26);
    for i in (0..26).rev() {
        let digit = ((bits >> (i * 5)) & 0x1f) as usize;
        out.push(CROCKFORD[digit] as char);
    }
    out
}

/// Mint a `ConfirmToken` over the confirmed fields. Byte encoding is
/// normative (README of the conformance suite):
///
/// ```text
/// mac = HMAC-SHA256(session_key,
///         b"callwarden-confirm-v1"
///         ‖ u32be(len) ‖ utf8(challenge_id)
///         ‖ normalized_call_hash_32bytes
///         ‖ u32be(len) ‖ utf8(principal)
///         ‖ u64be(expires_at_ms)
///       )[0..16]
/// ```
pub fn mint_confirm_token(
    session_key: &SessionKey,
    challenge_id: &str,
    normalized_call_hash: &[u8; 32],
    principal: &str,
    expires_at_ms: u64,
) -> Result<ConfirmToken, WardenError> {
    let mut mac_ctx = new_hmac(session_key)?;
    mac_ctx.update(TOKEN_DOMAIN);
    update_len_prefixed(&mut mac_ctx, challenge_id.as_bytes());
    mac_ctx.update(normalized_call_hash);
    update_len_prefixed(&mut mac_ctx, principal.as_bytes());
    mac_ctx.update(&expires_at_ms.to_be_bytes());
    let bytes = mac_ctx.finalize().into_bytes();
    let mut truncated = [0u8; 16];
    truncated.copy_from_slice(&bytes[..16]);
    Ok(ConfirmToken {
        challenge_id: challenge_id.to_string(),
        mac: TokenMac(truncated),
    })
}

/// Constant-time verification of a presented token against the recorded
/// challenge and the current call facts (FR-CONF-09). Returns `false` on
/// every mismatch — consumed elsewhere, expired, foreign principal,
/// consent-swapped call or bad MAC — which the pipeline maps to
/// `Deny(GW-012)`.
pub fn verify_confirm_token(
    token: &ConfirmToken,
    challenge: &ChallengeRecord,
    principal: &str,
    call_hash: &Digest,
    now_ms: u64,
    session_key: &SessionKey,
) -> bool {
    if token.challenge_id != challenge.challenge.challenge_id {
        return false;
    }
    // Expiry is inclusive of the exact expiry millisecond.
    if now_ms > challenge.challenge.expires_at_ms {
        return false;
    }
    if principal != challenge.challenge.principal {
        return false;
    }
    if call_hash.0 != challenge.call_hash.0 {
        return false;
    }
    // Recompute the expected MAC over the challenge facts and verify the
    // 16-byte truncated tag with the `hmac` crate's constant-time
    // `verify_truncated_left` (ARCHITECTURE §4, ADR-0001 — never a
    // hand-rolled comparison, which optimizers can break).
    let mut mac_ctx = match new_hmac(session_key) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac_ctx.update(TOKEN_DOMAIN);
    update_len_prefixed(&mut mac_ctx, challenge.challenge.challenge_id.as_bytes());
    mac_ctx.update(&challenge.call_hash.0);
    update_len_prefixed(&mut mac_ctx, challenge.challenge.principal.as_bytes());
    mac_ctx.update(&challenge.challenge.expires_at_ms.to_be_bytes());
    mac_ctx.verify_truncated_left(&token.mac.0).is_ok()
}

/// Convenience wrapper used by the pipeline: mint over a full [`Challenge`]
/// and a [`Digest`] call hash.
pub fn mint_for_challenge(
    session_key: &SessionKey,
    challenge: &Challenge,
    call_hash: &Digest,
) -> Result<ConfirmToken, WardenError> {
    mint_confirm_token(
        session_key,
        &challenge.challenge_id,
        &call_hash.0,
        &challenge.principal,
        challenge.expires_at_ms,
    )
}

fn new_hmac(session_key: &SessionKey) -> Result<HmacSha256, WardenError> {
    HmacSha256::new_from_slice(&session_key.0)
        .map_err(|_| WardenError::Internal(String::from("HMAC rejected key length")))
}

fn update_len_prefixed(mac_ctx: &mut HmacSha256, bytes: &[u8]) {
    mac_ctx.update(&(bytes.len() as u32).to_be_bytes());
    mac_ctx.update(bytes);
}

fn sha256(data: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hasher = Sha256::new();
    for chunk in data {
        hasher.update(chunk);
    }
    hasher.finalize().into()
}
