//! Confirmation hold table (DESIGN-CONFIRM-MCP §2–§4): bounded hold slots,
//! per-session serialization, progress keepalive, client-cancel tracking
//! and the atomic re-check that prevents ghost execution.

use nanowarden_ffi::render::{
    render_causal_warning, render_human_summary, sanitize_for_human, Language,
};
use nanowarden_schema::decision::Decision;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the confirmer UI/CLI decided for one hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmOutcome {
    Approve,
    Deny,
}

/// One pending confirmation hold.
pub struct HoldHandle {
    /// The pre-token decision (contains challenge + summary facts).
    pub decision: Decision,
    /// Challenge id (same string as decision.challenge.challenge_id).
    pub challenge_id: String,
    /// Call hash bound into the token.
    pub call_hash_hex: String,
    /// Client JSON-RPC request id this hold belongs to.
    pub request_id: Value,
    /// Epoch milliseconds when the challenge expires (from the kernel
    /// challenge notice; drives the real countdown on the card).
    pub expires_at_ms: u64,
    /// Set when the client cancelled or disconnected — checked atomically
    /// after the human approves, before any downstream byte is written.
    pub cancelled: AtomicBool,
    /// Set once a decision was delivered (or the hold timed out), so a
    /// late `POST /confirm` can never resolve the slot a second time.
    pub claimed: AtomicBool,
    /// One-shot channel the confirmer delivers the outcome through.
    pub outcome_tx: Sender<ConfirmOutcome>,
}

impl HoldHandle {
    /// Deliver the human's decision to the waiting evaluation thread.
    /// Returns false when the slot was already cancelled or resolved
    /// (never double-use, never after cancel).
    pub fn resolve(&self, outcome: ConfirmOutcome) -> bool {
        if self.cancelled.load(Ordering::SeqCst) {
            return false;
        }
        if self.claimed.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.outcome_tx.send(outcome).is_ok()
    }
}

/// Shared hold registry: bounded slots + FIFO order.
#[derive(Default)]
pub struct HoldTable {
    inner: Mutex<TableState>,
}

#[derive(Default)]
struct TableState {
    holds: HashMap<String, Arc<HoldHandle>>,
    order: Vec<String>,
}

impl HoldTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TableState> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Register a hold. `None` when all slots are taken — the caller
    /// responds GW-009 immediately (never silent queueing).
    pub fn insert(&self, handle: HoldHandle, max_holds: usize) -> Option<Arc<HoldHandle>> {
        let mut state = self.lock();
        if state.holds.len() >= max_holds {
            return None;
        }
        let arc = Arc::new(handle);
        let challenge_id = arc.challenge_id.clone();
        state.holds.insert(challenge_id.clone(), Arc::clone(&arc));
        state.order.push(challenge_id);
        Some(arc)
    }

    /// Look up a hold by challenge id.
    pub fn get(&self, challenge_id: &str) -> Option<Arc<HoldHandle>> {
        self.lock().holds.get(challenge_id).cloned()
    }

    /// Mark all holds bound to `request_id` cancelled (client disconnect /
    /// notifications/cancelled) and wake their waiting threads promptly.
    pub fn cancel(&self, request_id: &Value) {
        let state = self.lock();
        for handle in state.holds.values() {
            if &handle.request_id == request_id {
                handle.cancelled.store(true, Ordering::SeqCst);
                // Wake the wait loop; hold_wait checks the cancelled flag
                // before interpreting the outcome.
                let _ = handle.outcome_tx.send(ConfirmOutcome::Deny);
            }
        }
    }

    /// Mark every pending hold cancelled and wake all waiting threads
    /// (gateway shutdown / stdin EOF).
    pub fn cancel_all_and_wake(&self) {
        let state = self.lock();
        for handle in state.holds.values() {
            handle.cancelled.store(true, Ordering::SeqCst);
            let _ = handle.outcome_tx.send(ConfirmOutcome::Deny);
        }
    }

    /// True while any hold is still registered.
    pub fn is_empty(&self) -> bool {
        self.lock().holds.is_empty()
    }

    /// True while at least one non-cancelled hold is active (per-session
    /// serialization gate).
    pub fn has_active(&self) -> bool {
        self.lock()
            .holds
            .values()
            .any(|h| !h.cancelled.load(Ordering::SeqCst))
    }

    /// Remove a resolved hold.
    pub fn remove(&self, challenge_id: &str) {
        let mut state = self.lock();
        state.holds.remove(challenge_id);
        state.order.retain(|id| id != challenge_id);
    }

    /// Sanitized snapshot of pending holds for the confirmer UI: rendered
    /// human text only (FR-CONF-08/11), never raw decision JSON.
    pub fn pending_snapshot(&self, lang: Language, now_ms: u64) -> Vec<Value> {
        let registry = crate::mcp::render_registry();
        let state = self.lock();
        state
            .order
            .iter()
            .filter_map(|id| state.holds.get(id))
            .filter(|h| !h.cancelled.load(Ordering::SeqCst))
            .map(|h| {
                let summary = render_human_summary(&h.decision, &registry, lang)
                    .map(|s| sanitize_for_human(&s))
                    .unwrap_or_default();
                let causal_warning =
                    render_causal_warning(&h.decision, lang).map(|s| sanitize_for_human(&s));
                let canonical_target = h
                    .decision
                    .summary_facts
                    .canonical_target
                    .as_ref()
                    .map(|s| sanitize_for_human(s));
                let risk_level = h
                    .decision
                    .summary_facts
                    .risk_level
                    .and_then(|r| serde_json::to_value(r).ok());
                let reason_code = h.decision.reason.as_ref().map(|r| r.code.as_str());
                let remaining_s = h.expires_at_ms.saturating_sub(now_ms) / 1000;
                serde_json::json!({
                    "challenge_id": h.challenge_id,
                    "tool": sanitize_for_human(&h.decision.summary_facts.tool),
                    "risk_level": risk_level,
                    "summary": summary,
                    "causal_warning": causal_warning,
                    "canonical_target": canonical_target,
                    "reason_code": reason_code,
                    "remaining_s": remaining_s,
                })
            })
            .collect()
    }
}

/// Keepalive cadence while a hold is pending (only sent when the client
/// supplied a progressToken — DESIGN-CONFIRM-MCP §2).
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
