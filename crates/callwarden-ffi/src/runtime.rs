//! The `WardenRuntime` no-bypass facade (ARCHITECTURE.md §5): hosts never
//! call `evaluate` and the audit sink independently — the runtime
//! atomically chains `evaluate → apply (CAS) → build audit entry → append
//! to sink`, so no Allow verdict is ever delivered without its audit
//! entry having entered the hash chain (bottom line 1). Pure Rust API,
//! shared by the C ABI, future gateway and CLI shells.

use callwarden_audit::chain::{
    append_to_sink, build_audit_entry, verify_chain, AuditInput, ChainVerification,
    GENESIS_PREV_HASH,
};
use callwarden_schema::audit::{AuditEntry, AuditSink};
use callwarden_schema::decision::Decision;
use callwarden_schema::event::Event;
use callwarden_schema::state::{CompiledBundle, EvalContext, StateDelta, StateSnapshot};
use callwarden_schema::WardenError;

/// Bundle + sink + chain tail, wrapped so hosts cannot skip the audit
/// step. `prev_hash` is the chain tail this runtime appended last.
pub struct WardenRuntime {
    bundle: CompiledBundle,
    sink: Box<dyn AuditSink + Send>,
    prev_hash: String,
    engine_version: String,
}

impl WardenRuntime {
    /// Assemble a runtime over a validated bundle and an injected sink.
    pub fn new(
        bundle: CompiledBundle,
        sink: Box<dyn AuditSink + Send>,
        engine_version: impl Into<String>,
    ) -> Self {
        WardenRuntime {
            bundle,
            sink,
            prev_hash: GENESIS_PREV_HASH.to_string(),
            engine_version: engine_version.into(),
        }
    }

    /// Read-only bundle access (e.g. for renderers needing policy facts).
    pub fn bundle(&self) -> &CompiledBundle {
        &self.bundle
    }

    /// Evaluate one event AND audit it atomically:
    ///
    /// 1. `evaluate(state, bundle, ctx, event)` — the nine-stage pipeline;
    /// 2. apply the returned delta onto `state` under the CAS contract;
    /// 3. build the audit entry over the pre-application state fingerprint
    ///    (FR-AUDIT-09: the decision's depended-on state);
    /// 4. append it to the injected sink and advance the chain tail.
    ///
    /// Returns `(decision, delta, audit_entry)`; `state` is advanced in
    /// place only after the audit entry is built — a host that refuses to
    /// pass the entry to `append_to_sink` cannot obtain an Allow without
    /// the audit step having already run (bottom line 1).
    pub fn evaluate_and_audit(
        &mut self,
        state: &mut StateSnapshot,
        ctx: &EvalContext,
        event: &Event,
    ) -> Result<(Decision, StateDelta, AuditEntry), WardenError> {
        let outcome = callwarden_core::evaluate(state, &self.bundle, ctx, event)?;
        let decision = outcome.decision;
        let delta = outcome.delta;

        // Audit over the decision's pre-application state (the state the
        // decision actually depended on). The borrow of `state` is scoped
        // to entry construction only.
        let entry = self.build_entry(state, ctx, event, &decision)?;
        // Bottom line 1: hand to the sink before the caller sees Allow.
        append_to_sink(self.sink.as_ref(), &entry);
        self.prev_hash = entry.hash.clone();

        // CAS-apply the delta onto the caller's snapshot.
        let applied = delta
            .apply_to(state)
            .ok_or_else(|| WardenError::Internal(String::from("state CAS mismatch")))?;
        *state = applied;
        Ok((decision, delta, entry))
    }

    /// Append an audit entry for a terminal decision that was produced
    /// outside `evaluate` — e.g. a confirmation hold that ended in an
    /// explicit deny, timeout, cancel or gateway shutdown. The entry
    /// chains onto the same audit tail as evaluated decisions; no state
    /// delta is applied.
    pub fn record_terminal_decision(
        &mut self,
        state: &StateSnapshot,
        ctx: &EvalContext,
        event: &Event,
        decision: &Decision,
    ) -> Result<AuditEntry, WardenError> {
        let entry = self.build_entry(state, ctx, event, decision)?;
        append_to_sink(self.sink.as_ref(), &entry);
        self.prev_hash = entry.hash.clone();
        Ok(entry)
    }

    fn build_entry(
        &self,
        state: &StateSnapshot,
        ctx: &EvalContext,
        event: &Event,
        decision: &Decision,
    ) -> Result<AuditEntry, WardenError> {
        let args = event_args(event);
        let input = AuditInput {
            ts_ms: ctx.now_ms,
            engine_version: self.engine_version.as_str(),
            policies: &self.bundle.policies,
            event,
            decision,
            state,
            args: &args,
            prev_hash: self.prev_hash.as_str(),
        };
        build_audit_entry(&input)
    }

    /// Verify retained audit entries (delegates to `callwarden-audit`).
    pub fn verify_audit_entries(&self, entries: &[AuditEntry]) -> ChainVerification {
        verify_chain(entries)
    }

    /// Current chain tail (for hosts that persist entries and resume).
    pub fn chain_tail(&self) -> &str {
        &self.prev_hash
    }

    /// Override the chain tail (host restores a persisted chain).
    pub fn set_chain_tail(&mut self, tail: impl Into<String>) {
        self.prev_hash = tail.into();
    }
}

/// Best-effort argument extraction for the params block (tool_call args
/// when present; empty object otherwise — content never leaves as raw
/// text beyond what `summarize_params` redacts).
fn event_args(event: &Event) -> serde_json::Value {
    match event {
        Event::ToolCall { args, .. } => args.clone(),
        _ => serde_json::Value::Object(serde_json::Map::new()),
    }
}
