//! The nine-stage tighten-only evaluation pipeline (ARCHITECTURE.md §3.3)
//! and the deterministic state machine for all eleven event kinds.
//!
//! Stage order per tool call (each stage can only tighten, bottom line 5):
//! `1` normalize + call hash → `2` session quarantine → `3` registry →
//! `4` parameters → `5` dangerous commands / allowlist → `6` honeypot →
//! `7` taint watermark → `8` sequence rules + budgets → `9` policy merge
//! grid + confirmation loop + causal facts. Every tool call — denied or
//! not — counts toward the budget/sequence state so rejected attempts
//! cannot be replayed to dodge the loop rule.

use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

use callwarden_schema::capability::{Capability, RegistryLookup};
use callwarden_schema::confirm::{Challenge, ConfirmToken};
use callwarden_schema::decision::{
    CausalContext, ChallengeNotice, Decision, ReasonDetail, ReasonParam, SummaryFacts, Verdict,
};
use callwarden_schema::event::{Channel, Digest, Event, ResolvedPath, ScanFinding, SourceTier};
use callwarden_schema::policy::{DataLevel, Policy, RiskLevel, RuleDecision};
use callwarden_schema::reason::ReasonCode;
use callwarden_schema::state::{
    CallRecord, ChallengeRecord, CompiledBundle, EvalContext, EvalOutcome, StateChanges,
    StateDelta, StateSnapshot,
};
use callwarden_schema::{normalize_value_strict, to_canonical_json, WardenError};

use crate::guard;
use crate::merge::{merge_layers, CallView, FinalVerdict};
use crate::token::{challenge_id_from_nonce, verify_confirm_token};

/// Sequence ring capacity (bounded work, NR-PERF-04).
const RING_CAP: usize = 64;
/// Default confirmation timeout (DESIGN-CONFIRM-MCP §7).
const DEFAULT_CONFIRM_TIMEOUT_S: u64 = 60;

/// Single entry point of the kernel (NR-PORT-04). Deterministic: the same
/// `(state, bundle, ctx, event)` tuple always yields the same outcome.
pub fn evaluate(
    state: &StateSnapshot,
    bundle: &CompiledBundle,
    ctx: &EvalContext,
    event: &Event,
) -> Result<EvalOutcome, WardenError> {
    let base_version = state.version;
    let next_version = base_version
        .checked_add(1)
        .ok_or_else(|| WardenError::Internal(String::from("state version overflow")))?;

    let mut work = Work {
        next: state.clone(),
        changes: StateChanges::default(),
        ctx,
        bundle,
        next_version,
        observed_risk: None,
    };

    let decision = match event {
        Event::ToolCall {
            session: _,
            principal,
            tool,
            args,
            source,
            channel,
            confirm_token,
            resolved_paths,
            scan_findings,
        } => eval_tool_call(
            &mut work,
            principal,
            tool,
            args,
            *source,
            *channel,
            confirm_token.as_ref(),
            resolved_paths,
            scan_findings,
        ),
        Event::ResetTaint {
            session,
            principal,
            confirm_token,
        } => eval_reset_taint(&mut work, session, principal, confirm_token.as_ref()),
        Event::InboundMessage {
            source,
            channel,
            scan_findings,
            ..
        } => {
            state_event_inbound(&mut work, *source, *channel, scan_findings);
            neutral_decision("inbound_message")
        }
        Event::ContextInjected {
            source,
            channel,
            scan_findings,
            ..
        } => {
            state_event_lift(&mut work, *source, *channel, scan_findings);
            neutral_decision("context_injected")
        }
        Event::ToolResult {
            ok,
            data_class,
            scan_findings,
            ..
        } => {
            if *ok && matches!(data_class, DataLevel::Personal | DataLevel::Credentials) {
                work.next.budget.saw_sensitive_read = true;
                work.touch_budget();
            }
            if !scan_findings.is_empty() {
                lift_taint(&mut work, SourceTier::Untrusted, Channel::ToolReturn);
            }
            neutral_decision("tool_result")
        }
        Event::ModelRequest { .. } => neutral_decision("model_request"),
        Event::OutputChecked { findings, .. } => {
            if !findings.is_empty() {
                lift_taint(&mut work, SourceTier::Untrusted, Channel::ToolReturn);
            }
            neutral_decision("output_checked")
        }
        Event::AssetChange { scan_findings, .. } => {
            if !scan_findings.is_empty() {
                lift_taint(&mut work, SourceTier::Untrusted, Channel::File);
            }
            neutral_decision("asset_change")
        }
        Event::ScheduleTrigger { .. } => neutral_decision("schedule_trigger"),
        Event::SessionBegin { .. } => neutral_decision("session_begin"),
        Event::SessionEnd { .. } => neutral_decision("session_end"),
    };

    Ok(EvalOutcome {
        decision,
        delta: StateDelta {
            base_version,
            next_version,
            changes: work.changes,
        },
    })
}

/// Mutable evaluation session: the cloned next state plus the change
/// record feeding the `StateDelta`.
struct Work<'a> {
    next: StateSnapshot,
    changes: StateChanges,
    ctx: &'a EvalContext,
    bundle: &'a CompiledBundle,
    next_version: u64,
    /// Risk level of the registry-activated capability seen during this
    /// evaluation (drives the escalation rule's `last_risk_level`).
    observed_risk: Option<RiskLevel>,
}

impl Work<'_> {
    fn touch_budget(&mut self) {
        self.changes.budget = Some(self.next.budget.clone());
    }

    fn touch_taint(&mut self) {
        self.changes.taint = Some(self.next.taint);
    }

    fn touch_sequence(&mut self) {
        self.changes.sequence = Some(self.next.sequence.clone());
    }

    fn touch_challenges(&mut self) {
        self.changes.challenges = Some(self.next.challenges.clone());
    }

    fn touch_quarantined(&mut self) {
        self.changes.quarantined = Some(self.next.quarantined);
    }
}

// ---------------------------------------------------------------------------
// Tool-call pipeline
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn eval_tool_call(
    work: &mut Work<'_>,
    principal: &str,
    tool: &str,
    args: &serde_json::Value,
    source: SourceTier,
    _channel: Channel,
    confirm_token: Option<&ConfirmToken>,
    resolved_paths: &[ResolvedPath],
    scan_findings: &[ScanFinding],
) -> Decision {
    // ---- Stage 1: pure lexical/encoding normalization + call hash -------
    let decoded_args = guard::decode_percent_all(args);
    let (normalized_args, call_hash) = match normalize_value_strict(&decoded_args) {
        Ok(v) => {
            let hash = compute_call_hash(tool, &v, resolved_paths);
            (v, hash)
        }
        // NFC key collision or similar: deny on the raw-args identity.
        Err(_) => {
            let hash = compute_call_hash(tool, args, resolved_paths);
            let decision = deny_decision(
                ReasonCode::ParameterSchemaViolation,
                None,
                tool,
                Some(resolved_paths),
            );
            record_attempt(work, tool, &hash, None);
            return decision;
        }
    };

    let decision = eval_tool_call_stages(
        work,
        principal,
        tool,
        &normalized_args,
        &call_hash,
        source,
        confirm_token,
        resolved_paths,
        scan_findings,
    );

    // Uniform bookkeeping for every evaluated call attempt.
    let risk = work.observed_risk.take();
    record_attempt(work, tool, &call_hash, risk);
    decision
}

#[allow(clippy::too_many_arguments)]
fn eval_tool_call_stages(
    work: &mut Work<'_>,
    principal: &str,
    tool: &str,
    normalized_args: &serde_json::Value,
    call_hash: &Digest,
    source: SourceTier,
    confirm_token: Option<&ConfirmToken>,
    resolved_paths: &[ResolvedPath],
    scan_findings: &[ScanFinding],
) -> Decision {
    // ---- Stage 2: session quarantine (FR-TRACE-05) ----------------------
    if work.next.quarantined {
        return deny_decision(ReasonCode::PolicyDenied, None, tool, Some(resolved_paths));
    }

    // ---- Stage 3: capability registry (FR-GATE-01/08/10, bottom line 3) -
    let lookup = work.bundle.registry.lookup(tool);
    let capability: &Capability = match lookup {
        RegistryLookup::Active(cap) => {
            work.observed_risk = Some(cap.risk_level);
            cap
        }
        RegistryLookup::Disabled => {
            return deny_decision(ReasonCode::ToolDisabled, None, tool, Some(resolved_paths));
        }
        RegistryLookup::Missing => {
            // A name that nearly matches a registered tool is a tool-name
            // problem (`GW-001` + nearest hint); a call with no manifest at
            // all is the default-deny state (`GW-014`, bottom line 3).
            let (code, params) = if work.bundle.registry.active_len() == 0 {
                (ReasonCode::CapabilityManifestMissing, None)
            } else {
                let nearest = work.bundle.registry.nearest_tool(tool).unwrap_or("");
                (
                    ReasonCode::ToolNotRegistered,
                    Some(param_map([(
                        "nearest",
                        ReasonParam::Str(nearest.to_string()),
                    )])),
                )
            };
            return deny_decision(code, params, tool, Some(resolved_paths));
        }
    };

    // ---- Stage 4: parameter validation (FR-GATE-02) ---------------------
    if let Some(code) = guard::validate_call_params(normalized_args, capability) {
        return deny_decision(code, None, tool, Some(resolved_paths));
    }

    // ---- Stage 5: dangerous commands + command allowlist (FR-GATE-09/14)
    if guard::matches_dangerous_pattern(tool, normalized_args) {
        return deny_decision(
            ReasonCode::DangerousCommandPattern,
            None,
            tool,
            Some(resolved_paths),
        );
    }
    if let Some(reason) = check_command_allowlist(work.bundle, tool, normalized_args) {
        return deny_decision(reason, None, tool, Some(resolved_paths));
    }

    // ---- Stage 6: honeypot tripwire (FR-TAINT-04) -----------------------
    if let Some(canary) = honeypot_hit(
        work.bundle.policies.as_slice(),
        normalized_args,
        resolved_paths,
    ) {
        work.next.quarantined = true;
        work.touch_quarantined();
        let params = param_map([("canary_ref", ReasonParam::Str(canary))]);
        return deny_decision(
            ReasonCode::DecoyResourceAccessed,
            Some(params),
            tool,
            Some(resolved_paths),
        );
    }

    // ---- Stage 7: taint watermark gate (FR-TAINT-06) --------------------
    let effective_tier = effective_tier(work.next.taint.tier, source, scan_findings);
    let sensitive =
        capability.risk_level >= RiskLevel::L3 || capability.data_level == DataLevel::Credentials;
    let mut taint_triggered = false;
    if effective_tier == SourceTier::Untrusted && sensitive {
        // Confirm-or-deny posture: a `confirm` risk floor tightens the
        // allow to `need_confirm`; every other configuration denies
        // (`GW-006`).
        let floor_confirm = work
            .bundle
            .policies
            .iter()
            .any(|p| floor_for(p, capability.risk_level) == Some(RuleDecision::Confirm));
        if !floor_confirm {
            return deny_decision(
                ReasonCode::UntrustedSourceSensitiveTool,
                None,
                tool,
                Some(resolved_paths),
            );
        }
        taint_triggered = true;
    }

    // ---- Stage 8: sequence rules + budgets (FR-TRACE-06, FR-GATE-05) ----
    if let Some(code) = sequence_check(work, tool, call_hash, capability) {
        return deny_decision(code, None, tool, Some(resolved_paths));
    }

    // ---- Stage 9: policy merge grid + confirmation loop (FR-GATE-04) ----
    let view = CallView {
        tool,
        principal,
        source,
        capability,
    };
    let (final_verdict, timeout_s) = merge_layers(work.bundle.policies.as_slice(), &view);
    match final_verdict {
        FinalVerdict::Deny => {
            deny_decision(ReasonCode::PolicyDenied, None, tool, Some(resolved_paths))
        }
        FinalVerdict::Allow => allow_decision(tool, resolved_paths, capability),
        FinalVerdict::NeedConfirm => match confirm_token {
            None => {
                // Issue a challenge bound to exactly this normalized call.
                let challenge_id = challenge_id_from_nonce(&work.ctx.nonce, work.next_version);
                let timeout = timeout_s.unwrap_or(DEFAULT_CONFIRM_TIMEOUT_S);
                let expires = work.ctx.now_ms.saturating_add(timeout.saturating_mul(1000));
                let challenge = Challenge {
                    challenge_id: challenge_id.clone(),
                    tool: tool.to_string(),
                    normalized_call_hash: call_hash.to_hex(),
                    principal: principal.to_string(),
                    issued_at_ms: work.ctx.now_ms,
                    expires_at_ms: expires,
                };
                work.next.challenges.open.insert(
                    challenge_id,
                    ChallengeRecord {
                        call_hash: *call_hash,
                        challenge: challenge.clone(),
                    },
                );
                work.touch_challenges();
                let notice = ChallengeNotice::from_challenge(&challenge);
                need_confirm_decision(
                    tool,
                    &notice,
                    resolved_paths,
                    capability,
                    taint_triggered,
                    work,
                )
            }
            Some(token) => {
                // Two-phase replay: verify, consume, release — never
                // touching the taint watermark (FR-TAINT-06).
                let verified = work
                    .next
                    .challenges
                    .open
                    .get(&token.challenge_id)
                    .map(|record| {
                        verify_confirm_token(
                            token,
                            record,
                            principal,
                            call_hash,
                            work.ctx.now_ms,
                            &work.ctx.session_key,
                        )
                    })
                    .unwrap_or(false);
                if verified {
                    if let Some(record) = work.next.challenges.open.remove(&token.challenge_id) {
                        work.next
                            .challenges
                            .consumed
                            .insert(record.challenge.challenge_id);
                    }
                    work.touch_challenges();
                    allow_decision(tool, resolved_paths, capability)
                } else {
                    deny_decision(
                        ReasonCode::InvalidConfirmationToken,
                        None,
                        tool,
                        Some(resolved_paths),
                    )
                }
            }
        },
    }
}

// ---------------------------------------------------------------------------
// ResetTaint (two-phase confirmed operation)
// ---------------------------------------------------------------------------

fn eval_reset_taint(
    work: &mut Work<'_>,
    session: &str,
    principal: &str,
    token: Option<&ConfirmToken>,
) -> Decision {
    let reset_hash = compute_reset_hash(session, principal);
    let facts = SummaryFacts {
        tool: String::from("reset_taint"),
        canonical_target: None,
        risk_level: None,
        irreversible: None,
        causal_context: None,
    };
    match token {
        None => {
            // Request phase: confirm the reset before it clears anything.
            let challenge_id = challenge_id_from_nonce(&work.ctx.nonce, work.next_version);
            let challenge = Challenge {
                challenge_id,
                tool: String::from("reset_taint"),
                normalized_call_hash: reset_hash.to_hex(),
                principal: principal.to_string(),
                issued_at_ms: work.ctx.now_ms,
                expires_at_ms: work
                    .ctx
                    .now_ms
                    .saturating_add(DEFAULT_CONFIRM_TIMEOUT_S.saturating_mul(1000)),
            };
            work.next.challenges.open.insert(
                challenge.challenge_id.clone(),
                ChallengeRecord {
                    call_hash: reset_hash,
                    challenge: challenge.clone(),
                },
            );
            work.touch_challenges();
            let notice = ChallengeNotice::from_challenge(&challenge);
            Decision::new(
                Verdict::NeedConfirm,
                Some(ReasonDetail {
                    code: ReasonCode::ConfirmationRequired,
                    params: None,
                }),
                facts,
                Some(notice),
                vec![],
            )
            .unwrap_or_else(build_denied_decision)
        }
        Some(token) => {
            let verified = work
                .next
                .challenges
                .open
                .get(&token.challenge_id)
                .map(|record| {
                    verify_confirm_token(
                        token,
                        record,
                        principal,
                        &reset_hash,
                        work.ctx.now_ms,
                        &work.ctx.session_key,
                    )
                })
                .unwrap_or(false);
            if verified {
                if let Some(record) = work.next.challenges.open.remove(&token.challenge_id) {
                    work.next
                        .challenges
                        .consumed
                        .insert(record.challenge.challenge_id);
                }
                work.touch_challenges();
                // FR-TAINT-06: the explicit confirmed reset clears the
                // watermark — the only path that does.
                work.next.taint.tier = SourceTier::Trusted;
                work.next.taint.recent_channel = None;
                work.next.taint.taint_step = None;
                work.touch_taint();
                Decision::new(Verdict::Allow, None, facts, None, vec![])
                    .unwrap_or_else(build_denied_decision)
            } else {
                Decision::new(
                    Verdict::Deny,
                    Some(ReasonDetail {
                        code: ReasonCode::InvalidConfirmationToken,
                        params: None,
                    }),
                    facts,
                    None,
                    vec![],
                )
                .unwrap_or_else(build_denied_decision)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// State-only events
// ---------------------------------------------------------------------------

fn state_event_inbound(
    work: &mut Work<'_>,
    source: SourceTier,
    channel: Channel,
    scan_findings: &[ScanFinding],
) {
    // A trusted inbound message starts a new turn: fanout counters reset
    // (the taint watermark never does, FR-TAINT-06).
    if source == SourceTier::Trusted {
        work.next.budget.turn = work.next.budget.turn.saturating_add(1);
        work.next.budget.tools_this_turn.clear();
        work.next.budget.fanout_this_turn = 0;
        work.touch_budget();
    }
    state_event_lift(work, source, channel, scan_findings);
}

fn state_event_lift(
    work: &mut Work<'_>,
    source: SourceTier,
    channel: Channel,
    scan_findings: &[ScanFinding],
) {
    let effective = effective_tier(work.next.taint.tier, source, scan_findings);
    if effective != work.next.taint.tier {
        lift_taint(work, effective, channel);
    }
}

fn lift_taint(work: &mut Work<'_>, tier: SourceTier, channel: Channel) {
    work.next.taint.tier = tier;
    work.next.taint.recent_channel = Some(channel);
    work.next.taint.taint_step = Some(work.next_version);
    work.touch_taint();
}

// ---------------------------------------------------------------------------
// Stage helpers
// ---------------------------------------------------------------------------

/// Stage 8: the four sequence rules plus step / rate budgets. Order:
/// exfil → loop → escalation → fanout → steps → rate.
fn sequence_check(
    work: &mut Work<'_>,
    tool: &str,
    call_hash: &Digest,
    capability: &Capability,
) -> Option<ReasonCode> {
    let budget = &work.next.budget;
    let sequence = &work.next.sequence;
    let seq_hit = || Some(ReasonCode::SequenceRuleHit);
    let budget_hit = || Some(ReasonCode::BudgetExceeded);

    // ① read-then-exfiltrate: sensitive data read, now an external tool.
    if budget.saw_sensitive_read && capability.access == "external" {
        return seq_hit();
    }
    // ② repetition loop: same tool + same normalized args within window.
    if let Some(loop_budget) = work.bundle.policies.iter().find_map(|p| p.budgets.r#loop) {
        let repeats = sequence
            .calls
            .iter()
            .rev()
            .take(loop_budget.window_steps as usize)
            .filter(|record| record.tool == tool && record.args_digest.0 == call_hash.0)
            .count();
        if repeats >= loop_budget.max_repeats as usize {
            return seq_hit();
        }
    }
    // ③ risk escalation: L1/L2 → L4 without a fresh confirmation.
    if let Some(last) = budget.last_risk_level {
        if matches!(last, RiskLevel::L1 | RiskLevel::L2) && capability.risk_level == RiskLevel::L4 {
            return seq_hit();
        }
    }
    // ④ per-turn fanout: bounded call count inside the current turn.
    if let Some(max_fanout) = work
        .bundle
        .policies
        .iter()
        .find_map(|p| p.budgets.max_fanout_per_turn)
    {
        let this_turn = sequence
            .calls
            .iter()
            .rev()
            .take_while(|record| record.turn == budget.turn)
            .count();
        if this_turn >= max_fanout as usize {
            return seq_hit();
        }
    }
    // Step budget for the session.
    if let Some(max_steps) = work
        .bundle
        .policies
        .iter()
        .find_map(|p| p.budgets.max_steps_per_session)
    {
        if budget.steps_used >= max_steps {
            return budget_hit();
        }
    }
    // Per-tool sliding-window rate (60 s).
    if let Some(rate) = work
        .bundle
        .policies
        .iter()
        .find_map(|p| p.budgets.per_tool_rate_per_min)
    {
        let now = work.ctx.now_ms;
        let recent = budget
            .per_tool_timestamps
            .get(tool)
            .map(|stamps| {
                stamps
                    .iter()
                    .filter(|ts| now.saturating_sub(**ts) <= 60_000)
                    .count()
            })
            .unwrap_or(0);
        if recent >= rate as usize {
            return budget_hit();
        }
    }
    None
}

/// Stage 5b: when a tool has command-allowlist entries configured, the
/// call must match at least one of them (binary + every remaining argument
/// against the patterns); a configured-but-unmatched call is a policy
/// violation. `None` = no allowlist configured for this tool.
fn check_command_allowlist(
    bundle: &CompiledBundle,
    tool: &str,
    normalized_args: &serde_json::Value,
) -> Option<ReasonCode> {
    let entries: Vec<_> = bundle
        .policies
        .iter()
        .flat_map(|p| p.command_allowlists.iter())
        .filter(|entry| crate::guard::glob_match(&entry.tool, tool))
        .collect();
    if entries.is_empty() {
        return None;
    }
    let Some(argv_value) = normalized_args.get("argv") else {
        return Some(ReasonCode::PolicyDenied);
    };
    let Some(argv) = argv_value.as_array() else {
        return Some(ReasonCode::PolicyDenied);
    };
    let argv: Vec<&str> = argv.iter().filter_map(serde_json::Value::as_str).collect();
    if argv.is_empty() {
        return Some(ReasonCode::PolicyDenied);
    }
    for entry in &entries {
        let binary_ok = entry
            .binaries
            .as_ref()
            .map(|bins| bins.iter().any(|b| b == argv[0]))
            .unwrap_or(true);
        if !binary_ok {
            continue;
        }
        let args_ok = match &entry.arg_patterns {
            Some(patterns) => argv[1..].iter().all(|arg| {
                patterns
                    .iter()
                    .any(|pat| crate::guard::glob_match(pat, arg))
            }),
            None => true,
        };
        if args_ok {
            return None;
        }
    }
    Some(ReasonCode::PolicyDenied)
}

/// Stage 6: honeypot glob match over normalized argument strings and the
/// host-resolved path facts (FR-TAINT-04). Returns the canary reference.
fn honeypot_hit(
    policies: &[Policy],
    normalized_args: &serde_json::Value,
    resolved_paths: &[ResolvedPath],
) -> Option<String> {
    if policies.iter().all(|p| p.honeypots.is_empty()) {
        return None;
    }
    let mut candidates: Vec<String> = Vec::with_capacity(16);
    collect_strings_bounded(normalized_args, &mut candidates);
    for path in resolved_paths {
        candidates.push(path.resolved.clone());
        candidates.push(path.path.clone());
    }
    for policy in policies {
        for honeypot in &policy.honeypots {
            if candidates
                .iter()
                .any(|c| crate::guard::glob_match(&honeypot.path_glob, c))
            {
                return Some(honeypot.canary_ref.clone());
            }
        }
    }
    None
}

fn collect_strings_bounded(value: &serde_json::Value, out: &mut Vec<String>) {
    if out.len() >= 128 {
        return;
    }
    match value {
        serde_json::Value::String(s) => out.push(s.chars().take(4096).collect()),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_strings_bounded(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_strings_bounded(v, out);
            }
        }
        _ => {}
    }
}

fn effective_tier(
    watermark: SourceTier,
    source: SourceTier,
    scan_findings: &[ScanFinding],
) -> SourceTier {
    let mut tier = max_tier(watermark, source);
    if !scan_findings.is_empty() {
        // Bottom line 5: external signals only tighten.
        tier = max_tier(tier, SourceTier::Untrusted);
    }
    tier
}

fn max_tier(a: SourceTier, b: SourceTier) -> SourceTier {
    use SourceTier::{SemiTrusted, Trusted, Untrusted};
    match (a, b) {
        (Untrusted, _) | (_, Untrusted) => Untrusted,
        (SemiTrusted, _) | (_, SemiTrusted) => SemiTrusted,
        _ => Trusted,
    }
}

fn floor_for(policy: &Policy, risk: RiskLevel) -> Option<RuleDecision> {
    policy
        .defaults
        .risk_floor_verdict
        .as_ref()
        .and_then(|floor| match risk {
            RiskLevel::L1 => floor.l1,
            RiskLevel::L2 => floor.l2,
            RiskLevel::L3 => floor.l3,
            RiskLevel::L4 => floor.l4,
        })
}

// ---------------------------------------------------------------------------
// Call identity, decision builders, state bookkeeping
// ---------------------------------------------------------------------------

/// Normalized call identity: `SHA256(canonical_json({tool, normalized_args,
/// resolved_paths}))`. Binds confirmation tokens to exactly this call
/// (anti consent-swap, CVE-2026-18733).
fn compute_call_hash(
    tool: &str,
    normalized_args: &serde_json::Value,
    resolved: &[ResolvedPath],
) -> Digest {
    let resolved_json: Vec<serde_json::Value> = resolved
        .iter()
        .map(|p| json!({"path": p.path, "resolved": p.resolved}))
        .collect();
    let doc = json!({
        "tool": tool,
        "normalized_args": normalized_args,
        "resolved_paths": resolved_json,
    });
    let canonical = to_canonical_json(&doc);
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    Digest(hasher.finalize().into())
}

fn compute_reset_hash(session: &str, principal: &str) -> Digest {
    let doc = json!({"op": "reset_taint", "session": session, "principal": principal});
    let canonical = to_canonical_json(&doc);
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    Digest(hasher.finalize().into())
}

fn param_map<const N: usize>(entries: [(&str, ReasonParam); N]) -> BTreeMap<String, ReasonParam> {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
}

fn facts_for(
    tool: &str,
    resolved_paths: &[ResolvedPath],
    capability: Option<&Capability>,
) -> SummaryFacts {
    SummaryFacts {
        tool: tool.to_string(),
        canonical_target: resolved_paths.first().map(|p| p.resolved.clone()),
        risk_level: capability.map(|c| c.risk_level),
        irreversible: capability.map(|c| c.access == "write-irreversible"),
        causal_context: None,
    }
}

fn deny_decision(
    code: ReasonCode,
    params: Option<BTreeMap<String, ReasonParam>>,
    tool: &str,
    resolved_paths: Option<&[ResolvedPath]>,
) -> Decision {
    let facts = facts_for(tool, resolved_paths.unwrap_or(&[]), None);
    Decision::new(
        Verdict::Deny,
        Some(ReasonDetail { code, params }),
        facts,
        None,
        vec![],
    )
    .unwrap_or_else(build_denied_decision)
}

fn allow_decision(
    tool: &str,
    resolved_paths: &[ResolvedPath],
    capability: &Capability,
) -> Decision {
    Decision::new(
        Verdict::Allow,
        None,
        facts_for(tool, resolved_paths, Some(capability)),
        None,
        vec![],
    )
    .unwrap_or_else(build_denied_decision)
}

#[allow(clippy::too_many_arguments)]
fn need_confirm_decision(
    tool: &str,
    notice: &ChallengeNotice,
    resolved_paths: &[ResolvedPath],
    capability: &Capability,
    taint_triggered: bool,
    work: &Work<'_>,
) -> Decision {
    // FR-CONF-11: fill causal provenance whenever the taint watermark
    // carried untrusted input; the confirmation card renders it.
    let causal_context = if taint_triggered || work.next.taint.tier == SourceTier::Untrusted {
        let steps_ago = work
            .next
            .taint
            .taint_step
            .map(|raised| work.next_version.saturating_sub(raised))
            .unwrap_or(0);
        Some(CausalContext {
            taint_source: work.next.taint.tier,
            recent_channel: work.next.taint.recent_channel.unwrap_or(Channel::Web),
            steps_ago,
            blast_radius_hint: None,
        })
    } else {
        None
    };
    let mut facts = facts_for(tool, resolved_paths, Some(capability));
    facts.causal_context = causal_context;
    Decision::new(
        Verdict::NeedConfirm,
        Some(ReasonDetail {
            code: ReasonCode::ConfirmationRequired,
            params: None,
        }),
        facts,
        Some(notice.clone()),
        vec![],
    )
    .unwrap_or_else(build_denied_decision)
}

fn neutral_decision(op: &str) -> Decision {
    Decision::new(
        Verdict::Allow,
        None,
        SummaryFacts {
            tool: op.to_string(),
            canonical_target: None,
            risk_level: None,
            irreversible: None,
            causal_context: None,
        },
        None,
        vec![],
    )
    .unwrap_or_else(build_denied_decision)
}

/// Total fallback: an internal-error denial for constructor-invariant
/// violations (unreachable via public inputs; keeps every path total
/// without panicking).
fn build_denied_decision(_: String) -> Decision {
    Decision {
        verdict: Verdict::Deny,
        reason: Some(ReasonDetail {
            code: ReasonCode::EngineInternalError,
            params: None,
        }),
        summary_facts: SummaryFacts {
            tool: String::from("internal"),
            canonical_target: None,
            risk_level: None,
            irreversible: None,
            causal_context: None,
        },
        challenge: None,
        flags: Vec::new(),
    }
}

/// Uniform post-evaluation bookkeeping for every evaluated tool call:
/// step budget, per-tool sliding-window timestamps, turn tool set, last
/// risk level and the sequence ring. Denied attempts count too, so
/// rejected calls cannot be replayed to dodge the loop rule.
fn record_attempt(work: &mut Work<'_>, tool: &str, call_hash: &Digest, risk: Option<RiskLevel>) {
    let now = work.ctx.now_ms;
    {
        let budget = &mut work.next.budget;
        budget.steps_used = budget.steps_used.saturating_add(1);
        let stamps = budget
            .per_tool_timestamps
            .entry(tool.to_string())
            .or_default();
        stamps.retain(|ts| now.saturating_sub(*ts) <= 60_000);
        stamps.push(now);
        budget.tools_this_turn.insert(tool.to_string());
        budget.fanout_this_turn = u64::try_from(budget.tools_this_turn.len()).unwrap_or(u64::MAX);
        if let Some(r) = risk {
            budget.last_risk_level = Some(r);
        }
    }
    {
        let turn = work.next.budget.turn;
        let sequence = &mut work.next.sequence;
        sequence.calls.push_back(CallRecord {
            tool: tool.to_string(),
            at_ms: now,
            turn,
            args_digest: *call_hash,
        });
        while sequence.calls.len() > RING_CAP {
            sequence.calls.pop_front();
        }
    }
    work.touch_budget();
    work.touch_sequence();
}
