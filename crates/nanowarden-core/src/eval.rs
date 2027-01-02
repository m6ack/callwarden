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

use nanowarden_schema::capability::{Capability, RegistryLookup};
use nanowarden_schema::confirm::{Challenge, ConfirmToken};
use nanowarden_schema::decision::{
    CausalContext, ChallengeNotice, Decision, ReasonDetail, ReasonParam, SummaryFacts, Verdict,
};
use nanowarden_schema::event::{
    Channel, ContextState, Digest, Event, ExternalSignal, ResolvedPath, ScanFinding, SourceTier,
};
use nanowarden_schema::policy::{ContextGuardEffect, DataLevel, Policy, RiskLevel, RuleDecision};
use nanowarden_schema::reason::ReasonCode;
use nanowarden_schema::state::{
    CallRecord, ChallengeRecord, CompiledBundle, EvalContext, EvalOutcome, StateChanges,
    StateDelta, StateSnapshot,
};
use nanowarden_schema::{normalize_string, normalize_value_strict, to_canonical_json, WardenError};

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
            context_state,
            external_signals,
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
            context_state.as_ref(),
            external_signals,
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
            external_signals,
            ..
        } => {
            apply_external_taint(&mut work, external_signals, *channel);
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
            source,
            channel,
            ok,
            data_class,
            scan_findings,
            ..
        } => {
            if *ok && matches!(data_class, DataLevel::Personal | DataLevel::Credentials) {
                work.next.budget.saw_sensitive_read = true;
                work.touch_budget();
            }
            // FR-TAINT-06: a tool result's own source tier lifts the
            // watermark exactly like any other inbound content (an
            // untrusted external read taints the session even without
            // scan findings).
            state_event_lift(&mut work, *source, *channel, scan_findings);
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
    channel: Channel,
    confirm_token: Option<&ConfirmToken>,
    resolved_paths: &[ResolvedPath],
    scan_findings: &[ScanFinding],
    context_state: Option<&ContextState>,
    external_signals: &[ExternalSignal],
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
        channel,
        confirm_token,
        resolved_paths,
        scan_findings,
        context_state,
        external_signals,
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
    channel: Channel,
    confirm_token: Option<&ConfirmToken>,
    resolved_paths: &[ResolvedPath],
    scan_findings: &[ScanFinding],
    context_state: Option<&ContextState>,
    external_signals: &[ExternalSignal],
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

    // ---- External risk signals (v1.2): tighten-only + optional taint ----
    // Evaluated before the taint stage so a high-risk signal lifts the
    // watermark for this very call as well as later ones (bottom line 5).
    let external = external_signal_outcome(&work.bundle.policies, external_signals);
    if external.taint && work.next.taint.tier != SourceTier::Untrusted {
        lift_taint(work, SourceTier::Untrusted, channel);
    }

    // ---- Stage 7: taint watermark gate (FR-TAINT-06) --------------------
    let effective_tier = effective_tier(work.next.taint.tier, source, scan_findings);
    // An untrusted call feeds untrusted data into the session: record the
    // provenance on the watermark immediately (bottom line 5, tighten-only)
    // so the FR-CONF-11 causal context reflects this very call.
    if effective_tier == SourceTier::Untrusted && work.next.taint.tier != SourceTier::Untrusted {
        lift_taint(work, SourceTier::Untrusted, channel);
    }
    let sensitive =
        capability.risk_level >= RiskLevel::L3 || capability.data_level == DataLevel::Credentials;
    let taint_triggered = effective_tier == SourceTier::Untrusted && sensitive;
    if effective_tier == SourceTier::Untrusted && sensitive {
        // Confirm-or-deny posture: any layer whose risk floor says `deny`
        // refuses outright (`GW-006`); otherwise a `confirm` floor
        // tightens the merged verdict to `need_confirm` — never a bare
        // allow. With no floor at all the call is denied.
        let floor_confirm = work
            .bundle
            .policies
            .iter()
            .any(|p| floor_for(p, capability.risk_level) == Some(RuleDecision::Confirm));
        let floor_deny = work
            .bundle
            .policies
            .iter()
            .any(|p| floor_for(p, capability.risk_level) == Some(RuleDecision::Deny));
        if !floor_confirm || floor_deny {
            return deny_decision(
                ReasonCode::UntrustedSourceSensitiveTool,
                None,
                tool,
                Some(resolved_paths),
            );
        }
    }

    // ---- Stage 8: sequence rules + budgets (FR-TRACE-06, FR-GATE-05) ----
    if let Some(code) = sequence_check(work, tool, call_hash, capability) {
        return deny_decision(code, None, tool, Some(resolved_paths));
    }

    // ---- Stage 9: policy merge grid + confirmation loop (FR-GATE-04) ----
    // Expire stale challenges lazily (bounded table, DESIGN-CONFIRM-MCP §1):
    // a challenge whose window has passed can no longer be consumed.
    prune_expired_challenges(work);
    let resource_candidates = resource_target_candidates(normalized_args, resolved_paths);
    let view = CallView {
        tool,
        principal,
        // The *effective* tier: a polluted session must not bypass
        // `source`-scoped policy rules (bottom line 5, tighten-only).
        source: effective_tier,
        capability,
        resource_candidates: &resource_candidates,
    };
    let (merged_verdict, timeout_s) = merge_layers(work.bundle.policies.as_slice(), &view);
    // FR-TAINT-06: an untrusted feed into a sensitive tool is never a bare
    // allow — tighten the merged allow to need_confirm (a real challenge
    // is issued by the NeedConfirm arm below).
    let mut final_verdict = if taint_triggered && merged_verdict == FinalVerdict::Allow {
        FinalVerdict::NeedConfirm
    } else {
        merged_verdict
    };
    // v1.2 context-state guards (TTL-checked) and external risk signals:
    // both may only tighten the verdict (deny > confirm > allow).
    let guard_hit = context_guard_hit(
        &work.bundle.policies,
        capability.risk_level,
        context_state,
        work.ctx.now_ms,
    );
    let guard_deny_id = guard_hit
        .filter(|hit| hit.effect == TightenEffect::Deny)
        .map(|hit| hit.guard_id.to_string());
    let guard_confirm = guard_hit.is_some_and(|hit| hit.effect == TightenEffect::Confirm);
    let external_deny = external.effect == TightenEffect::Deny;
    let external_confirm = external.effect == TightenEffect::Confirm;
    if guard_deny_id.is_some() || external_deny {
        final_verdict = FinalVerdict::Deny;
    } else if (guard_confirm || external_confirm) && final_verdict == FinalVerdict::Allow {
        final_verdict = FinalVerdict::NeedConfirm;
    }
    // ---- v1.4 Task Cage (operator pre-authorization, FR-POL-08) ---------
    // The only loosening source in the engine: a merged `need_confirm`
    // becomes a bare `allow` when ALL five frozen cage conditions hold.
    // A merged deny never downgrades; any tightening source (guards,
    // external signals), any untrusted taint (session watermark or this
    // call's effective tier) or a quarantined session (denied earlier)
    // voids the cage.
    let mut cage_flags: Vec<String> = Vec::new();
    if final_verdict == FinalVerdict::NeedConfirm
        && guard_hit.is_none()
        && external.effect == TightenEffect::Allow
        && work.next.taint.tier != SourceTier::Untrusted
        && effective_tier != SourceTier::Untrusted
    {
        if let Some(flag) = crate::cage::cage_outcome(
            work.bundle.policies.as_slice(),
            tool,
            capability,
            normalized_args,
            resolved_paths,
            scan_findings,
        ) {
            final_verdict = FinalVerdict::Allow;
            cage_flags.push(String::from(flag));
        }
    }
    match final_verdict {
        FinalVerdict::Deny => {
            if let Some(guard_id) = guard_deny_id {
                deny_decision(
                    ReasonCode::PolicyDenied,
                    Some(param_map([("guard_id", ReasonParam::Str(guard_id))])),
                    tool,
                    Some(resolved_paths),
                )
            } else if external_deny {
                let params = external
                    .max_risk
                    .map(|score| param_map([("risk_score", ReasonParam::Num(score))]));
                deny_decision(ReasonCode::PolicyDenied, params, tool, Some(resolved_paths))
            } else {
                deny_decision(ReasonCode::PolicyDenied, None, tool, Some(resolved_paths))
            }
        }
        FinalVerdict::Allow => allow_decision(tool, resolved_paths, capability, &cage_flags),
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
                    allow_decision(tool, resolved_paths, capability, &[])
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

/// Lazily prune expired challenges (`expires_at_ms < now`): keeps the
/// challenge table bounded over long sessions (DESIGN-CONFIRM-MCP §1).
/// Expiry itself is judged by `verify_confirm_token` before this runs, so
/// pruning never rescues an expired token.
fn prune_expired_challenges(work: &mut Work<'_>) {
    let now = work.ctx.now_ms;
    let before = work.next.challenges.open.len();
    work.next
        .challenges
        .open
        .retain(|_, record| record.challenge.expires_at_ms >= now);
    if work.next.challenges.open.len() != before {
        work.touch_challenges();
    }
}

/// Candidate targets for `match.resource`: the normalized path/URL strings
/// inside the arguments plus the host `resolved_paths` facts (path +
/// resolved). NUL-stripped and NFC-normalized so host-provided NFD facts
/// match NFC globs (GV-ENTRY-010 class). Bounded work (NR-PERF-04).
fn resource_target_candidates(
    normalized_args: &serde_json::Value,
    resolved_paths: &[ResolvedPath],
) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::with_capacity(8);
    collect_strings_bounded(normalized_args, &mut candidates);
    for path in resolved_paths {
        candidates.push(normalize_string(&path.resolved));
        candidates.push(normalize_string(&path.path));
    }
    candidates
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

/// Tighten-only effect ordering: allow < confirm < deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TightenEffect {
    Allow,
    Confirm,
    Deny,
}

#[derive(Debug, Clone, Copy)]
struct GuardHit<'a> {
    guard_id: &'a str,
    effect: TightenEffect,
}

/// Evaluate all policies' context guards against the host-injected state.
/// A stale state (`captured_at_ms + ttl_ms < now_ms`) triggers every
/// applicable guard with its `on_stale` effect (default `deny`). Without a
/// `context_state` the guard set is inert (full v1.0 compatibility).
fn context_guard_hit<'a>(
    policies: &'a [Policy],
    risk: RiskLevel,
    state: Option<&ContextState>,
    now_ms: u64,
) -> Option<GuardHit<'a>> {
    let state = state?;
    let stale = state.captured_at_ms.saturating_add(state.ttl_ms) < now_ms;
    let mut best: Option<GuardHit<'a>> = None;
    for policy in policies {
        for guard in &policy.context_guards {
            if let Some(min_risk) = guard.min_risk {
                if risk < min_risk {
                    continue;
                }
            }
            let raw = if stale {
                Some(guard.on_stale.unwrap_or(ContextGuardEffect::Deny))
            } else if state.attributes.get(&guard.when.attribute) == Some(&guard.when.equals) {
                Some(guard.effect)
            } else {
                None
            };
            if let Some(effect) = raw {
                let effect = match effect {
                    ContextGuardEffect::Deny => TightenEffect::Deny,
                    ContextGuardEffect::Confirm => TightenEffect::Confirm,
                };
                if best.is_none_or(|current| effect > current.effect) {
                    best = Some(GuardHit {
                        guard_id: guard.id.as_str(),
                        effect,
                    });
                }
            }
        }
    }
    best
}

/// External signal arbitration (v1.2): the highest signal risk drives every
/// policy's `external_signal_policy` thresholds. Invalid scores (NaN,
/// non-finite, out of `0.0..=1.0`) are treated as `1.0` (conservative).
#[derive(Debug, Clone, Copy)]
struct ExternalOutcome {
    effect: TightenEffect,
    taint: bool,
    max_risk: Option<f64>,
}

fn sanitized_risk_score(score: f64) -> f64 {
    if score.is_finite() && (0.0..=1.0).contains(&score) {
        score
    } else {
        1.0
    }
}

fn external_signal_outcome(policies: &[Policy], signals: &[ExternalSignal]) -> ExternalOutcome {
    if signals.is_empty() {
        return ExternalOutcome {
            effect: TightenEffect::Allow,
            taint: false,
            max_risk: None,
        };
    }
    let max_risk = signals
        .iter()
        .map(|signal| sanitized_risk_score(signal.risk_score))
        .fold(f64::NEG_INFINITY, f64::max);
    let mut effect = TightenEffect::Allow;
    let mut taint = false;
    for policy in policies {
        let Some(external) = &policy.external_signal_policy else {
            continue;
        };
        if external
            .deny_threshold
            .is_some_and(|threshold| max_risk >= threshold)
        {
            effect = TightenEffect::Deny;
        }
        if effect != TightenEffect::Deny
            && external
                .confirm_threshold
                .is_some_and(|threshold| max_risk >= threshold)
        {
            effect = TightenEffect::Confirm;
        }
        if external
            .taint_threshold
            .is_some_and(|threshold| max_risk >= threshold)
        {
            taint = true;
        }
    }
    ExternalOutcome {
        effect,
        taint,
        max_risk: Some(max_risk),
    }
}

fn apply_external_taint(work: &mut Work<'_>, signals: &[ExternalSignal], channel: Channel) {
    let outcome = external_signal_outcome(&work.bundle.policies, signals);
    if outcome.taint && work.next.taint.tier != SourceTier::Untrusted {
        lift_taint(work, SourceTier::Untrusted, channel);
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
    // Layered policies tighten-only: the widest window, the fewest
    // allowed repeats.
    let loop_budgets: Vec<_> = work
        .bundle
        .policies
        .iter()
        .filter_map(|p| p.budgets.r#loop)
        .collect();
    if !loop_budgets.is_empty() {
        let window_steps = loop_budgets
            .iter()
            .map(|l| l.window_steps)
            .max()
            .unwrap_or(1);
        let max_repeats = loop_budgets
            .iter()
            .map(|l| l.max_repeats)
            .min()
            .unwrap_or(1);
        let repeats = sequence
            .calls
            .iter()
            .rev()
            .take(window_steps as usize)
            .filter(|record| record.tool == tool && record.args_digest.0 == call_hash.0)
            .count();
        if repeats >= max_repeats as usize {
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
    let max_fanout = work
        .bundle
        .policies
        .iter()
        .filter_map(|p| p.budgets.max_fanout_per_turn)
        .min();
    if let Some(max_fanout) = max_fanout {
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
    // Step budget for the session (strictest layer wins).
    let max_steps = work
        .bundle
        .policies
        .iter()
        .filter_map(|p| p.budgets.max_steps_per_session)
        .min();
    if let Some(max_steps) = max_steps {
        if budget.steps_used >= max_steps {
            return budget_hit();
        }
    }
    // Per-tool sliding-window rate (60 s, strictest layer wins).
    let rate = work
        .bundle
        .policies
        .iter()
        .filter_map(|p| p.budgets.per_tool_rate_per_min)
        .min();
    if let Some(rate) = rate {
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

/// Stage 5b: command allowlists are checked **per layer** (FR-POL-01
/// tighten-only): every layer that configures matching entries for the
/// tool must itself be satisfied — a lower layer can never widen a higher
/// layer's allowlist by adding entries. `None` = satisfied (or nothing
/// configured anywhere).
fn check_command_allowlist(
    bundle: &CompiledBundle,
    tool: &str,
    normalized_args: &serde_json::Value,
) -> Option<ReasonCode> {
    let configured: Vec<Vec<&nanowarden_schema::policy::CommandAllowlist>> = bundle
        .policies
        .iter()
        .map(|p| {
            p.command_allowlists
                .iter()
                .filter(|entry| crate::guard::glob_match(&entry.tool, tool))
                .collect()
        })
        .filter(|entries: &Vec<_>| !entries.is_empty())
        .collect();
    if configured.is_empty() {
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
    let entry_satisfied = |entry: &nanowarden_schema::policy::CommandAllowlist| {
        let binary_ok = entry
            .binaries
            .as_ref()
            .map(|bins| bins.iter().any(|b| b == argv[0]))
            .unwrap_or(true);
        if !binary_ok {
            return false;
        }
        match &entry.arg_patterns {
            Some(patterns) => argv[1..].iter().all(|arg| {
                patterns
                    .iter()
                    .any(|pat| crate::guard::glob_match(pat, arg))
            }),
            None => true,
        }
    };
    for layer_entries in &configured {
        if !layer_entries.iter().any(|entry| entry_satisfied(entry)) {
            // This layer's allowlist is not satisfied by the call.
            return Some(ReasonCode::PolicyDenied);
        }
    }
    None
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
        // Host facts may arrive in any Unicode form: fold to NFC before
        // matching so NFD paths cannot slip past the tripwire.
        candidates.push(normalize_string(&path.resolved));
        candidates.push(normalize_string(&path.path));
    }
    for policy in policies {
        for honeypot in &policy.honeypots {
            // Compatibility fold (NFKC + zero-width strip): a confusable
            // or invisibly-padded path must not slip past the tripwire.
            let glob = nanowarden_schema::normalize_compat(&honeypot.path_glob);
            if candidates
                .iter()
                .any(|c| crate::guard::glob_match(&glob, &nanowarden_schema::normalize_compat(c)))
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
    flags: &[String],
) -> Decision {
    Decision::new(
        Verdict::Allow,
        None,
        facts_for(tool, resolved_paths, Some(capability)),
        None,
        flags.to_vec(),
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
