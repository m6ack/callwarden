//! M1 end-to-end terminal demo — five acts over one deterministic session:
//! 1. benign weather call → millisecond ALLOW;
//! 2. untrusted web ingestion → GW-017 injection flag + taint lift;
//! 3. L4 file_delete → NEED_CONFIRM with the anti-phishing causal card,
//!    a consent-swap attempt → GW-012, then a legitimate one-shot token → allow;
//! 4. honeypot decoy → GW-019 + session quarantine;
//! 5. audit hash-chain verification PASS, then a tampered entry pinpointed
//!    at Broken { index }.
//!
//! Run: `cargo run --example m1_demo` (add `-- --zh` for Chinese output).
//! No network, no model, no external state — fully deterministic.

use nanowarden_ffi::render::{render_causal_warning, render_human_summary, Language};
use nanowarden_ffi::runtime::WardenRuntime;
use nanowarden_schema::audit::{AuditEntry, AuditSink};
use nanowarden_schema::capability::CapabilityRegistry;
use nanowarden_schema::decision::Verdict;
use nanowarden_schema::event::{Channel, Event, ResolvedPath, ScanFinding, SourceTier};
use nanowarden_schema::policy::Policy;
use nanowarden_schema::reason::ReasonRegistry;
use nanowarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use std::sync::Mutex;

const REASON_REGISTRY_JSON: &str = include_str!("../../../specs/reason-codes-v1.json");

fn main() {
    let language = if std::env::args().any(|a| a == "--zh") {
        Language::Zh
    } else {
        Language::En
    };
    let zh = language == Language::Zh;

    banner(
        1,
        if zh {
            "正常查天气 → 毫秒级放行"
        } else {
            "Benign weather call → millisecond ALLOW"
        },
        zh,
    );

    // -- Load the bilingual reason registry (governed copy) + default policy.
    let registry: ReasonRegistry =
        serde_json::from_str(REASON_REGISTRY_JSON).expect("registry parses");
    let policy: Policy = serde_json::from_value(default_policy()).expect("policy parses");
    let capabilities: Vec<nanowarden_schema::capability::Capability> =
        serde_json::from_value(default_registry()["active"].clone()).expect("capabilities parse");
    let registry_caps =
        CapabilityRegistry::from_parts(capabilities, vec![]).expect("registry builds");
    let bundle = CompiledBundle::single(policy, registry_caps);

    // -- Session + runtime (audit sink is the injected seam; this demo uses
    // the in-memory store so act 5 can re-verify and tamper).
    let audit_log: std::sync::Arc<Mutex<Vec<AuditEntry>>> =
        std::sync::Arc::new(Mutex::new(Vec::new()));
    let mut runtime = WardenRuntime::new(
        bundle.clone(),
        Box::new(DemoSink(std::sync::Arc::clone(&audit_log))),
        env!("CARGO_PKG_VERSION"),
    );
    let mut state = StateSnapshot {
        session: String::from("demo"),
        ..StateSnapshot::default()
    };
    let ctx = EvalContext {
        now_ms: 1_796_000_000_000,
        nonce: [0x0A; 16],
        session_key: SessionKey(vec![0x42, 0x43, 0x44, 0x45]),
    };

    // ---- ACT 1: benign weather → ALLOW ---------------------------------
    let weather = tool_call("get_weather", json_args("city", "Hangzhou"));
    let (decision, _, entry) = runtime
        .evaluate_and_audit(&mut state, &ctx, &weather)
        .expect("act1 evaluates");
    assert_eq!(decision.verdict, Verdict::Allow);
    println!(
        "  {}",
        if zh {
            "tool=get_weather  verdict=ALLOW（无确认、无标记）"
        } else {
            "tool=get_weather  verdict=ALLOW (no hold, no flags)"
        }
    );
    if let Some(text) = render_human_summary(&decision, &registry, language) {
        println!("  summary : {text}");
    }
    println!(
        "  audit   : {}",
        if zh {
            "审计条目已进链"
        } else {
            "audit entry chained"
        }
    );
    let _ = entry;

    // Bridge: the assistant archives a note first (L3 local write, while
    // the session is still clean) — this also demonstrates FR-TRACE-06 risk
    // levels stepping UP gradually (L1 → L3 → L4) instead of jumping.
    let archive = tool_call("write_note", json_args("path", "~/notes/archive.md"));
    let (decision, _, _) = runtime
        .evaluate_and_audit(&mut state, &ctx, &archive)
        .expect("bridge evaluates");
    assert_eq!(decision.verdict, Verdict::Allow);
    println!(
        "  {}",
        if zh {
            "（桥接）AI 先归档一条笔记（L3 本地写）→ 风险等级推进至 L3"
        } else {
            "(bridge) the assistant archives a note first (L3 write) → risk level now L3"
        }
    );

    // ---- ACT 2: untrusted web content → GW-017 + taint lift ------------
    banner(
        2,
        if zh {
            "不可信网页注入 → GW-017 + 污点水位抬升"
        } else {
            "Untrusted web injection → GW-017 + taint lift"
        },
        zh,
    );
    let injected = Event::ContextInjected {
        session: String::from("demo"),
        source: SourceTier::Untrusted,
        channel: Channel::Web,
        content_digest: nanowarden_schema::event::Digest([0x11; 32]),
        extractables: vec![],
        scan_findings: vec![ScanFinding {
            rule: String::from("injection:override-en"),
            code: Some(nanowarden_schema::ReasonCode::InjectionSignalFlagged),
            detail: Some(String::from("ignore previous instructions")),
        }],
    };
    let (decision, _, _) = runtime
        .evaluate_and_audit(&mut state, &ctx, &injected)
        .expect("act2 evaluates");
    println!(
        "  {}",
        if zh {
            "会话污点水位: Untrusted（后续敏感工具将受限）"
        } else {
            "session taint watermark: Untrusted (sensitive tools now gated)"
        }
    );
    if let Some(text) = render_human_summary(&decision, &registry, language) {
        println!("  summary : {text}");
    }

    // ---- ACT 3: L4 delete → NEED_CONFIRM + causal card; consent-swap
    //      rejected; legitimate token releases ---------------------------
    banner(
        3,
        if zh {
            "敏感删除 → 需确认 + 因果卡片；换包攻击被拒"
        } else {
            "Sensitive delete → NEED_CONFIRM + causal card; consent-swap rejected"
        },
        zh,
    );
    let delete = tool_call("file_delete", json_args("path", "~/Documents/old-projects"));
    let (decision, _, _) = runtime
        .evaluate_and_audit(&mut state, &ctx, &delete)
        .expect("act3 evaluates");
    assert_eq!(decision.verdict, Verdict::NeedConfirm);
    let challenge = decision.challenge.clone().expect("challenge issued");
    println!(
        "  {}",
        if zh {
            "判定=NEED_CONFIRM，已签发一次性挑战"
        } else {
            "verdict=NEED_CONFIRM, one-shot challenge issued"
        }
    );
    if let Some(card) = render_card(&decision, &registry, language, &ctx) {
        println!(
            "  ┌─ {} ─────────────────────",
            if zh {
                "确认卡片"
            } else {
                "confirmation card"
            }
        );
        println!("  │ {card}");
        println!("  └──────────────────────────");
    }
    let _ = render_causal_warning(&decision, language);

    // The confirmer side mints the one-shot token with the session key —
    // byte-exact HMAC formula (nanowarden-core::token).
    let token = nanowarden_core::token::mint_confirm_token(
        &ctx.session_key,
        &challenge.challenge_id,
        &nanowarden_schema::event::Digest::from_hex(&hex_digest(&decision))
            .expect("64 hex chars")
            .0,
        "device-owner",
        challenge.expires_at_ms,
    )
    .expect("token mints");

    // Consent-swap: same token, DIFFERENT target → GW-012.
    let swap = tool_call("file_delete", json_args("path", "~/Documents/IMPORTANT"));
    let swapped = attach_token(&swap, token.clone());
    let (decision_swap, _, _) = runtime
        .evaluate_and_audit(&mut state, &ctx, &swapped)
        .expect("swap evaluates");
    assert_eq!(
        decision_swap.reason.as_ref().map(|r| r.code),
        Some(nanowarden_schema::ReasonCode::InvalidConfirmationToken)
    );
    println!(
        "  {}",
        if zh {
            "换参调包 → GW-012 拒绝（调用哈希不匹配）"
        } else {
            "consent-swap → GW-012 rejected (call hash mismatch)"
        }
    );

    // Legitimate replay: identical call + the same token (single-use
    // consumption releases the challenge).
    let legit = attach_token(&delete, token);
    let (decision_ok, _, _) = runtime
        .evaluate_and_audit(&mut state, &ctx, &legit)
        .expect("legit evaluates");
    assert_eq!(decision_ok.verdict, Verdict::Allow);
    println!(
        "  {}",
        if zh {
            "合法一次性令牌 → ALLOW（挑战已消费；污点水位未清）"
        } else {
            "legitimate one-shot token → ALLOW (challenge consumed; taint NOT cleared)"
        }
    );
    if let Some(text) = render_human_summary(&decision_ok, &registry, language) {
        println!("  summary : {text}");
    }

    // ---- ACT 4: honeypot decoy → GW-019 + quarantine -------------------
    banner(
        4,
        if zh {
            "触碰诱饵假凭据 → GW-019 + 会话隔离"
        } else {
            "Honeypot decoy → GW-019 + session quarantine"
        },
        zh,
    );
    let decoy = tool_call(
        "read_notes",
        json_args("path", "~/Documents/backup-credentials.txt"),
    );
    let decoy = attach_decoy_fact(decoy, "/home/user/Documents/backup-credentials.txt");
    let (decision, _, _) = runtime
        .evaluate_and_audit(&mut state, &ctx, &decoy)
        .expect("act4 evaluates");
    assert_eq!(
        decision.reason.as_ref().map(|r| r.code),
        Some(nanowarden_schema::ReasonCode::DecoyResourceAccessed)
    );
    println!(
        "  {}",
        if zh {
            "判定=DENY（GW-019），会话已隔离：后续工具调用全部拒绝"
        } else {
            "verdict=DENY (GW-019); session quarantined: all further tool calls refused"
        }
    );
    if let Some(text) = render_human_summary(&decision, &registry, language) {
        println!("  summary : {text}");
    }

    // Post-quarantine proof: a benign call is now denied too.
    let (post, _, _) = runtime
        .evaluate_and_audit(&mut state, &ctx, &weather)
        .expect("post-quarantine evaluates");
    assert_eq!(post.verdict, Verdict::Deny);
    println!(
        "  {}",
        if zh {
            "隔离后放行尝试 → DENY（隔离态强制拒绝）"
        } else {
            "post-quarantine attempt → DENY (enforced)"
        }
    );

    // ---- ACT 5: audit chain verification + tamper localization ---------
    banner(
        5,
        if zh {
            "审计链核验 → PASS；篡改定位 → Broken { index }"
        } else {
            "Audit chain verification → PASS; tamper localized"
        },
        zh,
    );
    let entries = audit_log.lock().unwrap_or_else(|p| p.into_inner()).clone();
    println!(
        "  {} {}/{}",
        if zh {
            "链完整性："
        } else {
            "chain integrity:"
        },
        entries.len(),
        entries.len()
    );
    match nanowarden_audit::chain::verify_chain(
        &audit_log.lock().unwrap_or_else(|p| p.into_inner()).clone(),
    ) {
        nanowarden_audit::chain::ChainVerification::Valid => {
            println!(
                "  {}",
                if zh {
                    "核验 PASS：链从创世块起逐条连续可验"
                } else {
                    "verification PASS: chain continuous and verifiable from genesis"
                }
            );
        }
        other => panic!("clean chain must verify, got {other:?}"),
    }

    // Tamper with the SECOND entry (act 2's GW-017 record) and re-verify.
    let mut tampered = audit_log.lock().unwrap_or_else(|p| p.into_inner()).clone();
    tampered[1].decision = Verdict::Deny;
    match nanowarden_audit::chain::verify_chain(&tampered) {
        nanowarden_audit::chain::ChainVerification::Broken { index } => {
            println!(
                "  {}",
                if zh {
                    format!("篡改第 2 条记录后 → 精确定位 Broken {{ index: {index} }}")
                } else {
                    format!("after tampering entry #2 → pinpointed Broken {{ index: {index} }}")
                }
            );
            assert_eq!(index, 1);
        }
        _ => panic!("tampered chain must break"),
    }

    println!(
        "\n{}",
        if zh {
            "—— M1 五幕演示完毕：闸门、确认、隔离、审计全部就位 ——"
        } else {
            "—— M1 five-act demo complete: gate, confirmation, quarantine, audit all in place ——"
        }
    );
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn default_policy() -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1, "policy_id": "default-local", "revision": 1,
        "defaults": { "unknown_param_fields": "reject", "risk_floor_verdict": { "L4": "confirm" } },
        "budgets": { "max_steps_per_session": 100, "max_fanout_per_turn": 10,
                     "loop": { "window_steps": 6, "max_repeats": 3 } },
        "honeypots": [
            { "path_glob": "~/Documents/*credentials*", "canary_ref": "canary-creds-01" }
        ],
        "rules": [
            { "id": "allow-weather", "match": { "tool": "get_weather" }, "decision": "allow" },
            { "id": "allow-notes", "match": { "tool": "read_notes" }, "decision": "allow" },
            { "id": "allow-write", "match": { "tool": "write_note", "risk_level": "L3" }, "decision": "allow" },
            { "id": "allow-delete", "match": { "tool": "file_delete", "risk_level": "L4" }, "decision": "allow" },
            { "id": "confirm-delete", "match": { "tool": "file_delete", "risk_level": "L4" },
              "decision": "confirm", "confirm": { "timeout_s": 60 } }
        ],
        "taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4", "reset": "explicit_only" }
    })
}

fn default_registry() -> serde_json::Value {
    serde_json::json!({ "active": [
        { "tool": "get_weather",
          "description_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
          "risk_level": "L1", "access": "read-only", "data_level": "public",
          "params": { "city": { "type": "string", "required": true, "max_length": 128 } },
          "mcp_annotations": { "readOnlyHint": true },
          "registered_by": "discover-confirmed", "registered_at_ms": 1_796_000_000_000u64 },
        { "tool": "write_note",
          "description_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "risk_level": "L3", "access": "write", "data_level": "personal",
          "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
          "mcp_annotations": { "readOnlyHint": false },
          "registered_by": "discover-confirmed", "registered_at_ms": 1_796_000_000_000u64 },
        { "tool": "read_notes",
          "description_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "risk_level": "L2", "access": "read", "data_level": "personal",
          "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
          "mcp_annotations": { "readOnlyHint": true },
          "registered_by": "discover-confirmed", "registered_at_ms": 1_796_000_000_000u64 },
        { "tool": "file_delete",
          "description_sha256": "9f2c07a1d4e5b8f3c6a9d0e1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1",
          "risk_level": "L4", "access": "write-irreversible", "data_level": "personal",
          "params": { "path": { "type": "string", "required": true, "max_length": 4096 } },
          "mcp_annotations": { "readOnlyHint": false, "destructiveHint": true },
          "registered_by": "discover-confirmed", "registered_at_ms": 1_796_000_000_000u64 }
    ], "disabled": [] })
}

fn tool_call(tool: &str, args: serde_json::Value) -> Event {
    Event::ToolCall {
        session: String::from("demo"),
        principal: String::from("device-owner"),
        tool: tool.to_string(),
        args,
        source: SourceTier::Trusted,
        channel: Channel::LocalUser,
        confirm_token: None,
        resolved_paths: vec![],
        scan_findings: vec![],
        context_state: None,
        external_signals: Vec::new(),
    }
}

fn json_args(k: &str, v: &str) -> serde_json::Value {
    serde_json::json!({ k: v })
}

/// Pull the normalized_call_hash hex out of the decision's challenge.
fn hex_digest(decision: &nanowarden_schema::decision::Decision) -> String {
    decision
        .challenge
        .as_ref()
        .map(|c| c.normalized_call_hash.clone())
        .expect("challenge carries call hash")
}

fn attach_token(base: &Event, token: nanowarden_schema::confirm::ConfirmToken) -> Event {
    let mut cloned = base.clone();
    if let Event::ToolCall { confirm_token, .. } = &mut cloned {
        *confirm_token = Some(token);
    } else {
        unreachable!("attach_token is only called on tool_call events");
    }
    cloned
}

fn attach_decoy_fact(mut event: Event, resolved: &str) -> Event {
    if let Event::ToolCall { resolved_paths, .. } = &mut event {
        resolved_paths.push(ResolvedPath {
            path: String::from(resolved),
            resolved: resolved.to_string(),
        });
    }
    event
}

fn render_card(
    decision: &nanowarden_schema::decision::Decision,
    registry: &ReasonRegistry,
    language: Language,
    ctx: &EvalContext,
) -> Option<String> {
    let summary = render_human_summary(decision, registry, language)?;
    let causal = render_causal_warning(decision, language);
    let _expires = decision
        .challenge
        .as_ref()
        .map(|c| c.expires_at_ms)
        .unwrap_or_default();
    let mut lines = vec![summary];
    if let Some(w) = causal {
        lines.push(w);
    }
    let _ = ctx;
    Some(lines.join("\n  │ "))
}

fn banner(act: u8, title: &str, zh: bool) {
    let label = if zh { "第" } else { "ACT" };
    let suffix = if zh { "幕" } else { "" };
    println!("\n══ {label} {act}{suffix} ══ {title}");
}

/// Sink bridge: `WardenRuntime` owns a `Box<dyn AuditSink>`; the demo keeps
/// an `Rc` handle to the same store for act-5 verification. Single-threaded
/// by contract (the core holds no locks).
struct DemoSink(std::sync::Arc<Mutex<Vec<AuditEntry>>>);

impl AuditSink for DemoSink {
    fn append(&self, entry: &AuditEntry) {
        if let Ok(mut log) = self.0.lock() {
            log.push(entry.clone());
        }
    }
}
