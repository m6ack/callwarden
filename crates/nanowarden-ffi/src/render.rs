//! Edge-side bilingual human renderer (NR-I18N-01, FR-CONF-08/11).
//!
//! The core is 100 % language-neutral; THIS layer (and only this layer)
//! turns `reason { code, params }` + `summary_facts` + `causal_context`
//! into short human sentences using the loaded `ReasonRegistry`
//! (`specs/reason-codes-v1.json`). Every string passes through the
//! sanitizer: ASCII control characters are stripped (spaces kept) and
//! Unicode BiDi overrides are removed — a hostile reason parameter can
//! never redraw the confirmation card. Raw JSON is never shown to humans.

use nanowarden_schema::decision::{Decision, ReasonParam, Verdict};
use nanowarden_schema::reason::{ReasonCode, ReasonRegistry};

/// Output language (NR-I18N-01: en/zh with CLI switching).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    En,
    Zh,
}

/// Strip ASCII control characters (keeping regular spaces, tabs allowed
/// only as single spaces) and Unicode BiDi direction-override characters
/// (U+202A..=U+202E, U+2066..=U+2069, U+200E/200F, plus the zero-width
/// family the scan layer also targets).
pub fn sanitize_for_human(text: &str) -> String {
    text.chars()
        .filter(|c| {
            let scalar = *c as u32;
            let bidi_override = (0x202A..=0x202E).contains(&scalar)
                || (0x2066..=0x2069).contains(&scalar)
                || scalar == 0x200E
                || scalar == 0x200F;
            let ascii_control = scalar < 0x20 && *c != ' ';
            let stray = matches!(scalar, 0x7F | 0x200B | 0x200C | 0x200D | 0xFEFF | 0x2060);
            !bidi_override && !ascii_control && !stray
        })
        .collect()
}

/// Interpolate `{name}` params into a registry template. Unknown params
/// stay as-is; values are sanitized before insertion.
fn interpolate(
    template: &str,
    params: Option<&std::collections::BTreeMap<String, ReasonParam>>,
) -> String {
    let mut out = template.to_string();
    if let Some(params) = params {
        for (key, value) in params {
            let rendered = match value {
                ReasonParam::Str(s) => sanitize_for_human(s),
                ReasonParam::Num(n) => n.to_string(),
                ReasonParam::Bool(b) => b.to_string(),
            };
            out = out.replace(&format!("{{{key}}}"), &rendered);
        }
    }
    out
}

/// Render the short human sentence for a decision's reason code.
/// Returns `None` for plain Allow (nothing to explain) or unknown codes.
pub fn render_human_summary(
    decision: &Decision,
    registry: &ReasonRegistry,
    language: Language,
) -> Option<String> {
    let reason = decision.reason.as_ref()?;
    let entry = registry.codes.iter().find(|e| e.code == reason.code)?;
    let (sentence_tpl, fix_tpl) = match language {
        Language::En => (entry.en.as_str(), entry.how_to_fix_en.as_str()),
        Language::Zh => (entry.zh.as_str(), entry.how_to_fix_zh.as_str()),
    };
    // Fallback fill: templates like “需要人工确认（{risk_level})” reference
    // facts the core carries in `summary_facts` even when `reason.params`
    // omits them — inject {risk_level}/{tool} from summary_facts so no
    // naked `{...}` placeholder ever reaches a human (FR-CONF-08).
    let mut effective = reason.params.clone().unwrap_or_default();
    effective
        .entry(String::from("risk_level"))
        .or_insert_with(|| {
            decision
                .summary_facts
                .risk_level
                .map(|r| ReasonParam::Str(format!("{r:?}")))
                .unwrap_or(ReasonParam::Str(String::from("N/A")))
        });
    effective
        .entry(String::from("tool"))
        .or_insert_with(|| ReasonParam::Str(sanitize_for_human(&decision.summary_facts.tool)));
    let sentence = sanitize_for_human(&interpolate(sentence_tpl, Some(&effective)));
    let how_to_fix = sanitize_for_human(fix_tpl);
    let mut out = sentence;
    if decision.verdict.requires_reason() || decision.verdict == Verdict::AllowFlagged {
        out.push(' ');
        out.push_str(&how_to_fix);
    }
    Some(out)
}

/// Render the FR-CONF-11 causal warning line shown on confirmation cards,
/// e.g. “2 steps ago, untrusted input via Web entered the session → this
/// is a sensitive action”. `None` when no causal context exists.
pub fn render_causal_warning(decision: &Decision, language: Language) -> Option<String> {
    let causal = decision.summary_facts.causal_context.as_ref()?;
    let tool = sanitize_for_human(&decision.summary_facts.tool);
    Some(match language {
        Language::En => format!(
            "Causal warning: {} step(s) ago, untrusted input via {} entered this session → \
             the sensitive action `{}` is about to run. Why this card appeared is stated above; \
             approve only if you understand the chain.",
            causal.steps_ago,
            causal.recent_channel.as_str(),
            tool
        ),
        Language::Zh => format!(
            "防骗提示：{} 步之前，经 {} 通道的不可信输入进入了本会话 → 即将执行敏感操作 `{}`。\
             请先弄清这条链路再批准。",
            causal.steps_ago,
            causal.recent_channel.as_str(),
            tool
        ),
    })
}

/// One rendered confirmation card: summary sentence, causal warning and
/// challenge facts (what will run, until when). Everything sanitized.
pub struct ConfirmationCard {
    pub summary: String,
    pub causal_warning: Option<String>,
    pub challenge_line: String,
}

/// Build the confirmation card for a `need_confirm` decision
/// (FR-CONF-08: never raw JSON; FR-CONF-11: causal warning included).
pub fn render_confirmation_card(
    decision: &Decision,
    registry: &ReasonRegistry,
    language: Language,
    expires_at_ms: u64,
) -> Option<ConfirmationCard> {
    if decision.verdict != nanowarden_schema::decision::Verdict::NeedConfirm {
        return None;
    }
    let summary = render_human_summary(decision, registry, language)?;
    let causal_warning = render_causal_warning(decision, language);
    let challenge_line = match language {
        Language::En => format!(
            "Challenge {} expires at epoch-ms {} (single use, bound to this exact call).",
            decision
                .challenge
                .as_ref()
                .map(|c| c.challenge_id.as_str())
                .unwrap_or("<none>"),
            expires_at_ms
        ),
        Language::Zh => format!(
            "挑战 {} 于纪元毫秒 {} 过期（一次性，绑定本次精确调用）。",
            decision
                .challenge
                .as_ref()
                .map(|c| c.challenge_id.as_str())
                .unwrap_or("<none>"),
            expires_at_ms
        ),
    };
    Some(ConfirmationCard {
        summary,
        causal_warning,
        challenge_line,
    })
}

/// Reason code accessor used by FFI error JSON assembly.
pub fn reason_code_str(code: &ReasonCode) -> &'static str {
    code.as_str()
}
