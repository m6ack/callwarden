//! `warden policy validate | test | backup | rollback` (FR-MODE-09):
//! pre-change validation, offline decision preview (no audit, no tool
//! execution), and immutable-timestamped backup / validated atomic rollback.

use std::io::Write;
use std::path::{Path, PathBuf};

use nanowarden_schema::confirm::ConfirmToken;
use nanowarden_schema::decision::Verdict;
use nanowarden_schema::event::{Channel, Event, SourceTier};
use nanowarden_schema::policy::{HoneypotRule, Policy, PolicyRule, RuleDecision, RuleMatch};
use nanowarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use serde_json::json;

use crate::common::{
    atomic_write, load_policy, load_registry, now_ms, random_bytes, sha256_hex, to_pretty_json,
    CliError, CliResult,
};
use crate::i18n::Lang;

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let Some(sub) = args.first() else {
        return Err(CliError::arg(
            "policy requires a subcommand: validate | test | profile | deny | allow | honeypot | backup | rollback",
        ));
    };
    match sub.as_str() {
        "--help" | "-h" | "help" => {
            println!("{}", lang.pick(HELP_EN, HELP_ZH));
            Ok(0)
        }
        "validate" => validate(&args[1..], lang),
        "test" => test(&args[1..], lang),
        "profile" => profile(&args[1..], lang),
        "deny" => deny(&args[1..], lang),
        "allow" => allow(&args[1..], lang),
        "honeypot" => honeypot(&args[1..], lang),
        "backup" => backup(&args[1..], lang),
        "rollback" => rollback(&args[1..], lang),
        other => Err(CliError::arg(format!(
            "unknown policy subcommand `{other}` (validate|test|profile|deny|allow|honeypot|backup|rollback)"
        ))),
    }
}

fn validate(args: &[String], lang: Lang) -> CliResult {
    let mut policy: Option<PathBuf> = None;
    let mut registry: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(VALIDATE_HELP_EN, VALIDATE_HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--policy requires a value"))?;
                policy = Some(PathBuf::from(value));
                i += 1;
            }
            "--registry" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--registry requires a value"))?;
                registry = Some(PathBuf::from(value));
                i += 1;
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden policy validate --help`)"
                )))
            }
        }
        i += 1;
    }
    let policy_path = policy.ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    let loaded = load_policy(&policy_path).map_err(CliError::fail)?;
    match lang {
        Lang::En => println!(
            "Policy valid: {} revision {} (bottom lines OK)",
            loaded.policy_id, loaded.revision
        ),
        Lang::Zh => println!(
            "策略校验通过：{} 修订 {}（底线校验 OK）",
            loaded.policy_id, loaded.revision
        ),
    }
    if let Some(registry_path) = registry {
        let registry = load_registry(&registry_path).map_err(CliError::fail)?;
        match lang {
            Lang::En => println!(
                "Registry valid: {} active, {} disabled",
                registry.active.len(),
                registry.disabled.len()
            ),
            Lang::Zh => println!(
                "能力清单校验通过：{} 个活跃，{} 个禁用",
                registry.active.len(),
                registry.disabled.len()
            ),
        }
    }
    Ok(0)
}

#[derive(Default)]
struct TestOptions {
    policy: Option<PathBuf>,
    registry: Option<PathBuf>,
    tool: Option<String>,
    args_json: Option<String>,
    source: Option<String>,
    tainted: bool,
    principal: Option<String>,
    json: bool,
}

fn test(args: &[String], lang: Lang) -> CliResult {
    let mut opts = TestOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(TEST_HELP_EN, TEST_HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                opts.policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            "--registry" => {
                opts.registry =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--registry requires a value")
                    })?));
                i += 1;
            }
            "--tool" => {
                opts.tool = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--tool requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            "--args" => {
                opts.args_json = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--args requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            "--source" => {
                opts.source = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--source requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            "--tainted" => opts.tainted = true,
            "--principal" => {
                opts.principal = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--principal requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            "--json" => opts.json = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden policy test --help`)"
                )))
            }
        }
        i += 1;
    }
    let policy_path = opts
        .policy
        .ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    let registry_path = opts
        .registry
        .ok_or_else(|| CliError::arg("--registry <path> is required"))?;
    let tool = opts
        .tool
        .ok_or_else(|| CliError::arg("--tool <name> is required"))?;
    let args_raw = opts
        .args_json
        .ok_or_else(|| CliError::arg("--args '<json>' is required"))?;
    let principal = opts
        .principal
        .unwrap_or_else(|| String::from("device-owner"));
    let (source, source_label) = match opts.source.as_deref().unwrap_or("trusted") {
        "trusted" => (SourceTier::Trusted, "trusted"),
        "semi_trusted" | "semi" => (SourceTier::SemiTrusted, "semi_trusted"),
        "untrusted" => (SourceTier::Untrusted, "untrusted"),
        other => {
            return Err(CliError::arg(format!(
                "unknown --source `{other}` (trusted|semi_trusted|untrusted)"
            )))
        }
    };
    let call_args = nanowarden_schema::parse_strict_json(args_raw.as_bytes())
        .map_err(|e| CliError::arg(format!("--args is not strict JSON: {e}")))?;

    let policy = load_policy(&policy_path).map_err(CliError::fail)?;
    let registry = load_registry(&registry_path).map_err(CliError::fail)?;
    let bundle = CompiledBundle::single(policy, registry.registry);

    let resolved = nanowarden_gateway::host::resolve_path_facts(&call_args);
    let args_text = serde_json::to_string(&call_args).unwrap_or_default();
    let scan_report = nanowarden_scan::scan_input(&args_text);

    let mut state = StateSnapshot {
        session: String::from("policy-test"),
        ..Default::default()
    };
    if opts.tainted {
        // Simulated polluted session: untrusted content arrived via Web
        // three kernel steps before this preview.
        state.version = 3;
        state.taint.tier = SourceTier::Untrusted;
        state.taint.recent_channel = Some(Channel::Web);
        state.taint.taint_step = Some(1);
    }
    let nonce = random_bytes::<16>().map_err(CliError::fail)?;
    let key = random_bytes::<32>().map_err(CliError::fail)?;
    let ctx = EvalContext {
        now_ms: now_ms(),
        nonce,
        session_key: SessionKey(key.to_vec()),
    };
    let event = Event::ToolCall {
        session: String::from("policy-test"),
        principal,
        tool: tool.clone(),
        args: call_args,
        source,
        channel: Channel::LocalUser,
        confirm_token: None::<ConfirmToken>,
        resolved_paths: resolved,
        scan_findings: scan_report.findings,
        context_state: None,
        external_signals: Vec::new(),
    };
    let outcome = nanowarden_core::evaluate(&state, &bundle, &ctx, &event)
        .map_err(|e| CliError::fail(format!("evaluation failed: {e} ({})", e.reason_code())))?;
    let decision = outcome.decision;

    let reason_registry = nanowarden_gateway::mcp::render_registry();
    let render_lang = lang.render();
    let summary =
        nanowarden_ffi::render::render_human_summary(&decision, &reason_registry, render_lang);
    let causal = nanowarden_ffi::render::render_causal_warning(&decision, render_lang);
    let reason_code = decision.reason.as_ref().map(|r| r.code.as_str());
    let how_to_fix = decision.reason.as_ref().and_then(|r| {
        reason_registry
            .codes
            .iter()
            .find(|entry| entry.code == r.code)
            .map(|entry| {
                nanowarden_ffi::render::sanitize_for_human(match lang {
                    Lang::En => entry.how_to_fix_en.as_str(),
                    Lang::Zh => entry.how_to_fix_zh.as_str(),
                })
            })
    });
    let verdict = serde_json::to_value(decision.verdict)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| String::from("unknown"));
    let verdict_label = match (decision.verdict, lang) {
        (Verdict::Allow, Lang::En) => "ALLOW",
        (Verdict::Allow, Lang::Zh) => "放行",
        (Verdict::AllowFlagged, Lang::En) => "ALLOW (flagged)",
        (Verdict::AllowFlagged, Lang::Zh) => "放行（标记）",
        (Verdict::Deny, Lang::En) => "DENY",
        (Verdict::Deny, Lang::Zh) => "拒绝",
        (Verdict::NeedConfirm, Lang::En) => "NEED CONFIRM",
        (Verdict::NeedConfirm, Lang::Zh) => "需人工确认",
    };
    let risk_level = decision
        .summary_facts
        .risk_level
        .and_then(|level| serde_json::to_value(level).ok());
    let canonical_target = decision.summary_facts.canonical_target.clone();

    if opts.json {
        let out = json!({
            "tool": tool,
            "verdict": verdict,
            "verdict_label": verdict_label,
            "reason_code": reason_code,
            "summary": summary,
            "how_to_fix": how_to_fix,
            "causal_warning": causal,
            "risk_level": risk_level,
            "canonical_target": canonical_target,
            "source": source_label,
            "tainted": opts.tainted,
            "executed": false,
            "audit_written": false,
        });
        println!("{}", to_pretty_json(&out));
        return Ok(0);
    }

    println!("{}: {}", lang.pick("Verdict", "裁决"), verdict_label);
    println!("{}: {}", lang.pick("Tool", "工具"), tool);
    if let Some(code) = reason_code {
        println!("{}: {code}", lang.pick("Reason code", "原因码"));
    }
    if let Some(text) = &summary {
        println!("{}: {}", lang.pick("Summary", "摘要"), text);
    }
    if let Some(text) = &how_to_fix {
        println!("{}: {}", lang.pick("How to fix", "修复建议"), text);
    }
    if let Some(text) = &causal {
        println!("{}: {}", lang.pick("Causal warning", "防骗因果警报"), text);
    }
    if let Some(level) = &risk_level {
        println!(
            "{}: {}",
            lang.pick("Risk level", "风险等级"),
            level.as_str().unwrap_or("?")
        );
    }
    if let Some(target) = &canonical_target {
        println!("{}: {target}", lang.pick("Target", "规范化目标"));
    }
    println!(
        "{}: {} · {}: {} · {}: false · {}: false · {}: {}",
        lang.pick("Source", "来源"),
        source_label,
        lang.pick("tainted", "污点模拟"),
        opts.tainted,
        lang.pick("executed", "是否执行"),
        lang.pick("audit written", "写入审计"),
        lang.pick("audit", "审计"),
        lang.pick("not written (preview)", "未写入（预演）")
    );
    Ok(0)
}

const PROFILE_INTERACTIVE: &str = include_str!("../../../policies/personal-assistant-v1.json");
const PROFILE_OBSERVE: &str = include_str!("../../../policies/policy-observe.json");
const PROFILE_STRICT: &str = include_str!("../../../policies/policy-strict.json");
const PROFILE_READONLY: &str = include_str!("../../../policies/policy-readonly.json");

fn profile_policy_bytes(name: &str) -> Option<&'static str> {
    match name {
        "interactive" => Some(PROFILE_INTERACTIVE),
        "observe" => Some(PROFILE_OBSERVE),
        "strict" => Some(PROFILE_STRICT),
        "readonly" => Some(PROFILE_READONLY),
        _ => None,
    }
}

fn profile(args: &[String], lang: Lang) -> CliResult {
    let mut policy: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(PROFILE_HELP_EN, PROFILE_HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            other if !other.starts_with("--") && name.is_none() => {
                name = Some(other.to_string());
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden policy profile --help`)"
                )))
            }
        }
        i += 1;
    }
    let name = name.ok_or_else(|| {
        CliError::arg(
            "usage: warden policy profile <interactive|observe|strict|readonly> [--policy <path>]",
        )
    })?;
    let bytes = profile_policy_bytes(&name).ok_or_else(|| {
        CliError::arg(format!(
            "unknown profile `{name}` (interactive|observe|strict|readonly)"
        ))
    })?;
    let policy_path = policy.ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    nanowarden_schema::parse_and_validate_policy(bytes.as_bytes()).map_err(|e| {
        CliError::fail(format!(
            "built-in profile invalid: {e} ({})",
            e.reason_code()
        ))
    })?;
    create_backup(&policy_path, None)?;
    atomic_write(&policy_path, bytes.as_bytes()).map_err(CliError::fail)?;
    match lang {
        Lang::En => println!(
            "Switched policy profile to `{name}`: {}",
            policy_path.display()
        ),
        Lang::Zh => println!("已切换策略档位到 `{name}`：{}", policy_path.display()),
    }
    Ok(0)
}

fn deny(args: &[String], lang: Lang) -> CliResult {
    mutate_rule(args, lang, RuleDecision::Deny)
}

fn allow(args: &[String], lang: Lang) -> CliResult {
    mutate_rule(args, lang, RuleDecision::Allow)
}

fn mutate_rule(args: &[String], lang: Lang, decision: RuleDecision) -> CliResult {
    let mut policy: Option<PathBuf> = None;
    let mut tool: Option<String> = None;
    let mut resource: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(RULE_HELP_EN, RULE_HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            "--tool" => {
                tool = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--tool requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            "--resource" => {
                resource = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--resource requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            other if !other.starts_with("--") && tool.is_none() => {
                tool = Some(other.to_string());
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden policy --help`)"
                )))
            }
        }
        i += 1;
    }
    let tool = tool.ok_or_else(|| CliError::arg("--tool <name> is required"))?;
    let policy_path = policy.ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    let mut loaded = load_policy(&policy_path).map_err(CliError::fail)?;
    let verb = match decision {
        RuleDecision::Allow => "allow",
        RuleDecision::Deny => "deny",
        RuleDecision::Confirm => "confirm",
    };
    let id = unique_rule_id(&loaded, &format!("{verb}-{tool}"));
    let match_ = RuleMatch {
        tool: Some(tool.clone()),
        resource,
        ..Default::default()
    };
    loaded.rules.push(PolicyRule {
        id,
        match_,
        decision,
        confirm: None,
    });
    save_policy(&policy_path, &loaded, lang, &format!("{verb} {tool}"))
}

fn honeypot(args: &[String], lang: Lang) -> CliResult {
    let mut policy: Option<PathBuf> = None;
    let mut glob: Option<String> = None;
    let mut sub = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HONEYPOT_HELP_EN, HONEYPOT_HELP_ZH));
                return Ok(0);
            }
            "add" => sub = true,
            "--policy" => {
                policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            other if !other.starts_with("--") && !sub && glob.is_none() && other != "add" => {
                glob = Some(other.to_string());
            }
            other if !other.starts_with("--") && sub && glob.is_none() => {
                glob = Some(other.to_string());
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden policy honeypot --help`)"
                )))
            }
        }
        i += 1;
    }
    let glob = glob.ok_or_else(|| {
        CliError::arg("usage: warden policy honeypot add <glob> [--policy <path>]")
    })?;
    let policy_path = policy.ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    let mut loaded = load_policy(&policy_path).map_err(CliError::fail)?;
    if loaded.honeypots.iter().any(|h| h.path_glob == glob) {
        let message = match lang {
            Lang::En => format!("honeypot glob `{glob}` already exists"),
            Lang::Zh => format!("蜜罐路径 `{glob}` 已存在"),
        };
        return Err(CliError::fail(message));
    }
    loaded.honeypots.push(HoneypotRule {
        path_glob: glob.clone(),
        canary_ref: String::from("CANARY_NANOWARDEN_HONEYPOT_01"),
    });
    save_policy(&policy_path, &loaded, lang, &format!("honeypot {glob}"))
}

fn unique_rule_id(policy: &Policy, prefix: &str) -> String {
    if !policy.rules.iter().any(|r| r.id == prefix) {
        return prefix.to_string();
    }
    let mut n = 2u32;
    loop {
        let candidate = format!("{prefix}-{n}");
        if !policy.rules.iter().any(|r| r.id == candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// Backup the current policy, re-validate the modified policy and atomically
/// write it back. This is the shared safety net for `policy deny/allow/honeypot`
/// and `warden cage`.
pub(crate) fn save_policy(
    policy_path: &Path,
    policy: &Policy,
    lang: Lang,
    desc: &str,
) -> CliResult {
    let bytes = serde_json::to_vec_pretty(policy)
        .map_err(|e| CliError::fail(format!("serialize policy: {e}")))?;
    nanowarden_schema::parse_and_validate_policy(&bytes).map_err(|e| {
        CliError::fail(format!(
            "refusing write: modified policy is invalid: {e} ({})",
            e.reason_code()
        ))
    })?;
    create_backup(policy_path, None)?;
    atomic_write(policy_path, &bytes).map_err(CliError::fail)?;
    match lang {
        Lang::En => println!("Policy updated ({desc}): {}", policy_path.display()),
        Lang::Zh => println!("策略已更新（{desc}）：{}", policy_path.display()),
    }
    Ok(0)
}

fn backup(args: &[String], lang: Lang) -> CliResult {
    let mut policy: Option<PathBuf> = None;
    let mut backup_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(BACKUP_HELP_EN, BACKUP_HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            "--backup-dir" => {
                backup_dir =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--backup-dir requires a value")
                    })?));
                i += 1;
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden policy backup --help`)"
                )))
            }
        }
        i += 1;
    }
    let policy_path = policy.ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    let (dest, sha) = create_backup(&policy_path, backup_dir)?;
    match lang {
        Lang::En => println!("Backup created: {}", dest.display()),
        Lang::Zh => println!("备份已创建：{}", dest.display()),
    }
    println!("sha256: {sha}");
    Ok(0)
}

/// Validate the policy and create an immutable timestamped backup
/// (`<stem>.<epoch-ms>.<sha256-prefix>.json`). Shared by `policy backup`
/// and `warden lock` so a lock always leaves a rollback point.
pub(crate) fn create_backup(
    policy_path: &Path,
    backup_dir: Option<PathBuf>,
) -> Result<(PathBuf, String), CliError> {
    // Validate before backing up: never snapshot an invalid policy.
    load_policy(policy_path).map_err(CliError::fail)?;
    let bytes = std::fs::read(policy_path)
        .map_err(|e| CliError::fail(format!("read {}: {e}", policy_path.display())))?;
    let sha = sha256_hex(&bytes);
    let backup_dir = backup_dir.unwrap_or_else(|| {
        policy_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("backups")
    });
    std::fs::create_dir_all(&backup_dir)
        .map_err(|e| CliError::fail(format!("create {}: {e}", backup_dir.display())))?;
    let stem = policy_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("policy");
    let timestamp = now_ms();
    let mut name = format!("{stem}.{timestamp}.{}.json", &sha[..12]);
    let mut counter = 1u32;
    while backup_dir.join(&name).exists() {
        name = format!("{stem}.{timestamp}-{counter}.{}.json", &sha[..12]);
        counter += 1;
    }
    let dest = backup_dir.join(&name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
        .map_err(|e| CliError::fail(format!("create backup {}: {e}", dest.display())))?;
    file.write_all(&bytes)
        .map_err(|e| CliError::fail(format!("write backup {}: {e}", dest.display())))?;
    let _ = file.sync_all();
    Ok((dest, sha))
}

/// Find the most recent validated backup for `policy_path` in its `backups/`
/// directory (newest timestamped filename wins). Errors clearly when none exist.
fn latest_backup(policy_path: &Path) -> Result<PathBuf, CliError> {
    let backups_dir = policy_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("backups");
    let mut latest: Option<PathBuf> = None;
    let entries = std::fs::read_dir(&backups_dir).map_err(|_| {
        let message = format!(
            "no backups found in {} (run `warden policy backup` first)",
            backups_dir.display()
        );
        CliError::fail(message)
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        // Only policy backups (`policy.<ts>.<sha>.json`) are rollback sources;
        // registry backups (`registry-<ts>.json`) live in the same directory.
        let is_policy = path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| stem.starts_with("policy."));
        if !is_policy {
            continue;
        }
        if latest.as_ref().is_none_or(|cur| path > *cur) {
            latest = Some(path);
        }
    }
    let from = latest.ok_or_else(|| {
        let message = format!(
            "no backups found in {} (run `warden policy backup` first)",
            backups_dir.display()
        );
        CliError::fail(message)
    })?;
    Ok(from)
}

fn rollback(args: &[String], lang: Lang) -> CliResult {
    let mut policy: Option<PathBuf> = None;
    let mut from: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(ROLLBACK_HELP_EN, ROLLBACK_HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            "--from" => {
                from = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--from requires a value"))?,
                ));
                i += 1;
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden policy rollback --help`)"
                )))
            }
        }
        i += 1;
    }
    let policy_path = policy.ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    let from_path = match from {
        Some(path) => path,
        None => latest_backup(&policy_path)?,
    };
    let bytes = std::fs::read(&from_path)
        .map_err(|e| CliError::fail(format!("read {}: {e}", from_path.display())))?;
    // The rollback source must itself pass strict + bottom-line validation.
    nanowarden_schema::parse_and_validate_policy(&bytes).map_err(|e| {
        CliError::fail(format!(
            "refusing rollback: {} is not a valid policy: {} ({})",
            from_path.display(),
            e,
            e.reason_code()
        ))
    })?;
    let sha = sha256_hex(&bytes);
    atomic_write(&policy_path, &bytes).map_err(CliError::fail)?;
    match lang {
        Lang::En => println!(
            "Rolled back: {} <- {}",
            policy_path.display(),
            from_path.display()
        ),
        Lang::Zh => println!(
            "已回滚：{} <- {}",
            policy_path.display(),
            from_path.display()
        ),
    }
    println!("sha256: {sha}");
    Ok(0)
}

const HELP_EN: &str = "\
warden policy — validate, preview, switch, tune, back up and roll back policy documents

USAGE:
    warden policy validate --policy <path> [--registry <path>]
    warden policy test --policy <path> --registry <path> --tool <name> --args '<json>'
                       [--source trusted|semi_trusted|untrusted] [--tainted]
                       [--principal <id>] [--json]
    warden policy profile <interactive|observe|strict|readonly> [--policy <path>]
    warden policy deny <tool> [--resource <glob>] [--policy <path>]
    warden policy allow <tool> [--resource <glob>] [--policy <path>]
    warden policy honeypot add <glob> [--policy <path>]
    warden policy backup --policy <path> [--backup-dir <dir>]
    warden policy rollback --policy <path> [--from <backup_file>]";

const HELP_ZH: &str = "\
warden policy — 校验、预演、切档、调规则、备份与回滚策略文档

用法:
    warden policy validate --policy <路径> [--registry <路径>]
    warden policy test --policy <路径> --registry <路径> --tool <工具> --args '<json>'
                       [--source trusted|semi_trusted|untrusted] [--tainted]
                       [--principal <主体>] [--json]
    warden policy profile <interactive|observe|strict|readonly> [--policy <路径>]
    warden policy deny <工具> [--resource <glob>] [--policy <路径>]
    warden policy allow <工具> [--resource <glob>] [--policy <路径>]
    warden policy honeypot add <glob> [--policy <路径>]
    warden policy backup --policy <路径> [--backup-dir <目录>]
    warden policy rollback --policy <路径> [--from <备份文件>]";

const PROFILE_HELP_EN: &str =
    "USAGE: warden policy profile <interactive|observe|strict|readonly> [--policy <path>]";
const PROFILE_HELP_ZH: &str =
    "用法: warden policy profile <interactive|observe|strict|readonly> [--policy <路径>]";
const RULE_HELP_EN: &str =
    "USAGE: warden policy deny|allow <tool> [--resource <glob>] [--policy <path>]";
const RULE_HELP_ZH: &str =
    "用法: warden policy deny|allow <工具> [--resource <glob>] [--policy <路径>]";
const HONEYPOT_HELP_EN: &str = "USAGE: warden policy honeypot add <glob> [--policy <path>]";
const HONEYPOT_HELP_ZH: &str = "用法: warden policy honeypot add <glob> [--policy <路径>]";

const VALIDATE_HELP_EN: &str = "USAGE: warden policy validate --policy <path> [--registry <path>]";
const VALIDATE_HELP_ZH: &str = "用法: warden policy validate --policy <路径> [--registry <路径>]";
const TEST_HELP_EN: &str =
    "USAGE: warden policy test --policy <path> --registry <path> --tool <name> --args '<json>' \
     [--source trusted|semi_trusted|untrusted] [--tainted] [--principal <id>] [--json]";
const TEST_HELP_ZH: &str =
    "用法: warden policy test --policy <路径> --registry <路径> --tool <工具> --args '<json>' \
     [--source trusted|semi_trusted|untrusted] [--tainted] [--principal <主体>] [--json]";
const BACKUP_HELP_EN: &str = "USAGE: warden policy backup --policy <path> [--backup-dir <dir>]";
const BACKUP_HELP_ZH: &str = "用法: warden policy backup --policy <路径> [--backup-dir <目录>]";
const ROLLBACK_HELP_EN: &str =
    "USAGE: warden policy rollback --policy <path> [--from <backup_file>] (omit --from to use the latest backup)";
const ROLLBACK_HELP_ZH: &str =
    "用法: warden policy rollback --policy <路径> [--from <备份文件>]（省略 --from 则回滚到最新备份）";
