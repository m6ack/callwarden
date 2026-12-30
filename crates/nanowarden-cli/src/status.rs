//! `warden status` — one-screen readiness self-check and 7-day audit
//! overview (NR-UX-05).

use std::collections::BTreeMap;
use std::path::PathBuf;

use nanowarden_audit::chain::{verify_chain, ChainVerification};
use nanowarden_schema::audit::AuditEntry;
use nanowarden_schema::decision::Verdict;
use serde_json::json;

use crate::common::{load_policy, load_registry, now_ms, to_pretty_json, CliError, CliResult};
use crate::i18n::Lang;

const WINDOW_DAYS: u64 = 7;

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let mut policy: Option<PathBuf> = None;
    let mut registry: Option<PathBuf> = None;
    let mut audit_log: Option<PathBuf> = None;
    let mut json_output = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HELP_EN, HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            "--registry" => {
                registry =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--registry requires a value")
                    })?));
                i += 1;
            }
            "--audit-log" => {
                audit_log =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--audit-log requires a value")
                    })?));
                i += 1;
            }
            "--json" => json_output = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden status --help`)"
                )))
            }
        }
        i += 1;
    }
    let policy_path = policy.ok_or_else(|| CliError::arg("--policy <path> is required"))?;
    let registry_path = registry.ok_or_else(|| CliError::arg("--registry <path> is required"))?;

    let mut issues: Vec<String> = Vec::new();
    let mut next_steps: Vec<String> = Vec::new();

    // ── Policy ──────────────────────────────────────────────────────────
    let mut policy_json = json!({
        "path": policy_path.display().to_string(),
        "valid": false,
        "policy_id": null,
        "revision": null,
        "error": null,
    });
    let policy_human = match load_policy(&policy_path) {
        Ok(policy) => {
            policy_json["valid"] = json!(true);
            policy_json["policy_id"] = json!(policy.policy_id);
            policy_json["revision"] = json!(policy.revision);
            format!(
                "{} revision {} — {}",
                policy.policy_id,
                policy.revision,
                lang.pick("valid (bottom lines OK)", "有效（底线校验 OK）")
            )
        }
        Err(error) => {
            policy_json["error"] = json!(error);
            issues.push(format!(
                "{}: {error}",
                lang.pick("policy invalid", "策略无效")
            ));
            next_steps.push(format!(
                "{}: warden policy validate --policy {}",
                lang.pick("fix the policy", "修复策略"),
                policy_path.display()
            ));
            format!("{}: {error}", lang.pick("INVALID", "无效"))
        }
    };

    // ── Registry ────────────────────────────────────────────────────────
    let mut registry_json = json!({
        "path": registry_path.display().to_string(),
        "valid": false,
        "active": 0,
        "disabled": 0,
        "risk_levels": { "L1": 0, "L2": 0, "L3": 0, "L4": 0 },
        "error": null,
    });
    let registry_human = match load_registry(&registry_path) {
        Ok(loaded) => {
            let mut l1 = 0usize;
            let mut l2 = 0usize;
            let mut l3 = 0usize;
            let mut l4 = 0usize;
            for cap in &loaded.active {
                match cap.risk_level {
                    nanowarden_schema::policy::RiskLevel::L1 => l1 += 1,
                    nanowarden_schema::policy::RiskLevel::L2 => l2 += 1,
                    nanowarden_schema::policy::RiskLevel::L3 => l3 += 1,
                    nanowarden_schema::policy::RiskLevel::L4 => l4 += 1,
                }
            }
            registry_json["valid"] = json!(true);
            registry_json["active"] = json!(loaded.active.len());
            registry_json["disabled"] = json!(loaded.disabled.len());
            registry_json["risk_levels"] = json!({ "L1": l1, "L2": l2, "L3": l3, "L4": l4 });
            if loaded.active.is_empty() {
                next_steps.push(format!(
                    "{}: warden discover --out .nanowarden/discover-draft.json -- <mcp-cmd>",
                    lang.pick(
                        "registry has 0 active tools — run discovery",
                        "清单尚无活跃工具——请运行 discover"
                    )
                ));
            }
            format!(
                "{} — {} {} (L1: {l1} · L2: {l2} · L3: {l3} · L4: {l4}), {} {}",
                lang.pick("valid", "有效"),
                loaded.active.len(),
                lang.pick("active", "活跃"),
                loaded.disabled.len(),
                lang.pick("disabled", "禁用")
            )
        }
        Err(error) => {
            registry_json["error"] = json!(error);
            issues.push(format!(
                "{}: {error}",
                lang.pick("registry invalid", "能力清单无效")
            ));
            next_steps.push(format!(
                "{}: warden discover approve --draft <draft> --out {} --yes",
                lang.pick("rebuild the registry", "重建能力清单"),
                registry_path.display()
            ));
            format!("{}: {error}", lang.pick("INVALID", "无效"))
        }
    };

    // ── Audit log (optional, 7-day window + whole-chain verification) ────
    let mut audit_json = json!({
        "path": audit_log.as_ref().map(|p| p.display().to_string()),
        "present": false,
        "entries_total": 0,
        "window_days": WINDOW_DAYS,
        "window_total": 0,
        "allow": 0,
        "deny": 0,
        "need_confirm": 0,
        "top_reasons": [],
        "chain": "not_checked",
        "broken_index": null,
        "error": null,
    });
    let mut audit_present = false;
    let mut audit_chain = String::from("not_checked");
    let mut audit_entries_total = 0usize;
    let mut audit_window_total = 0usize;
    let mut audit_allow = 0usize;
    let mut audit_deny = 0usize;
    let mut audit_need_confirm = 0usize;
    let mut audit_top: Vec<(String, usize)> = Vec::new();
    let mut audit_broken: Option<usize> = None;
    let mut audit_error: Option<String> = None;

    if let Some(path) = &audit_log {
        if path.exists() {
            audit_present = true;
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    let mut entries: Vec<AuditEntry> = Vec::new();
                    let mut parse_error: Option<String> = None;
                    for (line_index, line) in content.lines().enumerate() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<AuditEntry>(line) {
                            Ok(entry) => entries.push(entry),
                            Err(e) => {
                                parse_error = Some(format!("line {}: {e}", line_index + 1));
                                break;
                            }
                        }
                    }
                    if let Some(error) = parse_error {
                        audit_chain = String::from("invalid");
                        audit_error = Some(error.clone());
                        issues.push(format!(
                            "{}: {error}",
                            lang.pick("audit log parse error", "审计日志解析错误")
                        ));
                    } else {
                        audit_entries_total = entries.len();
                        match verify_chain(&entries) {
                            ChainVerification::Valid => audit_chain = String::from("valid"),
                            ChainVerification::Broken { index } => {
                                audit_chain = String::from("broken");
                                audit_broken = Some(index);
                                issues.push(format!(
                                    "{} #{index}",
                                    lang.pick("audit chain broken at entry", "审计链断裂于条目")
                                ));
                            }
                        }
                        let cutoff = now_ms().saturating_sub(WINDOW_DAYS * 24 * 3600 * 1000);
                        let mut reason_counts: BTreeMap<String, usize> = BTreeMap::new();
                        for entry in entries.iter().filter(|e| e.ts_ms >= cutoff) {
                            audit_window_total += 1;
                            match entry.decision {
                                Verdict::Allow | Verdict::AllowFlagged => audit_allow += 1,
                                Verdict::Deny => audit_deny += 1,
                                Verdict::NeedConfirm => audit_need_confirm += 1,
                            }
                            if let Some(code) = entry.reason_code {
                                *reason_counts.entry(code.as_str().to_string()).or_insert(0) += 1;
                            }
                        }
                        let mut sorted: Vec<(String, usize)> = reason_counts.into_iter().collect();
                        sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        sorted.truncate(5);
                        audit_top = sorted;
                    }
                }
                Err(e) => {
                    audit_chain = String::from("invalid");
                    audit_error = Some(format!("read: {e}"));
                    issues.push(format!(
                        "{}: {e}",
                        lang.pick("audit log unreadable", "审计日志无法读取")
                    ));
                }
            }
        } else {
            next_steps.push(format!(
                "{}: {}",
                lang.pick(
                    "audit log not created yet (optional)",
                    "审计日志尚未生成（可选）"
                ),
                path.display()
            ));
        }
    }

    let top_json: Vec<serde_json::Value> = audit_top
        .iter()
        .map(|(code, count)| json!({ "code": code, "count": count }))
        .collect();
    audit_json["present"] = json!(audit_present);
    audit_json["entries_total"] = json!(audit_entries_total);
    audit_json["window_total"] = json!(audit_window_total);
    audit_json["allow"] = json!(audit_allow);
    audit_json["deny"] = json!(audit_deny);
    audit_json["need_confirm"] = json!(audit_need_confirm);
    audit_json["top_reasons"] = json!(top_json);
    audit_json["chain"] = json!(audit_chain);
    audit_json["broken_index"] = json!(audit_broken);
    audit_json["error"] = json!(audit_error);

    let ready = issues.is_empty();

    if json_output {
        let output = json!({
            "mode": "local",
            "policy": policy_json,
            "registry": registry_json,
            "audit": audit_json,
            "ready": ready,
            "issues": issues,
            "next_steps": next_steps,
        });
        println!("{}", to_pretty_json(&output));
        return Ok(if ready { 0 } else { 1 });
    }

    println!(
        "NanoWarden status — {}",
        lang.pick("local mode", "本地模式")
    );
    println!(
        "{}: {} — {policy_human}",
        lang.pick("Policy", "策略"),
        policy_path.display()
    );
    println!(
        "{}: {} — {registry_human}",
        lang.pick("Registry", "能力清单"),
        registry_path.display()
    );
    match &audit_log {
        Some(path) if audit_present => {
            println!("{}: {}", lang.pick("Audit", "审计"), path.display());
            let window_label = format!("{WINDOW_DAYS} {}", lang.pick("days", "天"));
            println!(
                "  {}: {} | {} {}: {} ({}: {audit_allow} · {}: {audit_deny} · {}: {audit_need_confirm})",
                lang.pick("entries", "条目"),
                audit_entries_total,
                lang.pick("last", "近"),
                window_label,
                audit_window_total,
                lang.pick("allow", "放行"),
                lang.pick("deny", "拦截"),
                lang.pick("need_confirm", "需确认"),
            );
            if !audit_top.is_empty() {
                let rendered: Vec<String> = audit_top
                    .iter()
                    .map(|(code, count)| format!("{code} x{count}"))
                    .collect();
                println!(
                    "  {}: {}",
                    lang.pick("top reason codes", "Top 原因码"),
                    rendered.join(", ")
                );
            }
            let chain_text = if let Some(index) = audit_broken {
                format!("{} #{index}", lang.pick("Broken at entry", "断裂于条目"))
            } else if audit_chain == "valid" {
                String::from("Valid")
            } else {
                audit_chain.clone()
            };
            println!("  {}: {chain_text}", lang.pick("hash chain", "哈希链校验"));
        }
        Some(path) => {
            println!(
                "{}: {} ({})",
                lang.pick("Audit", "审计"),
                path.display(),
                lang.pick("not found — optional", "未找到——可选")
            );
        }
        None => {
            println!(
                "{}: {}",
                lang.pick("Audit", "审计"),
                lang.pick("not configured (optional)", "未配置（可选）")
            );
        }
    }
    if !issues.is_empty() {
        println!("{}:", lang.pick("Issues", "问题"));
        for issue in &issues {
            println!("  - {issue}");
        }
    }
    if !next_steps.is_empty() {
        println!("{}:", lang.pick("Next steps", "下一步"));
        for step in &next_steps {
            println!("  - {step}");
        }
    }
    println!(
        "{}: {}",
        lang.pick("Conclusion", "自检结论"),
        if ready {
            lang.pick("READY", "就绪")
        } else {
            lang.pick("NOT READY", "未就绪")
        }
    );
    Ok(if ready { 0 } else { 1 })
}

const HELP_EN: &str = "\
warden status — one-screen readiness and 7-day audit overview

USAGE:
    warden status --policy <path> --registry <path> [--audit-log <path>] [--json]";

const HELP_ZH: &str = "\
warden status — 一屏就绪自检与近 7 天审计总览

用法:
    warden status --policy <路径> --registry <路径> [--audit-log <路径>] [--json]";
