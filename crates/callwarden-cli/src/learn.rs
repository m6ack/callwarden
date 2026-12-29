//! `warden learn` / `warden lock` (FR-POL-07): observation-driven
//! least-privilege policy synthesis and safe locked rollout.
//!
//! `learn` turns a gateway `--observe-log` JSONL stream into a validated
//! `policy-v1` draft that only allows the tools (and, for path-taking
//! tools, the resolved directory prefixes) that were actually observed in
//! allowed calls. Denied / honeypot / tainted records never become
//! permissions. `lock` re-validates the draft, shows a concise diff
//! against the live policy, backs the live policy up first, and atomically
//! switches it over with a one-command rollback hint.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use callwarden_schema::policy::{
    Budgets, ConfirmConfig, Policy, PolicyRule, RiskFloorVerdict, RiskLevel, RuleDecision,
    RuleMatch, UnknownParamFields,
};
use serde_json::{json, Value};

use crate::common::{
    atomic_write, format_utc, load_policy, load_registry, to_pretty_json, CliError, CliResult,
};
use crate::i18n::Lang;
use crate::init::EMBEDDED_POLICY;

// ─── Observation log parsing ────────────────────────────────────────────

#[derive(Debug, serde::Deserialize)]
struct ObserveEntry {
    v: u32,
    #[serde(default)]
    ts_ms: u64,
    tool: String,
    #[serde(default)]
    risk_level: Option<String>,
    verdict: String,
    #[serde(default)]
    reason_code: Option<String>,
    #[serde(default)]
    dir_prefixes: Vec<String>,
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    step_in_session: u64,
}

fn load_observe_log(path: &Path) -> Result<Vec<ObserveEntry>, CliError> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| CliError::fail(format!("read observe log {}: {e}", path.display())))?;
    let mut entries = Vec::new();
    for (index, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_no = index + 1;
        let value = callwarden_schema::parse_strict_json(line.as_bytes()).map_err(|e| {
            CliError::fail(format!(
                "observe log {} line {line_no}: strict JSON: {e}",
                path.display()
            ))
        })?;
        let entry: ObserveEntry = serde_json::from_value(value).map_err(|e| {
            CliError::fail(format!(
                "observe log {} line {line_no}: invalid entry: {e}",
                path.display()
            ))
        })?;
        if entry.v != 1 {
            return Err(CliError::fail(format!(
                "observe log {} line {line_no}: unsupported entry version {}",
                path.display(),
                entry.v
            )));
        }
        if entry.tool.trim().is_empty() {
            return Err(CliError::fail(format!(
                "observe log {} line {line_no}: empty tool name",
                path.display()
            )));
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// Only genuine allowed observations may become permissions: never a
/// denied call, a confirmation hold, or a honeypot trip (`GW-019`).
fn is_accepted(entry: &ObserveEntry) -> bool {
    let allowed = entry.verdict == "allow" || entry.verdict == "allow_flagged";
    let not_honeypot = entry.reason_code.as_deref() != Some("GW-019");
    allowed && not_honeypot
}

// ─── learn subcommand ───────────────────────────────────────────────────

struct LearnOptions {
    observe_log: PathBuf,
    registry: PathBuf,
    out: PathBuf,
    base_policy: Option<PathBuf>,
    headroom: f64,
    min_steps: u64,
    policy_id: Option<String>,
    json: bool,
}

struct SummaryOptions {
    observe_log: PathBuf,
    registry: Option<PathBuf>,
    out: PathBuf,
    json: bool,
}

pub fn run_learn(args: &[String], lang: Lang) -> CliResult {
    let mut observe_log: Option<PathBuf> = None;
    let mut registry: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut base_policy: Option<PathBuf> = None;
    let mut headroom = 1.5f64;
    let mut min_steps = 10u64;
    let mut policy_id: Option<String> = None;
    let mut json_output = false;
    let mut summary = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(LEARN_HELP_EN, LEARN_HELP_ZH));
                return Ok(0);
            }
            "--observe-log" => {
                observe_log =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--observe-log requires a value")
                    })?));
                i += 1;
            }
            "--registry" => {
                registry =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--registry requires a value")
                    })?));
                i += 1;
            }
            "--out" => {
                out = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--out requires a value"))?,
                ));
                i += 1;
            }
            "--base-policy" => {
                base_policy =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--base-policy requires a value")
                    })?));
                i += 1;
            }
            "--headroom" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--headroom requires a value"))?;
                let parsed: f64 = raw.parse().map_err(|_| {
                    CliError::arg(format!("--headroom requires a number, got `{raw}`"))
                })?;
                if !parsed.is_finite() || parsed <= 0.0 {
                    return Err(CliError::arg("--headroom must be a positive number"));
                }
                headroom = parsed;
                i += 1;
            }
            "--min-steps" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--min-steps requires a value"))?;
                let parsed: u64 = raw.parse().map_err(|_| {
                    CliError::arg(format!(
                        "--min-steps requires a non-negative integer, got `{raw}`"
                    ))
                })?;
                min_steps = parsed;
                i += 1;
            }
            "--policy-id" => {
                policy_id = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy-id requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            "--summary" => summary = true,
            "--json" => json_output = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden learn --help`)"
                )))
            }
        }
        i += 1;
    }
    let observe_log =
        observe_log.ok_or_else(|| CliError::arg("--observe-log <path> is required"))?;
    if summary {
        let opts = SummaryOptions {
            observe_log,
            registry,
            out: out.unwrap_or_else(|| PathBuf::from("draft-policy.json")),
            json: json_output,
        };
        return learn_summary(&opts, lang);
    }
    let opts = LearnOptions {
        observe_log,
        registry: registry.ok_or_else(|| CliError::arg("--registry <path> is required"))?,
        out: out.ok_or_else(|| CliError::arg("--out <draft_policy.json> is required"))?,
        base_policy,
        headroom,
        min_steps,
        policy_id,
        json: json_output,
    };
    learn(&opts, lang)
}

fn learn_summary(opts: &SummaryOptions, lang: Lang) -> CliResult {
    let entries = load_observe_log(&opts.observe_log)?;
    let mut registry_risks: BTreeMap<String, String> = BTreeMap::new();
    if let Some(registry_path) = &opts.registry {
        let loaded = load_registry(registry_path).map_err(CliError::fail)?;
        for capability in &loaded.active {
            registry_risks.insert(
                capability.tool.clone(),
                risk_level_str(capability.risk_level).to_string(),
            );
        }
    }
    let total = entries.len();
    let mut allow = 0usize;
    let mut allow_flagged = 0usize;
    let mut deny = 0usize;
    let mut need_confirm = 0usize;
    let mut honeypot_probes = 0usize;
    let mut accepted = 0usize;
    let mut start_ms: Option<u64> = None;
    let mut end_ms: Option<u64> = None;
    struct ToolStat {
        risk: String,
        calls: usize,
        allow: usize,
        allow_flagged: usize,
        deny: usize,
        need_confirm: usize,
    }
    let mut tool_stats: BTreeMap<String, ToolStat> = BTreeMap::new();
    let mut risk_counts: BTreeMap<String, usize> = BTreeMap::new();
    for key in ["L1", "L2", "L3", "L4", "unknown"] {
        risk_counts.insert(String::from(key), 0);
    }
    for entry in &entries {
        start_ms = Some(match start_ms {
            Some(current) => current.min(entry.ts_ms),
            None => entry.ts_ms,
        });
        end_ms = Some(match end_ms {
            Some(current) => current.max(entry.ts_ms),
            None => entry.ts_ms,
        });
        if is_accepted(entry) {
            accepted += 1;
        }
        if entry.reason_code.as_deref() == Some("GW-019") {
            honeypot_probes += 1;
        }
        match entry.verdict.as_str() {
            "allow" => allow += 1,
            "allow_flagged" => allow_flagged += 1,
            "deny" => deny += 1,
            "need_confirm" => need_confirm += 1,
            _ => {}
        }
        let risk = entry
            .risk_level
            .clone()
            .or_else(|| registry_risks.get(&entry.tool).cloned())
            .unwrap_or_else(|| String::from("unknown"));
        let normalized_risk = if matches!(risk.as_str(), "L1" | "L2" | "L3" | "L4") {
            risk.clone()
        } else {
            String::from("unknown")
        };
        *risk_counts.entry(normalized_risk.clone()).or_insert(0) += 1;
        let stat = tool_stats
            .entry(entry.tool.clone())
            .or_insert_with(|| ToolStat {
                risk: normalized_risk,
                calls: 0,
                allow: 0,
                allow_flagged: 0,
                deny: 0,
                need_confirm: 0,
            });
        stat.calls += 1;
        match entry.verdict.as_str() {
            "allow" => stat.allow += 1,
            "allow_flagged" => stat.allow_flagged += 1,
            "deny" => stat.deny += 1,
            "need_confirm" => stat.need_confirm += 1,
            _ => {}
        }
    }
    let excluded = total - accepted;
    let mut ordered_tools: Vec<(&String, &ToolStat)> = tool_stats.iter().collect();
    ordered_tools.sort_by(|(name_a, stat_a), (name_b, stat_b)| {
        stat_b
            .calls
            .cmp(&stat_a.calls)
            .then_with(|| name_a.cmp(name_b))
    });
    let by_tool: Vec<Value> = ordered_tools
        .iter()
        .map(|(tool, stat)| {
            json!({
                "tool": tool,
                "risk_level": stat.risk,
                "calls": stat.calls,
                "allow": stat.allow,
                "allow_flagged": stat.allow_flagged,
                "deny": stat.deny,
                "need_confirm": stat.need_confirm,
            })
        })
        .collect();
    let registry_label = opts
        .registry
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| String::from("<registry.json>"));
    let out_label = opts.out.display().to_string();
    let observe_label = opts.observe_log.display().to_string();
    let next_command = format!(
        "warden learn --observe-log {observe_label} --registry {registry_label} --out {out_label} && warden lock --draft {out_label} --policy <live_policy.json>"
    );
    let start_utc = start_ms.map(format_utc);
    let end_utc = end_ms.map(format_utc);
    let by_risk_json = json!({
        "L1": risk_counts.get("L1").copied().unwrap_or(0),
        "L2": risk_counts.get("L2").copied().unwrap_or(0),
        "L3": risk_counts.get("L3").copied().unwrap_or(0),
        "L4": risk_counts.get("L4").copied().unwrap_or(0),
        "unknown": risk_counts.get("unknown").copied().unwrap_or(0),
    });
    if opts.json {
        let out = json!({
            "ok": true,
            "mode": "summary",
            "observe_log": observe_label,
            "time_range": {
                "start_ms": start_ms,
                "end_ms": end_ms,
                "start": start_utc,
                "end": end_utc,
            },
            "total_calls": total,
            "verdicts": {
                "allow": allow,
                "allow_flagged": allow_flagged,
                "deny": deny,
                "need_confirm": need_confirm,
            },
            "by_tool": by_tool,
            "by_risk_level": by_risk_json,
            "filtered": {
                "excluded_total": excluded,
                "learnable": accepted,
                "honeypot_probes": honeypot_probes,
                "denied": deny,
                "need_confirm": need_confirm,
            },
            "filtered_attack_or_honeypot": excluded,
            "next_command": next_command,
        });
        println!("{}", to_pretty_json(&out));
        return Ok(0);
    }
    let range_text = match (&start_utc, &end_utc) {
        (Some(start), Some(end)) => format!("{start} → {end}"),
        _ => String::from(lang.pick("(no timestamps)", "（无时间戳）")),
    };
    match lang {
        Lang::En => {
            println!("Observation summary — {}", opts.observe_log.display());
            println!("  Time range: {range_text}");
            println!(
                "  Total calls: {total} (allow {allow} · allow_flagged {allow_flagged} · deny {deny} · need_confirm {need_confirm})"
            );
            println!("  Top tools:");
            if ordered_tools.is_empty() {
                println!("    (none)");
            }
            for (tool, stat) in &ordered_tools {
                println!(
                    "    - {tool} [{}]: {} call(s) (allow {} · deny {} · need_confirm {})",
                    stat.risk, stat.calls, stat.allow, stat.deny, stat.need_confirm
                );
            }
            println!(
                "  By risk level: L1 {} · L2 {} · L3 {} · L4 {} · unknown {}",
                by_risk_json["L1"],
                by_risk_json["L2"],
                by_risk_json["L3"],
                by_risk_json["L4"],
                by_risk_json["unknown"]
            );
            println!(
                "  Filtered attack/honeypot probes: {excluded} excluded (honeypot {honeypot_probes} · denied {deny} · need_confirm {need_confirm}; learnable {accepted})"
            );
            println!("  Next: {next_command}");
        }
        Lang::Zh => {
            println!("观察摘要 — {}", opts.observe_log.display());
            println!("  时间范围：{range_text}");
            println!(
                "  调用总数：{total}（放行 {allow} · 标记放行 {allow_flagged} · 拦截 {deny} · 需确认 {need_confirm}）"
            );
            println!("  按工具统计（Top）：");
            if ordered_tools.is_empty() {
                println!("    （无）");
            }
            for (tool, stat) in &ordered_tools {
                println!(
                    "    - {tool} [{}]：{} 次（放行 {} · 拦截 {} · 需确认 {}）",
                    stat.risk, stat.calls, stat.allow, stat.deny, stat.need_confirm
                );
            }
            println!(
                "  按风险等级：L1 {} · L2 {} · L3 {} · L4 {} · 未知 {}",
                by_risk_json["L1"],
                by_risk_json["L2"],
                by_risk_json["L3"],
                by_risk_json["L4"],
                by_risk_json["unknown"]
            );
            println!(
                "  已自动过滤攻击/蜜罐试探：排除 {excluded} 条（蜜罐 {honeypot_probes} · 拦截 {deny} · 需确认 {need_confirm}；可学习 {accepted}）"
            );
            println!("  下一步：{next_command}");
        }
    }
    Ok(0)
}

fn learn(opts: &LearnOptions, lang: Lang) -> CliResult {
    let (base, base_label) = match &opts.base_policy {
        Some(path) => {
            let loaded = load_policy(path).map_err(CliError::fail)?;
            (loaded, path.display().to_string())
        }
        None => {
            let loaded = callwarden_schema::parse_and_validate_policy(EMBEDDED_POLICY.as_bytes())
                .map_err(|e| CliError::fail(format!("embedded default policy: {e}")))?;
            (loaded, String::from("embedded:personal-assistant-v1"))
        }
    };
    let registry = load_registry(&opts.registry).map_err(CliError::fail)?;
    let cap_risk: BTreeMap<String, RiskLevel> = registry
        .active
        .iter()
        .map(|capability| (capability.tool.clone(), capability.risk_level))
        .collect();

    let entries = load_observe_log(&opts.observe_log)?;
    let total = entries.len();
    let accepted: Vec<&ObserveEntry> = entries.iter().filter(|e| is_accepted(e)).collect();
    let accepted_count = accepted.len();
    let excluded_count = total - accepted_count;
    if accepted_count == 0 {
        return Err(CliError::fail(format!(
            "no allowed observation samples in {} — refusing to generate a policy draft \
             (only allow / allow_flagged entries that did not trip a honeypot are learnable)",
            opts.observe_log.display()
        )));
    }

    let mut observed_allowed_tools: BTreeSet<String> = BTreeSet::new();
    let mut skipped_unregistered: BTreeSet<String> = BTreeSet::new();
    let mut hosts_all: BTreeSet<String> = BTreeSet::new();
    struct ToolLearn {
        risk: RiskLevel,
        prefixes: BTreeSet<String>,
        hosts: BTreeSet<String>,
        samples: usize,
    }
    let mut tool_groups: BTreeMap<String, ToolLearn> = BTreeMap::new();
    for entry in &accepted {
        observed_allowed_tools.insert(entry.tool.clone());
        let Some(&risk) = cap_risk.get(&entry.tool) else {
            skipped_unregistered.insert(entry.tool.clone());
            continue;
        };
        let group = tool_groups
            .entry(entry.tool.clone())
            .or_insert_with(|| ToolLearn {
                risk,
                prefixes: BTreeSet::new(),
                hosts: BTreeSet::new(),
                samples: 0,
            });
        group.samples += 1;
        for prefix in &entry.dir_prefixes {
            if let Some(cleaned) = clean_prefix(prefix) {
                group.prefixes.insert(cleaned);
            }
        }
        for host in &entry.hosts {
            if !host.is_empty() {
                group.hosts.insert(host.clone());
                hosts_all.insert(host.clone());
            }
        }
    }
    if tool_groups.is_empty() {
        return Err(CliError::fail(
            "no observed allowed tool matches an active registry entry — nothing to learn",
        ));
    }

    let confirm_timeout_s = base
        .rules
        .iter()
        .filter(|rule| rule.decision == RuleDecision::Confirm)
        .filter_map(|rule| rule.confirm.map(|confirm| confirm.timeout_s))
        .max()
        .unwrap_or(60)
        .max(10);

    let mut rule_seq = 0usize;
    let mut next_rule_id = |kind: &str, tool: &str| -> String {
        rule_seq += 1;
        let candidate = format!("learn-{kind}-{}-{rule_seq}", sanitize_rule_part(tool));
        candidate.chars().take(64).collect()
    };

    let mut learned_rules: Vec<PolicyRule> = Vec::new();
    let mut tool_summaries: Vec<Value> = Vec::new();
    let mut learned_tool_names: Vec<String> = Vec::new();
    for (tool, group) in &tool_groups {
        learned_tool_names.push(tool.clone());
        let resources: Vec<String> = group
            .prefixes
            .iter()
            .map(|prefix| glob_for_prefix(prefix))
            .collect();
        let mut rule_ids: Vec<String> = Vec::new();
        let matches: Vec<RuleMatch> = if resources.is_empty() {
            vec![RuleMatch {
                tool: Some(tool.clone()),
                ..Default::default()
            }]
        } else {
            resources
                .iter()
                .map(|resource| RuleMatch {
                    tool: Some(tool.clone()),
                    resource: Some(resource.clone()),
                    ..Default::default()
                })
                .collect()
        };
        for rule_match in matches {
            let id = next_rule_id("allow", tool);
            learned_rules.push(PolicyRule {
                id: id.clone(),
                match_: rule_match.clone(),
                decision: RuleDecision::Allow,
                confirm: None,
            });
            rule_ids.push(id);
            if group.risk == RiskLevel::L4 {
                let confirm_id = next_rule_id("confirm", tool);
                learned_rules.push(PolicyRule {
                    id: confirm_id.clone(),
                    match_: rule_match,
                    decision: RuleDecision::Confirm,
                    confirm: Some(ConfirmConfig {
                        timeout_s: confirm_timeout_s,
                    }),
                });
                rule_ids.push(confirm_id);
            }
        }
        tool_summaries.push(json!({
            "tool": tool,
            "risk_level": risk_level_str(group.risk),
            "resources": resources,
            "rules": rule_ids,
            "hosts": group.hosts.iter().collect::<Vec<_>>(),
            "accepted_samples": group.samples,
        }));
    }

    // Budget envelope: max observed session step × headroom (ceil, floored
    // by --min-steps) and the busiest 60-second per-tool window × headroom,
    // both tightened with min(base, learned) — never widened.
    let max_obs_steps = accepted
        .iter()
        .map(|entry| entry.step_in_session)
        .max()
        .unwrap_or(0);
    let observed_max_rate = max_calls_per_minute(&accepted);
    let learned_steps = (((max_obs_steps as f64) * opts.headroom).ceil() as u64)
        .max(opts.min_steps)
        .max(1);
    let learned_rate = (((observed_max_rate as f64) * opts.headroom).ceil() as u64).max(1);
    let final_steps = match base.budgets.max_steps_per_session {
        Some(base_value) => base_value.min(learned_steps),
        None => learned_steps,
    };
    let final_rate = match base.budgets.per_tool_rate_per_min {
        Some(base_value) => base_value.min(learned_rate),
        None => learned_rate,
    };
    let mut budgets: Budgets = base.budgets.clone();
    budgets.max_steps_per_session = Some(final_steps);
    budgets.per_tool_rate_per_min = Some(final_rate);

    let policy_id = opts
        .policy_id
        .clone()
        .unwrap_or_else(|| default_policy_id(&base));
    let mut draft = base.clone();
    draft.policy_id = policy_id;
    draft.revision = 1;
    draft.defaults.unknown_param_fields = Some(UnknownParamFields::Reject);
    match &mut draft.defaults.risk_floor_verdict {
        Some(floor) => {
            if floor.l4.is_none() {
                floor.l4 = Some(RuleDecision::Confirm);
            }
        }
        None => {
            draft.defaults.risk_floor_verdict = Some(RiskFloorVerdict {
                l1: None,
                l2: None,
                l3: None,
                l4: Some(RuleDecision::Confirm),
            });
        }
    }
    draft.rules = learned_rules;
    draft.budgets = budgets;
    draft.command_allowlists = base
        .command_allowlists
        .iter()
        .filter(|entry| observed_allowed_tools.contains(&entry.tool))
        .cloned()
        .collect();

    let draft_bytes = serde_json::to_vec_pretty(&draft)
        .map_err(|e| CliError::fail(format!("serialize draft: {e}")))?;
    // Bottom line: never write an invalid policy draft.
    callwarden_schema::parse_and_validate_policy(&draft_bytes).map_err(|e| {
        CliError::fail(format!(
            "synthesized draft failed policy validation: {e} ({})",
            e.reason_code()
        ))
    })?;
    atomic_write(&opts.out, &draft_bytes).map_err(CliError::fail)?;

    let l4_floor = draft
        .defaults
        .risk_floor_verdict
        .as_ref()
        .and_then(|floor| floor.l4)
        .map(decision_str);
    let next_command = format!(
        "warden lock --draft {} --policy <live_policy.json>",
        opts.out.display()
    );

    if opts.json {
        let out = json!({
            "ok": true,
            "policy_id": draft.policy_id,
            "revision": draft.revision,
            "draft_path": opts.out.display().to_string(),
            "observe_log": opts.observe_log.display().to_string(),
            "base_policy": base_label,
            "samples": {
                "total": total,
                "accepted": accepted_count,
                "excluded": excluded_count,
            },
            "tools": {
                "registry_active": cap_risk.len(),
                "observed_allowed": observed_allowed_tools.iter().collect::<Vec<_>>(),
                "learned": tool_summaries,
                "learned_names": learned_tool_names,
                "skipped_unregistered": skipped_unregistered.iter().collect::<Vec<_>>(),
            },
            "hosts": hosts_all.iter().collect::<Vec<_>>(),
            "rules": {
                "base": base.rules.len(),
                "learned": draft.rules.len(),
            },
            "budgets": {
                "max_steps_per_session": {
                    "base": base.budgets.max_steps_per_session,
                    "observed_max": max_obs_steps,
                    "learned": final_steps,
                },
                "per_tool_rate_per_min": {
                    "base": base.budgets.per_tool_rate_per_min,
                    "observed_max": observed_max_rate,
                    "learned": final_rate,
                },
            },
            "preserved": {
                "honeypots": draft.honeypots.len(),
                "taint": draft.taint.is_some(),
                "unknown_param_fields": "reject",
                "risk_floor_l4": l4_floor,
                "command_allowlists": draft.command_allowlists.iter().map(|c| c.tool.clone()).collect::<Vec<_>>(),
            },
            "next_command": next_command,
        });
        println!("{}", to_pretty_json(&out));
        return Ok(0);
    }

    match lang {
        Lang::En => {
            println!(
                "Learned least-privilege policy draft: {} (revision {})",
                draft.policy_id, draft.revision
            );
            println!("  Draft written: {}", opts.out.display());
            println!(
                "  Observe log: {} — total {} · accepted {} · excluded {} (denied / need-confirm / honeypot)",
                opts.observe_log.display(),
                total,
                accepted_count,
                excluded_count
            );
            println!(
                "  Tool surface: registry {} active → {} observed tool(s) learned (rules {} → {})",
                cap_risk.len(),
                learned_tool_names.len(),
                base.rules.len(),
                draft.rules.len()
            );
        }
        Lang::Zh => {
            println!(
                "已学习最小权限策略草案：{}（修订 {}）",
                draft.policy_id, draft.revision
            );
            println!("  草案已写入：{}", opts.out.display());
            println!(
                "  观察日志：{} — 样本总数 {} · 采纳正常 {} · 剔除异常 {}（被拒 / 需确认 / 蜜罐）",
                opts.observe_log.display(),
                total,
                accepted_count,
                excluded_count
            );
            println!(
                "  工具面收缩：清单 {} 个活跃工具 → 仅学习到 {} 个实际观察工具（规则 {} → {}）",
                cap_risk.len(),
                learned_tool_names.len(),
                base.rules.len(),
                draft.rules.len()
            );
        }
    }
    for summary in &tool_summaries {
        let tool = summary["tool"].as_str().unwrap_or("?");
        let risk = summary["risk_level"].as_str().unwrap_or("?");
        let resources: Vec<String> = summary["resources"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|value| value.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let scope = if resources.is_empty() {
            lang.pick("any resource", "任意资源").to_string()
        } else {
            resources.join(", ")
        };
        let confirm_note = if risk == "L4" {
            format!(" + confirm({confirm_timeout_s}s)")
        } else {
            String::new()
        };
        match lang {
            Lang::En => println!("    - {tool} [{risk}]: allow{confirm_note} scope={scope}"),
            Lang::Zh => println!("    - {tool} [{risk}]：允许{confirm_note} 范围={scope}"),
        }
    }
    if !skipped_unregistered.is_empty() {
        let joined: Vec<&str> = skipped_unregistered.iter().map(String::as_str).collect();
        match lang {
            Lang::En => println!(
                "  Skipped unregistered observed tool(s): {}",
                joined.join(", ")
            ),
            Lang::Zh => println!("  跳过未在能力清单注册的观察工具：{}", joined.join(", ")),
        }
    }
    let hosts_display = if hosts_all.is_empty() {
        String::from(lang.pick("(none)", "（无）"))
    } else {
        hosts_all
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    match lang {
        Lang::En => {
            println!("  Observed hosts: {hosts_display}");
            println!(
                "  Budget: max_steps_per_session {} → {} (observed max {} × headroom {:.2}, min {}); per_tool_rate_per_min {} → {}",
                fmt_opt(base.budgets.max_steps_per_session),
                final_steps,
                max_obs_steps,
                opts.headroom,
                opts.min_steps,
                fmt_opt(base.budgets.per_tool_rate_per_min),
                final_rate
            );
            println!(
                "  Preserved: defaults (unknown=reject, L4 floor={}), honeypots={}, taint={}, command allowlists={}",
                l4_floor.unwrap_or("?"),
                draft.honeypots.len(),
                draft.taint.is_some(),
                draft.command_allowlists.len()
            );
            println!("  Next: {next_command}");
        }
        Lang::Zh => {
            println!("  观察到的外连域名：{hosts_display}");
            println!(
                "  预算收紧：max_steps_per_session {} → {}（观察最大 {} 步 × 余量 {:.2}，下限 {}）；per_tool_rate_per_min {} → {}",
                fmt_opt(base.budgets.max_steps_per_session),
                final_steps,
                max_obs_steps,
                opts.headroom,
                opts.min_steps,
                fmt_opt(base.budgets.per_tool_rate_per_min),
                final_rate
            );
            println!(
                "  底部防线保留：defaults（unknown=reject，L4 底线={}）、蜜罐 {} 条、污点 {}、命令白名单 {} 条",
                l4_floor.unwrap_or("?"),
                draft.honeypots.len(),
                draft.taint.is_some(),
                draft.command_allowlists.len()
            );
            println!("  下一步：{next_command}");
        }
    }
    Ok(0)
}

fn clean_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = callwarden_schema::normalize_string(trimmed);
    let stripped = normalized.trim_end_matches(['/', '\\']);
    if stripped.contains('*') || stripped.contains('?') {
        // A literal path containing glob metacharacters would widen a
        // synthesized `match.resource` glob: skip such prefixes.
        return None;
    }
    if stripped.is_empty() {
        return Some(String::from("/"));
    }
    Some(stripped.to_string())
}

fn glob_for_prefix(prefix: &str) -> String {
    if prefix == "/" {
        return String::from("/**");
    }
    let separator = if prefix.contains('\\') && !prefix.contains('/') {
        '\\'
    } else {
        '/'
    };
    format!("{prefix}{separator}**")
}

fn sanitize_rule_part(tool: &str) -> String {
    let mut out = String::new();
    for ch in tool.chars().take(32) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("tool");
    }
    out
}

fn default_policy_id(base: &Policy) -> String {
    let candidate = format!("{}-learned", base.policy_id);
    if candidate.chars().count() <= 64 {
        candidate
    } else {
        String::from("learned-policy")
    }
}

fn max_calls_per_minute(entries: &[&ObserveEntry]) -> u64 {
    let mut by_tool: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for entry in entries {
        by_tool
            .entry(entry.tool.as_str())
            .or_default()
            .push(entry.ts_ms);
    }
    let mut max = 0u64;
    for times in by_tool.values_mut() {
        times.sort_unstable();
        let mut start = 0usize;
        for end in 0..times.len() {
            while times[end].saturating_sub(times[start]) > 60_000 {
                start += 1;
            }
            let count = (end - start + 1) as u64;
            if count > max {
                max = count;
            }
        }
    }
    max.max(1)
}

fn risk_level_str(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::L1 => "L1",
        RiskLevel::L2 => "L2",
        RiskLevel::L3 => "L3",
        RiskLevel::L4 => "L4",
    }
}

fn decision_str(decision: RuleDecision) -> &'static str {
    match decision {
        RuleDecision::Allow => "allow",
        RuleDecision::Deny => "deny",
        RuleDecision::Confirm => "confirm",
    }
}

fn fmt_opt(value: Option<u64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => String::from("-"),
    }
}

// ─── lock subcommand ────────────────────────────────────────────────────

pub fn run_lock(args: &[String], lang: Lang) -> CliResult {
    let mut draft: Option<PathBuf> = None;
    let mut policy: Option<PathBuf> = None;
    let mut backup_dir: Option<PathBuf> = None;
    let mut yes = false;
    let mut json_output = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(LOCK_HELP_EN, LOCK_HELP_ZH));
                return Ok(0);
            }
            "--draft" => {
                draft = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--draft requires a value"))?,
                ));
                i += 1;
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
            "--yes" => yes = true,
            "--json" => json_output = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden lock --help`)"
                )))
            }
        }
        i += 1;
    }
    let draft_path =
        draft.ok_or_else(|| CliError::arg("--draft <draft_policy.json> is required"))?;
    let policy_path =
        policy.ok_or_else(|| CliError::arg("--policy <live_policy.json> is required"))?;

    // Strict validation first: an invalid draft never touches the live policy.
    let draft_policy = load_policy(&draft_path).map_err(CliError::fail)?;
    let live_exists = policy_path.exists();
    let live_policy = if live_exists {
        Some(load_policy(&policy_path).map_err(CliError::fail)?)
    } else {
        None
    };

    let old_summary = live_policy.as_ref().map(summarize_policy);
    let new_summary = summarize_policy(&draft_policy);
    let diff = build_diff(old_summary.as_ref(), &new_summary);
    if !json_output {
        print_diff(&diff, &policy_path, &draft_path, lang);
    }

    if live_exists && !yes {
        let mut prompt_out: Box<dyn Write> = if json_output {
            Box::new(std::io::stderr())
        } else {
            Box::new(std::io::stdout())
        };
        let _ = write!(
            prompt_out,
            "{} [y/N]: ",
            lang.pick("Apply this policy now?", "立即应用该策略？")
        );
        let _ = prompt_out.flush();
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        let answer = line.trim().to_lowercase();
        if answer != "y" && answer != "yes" {
            if json_output {
                println!(
                    "{}",
                    to_pretty_json(&json!({
                        "ok": true,
                        "cancelled": true,
                        "policy": policy_path.display().to_string(),
                    }))
                );
            } else {
                println!(
                    "{}",
                    lang.pick(
                        "Cancelled — live policy unchanged.",
                        "已取消——现网策略未改动。"
                    )
                );
            }
            return Ok(0);
        }
    }

    // Backup the live policy before overwriting — the lock always leaves a
    // rollback point (FR-MODE-09).
    let backup = if live_exists {
        Some(crate::policy_cmd::create_backup(&policy_path, backup_dir)?)
    } else {
        None
    };

    let bytes = serde_json::to_vec_pretty(&draft_policy)
        .map_err(|e| CliError::fail(format!("serialize draft: {e}")))?;
    atomic_write(&policy_path, &bytes).map_err(CliError::fail)?;
    // Final read-back validation: the live policy must load cleanly.
    let applied = load_policy(&policy_path)
        .map_err(|e| CliError::fail(format!("verify applied policy: {e}")))?;
    if applied.policy_id != draft_policy.policy_id || applied.revision != draft_policy.revision {
        return Err(CliError::fail(
            "applied policy read-back mismatch (policy_id/revision)",
        ));
    }
    let rollback_command = backup.as_ref().map(|(dest, _)| {
        format!(
            "warden policy rollback --policy {} --from {}",
            policy_path.display(),
            dest.display()
        )
    });

    if json_output {
        let out = json!({
            "ok": true,
            "locked": true,
            "policy": policy_path.display().to_string(),
            "draft": draft_path.display().to_string(),
            "policy_id": applied.policy_id,
            "revision": applied.revision,
            "backup": backup.as_ref().map(|(dest, _)| dest.display().to_string()),
            "backup_sha256": backup.as_ref().map(|(_, sha)| sha.clone()),
            "rollback_command": rollback_command,
            "diff": diff,
        });
        println!("{}", to_pretty_json(&out));
        return Ok(0);
    }

    match lang {
        Lang::En => {
            println!(
                "Policy locked: {} ({} revision {})",
                policy_path.display(),
                applied.policy_id,
                applied.revision
            );
            match &backup {
                Some((dest, sha)) => {
                    println!("Backup created: {}", dest.display());
                    println!("  sha256: {sha}");
                    if let Some(command) = &rollback_command {
                        println!("Rollback: {command}");
                    }
                }
                None => println!("No previous live policy existed — no backup needed."),
            }
        }
        Lang::Zh => {
            println!(
                "策略已锁定生效：{}（{} 修订 {}）",
                policy_path.display(),
                applied.policy_id,
                applied.revision
            );
            match &backup {
                Some((dest, sha)) => {
                    println!("备份已创建：{}", dest.display());
                    println!("  sha256：{sha}");
                    if let Some(command) = &rollback_command {
                        println!("一键回滚：{command}");
                    }
                }
                None => println!("目标位置原先不存在策略——无需备份。"),
            }
        }
    }
    Ok(0)
}

struct PolicySummary {
    policy_id: String,
    revision: u64,
    rules: usize,
    allow: usize,
    deny: usize,
    confirm: usize,
    tools: BTreeSet<String>,
    budgets: Budgets,
    honeypots: usize,
}

fn summarize_policy(policy: &Policy) -> PolicySummary {
    let mut allow = 0usize;
    let mut deny = 0usize;
    let mut confirm = 0usize;
    let mut tools = BTreeSet::new();
    for rule in &policy.rules {
        match rule.decision {
            RuleDecision::Allow => allow += 1,
            RuleDecision::Deny => deny += 1,
            RuleDecision::Confirm => confirm += 1,
        }
        if let Some(tool) = &rule.match_.tool {
            tools.insert(tool.clone());
        }
    }
    PolicySummary {
        policy_id: policy.policy_id.clone(),
        revision: policy.revision,
        rules: policy.rules.len(),
        allow,
        deny,
        confirm,
        tools,
        budgets: policy.budgets.clone(),
        honeypots: policy.honeypots.len(),
    }
}

fn budget_diffs(old: &Budgets, new: &Budgets) -> Vec<Value> {
    let mut diffs = Vec::new();
    let mut push = |field: &str, before: Option<u64>, after: Option<u64>| {
        if before != after {
            diffs.push(json!({"field": field, "before": before, "after": after}));
        }
    };
    push(
        "max_steps_per_session",
        old.max_steps_per_session,
        new.max_steps_per_session,
    );
    push(
        "per_tool_rate_per_min",
        old.per_tool_rate_per_min,
        new.per_tool_rate_per_min,
    );
    push(
        "concurrent_calls",
        old.concurrent_calls,
        new.concurrent_calls,
    );
    push(
        "max_fanout_per_turn",
        old.max_fanout_per_turn,
        new.max_fanout_per_turn,
    );
    let old_loop = old.r#loop.map(|l| (l.window_steps, l.max_repeats));
    let new_loop = new.r#loop.map(|l| (l.window_steps, l.max_repeats));
    if old_loop != new_loop {
        diffs.push(json!({
            "field": "loop",
            "before": old_loop.map(|(w, r)| json!({"window_steps": w, "max_repeats": r})),
            "after": new_loop.map(|(w, r)| json!({"window_steps": w, "max_repeats": r})),
        }));
    }
    diffs
}

fn build_diff(old: Option<&PolicySummary>, new: &PolicySummary) -> Value {
    let (tools_added, tools_removed, budget_changes) = match old {
        Some(old) => {
            let added: Vec<&String> = new.tools.difference(&old.tools).collect();
            let removed: Vec<&String> = old.tools.difference(&new.tools).collect();
            (
                added.into_iter().cloned().collect::<Vec<_>>(),
                removed.into_iter().cloned().collect::<Vec<_>>(),
                budget_diffs(&old.budgets, &new.budgets),
            )
        }
        None => (Vec::new(), Vec::new(), Vec::new()),
    };
    json!({
        "policy_id": {"before": old.map(|o| o.policy_id.as_str()), "after": new.policy_id},
        "revision": {"before": old.map(|o| o.revision), "after": new.revision},
        "rules": {
            "before": old.map(|o| o.rules),
            "after": new.rules,
            "allow": {"before": old.map(|o| o.allow), "after": new.allow},
            "deny": {"before": old.map(|o| o.deny), "after": new.deny},
            "confirm": {"before": old.map(|o| o.confirm), "after": new.confirm},
        },
        "tools": {"before_count": old.map(|o| o.tools.len()), "after_count": new.tools.len(), "added": tools_added, "removed": tools_removed},
        "budgets_changed": budget_changes,
        "honeypots": {"before": old.map(|o| o.honeypots), "after": new.honeypots},
    })
}

fn print_diff(diff: &Value, policy_path: &Path, draft_path: &Path, lang: Lang) {
    match lang {
        Lang::En => {
            println!("Draft: {}", draft_path.display());
            println!("Live : {}", policy_path.display());
            let old_id = diff["policy_id"]["before"].as_str().unwrap_or("(none)");
            let new_id = diff["policy_id"]["after"].as_str().unwrap_or("?");
            println!(
                "  policy: {old_id} → {new_id} (revision {} → {})",
                diff["revision"]["before"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                diff["revision"]["after"].as_u64().unwrap_or(0)
            );
            println!(
                "  rules: {} → {} (allow {}, deny {}, confirm {})",
                diff["rules"]["before"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                diff["rules"]["after"].as_u64().unwrap_or(0),
                diff["rules"]["allow"]["after"].as_u64().unwrap_or(0),
                diff["rules"]["deny"]["after"].as_u64().unwrap_or(0),
                diff["rules"]["confirm"]["after"].as_u64().unwrap_or(0),
            );
            let added = diff["tools"]["added"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            let removed = diff["tools"]["removed"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            println!(
                "  tools: {} → {} scoped tool(s) (+{} / -{})",
                diff["tools"]["before_count"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                diff["tools"]["after_count"].as_u64().unwrap_or(0),
                added,
                removed
            );
            for change in diff["budgets_changed"].as_array().into_iter().flatten() {
                let field = change["field"].as_str().unwrap_or("?");
                let before = change["before"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-"));
                let after = change["after"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-"));
                println!("  budget {field}: {before} → {after}");
            }
        }
        Lang::Zh => {
            println!("草案：{}", draft_path.display());
            println!("现网：{}", policy_path.display());
            let old_id = diff["policy_id"]["before"].as_str().unwrap_or("（无）");
            let new_id = diff["policy_id"]["after"].as_str().unwrap_or("?");
            println!(
                "  策略：{old_id} → {new_id}（修订 {} → {}）",
                diff["revision"]["before"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                diff["revision"]["after"].as_u64().unwrap_or(0)
            );
            println!(
                "  规则：{} → {}（允许 {}、拒绝 {}、确认 {}）",
                diff["rules"]["before"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                diff["rules"]["after"].as_u64().unwrap_or(0),
                diff["rules"]["allow"]["after"].as_u64().unwrap_or(0),
                diff["rules"]["deny"]["after"].as_u64().unwrap_or(0),
                diff["rules"]["confirm"]["after"].as_u64().unwrap_or(0),
            );
            let added = diff["tools"]["added"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            let removed = diff["tools"]["removed"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            println!(
                "  工具：{} → {} 个受控工具（新增 {} / 移除 {}）",
                diff["tools"]["before_count"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-")),
                diff["tools"]["after_count"].as_u64().unwrap_or(0),
                added,
                removed
            );
            for change in diff["budgets_changed"].as_array().into_iter().flatten() {
                let field = change["field"].as_str().unwrap_or("?");
                let before = change["before"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-"));
                let after = change["after"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("-"));
                println!("  预算 {field}：{before} → {after}");
            }
        }
    }
}

// ─── Help text ──────────────────────────────────────────────────────────

const LEARN_HELP_EN: &str = "\
warden learn — synthesize a least-privilege policy draft from observations (FR-POL-07)

USAGE:
    warden learn --observe-log <path> --registry <path> --out <draft_policy.json>
                 [--base-policy <path>] [--headroom <float>] [--min-steps <u64>]
                 [--policy-id <id>] [--json]
    warden learn --summary --observe-log <path> [--registry <path>]
                 [--out <draft_policy.json>] [--json]

Only allow / allow_flagged observations that did not trip a honeypot are
learned. Denied / need-confirm / GW-019 records are never turned into
permissions. Broad risk-level allow rules are replaced by per-tool rules
(and match.resource directory-prefix globs for path-taking tools). L4 tools
get paired allow + confirm rules. Budgets tighten with min(base, learned).

With --summary, no policy is written: the command prints a weekly observation
digest (time range, verdict distribution, top tools/risk levels, filtered
attack/honeypot probes) plus a copy-paste next command for learn + lock.";

const LEARN_HELP_ZH: &str = "\
warden learn — 从观察日志合成最小权限策略草案（FR-POL-07）

用法:
    warden learn --observe-log <路径> --registry <路径> --out <draft_policy.json>
                 [--base-policy <路径>] [--headroom <浮点>] [--min-steps <整数>]
                 [--policy-id <标识>] [--json]
    warden learn --summary --observe-log <路径> [--registry <路径>]
                 [--out <draft_policy.json>] [--json]

仅采纳未命中蜜罐的 allow / allow_flagged 观察记录；被拒、需确认或
GW-019 记录绝不会被学成权限。宽泛风险等级放行规则会被逐工具精确规则
取代（带路径参数的工具自动附加 match.resource 目录前缀 glob）；L4 工具
自动生成 allow + confirm 配对规则；预算按 min(基座, 学习值) 只紧不松。

配合 --summary 时不写策略：直接输出观察周报（时间范围、放行/拦截/需确认
分布、按工具与风险等级 Top 统计、已过滤的攻击/蜜罐试探次数）并附一条可
复制粘贴的 learn + lock 下一步命令。";

const LOCK_HELP_EN: &str = "\
warden lock — validate, back up and atomically apply a policy draft

USAGE:
    warden lock --draft <draft_policy.json> --policy <live_policy.json>
                [--backup-dir <dir>] [--yes] [--json]

Validates the draft first (invalid drafts touch nothing), shows a concise
diff against the live policy, asks for confirmation unless --yes is passed,
backs the live policy up, atomically switches, and prints a rollback command.";

const LOCK_HELP_ZH: &str = "\
warden lock — 校验、自动备份并原子锁定应用策略草案

用法:
    warden lock --draft <draft_policy.json> --policy <live_policy.json>
                [--backup-dir <目录>] [--yes] [--json]

先严格校验草案（非法草案不触碰任何文件），展示与现网策略的精简差异，
未传 --yes 时询问确认，随后自动备份现网策略、原子切换并给出回滚命令。";
