//! `warden replay` — two-tier honest replay (FR-AUDIT-12):
//! Tier ① verifies the hash chain and summarizes metadata for every
//! retention mode; Tier ② (with `--policy`) cross-checks every recorded
//! `policy_hash` against the current policy and reports change boundaries.
//! Default summary-mode ledgers explicitly state that no parameter-level
//! decision re-execution was performed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use nanowarden_audit::chain::{verify_chain, ChainVerification};
use nanowarden_schema::audit::{AuditEntry, AuditMode};
use nanowarden_schema::decision::Verdict;
use serde_json::json;

use crate::common::{format_utc, load_policy, load_registry, to_pretty_json, CliError, CliResult};
use crate::i18n::Lang;

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let mut audit_log: Option<PathBuf> = None;
    let mut policy: Option<PathBuf> = None;
    let mut registry: Option<PathBuf> = None;
    let mut json_output = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HELP_EN, HELP_ZH));
                return Ok(0);
            }
            "--audit-log" => {
                audit_log =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--audit-log requires a value")
                    })?));
                i += 1;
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
            "--json" => json_output = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden replay --help`)"
                )))
            }
        }
        i += 1;
    }
    let audit_path = audit_log.ok_or_else(|| CliError::arg("--audit-log <path> is required"))?;
    let content = std::fs::read_to_string(&audit_path)
        .map_err(|e| CliError::fail(format!("read {}: {e}", audit_path.display())))?;
    let mut entries: Vec<AuditEntry> = Vec::new();
    for (line_index, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(line) {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                return Err(CliError::fail(format!(
                    "audit log line {} is not a valid entry: {e}",
                    line_index + 1
                )));
            }
        }
    }

    // ── Tier ①: chain integrity (always runs) ─────────────────────────
    match verify_chain(&entries) {
        ChainVerification::Broken { index } => {
            if json_output {
                let output = json!({
                    "chain": "broken",
                    "broken_index": index,
                    "entries_total": entries.len(),
                    "error": format!("hash chain broken at entry #{index}"),
                });
                println!("{}", to_pretty_json(&output));
            } else {
                match lang {
                    Lang::En => println!(
                        "Audit chain BROKEN at entry #{index} (0-based) — tampering or truncation detected."
                    ),
                    Lang::Zh => println!(
                        "审计哈希链在条目 #{index} 处断裂（从 0 计数）——检测到篡改或截断。"
                    ),
                }
            }
            return Ok(1);
        }
        ChainVerification::Valid => {}
    }

    let entries_total = entries.len();
    let start_ts = entries.iter().map(|e| e.ts_ms).min();
    let end_ts = entries.iter().map(|e| e.ts_ms).max();
    let mut policy_hashes: Vec<String> = Vec::new();
    let mut rule_versions: Vec<String> = Vec::new();
    let mut retention_modes: BTreeSet<String> = BTreeSet::new();
    let mut allow = 0usize;
    let mut allow_flagged = 0usize;
    let mut deny = 0usize;
    let mut need_confirm = 0usize;
    let mut reason_counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &entries {
        if !policy_hashes.contains(&entry.policy_hash) {
            policy_hashes.push(entry.policy_hash.clone());
        }
        if !rule_versions.contains(&entry.rule_version) {
            rule_versions.push(entry.rule_version.clone());
        }
        retention_modes.insert(entry.params.mode.as_str().to_string());
        match entry.decision {
            Verdict::Allow => allow += 1,
            Verdict::AllowFlagged => allow_flagged += 1,
            Verdict::Deny => deny += 1,
            Verdict::NeedConfirm => need_confirm += 1,
        }
        if let Some(code) = entry.reason_code {
            *reason_counts.entry(code.as_str().to_string()).or_insert(0) += 1;
        }
    }
    let summary_only = entries.iter().all(|e| e.params.mode == AuditMode::Summary);
    let (tier1_only, tier1_statement) = match (summary_only, lang) {
        (true, Lang::En) => (
            true,
            String::from(
                "Tier 1 integrity and metadata audit completed; default summary mode retains no \
                 raw parameters — parameter-level decision replay was NOT executed.",
            ),
        ),
        (true, Lang::Zh) => (
            true,
            String::from(
                "已完成第 1 档（完整性与元数据核验）；默认脱敏模式不保留原始参数，\
                 未执行参数级决策重演。",
            ),
        ),
        (false, Lang::En) => (
            false,
            String::from(
                "Tier 1 integrity and metadata audit completed; parameter-level decision \
                 re-execution was NOT performed by this command.",
            ),
        ),
        (false, Lang::Zh) => (
            false,
            String::from("已完成第 1 档（完整性与元数据核验）；本命令未执行参数级决策重演。"),
        ),
    };

    // ── Tier ②: policy metadata cross-check (when --policy is given) ──
    let mut tier2 = json!({
        "policy_checked": false,
        "current_policy_hash": null,
        "policy_matches": null,
        "mismatch_count": 0,
        "segments": [],
        "boundaries": [],
    });
    let mut registry_summary: Option<(bool, usize, String)> = None;
    if let Some(policy_path) = &policy {
        let loaded = load_policy(policy_path).map_err(CliError::fail)?;
        let current_hash = nanowarden_audit::compute_policy_hash(std::slice::from_ref(&loaded));
        let mismatch_count = entries
            .iter()
            .filter(|entry| entry.policy_hash != current_hash)
            .count();
        let policy_matches = mismatch_count == 0;
        // Contiguous segments of identical recorded policy hashes.
        let mut segments: Vec<(String, usize, usize, usize)> = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            if let Some(last) = segments.last_mut() {
                if last.0 == entry.policy_hash {
                    last.2 = index;
                    last.3 += 1;
                    continue;
                }
            }
            segments.push((entry.policy_hash.clone(), index, index, 1));
        }
        let segment_json: Vec<serde_json::Value> = segments
            .iter()
            .map(|(hash, first, last, count)| {
                json!({
                    "hash": hash,
                    "first_index": first,
                    "last_index": last,
                    "count": count,
                    "matches_current": *hash == current_hash,
                })
            })
            .collect();
        let boundaries: Vec<serde_json::Value> = segments
            .windows(2)
            .map(|pair| {
                json!({
                    "index": pair[1].1,
                    "from_hash": pair[0].0,
                    "to_hash": pair[1].0,
                })
            })
            .collect();
        tier2 = json!({
            "policy_checked": true,
            "current_policy_hash": current_hash,
            "policy_matches": policy_matches,
            "mismatch_count": mismatch_count,
            "segments": segment_json,
            "boundaries": boundaries,
        });
    }
    if let Some(registry_path) = &registry {
        let loaded = load_registry(registry_path).map_err(CliError::fail)?;
        registry_summary = Some((
            true,
            loaded.active.len(),
            registry_path.display().to_string(),
        ));
    }

    if json_output {
        let output = json!({
            "chain": "valid",
            "broken_index": null,
            "entries_total": entries_total,
            "start_ts_ms": start_ts,
            "end_ts_ms": end_ts,
            "start_time_utc": start_ts.map(format_utc),
            "end_time_utc": end_ts.map(format_utc),
            "policy_hashes": policy_hashes,
            "rule_versions": rule_versions,
            "decisions": {
                "allow": allow,
                "allow_flagged": allow_flagged,
                "deny": deny,
                "need_confirm": need_confirm,
            },
            "reason_codes": reason_counts,
            "retention_modes": retention_modes,
            "tier1_only": tier1_only,
            "tier1_statement": tier1_statement,
            "tier2": tier2,
            "registry_checked": registry_summary.is_some(),
        });
        println!("{}", to_pretty_json(&output));
        return Ok(0);
    }

    match lang {
        Lang::En => {
            println!("Replay report — Tier 1 (Integrity & Metadata)");
            println!("Audit log: {}", audit_path.display());
            let range = match (start_ts, end_ts) {
                (Some(start), Some(end)) => {
                    format!(
                        "{} .. {} ({} .. {})",
                        start,
                        end,
                        format_utc(start),
                        format_utc(end)
                    )
                }
                _ => String::from("(no entries)"),
            };
            println!("Entries: {entries_total} — {range}");
            println!(
                "Decisions: allow={allow} allow_flagged={allow_flagged} deny={deny} need_confirm={need_confirm}"
            );
            if !reason_counts.is_empty() {
                let rendered: Vec<String> = reason_counts
                    .iter()
                    .map(|(code, count)| format!("{code} x{count}"))
                    .collect();
                println!("Reason codes: {}", rendered.join(", "));
            }
            println!("Policy hashes: {}", policy_hashes.join(", "));
            println!("Rule versions: {}", rule_versions.join(" | "));
            let modes: Vec<String> = retention_modes.iter().cloned().collect();
            println!("Retention modes: {}", modes.join(", "));
            println!("Chain: Valid");
            println!("Tier 1 statement: {tier1_statement}");
            if policy.is_some() {
                println!("Tier 2 (policy metadata cross-check):");
                let current = tier2["current_policy_hash"].as_str().unwrap_or("?");
                let matches = tier2["policy_matches"].as_bool().unwrap_or(false);
                let mismatch = tier2["mismatch_count"].as_u64().unwrap_or(0);
                println!("  Current policy hash: {current}");
                if matches {
                    println!("  All {entries_total} entry(ies) match the current policy hash.");
                } else {
                    println!(
                        "  {mismatch} of {entries_total} entry(ies) differ from the current policy hash."
                    );
                }
                if let Some(boundaries) = tier2["boundaries"].as_array() {
                    if boundaries.is_empty() {
                        println!("  Policy change boundaries: none");
                    } else {
                        println!("  Policy change boundaries:");
                        for boundary in boundaries {
                            println!(
                                "    entry #{}: {} -> {}",
                                boundary["index"].as_u64().unwrap_or(0),
                                boundary["from_hash"].as_str().unwrap_or("?"),
                                boundary["to_hash"].as_str().unwrap_or("?")
                            );
                        }
                    }
                }
                if let Some(segments) = tier2["segments"].as_array() {
                    for segment in segments {
                        let count = segment["count"].as_u64().unwrap_or(0);
                        let kind = if segment["matches_current"].as_bool().unwrap_or(false) {
                            "current"
                        } else {
                            "historical"
                        };
                        println!(
                            "    segment #{}..#{}: {} ({count} entries, {kind})",
                            segment["first_index"].as_u64().unwrap_or(0),
                            segment["last_index"].as_u64().unwrap_or(0),
                            segment["hash"].as_str().unwrap_or("?"),
                        );
                    }
                }
            }
            if let Some((_, active, path)) = &registry_summary {
                println!("Registry: valid ({active} active) — {path}");
            }
        }
        Lang::Zh => {
            println!("回放报告 — 第 1 档（完整性与元数据）");
            println!("审计日志：{}", audit_path.display());
            let range = match (start_ts, end_ts) {
                (Some(start), Some(end)) => {
                    format!(
                        "{} .. {}（{} .. {}）",
                        start,
                        end,
                        format_utc(start),
                        format_utc(end)
                    )
                }
                _ => String::from("（无条目）"),
            };
            println!("条目总数：{entries_total} — {range}");
            println!(
                "裁决统计：放行={allow} 放行标记={allow_flagged} 拒绝={deny} 需确认={need_confirm}"
            );
            if !reason_counts.is_empty() {
                let rendered: Vec<String> = reason_counts
                    .iter()
                    .map(|(code, count)| format!("{code} x{count}"))
                    .collect();
                println!("原因码统计：{}", rendered.join("，"));
            }
            println!("策略哈希集合：{}", policy_hashes.join(", "));
            println!("规则版本集合：{}", rule_versions.join(" | "));
            let modes: Vec<String> = retention_modes.iter().cloned().collect();
            println!("留存模式：{}", modes.join(", "));
            println!("哈希链：Valid");
            println!("第 1 档声明：{tier1_statement}");
            if policy.is_some() {
                println!("第 2 档（策略元数据交叉核对）：");
                let current = tier2["current_policy_hash"].as_str().unwrap_or("?");
                let matches = tier2["policy_matches"].as_bool().unwrap_or(false);
                let mismatch = tier2["mismatch_count"].as_u64().unwrap_or(0);
                println!("  当前策略哈希：{current}");
                if matches {
                    println!("  全部 {entries_total} 条记录均与当前策略哈希一致。");
                } else {
                    println!("  {entries_total} 条记录中有 {mismatch} 条与当前策略哈希不一致。");
                }
                if let Some(boundaries) = tier2["boundaries"].as_array() {
                    if boundaries.is_empty() {
                        println!("  策略变更边界：无");
                    } else {
                        println!("  策略变更边界：");
                        for boundary in boundaries {
                            println!(
                                "    条目 #{}：{} -> {}",
                                boundary["index"].as_u64().unwrap_or(0),
                                boundary["from_hash"].as_str().unwrap_or("?"),
                                boundary["to_hash"].as_str().unwrap_or("?")
                            );
                        }
                    }
                }
                if let Some(segments) = tier2["segments"].as_array() {
                    for segment in segments {
                        println!(
                            "    段 #{}..#{}：{}（{} 条，{}）",
                            segment["first_index"].as_u64().unwrap_or(0),
                            segment["last_index"].as_u64().unwrap_or(0),
                            segment["hash"].as_str().unwrap_or("?"),
                            segment["count"].as_u64().unwrap_or(0),
                            if segment["matches_current"].as_bool().unwrap_or(false) {
                                "当前策略"
                            } else {
                                "历史策略"
                            }
                        );
                    }
                }
            }
            if let Some((_, active, path)) = &registry_summary {
                println!("能力清单：有效（{active} 个活跃）— {path}");
            }
        }
    }
    Ok(0)
}

const HELP_EN: &str = "\
warden replay — tiered honest audit replay (FR-AUDIT-12)

USAGE:
    warden replay --audit-log <path> [--policy <path>] [--registry <path>] [--json]

Tier 1 (always): verifies the hash chain and summarizes metadata; with
default summary-mode logs it explicitly states that no parameter-level
decision re-execution was performed.
Tier 2 (with --policy): cross-checks every recorded policy_hash against the
current policy and reports policy-change boundaries.";

const HELP_ZH: &str = "\
warden replay — 分档诚实审计回放（FR-AUDIT-12）

用法:
    warden replay --audit-log <路径> [--policy <路径>] [--registry <路径>] [--json]

第 1 档（始终执行）：核验哈希链并汇总元数据；默认脱敏模式下会明确声明
未执行参数级决策重演。
第 2 档（提供 --policy 时）：把每条记录的 policy_hash 与当前策略交叉核对，
并报告策略变更边界。";
