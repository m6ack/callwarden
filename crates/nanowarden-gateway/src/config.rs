//! Gateway command-line configuration (hand-parsed; no parser dependency).
//! Logs, confirmer address and `ui_secret` go to stderr only — stdout is
//! reserved for the MCP JSON-RPC protocol stream.

use std::path::PathBuf;

use crate::alert::{AlertFormat, AlertSink};
use crate::inspector::{InspectorClient, InspectorFailMode};

/// Where human confirmations happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmMode {
    /// Loopback web page on 127.0.0.1 (default).
    Loopback,
    /// Print the card to stderr and wait for the operator's decision
    /// window (headless-friendly; zero HTTP attack surface).
    Cli,
}

/// Audit durability two-mode (ARCHITECTURE §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsyncMode {
    /// Periodic/batched fsync — default, meets the P99 budget.
    Batch,
    /// fsync per entry — high-security mode.
    Always,
}

/// Optional OS-level kernel sandbox configuration for the downstream MCP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    /// Repeatable writable directories authorized for the downstream server.
    pub write_dirs: Vec<String>,
    /// Allow outbound public network (default false: loopback only).
    pub allow_net: bool,
}

/// Parsed gateway configuration.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub policy_path: PathBuf,
    pub registry_path: PathBuf,
    pub audit_log: Option<PathBuf>,
    /// Optional privacy-preserving observation JSONL for `warden learn`
    /// (FR-POL-07); contains structural envelopes only, never raw args.
    pub observe_log: Option<PathBuf>,
    pub confirm_mode: ConfirmMode,
    pub confirm_timeout_s: u64,
    pub fsync: FsyncMode,
    pub lang: crate::mcp::Lang,
    pub principal: String,
    pub max_holds: usize,
    pub downstream: Vec<String>,
    /// Optional external risk inspector (v1.2, disabled by default).
    pub inspector: Option<InspectorClient>,
    /// Optional OS-level kernel sandbox wrapping the downstream MCP server.
    pub sandbox: Option<SandboxConfig>,
    /// Optional redacted async webhook alerter for DENY / NEED_CONFIRM events.
    pub alert: Option<AlertSink>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgError {
    Help,
    Version,
    Invalid(String),
}

/// Parse `args` (excluding argv[0]); `--` separates gateway flags from the
/// downstream command vector.
pub fn parse_args(args: &[String]) -> Result<GatewayConfig, ArgError> {
    let mut policy_path = None;
    let mut registry_path = None;
    let mut audit_log = None;
    let mut observe_log = None;
    let mut confirm_mode = ConfirmMode::Loopback;
    let mut confirm_timeout_s = 60u64;
    let mut fsync = FsyncMode::Batch;
    let mut lang = crate::mcp::Lang::En;
    let mut principal = String::from("device-owner");
    let mut max_holds = 8usize;
    let mut downstream: Vec<String> = Vec::new();
    let mut past_separator = false;
    let mut inspector_url: Option<String> = None;
    let mut inspector_timeout_ms = 500u64;
    let mut inspector_fail_mode = InspectorFailMode::FailClosedHighRisk;
    let mut allow_non_loopback_inspector = false;
    let mut sandbox = false;
    let mut sandbox_write_dirs: Vec<String> = Vec::new();
    let mut sandbox_allow_net = false;
    let mut alert_webhook: Option<String> = None;
    let mut alert_format = AlertFormat::Generic;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if past_separator {
            downstream.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--help" | "-h" => return Err(ArgError::Help),
            "--version" | "-V" => return Err(ArgError::Version),
            "--" => past_separator = true,
            "--policy" | "--registry" | "--audit-log" | "--observe-log" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(format!("{arg} requires a value")));
                };
                let path = PathBuf::from(value);
                match arg.as_str() {
                    "--policy" => policy_path = Some(path),
                    "--registry" => registry_path = Some(path),
                    "--observe-log" => observe_log = Some(path),
                    _ => audit_log = Some(path),
                }
                i += 1;
            }
            "--confirm-mode" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--confirm-mode requires loopback|cli",
                    )));
                };
                confirm_mode = match value.as_str() {
                    "loopback" => ConfirmMode::Loopback,
                    "cli" => ConfirmMode::Cli,
                    other => {
                        return Err(ArgError::Invalid(format!(
                            "unknown --confirm-mode `{other}` (loopback|cli)"
                        )))
                    }
                };
                i += 1;
            }
            "--confirm-timeout-s" | "--max-holds" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(format!("{arg} requires a value")));
                };
                let parsed: usize = value.parse().map_err(|_| {
                    ArgError::Invalid(format!("{arg} requires a non-negative integer"))
                })?;
                if arg == "--confirm-timeout-s" {
                    confirm_timeout_s = parsed as u64;
                } else {
                    max_holds = parsed.max(1);
                }
                i += 1;
            }
            "--fsync" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--fsync requires batch|always",
                    )));
                };
                fsync = match value.as_str() {
                    "batch" => FsyncMode::Batch,
                    "always" => FsyncMode::Always,
                    other => {
                        return Err(ArgError::Invalid(format!(
                            "unknown --fsync `{other}` (batch|always)"
                        )))
                    }
                };
                i += 1;
            }
            "--lang" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from("--lang requires en|zh")));
                };
                lang = match value.as_str() {
                    "en" => crate::mcp::Lang::En,
                    "zh" => crate::mcp::Lang::Zh,
                    other => {
                        return Err(ArgError::Invalid(format!(
                            "unknown --lang `{other}` (en|zh)"
                        )))
                    }
                };
                i += 1;
            }
            "--principal" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--principal requires a value",
                    )));
                };
                principal = value.clone();
                i += 1;
            }
            "--inspector-url" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--inspector-url requires a value",
                    )));
                };
                inspector_url = Some(value.clone());
                i += 1;
            }
            "--inspector-timeout-ms" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--inspector-timeout-ms requires a value",
                    )));
                };
                inspector_timeout_ms = value.parse::<u64>().map_err(|_| {
                    ArgError::Invalid(String::from(
                        "--inspector-timeout-ms requires a positive integer",
                    ))
                })?;
                if inspector_timeout_ms == 0 {
                    return Err(ArgError::Invalid(String::from(
                        "--inspector-timeout-ms must be >= 1",
                    )));
                }
                i += 1;
            }
            "--inspector-fail-mode" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--inspector-fail-mode requires fail-closed-high-risk|warn-only",
                    )));
                };
                inspector_fail_mode = InspectorFailMode::parse(value).map_err(ArgError::Invalid)?;
                i += 1;
            }
            "--allow-non-loopback-inspector" => {
                allow_non_loopback_inspector = true;
            }
            "--sandbox" => {
                sandbox = true;
            }
            "--sandbox-write-dir" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--sandbox-write-dir requires a value",
                    )));
                };
                sandbox_write_dirs.push(value.clone());
                i += 1;
            }
            "--sandbox-allow-net" => {
                sandbox_allow_net = true;
            }
            "--alert-webhook" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--alert-webhook requires a URL",
                    )));
                };
                alert_webhook = Some(value.clone());
                i += 1;
            }
            "--alert-format" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(ArgError::Invalid(String::from(
                        "--alert-format requires generic|feishu|dingtalk|slack",
                    )));
                };
                alert_format = AlertFormat::parse(value).map_err(ArgError::Invalid)?;
                i += 1;
            }
            other if other.starts_with("--sandbox-write-dir=") => {
                sandbox_write_dirs
                    .push(other.trim_start_matches("--sandbox-write-dir=").to_string());
            }
            other if other.starts_with("--alert-webhook=") => {
                alert_webhook = Some(other.trim_start_matches("--alert-webhook=").to_string());
            }
            other if other.starts_with("--alert-format=") => {
                alert_format = AlertFormat::parse(other.trim_start_matches("--alert-format="))
                    .map_err(ArgError::Invalid)?;
            }
            other => {
                return Err(ArgError::Invalid(format!(
                    "unknown argument `{other}` (see --help)"
                )))
            }
        }
        i += 1;
    }

    if !sandbox && (!sandbox_write_dirs.is_empty() || sandbox_allow_net) {
        return Err(ArgError::Invalid(String::from(
            "--sandbox-write-dir and --sandbox-allow-net require --sandbox (fail-closed)",
        )));
    }
    let sandbox_cfg = if sandbox {
        for dir in &sandbox_write_dirs {
            crate::sandbox::validate_write_dir(dir)
                .map_err(|e| ArgError::Invalid(format!("--sandbox-write-dir: {e}")))?;
        }
        Some(SandboxConfig {
            write_dirs: sandbox_write_dirs,
            allow_net: sandbox_allow_net,
        })
    } else {
        None
    };

    if downstream.is_empty() {
        return Err(ArgError::Invalid(String::from(
            "downstream MCP server command missing (use `-- <cmd> [args...]`)",
        )));
    }
    let inspector = match inspector_url {
        Some(url) => Some(
            InspectorClient::new(
                &url,
                inspector_timeout_ms,
                inspector_fail_mode,
                allow_non_loopback_inspector,
            )
            .map_err(ArgError::Invalid)?,
        ),
        None => None,
    };
    let alert = AlertSink::from_flag_or_env(alert_webhook.as_deref(), alert_format)
        .map_err(ArgError::Invalid)?;
    Ok(GatewayConfig {
        policy_path: policy_path.unwrap_or_else(|| PathBuf::from("policy.json")),
        registry_path: registry_path.unwrap_or_else(|| PathBuf::from("registry.json")),
        audit_log,
        observe_log,
        confirm_mode,
        confirm_timeout_s,
        fsync,
        lang,
        principal,
        max_holds,
        downstream,
        inspector,
        sandbox: sandbox_cfg,
        alert,
    })
}

pub fn help_text() -> String {
    String::from(
        "nanowarden-gateway — MCP stdio transparent security gateway\n\
\n\
USAGE:\n\
    nanowarden-gateway [FLAGS] --policy <path> --registry <path> -- <downstream_cmd> [args...]\n\
\n\
FLAGS:\n\
    --policy <path>            Policy document (policy-v1 JSON). [default: policy.json]\n\
    --registry <path>          Capability registry (capability-v1 entries). [default: registry.json]\n\
    --audit-log <path>         JSONL audit chain file (omit = no persistence)\n\
    --observe-log <path>       Structured observation JSONL for `warden learn`\n\
                               (tool/verdict/dir prefixes/hosts only, no raw args)\n\
    --confirm-mode <mode>      loopback (default) | cli\n\
    --confirm-timeout-s <n>    Confirmation window seconds [default: 60]\n\
    --fsync <mode>             batch (default) | always\n\
    --lang <lang>              Confirmation card language: en (default) | zh\n\
    --principal <id>           Server-bound principal [default: device-owner]\n\
    --max-holds <n>            Bounded confirmation hold slots [default: 8]\n\
    --inspector-url <url>      Optional external risk inspector (plain http://;\n\
                               loopback only unless explicitly allowed; disabled by default)\n\
    --inspector-timeout-ms <ms> Inspector timeout in milliseconds [default: 500]\n\
    --inspector-fail-mode <m>  fail-closed-high-risk (default) | warn-only\n\
    --allow-non-loopback-inspector  Allow a non-loopback --inspector-url\n\
    --sandbox                  Run the downstream MCP server inside an OS kernel sandbox\n\
                               (macOS Seatbelt / Linux Bubblewrap; fail-closed)\n\
    --sandbox-write-dir <dir>  Writable directory for --sandbox (repeatable; refuses\n\
                               /, $HOME, .ssh, .aws, .gnupg, .env, globs)\n\
    --sandbox-allow-net        Lift sandbox outbound network block (default: loopback only)\n\
    --alert-webhook <url>      Optional redacted async webhook for DENY / NEED_CONFIRM\n\
                               alerts (or env NANOWARDEN_ALERT_WEBHOOK; 2s timeout, non-blocking)\n\
    --alert-format <fmt>       generic (default) | feishu | dingtalk | slack\n\
    --version, -V              Print version\n\
    --help, -h                 This help\n\
\n\
All gateway logs (including the loopback confirmer URL and one-time\n\
ui_secret) are written to STDERR; stdout carries only the MCP protocol.\n",
    )
}
