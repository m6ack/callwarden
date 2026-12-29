//! `callwarden-dashboard` — optional, standalone, read-only localhost
//! security dashboard (v1.2). It is NOT part of the core install: no other
//! crate depends on it, and the core release archive does not contain it.
//!
//! Security boundary:
//! - binds loopback only (`127.0.0.1` / `::1`); non-loopback addresses are
//!   rejected at startup and there is no public-exposure switch;
//! - read-only HTTP surface: `GET /`, `GET /api/summary`,
//!   `GET /api/events?limit=N`; every other method returns `405`;
//! - foreground process only (no daemon/resident background service);
//! - sanitized data only: audit summaries, decision counts, reason codes,
//!   risk levels, chain health. Raw argument values and secrets are never
//!   read from the audit log and never rendered.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use callwarden_audit::chain::{verify_chain, ChainVerification};
use callwarden_schema::audit::AuditEntry;
use callwarden_schema::decision::Verdict;
use serde::Serialize;
use serde_json::{json, Value};

/// Default bind address (loopback only).
pub const DEFAULT_BIND: &str = "127.0.0.1:8788";
/// Default event page size.
pub const DEFAULT_EVENT_LIMIT: usize = 100;
/// Hard upper bound for `?limit=`.
pub const MAX_EVENT_LIMIT: usize = 500;

/// Input files the dashboard reads (always read-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardPaths {
    pub audit: PathBuf,
    pub observe: Option<PathBuf>,
}

/// Chain health shown as the KPI badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditSummary {
    pub path: String,
    pub entries_total: usize,
    pub malformed_lines: usize,
    /// `VALID` or `BROKEN` (conservative on read errors / bad lines).
    pub chain_status: String,
    pub broken_index: Option<usize>,
    pub latest_hash: Option<String>,
    pub read_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DecisionCounts {
    pub total: u64,
    pub allow: u64,
    pub allow_flagged: u64,
    pub deny: u64,
    pub need_confirm: u64,
    pub allow_rate_percent: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimelineBucket {
    pub bucket_start_ms: u64,
    pub total: u64,
    pub allow: u64,
    pub deny: u64,
    pub need_confirm: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObserveSummary {
    pub present: bool,
    pub records: usize,
    pub malformed_lines: usize,
    pub read_error: Option<String>,
}

/// Aggregated dashboard payload (`GET /api/summary`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Summary {
    pub audit: AuditSummary,
    pub decisions: DecisionCounts,
    pub by_reason_code: BTreeMap<String, u64>,
    pub by_risk_level: BTreeMap<String, u64>,
    pub timeline: Vec<TimelineBucket>,
    pub observe: ObserveSummary,
}

/// Validate a bind string and require a loopback address.
///
/// Accepts `host:port` where host is an IP literal (`127.0.0.1`, `::1`)
/// or the literal `localhost` (mapped to `127.0.0.1`). Does not resolve
/// DNS; anything else is rejected with a clear error.
pub fn validate_bind(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(String::from(
            "--bind requires a loopback address (host:port)",
        ));
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix("localhost:") {
        format!("127.0.0.1:{rest}")
    } else {
        trimmed.to_string()
    };
    let address: SocketAddr = normalized.parse().map_err(|_| {
        format!("invalid --bind `{trimmed}`: expected an IP host:port such as 127.0.0.1:8788")
    })?;
    if !address.ip().is_loopback() {
        return Err(format!(
            "refusing to bind non-loopback address `{trimmed}`: callwarden-dashboard only serves 127.0.0.1 / ::1"
        ));
    }
    Ok(address)
}

fn load_entries(path: &Path) -> (Vec<AuditEntry>, usize, Option<usize>, Option<String>) {
    let content = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            return (
                Vec::new(),
                0,
                None,
                Some(format!("audit log read failed: {error}")),
            )
        }
    };
    let mut entries = Vec::new();
    let mut malformed = 0usize;
    let mut first_bad: Option<usize> = None;
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(line) {
            Ok(entry) => entries.push(entry),
            Err(_) => {
                malformed += 1;
                if first_bad.is_none() {
                    first_bad = Some(entries.len());
                }
            }
        }
    }
    (entries, malformed, first_bad, None)
}

fn verdict_key(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allow",
        Verdict::AllowFlagged => "allow_flagged",
        Verdict::Deny => "deny",
        Verdict::NeedConfirm => "need_confirm",
    }
}

fn short_hash(hash: &str) -> String {
    hash.chars().take(12).collect()
}

fn round_one_decimal(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

/// Build the aggregated summary from the configured input files.
pub fn build_summary(paths: &DashboardPaths) -> Summary {
    let (entries, malformed_lines, first_bad, read_error) = load_entries(&paths.audit);
    let (chain_status, broken_index) = if read_error.is_some() {
        (String::from("BROKEN"), None)
    } else if let Some(bad) = first_bad {
        (String::from("BROKEN"), Some(bad))
    } else {
        match verify_chain(&entries) {
            ChainVerification::Valid => (String::from("VALID"), None),
            ChainVerification::Broken { index } => (String::from("BROKEN"), Some(index)),
        }
    };
    let latest_hash = entries.last().map(|entry| entry.hash.clone());

    let mut allow = 0u64;
    let mut allow_flagged = 0u64;
    let mut deny = 0u64;
    let mut need_confirm = 0u64;
    let mut by_reason_code: BTreeMap<String, u64> = BTreeMap::new();
    let mut buckets: BTreeMap<u64, TimelineBucket> = BTreeMap::new();
    for entry in &entries {
        match verdict_key(entry.decision) {
            "allow" => allow += 1,
            "allow_flagged" => allow_flagged += 1,
            "deny" => deny += 1,
            _ => need_confirm += 1,
        }
        if let Some(reason) = &entry.reason_code {
            *by_reason_code
                .entry(reason.as_str().to_string())
                .or_insert(0) += 1;
        }
        let bucket_start_ms = entry.ts_ms - (entry.ts_ms % 3_600_000);
        let bucket = buckets
            .entry(bucket_start_ms)
            .or_insert_with(|| TimelineBucket {
                bucket_start_ms,
                total: 0,
                allow: 0,
                deny: 0,
                need_confirm: 0,
            });
        bucket.total += 1;
        match verdict_key(entry.decision) {
            "allow" | "allow_flagged" => bucket.allow += 1,
            "deny" => bucket.deny += 1,
            _ => bucket.need_confirm += 1,
        }
    }
    let total = entries.len() as u64;
    let allowed = allow + allow_flagged;
    let allow_rate_percent = if total == 0 {
        0.0
    } else {
        round_one_decimal(allowed as f64 / total as f64 * 100.0)
    };

    let mut by_risk_level: BTreeMap<String, u64> = BTreeMap::new();
    for level in ["L1", "L2", "L3", "L4", "unknown"] {
        by_risk_level.insert(level.to_string(), 0);
    }
    let observe = match &paths.observe {
        None => ObserveSummary {
            present: false,
            records: 0,
            malformed_lines: 0,
            read_error: None,
        },
        Some(observe_path) => match std::fs::read_to_string(observe_path) {
            Err(error) => ObserveSummary {
                present: false,
                records: 0,
                malformed_lines: 0,
                read_error: Some(format!("observe log read failed: {error}")),
            },
            Ok(content) => {
                let mut records = 0usize;
                let mut observe_malformed = 0usize;
                for line in content.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let parsed = serde_json::from_str::<Value>(line);
                    match parsed {
                        Ok(value)
                            if value.get("v").and_then(Value::as_u64) == Some(1)
                                && value.get("verdict").is_some() =>
                        {
                            records += 1;
                            let level = value
                                .get("risk_level")
                                .and_then(Value::as_str)
                                .filter(|raw| matches!(*raw, "L1" | "L2" | "L3" | "L4"))
                                .unwrap_or("unknown");
                            *by_risk_level.entry(level.to_string()).or_insert(0) += 1;
                        }
                        _ => observe_malformed += 1,
                    }
                }
                ObserveSummary {
                    present: true,
                    records,
                    malformed_lines: observe_malformed,
                    read_error: None,
                }
            }
        },
    };

    Summary {
        audit: AuditSummary {
            path: paths.audit.display().to_string(),
            entries_total: entries.len(),
            malformed_lines,
            chain_status,
            broken_index,
            latest_hash,
            read_error,
        },
        decisions: DecisionCounts {
            total,
            allow,
            allow_flagged,
            deny,
            need_confirm,
            allow_rate_percent,
        },
        by_reason_code,
        by_risk_level,
        timeline: buckets.into_values().collect(),
        observe,
    }
}

/// Build the sanitized event page (`GET /api/events?limit=N`). Latest
/// entries first; only summary fields are exposed (never raw params).
pub fn build_events(paths: &DashboardPaths, limit: usize) -> Value {
    let (entries, malformed_lines, first_bad, read_error) = load_entries(&paths.audit);
    let (chain_status, broken_index) = if read_error.is_some() {
        (String::from("BROKEN"), None)
    } else if let Some(bad) = first_bad {
        (String::from("BROKEN"), Some(bad))
    } else {
        match verify_chain(&entries) {
            ChainVerification::Valid => (String::from("VALID"), None),
            ChainVerification::Broken { index } => (String::from("BROKEN"), Some(index)),
        }
    };
    let total = entries.len();
    let limited = limit.clamp(1, MAX_EVENT_LIMIT);
    let mut events = Vec::new();
    for (index, entry) in entries.iter().enumerate().rev().take(limited) {
        events.push(json!({
            "index": index,
            "ts_ms": entry.ts_ms,
            "decision": verdict_key(entry.decision),
            "reason_code": entry.reason_code.map(|code| code.as_str()),
            "flags": entry.flags,
            "rule_version": entry.rule_version,
            "policy_hash": short_hash(&entry.policy_hash),
            "params_mode": entry.params.mode.as_str(),
            "param_keys": entry.params.keys.clone().unwrap_or_default(),
            "event_digest": short_hash(&entry.event_digest),
            "hash": short_hash(&entry.hash),
            "prev_hash": short_hash(&entry.prev_hash),
        }));
    }
    json!({
        "limit": limited,
        "total": total,
        "entries_total": total,
        "malformed_lines": malformed_lines,
        "chain_status": chain_status,
        "broken_index": broken_index,
        "read_error": read_error,
        "events": events,
    })
}

/// Parsed HTTP response for the pure request handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: String,
    pub extra_headers: Vec<(&'static str, &'static str)>,
}

fn json_response(status: u16, reason: &'static str, body: Value) -> HttpResponse {
    HttpResponse {
        status,
        reason,
        content_type: "application/json; charset=utf-8",
        body: serde_json::to_string(&body).unwrap_or_else(|_| String::from("{}")),
        extra_headers: Vec::new(),
    }
}

fn parse_limit(query: Option<&str>) -> usize {
    let Some(query) = query else {
        return DEFAULT_EVENT_LIMIT;
    };
    for pair in query.split('&') {
        if let Some(raw) = pair.strip_prefix("limit=") {
            if let Ok(parsed) = raw.parse::<usize>() {
                return parsed.clamp(1, MAX_EVENT_LIMIT);
            }
        }
    }
    DEFAULT_EVENT_LIMIT
}

/// Pure HTTP router: `(method, target)` → response. Only `GET` is served.
pub fn handle_request(paths: &DashboardPaths, method: &str, target: &str) -> HttpResponse {
    if method != "GET" {
        let mut response = json_response(
            405,
            "Method Not Allowed",
            json!({ "error": "method_not_allowed", "allowed": ["GET"] }),
        );
        response.extra_headers.push(("Allow", "GET"));
        return response;
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    match path {
        "/" | "/index.html" => HttpResponse {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: String::from(INDEX_HTML),
            extra_headers: Vec::new(),
        },
        "/api/summary" => {
            let summary = build_summary(paths);
            let value = serde_json::to_value(&summary).unwrap_or_else(|_| json!({}));
            json_response(200, "OK", value)
        }
        "/api/events" => {
            let limit = parse_limit(query);
            json_response(200, "OK", build_events(paths, limit))
        }
        _ => json_response(
            404,
            "Not Found",
            json!({ "error": "not_found", "routes": ["/", "/api/summary", "/api/events?limit=100"] }),
        ),
    }
}

const SECURITY_HEADERS: [(&str, &str); 5] = [
    (
        "Content-Security-Policy",
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
];

fn write_response(stream: &mut TcpStream, response: &HttpResponse) -> std::io::Result<()> {
    use std::io::Write;
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.reason,
        response.content_type,
        response.body.len()
    );
    for (name, value) in SECURITY_HEADERS.iter().chain(response.extra_headers.iter()) {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(response.body.as_bytes())?;
    stream.flush()
}

fn read_request_head(stream: &mut TcpStream) -> Option<(String, String)> {
    use std::io::Read;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..pos]);
            let mut lines = head.lines();
            let request_line = lines.next().unwrap_or("");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let version = parts.next().unwrap_or("");
            if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
                return None;
            }
            return Some((method, target));
        }
        if buffer.len() >= 16 * 1024 {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
}

fn handle_connection(mut stream: TcpStream, paths: Arc<DashboardPaths>) {
    let Some((method, target)) = read_request_head(&mut stream) else {
        let response = json_response(400, "Bad Request", json!({ "error": "bad_request" }));
        let _ = write_response(&mut stream, &response);
        return;
    };
    let response = handle_request(&paths, &method, &target);
    let _ = write_response(&mut stream, &response);
}

/// Serve HTTP until `stop` becomes true. Loopback listeners only; the
/// caller is responsible for passing a loopback-bound `TcpListener`.
pub fn serve(listener: TcpListener, paths: Arc<DashboardPaths>, stop: Arc<AtomicBool>) {
    let _ = listener.set_nonblocking(true);
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let _ = stream.set_nonblocking(false);
                let paths = Arc::clone(&paths);
                std::thread::spawn(move || handle_connection(stream, paths));
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

const INDEX_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CallWarden Security Dashboard</title>
<style>
:root {
  --bg: #080d19;
  --bg2: #0d1527;
  --card: rgba(18, 27, 48, 0.86);
  --border: #1f2f4d;
  --border2: #2b3f66;
  --text: #e8eefb;
  --muted: #8ea0c2;
  --accent: #5eead4;
  --accent2: #60a5fa;
  --green: #34d399;
  --red: #f87171;
  --amber: #fbbf24;
  --violet: #a78bfa;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  min-height: 100vh;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  color: var(--text);
  background:
    radial-gradient(1100px 500px at 8% -8%, rgba(94, 234, 212, 0.12), transparent 62%),
    radial-gradient(900px 460px at 95% 0%, rgba(96, 165, 250, 0.14), transparent 60%),
    linear-gradient(180deg, #080d19 0%, #0a1122 55%, #070c17 100%);
  background-attachment: fixed;
}
.shell { max-width: 1180px; margin: 0 auto; padding: 26px 22px 44px; }
header.top {
  display: flex; flex-wrap: wrap; gap: 14px; align-items: center; justify-content: space-between;
  margin-bottom: 20px;
}
.brand { display: flex; align-items: center; gap: 14px; }
.logo {
  width: 42px; height: 42px; border-radius: 12px;
  background: linear-gradient(135deg, #0f766e, #1d4ed8);
  display: grid; place-items: center;
  box-shadow: 0 0 0 1px rgba(94, 234, 212, 0.35), 0 10px 30px rgba(29, 78, 216, 0.35);
}
.logo svg { width: 24px; height: 24px; }
h1 { font-size: 21px; margin: 0; letter-spacing: 0.2px; font-weight: 650; }
.sub { color: var(--muted); font-size: 12.5px; margin-top: 3px; }
.controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
button, select {
  font: inherit; color: var(--text); cursor: pointer;
  background: rgba(24, 36, 62, 0.9);
  border: 1px solid var(--border2);
  border-radius: 10px; padding: 7px 12px; font-size: 13px;
  transition: border-color .15s ease, background .15s ease, transform .05s ease;
}
button:hover { border-color: var(--accent); background: rgba(30, 46, 80, 0.95); }
button:active { transform: translateY(1px); }
button.active { border-color: var(--accent); color: var(--accent); background: rgba(94, 234, 212, 0.09); }
.lang-switch { display: inline-flex; border: 1px solid var(--border2); border-radius: 10px; overflow: hidden; }
.lang-switch button { border: 0; border-radius: 0; padding: 7px 11px; }
.auto { display: inline-flex; align-items: center; gap: 7px; color: var(--muted); font-size: 12.5px; }
.auto input { accent-color: var(--accent); }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(168px, 1fr)); gap: 13px; margin-bottom: 16px; }
.kpi {
  background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 15px 16px;
  box-shadow: 0 14px 34px rgba(0, 0, 0, 0.28);
  position: relative; overflow: hidden;
}
.kpi::after {
  content: ""; position: absolute; inset: 0 auto 0 0; width: 3px;
  background: var(--kcolor, var(--accent2)); opacity: 0.85;
}
.kpi .label { color: var(--muted); font-size: 12px; letter-spacing: 0.4px; text-transform: uppercase; }
.kpi .value { font-size: 29px; font-weight: 700; margin-top: 6px; line-height: 1.05; font-variant-numeric: tabular-nums; }
.kpi .hint { color: var(--muted); font-size: 11.5px; margin-top: 6px; word-break: break-all; }
.badge {
  display: inline-flex; align-items: center; gap: 6px; font-size: 13px; font-weight: 650;
  padding: 4px 10px; border-radius: 999px; border: 1px solid transparent;
}
.badge.valid { color: var(--green); background: rgba(52, 211, 153, 0.12); border-color: rgba(52, 211, 153, 0.4); }
.badge.broken { color: var(--red); background: rgba(248, 113, 113, 0.13); border-color: rgba(248, 113, 113, 0.45); }
.badge .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; box-shadow: 0 0 10px currentColor; }
.grid2 { display: grid; grid-template-columns: 1.5fr 1fr; gap: 14px; margin-bottom: 14px; }
@media (max-width: 880px) { .grid2 { grid-template-columns: 1fr; } }
.card {
  background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 16px 17px;
  box-shadow: 0 14px 34px rgba(0, 0, 0, 0.28); min-width: 0;
}
.card h2 { font-size: 13.5px; margin: 0 0 12px; color: #c7d5f2; font-weight: 620; letter-spacing: 0.3px; display: flex; justify-content: space-between; gap: 10px; align-items: baseline; }
.card h2 .mini { color: var(--muted); font-size: 11.5px; font-weight: 400; }
.chart { width: 100%; height: auto; display: block; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 9px; color: var(--muted); font-size: 11.5px; }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
.swatch { width: 9px; height: 9px; border-radius: 3px; display: inline-block; }
.bars { display: flex; flex-direction: column; gap: 8px; }
.bar-row { display: grid; grid-template-columns: 82px 1fr 44px; gap: 9px; align-items: center; font-size: 12px; }
.bar-row .name { color: #c7d5f2; font-variant-numeric: tabular-nums; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.bar-track { height: 9px; background: rgba(148, 163, 184, 0.14); border-radius: 999px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, #38bdf8, #818cf8); }
.bar-row .count { text-align: right; color: var(--muted); font-variant-numeric: tabular-nums; }
.empty { color: var(--muted); font-size: 12.5px; padding: 8px 0; }
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 11px; }
.filters { display: flex; gap: 7px; flex-wrap: wrap; }
.filters button { padding: 5px 11px; font-size: 12px; }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
thead th {
  text-align: left; color: var(--muted); font-weight: 600; font-size: 11.5px; letter-spacing: 0.25px;
  padding: 9px 11px; background: rgba(13, 21, 39, 0.7); border-bottom: 1px solid var(--border); white-space: nowrap;
}
tbody td { padding: 8px 11px; border-bottom: 1px solid rgba(31, 47, 77, 0.6); white-space: nowrap; font-variant-numeric: tabular-nums; }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover { background: rgba(96, 165, 250, 0.06); }
.pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 650; letter-spacing: 0.2px; }
.pill.allow, .pill.allow_flagged { color: var(--green); background: rgba(52, 211, 153, 0.12); border: 1px solid rgba(52, 211, 153, 0.35); }
.pill.deny { color: var(--red); background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.4); }
.pill.need_confirm { color: var(--amber); background: rgba(251, 191, 36, 0.12); border: 1px solid rgba(251, 191, 36, 0.4); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; color: #a9bbdd; }
.flags { color: var(--violet); }
.foot { margin-top: 15px; color: var(--muted); font-size: 11.5px; display: flex; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.err { color: var(--red); }
</style>
</head>
<body>
<div class="shell">
  <header class="top">
    <div class="brand">
      <div class="logo" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="#e6fffb" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 2.6 20 5.6v6.1c0 4.9-3.3 8.5-8 9.9-4.7-1.4-8-5-8-9.9V5.6l8-3Z"/>
          <path d="m8.6 12.1 2.3 2.3 4.5-4.6"/>
        </svg>
      </div>
      <div>
        <h1 data-i18n="title">CallWarden Security Dashboard</h1>
        <div class="sub" data-i18n="subtitle">Read-only local view of your audit chain · 127.0.0.1 only</div>
      </div>
    </div>
    <div class="controls">
      <div class="lang-switch" role="group" aria-label="Language">
        <button id="lang-en" class="active" type="button">EN</button>
        <button id="lang-zh" type="button">中文</button>
      </div>
      <label class="auto"><input id="auto" type="checkbox" checked><span data-i18n="autoRefresh">Auto refresh 5s</span></label>
      <button id="refresh" type="button" data-i18n="refresh">Refresh</button>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi" style="--kcolor: var(--accent2)">
      <div class="label" data-i18n="kpiTotal">Total decisions</div>
      <div class="value" id="kpi-total">–</div>
      <div class="hint" id="kpi-entries"></div>
    </div>
    <div class="kpi" style="--kcolor: var(--green)">
      <div class="label" data-i18n="kpiAllowRate">Allow rate</div>
      <div class="value" id="kpi-allow-rate">–</div>
      <div class="hint" id="kpi-allow"></div>
    </div>
    <div class="kpi" style="--kcolor: var(--red)">
      <div class="label" data-i18n="kpiDenied">Denied</div>
      <div class="value" id="kpi-deny">–</div>
      <div class="hint" data-i18n="kpiDeniedHint">Blocked by policy or engine</div>
    </div>
    <div class="kpi" style="--kcolor: var(--amber)">
      <div class="label" data-i18n="kpiConfirm">Need confirm</div>
      <div class="value" id="kpi-confirm">–</div>
      <div class="hint" data-i18n="kpiConfirmHint">Awaiting human decision</div>
    </div>
    <div class="kpi" style="--kcolor: var(--accent)">
      <div class="label" data-i18n="kpiChain">Audit chain</div>
      <div class="value" id="kpi-chain">–</div>
      <div class="hint mono" id="kpi-hash"></div>
    </div>
  </section>

  <section class="grid2">
    <div class="card">
      <h2><span data-i18n="trendTitle">Decision trend by hour</span><span class="mini" data-i18n="trendHint">allow / deny / confirm</span></h2>
      <div id="trend-chart"></div>
      <div class="legend">
        <span><i class="swatch" style="background: var(--green)"></i><span data-i18n="legendAllow">Allow</span></span>
        <span><i class="swatch" style="background: var(--red)"></i><span data-i18n="legendDeny">Deny</span></span>
        <span><i class="swatch" style="background: var(--amber)"></i><span data-i18n="legendConfirm">Need confirm</span></span>
      </div>
    </div>
    <div class="card">
      <h2><span data-i18n="riskTitle">Risk level distribution</span><span class="mini" data-i18n="riskHint">from observe log</span></h2>
      <div id="risk-bars" class="bars"></div>
    </div>
  </section>

  <section class="card" style="margin-bottom: 14px">
    <h2><span data-i18n="reasonTitle">Reason code breakdown</span><span class="mini" data-i18n="reasonHint">denials &amp; confirmations</span></h2>
    <div id="reason-bars" class="bars"></div>
  </section>

  <section class="card">
    <div class="toolbar">
      <h2 style="margin: 0"><span data-i18n="eventsTitle">Sanitized event stream</span> <span class="mini" id="events-count"></span></h2>
      <div class="filters" id="filters">
        <button type="button" class="active" data-filter="all" data-i18n="filterAll">All</button>
        <button type="button" data-filter="allow" data-i18n="filterAllow">Allow</button>
        <button type="button" data-filter="deny" data-i18n="filterDeny">Deny</button>
        <button type="button" data-filter="need_confirm" data-i18n="filterConfirm">Need confirm</button>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th data-i18n="colTime">Time</th>
            <th data-i18n="colDecision">Decision</th>
            <th data-i18n="colReason">Reason</th>
            <th data-i18n="colFlags">Flags</th>
            <th data-i18n="colKeys">Param keys</th>
            <th data-i18n="colRule">Rule version</th>
            <th data-i18n="colHash">Entry hash</th>
          </tr>
        </thead>
        <tbody id="events-body"></tbody>
      </table>
    </div>
    <div class="foot">
      <span data-i18n="footNote">Read-only · sanitized summaries only · no raw arguments or secrets are shown</span>
      <span id="status-line"></span>
    </div>
  </section>
</div>
<script>
(function () {
  "use strict";
  var I18N = {
    en: {
      title: "CallWarden Security Dashboard",
      subtitle: "Read-only local view of your audit chain · 127.0.0.1 only",
      autoRefresh: "Auto refresh 5s",
      refresh: "Refresh",
      kpiTotal: "Total decisions",
      kpiAllowRate: "Allow rate",
      kpiDenied: "Denied",
      kpiDeniedHint: "Blocked by policy or engine",
      kpiConfirm: "Need confirm",
      kpiConfirmHint: "Awaiting human decision",
      kpiChain: "Audit chain",
      trendTitle: "Decision trend by hour",
      trendHint: "allow / deny / confirm",
      legendAllow: "Allow",
      legendDeny: "Deny",
      legendConfirm: "Need confirm",
      riskTitle: "Risk level distribution",
      riskHint: "from observe log",
      reasonTitle: "Reason code breakdown",
      reasonHint: "denials & confirmations",
      eventsTitle: "Sanitized event stream",
      filterAll: "All",
      filterAllow: "Allow",
      filterDeny: "Deny",
      filterConfirm: "Need confirm",
      colTime: "Time",
      colDecision: "Decision",
      colReason: "Reason",
      colFlags: "Flags",
      colKeys: "Param keys",
      colRule: "Rule version",
      colHash: "Entry hash",
      footNote: "Read-only · sanitized summaries only · no raw arguments or secrets are shown",
      valid: "VALID",
      broken: "BROKEN",
      decisions: "decisions",
      entriesLabel: "entries",
      allowLabel: "allowed",
      latestHash: "head",
      noData: "No data yet",
      riskMissing: "No observe log configured",
      riskOnlyObserve: "Risk levels come from --observe",
      flagsNone: "–",
      confirmShort: "confirm",
      updated: "updated",
      errorPrefix: "Error: "
    },
    zh: {
      title: "CallWarden 安全仪表盘",
      subtitle: "本机只读审计链视图 · 仅限 127.0.0.1",
      autoRefresh: "每 5 秒自动刷新",
      refresh: "刷新",
      kpiTotal: "总决策数",
      kpiAllowRate: "放行率",
      kpiDenied: "拦截数",
      kpiDeniedHint: "被策略或引擎拒绝",
      kpiConfirm: "需确认数",
      kpiConfirmHint: "等待人工确认",
      kpiChain: "审计链完整性",
      trendTitle: "按小时决策趋势",
      trendHint: "放行 / 拦截 / 需确认",
      legendAllow: "放行",
      legendDeny: "拦截",
      legendConfirm: "需确认",
      riskTitle: "风险等级分布",
      riskHint: "来自观察日志",
      reasonTitle: "原因码分布",
      reasonHint: "拒绝与确认原因",
      eventsTitle: "脱敏事件流",
      filterAll: "全部",
      filterAllow: "放行",
      filterDeny: "拦截",
      filterConfirm: "需确认",
      colTime: "时间",
      colDecision: "裁决",
      colReason: "原因码",
      colFlags: "标记",
      colKeys: "参数键",
      colRule: "规则版本",
      colHash: "条目哈希",
      footNote: "只读 · 仅展示脱敏摘要 · 不显示原始参数或密钥",
      valid: "完整 VALID",
      broken: "损坏 BROKEN",
      decisions: "条决策",
      entriesLabel: "条记录",
      allowLabel: "已放行",
      latestHash: "链头",
      noData: "暂无数据",
      riskMissing: "未配置观察日志",
      riskOnlyObserve: "风险等级来自 --observe",
      flagsNone: "–",
      confirmShort: "需确认",
      updated: "已更新",
      errorPrefix: "错误："
    }
  };
  var state = { lang: "en", summary: null, events: [], filter: "all", auto: true, timer: null, error: null };
  var NS = "http://www.w3.org/2000/svg";
  function t(key) { return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key; }
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function svgEl(tag, attrs, text) {
    var node = document.createElementNS(NS, tag);
    if (attrs) Object.keys(attrs).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function fmtTime(ts) {
    try {
      var d = new Date(Number(ts));
      var pad = function (n) { return n < 10 ? "0" + n : String(n); };
      return pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
    } catch (e) { return String(ts); }
  }
  function fmtHour(ts) {
    try {
      var d = new Date(Number(ts));
      var pad = function (n) { return n < 10 ? "0" + n : String(n); };
      return pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + pad(d.getHours()) + ":00";
    } catch (e) { return String(ts); }
  }
  function shortHash(h) { return h ? String(h).slice(0, 12) : "—"; }
  function decisionLabel(d) {
    if (d === "allow") return state.lang === "zh" ? "放行" : "allow";
    if (d === "allow_flagged") return state.lang === "zh" ? "放行(标记)" : "allow_flagged";
    if (d === "deny") return state.lang === "zh" ? "拒绝" : "deny";
    if (d === "need_confirm") return state.lang === "zh" ? "需确认" : "need_confirm";
    return String(d);
  }
  function applyStaticText() {
    document.documentElement.lang = state.lang === "zh" ? "zh-CN" : "en";
    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      node.textContent = t(node.getAttribute("data-i18n"));
    });
    $("lang-en").classList.toggle("active", state.lang === "en");
    $("lang-zh").classList.toggle("active", state.lang === "zh");
  }
  function renderKpis() {
    var s = state.summary;
    if (!s) return;
    $("kpi-total").textContent = String(s.decisions.total);
    $("kpi-entries").textContent = s.decisions.total + " " + t("decisions") + " · " + s.audit.entries_total + " " + t("entriesLabel");
    $("kpi-allow-rate").textContent = s.decisions.allow_rate_percent.toFixed(1) + "%";
    $("kpi-allow").textContent = (s.decisions.allow + s.decisions.allow_flagged) + " " + t("allowLabel");
    $("kpi-deny").textContent = String(s.decisions.deny);
    $("kpi-confirm").textContent = String(s.decisions.need_confirm);
    var chainEl = $("kpi-chain");
    chainEl.textContent = "";
    var ok = s.audit.chain_status === "VALID";
    var badge = el("span", "badge " + (ok ? "valid" : "broken"));
    badge.appendChild(el("span", "dot"));
    badge.appendChild(el("span", "", t(ok ? "valid" : "broken")));
    chainEl.appendChild(badge);
    var hash = $("kpi-hash");
    if (s.audit.latest_hash) {
      hash.textContent = t("latestHash") + " " + shortHash(s.audit.latest_hash);
    } else if (s.audit.read_error) {
      hash.textContent = s.audit.read_error;
      hash.classList.add("err");
    } else {
      hash.textContent = t("noData");
    }
  }
  function renderTrend() {
    var host = $("trend-chart");
    host.textContent = "";
    var s = state.summary;
    var buckets = (s && s.timeline) ? s.timeline.slice(-24) : [];
    if (!buckets.length) {
      host.appendChild(el("div", "empty", t("noData")));
      return;
    }
    var W = 640, H = 210, padL = 34, padR = 12, padT = 14, padB = 38;
    var plotW = W - padL - padR, plotH = H - padT - padB;
    var maxTotal = 1;
    buckets.forEach(function (b) { if (b.total > maxTotal) maxTotal = b.total; });
    var svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, class: "chart", role: "img", "aria-label": t("trendTitle") });
    for (var g = 0; g <= 4; g += 1) {
      var gy = padT + plotH - (plotH * g / 4);
      svg.appendChild(svgEl("line", { x1: padL, y1: gy, x2: W - padR, y2: gy, stroke: "rgba(148,163,184,0.16)", "stroke-width": 1 }));
      var tickVal = Math.round(maxTotal * g / 4);
      svg.appendChild(svgEl("text", { x: padL - 6, y: gy + 4, "text-anchor": "end", fill: "#8ea0c2", "font-size": 10 }, String(tickVal)));
    }
    var slot = plotW / buckets.length;
    var barW = Math.max(4, Math.min(28, slot * 0.58));
    buckets.forEach(function (b, i) {
      var x = padL + slot * i + (slot - barW) / 2;
      var total = b.total || 0;
      var totalH = plotH * (total / maxTotal);
      var yBase = padT + plotH;
      var allowH = total > 0 ? totalH * (b.allow / total) : 0;
      var denyH = total > 0 ? totalH * (b.deny / total) : 0;
      var confirmH = total > 0 ? totalH * (b.need_confirm / total) : 0;
      var yAllow = yBase - allowH;
      svg.appendChild(svgEl("rect", { x: x, y: yAllow, width: barW, height: Math.max(0, allowH), rx: 2, fill: "#34d399", opacity: 0.92 }));
      var yDeny = yAllow - denyH;
      svg.appendChild(svgEl("rect", { x: x, y: yDeny, width: barW, height: Math.max(0, denyH), rx: 2, fill: "#f87171", opacity: 0.92 }));
      var yConfirm = yDeny - confirmH;
      svg.appendChild(svgEl("rect", { x: x, y: yConfirm, width: barW, height: Math.max(0, confirmH), rx: 2, fill: "#fbbf24", opacity: 0.92 }));
      svg.appendChild(svgEl("title", null, fmtHour(b.bucket_start_ms) + " · total " + total + " · allow " + b.allow + " · deny " + b.deny + " · confirm " + b.need_confirm));
      if (buckets.length <= 8 || i % Math.ceil(buckets.length / 8) === 0) {
        svg.appendChild(svgEl("text", { x: x + barW / 2, y: H - 16, "text-anchor": "middle", fill: "#8ea0c2", "font-size": 9.5 }, fmtHour(b.bucket_start_ms).slice(6)));
      }
    });
    host.appendChild(svg);
  }
  function renderBars(hostId, entries, total, colorClass) {
    var host = $(hostId);
    host.textContent = "";
    if (!entries.length) {
      host.appendChild(el("div", "empty", t("noData")));
      return;
    }
    var max = 1;
    entries.forEach(function (pair) { if (pair[1] > max) max = pair[1]; });
    entries.forEach(function (pair) {
      var row = el("div", "bar-row");
      row.appendChild(el("div", "name", pair[0]));
      var track = el("div", "bar-track");
      var fill = el("div", "bar-fill");
      fill.style.width = Math.max(2, Math.round((pair[1] / max) * 100)) + "%";
      if (colorClass) fill.style.background = colorClass;
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("div", "count", pair[1] + (total ? " (" + Math.round((pair[1] / total) * 100) + "%)" : "")));
      host.appendChild(row);
    });
  }
  function renderReason() {
    var s = state.summary;
    if (!s) return;
    var entries = Object.keys(s.by_reason_code).map(function (k) { return [k, s.by_reason_code[k]]; });
    entries.sort(function (a, b) { return b[1] - a[1] || a[0].localeCompare(b[0]); });
    renderBars("reason-bars", entries.slice(0, 10), s.decisions.total, null);
  }
  function renderRisk() {
    var s = state.summary;
    var host = $("risk-bars");
    if (!s) return;
    if (!s.observe || !s.observe.present) {
      host.textContent = "";
      host.appendChild(el("div", "empty", s.observe && s.observe.read_error ? s.observe.read_error : t("riskMissing")));
      return;
    }
    var order = ["L4", "L3", "L2", "L1", "unknown"];
    var entries = [];
    order.forEach(function (level) {
      var count = s.by_risk_level[level] || 0;
      if (count > 0) entries.push([level, count]);
    });
    if (!entries.length) {
      host.textContent = "";
      host.appendChild(el("div", "empty", t("noData")));
      return;
    }
    renderBars("risk-bars", entries, s.observe.records, "linear-gradient(90deg, #a78bfa, #60a5fa)");
  }
  function renderEvents() {
    var body = $("events-body");
    body.textContent = "";
    var list = state.events || [];
    var filtered = list.filter(function (ev) {
      if (state.filter === "all") return true;
      if (state.filter === "allow") return ev.decision === "allow" || ev.decision === "allow_flagged";
      return ev.decision === state.filter;
    });
    $("events-count").textContent = "(" + filtered.length + "/" + list.length + ")";
    if (!filtered.length) {
      var tr = el("tr");
      var td = el("td", "empty", t("noData"));
      td.colSpan = 7;
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    filtered.forEach(function (ev) {
      var tr = el("tr");
      tr.appendChild(el("td", "mono", fmtTime(ev.ts_ms)));
      var tdDecision = el("td");
      tdDecision.appendChild(el("span", "pill " + ev.decision, decisionLabel(ev.decision)));
      tr.appendChild(tdDecision);
      tr.appendChild(el("td", "mono", ev.reason_code || "—"));
      tr.appendChild(el("td", "flags mono", (ev.flags && ev.flags.length) ? ev.flags.join(", ") : t("flagsNone")));
      tr.appendChild(el("td", "mono", (ev.param_keys && ev.param_keys.length) ? ev.param_keys.join(", ") : "—"));
      tr.appendChild(el("td", "mono", ev.rule_version || "—"));
      tr.appendChild(el("td", "mono", shortHash(ev.hash)));
      body.appendChild(tr);
    });
  }
  function setStatus(text, isError) {
    var node = $("status-line");
    node.textContent = text;
    node.classList.toggle("err", Boolean(isError));
  }
  function renderAll() {
    applyStaticText();
    renderKpis();
    renderTrend();
    renderReason();
    renderRisk();
    renderEvents();
    if (state.error) {
      setStatus(t("errorPrefix") + state.error, true);
    } else if (state.summary) {
      setStatus(t("updated") + " " + fmtTime(Date.now()), false);
    }
  }
  function fetchJson(url) {
    return fetch(url, { cache: "no-store" }).then(function (resp) {
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      return resp.json();
    });
  }
  function load() {
    Promise.all([fetchJson("/api/summary"), fetchJson("/api/events?limit=" + 100)])
      .then(function (results) {
        state.summary = results[0];
        state.events = (results[1] && results[1].events) ? results[1].events : [];
        state.error = null;
        renderAll();
      })
      .catch(function (err) {
        state.error = err && err.message ? err.message : String(err);
        renderAll();
      });
  }
  function wire() {
    $("lang-en").addEventListener("click", function () { state.lang = "en"; renderAll(); });
    $("lang-zh").addEventListener("click", function () { state.lang = "zh"; renderAll(); });
    $("refresh").addEventListener("click", load);
    $("auto").addEventListener("change", function (event) {
      state.auto = Boolean(event.target.checked);
      restartTimer();
    });
    $("filters").addEventListener("click", function (event) {
      var target = event.target;
      if (!target || !target.getAttribute) return;
      var filter = target.getAttribute("data-filter");
      if (!filter) return;
      state.filter = filter;
      Array.prototype.forEach.call($("filters").querySelectorAll("button"), function (btn) {
        btn.classList.toggle("active", btn.getAttribute("data-filter") === filter);
      });
      renderEvents();
    });
    restartTimer();
  }
  function restartTimer() {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    if (state.auto) state.timer = setInterval(load, 5000);
  }
  wire();
  applyStaticText();
  load();
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use callwarden_audit::build_audit_entry;
    use callwarden_schema::audit::AuditEntry;
    use callwarden_schema::decision::{Decision, ReasonDetail, SummaryFacts, Verdict};
    use callwarden_schema::event::{Channel, Event, SourceTier};
    use callwarden_schema::policy::Policy;
    use callwarden_schema::reason::ReasonCode;
    use callwarden_schema::state::StateSnapshot;
    use std::io::{Read, Write};

    fn temp_file(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("cw-dashboard-test-{}-{}", std::process::id(), name));
        let _ = std::fs::create_dir_all(&dir);
        dir.join(format!("{name}.jsonl"))
    }

    fn policy() -> Policy {
        serde_json::from_value(json!({
            "schema_version": 1,
            "policy_id": "dashboard-test",
            "revision": 1,
            "defaults": { "unknown_param_fields": "reject" },
            "budgets": { "max_steps_per_session": 10 },
            "rules": [
                { "id": "allow-weather", "match": { "tool": "get_weather" }, "decision": "allow" }
            ]
        }))
        .expect("policy fixture")
    }

    fn build_chain(count: usize) -> Vec<AuditEntry> {
        let policies = vec![policy()];
        let event = Event::ToolCall {
            session: String::from("s-1"),
            principal: String::from("device-owner"),
            tool: String::from("get_weather"),
            args: json!({ "city": "Hangzhou" }),
            source: SourceTier::Trusted,
            channel: Channel::LocalUser,
            confirm_token: None,
            resolved_paths: Vec::new(),
            scan_findings: Vec::new(),
            context_state: None,
            external_signals: Vec::new(),
        };
        let state = StateSnapshot {
            session: String::from("s-1"),
            ..StateSnapshot::default()
        };
        let mut entries = Vec::new();
        let mut prev =
            String::from("0000000000000000000000000000000000000000000000000000000000000000");
        for i in 0..count {
            let verdict = if i % 3 == 0 {
                Verdict::Deny
            } else {
                Verdict::Allow
            };
            let decision = Decision::new(
                verdict,
                (verdict == Verdict::Deny).then_some(ReasonDetail {
                    code: ReasonCode::PolicyDenied,
                    params: None,
                }),
                SummaryFacts {
                    tool: String::from("get_weather"),
                    canonical_target: None,
                    risk_level: None,
                    irreversible: None,
                    causal_context: None,
                },
                None,
                Vec::new(),
            )
            .expect("decision");
            let entry = build_audit_entry(&callwarden_audit::AuditInput {
                ts_ms: 1_796_000_000_000 + (i as u64) * 60_000,
                engine_version: env!("CARGO_PKG_VERSION"),
                policies: &policies,
                event: &event,
                decision: &decision,
                state: &state,
                args: &json!({ "city": "Hangzhou" }),
                prev_hash: &prev,
            })
            .expect("entry");
            prev = entry.hash.clone();
            entries.push(entry);
        }
        entries
    }

    fn write_jsonl(path: &Path, entries: &[AuditEntry]) {
        let text = entries
            .iter()
            .map(|entry| serde_json::to_string(entry).expect("entry json"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(path, text + "\n").expect("write jsonl");
    }

    #[test]
    fn validate_bind_rejects_non_loopback_and_accepts_localhost() {
        assert_eq!(
            validate_bind("127.0.0.1:8788").expect("loopback"),
            "127.0.0.1:8788".parse::<SocketAddr>().expect("addr")
        );
        assert_eq!(
            validate_bind("localhost:9000").expect("localhost map"),
            "127.0.0.1:9000".parse::<SocketAddr>().expect("addr")
        );
        assert!(validate_bind("[::1]:8788").is_ok());
        for bad in [
            "0.0.0.0:8788",
            "192.0.2.10:8788",
            "[::]:8788",
            "example.com:8788",
            "",
        ] {
            assert!(validate_bind(bad).is_err(), "must reject {bad:?}");
        }
        let message = validate_bind("0.0.0.0:8788").expect_err("error");
        assert!(message.contains("loopback"), "{message}");
    }

    #[test]
    fn summary_aggregates_valid_chain_and_decisions() {
        let audit_path = temp_file("summary-valid");
        let entries = build_chain(6);
        write_jsonl(&audit_path, &entries);
        let paths = DashboardPaths {
            audit: audit_path.clone(),
            observe: None,
        };
        let summary = build_summary(&paths);
        assert_eq!(summary.audit.chain_status, "VALID");
        assert_eq!(summary.audit.entries_total, 6);
        assert_eq!(summary.audit.broken_index, None);
        assert_eq!(
            summary.audit.latest_hash.as_deref(),
            Some(entries[5].hash.as_str())
        );
        assert_eq!(summary.decisions.total, 6);
        assert_eq!(summary.decisions.deny, 2);
        assert_eq!(summary.decisions.allow, 4);
        assert_eq!(summary.decisions.allow_rate_percent, 66.7);
        assert_eq!(summary.by_reason_code.get("GW-021"), Some(&2));
        assert_eq!(summary.timeline.len(), 1);
        assert_eq!(summary.timeline[0].total, 6);
        assert!(!summary.observe.present);
    }

    #[test]
    fn summary_detects_tampered_and_malformed_chain() {
        let audit_path = temp_file("summary-broken");
        let mut entries = build_chain(4);
        entries[1].decision = Verdict::Deny;
        write_jsonl(&audit_path, &entries);
        let paths = DashboardPaths {
            audit: audit_path.clone(),
            observe: None,
        };
        let summary = build_summary(&paths);
        assert_eq!(summary.audit.chain_status, "BROKEN");
        assert_eq!(summary.audit.broken_index, Some(1));

        let malformed_path = temp_file("summary-malformed");
        let mut content = std::fs::read_to_string(&audit_path).expect("read");
        content.push_str("{not valid json\n");
        std::fs::write(&malformed_path, content).expect("write");
        let paths = DashboardPaths {
            audit: malformed_path,
            observe: None,
        };
        let summary = build_summary(&paths);
        assert_eq!(summary.audit.chain_status, "BROKEN");
        assert_eq!(summary.audit.malformed_lines, 1);
        assert_eq!(summary.audit.broken_index, Some(4));
    }

    #[test]
    fn observe_log_feeds_risk_distribution_without_raw_data() {
        let audit_path = temp_file("observe-audit");
        write_jsonl(&audit_path, &build_chain(2));
        let observe_path = temp_file("observe-log");
        std::fs::write(
            &observe_path,
            "{\"v\":1,\"ts_ms\":1,\"session\":\"s\",\"tool\":\"read_file\",\"risk_level\":\"L3\",\"verdict\":\"allow\",\"reason_code\":null,\"dir_prefixes\":[\"/home/alice\"],\"hosts\":[],\"step_in_session\":1}\n{\"v\":1,\"ts_ms\":2,\"session\":\"s\",\"tool\":\"file_delete\",\"risk_level\":\"L4\",\"verdict\":\"need_confirm\",\"reason_code\":\"GW-010\",\"dir_prefixes\":[],\"hosts\":[],\"step_in_session\":2}\n{\"bad\": true}\n",
        )
        .expect("write observe");
        let paths = DashboardPaths {
            audit: audit_path,
            observe: Some(observe_path),
        };
        let summary = build_summary(&paths);
        assert!(summary.observe.present);
        assert_eq!(summary.observe.records, 2);
        assert_eq!(summary.observe.malformed_lines, 1);
        assert_eq!(summary.by_risk_level.get("L3"), Some(&1));
        assert_eq!(summary.by_risk_level.get("L4"), Some(&1));
        assert_eq!(summary.by_risk_level.get("unknown"), Some(&0));
        let text = serde_json::to_string(&summary).expect("json");
        assert!(
            !text.contains("/home/alice"),
            "summary must not leak paths: {text}"
        );
    }

    #[test]
    fn events_are_sanitized_and_limited() {
        let audit_path = temp_file("events");
        write_jsonl(&audit_path, &build_chain(5));
        let paths = DashboardPaths {
            audit: audit_path,
            observe: None,
        };
        let doc = build_events(&paths, 2);
        assert_eq!(doc["total"], 5);
        assert_eq!(doc["events"].as_array().expect("events").len(), 2);
        assert_eq!(doc["events"][0]["index"], 4);
        assert_eq!(doc["events"][1]["index"], 3);
        let text = doc.to_string();
        assert!(
            !text.contains("Hangzhou"),
            "raw args must never appear: {text}"
        );
        assert!(doc["events"][0]["hash"].as_str().expect("hash").len() <= 12);
        assert!(doc["events"][0].get("params").is_none());
    }

    #[test]
    fn router_serves_html_and_rejects_non_get() {
        let audit_path = temp_file("router");
        write_jsonl(&audit_path, &build_chain(3));
        let paths = DashboardPaths {
            audit: audit_path,
            observe: None,
        };
        let index = handle_request(&paths, "GET", "/");
        assert_eq!(index.status, 200);
        assert!(index.content_type.starts_with("text/html"));
        assert!(index.body.contains("CallWarden Security Dashboard"));
        assert!(index.body.contains("--bg: #080d19"));
        assert!(!index.body.contains("https://"));
        assert!(!index.body.contains("<script src"));
        assert!(!index.body.contains("<link "));
        assert!(!index.body.contains("cdn."));
        let summary = handle_request(&paths, "GET", "/api/summary");
        assert_eq!(summary.status, 200);
        let parsed: Value = serde_json::from_str(&summary.body).expect("summary json");
        assert_eq!(parsed["audit"]["chain_status"], "VALID");
        assert_eq!(parsed["decisions"]["total"], 3);
        let events = handle_request(&paths, "GET", "/api/events?limit=1");
        assert_eq!(events.status, 200);
        let parsed_events: Value = serde_json::from_str(&events.body).expect("events json");
        assert_eq!(parsed_events["events"].as_array().expect("arr").len(), 1);
        for method in ["POST", "PUT", "DELETE", "PATCH"] {
            let response = handle_request(&paths, method, "/api/summary");
            assert_eq!(response.status, 405, "method {method}");
            assert!(response
                .extra_headers
                .iter()
                .any(|(name, value)| *name == "Allow" && *value == "GET"));
        }
        let missing = handle_request(&paths, "GET", "/nope");
        assert_eq!(missing.status, 404);
    }

    fn http_request(port: u16, raw: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect dashboard");
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .expect("timeout");
        stream.write_all(raw.as_bytes()).expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read response");
        response
    }

    #[test]
    fn http_server_serves_summary_and_405_for_post() {
        let audit_path = temp_file("http");
        write_jsonl(&audit_path, &build_chain(4));
        let paths = Arc::new(DashboardPaths {
            audit: audit_path,
            observe: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().expect("addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let paths_thread = Arc::clone(&paths);
        let handle = std::thread::spawn(move || serve(listener, paths_thread, stop_thread));

        let index = http_request(port, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(index.starts_with("HTTP/1.1 200 OK"), "{index}");
        assert!(index.contains("text/html"));
        assert!(index.contains("<title>CallWarden Security Dashboard</title>"));

        let summary = http_request(port, "GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(summary.starts_with("HTTP/1.1 200 OK"), "{summary}");
        let body = summary.split("\r\n\r\n").nth(1).expect("body");
        let parsed: Value = serde_json::from_str(body).expect("json body");
        assert_eq!(parsed["audit"]["chain_status"], "VALID");
        assert_eq!(parsed["decisions"]["total"], 4);

        let events = http_request(
            port,
            "GET /api/events?limit=2 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(events.starts_with("HTTP/1.1 200 OK"), "{events}");
        let events_body = events.split("\r\n\r\n").nth(1).expect("body");
        let parsed_events: Value = serde_json::from_str(events_body).expect("json body");
        assert_eq!(parsed_events["events"].as_array().expect("events").len(), 2);

        let post = http_request(
            port,
            "POST /api/summary HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(
            post.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{post}"
        );
        assert!(post.to_ascii_lowercase().contains("allow: get"));

        stop.store(true, Ordering::SeqCst);
        handle.join().expect("server thread joins");
    }
}
