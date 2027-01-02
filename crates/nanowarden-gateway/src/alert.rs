//! Lightweight, pure-`std`, strictly redacted asynchronous webhook alerter
//! for high-risk NanoWarden events (`DENY` and `NEED_CONFIRM`).
//!
//! Security & performance invariants:
//! - Strict redaction by construction: `AlertEvent` never accepts raw tool
//!   arguments, file contents, user prompts, or secret strings. Only bounded
//!   metadata (`event_type`, `verdict`, `reason_code`, sanitized `tool`,
//!   SHA-256 prefix of `session_id`, UTC `timestamp`, and a fixed reason
//!   summary phrase) ever leaves the host.
//! - Zero hot-path blocking: `AlertSink::notify` pushes onto a bounded
//!   non-blocking channel (`try_send`) drained by a single background thread.
//!   Unreachable endpoints, 2 s timeouts, or delivery errors only emit a
//!   concise stderr warning and never delay or alter security verdicts.
//! - Pure `std` transport: plain `http://` uses `TcpStream` directly;
//!   `https://` invokes system `curl` without a shell (`--data-binary @-`
//!   over stdin, `--max-time 2`) so zero TLS crates are added and shell
//!   injection is impossible.

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nanowarden_schema::decision::{Decision, Verdict};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

pub const DEFAULT_ALERT_TIMEOUT_S: u64 = 2;
const MAX_TOOL_NAME_CHARS: usize = 64;
const CHANNEL_CAPACITY: usize = 64;

/// Supported webhook payload formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertFormat {
    Generic,
    Feishu,
    Dingtalk,
    Slack,
}

impl AlertFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "generic" => Ok(AlertFormat::Generic),
            "feishu" => Ok(AlertFormat::Feishu),
            "dingtalk" => Ok(AlertFormat::Dingtalk),
            "slack" => Ok(AlertFormat::Slack),
            other => Err(format!(
                "unknown --alert-format `{other}` (generic|feishu|dingtalk|slack)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AlertFormat::Generic => "generic",
            AlertFormat::Feishu => "feishu",
            AlertFormat::Dingtalk => "dingtalk",
            AlertFormat::Slack => "slack",
        }
    }
}

/// Validated `http://` or `https://` webhook URL (control characters and
/// whitespace rejected at construction time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub raw: String,
}

impl WebhookUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(String::from("alert webhook URL cannot be empty"));
        }
        if trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
        {
            return Err(String::from(
                "alert webhook URL must not contain whitespace or control characters",
            ));
        }
        let (https, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else {
            return Err(format!(
                "alert webhook URL must start with http:// or https:// (got `{trimmed}`)"
            ));
        };
        let default_port = if https { 443 } else { 80 };
        let (authority, path_and_query) = match rest.find(['/', '?']) {
            Some(idx) => {
                let tail = &rest[idx..];
                let pq = if tail.starts_with('?') {
                    format!("/{tail}")
                } else {
                    tail.to_string()
                };
                (&rest[..idx], pq)
            }
            None => (rest, String::from("/")),
        };
        if authority.is_empty() {
            return Err(String::from("alert webhook URL missing host"));
        }
        // Reject userinfo (`user:pass@host`) to keep host parsing unambiguous.
        if authority.contains('@') {
            return Err(String::from(
                "alert webhook URL must not embed userinfo credentials",
            ));
        }

        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let Some(end) = stripped.find(']') else {
                return Err(String::from("unclosed IPv6 bracket in webhook URL"));
            };
            let host = stripped[..end].to_string();
            if host.is_empty() {
                return Err(String::from("empty IPv6 host in webhook URL"));
            }
            let after = &stripped[end + 1..];
            let port = if after.is_empty() {
                default_port
            } else if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| format!("invalid port `{p}` in webhook URL"))?
            } else {
                return Err(format!("invalid authority `{authority}` in webhook URL"));
            };
            (host, port)
        } else if let Some(colon) = authority.rfind(':') {
            let h = &authority[..colon];
            let p = &authority[colon + 1..];
            if h.is_empty() {
                return Err(String::from("alert webhook URL missing host"));
            }
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port `{p}` in webhook URL"))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), default_port)
        };

        Ok(WebhookUrl {
            https,
            host,
            port,
            path_and_query,
            raw: trimmed.to_string(),
        })
    }

    fn host_header(&self) -> String {
        let is_default = (!self.https && self.port == 80) || (self.https && self.port == 443);
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default {
            h
        } else {
            format!("{h}:{}", self.port)
        }
    }
}

/// Strictly redacted alert payload built from a decision. Intentionally does
/// NOT carry raw tool arguments, file contents, prompts, or secret strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertEvent {
    pub event_type: String,
    pub verdict: String,
    pub reason_code: String,
    pub tool: String,
    pub session_digest: String,
    pub timestamp: String,
    pub summary: String,
}

impl AlertEvent {
    /// Build a redacted alert from a high-risk decision (`Deny` or
    /// `NeedConfirm`). Returns `None` for benign `Allow` / `AllowFlagged`
    /// decisions so normal calls never generate alert noise.
    pub fn from_decision(
        event_type: &str,
        tool: &str,
        session_id: &str,
        timestamp_utc: String,
        decision: &Decision,
    ) -> Option<Self> {
        let verdict_label = match decision.verdict {
            Verdict::Deny => "DENY",
            Verdict::NeedConfirm => "NEED_CONFIRM",
            Verdict::Allow | Verdict::AllowFlagged => return None,
        };
        let reason_code = decision
            .reason
            .as_ref()
            .map(|r| r.code.as_str().to_string())
            .unwrap_or_else(|| {
                if decision.verdict == Verdict::NeedConfirm {
                    String::from("GW-010")
                } else {
                    String::from("GW-021")
                }
            });
        let summary = reason_summary(&reason_code, decision.verdict);
        Some(AlertEvent {
            event_type: sanitize_token(event_type, 48),
            verdict: verdict_label.to_string(),
            reason_code,
            tool: sanitize_token(tool, MAX_TOOL_NAME_CHARS),
            session_digest: session_digest(session_id),
            timestamp: timestamp_utc,
            summary,
        })
    }

    /// Render the webhook JSON body for the selected target format.
    pub fn format_payload(&self, format: AlertFormat) -> Value {
        match format {
            AlertFormat::Generic => json!({
                "source": "nanowarden",
                "event_type": self.event_type,
                "verdict": self.verdict,
                "reason_code": self.reason_code,
                "tool": self.tool,
                "session_id": self.session_digest,
                "timestamp": self.timestamp,
                "summary": self.summary,
            }),
            AlertFormat::Feishu => {
                let text = format!(
                    "[NanoWarden] {} ({})\nTool: {}\nSession: {}\nTime: {}\nSummary: {}",
                    self.verdict,
                    self.reason_code,
                    self.tool,
                    self.session_digest,
                    self.timestamp,
                    self.summary
                );
                json!({
                    "msg_type": "text",
                    "content": { "text": text },
                })
            }
            AlertFormat::Dingtalk => {
                let title = format!("[NanoWarden] {} {}", self.verdict, self.reason_code);
                let text = format!(
                    "### [NanoWarden] {} (`{}`)\n- **Tool**: `{}`\n- **Session**: `{}`\n- **Time**: `{}`\n- **Summary**: {}",
                    self.verdict,
                    self.reason_code,
                    self.tool,
                    self.session_digest,
                    self.timestamp,
                    self.summary
                );
                json!({
                    "msgtype": "markdown",
                    "markdown": {
                        "title": title,
                        "text": text,
                    }
                })
            }
            AlertFormat::Slack => {
                let fallback = format!(
                    "[NanoWarden] {} ({}) — {}: {}",
                    self.verdict, self.reason_code, self.tool, self.summary
                );
                let block = format!(
                    "*[NanoWarden] {} (`{}`)*\n• *Tool*: `{}`\n• *Session*: `{}`\n• *Time*: `{}`\n• *Summary*: {}",
                    self.verdict,
                    self.reason_code,
                    self.tool,
                    self.session_digest,
                    self.timestamp,
                    self.summary
                );
                json!({
                    "text": fallback,
                    "blocks": [
                        {
                            "type": "section",
                            "text": {
                                "type": "mrkdwn",
                                "text": block,
                            }
                        }
                    ]
                })
            }
        }
    }
}

fn sanitize_token(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() || ch == '\r' || ch == '\n' {
            continue;
        }
        out.push(ch);
        if out.chars().count() >= max_chars {
            break;
        }
    }
    if out.is_empty() {
        String::from("unknown")
    } else {
        out
    }
}

/// Short non-reversible session identifier (first 12 hex chars of SHA-256).
pub fn session_digest(session_id: &str) -> String {
    let digest = Sha256::digest(session_id.as_bytes());
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Fixed, redacted human summary keyed solely by reason code — never echoes
/// raw tool arguments or secret material.
fn reason_summary(code: &str, verdict: Verdict) -> String {
    match code {
        "GW-001" => String::from("Unregistered tool denied by default"),
        "GW-002" => String::from("Disabled tool denied"),
        "GW-003" => String::from("Invalid JSON or schema violation"),
        "GW-004" => String::from("Unknown parameter field rejected"),
        "GW-005" => String::from("Parameter value out of allowed range"),
        "GW-006" => String::from("Untrusted source fed sensitive tool"),
        "GW-007" => String::from("Cross-channel data transfer requires confirmation"),
        "GW-008" => String::from("Sequence rule or loop guard triggered"),
        "GW-009" => String::from("Session budget exceeded"),
        "GW-010" => String::from("High-risk action requires human confirmation"),
        "GW-011" => String::from("Confirmation timed out — action not executed"),
        "GW-012" => String::from("Invalid or replayed confirmation token"),
        "GW-016" => String::from("Engine or audit fault — high-risk action failed closed"),
        "GW-017" => String::from("Prompt injection signal detected"),
        "GW-018" => String::from("Outbound secret or PII leak blocked"),
        "GW-019" => String::from("Decoy resource accessed — session quarantined"),
        "GW-020" => String::from("Dangerous command pattern blocked"),
        "GW-021" => String::from("Action denied by policy or context guard"),
        _ => match verdict {
            Verdict::NeedConfirm => String::from("High-risk action requires human confirmation"),
            _ => String::from("High-risk action blocked by NanoWarden"),
        },
    }
}

/// Format Unix epoch milliseconds as `YYYY-MM-DDTHH:MM:SSZ` without external
/// date crates (civil-from-days algorithm).
pub fn format_utc_iso8601(ts_ms: u64) -> String {
    let secs = (ts_ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, min, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

/// Asynchronous, non-blocking webhook dispatcher backed by a single bounded
/// channel and one background worker thread.
#[derive(Clone)]
pub struct AlertSink {
    pub url: WebhookUrl,
    pub format: AlertFormat,
    pub timeout: Duration,
    tx: SyncSender<AlertEvent>,
    last_error: Arc<Mutex<Option<String>>>,
    in_flight: Arc<AtomicUsize>,
}

impl fmt::Debug for AlertSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertSink")
            .field("url", &self.url.raw)
            .field("format", &self.format)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl AlertSink {
    pub fn new(url: WebhookUrl, format: AlertFormat) -> Self {
        Self::with_timeout_and_stderr(
            url,
            format,
            Duration::from_secs(DEFAULT_ALERT_TIMEOUT_S),
            Arc::new(Mutex::new(Box::new(std::io::stderr()))),
        )
    }

    pub fn with_timeout_and_stderr(
        url: WebhookUrl,
        format: AlertFormat,
        timeout: Duration,
        stderr: Arc<Mutex<Box<dyn Write + Send>>>,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<AlertEvent>(CHANNEL_CAPACITY);
        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let worker_err = Arc::clone(&last_error);
        let worker_in_flight = Arc::clone(&in_flight);
        let worker_url = url.clone();
        let worker_timeout = timeout;
        let _ = thread::Builder::new()
            .name(String::from("nanowarden-alert"))
            .spawn(move || {
                while let Ok(event) = rx.recv() {
                    let body = serde_json::to_vec(&event.format_payload(format))
                        .unwrap_or_else(|_| b"{}".to_vec());
                    if let Err(err) = post_json(&worker_url, &body, worker_timeout) {
                        if let Ok(mut slot) = worker_err.lock() {
                            *slot = Some(err.clone());
                        }
                        if let Ok(mut out) = stderr.lock() {
                            let _ = writeln!(
                                out,
                                "[nanowarden] alert webhook failed ({}): {err}",
                                event.reason_code
                            );
                        }
                    }
                    worker_in_flight.fetch_sub(1, Ordering::SeqCst);
                }
            });
        AlertSink {
            url,
            format,
            timeout,
            tx,
            last_error,
            in_flight,
        }
    }

    /// Construct from CLI flag value or `NANOWARDEN_ALERT_WEBHOOK` env var.
    pub fn from_flag_or_env(
        cli_url: Option<&str>,
        format: AlertFormat,
    ) -> Result<Option<Self>, String> {
        let raw = match cli_url {
            Some(u) => Some(u.to_string()),
            None => std::env::var("NANOWARDEN_ALERT_WEBHOOK")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        };
        match raw {
            Some(u) => {
                let parsed = WebhookUrl::parse(&u)?;
                Ok(Some(AlertSink::new(parsed, format)))
            }
            None => Ok(None),
        }
    }

    /// Enqueue one redacted alert without ever blocking the caller.
    pub fn notify(&self, event: AlertEvent) {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        if self.tx.try_send(event).is_err() {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Wait briefly for in-flight background deliveries to drain (used only
    /// at process exit so short-lived hosts like `eval-pipe` do not drop the
    /// final fast alert while still capping hang time on unreachable URLs).
    pub fn wait_idle(&self, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        while self.in_flight.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Last background delivery error (for diagnostics/tests).
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }
}

/// Synchronous HTTP POST helper: plain `TcpStream` for `http://`, shell-free
/// `curl --max-time <secs> --data-binary @-` for `https://`.
pub fn post_json(url: &WebhookUrl, body: &[u8], timeout: Duration) -> Result<u16, String> {
    if url.https {
        post_https_via_curl(url, body, timeout)
    } else {
        post_http_direct(url, body, timeout)
    }
}

fn post_http_direct(url: &WebhookUrl, body: &[u8], timeout: Duration) -> Result<u16, String> {
    let addrs: Vec<SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}: {e}", url.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no socket addresses for {}", url.host));
    }
    let mut last_connect_err = None;
    let mut stream = None;
    let connect_budget = timeout.min(Duration::from_secs(2));
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, connect_budget) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_connect_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        format!(
            "connect {}:{} failed: {}",
            url.host,
            url.port,
            last_connect_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| String::from("unknown"))
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let header = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nUser-Agent: NanoWarden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        url.path_and_query,
        url.host_header(),
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write http request: {e}"))?;

    // Read only the status line + headers (bounded) so a large response body
    // never consumes memory or delays return.
    let mut buf = [0u8; 1024];
    let mut total = 0usize;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n")
                    || buf[..total].contains(&b'\n')
                {
                    break;
                }
            }
            Err(e) => return Err(format!("read http status: {e}")),
        }
    }
    if total == 0 {
        return Err(String::from("empty HTTP response from webhook"));
    }
    let head = String::from_utf8_lossy(&buf[..total]);
    let status_line = head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line `{status_line}`"))?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("webhook returned HTTP {status}"))
    }
}

fn post_https_via_curl(url: &WebhookUrl, body: &[u8], timeout: Duration) -> Result<u16, String> {
    let curl_bin = crate::sandbox::which("curl").ok_or_else(|| {
        String::from("https:// alert webhook requires `curl` on PATH (not found)")
    })?;
    let secs = timeout.as_secs().max(1).to_string();
    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut child = Command::new(curl_bin)
        .args([
            "-sS",
            "-o",
            null_dev,
            "-w",
            "%{http_code}",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--connect-timeout",
            &secs,
            "--max-time",
            &secs,
            "--data-binary",
            "@-",
            &url.raw,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body);
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait curl: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "curl exited {}: {}",
            output.status.code().unwrap_or(-1),
            err.trim()
        ));
    }
    let code_str = String::from_utf8_lossy(&output.stdout);
    let status = code_str
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("unexpected curl status `{}`", code_str.trim()))?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("webhook returned HTTP {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanowarden_schema::decision::{ReasonDetail, SummaryFacts};
    use nanowarden_schema::reason::ReasonCode;

    fn sample_decision(verdict: Verdict, code: ReasonCode) -> Decision {
        Decision {
            verdict,
            reason: Some(ReasonDetail { code, params: None }),
            summary_facts: SummaryFacts {
                tool: String::from("read_file"),
                risk_level: None,
                canonical_target: None,
                causal_context: None,
                irreversible: None,
            },
            challenge: None,
            flags: Vec::new(),
        }
    }

    #[test]
    fn allow_decisions_never_emit_alerts() {
        let d = sample_decision(Verdict::Allow, ReasonCode::PolicyDenied);
        assert!(AlertEvent::from_decision(
            "tool_call",
            "read_file",
            "s1",
            "2027-01-02T00:00:00Z".into(),
            &d
        )
        .is_none());
        let d2 = sample_decision(Verdict::AllowFlagged, ReasonCode::PolicyDenied);
        assert!(AlertEvent::from_decision(
            "tool_call",
            "read_file",
            "s1",
            "2027-01-02T00:00:00Z".into(),
            &d2
        )
        .is_none());
    }

    #[test]
    fn deny_and_confirm_format_valid_redacted_payloads_for_all_four_formats() {
        let d = sample_decision(Verdict::Deny, ReasonCode::DecoyResourceAccessed);
        let ev = AlertEvent::from_decision(
            "tool_call",
            "read_file\nInjected",
            "/Users/alice/secret-session",
            String::from("2027-01-02T12:34:56Z"),
            &d,
        )
        .expect("deny emits alert");
        assert_eq!(ev.tool, "read_fileInjected");
        assert_eq!(ev.session_digest.len(), 12);
        assert!(!ev.session_digest.contains("alice"));

        let generic = ev.format_payload(AlertFormat::Generic);
        assert_eq!(generic["verdict"], "DENY");
        assert_eq!(generic["reason_code"], "GW-019");
        assert_eq!(generic["tool"], "read_fileInjected");

        let feishu = ev.format_payload(AlertFormat::Feishu);
        assert_eq!(feishu["msg_type"], "text");
        assert!(feishu["content"]["text"]
            .as_str()
            .expect("text")
            .contains("GW-019"));

        let dingtalk = ev.format_payload(AlertFormat::Dingtalk);
        assert_eq!(dingtalk["msgtype"], "markdown");
        assert!(dingtalk["markdown"]["title"]
            .as_str()
            .expect("title")
            .contains("GW-019"));

        let slack = ev.format_payload(AlertFormat::Slack);
        assert!(slack["text"].as_str().expect("text").contains("GW-019"));
        assert_eq!(slack["blocks"][0]["type"], "section");

        let confirm_d = sample_decision(Verdict::NeedConfirm, ReasonCode::ConfirmationRequired);
        let confirm_ev = AlertEvent::from_decision(
            "tool_call",
            "file_delete",
            "s1",
            String::from("2027-01-02T12:34:56Z"),
            &confirm_d,
        )
        .expect("need_confirm emits alert");
        assert_eq!(confirm_ev.verdict, "NEED_CONFIRM");
        assert_eq!(confirm_ev.reason_code, "GW-010");
    }

    #[test]
    fn webhook_url_parser_validates_scheme_host_and_rejects_crlf() {
        let u = WebhookUrl::parse("http://127.0.0.1:9999/hook?k=1").expect("valid http");
        assert!(!u.https);
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 9999);
        assert_eq!(u.path_and_query, "/hook?k=1");

        let s = WebhookUrl::parse("https://hooks.example.com/alert").expect("valid https");
        assert!(s.https);
        assert_eq!(s.port, 443);
        assert_eq!(s.path_and_query, "/alert");

        assert!(WebhookUrl::parse("ftp://example.com/hook").is_err());
        assert!(WebhookUrl::parse("http://127.0.0.1:8080/a\r\nX-Evil: 1").is_err());
        assert!(WebhookUrl::parse("http://user:pass@127.0.0.1/hook").is_err());
    }
}
