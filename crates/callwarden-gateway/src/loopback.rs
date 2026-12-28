//! Loopback anti-self-approval confirmation web service
//! (DESIGN-CONFIRM-MCP §3): binds 127.0.0.1:0 ONLY, requires a one-time
//! high-entropy `ui_secret` on every interaction, validates Host/Origin/
//! Sec-Fetch-Site strictly (anti DNS-rebinding / cross-site POST), keeps
//! `principal` server-bound and serves a dependency-free inline
//! confirmation card with the FR-CONF-11 causal warning. Raw JSON is never
//! shown to humans.

use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::confirm::{ConfirmOutcome, HoldTable};

/// Request header ceiling (bytes, including the terminating CRLFCRLF).
const MAX_HEADER_BYTES: usize = 8 * 1024;
/// Request body ceiling (`Content-Length`, bytes).
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Concurrent connection ceiling (slow-connection / thread-exhaustion guard).
const MAX_CONNECTIONS: usize = 16;
/// Per-socket read/write timeout (slowloris guard).
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// 32-hex-character (128-bit minimum) one-time secret, OS entropy.
pub fn generate_ui_secret() -> Result<String, String> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf).map_err(|e| format!("OS entropy unavailable: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Constant-time byte comparison (no early exit on mismatch).
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Everything the server threads need.
pub struct ConfirmerState {
    pub holds: Arc<HoldTable>,
    pub ui_secret: String,
    pub lang: callwarden_ffi::render::Language,
    pub port: u16,
    /// Epoch-millisecond baseline + monotonic anchor for live countdowns.
    pub now_epoch_ms: u64,
    pub now_base: std::time::Instant,
}

impl ConfirmerState {
    fn now_ms(&self) -> u64 {
        self.now_epoch_ms
            .saturating_add(self.now_base.elapsed().as_millis() as u64)
    }
}

/// Bind the loopback listener (127.0.0.1:0 — OS-assigned port).
pub fn bind() -> std::io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", 0))
}

/// Serve connections forever (bounded thread model; excess connections get
/// an immediate 503). Called on its own thread.
pub fn serve(listener: TcpListener, state: Arc<ConfirmerState>) {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let current = active.fetch_add(1, Ordering::SeqCst);
        if current >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            respond(
                &mut stream,
                "503 Service Unavailable",
                "text/plain",
                "too many concurrent connections",
            );
            continue;
        }
        let state = Arc::clone(&state);
        let active = Arc::clone(&active);
        std::thread::spawn(move || {
            handle_connection(stream, state);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

/// HTTP-level failure reported back as `(status, plain-text message)`.
type ReadErr = (&'static str, &'static str);

fn read_request(stream: &mut TcpStream) -> Result<Request, ReadErr> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    // Read until double CRLF (headers complete); body bytes may already
    // be buffered after the header terminator.
    let header_end = loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "request read failed"))?;
        if n == 0 {
            return Err(("400 Bad Request", "connection closed before headers"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let end = pos + 4;
            if end > MAX_HEADER_BYTES {
                return Err(("413 Payload Too Large", "request headers exceed 8 KiB"));
            }
            break end;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(("413 Payload Too Large", "request headers exceed 8 KiB"));
        }
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| ("400 Bad Request", "request headers are not valid UTF-8"))?;
    let mut lines = head.lines();
    let first = lines
        .next()
        .ok_or(("400 Bad Request", "empty request line"))?;
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or(("400 Bad Request", "missing method"))?
        .to_string();
    let path = parts
        .next()
        .ok_or(("400 Bad Request", "missing path"))?
        .to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_lowercase(), value.trim().to_string()));
        }
    }
    let content_length = match headers.iter().find(|(n, _)| n == "content-length") {
        Some((_, value)) => value
            .parse::<usize>()
            .map_err(|_| ("400 Bad Request", "invalid Content-Length"))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(("413 Payload Too Large", "request body exceeds 64 KiB"));
    }
    // Body stays raw bytes until fully read and truncated — truncating a
    // String at a byte offset could split a UTF-8 sequence and panic.
    let mut body: Vec<u8> = Vec::with_capacity(content_length);
    let initial = &buf[header_end..];
    let take = initial.len().min(content_length);
    body.extend_from_slice(&initial[..take]);
    while body.len() < content_length {
        let want = (content_length - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..want])
            .map_err(|_| ("400 Bad Request", "request body read timed out"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(body.len().min(content_length));
    let body = String::from_utf8(body)
        .map_err(|_| ("400 Bad Request", "request body is not valid UTF-8"))?;
    Ok(Request {
        method,
        path,
        headers,
        body,
    })
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

/// Validate one request against the anti-self-approval checklist.
/// Returns `Some((message, status))` on failure.
fn security_gate(
    state: &ConfirmerState,
    req: &Request,
    secret_ok: bool,
) -> Option<(String, &'static str)> {
    // Host pinning (anti DNS-rebinding).
    let expected_host = format!("127.0.0.1:{}", state.port);
    let host_ok = header(req, "host").is_some_and(|h| h == expected_host);
    if !host_ok {
        return Some((
            String::from("Host header must be exactly 127.0.0.1:<port>"),
            "403 Forbidden",
        ));
    }
    // Origin pinning (browsers send it on cross-site and same-site POSTs).
    if let Some(origin) = header(req, "origin") {
        if !origin.is_empty() && origin != format!("http://{}", expected_host) {
            return Some((
                String::from("Origin mismatch — cross-site request dropped"),
                "403 Forbidden",
            ));
        }
    }
    if let Some(site) = header(req, "sec-fetch-site") {
        if site != "same-origin" && site != "none" {
            return Some((
                String::from("Sec-Fetch-Site must be same-origin"),
                "403 Forbidden",
            ));
        }
    }
    // Secret gate on data / state-changing endpoints.
    let needs_secret =
        req.path == "/api/pending" || (req.method == "POST" && req.path == "/confirm");
    if needs_secret && !secret_ok {
        return Some((
            String::from("invalid or missing ui_secret"),
            "403 Forbidden",
        ));
    }
    None
}

fn handle_connection(mut stream: TcpStream, state: Arc<ConfirmerState>) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let req = match read_request(&mut stream) {
        Ok(req) => req,
        Err((status, message)) => {
            respond(&mut stream, status, "text/plain", message);
            return;
        }
    };

    // ui_secret: constant-time comparison; must exist for protected routes.
    let provided = header(&req, "x-callwarden-secret").unwrap_or("");
    let secret_ok = constant_time_eq(provided, &state.ui_secret);

    if let Some((message, status)) = security_gate(&state, &req, secret_ok) {
        respond(&mut stream, status, "text/plain", &message);
        return;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            let html = render_page(&state.lang);
            respond(&mut stream, "200 OK", "text/html; charset=utf-8", &html);
        }
        ("GET", "/api/pending") => {
            let pending = state.holds.pending_snapshot(state.lang, state.now_ms());
            // Sanitized fields only; no raw JSON of decisions leaks here.
            let body = serde_json::json!({ "pending": pending }).to_string();
            respond(&mut stream, "200 OK", "application/json", &body);
        }
        ("POST", "/confirm") => {
            let Ok(payload) = serde_json::from_str::<Value>(&req.body) else {
                respond(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain",
                    "invalid JSON body",
                );
                return;
            };
            // principal is server-bound: the request body CANNOT set it.
            let challenge_id = payload
                .get("challenge_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let action = payload
                .get("decision")
                .and_then(Value::as_str)
                .unwrap_or("");
            let Some(handle) = state.holds.get(&challenge_id) else {
                respond(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    "unknown or already-resolved challenge",
                );
                return;
            };
            let outcome = match action {
                "approve" => ConfirmOutcome::Approve,
                "deny" => ConfirmOutcome::Deny,
                _ => {
                    respond(
                        &mut stream,
                        "400 Bad Request",
                        "text/plain",
                        "decision must be approve|deny",
                    );
                    return;
                }
            };
            let delivered = handle.resolve(outcome);
            if delivered {
                respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    "{\"status\":\"delivered\"}",
                );
            } else {
                respond(
                    &mut stream,
                    "409 Conflict",
                    "text/plain",
                    "challenge already resolved (cancelled, timed out or double submit)",
                );
            }
        }
        _ => respond(&mut stream, "404 Not Found", "text/plain", "not found"),
    }
}

/// Inline confirmation page: zero external dependencies (100% offline,
/// no CDN/fonts/icons), secret lives in page memory only (never storage
/// or URL), all dynamic text strictly `esc()`-escaped, buttons carry
/// `data-challenge-id` + `data-action` (event delegation only, no inline
/// handlers), the causal banner renders only when the server provides a
/// real warning, and the countdown follows the real `remaining_s` value.
///
/// UX contract: the input is `.trim()`-ed before use (terminal
/// copy/paste often brings spaces), the page NEVER polls before a
/// successful unlock, wrong secrets show an inline error instead of a
/// blocking dialog, and there is zero `window.alert`-style popup usage.
const PAGE: &str = r##"<!DOCTYPE html>
<html lang="@@LANG_ATTR@@">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>@@TITLE@@</title>
<style>
  :root {
    --bg: #0b0d12;
    --bg-elev: #12151d;
    --bg-card: #161a23;
    --border: #262c3a;
    --border-strong: #343c4f;
    --text: #e8ecf4;
    --text-dim: #9aa4b8;
    --text-faint: #6b768c;
    --accent: #4f8cff;
    --accent-soft: rgba(79, 140, 255, .14);
    --green: #2ecc71;
    --green-bg: #123322;
    --red: #ff5c5c;
    --red-deep: #340f14;
    --red-border: #7a2530;
    --orange: #ffa94d;
    --orange-bg: #3a2410;
    --radius: 14px;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    background: radial-gradient(1100px 560px at 50% -12%, #161d2e 0%, var(--bg) 58%);
    color: var(--text);
    min-height: 100vh;
    padding: 28px 16px 48px;
    -webkit-font-smoothing: antialiased;
  }
  .shell { max-width: 720px; margin: 0 auto; }
  header.top {
    display: flex; align-items: center; justify-content: space-between;
    gap: 12px; margin-bottom: 22px; flex-wrap: wrap;
  }
  .brand { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .brand-mark {
    width: 30px; height: 30px; border-radius: 9px;
    background: linear-gradient(135deg, #4f8cff, #7c5cff);
    display: grid; place-items: center; font-weight: 700; color: #fff; font-size: 12.5px;
  }
  .brand h1 { font-size: 18px; margin: 0; letter-spacing: .2px; }
  .chip {
    font-size: 12px; color: var(--text-dim); border: 1px solid var(--border);
    border-radius: 999px; padding: 3px 10px; background: rgba(255, 255, 255, .02);
  }
  .status { display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--text-dim); }
  .dot {
    width: 8px; height: 8px; border-radius: 50%; background: #6b768c;
    box-shadow: 0 0 0 3px rgba(107, 118, 140, .18); flex: none;
  }
  .dot.live { background: var(--green); box-shadow: 0 0 0 3px rgba(46, 204, 113, .18); }
  .dot.down { background: var(--red); box-shadow: 0 0 0 3px rgba(255, 92, 92, .2); }
  .panel {
    background: var(--bg-elev); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 18px;
  }
  .panel h2 { font-size: 16px; margin: 0 0 6px; }
  .lede { color: var(--text-dim); font-size: 13.5px; line-height: 1.6; margin: 0 0 14px; }
  .unlock-row { display: flex; gap: 8px; flex-wrap: wrap; }
  input[type="password"], input[type="text"] {
    flex: 1 1 220px; min-width: 0;
    background: #0d1017; color: var(--text);
    border: 1px solid var(--border-strong); border-radius: 10px;
    padding: 11px 12px; font-family: var(--mono); font-size: 13.5px; outline: none;
  }
  input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
  button {
    font-family: inherit; font-size: 13.5px; font-weight: 600;
    border-radius: 10px; padding: 10px 14px; cursor: pointer;
    border: 1px solid var(--border-strong); background: #1b2130; color: var(--text);
    transition: background .15s, border-color .15s, opacity .15s;
  }
  button:hover { background: #232b3d; }
  button:disabled { opacity: .45; cursor: not-allowed; }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  button.primary:hover { background: #3f7cef; }
  button.ghost { background: transparent; }
  button.small { padding: 6px 10px; font-size: 12.5px; }
  .inline-error {
    display: none; margin-top: 10px; padding: 9px 11px; border-radius: 10px;
    background: var(--red-deep); border: 1px solid var(--red-border);
    color: #ffc9c9; font-size: 13px; line-height: 1.55;
  }
  .inline-error.show { display: block; }
  .statusbar { display: none; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .statusbar.show { display: flex; }
  .statusbar-left { display: flex; align-items: center; gap: 8px; font-size: 13.5px; color: var(--text-dim); }
  .statusbar-right { display: flex; gap: 8px; flex-wrap: wrap; }
  .notice {
    display: none; margin: 14px 0 0; padding: 10px 12px; border-radius: 10px;
    background: #1b2130; border: 1px solid var(--border-strong);
    font-size: 13px; line-height: 1.5;
  }
  .notice.show { display: block; }
  .notice.ok { background: var(--green-bg); border-color: #1f6a44; color: #c9f7dd; }
  .notice.warn { background: var(--orange-bg); border-color: #7a4a1c; color: #ffe0bd; }
  .notice.err { background: var(--red-deep); border-color: var(--red-border); color: #ffc9c9; }
  #list { margin-top: 18px; display: grid; gap: 16px; }
  .card {
    background: var(--bg-card); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 16px 18px;
    box-shadow: 0 10px 30px rgba(0, 0, 0, .28);
  }
  .causal {
    display: flex; gap: 12px; align-items: flex-start;
    background: var(--red-deep); border: 1px solid var(--red-border);
    border-left: 5px solid #ff7a45; border-radius: 10px;
    padding: 12px 14px; margin: 0 0 14px;
  }
  .causal-icon { font-size: 18px; line-height: 1.3; color: #ffb27a; flex: none; }
  .causal strong { display: block; font-size: 13px; color: #ffd7c2; letter-spacing: .3px; margin-bottom: 2px; }
  .causal p { margin: 0; font-size: 13.5px; line-height: 1.55; color: #ffe9df; }
  .card-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
  .card-head h2 { margin: 0; font-size: 18px; letter-spacing: .1px; }
  .badge {
    display: inline-block; padding: 2px 10px; border-radius: 999px;
    font-size: 12px; font-weight: 700; letter-spacing: .3px;
    border: 1px solid transparent;
  }
  .badge-L4 { background: #3a1118; color: #ffb3c0; border-color: #7a2530; }
  .badge-L3 { background: #3a2410; color: #ffd0a1; border-color: #7a4a1c; }
  .badge-L2 { background: #10263f; color: #b7dcff; border-color: #2a5a8f; }
  .badge-L1 { background: #123322; color: #bdf0d2; border-color: #1f6a44; }
  .summary { margin: 0 0 12px; font-size: 14px; line-height: 1.65; color: #d5dbe8; }
  .kv { display: grid; grid-template-columns: 104px 1fr; gap: 8px; align-items: baseline; margin: 6px 0; font-size: 13px; }
  .kv .k { color: var(--text-faint); }
  .kv code {
    font-family: var(--mono); font-size: 12.5px; color: #cfe0ff;
    background: #0e1420; border: 1px solid #1f2a3d; border-radius: 7px;
    padding: 3px 8px; word-break: break-all;
  }
  .countdown { font-family: var(--mono); font-variant-numeric: tabular-nums; font-weight: 700; color: #ffe0bd; font-size: 14px; }
  .countdown.urgent { color: #ff8a8a; }
  .actions { display: flex; gap: 10px; margin-top: 16px; flex-wrap: wrap; }
  .actions .approve { background: #1f6f43; border-color: #2b8a57; color: #fff; }
  .actions .approve:hover { background: #24804d; }
  .actions .deny { background: #7a1f27; border-color: #9b2a33; color: #fff; }
  .actions .deny:hover { background: #8b242d; }
  .empty {
    background: var(--bg-elev); border: 1px dashed var(--border-strong);
    border-radius: var(--radius); padding: 22px 18px; text-align: center;
    color: var(--text-dim); font-size: 13.5px; line-height: 1.6;
  }
  footer { margin-top: 22px; color: var(--text-faint); font-size: 12px; line-height: 1.6; text-align: center; }
  @media (max-width: 520px) { .kv { grid-template-columns: 1fr; gap: 2px; } }
</style>
</head>
<body>
<div class="shell">
  <header class="top">
    <div class="brand">
      <div class="brand-mark">CW</div>
      <h1>CallWarden</h1>
      <span class="chip">@@BADGE@@</span>
    </div>
    <div class="status"><span id="dot" class="dot"></span><span id="status-text">@@STATUS_LOCKED@@</span></div>
  </header>

  <section id="unlock-panel" class="panel">
    <h2>@@UNLOCK_TITLE@@</h2>
    <p class="lede">@@UNLOCK_SUBTITLE@@</p>
    <div class="unlock-row">
      <input id="secret" type="password" autocomplete="off" spellcheck="false"
             placeholder="@@SECRET_PLACEHOLDER@@" aria-label="@@SECRET_LABEL@@">
      <button id="toggle-secret" type="button" class="ghost">@@SHOW@@</button>
      <button id="unlock" type="button" class="primary">@@UNLOCK_BUTTON@@</button>
    </div>
    <div id="unlock-error" class="inline-error" role="status" aria-live="polite"></div>
  </section>

  <section id="statusbar" class="panel statusbar">
    <div class="statusbar-left"><span class="dot live"></span><span>@@UNLOCKED_STATUS@@</span></div>
    <div class="statusbar-right">
      <button id="refresh" type="button" class="small">@@REFRESH@@</button>
      <button id="lock" type="button" class="small ghost">@@LOCK@@</button>
    </div>
  </section>

  <div id="notice" class="notice" role="status" aria-live="polite"></div>
  <div id="list"></div>
  <footer>@@FOOTER@@</footer>
</div>
<script>
const L = {
  causalTitle: "@@CAUSAL_TITLE@@",
  risk: "@@RISK@@",
  tool: "@@TOOL@@",
  target: "@@TARGET@@",
  reason: "@@REASON@@",
  countdown: "@@COUNTDOWN@@",
  approve: "@@APPROVE@@",
  deny: "@@DENY@@",
  noPending: "@@NO_PENDING@@",
  locked: "@@STATUS_LOCKED@@",
  live: "@@STATUS_LIVE@@",
  down: "@@STATUS_DOWN@@",
  refused: "@@REFUSED@@",
  approved: "@@APPROVED@@",
  pendingAction: "@@PENDING_ACTION@@",
  expired: "@@EXPIRED@@",
  errWrong: "@@ERR_WRONG_SECRET@@",
  errEmpty: "@@ERR_EMPTY_SECRET@@",
  errDisconnected: "@@ERR_DISCONNECTED@@",
  errAuthLost: "@@ERR_AUTH_LOST@@",
  errConflict: "@@ERR_CONFLICT@@",
  footer: "@@FOOTER@@",
  show: "@@SHOW@@",
  hide: "@@HIDE@@"
};
let secret = "";
let unlocked = false;
let pollTimer = null;
let pollInFlight = false;
let keepNoticeUntil = 0;
const RISK_LEVELS = ["L1", "L2", "L3", "L4"];

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function $(id) { return document.getElementById(id); }

function setStatus(kind, text) {
  $("dot").className = "dot" + (kind ? " " + kind : "");
  $("status-text").textContent = text;
}

function showUnlockError(message) {
  const box = $("unlock-error");
  if (message) { box.textContent = message; box.classList.add("show"); }
  else { box.textContent = ""; box.classList.remove("show"); }
}

function showNotice(kind, message) {
  const box = $("notice");
  if (!message) { box.className = "notice"; box.textContent = ""; return; }
  box.className = "notice show " + kind;
  box.textContent = message;
}

function stopPolling() {
  if (pollTimer !== null) { clearTimeout(pollTimer); pollTimer = null; }
}

function schedulePoll() {
  stopPolling();
  if (!unlocked) { return; }
  pollTimer = setTimeout(() => { refresh(); }, 3000);
}

async function refresh() {
  if (!unlocked || pollInFlight) { return; }
  pollInFlight = true;
  let res;
  try {
    res = await fetch("/api/pending", { headers: { "X-CallWarden-Secret": secret } });
  } catch (err) {
    pollInFlight = false;
    stopPolling();
    setStatus("down", L.down);
    showNotice("err", L.errDisconnected);
    return;
  }
  pollInFlight = false;
  if (res.status === 403) {
    handleAuthLost(L.errAuthLost);
    return;
  }
  if (!res.ok) {
    stopPolling();
    setStatus("down", L.down);
    showNotice("err", L.errDisconnected);
    return;
  }
  let data;
  try { data = await res.json(); }
  catch (err) {
    stopPolling();
    setStatus("down", L.down);
    showNotice("err", L.errDisconnected);
    return;
  }
  setStatus("live", L.live);
  if (Date.now() >= keepNoticeUntil) { showNotice("", ""); }
  render(data.pending || []);
  schedulePoll();
}

function lock() {
  stopPolling();
  unlocked = false;
  secret = "";
  $("secret").value = "";
  $("list").innerHTML = "";
  showUnlockError("");
  showNotice("", "");
  $("unlock-panel").style.display = "";
  $("statusbar").classList.remove("show");
  setStatus("", L.locked);
}

function handleAuthLost(message) {
  stopPolling();
  unlocked = false;
  secret = "";
  $("secret").value = "";
  $("list").innerHTML = "";
  $("unlock-panel").style.display = "";
  $("statusbar").classList.remove("show");
  showUnlockError(message);
  setStatus("", L.locked);
}

async function unlock() {
  const value = $("secret").value.trim();
  $("secret").value = value;
  if (!value) { showUnlockError(L.errEmpty); return; }
  $("unlock").disabled = true;
  showUnlockError("");
  let res;
  try {
    res = await fetch("/api/pending", { headers: { "X-CallWarden-Secret": value } });
  } catch (err) {
    $("unlock").disabled = false;
    showUnlockError(L.errDisconnected);
    return;
  }
  $("unlock").disabled = false;
  if (res.status === 403) {
    showUnlockError(L.errWrong);
    return;
  }
  if (!res.ok) {
    showUnlockError(L.errDisconnected);
    return;
  }
  let data;
  try { data = await res.json(); }
  catch (err) {
    showUnlockError(L.errDisconnected);
    return;
  }
  secret = value;
  unlocked = true;
  $("unlock-panel").style.display = "none";
  $("statusbar").classList.add("show");
  setStatus("live", L.live);
  showNotice("", "");
  render(data.pending || []);
  schedulePoll();
}

function riskOf(value) {
  return RISK_LEVELS.indexOf(value) >= 0 ? value : "L1";
}

function render(pending) {
  const list = $("list");
  if (!pending.length) {
    list.innerHTML = '<div class="empty">' + esc(L.noPending) + "</div>";
    return;
  }
  const now = Date.now();
  list.innerHTML = pending.map((p) => {
    const risk = riskOf(p.risk_level);
    const causal = p.causal_warning
      ? '<div class="causal"><div class="causal-icon">&#9888;</div><div>' +
        "<strong>" + esc(L.causalTitle) + "</strong>" +
        "<p>" + esc(p.causal_warning) + "</p></div></div>"
      : "";
    const target = p.canonical_target
      ? '<div class="kv"><span class="k">' + esc(L.target) + '</span><code>' + esc(p.canonical_target) + "</code></div>"
      : "";
    const reason = p.reason_code
      ? '<div class="kv"><span class="k">' + esc(L.reason) + '</span><code>' + esc(p.reason_code) + "</code></div>"
      : "";
    const deadline = now + Number(p.remaining_s || 0) * 1000;
    const cid = esc(p.challenge_id);
    return '<article class="card">' +
      causal +
      '<div class="card-head">' +
        "<h2>" + esc(p.tool || L.tool) + "</h2>" +
        '<span class="badge badge-' + risk + '">' + esc(L.risk) + " " + risk + "</span>" +
      "</div>" +
      '<p class="summary">' + esc(p.summary || "") + "</p>" +
      target + reason +
      '<div class="kv"><span class="k">' + esc(L.countdown) + '</span>' +
        '<span class="countdown" data-deadline="' + deadline + '">' + esc(p.remaining_s) + "s</span></div>" +
      '<div class="actions">' +
        '<button class="approve" data-challenge-id="' + cid + '" data-action="approve">' + esc(L.approve) + "</button>" +
        '<button class="deny" data-challenge-id="' + cid + '" data-action="deny">' + esc(L.deny) + "</button>" +
      "</div>" +
      "</article>";
  }).join("");
  tick();
}

async function decide(challengeId, action, card) {
  const buttons = card.querySelectorAll("button[data-action]");
  buttons.forEach((b) => { b.disabled = true; });
  showNotice("", L.pendingAction);
  let res;
  try {
    res = await fetch("/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CallWarden-Secret": secret },
      body: JSON.stringify({ challenge_id: challengeId, decision: action })
    });
  } catch (err) {
    buttons.forEach((b) => { b.disabled = false; });
    showNotice("err", L.errDisconnected);
    return;
  }
  if (res.ok) {
    keepNoticeUntil = Date.now() + 4000;
    showNotice("ok", action === "approve" ? L.approved : L.refused);
    stopPolling();
    setTimeout(refresh, 350);
    return;
  }
  if (res.status === 403) {
    handleAuthLost(L.errAuthLost);
    return;
  }
  if (res.status === 409) {
    keepNoticeUntil = Date.now() + 4000;
    showNotice("warn", L.errConflict);
    stopPolling();
    setTimeout(refresh, 350);
    return;
  }
  buttons.forEach((b) => { b.disabled = false; });
  showNotice("err", L.errDisconnected);
}

function tick() {
  const now = Date.now();
  document.querySelectorAll(".countdown").forEach((el) => {
    const deadline = Number(el.getAttribute("data-deadline") || "0");
    const left = Math.max(0, Math.ceil((deadline - now) / 1000));
    el.textContent = left > 0 ? left + "s" : L.expired;
    el.classList.toggle("urgent", left <= 10 && left > 0);
  });
}

$("unlock").addEventListener("click", unlock);
$("secret").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") { ev.preventDefault(); unlock(); }
});
$("toggle-secret").addEventListener("click", () => {
  const input = $("secret");
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  $("toggle-secret").textContent = show ? L.hide : L.show;
});
$("refresh").addEventListener("click", () => { refresh(); });
$("lock").addEventListener("click", lock);
$("list").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button[data-action]");
  if (!btn || btn.disabled) { return; }
  const card = btn.closest(".card");
  if (!card) { return; }
  decide(btn.getAttribute("data-challenge-id"), btn.getAttribute("data-action"), card);
});
setInterval(tick, 1000);
</script>
</body>
</html>
"##;

fn render_page(lang: &callwarden_ffi::render::Language) -> String {
    let zh = *lang == callwarden_ffi::render::Language::Zh;
    let strings: &[(&str, &str)] = if zh {
        &[
            ("@@LANG_ATTR@@", "zh-CN"),
            ("@@TITLE@@", "CallWarden 安全确认"),
            ("@@BADGE@@", "127.0.0.1 本机确认器"),
            ("@@STATUS_LOCKED@@", "未解锁"),
            ("@@STATUS_LIVE@@", "实时监听中"),
            ("@@STATUS_DOWN@@", "连接已断开"),
            ("@@UNLOCK_TITLE@@", "解锁本机确认器"),
            (
                "@@UNLOCK_SUBTITLE@@",
                "一次性口令仅打印在你的终端中，防止本机 AI 或恶意网页替你批准，且仅存于本页内存。",
            ),
            (
                "@@SECRET_PLACEHOLDER@@",
                "粘贴终端中 ui_secret 后的 32 位十六进制口令",
            ),
            ("@@SECRET_LABEL@@", "一次性口令"),
            ("@@SHOW@@", "显示"),
            ("@@HIDE@@", "隐藏"),
            ("@@UNLOCK_BUTTON@@", "解锁并监听"),
            ("@@UNLOCKED_STATUS@@", "已解锁 · 自动刷新中"),
            ("@@REFRESH@@", "立即刷新"),
            ("@@LOCK@@", "锁定"),
            ("@@CAUSAL_TITLE@@", "防骗因果警报"),
            ("@@RISK@@", "风险等级"),
            ("@@TOOL@@", "待确认操作"),
            ("@@TARGET@@", "规范化目标"),
            ("@@REASON@@", "原因码"),
            ("@@COUNTDOWN@@", "剩余时间"),
            ("@@APPROVE@@", "批准"),
            ("@@DENY@@", "拒绝"),
            (
                "@@NO_PENDING@@",
                "当前没有等待确认的高危操作，正常调用会自动放行。",
            ),
            ("@@REFUSED@@", "已拒绝 — 本次操作未执行"),
            ("@@APPROVED@@", "已批准 — 已交付一次性确认令牌"),
            ("@@PENDING_ACTION@@", "正在提交你的决定…"),
            ("@@EXPIRED@@", "已过期"),
            ("@@ERR_EMPTY_SECRET@@", "请先粘贴一次性口令。"),
            (
                "@@ERR_WRONG_SECRET@@",
                "口令不匹配：请完整复制本次启动终端中 ui_secret 后的 32 位字符（注意每次重启都会重新生成）。",
            ),
            (
                "@@ERR_DISCONNECTED@@",
                "无法连接本机确认器：网关可能已关闭，请查看终端输出。",
            ),
            (
                "@@ERR_AUTH_LOST@@",
                "口令已失效或连接已重置，请重新输入一次性口令解锁。",
            ),
            (
                "@@ERR_CONFLICT@@",
                "该操作已被处理或已超时（无需重复提交）。",
            ),
            (
                "@@FOOTER@@",
                "仅在 127.0.0.1 本机回环提供 · 口令只保存在本页内存，不写入浏览器存储或地址栏",
            ),
        ]
    } else {
        &[
            ("@@LANG_ATTR@@", "en"),
            ("@@TITLE@@", "CallWarden confirmation"),
            ("@@BADGE@@", "127.0.0.1 local confirmer"),
            ("@@STATUS_LOCKED@@", "Locked"),
            ("@@STATUS_LIVE@@", "Live · watching"),
            ("@@STATUS_DOWN@@", "Disconnected"),
            ("@@UNLOCK_TITLE@@", "Unlock this confirmer"),
            (
                "@@UNLOCK_SUBTITLE@@",
                "The one-time secret is printed only in your terminal; it stops a local AI or a malicious web page from approving for you, and lives only in this page's memory.",
            ),
            (
                "@@SECRET_PLACEHOLDER@@",
                "Paste the 32-character hex secret printed after ui_secret in your terminal",
            ),
            ("@@SECRET_LABEL@@", "One-time secret"),
            ("@@SHOW@@", "Show"),
            ("@@HIDE@@", "Hide"),
            ("@@UNLOCK_BUTTON@@", "Unlock & listen"),
            ("@@UNLOCKED_STATUS@@", "Unlocked · auto-refreshing"),
            ("@@REFRESH@@", "Refresh now"),
            ("@@LOCK@@", "Lock"),
            ("@@CAUSAL_TITLE@@", "Anti-phishing causal warning"),
            ("@@RISK@@", "Risk"),
            ("@@TOOL@@", "Pending action"),
            ("@@TARGET@@", "Canonical target"),
            ("@@REASON@@", "Reason code"),
            ("@@COUNTDOWN@@", "Time left"),
            ("@@APPROVE@@", "Approve"),
            ("@@DENY@@", "Deny"),
            (
                "@@NO_PENDING@@",
                "No high-risk actions are waiting for confirmation; normal calls pass automatically.",
            ),
            ("@@REFUSED@@", "Denied — the action was not executed"),
            (
                "@@APPROVED@@",
                "Approved — one-time confirmation token delivered",
            ),
            ("@@PENDING_ACTION@@", "Submitting your decision..."),
            ("@@EXPIRED@@", "expired"),
            ("@@ERR_EMPTY_SECRET@@", "Paste the one-time secret first."),
            (
                "@@ERR_WRONG_SECRET@@",
                "Secret does not match: copy the full 32-character value after ui_secret in this run's terminal (it changes on every restart).",
            ),
            (
                "@@ERR_DISCONNECTED@@",
                "Cannot reach the local confirmer: the gateway may have stopped — check your terminal.",
            ),
            (
                "@@ERR_AUTH_LOST@@",
                "The secret is no longer valid or the session was reset — unlock again with the one-time secret.",
            ),
            (
                "@@ERR_CONFLICT@@",
                "This action was already resolved or timed out (no need to submit again).",
            ),
            (
                "@@FOOTER@@",
                "Served only on the 127.0.0.1 loopback · the secret stays in page memory and is never written to browser storage or the address bar",
            ),
        ]
    };
    let mut page = PAGE.to_string();
    for (placeholder, value) in strings {
        page = page.replace(placeholder, value);
    }
    page
}
