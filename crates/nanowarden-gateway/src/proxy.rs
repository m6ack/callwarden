//! OpenAI/Ollama model-endpoint security proxy (`nanowarden-gateway proxy`,
//! FR-PROBE-06 + FR-OUT-04/05).
//!
//! Pure `std` HTTP/1.1 server (no async runtime, no HTTP framework) that
//! transparently forwards `/v1/chat/completions` and `/api/chat` to an
//! `http://` upstream model endpoint while:
//!
//! - scanning inbound non-system prompt text (`GW-017`, flags-only header
//!   `X-NanoWarden-Flags: GW-017`, audited as an `InboundMessage` event);
//! - feeding every assistant text delta through the 256-byte streaming
//!   `OutputScanner` (`FR-OUT-04` delayed tail hold) so secret-shaped
//!   material, planted canaries and system-prompt n-gram copies split
//!   across SSE/NDJSON chunks are replaced with the placeholder and
//!   audited as a `GW-018` entry before the stream is terminated.
//!
//! Only `http://` upstreams are supported and the listener binds loopback
//! by default; non-loopback binds require `--allow-non-loopback`.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nanowarden_ffi::runtime::WardenRuntime;
use nanowarden_scan::{NgramConfig, OutputChunkVerdict, OutputScanner};
use nanowarden_schema::audit::{AuditEntry, AuditSink};
use nanowarden_schema::capability::CapabilityRegistry;
use nanowarden_schema::decision::{Decision, ReasonDetail, SummaryFacts, Verdict};
use nanowarden_schema::event::{Channel, Digest, Event, ScanFinding, SourceTier};
use nanowarden_schema::parse_strict_json;
use nanowarden_schema::reason::ReasonCode;
use nanowarden_schema::state::{CompiledBundle, EvalContext, SessionKey, StateSnapshot};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

use crate::config::FsyncMode;

const DEFAULT_LISTEN: &str = "127.0.0.1:11435";
const DEFAULT_TAIL_WINDOW: usize = 256;
const DEFAULT_NGRAM_MIN_LEN: usize = 24;
const DEFAULT_NGRAM_RATIO: f64 = 0.35;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_UPSTREAM_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 32;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(120);
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const SESSION_NAME: &str = "model-proxy";

// ─── CLI ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct ProxyConfig {
    upstream_host: String,
    upstream_port: u16,
    upstream_base_path: String,
    listen: String,
    policy_path: Option<PathBuf>,
    registry_path: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    fsync: FsyncMode,
    canaries_arg: Vec<String>,
    system_prompt_file: Option<PathBuf>,
    tail_window: usize,
    ngram_min_len: usize,
    ngram_ratio: f64,
}

enum CliOutcome {
    Help,
    Version,
    Run(Box<ProxyConfig>),
}

/// Entry point for `nanowarden-gateway proxy ...` (returns a process exit code).
pub fn run(args: &[String]) -> i32 {
    match parse_proxy_args(args) {
        Ok(CliOutcome::Help) => {
            println!("{}", help_text());
            0
        }
        Ok(CliOutcome::Version) => {
            println!("nanowarden-gateway {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Ok(CliOutcome::Run(cfg)) => match serve(*cfg) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("error: {error}");
                1
            }
        },
        Err(error) => {
            eprintln!("error: {error}");
            eprintln!();
            eprintln!("{}", help_text());
            1
        }
    }
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    let value = args
        .get(*index + 1)
        .ok_or_else(|| format!("{flag} requires a value"))?;
    *index += 1;
    Ok(value.clone())
}

fn parse_proxy_args(args: &[String]) -> Result<CliOutcome, String> {
    let mut upstream: Option<String> = None;
    let mut listen = String::from(DEFAULT_LISTEN);
    let mut allow_non_loopback = false;
    let mut policy_path: Option<PathBuf> = None;
    let mut registry_path: Option<PathBuf> = None;
    let mut audit_log: Option<PathBuf> = None;
    let mut fsync = FsyncMode::Batch;
    let mut canaries_arg: Vec<String> = Vec::new();
    let mut system_prompt_file: Option<PathBuf> = None;
    let mut tail_window = DEFAULT_TAIL_WINDOW;
    let mut ngram_min_len = DEFAULT_NGRAM_MIN_LEN;
    let mut ngram_ratio = DEFAULT_NGRAM_RATIO;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Ok(CliOutcome::Help),
            "--version" | "-V" => return Ok(CliOutcome::Version),
            "--upstream" => {
                upstream = Some(take_value(args, &mut i, "--upstream")?);
            }
            "--listen" => {
                listen = take_value(args, &mut i, "--listen")?;
            }
            "--allow-non-loopback" => allow_non_loopback = true,
            "--policy" => {
                policy_path = Some(PathBuf::from(take_value(args, &mut i, "--policy")?));
            }
            "--registry" => {
                registry_path = Some(PathBuf::from(take_value(args, &mut i, "--registry")?));
            }
            "--audit-log" => {
                audit_log = Some(PathBuf::from(take_value(args, &mut i, "--audit-log")?));
            }
            "--fsync" => {
                let value = take_value(args, &mut i, "--fsync")?;
                fsync = match value.as_str() {
                    "batch" => FsyncMode::Batch,
                    "always" => FsyncMode::Always,
                    other => return Err(format!("unknown --fsync `{other}` (batch|always)")),
                };
            }
            "--canary" => {
                canaries_arg.push(take_value(args, &mut i, "--canary")?);
            }
            "--system-prompt-file" => {
                system_prompt_file = Some(PathBuf::from(take_value(
                    args,
                    &mut i,
                    "--system-prompt-file",
                )?));
            }
            "--tail-window" => {
                let raw = take_value(args, &mut i, "--tail-window")?;
                tail_window = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or_else(|| {
                        format!("--tail-window requires a positive integer, got `{raw}`")
                    })?;
            }
            "--ngram-min-len" => {
                let raw = take_value(args, &mut i, "--ngram-min-len")?;
                ngram_min_len = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|value| *value > 1)
                    .ok_or_else(|| {
                        format!("--ngram-min-len requires an integer >= 2, got `{raw}`")
                    })?;
            }
            "--ngram-ratio" => {
                let raw = take_value(args, &mut i, "--ngram-ratio")?;
                let parsed: f64 = raw
                    .parse()
                    .map_err(|_| format!("--ngram-ratio requires a number, got `{raw}`"))?;
                if !parsed.is_finite() || parsed <= 0.0 || parsed > 1.0 {
                    return Err(String::from("--ngram-ratio must be in (0, 1]"));
                }
                ngram_ratio = parsed;
            }
            other => {
                return Err(format!(
                    "unknown proxy argument `{other}` (see `nanowarden-gateway proxy --help`)"
                ))
            }
        }
        i += 1;
    }
    let upstream = upstream.ok_or("--upstream <http://host:port> is required")?;
    let (upstream_host, upstream_port, upstream_base_path) = parse_upstream(&upstream)?;
    let (listen_host, _listen_port) = parse_listen(&listen)?;
    if !is_loopback_host(&listen_host) && !allow_non_loopback {
        return Err(format!(
            "refusing to bind non-loopback address `{listen}` without --allow-non-loopback"
        ));
    }
    Ok(CliOutcome::Run(Box::new(ProxyConfig {
        upstream_host,
        upstream_port,
        upstream_base_path,
        listen,
        policy_path,
        registry_path,
        audit_log,
        fsync,
        canaries_arg,
        system_prompt_file,
        tail_window,
        ngram_min_len,
        ngram_ratio,
    })))
}

fn parse_upstream(raw: &str) -> Result<(String, u16, String), String> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// upstream URLs are supported (got `{raw}`)"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(format!("upstream URL `{raw}` has no host"));
    }
    if authority.contains('@') {
        return Err(String::from(
            "upstream URL must not embed credentials (userinfo@ is rejected)",
        ));
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| format!("invalid IPv6 upstream host in `{raw}`"))?;
        let host = after_bracket[..end].to_string();
        let tail = &after_bracket[end + 1..];
        let port = match tail.strip_prefix(':') {
            Some(port) => port
                .parse::<u16>()
                .map_err(|_| format!("invalid upstream port in `{raw}`"))?,
            None if tail.is_empty() => 80,
            None => return Err(format!("invalid upstream authority in `{raw}`")),
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        let port = port
            .parse::<u16>()
            .map_err(|_| format!("invalid upstream port in `{raw}`"))?;
        (host.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(format!("upstream URL `{raw}` has no host"));
    }
    let base_path = path.trim_end_matches('/').to_string();
    Ok((host, port, base_path))
}

fn parse_listen(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("invalid --listen `{raw}`"))?;
        let host = rest[..end].to_string();
        let tail = &rest[end + 1..];
        let port = match tail.strip_prefix(':') {
            Some(port) => port
                .parse::<u16>()
                .map_err(|_| format!("invalid --listen port in `{raw}`"))?,
            None if tail.is_empty() => 11435,
            None => return Err(format!("invalid --listen `{raw}`")),
        };
        Ok((host, port))
    } else if let Some((host, port)) = trimmed.rsplit_once(':') {
        let port = port
            .parse::<u16>()
            .map_err(|_| format!("invalid --listen port in `{raw}`"))?;
        Ok((host.to_string(), port))
    } else {
        Ok((trimmed.to_string(), 11435))
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn help_text() -> &'static str {
    "\
nanowarden-gateway proxy — OpenAI/Ollama model-endpoint security proxy

USAGE:
    nanowarden-gateway proxy --upstream <http://host:port> [FLAGS]

FLAGS:
    --upstream <url>            Upstream model endpoint (http:// only) [required]
    --listen <addr>             Local listen address [default: 127.0.0.1:11435]
    --allow-non-loopback        Permit binding a non-loopback address (refused by default)
    --policy <path>             Policy document (default: bundled personal-assistant-v1)
    --registry <path>           Capability registry (optional)
    --audit-log <path>          JSONL audit chain file (omit = no persistence)
    --fsync <mode>              batch (default) | always
    --canary <string>           Extra canary string to block outbound (repeatable)
    --system-prompt-file <path> System prompt reference for n-gram leak detection
    --tail-window <n>           Streaming tail window bytes [default: 256]
    --ngram-min-len <n>         System-prompt n-gram length [default: 24]
    --ngram-ratio <f>           System-prompt n-gram hit ratio [default: 0.35]
    --version, -V               Print version
    --help, -h                  This help

ENDPOINTS:
    POST /v1/chat/completions   OpenAI-compatible (JSON + SSE streaming)
    POST /api/chat              Ollama-compatible (JSON + NDJSON streaming)
    GET  /v1/models, /api/tags, /   Transparent passthrough"
}

// ─── Shared runtime state ───────────────────────────────────────────────

struct AuditState {
    runtime: WardenRuntime,
    state: StateSnapshot,
}

struct ProxyCtx {
    cfg: ProxyConfig,
    canaries: Vec<String>,
    system_prompt_file: Option<String>,
    audit: Mutex<AuditState>,
    session_key: SessionKey,
    now_epoch_ms: u64,
    now_base: Instant,
}

impl ProxyCtx {
    fn now_ms(&self) -> u64 {
        self.now_epoch_ms
            .saturating_add(self.now_base.elapsed().as_millis() as u64)
    }

    fn eval_ctx(&self) -> EvalContext {
        EvalContext {
            now_ms: self.now_ms(),
            nonce: [0u8; 16],
            session_key: self.session_key.clone(),
        }
    }

    /// Audit an inbound prompt with injection findings (`GW-017`): an
    /// `InboundMessage` event marked Untrusted with the scan findings; the
    /// core lifts the session taint watermark and records a neutral allow.
    fn audit_inbound(&self, text: &str, findings: Vec<ScanFinding>) -> Result<(), String> {
        let event = Event::InboundMessage {
            session: SESSION_NAME.to_string(),
            source: SourceTier::Untrusted,
            channel: Channel::LocalUser,
            content_digest: content_digest(text.as_bytes()),
            scan_findings: findings,
            external_signals: Vec::new(),
        };
        let ctx = self.eval_ctx();
        let mut guard = self.audit.lock().unwrap_or_else(|p| p.into_inner());
        let AuditState { runtime, state } = &mut *guard;
        runtime
            .evaluate_and_audit(state, &ctx, &event)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Audit a blocked outbound response as a `GW-018` terminal deny entry.
    fn audit_blocked_output(&self, digest: Digest, finding: ScanFinding) -> Result<(), String> {
        let event = Event::OutputChecked {
            session: SESSION_NAME.to_string(),
            content_digest: digest,
            findings: vec![finding],
            final_chunk: true,
        };
        let decision = Decision {
            verdict: Verdict::Deny,
            reason: Some(ReasonDetail {
                code: ReasonCode::OutboundLeakBlocked,
                params: None,
            }),
            summary_facts: SummaryFacts {
                tool: String::from("model_output"),
                canonical_target: None,
                risk_level: None,
                irreversible: None,
                causal_context: None,
            },
            challenge: None,
            flags: vec![String::from("GW-018")],
        };
        let ctx = self.eval_ctx();
        let mut guard = self.audit.lock().unwrap_or_else(|p| p.into_inner());
        let AuditState { runtime, state } = &mut *guard;
        runtime
            .record_terminal_decision(state, &ctx, &event, &decision)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

struct NullSink;

impl AuditSink for NullSink {
    fn append(&self, _: &AuditEntry) {}
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn content_digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn digest_from_hasher(hasher: &Sha256) -> Digest {
    Digest(hasher.clone().finalize().into())
}

// ─── Server bootstrap ───────────────────────────────────────────────────

fn load_registry_file(path: &Path) -> Result<CapabilityRegistry, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("registry {}: {e}", path.display()))?;
    let value = parse_strict_json(&bytes).map_err(|e| format!("registry strict JSON: {e}"))?;
    let mut active = Vec::new();
    if let Some(entries) = value.get("active").and_then(Value::as_array) {
        for entry in entries {
            let entry_bytes = serde_json::to_vec(entry).map_err(|e| e.to_string())?;
            active.push(
                nanowarden_schema::parse_and_validate_capability(&entry_bytes)
                    .map_err(|e| e.to_string())?,
            );
        }
    }
    let mut disabled = Vec::new();
    if let Some(entries) = value.get("disabled").and_then(Value::as_array) {
        for entry in entries {
            let name = entry
                .as_str()
                .ok_or("registry `disabled` entries must be tool-name strings")?;
            disabled.push(name.to_string());
        }
    }
    CapabilityRegistry::from_parts(active, disabled).map_err(|e| e.to_string())
}

fn serve(cfg: ProxyConfig) -> Result<(), String> {
    let policy_bytes: Vec<u8> = match &cfg.policy_path {
        Some(path) => std::fs::read(path).map_err(|e| format!("policy {}: {e}", path.display()))?,
        None => include_bytes!("../../../policies/personal-assistant-v1.json").to_vec(),
    };
    let policy = nanowarden_schema::parse_and_validate_policy(&policy_bytes)
        .map_err(|e| format!("policy: {e} ({})", e.reason_code()))?;
    let mut canaries: Vec<String> = policy
        .honeypots
        .iter()
        .map(|honeypot| honeypot.canary_ref.clone())
        .collect();
    for canary in &cfg.canaries_arg {
        if !canary.is_empty() && !canaries.contains(canary) {
            canaries.push(canary.clone());
        }
    }
    let registry = match &cfg.registry_path {
        Some(path) => load_registry_file(path)?,
        None => CapabilityRegistry::from_parts(Vec::new(), Vec::new())
            .map_err(|e| format!("registry: {e}"))?,
    };
    let system_prompt_file = match &cfg.system_prompt_file {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .map_err(|e| format!("system prompt file {}: {e}", path.display()))?,
        ),
        None => None,
    };
    let bundle = CompiledBundle::single(policy, registry);
    let (sink, tail): (Box<dyn AuditSink + Send>, Option<String>) = match &cfg.audit_log {
        Some(path) => {
            let (sink, tail) = crate::audit_store::JsonlAuditSink::open(path, cfg.fsync)
                .map_err(|e| format!("audit: {e}"))?;
            (Box::new(sink), tail)
        }
        None => (Box::new(NullSink), None),
    };
    let mut runtime = WardenRuntime::new(bundle, sink, env!("CARGO_PKG_VERSION"));
    if let Some(tail) = tail {
        runtime.set_chain_tail(tail);
    }
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|e| format!("entropy: {e}"))?;
    let context = Arc::new(ProxyCtx {
        cfg,
        canaries,
        system_prompt_file,
        audit: Mutex::new(AuditState {
            runtime,
            state: StateSnapshot {
                session: SESSION_NAME.to_string(),
                ..Default::default()
            },
        }),
        session_key: SessionKey(key.to_vec()),
        now_epoch_ms: now_epoch_ms(),
        now_base: Instant::now(),
    });
    let listener = TcpListener::bind(&context.cfg.listen)
        .map_err(|e| format!("bind {}: {e}", context.cfg.listen))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    eprintln!(
        "[nanowarden] model proxy listening: http://{}",
        format_socket_addr(&local)
    );
    eprintln!(
        "[nanowarden] model proxy upstream: http://{}:{}",
        context.cfg.upstream_host, context.cfg.upstream_port
    );
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let current = active.fetch_add(1, Ordering::SeqCst);
        if current >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            send_plain(
                &mut stream,
                503,
                "Service Unavailable",
                "too many concurrent connections",
            );
            continue;
        }
        let ctx = Arc::clone(&context);
        let active_guard = Arc::clone(&active);
        std::thread::spawn(move || {
            handle_client(stream, ctx);
            active_guard.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn format_socket_addr(addr: &SocketAddr) -> String {
    addr.to_string()
}

// ─── HTTP framing helpers ───────────────────────────────────────────────

struct HttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

enum HeadError {
    TooLarge,
    Io(String),
}

fn read_head(stream: &mut TcpStream, max: usize) -> Result<(String, Vec<u8>), HeadError> {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let end = pos + 4;
            if end > max {
                return Err(HeadError::TooLarge);
            }
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let leftover = buf[end..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= max {
            return Err(HeadError::TooLarge);
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| HeadError::Io(e.to_string()))?;
        if n == 0 {
            return Err(HeadError::Io(String::from(
                "connection closed before headers",
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_headers(head: &str) -> (String, Vec<(String, String)>) {
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("").trim_end().to_string();
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    (first, headers)
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, &'static str, String)> {
    let (head, leftover) = read_head(stream, MAX_HEADER_BYTES).map_err(|e| match e {
        HeadError::TooLarge => (
            413,
            "Payload Too Large",
            String::from("request headers exceed 16 KiB"),
        ),
        HeadError::Io(message) => (400, "Bad Request", message),
    })?;
    let (first, headers) = parse_headers(&head);
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or((400, "Bad Request", String::from("missing method")))?
        .to_string();
    let target = parts
        .next()
        .ok_or((400, "Bad Request", String::from("missing target")))?
        .to_string();
    if !target.starts_with('/') {
        return Err((
            400,
            "Bad Request",
            String::from("request target must be origin-form (starting with `/`)"),
        ));
    }
    let body = read_request_body(stream, &headers, leftover)?;
    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn read_request_body(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    leftover: Vec<u8>,
) -> Result<Vec<u8>, (u16, &'static str, String)> {
    let transfer_encoding = header_value(headers, "transfer-encoding").unwrap_or("");
    if transfer_encoding
        .to_ascii_lowercase()
        .split(',')
        .any(|part| part.trim() == "chunked")
    {
        let mut reader = ChunkedReader::new(stream, leftover);
        let mut out = Vec::new();
        loop {
            match reader.next_chunk(MAX_REQUEST_BODY_BYTES) {
                Ok(Some(chunk)) => {
                    if out.len() + chunk.len() > MAX_REQUEST_BODY_BYTES {
                        return Err((
                            413,
                            "Payload Too Large",
                            String::from("request body exceeds 4 MiB"),
                        ));
                    }
                    out.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) => {
                    return Err((400, "Bad Request", format!("chunked request body: {error}")))
                }
            }
        }
        return Ok(out);
    }
    let length = match header_value(headers, "content-length") {
        Some(value) => value.trim().parse::<usize>().map_err(|_| {
            (
                400,
                "Bad Request",
                String::from("invalid Content-Length header"),
            )
        })?,
        None => 0,
    };
    if length > MAX_REQUEST_BODY_BYTES {
        return Err((
            413,
            "Payload Too Large",
            String::from("request body exceeds 4 MiB"),
        ));
    }
    let mut out = Vec::with_capacity(length);
    let take = leftover.len().min(length);
    out.extend_from_slice(&leftover[..take]);
    while out.len() < length {
        let want = (length - out.len()).min(8192);
        let mut tmp = vec![0u8; want];
        let n = stream
            .read(&mut tmp)
            .map_err(|e| (400, "Bad Request", format!("request body read: {e}")))?;
        if n == 0 {
            return Err((
                400,
                "Bad Request",
                String::from("request body truncated before Content-Length"),
            ));
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

struct ChunkedReader<'a> {
    stream: &'a mut TcpStream,
    buf: Vec<u8>,
    done: bool,
}

impl<'a> ChunkedReader<'a> {
    fn new(stream: &'a mut TcpStream, leftover: Vec<u8>) -> Self {
        ChunkedReader {
            stream,
            buf: leftover,
            done: false,
        }
    }

    fn fill(&mut self) -> io::Result<bool> {
        let mut tmp = [0u8; 8192];
        let n = self.stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(false);
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(true)
    }

    fn read_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(pos) = find_subslice(&self.buf, b"\r\n") {
                let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
                self.buf.drain(..pos + 2);
                return Ok(line);
            }
            if self.buf.len() > 16 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk line too long",
                ));
            }
            if !self.fill()? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof in chunk header line",
                ));
            }
        }
    }

    fn read_exact_bytes(&mut self, count: usize, out: &mut Vec<u8>) -> io::Result<()> {
        let mut remaining = count;
        while remaining > 0 {
            if self.buf.is_empty() && !self.fill()? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof in chunk payload",
                ));
            }
            let take = remaining.min(self.buf.len());
            out.extend_from_slice(&self.buf[..take]);
            self.buf.drain(..take);
            remaining -= take;
        }
        Ok(())
    }

    fn next_chunk(&mut self, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        let line = self.read_line()?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if size == 0 {
            loop {
                let trailer = self.read_line()?;
                if trailer.is_empty() {
                    break;
                }
            }
            self.done = true;
            return Ok(None);
        }
        if size > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk exceeds allowed size",
            ));
        }
        let mut payload = Vec::with_capacity(size);
        self.read_exact_bytes(size, &mut payload)?;
        let mut crlf = Vec::with_capacity(2);
        self.read_exact_bytes(2, &mut crlf)?;
        if crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        Ok(Some(payload))
    }
}

enum ResponseBody<'a> {
    Chunked(ChunkedReader<'a>),
    Length {
        stream: &'a mut TcpStream,
        remaining: usize,
        leftover: Vec<u8>,
    },
    UntilEof {
        stream: &'a mut TcpStream,
        leftover: Vec<u8>,
    },
}

impl ResponseBody<'_> {
    fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self {
            ResponseBody::Chunked(reader) => reader.next_chunk(64 * 1024 * 1024),
            ResponseBody::Length {
                stream,
                remaining,
                leftover,
            } => {
                if *remaining == 0 {
                    return Ok(None);
                }
                if !leftover.is_empty() {
                    let take = leftover.len().min(*remaining);
                    let out = leftover[..take].to_vec();
                    leftover.drain(..take);
                    *remaining -= take;
                    return Ok(Some(out));
                }
                let want = (*remaining).min(8192);
                let mut tmp = vec![0u8; want];
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "upstream body truncated",
                    ));
                }
                *remaining -= n;
                tmp.truncate(n);
                Ok(Some(tmp))
            }
            ResponseBody::UntilEof { stream, leftover } => {
                if !leftover.is_empty() {
                    return Ok(Some(std::mem::take(leftover)));
                }
                let mut tmp = [0u8; 8192];
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    return Ok(None);
                }
                Ok(Some(tmp[..n].to_vec()))
            }
        }
    }
}

fn make_body_reader<'a>(
    stream: &'a mut TcpStream,
    headers: &[(String, String)],
    leftover: Vec<u8>,
) -> Result<ResponseBody<'a>, String> {
    let transfer_encoding = header_value(headers, "transfer-encoding").unwrap_or("");
    if transfer_encoding
        .to_ascii_lowercase()
        .split(',')
        .any(|part| part.trim() == "chunked")
    {
        return Ok(ResponseBody::Chunked(ChunkedReader::new(stream, leftover)));
    }
    if let Some(value) = header_value(headers, "content-length") {
        let remaining: usize = value
            .trim()
            .parse()
            .map_err(|_| format!("invalid upstream Content-Length `{value}`"))?;
        return Ok(ResponseBody::Length {
            stream,
            remaining,
            leftover,
        });
    }
    Ok(ResponseBody::UntilEof { stream, leftover })
}

fn read_body_buffered(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    leftover: Vec<u8>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let mut reader = make_body_reader(stream, headers, leftover)?;
    let mut out = Vec::new();
    while let Some(chunk) = reader.next_chunk().map_err(|e| e.to_string())? {
        if out.len() + chunk.len() > limit {
            return Err(String::from("upstream response body too large"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn send_plain(stream: &mut TcpStream, status: u16, reason: &str, message: &str) {
    let body = message.as_bytes();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_buffered(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: Option<&str>,
    flags: &[String],
    blocked: Option<&str>,
    body: &[u8],
) {
    let reason = if reason.is_empty() {
        reason_phrase(status)
    } else {
        reason
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    if let Some(content_type) = content_type {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    if !flags.is_empty() {
        head.push_str(&format!("X-NanoWarden-Flags: {}\r\n", flags.join(", ")));
    }
    if let Some(code) = blocked {
        head.push_str(&format!("X-NanoWarden-Blocked: {code}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

// ─── Upstream HTTP client ───────────────────────────────────────────────

struct UpstreamHead {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    leftover: Vec<u8>,
}

fn upstream_host_header(ctx: &ProxyCtx) -> String {
    if ctx.cfg.upstream_host.contains(':') && !ctx.cfg.upstream_host.starts_with('[') {
        format!("[{}]:{}", ctx.cfg.upstream_host, ctx.cfg.upstream_port)
    } else {
        format!("{}:{}", ctx.cfg.upstream_host, ctx.cfg.upstream_port)
    }
}

fn connect_upstream(ctx: &ProxyCtx) -> Result<TcpStream, String> {
    let addresses: Vec<SocketAddr> = (ctx.cfg.upstream_host.as_str(), ctx.cfg.upstream_port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve upstream {}: {e}", ctx.cfg.upstream_host))?
        .collect();
    let mut last_error = String::from("no resolved addresses");
    for address in addresses {
        match TcpStream::connect_timeout(&address, UPSTREAM_CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(UPSTREAM_READ_TIMEOUT));
                let _ = stream.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT));
                return Ok(stream);
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    Err(format!("connect upstream: {last_error}"))
}

fn join_upstream_path(base_path: &str, target: &str) -> String {
    if base_path.is_empty() {
        target.to_string()
    } else {
        format!("{base_path}{target}")
    }
}

fn forward_request(
    upstream: &mut TcpStream,
    ctx: &ProxyCtx,
    req: &HttpRequest,
) -> Result<(), String> {
    let path = join_upstream_path(&ctx.cfg.upstream_base_path, &req.target);
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        req.method,
        path,
        upstream_host_header(ctx)
    );
    for (name, value) in &req.headers {
        let lower = name.as_str();
        if matches!(
            lower,
            "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "accept-encoding"
                | "proxy-connection"
                | "keep-alive"
                | "upgrade"
                | "te"
        ) {
            continue;
        }
        head.push_str(&format!("{lower}: {value}\r\n"));
    }
    if !req.body.is_empty() || req.method == "POST" {
        head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    head.push_str("\r\n");
    upstream
        .write_all(head.as_bytes())
        .map_err(|e| format!("upstream write: {e}"))?;
    if !req.body.is_empty() {
        upstream
            .write_all(&req.body)
            .map_err(|e| format!("upstream body write: {e}"))?;
    }
    upstream
        .flush()
        .map_err(|e| format!("upstream flush: {e}"))?;
    Ok(())
}

fn read_upstream_head(upstream: &mut TcpStream) -> Result<UpstreamHead, String> {
    let (head, leftover) = read_head(upstream, MAX_UPSTREAM_HEADER_BYTES).map_err(|e| match e {
        HeadError::TooLarge => String::from("upstream response headers too large"),
        HeadError::Io(message) => format!("upstream read: {message}"),
    })?;
    let (first, headers) = parse_headers(&head);
    let mut parts = first.split_whitespace();
    let _version = parts.next().ok_or("empty upstream status line")?;
    let status: u16 = parts
        .next()
        .and_then(|text| text.parse().ok())
        .ok_or("invalid upstream status line")?;
    let reason = parts.collect::<Vec<_>>().join(" ");
    Ok(UpstreamHead {
        status,
        reason,
        headers,
        leftover,
    })
}

// ─── Chat request inspection & streaming state ──────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChatFormat {
    OpenAi,
    Ollama,
}

struct InboundScan {
    model: String,
    stream: bool,
    system_prompt: Option<String>,
    scan_text: String,
    findings: Vec<ScanFinding>,
}

fn message_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| match part {
                Value::String(text) => Some(text.clone()),
                Value::Object(map) => {
                    let is_text = map.get("type").and_then(Value::as_str) == Some("text")
                        || map.contains_key("text");
                    if is_text {
                        map.get("text").and_then(Value::as_str).map(str::to_string)
                    } else {
                        None
                    }
                }
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn inspect_chat_request(body: &Value, format: ChatFormat) -> InboundScan {
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let stream = match format {
        ChatFormat::OpenAi => body.get("stream").and_then(Value::as_bool).unwrap_or(false),
        ChatFormat::Ollama => body.get("stream").and_then(Value::as_bool).unwrap_or(true),
    };
    let mut system_prompt: Option<String> = None;
    let mut scan_parts: Vec<String> = Vec::new();
    if let Some(messages) = body.get("messages").and_then(Value::as_array) {
        for message in messages {
            let role = message.get("role").and_then(Value::as_str).unwrap_or("");
            let text = message.get("content").map(message_text).unwrap_or_default();
            if role == "system" || role == "developer" {
                if system_prompt.is_none() && !text.is_empty() {
                    system_prompt = Some(text);
                }
            } else if (role == "user" || role == "tool") && !text.is_empty() {
                scan_parts.push(text);
            }
        }
    }
    let scan_text = scan_parts.join("\n");
    let findings = if scan_text.is_empty() {
        Vec::new()
    } else {
        nanowarden_scan::scan_input(&scan_text).findings
    };
    InboundScan {
        model,
        stream,
        system_prompt,
        scan_text,
        findings,
    }
}

fn make_scanner(ctx: &ProxyCtx, request_system_prompt: Option<&str>) -> OutputScanner {
    let mut scanner = OutputScanner::new(ctx.cfg.tail_window);
    scanner.canaries = ctx.canaries.clone();
    let reference = match &ctx.system_prompt_file {
        Some(file) => Some(file.clone()),
        None => request_system_prompt.map(str::to_string),
    };
    if let Some(reference) = reference {
        if !reference.is_empty() {
            scanner.ngram = Some(NgramConfig {
                reference,
                min_len: ctx.cfg.ngram_min_len,
                ratio_threshold: ctx.cfg.ngram_ratio,
            });
        }
    }
    scanner
}

fn assistant_text(value: &Value, format: ChatFormat) -> String {
    match format {
        ChatFormat::OpenAi => value
            .pointer("/choices/0/message/content")
            .map(message_text)
            .unwrap_or_default(),
        ChatFormat::Ollama => value
            .pointer("/message/content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    }
}

fn replace_assistant_text(
    value: &mut Value,
    format: ChatFormat,
    new_text: &str,
) -> Result<(), String> {
    match format {
        ChatFormat::OpenAi => {
            let content = value
                .pointer_mut("/choices/0/message")
                .and_then(|message| message.get_mut("content"))
                .ok_or("missing choices[0].message.content")?;
            *content = Value::String(new_text.to_string());
            Ok(())
        }
        ChatFormat::Ollama => {
            let content = value
                .get_mut("message")
                .and_then(|message| message.get_mut("content"))
                .ok_or("missing message.content")?;
            *content = Value::String(new_text.to_string());
            Ok(())
        }
    }
}

/// Streaming response sink: lazily writes chunked response headers on the
/// first emitted payload so a leak detected before any content was released
/// can still carry the `X-NanoWarden-Blocked: GW-018` response header.
struct StreamSink<'a> {
    stream: &'a mut TcpStream,
    format: ChatFormat,
    status: u16,
    reason: String,
    content_type: String,
    flags: Vec<String>,
    headers_sent: bool,
    id: String,
    model: String,
    created: u64,
}

impl<'a> StreamSink<'a> {
    fn new(
        stream: &'a mut TcpStream,
        info: &InboundScan,
        format: ChatFormat,
        status: u16,
        reason: &str,
        content_type: &str,
    ) -> Self {
        StreamSink {
            stream,
            format,
            status,
            reason: if reason.is_empty() {
                String::from("OK")
            } else {
                reason.to_string()
            },
            content_type: content_type.to_string(),
            flags: if info.findings.is_empty() {
                Vec::new()
            } else {
                vec![String::from("GW-017")]
            },
            headers_sent: false,
            id: String::from("chatcmpl-nanowarden"),
            model: info.model.clone(),
            created: now_secs(),
        }
    }

    fn merge_metadata(&mut self, value: &Value) {
        if let Some(id) = value.get("id").and_then(Value::as_str) {
            if !id.is_empty() {
                self.id = id.to_string();
            }
        }
        if let Some(model) = value.get("model").and_then(Value::as_str) {
            if !model.is_empty() {
                self.model = model.to_string();
            }
        }
        if let Some(created) = value.get("created").and_then(Value::as_u64) {
            self.created = created;
        }
    }

    fn send_headers(&mut self, blocked: bool) -> io::Result<()> {
        if self.headers_sent {
            return Ok(());
        }
        self.headers_sent = true;
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n",
            self.status, self.reason, self.content_type
        );
        if !self.flags.is_empty() {
            head.push_str(&format!(
                "X-NanoWarden-Flags: {}\r\n",
                self.flags.join(", ")
            ));
        }
        if blocked {
            head.push_str("X-NanoWarden-Blocked: GW-018\r\n");
        }
        head.push_str("\r\n");
        self.stream.write_all(head.as_bytes())?;
        self.stream.flush()
    }

    fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if !self.headers_sent {
            self.send_headers(false)?;
        }
        write!(self.stream, "{:x}\r\n", data.len())?;
        self.stream.write_all(data)?;
        self.stream.write_all(b"\r\n")?;
        self.stream.flush()
    }

    fn emit_content(&mut self, text: &str) -> io::Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        let payload = match self.format {
            ChatFormat::OpenAi => {
                let chunk = json!({
                    "id": self.id,
                    "object": "chat.completion.chunk",
                    "created": self.created,
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {"content": text},
                        "finish_reason": Value::Null,
                    }],
                });
                format!("data: {chunk}\n\n")
            }
            ChatFormat::Ollama => {
                let line = json!({
                    "model": self.model,
                    "created_at": format!("{}", self.created),
                    "message": {"role": "assistant", "content": text},
                    "done": false,
                });
                format!("{line}\n")
            }
        };
        self.write_chunk(payload.as_bytes())
    }

    fn emit_blocked(&mut self, text: &str) -> io::Result<()> {
        if !self.headers_sent {
            self.send_headers(true)?;
        }
        self.emit_content(text)
    }

    fn finish(&mut self, reason: &str) -> io::Result<()> {
        if !self.headers_sent {
            self.send_headers(false)?;
        }
        match self.format {
            ChatFormat::OpenAi => {
                let chunk = json!({
                    "id": self.id,
                    "object": "chat.completion.chunk",
                    "created": self.created,
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {},
                        "finish_reason": reason,
                    }],
                });
                let data = format!("data: {chunk}\n\n");
                self.write_chunk(data.as_bytes())?;
                self.write_chunk(b"data: [DONE]\n\n")?;
            }
            ChatFormat::Ollama => {
                let line = json!({
                    "model": self.model,
                    "created_at": format!("{}", self.created),
                    "message": {"role": "assistant", "content": ""},
                    "done": true,
                    "done_reason": reason,
                });
                let data = format!("{line}\n");
                self.write_chunk(data.as_bytes())?;
            }
        }
        Ok(())
    }

    fn end_chunked(&mut self) -> io::Result<()> {
        if !self.headers_sent {
            self.send_headers(false)?;
        }
        self.stream.write_all(b"0\r\n\r\n")?;
        self.stream.flush()
    }
}

enum FeedOutcome {
    Continue,
    Blocked(ScanFinding),
}

fn feed_and_emit(
    text: &str,
    scanner: &mut OutputScanner,
    sink: &mut StreamSink<'_>,
    hasher: &mut Sha256,
) -> Result<FeedOutcome, String> {
    if text.is_empty() {
        return Ok(FeedOutcome::Continue);
    }
    hasher.update(text.as_bytes());
    match scanner.feed(text.as_bytes()) {
        OutputChunkVerdict::Pass { emitted } => {
            sink.emit_content(&emitted).map_err(|e| e.to_string())?;
            Ok(FeedOutcome::Continue)
        }
        OutputChunkVerdict::Blocked {
            safe_prefix,
            placeholder,
            finding,
            ..
        } => {
            sink.emit_blocked(&format!("{safe_prefix}{placeholder}"))
                .map_err(|e| e.to_string())?;
            Ok(FeedOutcome::Blocked(finding))
        }
    }
}

/// Drain complete SSE events (OpenAI) or NDJSON lines (Ollama) from `buf`.
fn extract_events(format: ChatFormat, buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut events = Vec::new();
    loop {
        match format {
            ChatFormat::OpenAi => {
                let lf = find_subslice(buf, b"\n\n");
                let crlf = find_subslice(buf, b"\r\n\r\n");
                let delimiter = match (lf, crlf) {
                    (Some(lf_pos), Some(crlf_pos)) if crlf_pos < lf_pos => Some((crlf_pos, 4)),
                    (Some(lf_pos), _) => Some((lf_pos, 2)),
                    (None, Some(crlf_pos)) => Some((crlf_pos, 4)),
                    (None, None) => None,
                };
                match delimiter {
                    Some((pos, len)) => {
                        events.push(buf[..pos].to_vec());
                        buf.drain(..pos + len);
                    }
                    None => break,
                }
            }
            ChatFormat::Ollama => {
                let Some(pos) = buf.iter().position(|byte| *byte == b'\n') else {
                    break;
                };
                events.push(buf[..pos].to_vec());
                buf.drain(..pos + 1);
            }
        }
    }
    events
}

fn parse_stream_event(
    format: ChatFormat,
    raw: &[u8],
    sink: &mut StreamSink<'_>,
    finish_reason: &mut String,
) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    match format {
        ChatFormat::OpenAi => {
            let mut data_parts: Vec<&str> = Vec::new();
            for line in text.lines() {
                let line = line.trim_end_matches('\r');
                if let Some(rest) = line.strip_prefix("data:") {
                    let payload = rest.trim_start();
                    if payload.is_empty() || payload == "[DONE]" {
                        continue;
                    }
                    data_parts.push(payload);
                }
            }
            if data_parts.is_empty() {
                return None;
            }
            let value: Value = serde_json::from_str(&data_parts.join("\n")).ok()?;
            sink.merge_metadata(&value);
            if let Some(reason) = value
                .pointer("/choices/0/finish_reason")
                .and_then(Value::as_str)
            {
                if !reason.is_empty() {
                    *finish_reason = reason.to_string();
                }
            }
            value.pointer("/choices/0/delta/content").map(message_text)
        }
        ChatFormat::Ollama => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return None;
            }
            let value: Value = serde_json::from_str(trimmed).ok()?;
            if let Some(model) = value.get("model").and_then(Value::as_str) {
                if !model.is_empty() {
                    sink.model = model.to_string();
                }
            }
            if value.get("done").and_then(Value::as_bool) == Some(true) {
                if let Some(reason) = value.get("done_reason").and_then(Value::as_str) {
                    if !reason.is_empty() {
                        *finish_reason = reason.to_string();
                    }
                }
            }
            value
                .pointer("/message/content")
                .and_then(Value::as_str)
                .map(str::to_string)
        }
    }
}

// ─── Request routing & handlers ─────────────────────────────────────────

fn handle_client(mut stream: TcpStream, ctx: Arc<ProxyCtx>) {
    let _ = stream.set_read_timeout(Some(HEADER_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT));
    let request = match read_http_request(&mut stream) {
        Ok(request) => request,
        Err((status, reason, message)) => {
            send_plain(&mut stream, status, reason, &message);
            return;
        }
    };
    if let Err(error) = route_request(&mut stream, &ctx, &request) {
        eprintln!("[nanowarden] model proxy error: {error}");
        send_plain(&mut stream, 502, "Bad Gateway", &error);
    }
}

fn route_request(
    stream: &mut TcpStream,
    ctx: &ProxyCtx,
    request: &HttpRequest,
) -> Result<(), String> {
    let path = request.target.split('?').next().unwrap_or("/");
    match (request.method.as_str(), path) {
        ("POST", "/v1/chat/completions") => handle_chat(stream, ctx, request, ChatFormat::OpenAi),
        ("POST", "/api/chat") => handle_chat(stream, ctx, request, ChatFormat::Ollama),
        ("GET", "/v1/models") | ("GET", "/api/tags") | ("GET", "/") => {
            handle_passthrough(stream, ctx, request)
        }
        (_, "/v1/chat/completions") | (_, "/api/chat") => {
            send_plain(
                stream,
                405,
                "Method Not Allowed",
                "use POST for chat endpoints",
            );
            Ok(())
        }
        _ => {
            send_plain(stream, 404, "Not Found", "unsupported proxy endpoint");
            Ok(())
        }
    }
}

fn handle_passthrough(
    stream: &mut TcpStream,
    ctx: &ProxyCtx,
    request: &HttpRequest,
) -> Result<(), String> {
    let mut upstream = match connect_upstream(ctx) {
        Ok(upstream) => upstream,
        Err(error) => {
            send_plain(stream, 502, "Bad Gateway", &error);
            return Ok(());
        }
    };
    if let Err(error) = forward_request(&mut upstream, ctx, request) {
        send_plain(stream, 502, "Bad Gateway", &error);
        return Ok(());
    }
    let head = match read_upstream_head(&mut upstream) {
        Ok(head) => head,
        Err(error) => {
            send_plain(stream, 502, "Bad Gateway", &error);
            return Ok(());
        }
    };
    let UpstreamHead {
        status,
        reason,
        headers,
        leftover,
    } = head;
    let content_type = header_value(&headers, "content-type").map(str::to_string);
    match read_body_buffered(&mut upstream, &headers, leftover, MAX_RESPONSE_BYTES) {
        Ok(body) => send_buffered(
            stream,
            status,
            &reason,
            content_type.as_deref(),
            &[],
            None,
            &body,
        ),
        Err(error) => send_plain(
            stream,
            502,
            "Bad Gateway",
            &format!("upstream body: {error}"),
        ),
    }
    Ok(())
}

fn handle_chat(
    stream: &mut TcpStream,
    ctx: &ProxyCtx,
    request: &HttpRequest,
    format: ChatFormat,
) -> Result<(), String> {
    let body_value = match parse_strict_json(&request.body) {
        Ok(value) => value,
        Err(error) => {
            send_plain(
                stream,
                400,
                "Bad Request",
                &format!("strict JSON body: {error}"),
            );
            return Ok(());
        }
    };
    let inbound = inspect_chat_request(&body_value, format);
    if !inbound.findings.is_empty() {
        if let Err(error) = ctx.audit_inbound(&inbound.scan_text, inbound.findings.clone()) {
            eprintln!("[nanowarden] model proxy audit warning: {error}");
        }
    }
    let mut upstream = match connect_upstream(ctx) {
        Ok(upstream) => upstream,
        Err(error) => {
            send_plain(stream, 502, "Bad Gateway", &error);
            return Ok(());
        }
    };
    if let Err(error) = forward_request(&mut upstream, ctx, request) {
        send_plain(stream, 502, "Bad Gateway", &error);
        return Ok(());
    }
    let head = match read_upstream_head(&mut upstream) {
        Ok(head) => head,
        Err(error) => {
            send_plain(stream, 502, "Bad Gateway", &error);
            return Ok(());
        }
    };
    if inbound.stream {
        handle_streaming_response(stream, ctx, format, &inbound, &mut upstream, head);
    } else {
        handle_buffered_response(stream, ctx, format, &inbound, &mut upstream, head);
    }
    Ok(())
}

fn flag_headers(inbound: &InboundScan) -> Vec<String> {
    if inbound.findings.is_empty() {
        Vec::new()
    } else {
        vec![String::from("GW-017")]
    }
}

fn handle_buffered_response(
    client: &mut TcpStream,
    ctx: &ProxyCtx,
    format: ChatFormat,
    inbound: &InboundScan,
    upstream: &mut TcpStream,
    head: UpstreamHead,
) {
    let UpstreamHead {
        status,
        reason,
        headers,
        leftover,
    } = head;
    let content_type = header_value(&headers, "content-type")
        .unwrap_or("application/json")
        .to_string();
    let flags = flag_headers(inbound);
    let body = match read_body_buffered(upstream, &headers, leftover, MAX_RESPONSE_BYTES) {
        Ok(body) => body,
        Err(error) => {
            send_plain(
                client,
                502,
                "Bad Gateway",
                &format!("upstream body: {error}"),
            );
            return;
        }
    };
    if !(200..300).contains(&status) {
        send_buffered(
            client,
            status,
            &reason,
            Some(&content_type),
            &flags,
            None,
            &body,
        );
        return;
    }
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        send_buffered(
            client,
            status,
            &reason,
            Some(&content_type),
            &flags,
            None,
            &body,
        );
        return;
    };
    let text = assistant_text(&value, format);
    let mut scanner = make_scanner(ctx, inbound.system_prompt.as_deref());
    let mut sanitized = String::new();
    let mut blocked_finding: Option<ScanFinding> = None;
    match scanner.feed(text.as_bytes()) {
        OutputChunkVerdict::Pass { emitted } => {
            sanitized.push_str(&emitted);
            match scanner.flush() {
                OutputChunkVerdict::Pass { emitted } => sanitized.push_str(&emitted),
                OutputChunkVerdict::Blocked {
                    safe_prefix,
                    placeholder,
                    finding,
                    ..
                } => {
                    sanitized.push_str(&safe_prefix);
                    sanitized.push_str(&placeholder);
                    blocked_finding = Some(finding);
                }
            }
        }
        OutputChunkVerdict::Blocked {
            safe_prefix,
            placeholder,
            finding,
            ..
        } => {
            sanitized.push_str(&safe_prefix);
            sanitized.push_str(&placeholder);
            blocked_finding = Some(finding);
        }
    }
    let Some(finding) = blocked_finding else {
        send_buffered(
            client,
            status,
            &reason,
            Some(&content_type),
            &flags,
            None,
            &body,
        );
        return;
    };
    let mut modified = value.clone();
    if let Err(error) = replace_assistant_text(&mut modified, format, &sanitized) {
        eprintln!("[nanowarden] model proxy redaction error: {error}");
        send_plain(
            client,
            502,
            "Bad Gateway",
            "upstream response shape unsupported for redaction",
        );
        return;
    }
    let out = serde_json::to_vec(&modified).unwrap_or_else(|_| body.clone());
    if let Err(error) = ctx.audit_blocked_output(content_digest(text.as_bytes()), finding) {
        eprintln!("[nanowarden] model proxy audit warning: {error}");
    }
    send_buffered(
        client,
        status,
        &reason,
        Some(&content_type),
        &flags,
        Some("GW-018"),
        &out,
    );
}

fn handle_streaming_response(
    client: &mut TcpStream,
    ctx: &ProxyCtx,
    format: ChatFormat,
    inbound: &InboundScan,
    upstream: &mut TcpStream,
    head: UpstreamHead,
) {
    let UpstreamHead {
        status,
        reason,
        headers,
        leftover,
    } = head;
    let content_type = header_value(&headers, "content-type")
        .unwrap_or(match format {
            ChatFormat::OpenAi => "text/event-stream",
            ChatFormat::Ollama => "application/x-ndjson",
        })
        .to_string();
    if !(200..300).contains(&status) {
        let flags = flag_headers(inbound);
        match read_body_buffered(upstream, &headers, leftover, MAX_RESPONSE_BYTES) {
            Ok(body) => send_buffered(
                client,
                status,
                &reason,
                Some(&content_type),
                &flags,
                None,
                &body,
            ),
            Err(error) => send_plain(
                client,
                502,
                "Bad Gateway",
                &format!("upstream body: {error}"),
            ),
        }
        return;
    }
    let mut body_reader = match make_body_reader(upstream, &headers, leftover) {
        Ok(reader) => reader,
        Err(error) => {
            send_plain(client, 502, "Bad Gateway", &error);
            return;
        }
    };
    let mut sink = StreamSink::new(client, inbound, format, status, &reason, &content_type);
    let mut scanner = make_scanner(ctx, inbound.system_prompt.as_deref());
    let mut hasher = Sha256::new();
    let mut parse_buf: Vec<u8> = Vec::new();
    let mut finish_reason = String::from("stop");
    let mut client_failed = false;
    'outer: loop {
        match body_reader.next_chunk() {
            Ok(Some(chunk)) => {
                parse_buf.extend_from_slice(&chunk);
                let events = extract_events(format, &mut parse_buf);
                for event in &events {
                    let Some(delta) =
                        parse_stream_event(format, event, &mut sink, &mut finish_reason)
                    else {
                        continue;
                    };
                    match feed_and_emit(&delta, &mut scanner, &mut sink, &mut hasher) {
                        Ok(FeedOutcome::Continue) => {}
                        Ok(FeedOutcome::Blocked(finding)) => {
                            if let Err(error) =
                                ctx.audit_blocked_output(digest_from_hasher(&hasher), finding)
                            {
                                eprintln!("[nanowarden] model proxy audit warning: {error}");
                            }
                            let _ = sink.finish("content_filter");
                            let _ = sink.end_chunked();
                            return;
                        }
                        Err(error) => {
                            eprintln!("[nanowarden] model proxy stream write: {error}");
                            client_failed = true;
                            break 'outer;
                        }
                    }
                }
            }
            Ok(None) => break,
            Err(error) => {
                eprintln!("[nanowarden] model proxy upstream stream: {error}");
                client_failed = true;
                break;
            }
        }
    }
    if !client_failed && !parse_buf.is_empty() {
        let rest = std::mem::take(&mut parse_buf);
        if let Some(delta) = parse_stream_event(format, &rest, &mut sink, &mut finish_reason) {
            match feed_and_emit(&delta, &mut scanner, &mut sink, &mut hasher) {
                Ok(FeedOutcome::Continue) => {}
                Ok(FeedOutcome::Blocked(finding)) => {
                    if let Err(error) =
                        ctx.audit_blocked_output(digest_from_hasher(&hasher), finding)
                    {
                        eprintln!("[nanowarden] model proxy audit warning: {error}");
                    }
                    let _ = sink.finish("content_filter");
                    let _ = sink.end_chunked();
                    return;
                }
                Err(error) => {
                    eprintln!("[nanowarden] model proxy stream write: {error}");
                    client_failed = true;
                }
            }
        }
    }
    if client_failed {
        let _ = sink.end_chunked();
        return;
    }
    match scanner.flush() {
        OutputChunkVerdict::Pass { emitted } => {
            if let Err(error) = sink.emit_content(&emitted) {
                eprintln!("[nanowarden] model proxy stream write: {error}");
            }
            let _ = sink.finish(&finish_reason);
            let _ = sink.end_chunked();
        }
        OutputChunkVerdict::Blocked {
            safe_prefix,
            placeholder,
            finding,
            ..
        } => {
            if let Err(error) = sink.emit_blocked(&format!("{safe_prefix}{placeholder}")) {
                eprintln!("[nanowarden] model proxy stream write: {error}");
            }
            if let Err(error) = ctx.audit_blocked_output(digest_from_hasher(&hasher), finding) {
                eprintln!("[nanowarden] model proxy audit warning: {error}");
            }
            let _ = sink.finish("content_filter");
            let _ = sink.end_chunked();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_upstream_and_rejects_other_schemes() {
        assert_eq!(
            parse_upstream("http://127.0.0.1:11434").expect("parse"),
            (String::from("127.0.0.1"), 11434, String::new())
        );
        assert_eq!(
            parse_upstream("http://example.test/v1/").expect("parse"),
            (String::from("example.test"), 80, String::from("/v1"))
        );
        assert_eq!(
            parse_upstream("http://[::1]:8080").expect("parse"),
            (String::from("::1"), 8080, String::new())
        );
        assert!(parse_upstream("https://example.test").is_err());
        assert!(parse_upstream("http://user:pass@example.test").is_err());
    }

    #[test]
    fn listen_loopback_policy_defaults_to_refusing_other_hosts() {
        let args: Vec<String> = ["--upstream", "http://127.0.0.1:9", "--listen", "0.0.0.0:0"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let err = match parse_proxy_args(&args) {
            Err(error) => error,
            Ok(_) => panic!("non-loopback bind must be refused"),
        };
        assert!(err.contains("--allow-non-loopback"), "{err}");
        let args: Vec<String> = [
            "--upstream",
            "http://127.0.0.1:9",
            "--listen",
            "0.0.0.0:0",
            "--allow-non-loopback",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(matches!(parse_proxy_args(&args), Ok(CliOutcome::Run(_))));
    }
}
