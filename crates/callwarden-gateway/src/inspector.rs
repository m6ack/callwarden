//! Optional external risk inspector client (v1.2, pure `std` HTTP/1.1).
//!
//! Disabled by default. When configured (`--inspector-url`), the gateway
//! sends a redacted JSON summary of each tool call (tool name, argument
//! keys/lengths + canonical digest, source tier and session taint state —
//! never raw argument values) to a local classifier and injects the
//! returned signal into `Event.external_signals`. Signals can only tighten
//! decisions or lift taint (bottom line 5); an unavailable inspector
//! follows `--inspector-fail-mode` without blocking the main path.

use callwarden_schema::event::{ExternalSignal, SourceTier};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Behaviour when the inspector times out, disconnects or returns an
/// unusable response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectorFailMode {
    /// Default: L3/L4 tools fail closed; L1/L2 calls proceed with a warning.
    FailClosedHighRisk,
    /// Always proceed through the deterministic gate (log the failure).
    WarnOnly,
}

impl InspectorFailMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "fail-closed-high-risk" => Ok(InspectorFailMode::FailClosedHighRisk),
            "warn-only" => Ok(InspectorFailMode::WarnOnly),
            other => Err(format!(
                "unknown --inspector-fail-mode `{other}` (fail-closed-high-risk|warn-only)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            InspectorFailMode::FailClosedHighRisk => "fail-closed-high-risk",
            InspectorFailMode::WarnOnly => "warn-only",
        }
    }
}

/// Parsed inspector endpoint (`http://host:port/path`, loopback by default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectorEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Configured inspector client.
#[derive(Debug, Clone)]
pub struct InspectorClient {
    pub endpoint: InspectorEndpoint,
    pub timeout_ms: u64,
    pub fail_mode: InspectorFailMode,
}

impl InspectorClient {
    /// Validate and construct the client. Only plain `http://` is accepted;
    /// non-loopback hosts require the explicit opt-in.
    pub fn new(
        url: &str,
        timeout_ms: u64,
        fail_mode: InspectorFailMode,
        allow_non_loopback: bool,
    ) -> Result<Self, String> {
        let endpoint = parse_endpoint(url, allow_non_loopback)?;
        Ok(InspectorClient {
            endpoint,
            timeout_ms: timeout_ms.max(1),
            fail_mode,
        })
    }

    /// Send one redacted inspection request and parse the risk signal.
    pub fn inspect(
        &self,
        tool: &str,
        args: &Value,
        source: SourceTier,
        session_taint: SourceTier,
    ) -> Result<ExternalSignal, String> {
        let payload = json!({
            "tool": tool,
            "args_summary": args_summary(args),
            "source": tier_str(source),
            "session_taint": tier_str(session_taint),
        });
        let body = serde_json::to_vec(&payload).map_err(|e| format!("inspector request: {e}"))?;
        let raw = self.post(&body)?;
        let response: Value =
            serde_json::from_slice(&raw).map_err(|e| format!("inspector response: {e}"))?;
        let object = response
            .as_object()
            .ok_or_else(|| String::from("inspector response must be a JSON object"))?;
        let risk_score = object
            .get("risk_score")
            .and_then(Value::as_f64)
            .ok_or_else(|| String::from("inspector response missing numeric risk_score"))?;
        if !risk_score.is_finite() || !(0.0..=1.0).contains(&risk_score) {
            return Err(format!(
                "inspector response risk_score out of range: {risk_score}"
            ));
        }
        let label = object
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let signal_source = object
            .get("source")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("inspector")
            .to_string();
        let confidence = object
            .get("confidence")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite());
        Ok(ExternalSignal {
            source: signal_source,
            risk_score,
            label,
            confidence,
        })
    }

    fn post(&self, body: &[u8]) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + Duration::from_millis(self.timeout_ms.max(1));
        let mut stream = self.connect(deadline)?;
        let timeout = remaining(deadline)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| format!("inspector write timeout setup: {e}"))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| format!("inspector read timeout setup: {e}"))?;
        let host_header = format!("{}:{}", self.endpoint.host, self.endpoint.port);
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.endpoint.path,
            host_header,
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(body))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("inspector write: {e}"))?;

        let mut response: Vec<u8> = Vec::with_capacity(1024);
        let mut chunk = [0u8; 4096];
        let mut expected_total: Option<usize> = None;
        loop {
            if let Some(total) = expected_total {
                if response.len() >= total {
                    break;
                }
            }
            let timeout = remaining(deadline)?;
            let _ = stream.set_read_timeout(Some(timeout));
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    response.extend_from_slice(&chunk[..n]);
                    if response.len() > 64 * 1024 {
                        return Err(String::from("inspector response too large"));
                    }
                    if expected_total.is_none() {
                        if let Some(pos) = find_subslice(&response, b"\r\n\r\n") {
                            let head_text = String::from_utf8_lossy(&response[..pos]);
                            let content_length = head_text.lines().find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            });
                            if let Some(len) = content_length {
                                expected_total = Some(pos + 4 + len);
                            }
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(String::from("inspector timeout"));
                    }
                }
                Err(error) => return Err(format!("inspector read: {error}")),
            }
        }
        let split = find_subslice(&response, b"\r\n\r\n")
            .ok_or_else(|| String::from("inspector response missing headers"))?;
        let head_text = String::from_utf8_lossy(&response[..split]);
        let status_line = head_text.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        if status_code != 200 {
            return Err(format!("inspector HTTP status {status_code}"));
        }
        Ok(response[split + 4..].to_vec())
    }

    fn connect(&self, deadline: Instant) -> Result<TcpStream, String> {
        let address = format!("{}:{}", self.endpoint.host, self.endpoint.port);
        let addrs: Vec<SocketAddr> = address
            .to_socket_addrs()
            .map_err(|e| format!("inspector resolve {address}: {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("inspector resolve {address}: no addresses"));
        }
        let mut last_error = String::from("inspector connect failed");
        for addr in addrs {
            let timeout = remaining(deadline)?;
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = format!("inspector connect {addr}: {error}"),
            }
        }
        Err(last_error)
    }
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err(String::from("inspector timeout"));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn tier_str(tier: SourceTier) -> &'static str {
    match tier {
        SourceTier::Trusted => "trusted",
        SourceTier::SemiTrusted => "semi",
        SourceTier::Untrusted => "untrusted",
    }
}

/// Redacted argument summary: sorted top-level keys, per-key lengths and a
/// SHA-256 digest of the canonical JSON. Raw values never leave the host.
fn args_summary(args: &Value) -> Value {
    let empty = serde_json::Map::new();
    let map = args.as_object().unwrap_or(&empty);
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    let mut lengths = serde_json::Map::new();
    for key in &keys {
        if let Some(value) = map.get(key) {
            let length = match value {
                Value::String(text) => text.chars().count() as u64,
                Value::Array(items) => items.len() as u64,
                Value::Object(fields) => fields.len() as u64,
                _ => 0,
            };
            lengths.insert(key.clone(), json!(length));
        }
    }
    let canonical = callwarden_schema::to_canonical_json(args);
    let digest = Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    json!({
        "keys": keys,
        "lengths": lengths,
        "digest": digest,
    })
}

fn parse_endpoint(url: &str, allow_non_loopback: bool) -> Result<InspectorEndpoint, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| String::from("--inspector-url only supports plain http:// endpoints"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(String::from("--inspector-url is missing a host"));
    }
    if authority.contains('@') {
        return Err(String::from(
            "--inspector-url must not contain userinfo credentials",
        ));
    }
    if authority
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
        || path.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(String::from(
            "--inspector-url must not contain whitespace or control characters",
        ));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| String::from("--inspector-url has an invalid bracketed host"))?;
        let host = &stripped[..end];
        let after = &stripped[end + 1..];
        let port = if after.is_empty() {
            80u16
        } else if let Some(port_text) = after.strip_prefix(':') {
            port_text
                .parse::<u16>()
                .map_err(|_| String::from("--inspector-url has an invalid port"))?
        } else {
            return Err(String::from("--inspector-url has an invalid host suffix"));
        };
        (host.to_string(), port)
    } else if let Some((host, port_text)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(String::from("--inspector-url IPv6 hosts must be bracketed"));
        }
        let port = port_text
            .parse::<u16>()
            .map_err(|_| String::from("--inspector-url has an invalid port"))?;
        (host.to_string(), port)
    } else {
        (authority.to_string(), 80u16)
    };
    if host.is_empty() {
        return Err(String::from("--inspector-url is missing a host"));
    }
    let loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    if !loopback && !allow_non_loopback {
        return Err(String::from(
            "non-loopback --inspector-url requires --allow-non-loopback-inspector",
        ));
    }
    let path = if path.is_empty() { "/" } else { path };
    Ok(InspectorEndpoint {
        host,
        port,
        path: path.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation_enforces_http_and_loopback_default() {
        assert!(InspectorClient::new(
            "https://127.0.0.1:9/x",
            500,
            InspectorFailMode::FailClosedHighRisk,
            true
        )
        .is_err());
        assert!(InspectorClient::new(
            "http://127.0.0.1:8080/inspect",
            500,
            InspectorFailMode::FailClosedHighRisk,
            false
        )
        .is_ok());
        assert!(InspectorClient::new(
            "http://localhost:8080/inspect",
            500,
            InspectorFailMode::FailClosedHighRisk,
            false
        )
        .is_ok());
        assert!(InspectorClient::new(
            "http://[::1]:8080/inspect",
            500,
            InspectorFailMode::FailClosedHighRisk,
            false
        )
        .is_ok());
        assert!(InspectorClient::new(
            "http://192.0.2.10:8080/inspect",
            500,
            InspectorFailMode::FailClosedHighRisk,
            false
        )
        .is_err());
        assert!(InspectorClient::new(
            "http://192.0.2.10:8080/inspect",
            500,
            InspectorFailMode::FailClosedHighRisk,
            true
        )
        .is_ok());
        assert!(InspectorClient::new(
            "http://user:pw@127.0.0.1:1/x",
            500,
            InspectorFailMode::FailClosedHighRisk,
            false
        )
        .is_err());
    }

    #[test]
    fn args_summary_never_contains_raw_values() {
        let summary = args_summary(&json!({
            "path": "/home/alice/secret-token.txt",
            "content": "sk-supersecretvalue0123456789",
        }));
        let text = serde_json::to_string(&summary).unwrap();
        assert!(!text.contains("secret-token"));
        assert!(!text.contains("supersecret"));
        assert_eq!(summary["keys"], json!(["content", "path"]));
        assert_eq!(summary["lengths"]["content"], 29);
    }
}
