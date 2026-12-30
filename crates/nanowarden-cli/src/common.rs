//! Shared helpers for the `warden` CLI shell: error type, policy and
//! registry loading, strict hashing, atomic file writes and UTC display.

use std::path::Path;

use nanowarden_schema::capability::Capability;
use nanowarden_schema::policy::Policy;
use nanowarden_schema::{parse_and_validate_capability, parse_and_validate_policy};
use sha2::{Digest as _, Sha256};

use crate::i18n::Lang;

/// CLI error with an explicit process exit code (2 = argument error,
/// 1 = validation / refusal / runtime failure).
#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    pub fn arg(message: impl Into<String>) -> Self {
        CliError {
            code: 2,
            message: message.into(),
        }
    }

    pub fn fail(message: impl Into<String>) -> Self {
        CliError {
            code: 1,
            message: message.into(),
        }
    }
}

pub type CliResult = Result<i32, CliError>;

pub fn print_err(lang: Lang, message: &str) {
    eprintln!("{}: {message}", lang.pick("error", "错误"));
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| format!("OS entropy unavailable: {e}"))?;
    Ok(buf)
}

/// Strictly parse and validate a `policy-v1` document from disk.
pub fn load_policy(path: &Path) -> Result<Policy, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_and_validate_policy(&bytes)
        .map_err(|e| format!("{}: {} ({})", path.display(), e, e.reason_code()))
}

/// Strictly parse and validate one `capability-v1` entry from bytes.
pub fn parse_and_validate_capability_bytes(bytes: &[u8]) -> Result<Capability, String> {
    parse_and_validate_capability(bytes).map_err(|e| format!("{} ({})", e, e.reason_code()))
}

/// Validated capability registry loaded from a `{"active":[],"disabled":[]}`
/// document.
pub struct LoadedRegistry {
    pub active: Vec<Capability>,
    pub disabled: Vec<String>,
    pub registry: nanowarden_schema::capability::CapabilityRegistry,
}

pub fn load_registry(path: &Path) -> Result<LoadedRegistry, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_registry_bytes(&bytes, &path.display().to_string())
}

/// Strictly parse and validate a registry document from in-memory bytes
/// (used by embedded benchmark bundles as well as file loading).
pub fn parse_registry_bytes(bytes: &[u8], label: &str) -> Result<LoadedRegistry, String> {
    let value = nanowarden_schema::parse_strict_json(bytes)
        .map_err(|e| format!("{label}: strict JSON: {e}"))?;
    let active_values = value
        .get("active")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("{label}: registry requires an `active` array"))?;
    let mut active = Vec::with_capacity(active_values.len());
    for entry in active_values {
        let entry_bytes = serde_json::to_vec(entry).map_err(|e| e.to_string())?;
        let cap = parse_and_validate_capability(&entry_bytes)
            .map_err(|e| format!("{label}: capability: {} ({})", e, e.reason_code()))?;
        active.push(cap);
    }
    let mut disabled = Vec::new();
    if let Some(disabled_values) = value.get("disabled").and_then(serde_json::Value::as_array) {
        for entry in disabled_values {
            let name = entry.as_str().ok_or_else(|| {
                format!("{label}: registry `disabled` entries must be tool-name strings")
            })?;
            disabled.push(name.to_string());
        }
    }
    let registry = nanowarden_schema::capability::CapabilityRegistry::from_parts(
        active.clone(),
        disabled.clone(),
    )
    .map_err(|e| format!("{label}: registry: {e}"))?;
    Ok(LoadedRegistry {
        active,
        disabled,
        registry,
    })
}

/// Atomically write `bytes` to `path`: write a sibling temporary file,
/// then rename it over the destination (cross-platform fallback when the
/// destination exists on platforms whose rename refuses that).
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target path {}", path.display()))?;
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", tmp.display()));
    }
    if std::fs::rename(&tmp, path).is_err() {
        // Windows-style fallback: remove destination then rename.
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "rename {} -> {}: {e}",
                tmp.display(),
                path.display()
            ));
        }
    }
    Ok(())
}

/// Format epoch milliseconds as `YYYY-MM-DDTHH:MM:SSZ` without any date
/// library (civil-from-days algorithm).
pub fn format_utc(ts_ms: u64) -> String {
    let secs = (ts_ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn to_pretty_json(value: &serde_json::Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| String::from("{}"))
}
