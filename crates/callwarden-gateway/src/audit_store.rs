//! JSONL audit persistence (FR-AUDIT-11, ARCHITECTURE §5): append-only
//! line-per-entry storage with the durability two-mode, tail-resume on
//! restart and fail-closed routing on write faults (bottom line 4).

use callwarden_schema::audit::AuditEntry;
use callwarden_schema::audit::AuditSink;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::FsyncMode;

/// Append-only JSONL audit sink. One JSON object per line; the chain hash
/// inside each line is the tamper-evidence (any deletion/edit breaks
/// `verify_chain`).
pub struct JsonlAuditSink {
    file: Mutex<File>,
    fsync: FsyncMode,
    /// Set when a write failed: the shell must route L3/L4 fail-closed
    /// until the operator intervenes (bottom line 4; low-risk read-only
    /// calls may pass flagged with an emergency-log note). Shared with the
    /// gateway so it can observe the fault state.
    faulted: Arc<AtomicBool>,
}

impl JsonlAuditSink {
    /// Open (or create) the audit file. If the file already has entries,
    /// the caller receives the tail hash to resume the chain from
    /// (`WardenRuntime::set_chain_tail`) — a restart never forks the chain.
    /// A non-empty file whose last line is not a valid entry is refused
    /// instead of silently chaining onto an earlier line.
    pub fn open(path: &Path, fsync: FsyncMode) -> Result<(Self, Option<String>), String> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("audit log open {}: {e}", path.display()))?;
        let tail_hash = last_entry_hash(path)?;
        Ok((
            JsonlAuditSink {
                file: Mutex::new(file),
                fsync,
                faulted: Arc::new(AtomicBool::new(false)),
            },
            tail_hash,
        ))
    }

    pub fn is_faulted(&self) -> bool {
        self.faulted.load(Ordering::SeqCst)
    }

    /// Shared fault flag for the gateway's fail-closed routing.
    pub fn fault_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.faulted)
    }
}

impl AuditSink for JsonlAuditSink {
    fn append(&self, entry: &AuditEntry) {
        let mut file = match self.file.lock() {
            Ok(f) => f,
            Err(_) => {
                self.faulted.store(true, Ordering::SeqCst);
                return;
            }
        };
        let Ok(line) = serde_json::to_string(entry) else {
            self.faulted.store(true, Ordering::SeqCst);
            return;
        };
        if file.write_all(line.as_bytes()).is_err() || file.write_all(b"\n").is_err() {
            self.faulted.store(true, Ordering::SeqCst);
            return;
        }
        if self.fsync == FsyncMode::Always && file.sync_data().is_err() {
            self.faulted.store(true, Ordering::SeqCst);
        }
    }
}

/// Read the `hash` of the last non-empty line — the chain resume point.
/// Empty/missing file → `Ok(None)`; a non-empty file whose tail line does
/// not parse as an `AuditEntry` is an error (no silent fork).
pub fn last_entry_hash(path: &Path) -> Result<Option<String>, String> {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("audit log read {}: {e}", path.display())),
    };
    let Some(last) = content.lines().rev().find(|l| !l.trim().is_empty()) else {
        return Ok(None);
    };
    match serde_json::from_str::<AuditEntry>(last) {
        Ok(entry) => Ok(Some(entry.hash)),
        Err(e) => Err(format!(
            "audit log tail entry is corrupt ({}): {e}",
            path.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use callwarden_schema::audit::{AuditMode, AuditParams};
    use callwarden_schema::decision::Verdict;

    fn sample_entry() -> AuditEntry {
        AuditEntry {
            v: 1,
            ts_ms: 1,
            engine_version: String::from("test"),
            policy_hash: "0".repeat(64),
            rule_version: String::from("reason-codes@1"),
            event_digest: "0".repeat(64),
            decision: Verdict::Allow,
            reason_code: None,
            state_fingerprint: "0".repeat(64),
            params: AuditParams {
                mode: AuditMode::Summary,
                keys: None,
                summary_digest: None,
            },
            flags: vec![],
            prev_hash: "0".repeat(64),
            hash: "0".repeat(64),
        }
    }

    #[test]
    fn write_failure_sets_shared_fault_flag() {
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let path = dir.path().join("readonly.jsonl");
        std::fs::write(&path, "seed\n").expect("seed file");
        // Read-only handle: every append fails on all platforms.
        let ro = std::fs::File::open(&path).expect("open read-only");
        let flag = Arc::new(AtomicBool::new(false));
        let sink = JsonlAuditSink {
            file: Mutex::new(ro),
            fsync: FsyncMode::Batch,
            faulted: Arc::clone(&flag),
        };
        assert!(!sink.is_faulted());
        sink.append(&sample_entry());
        assert!(sink.is_faulted());
        assert!(flag.load(Ordering::SeqCst));
        assert!(sink.fault_flag().load(Ordering::SeqCst));
    }

    #[test]
    fn corrupt_tail_line_refuses_resume() {
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let path = dir.path().join("corrupt.jsonl");
        std::fs::write(&path, "not json\n").expect("write corrupt tail");
        assert!(last_entry_hash(&path).is_err());
        assert!(JsonlAuditSink::open(&path, FsyncMode::Batch).is_err());
    }

    #[test]
    fn missing_or_empty_audit_file_starts_fresh() {
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let missing = dir.path().join("new.jsonl");
        assert_eq!(last_entry_hash(&missing).expect("missing is clean"), None);
        let empty = dir.path().join("empty.jsonl");
        std::fs::write(&empty, "\n").expect("write empty");
        assert_eq!(last_entry_hash(&empty).expect("empty is clean"), None);
    }
}
