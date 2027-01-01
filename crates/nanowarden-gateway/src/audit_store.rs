//! JSONL audit persistence (FR-AUDIT-11, ARCHITECTURE §5): append-only
//! line-per-entry storage with the durability two-mode, tail-resume on
//! restart and fail-closed routing on write faults (bottom line 4).
//!
//! v1.4 (T052): every append serializes against *other processes* on the
//! same audit file through an exclusive lock on `<audit_log>.lock`
//! (`flock(LOCK_EX)` on Unix, `LockFileEx` on Windows via `std`'s
//! `File::lock`). Inside that critical section the sink re-reads the file
//! tail and re-chains the entry onto it before the single full-line write —
//! concurrent `eval-pipe`/gateway processes can therefore interleave
//! freely without ever forking the hash chain (T051 regression: parallel
//! tool calls chained two entries onto the same predecessor and broke
//! `warden replay`).

use nanowarden_audit::chain::{compute_entry_hash, GENESIS_PREV_HASH};
use nanowarden_schema::audit::AuditEntry;
use nanowarden_schema::audit::AuditSink;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::FsyncMode;

/// Tail-read window for the per-append resume point. Entries are a few
/// hundred bytes, so 8 KiB comfortably covers the true tail; a window with
/// no complete line falls back to a whole-file read.
const TAIL_WINDOW_BYTES: u64 = 8 * 1024;

/// Append-only JSONL audit sink. One JSON object per line; the chain hash
/// inside each line is the tamper-evidence (any deletion/edit breaks
/// `verify_chain`).
pub struct JsonlAuditSink {
    file: Mutex<File>,
    /// Long-lived handle to `<audit_log>.lock`, locked exclusively around
    /// every append (cross-process serialization).
    lock_file: Mutex<File>,
    audit_path: PathBuf,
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
        let lock_path = lock_path_for(path);
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|e| format!("audit lock open {}: {e}", lock_path.display()))?;
        let tail_hash = last_entry_hash(path)?;
        Ok((
            JsonlAuditSink {
                file: Mutex::new(file),
                lock_file: Mutex::new(lock_file),
                audit_path: path.to_path_buf(),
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
        // In-process serialization first: the cross-process lock is held by
        // this process's single appender thread at a time.
        let mut file = match self.file.lock() {
            Ok(f) => f,
            Err(_) => {
                self.faulted.store(true, Ordering::SeqCst);
                return;
            }
        };
        let lock_file = match self.lock_file.lock() {
            Ok(f) => f,
            Err(_) => {
                self.faulted.store(true, Ordering::SeqCst);
                return;
            }
        };
        // Cross-process exclusive lock (T051: parallel tool calls from the
        // host spawn concurrent `eval-pipe` processes on one audit file).
        if lock_file.lock().is_err() {
            self.faulted.store(true, Ordering::SeqCst);
            return;
        }
        // The critical section: the file tail is the authoritative chain
        // predecessor — an in-memory hint may already be stale under
        // concurrent writers. Re-chain the entry onto the live tail, then
        // write the complete line in one shot.
        let tail = match tail_entry_hash(&self.audit_path) {
            Ok(tail) => tail,
            Err(_) => {
                // A corrupt tail refuses every further append (no silent
                // fork, same posture as `open`).
                self.faulted.store(true, Ordering::SeqCst);
                let _ = lock_file.unlock();
                return;
            }
        };
        let prev_hash = tail.unwrap_or_else(|| GENESIS_PREV_HASH.to_string());
        let mut chained = AuditEntry {
            prev_hash: prev_hash.clone(),
            ..entry.clone()
        };
        chained.hash = compute_entry_hash(&prev_hash, &chained);
        let Ok(line) = serde_json::to_string(&chained) else {
            self.faulted.store(true, Ordering::SeqCst);
            let _ = lock_file.unlock();
            return;
        };
        if file.write_all(line.as_bytes()).is_err() || file.write_all(b"\n").is_err() {
            self.faulted.store(true, Ordering::SeqCst);
            let _ = lock_file.unlock();
            return;
        }
        if self.fsync == FsyncMode::Always && file.sync_data().is_err() {
            self.faulted.store(true, Ordering::SeqCst);
        }
        let _ = lock_file.unlock();
    }
}

/// The lock file lives beside the audit log: `<audit_log>.lock`.
fn lock_path_for(audit_path: &Path) -> PathBuf {
    let mut name = audit_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".lock");
    audit_path.with_file_name(name)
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

/// Windowed tail read used inside the append critical section: reads only
/// the last few KiB of the log and chains onto the last *valid* record,
/// walking back over at most one incomplete trailing fragment (a writer
/// killed mid-line never wedges the chain — the previous complete entry
/// stays the resume point, per the T052 lock contract).
fn tail_entry_hash(path: &Path) -> Result<Option<String>, String> {
    let len = match std::fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("audit log read {}: {e}", path.display())),
    };
    if len == 0 {
        return Ok(None);
    }
    if len <= TAIL_WINDOW_BYTES {
        return last_entry_hash(path);
    }
    let mut file =
        File::open(path).map_err(|e| format!("audit log read {}: {e}", path.display()))?;
    file.seek(SeekFrom::Start(len - TAIL_WINDOW_BYTES))
        .map_err(|e| format!("audit log seek {}: {e}", path.display()))?;
    let mut buf = vec![0u8; TAIL_WINDOW_BYTES as usize];
    file.read_exact(&mut buf)
        .map_err(|e| format!("audit log read {}: {e}", path.display()))?;
    let text = String::from_utf8_lossy(&buf);
    let mut saw_line = false;
    for line in text.lines().rev() {
        if line.trim().is_empty() {
            continue;
        }
        saw_line = true;
        // The last *valid* record is the resume point; a killed mid-line
        // fragment (the only non-parseable tail a v1.4 lock writer can
        // leave) is skipped, never chained onto.
        if let Ok(entry) = serde_json::from_str::<AuditEntry>(line) {
            return Ok(Some(entry.hash));
        }
    }
    if !saw_line {
        return last_entry_hash(path);
    }
    Err(format!(
        "audit log tail window has no parseable entry ({})",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanowarden_audit::chain::{
        compute_entry_hash, verify_chain, ChainVerification, GENESIS_PREV_HASH,
    };
    use nanowarden_schema::audit::{AuditMode, AuditParams};
    use nanowarden_schema::decision::Verdict;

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

    /// Build a validly chained entry on top of `prev` (same formula as the
    /// engine, without needing a runtime).
    fn chained_entry(prev: &str, ts_ms: u64) -> AuditEntry {
        let mut entry = sample_entry();
        entry.ts_ms = ts_ms;
        entry.prev_hash = prev.to_string();
        entry.hash = compute_entry_hash(prev, &entry);
        entry
    }

    fn read_entries(path: &Path) -> Vec<AuditEntry> {
        std::fs::read_to_string(path)
            .expect("read audit file")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("each line parses"))
            .collect()
    }

    #[test]
    fn write_failure_sets_shared_fault_flag() {
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let path = dir.path().join("readonly.jsonl");
        std::fs::write(&path, "seed\n").expect("seed file");
        // Read-only handle: every append fails on all platforms.
        let ro = std::fs::File::open(&path).expect("open read-only");
        let lock_ro = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.path().join("readonly.jsonl.lock"))
            .expect("open lock");
        let flag = Arc::new(AtomicBool::new(false));
        let sink = JsonlAuditSink {
            file: Mutex::new(ro),
            lock_file: Mutex::new(lock_ro),
            audit_path: path.clone(),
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

    #[test]
    fn append_rechains_onto_live_tail_across_foreign_writers() {
        // Simulate the T051 race deterministically: a foreign process
        // extends the chain between two appends of this sink. The sink
        // must chain onto the *live file tail*, not its stale in-memory
        // hint, or the second entry forks the chain.
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let path = dir.path().join("race.jsonl");
        let first = chained_entry(GENESIS_PREV_HASH, 1);
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&first).expect("serialize")),
        )
        .expect("seed first entry");
        let (sink, tail) = JsonlAuditSink::open(&path, FsyncMode::Batch).expect("open");
        assert_eq!(tail.as_deref(), Some(first.hash.as_str()));

        // Foreign writer appends the second entry.
        let second = chained_entry(&first.hash, 2);
        {
            let mut f = OpenOptions::new().append(true).open(&path).expect("append");
            f.write_all(serde_json::to_string(&second).unwrap().as_bytes())
                .expect("write");
            f.write_all(b"\n").expect("newline");
        }

        // This sink (still holding the stale `first` hint) appends third:
        // the lock + live-tail re-chain must land it on `second`.
        sink.append(&sample_entry());
        let entries = read_entries(&path);
        assert_eq!(entries.len(), 3, "no glued or lost lines");
        assert_eq!(
            verify_chain(&entries),
            ChainVerification::Valid,
            "re-chain must not fork under a foreign append"
        );
        assert_eq!(
            entries[2].prev_hash, second.hash,
            "third entry chains onto live tail"
        );
        assert!(JsonlAuditSink::open(&path, FsyncMode::Batch).is_ok());
    }

    #[test]
    fn corrupt_tail_after_open_faults_append_instead_of_forking() {
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let path = dir.path().join("corrupt-mid.jsonl");
        let first = chained_entry(GENESIS_PREV_HASH, 1);
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&first).expect("serialize")),
        )
        .expect("seed");
        let (sink, _tail) = JsonlAuditSink::open(&path, FsyncMode::Batch).expect("open");
        // Another process crashed mid-line after open.
        {
            let mut f = OpenOptions::new().append(true).open(&path).expect("append");
            f.write_all(b"{\"v\":1,\"ts_ms\":2,\"trunc")
                .expect("partial");
        }
        sink.append(&sample_entry());
        assert!(sink.is_faulted(), "corrupt tail must fault, not fork");
        let content = std::fs::read_to_string(&path).expect("read");
        assert_eq!(
            content.lines().count(),
            2,
            "no entry appended past a corrupt tail"
        );
    }

    #[test]
    fn windowed_tail_reads_past_incomplete_fragment() {
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let path = dir.path().join("window.jsonl");
        let mut entries = Vec::new();
        let mut prev = GENESIS_PREV_HASH.to_string();
        for ts in 0..80u64 {
            let entry = chained_entry(&prev, ts);
            // Pad each entry far beyond one line so the file exceeds the
            // tail window while staying parseable (large digest fields).
            let mut padded = entry.clone();
            padded.rule_version = format!("reason-codes@1, pad-{}", "x".repeat(160));
            padded.hash = compute_entry_hash(&prev, &padded);
            entries.push(padded);
            prev = entries.last().expect("entry").hash.clone();
        }
        let body = entries
            .iter()
            .map(|e| serde_json::to_string(e).expect("serialize"))
            .collect::<Vec<_>>()
            .join("\n");
        // Complete entries + one killed-mid-line fragment at the very end.
        std::fs::write(&path, format!("{body}\n{{\"v\":1,\"partial")).expect("write");
        let windowed = tail_entry_hash(&path).expect("windowed tail");
        assert_eq!(
            windowed.as_deref(),
            Some(entries.last().expect("entries").hash.as_str()),
            "incomplete fragment must not become the resume point"
        );
    }
}
