//! Container-free OS-level sandbox (macOS Seatbelt / Linux Bubblewrap).
//!
//! Shared by both `warden run --sandbox` and `nanowarden-gateway --sandbox`
//! so application-layer tool gating and kernel-level downstream isolation
//! share one audited rule generator. Pure `std`, fail-closed everywhere: a
//! missing sandbox binary or an unsupported OS is a hard error, never a bare
//! run.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use nanowarden_schema::validate::cage_write_dir_ok;

static PROFILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors returned while planning or launching a sandboxed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    InvalidWriteDir { dir: String, reason: String },
    Io(String),
    UnsupportedPlatform { os: String },
    MissingBinary { binary: String, hint: String },
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxError::InvalidWriteDir { dir, reason } => {
                write!(f, "refusing write dir `{dir}`: {reason}")
            }
            SandboxError::Io(msg) => write!(f, "{msg}"),
            SandboxError::UnsupportedPlatform { os } => write!(
                f,
                "no OS sandbox for \"{os}\": NanoWarden supports macOS Seatbelt and Linux Bubblewrap; on Windows use WSL2 or container isolation. Refusing to run unsandboxed."
            ),
            SandboxError::MissingBinary { binary, hint } => {
                write!(
                    f,
                    "{binary} not found — refusing to run unsandboxed (fail-closed). {hint}"
                )
            }
        }
    }
}

impl std::error::Error for SandboxError {}

/// One validated OS sandbox plan: write directories are canonicalized so
/// macOS `/tmp` ↔ `/private/tmp` aliases and Linux symlinks resolve to the
/// same identity the kernel rules see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPlan {
    pub write_dirs: Vec<PathBuf>,
    pub allow_net: bool,
    pub command: Vec<String>,
}

/// Prepared `Command` ready to spawn under the OS sandbox, plus any
/// temporary profile file that must stay on disk until the child spawns (and
/// is removed automatically when dropped).
pub struct PreparedSandboxCommand {
    pub command: Command,
    temp_profile: Option<PathBuf>,
}

impl PreparedSandboxCommand {
    /// Configure stdio pipes (for MCP gateway downstream transport) and spawn.
    /// Keep `self` alive until the child finishes so `sandbox-exec` can finish
    /// reading the temporary profile; `Drop` removes the file automatically.
    pub fn spawn_piped(&mut self) -> std::io::Result<Child> {
        self.command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
    }

    /// Run to completion with inherited stdio (used by `warden run --sandbox`).
    pub fn status(&mut self) -> Result<std::process::ExitStatus, SandboxError> {
        let status = self
            .command
            .status()
            .map_err(|e| SandboxError::Io(format!("run sandboxed command: {e}")))?;
        if let Some(path) = self.temp_profile.take() {
            let _ = std::fs::remove_file(path);
        }
        Ok(status)
    }
}

impl Drop for PreparedSandboxCommand {
    fn drop(&mut self) {
        if let Some(path) = self.temp_profile.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Validate write directories purely (no filesystem mutation). Safe to call
/// during argument parsing as well as plan construction.
pub fn validate_write_dir(dir: &str) -> Result<(), SandboxError> {
    cage_write_dir_ok(dir).map_err(|reason| SandboxError::InvalidWriteDir {
        dir: dir.to_string(),
        reason,
    })
}

impl SandboxPlan {
    /// Validate every write directory with the same anti-overbroad rules the
    /// Task Cage enforces, create missing leaf directories, canonicalize, and
    /// deduplicate.
    pub fn build(
        write_dirs: &[String],
        allow_net: bool,
        command: &[String],
    ) -> Result<Self, SandboxError> {
        if command.is_empty() {
            return Err(SandboxError::Io(String::from(
                "sandbox command cannot be empty",
            )));
        }
        let mut canonical = Vec::with_capacity(write_dirs.len());
        for dir in write_dirs {
            validate_write_dir(dir)?;
            let path = PathBuf::from(dir);
            if !path.exists() {
                std::fs::create_dir_all(&path)
                    .map_err(|e| SandboxError::Io(format!("create write dir {dir}: {e}")))?;
            }
            let real = std::fs::canonicalize(&path)
                .map_err(|e| SandboxError::Io(format!("resolve write dir {dir}: {e}")))?;
            canonical.push(real);
        }
        canonical.sort();
        canonical.dedup();
        Ok(Self {
            write_dirs: canonical,
            allow_net,
            command: command.to_vec(),
        })
    }

    /// Human-readable backend label (`macos/seatbelt` or `linux/bwrap`).
    pub fn backend_label(&self) -> Result<&'static str, SandboxError> {
        match std::env::consts::OS {
            "macos" => Ok("macos/seatbelt"),
            "linux" => Ok("linux/bwrap"),
            os => Err(SandboxError::UnsupportedPlatform { os: os.to_string() }),
        }
    }

    /// Build a ready-to-spawn `Command` wrapped in the host OS sandbox.
    /// Fails closed on unsupported OSes or missing sandbox binaries.
    pub fn prepare_command(&self) -> Result<PreparedSandboxCommand, SandboxError> {
        match std::env::consts::OS {
            "macos" => self.prepare_seatbelt(),
            "linux" => self.prepare_bwrap(),
            os => Err(SandboxError::UnsupportedPlatform { os: os.to_string() }),
        }
    }

    fn prepare_seatbelt(&self) -> Result<PreparedSandboxCommand, SandboxError> {
        let seatbelt = PathBuf::from("/usr/bin/sandbox-exec");
        if !seatbelt.is_file() {
            return Err(SandboxError::MissingBinary {
                binary: String::from("/usr/bin/sandbox-exec"),
                hint: String::from("macOS must provide it at /usr/bin/sandbox-exec."),
            });
        }
        let home = canonical_home();
        let profile = seatbelt_profile(self, &home);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let profile_path =
            std::env::temp_dir().join(format!("nanowarden-sandbox-{pid}-{ts}-{seq}.sb"));
        std::fs::write(&profile_path, &profile)
            .map_err(|e| SandboxError::Io(format!("write seatbelt profile: {e}")))?;
        let mut command = Command::new(&seatbelt);
        command.arg("-f").arg(&profile_path).arg("--");
        command.args(&self.command);
        Ok(PreparedSandboxCommand {
            command,
            temp_profile: Some(profile_path),
        })
    }

    fn prepare_bwrap(&self) -> Result<PreparedSandboxCommand, SandboxError> {
        let bwrap = which("bwrap").ok_or_else(|| SandboxError::MissingBinary {
            binary: String::from("bwrap (Bubblewrap)"),
            hint: String::from(
                "Install it with e.g. `apt install bubblewrap` or `dnf install bubblewrap`.",
            ),
        })?;
        let home = canonical_home();
        let argv = bwrap_argv(self, &home);
        let mut command = Command::new(bwrap);
        command.args(&argv);
        Ok(PreparedSandboxCommand {
            command,
            temp_profile: None,
        })
    }
}

/// Render a path with POSIX separators for sandbox rule generation
/// (Seatbelt/Bubblewrap rules are Unix paths even when unit tests compile on
/// Windows).
pub fn unix_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Canonical HOME for sandbox deny subpaths: macOS `$TMPDIR`/`$HOME` segments
/// traverse symlinks (`/var` → `/private/var`), and a deny subpath pointing at
/// the unresolved form never matches the kernel's resolved vnode path —
/// leaving `~/.ssh` or symlinked `.env` readable. Canonicalize when present.
pub fn canonical_home() -> PathBuf {
    match home_dir() {
        Some(home) => std::fs::canonicalize(&home).unwrap_or(home),
        None => PathBuf::from("/root"),
    }
}

fn home_dir() -> Option<PathBuf> {
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                return Some(PathBuf::from(value));
            }
        }
    }
    None
}

/// macOS Seatbelt profile. Semantics verified live:
/// cage writes land, sibling writes fail with `Operation not permitted`,
/// `.env`/`.env.production`/`cage.env` reads are all denied, loopback
/// connections get `Connection refused` (allowed to attempt) while public IPs
/// get `Operation not permitted`.
pub fn seatbelt_profile(plan: &SandboxPlan, home: &Path) -> String {
    let mut profile = String::from("(version 1)\n");
    profile.push_str("; reads: system/runtime readable, credentials and .env* denied\n");
    profile.push_str("(allow file-read*)\n");
    profile.push_str("(deny file-read* (regex \"(^|/)\\\\.env($|\\\\.)\"))\n");
    profile.push_str("(deny file-read* (regex \"\\\\.env($|\\\\.)\"))\n");
    for secret_dir in [".ssh", ".aws", ".gnupg"] {
        let sub = unix_path(&home.join(secret_dir));
        profile.push_str(&format!("(deny file-read* (subpath \"{sub}\"))\n"));
    }
    profile.push_str("; execution: run the command and its children\n");
    profile.push_str("(allow process-exec)\n");
    profile.push_str("(allow process-fork)\n");
    profile.push_str("(allow sysctl-read)\n");
    profile.push_str("(allow mach-lookup)\n");
    profile.push_str("; writes: nothing, except the declared write dirs and /dev/null\n");
    profile.push_str("(deny file-write*)\n");
    for dir in &plan.write_dirs {
        profile.push_str(&format!(
            "(allow file-write* (subpath \"{}\"))\n",
            unix_path(dir)
        ));
    }
    profile.push_str("(allow file-write* (literal \"/dev/null\"))\n");
    profile.push_str("; network: deny all; loopback stays usable; --allow-net lifts the rest\n");
    profile.push_str("(deny network*)\n");
    profile.push_str("(allow network* (remote ip \"localhost:*\"))\n");
    if plan.allow_net {
        profile.push_str("(allow network*)\n");
    }
    profile
}

/// Linux Bubblewrap argv. `--ro-bind / /` keeps the root read-only, the
/// declared write dirs re-bind writable, credential surfaces are masked with
/// empty tmpfs, and the network namespace is unshared unless `--allow-net`.
pub fn bwrap_argv(plan: &SandboxPlan, home: &Path) -> Vec<String> {
    let mut argv = Vec::with_capacity(16 + plan.write_dirs.len() * 2);
    argv.push(String::from("--ro-bind"));
    argv.push(String::from("/"));
    argv.push(String::from("/"));
    for dir in &plan.write_dirs {
        argv.push(String::from("--bind"));
        argv.push(dir.to_string_lossy().to_string());
        argv.push(dir.to_string_lossy().to_string());
    }
    for secret_dir in [".ssh", ".aws", ".gnupg"] {
        argv.push(String::from("--tmpfs"));
        argv.push(unix_path(&home.join(secret_dir)));
    }
    if !plan.allow_net {
        argv.push(String::from("--unshare-net"));
    }
    argv.push(String::from("--die-with-parent"));
    argv.push(String::from("--"));
    argv.extend(plan.command.iter().cloned());
    argv
}

/// Minimal PATH lookup without external crates.
pub fn which(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn seatbelt_profile_denies_env_secrets_and_writes_but_allows_cage() {
        let plan = SandboxPlan {
            write_dirs: vec![PathBuf::from("/private/tmp/cage/out")],
            allow_net: false,
            command: vec![String::from("sh")],
        };
        let home = PathBuf::from("/Users/grunt");
        let profile = seatbelt_profile(&plan, &home);
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("(deny file-read* (regex \"(^|/)\\\\.env($|\\\\.)\"))"));
        assert!(profile.contains("(deny file-read* (regex \"\\\\.env($|\\\\.)\"))"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/grunt/.ssh\"))"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/grunt/.aws\"))"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/grunt/.gnupg\"))"));
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("(allow file-write* (subpath \"/private/tmp/cage/out\"))"));
        assert!(profile.contains("(allow file-write* (literal \"/dev/null\"))"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(allow network* (remote ip \"localhost:*\"))"));
        assert!(
            !profile.contains("(allow network*)"),
            "no --allow-net: public net stays denied"
        );
        let open = SandboxPlan {
            write_dirs: plan.write_dirs.clone(),
            allow_net: true,
            command: plan.command.clone(),
        };
        let profile = seatbelt_profile(&open, &home);
        assert!(profile.contains("(allow network*)"));
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let same = dir.path().join("out");
        std::fs::create_dir_all(&same).expect("mkdir");
        let planned = SandboxPlan::build(
            &[
                same.to_string_lossy().to_string(),
                same.to_string_lossy().to_string(),
            ],
            false,
            &["ls".to_string()],
        )
        .expect("plan");
        assert_eq!(planned.write_dirs.len(), 1, "duplicate write dirs collapse");
    }

    #[test]
    fn bwrap_argv_binds_roots_masks_secrets_and_unshares_net() {
        let plan = SandboxPlan {
            write_dirs: vec![PathBuf::from("/tmp/cage")],
            allow_net: false,
            command: vec![String::from("sh"), String::from("-c"), String::from("ls")],
        };
        let home = PathBuf::from("/home/grunt");
        let argv = bwrap_argv(&plan, &home);
        assert!(argv.contains(&String::from("--ro-bind")));
        assert!(argv.contains(&String::from("--die-with-parent")));
        assert!(argv.contains(&String::from("--unshare-net")));
        assert!(argv.contains(&String::from("--bind")));
        assert!(argv.contains(&String::from("/tmp/cage")));
        for secret in ["/home/grunt/.ssh", "/home/grunt/.aws", "/home/grunt/.gnupg"] {
            assert!(argv.contains(&secret.to_string()), "mask {secret}");
        }
        let idx = argv.iter().position(|a| a == "--").expect("separator");
        assert_eq!(
            &argv[idx + 1..],
            &["sh".to_string(), "-c".to_string(), "ls".to_string()]
        );
        let open = SandboxPlan {
            write_dirs: plan.write_dirs.clone(),
            allow_net: true,
            command: plan.command.clone(),
        };
        assert!(!bwrap_argv(&open, &home).contains(&String::from("--unshare-net")));
    }

    #[test]
    fn plan_rejects_overbroad_and_sensitive_write_dirs() {
        for bad in [
            "/",
            "~",
            "~/.ssh",
            "/Users/x/.aws",
            "/x/.gnupg",
            ".env",
            "*",
            "..",
        ] {
            let error = SandboxPlan::build(&[bad.to_string()], false, &["ls".into()]);
            assert!(error.is_err(), "must refuse write dir `{bad}`");
        }
    }

    #[test]
    fn dry_run_plan_canonicalizes_and_serializes() {
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let plan = SandboxPlan::build(
            &[dir.path().join("out").to_string_lossy().to_string()],
            false,
            &["ls".to_string()],
        )
        .expect("plan builds");
        assert_eq!(plan.write_dirs.len(), 1);
        assert!(plan.write_dirs[0].is_absolute(), "canonicalized absolute");
        let value = serde_json::to_value(&plan.command).expect("serializable");
        assert_eq!(value, json!(["ls"]));
    }
}
