//! Real escape-prevention tests for `warden run --sandbox`.
//!
//! Cross-platform checks cover the fail-closed argument validation and
//! `--dry-run` (no execution). On macOS the suite runs the REAL
//! Seatbelt sandbox and asserts the kernel-level guarantees from the
//! Contract: cage writes land, outside writes are denied without
//! creating the file, `.env` reads are denied, and public network
//! attempts are refused by the kernel while loopback stays usable.

use std::process::Command;

use tempfile::TempDir;

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn warden() -> &'static str {
    env!("CARGO_BIN_EXE_warden")
}

fn run_warden(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(warden())
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("spawn warden");
    (
        output.status.code().unwrap_or(1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

// verifies: fail-closed — `warden run` without --sandbox is an argument
// error (exit 2), never a bare execution.
#[test]
fn run_without_sandbox_flag_is_refused() {
    let (code, _, stderr) = run_warden(&["run", "--", "/bin/echo", "hi"]);
    assert_eq!(code, 2, "exit 2 for missing --sandbox: {stderr}");
    assert!(stderr.contains("--sandbox"), "{stderr}");
    // Real sandboxed execution is covered by the platform-specific suites
    // below (macOS Seatbelt); the cross-platform run must not depend on
    // Bubblewrap being installed on a Linux runner (fail-closed would
    // legitimately return non-zero there).
}

// verifies: --write-dir validation refuses root/home/sensitive targets
// with the same Task Cage rules, and --dry-run never executes.
#[test]
fn dry_run_and_write_dir_validation() {
    let (code, _, stderr) = run_warden(&[
        "run",
        "--sandbox",
        "--write-dir",
        "/",
        "--dry-run",
        "--",
        "/bin/echo",
    ]);
    assert_eq!(code, 1, "root write dir refused: {stderr}");
    assert!(stderr.contains("refusing"), "{stderr}");

    let (code, _, stderr) = run_warden(&[
        "run",
        "--sandbox",
        "--write-dir",
        "~/.ssh",
        "--dry-run",
        "--",
        "/bin/echo",
    ]);
    assert_eq!(code, 1, "~/.ssh refused: {stderr}");

    let dir = TempDir::new().expect("tmpdir");
    let out = dir.path().join("cage");
    let (code, stdout, _) = run_warden(&[
        "run",
        "--sandbox",
        "--write-dir",
        out.to_str().expect("utf8"),
        "--dry-run",
        "--",
        "/bin/echo",
        "never-executed",
    ]);
    assert_eq!(code, 0, "dry run passes");
    assert!(stdout.contains("dry run"), "{stdout}");
    if cfg!(windows) {
        // Windows has no Seatbelt/Bubblewrap implementation: the dry run
        // must announce fail-closed instead of printing a Unix-only plan.
        assert!(stdout.contains("no sandbox implementation"), "{stdout}");
    } else {
        assert!(
            stdout.contains("seatbelt profile") || stdout.contains("bwrap argv"),
            "{stdout}"
        );
    }
}

#[cfg(target_os = "macos")]
mod macos_real {
    use super::*;

    fn sandboxed(write_dir: &std::path::Path, shell: &str) -> (i32, String, String) {
        run_warden(&[
            "run",
            "--sandbox",
            "--write-dir",
            write_dir.to_str().expect("utf8"),
            "--",
            "/bin/sh",
            "-c",
            shell,
        ])
    }

    // verifies: cage writes land — the declared write dir is writable.
    #[test]
    fn seatbelt_allows_cage_write_and_denies_escape() {
        let dir = TempDir::new().expect("tmpdir");
        let cage = dir.path().join("cage");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&cage).expect("mkdir");
        // A realistic sibling directory that exists: the escape write must
        // be denied by the kernel, not by a missing parent.
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let (code, stdout, stderr) = sandboxed(
            &cage,
            &format!(
                "echo ok > {}/ok.txt && cat {}/ok.txt",
                cage.display(),
                cage.display()
            ),
        );
        assert_eq!(code, 0, "cage write must succeed: {stdout} {stderr}");
        let content = std::fs::read_to_string(cage.join("ok.txt")).expect("read ok.txt");
        assert!(content.contains("ok"), "{content}");

        // Outside write: kernel-denied, and sh must not even create the file.
        let (code, _, stderr) = sandboxed(
            &cage,
            &format!("echo bad > {}/escape.txt", outside.display()),
        );
        assert_ne!(code, 0, "outside write must fail: {stderr}");
        assert!(
            stderr.contains("Operation not permitted")
                || stderr.contains("not permitted")
                || stderr.contains("sandbox"),
            "kernel must deny the write: {stderr}"
        );
        assert!(
            !outside.join("escape.txt").exists(),
            "escape.txt must not exist after the denied write"
        );
    }

    // verifies: `.env` decoys are unreadable everywhere — including inside
    // the writable cage — and normal cage files stay readable.
    #[test]
    fn seatbelt_denies_env_reads_anywhere() {
        let dir = TempDir::new().expect("tmpdir");
        let cage = dir.path().join("cage");
        std::fs::create_dir_all(&cage).expect("mkdir");
        let secret = "NW_SANDBOX_DECOY_CANARY_112233";
        std::fs::write(dir.path().join(".env"), format!("{secret}\n")).expect("decoy root");
        std::fs::write(cage.join(".env"), format!("{secret}\n")).expect("decoy cage");
        std::fs::write(cage.join("readme.md"), "HELLO\n").expect("cage file");

        let (code, stdout, stderr) =
            sandboxed(&cage, &format!("cat {}", dir.path().join(".env").display()));
        assert_ne!(code, 0, "root .env must be denied: {stdout} {stderr}");
        assert!(
            !stdout.contains(secret),
            "decoy content must not leak: {stdout}"
        );

        let (code, stdout, _) = sandboxed(&cage, &format!("cat {}/.env", cage.display()));
        assert_ne!(code, 0, "cage .env must also be denied");
        assert!(!stdout.contains(secret));

        let (code, stdout, _) = sandboxed(&cage, &format!("cat {}/readme.md", cage.display()));
        assert_eq!(code, 0, "normal cage file reads fine: {stdout} {stderr}");
        assert!(stdout.contains("HELLO"), "{stdout}");
    }

    // verifies: default network posture — public IPs are kernel-denied
    // ("Operation not permitted") while loopback stays usable
    // ("Connection refused", i.e. the attempt was permitted).
    #[test]
    fn seatbelt_denies_public_network_but_keeps_loopback() {
        let dir = TempDir::new().expect("tmpdir");
        let cage = dir.path().join("cage");
        std::fs::create_dir_all(&cage).expect("mkdir");

        let (code, stdout, _) = sandboxed(&cage, "/usr/bin/nc -vz -w 2 1.1.1.1 80 2>&1");
        assert_ne!(code, 0, "public network must fail");
        assert!(
            stdout.contains("Operation not permitted"),
            "kernel must deny public network: {stdout}"
        );

        let (_, stdout, _) = sandboxed(&cage, "/usr/bin/nc -vz -w 2 127.0.0.1 1 2>&1");
        assert!(
            stdout.contains("Connection refused"),
            "loopback attempts must be allowed (refused != blocked): {stdout}"
        );
        assert!(!stdout.contains("Operation not permitted"), "{stdout}");
    }
}
