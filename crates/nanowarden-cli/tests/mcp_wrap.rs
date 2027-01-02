//! Cross-platform integration tests for `warden mcp wrap / unwrap / status`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

fn warden_bin() -> &'static str {
    env!("CARGO_BIN_EXE_warden")
}

fn fake_gateway_bin() -> String {
    if cfg!(windows) {
        String::from(r"C:\tools\nanowarden-gateway.exe")
    } else {
        String::from("/usr/local/bin/nanowarden-gateway")
    }
}

fn run_warden(args: &[&str]) -> Output {
    Command::new(warden_bin())
        .args(args)
        .output()
        .expect("run warden")
}

fn run_warden_ok(args: &[&str]) -> String {
    let out = run_warden(args);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "warden failed ({:?})\nargs: {args:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    stdout
}

fn list_backups(config_path: &Path) -> Vec<PathBuf> {
    let parent = config_path.parent().expect("parent");
    let prefix = format!(
        "{}.bak.",
        config_path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("name")
    );
    let mut found: Vec<PathBuf> = fs::read_dir(parent)
        .expect("read_dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with(&prefix))
                .unwrap_or(false)
        })
        .collect();
    found.sort();
    found
}

fn sample_config() -> Value {
    json!({
        "globalShortcut": "Ctrl+Space",
        "theme": "dark",
        "mcpServers": {
            "filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp/docs"],
                "env": { "NODE_ENV": "production", "LOG_LEVEL": "warn" },
                "disabled": false
            },
            "notes": {
                "command": "notes-mcp",
                "env": { "NOTES_DIR": "/tmp/notes" }
            }
        }
    })
}

#[test]
fn wrap_dry_run_does_not_modify_file_or_create_backup() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let cfg = dir.path().join("mcp.json");
    let original = serde_json::to_string_pretty(&sample_config()).expect("json");
    fs::write(&cfg, &original).expect("write");

    let gw = fake_gateway_bin();
    let policy = dir.path().join("policy.json");
    let registry = dir.path().join("registry.json");
    let audit = dir.path().join("audit.jsonl");

    let stdout = run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
        "--policy",
        policy.to_str().expect("utf8"),
        "--registry",
        registry.to_str().expect("utf8"),
        "--audit-log",
        audit.to_str().expect("utf8"),
        "--dry-run",
    ]);
    assert!(stdout.contains("dry-run"), "{stdout}");
    assert!(stdout.contains("2 wrapped"), "{stdout}");

    assert_eq!(
        fs::read_to_string(&cfg).expect("read"),
        original,
        "dry-run must not modify config"
    );
    assert!(
        list_backups(&cfg).is_empty(),
        "dry-run must not write backup"
    );
}

#[test]
fn wrap_with_sandbox_preserves_env_and_top_level_fields_and_creates_backup() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let cfg = dir.path().join("mcp.json");
    let original_doc = sample_config();
    fs::write(
        &cfg,
        serde_json::to_string_pretty(&original_doc).expect("json"),
    )
    .expect("write");

    let gw = fake_gateway_bin();
    let policy = dir.path().join("policy.json");
    let registry = dir.path().join("registry.json");
    let audit = dir.path().join("audit.jsonl");
    let cage = dir.path().join("cage-out");
    fs::create_dir_all(&cage).expect("mkdir cage");

    let stdout = run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
        "--policy",
        policy.to_str().expect("utf8"),
        "--registry",
        registry.to_str().expect("utf8"),
        "--audit-log",
        audit.to_str().expect("utf8"),
        "--confirm-mode",
        "cli",
        "--sandbox",
        "--write-dir",
        cage.to_str().expect("utf8"),
        "--lang",
        "zh",
    ]);
    assert!(stdout.contains("新接管 2 项"), "{stdout}");

    // Automatic backup exists and equals the pre-wrap content.
    let backups = list_backups(&cfg);
    assert_eq!(backups.len(), 1, "expected one backup file");
    let backup_val: Value =
        serde_json::from_str(&fs::read_to_string(&backups[0]).expect("read backup"))
            .expect("parse backup");
    assert_eq!(backup_val, original_doc);

    // Wrapped config preserves unrelated top-level fields and per-server env/disabled.
    let wrapped: Value =
        serde_json::from_str(&fs::read_to_string(&cfg).expect("read cfg")).expect("parse");
    assert_eq!(wrapped["globalShortcut"], json!("Ctrl+Space"));
    assert_eq!(wrapped["theme"], json!("dark"));

    let fs_srv = &wrapped["mcpServers"]["filesystem"];
    assert_eq!(fs_srv["command"], json!(gw));
    assert_eq!(
        fs_srv["env"],
        original_doc["mcpServers"]["filesystem"]["env"]
    );
    assert_eq!(fs_srv["disabled"], json!(false));
    let args: Vec<&str> = fs_srv["args"]
        .as_array()
        .expect("args array")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert!(args.contains(&"--confirm-mode") && args.contains(&"cli"));
    assert!(args.contains(&"--sandbox"));
    assert!(args.contains(&"--sandbox-write-dir"));
    let sep = args.iter().position(|a| *a == "--").expect("-- separator");
    assert_eq!(
        &args[sep + 1..],
        &[
            "npx",
            "-y",
            "@modelcontextprotocol/server-filesystem",
            "/tmp/docs"
        ]
    );
}

#[test]
fn wrap_is_idempotent_no_double_wrap_and_updates_sandbox_in_place() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let cfg = dir.path().join("mcp.json");
    fs::write(
        &cfg,
        serde_json::to_string_pretty(&sample_config()).expect("json"),
    )
    .expect("write");

    let gw = fake_gateway_bin();
    let policy = dir.path().join("policy.json");
    let registry = dir.path().join("registry.json");
    let audit = dir.path().join("audit.jsonl");
    let cage_a = dir.path().join("cage-a");
    let cage_b = dir.path().join("cage-b");
    fs::create_dir_all(&cage_a).expect("mkdir a");
    fs::create_dir_all(&cage_b).expect("mkdir b");

    // 1st wrap: without sandbox
    run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
        "--policy",
        policy.to_str().expect("utf8"),
        "--registry",
        registry.to_str().expect("utf8"),
        "--audit-log",
        audit.to_str().expect("utf8"),
    ]);
    let after_first: Value =
        serde_json::from_str(&fs::read_to_string(&cfg).expect("read")).expect("parse");

    // 2nd identical wrap: skipped (0 wrapped, 0 updated), no new backup.
    let out2 = run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
        "--policy",
        policy.to_str().expect("utf8"),
        "--registry",
        registry.to_str().expect("utf8"),
        "--audit-log",
        audit.to_str().expect("utf8"),
    ]);
    assert!(out2.contains("0 wrapped, 0 updated, 2 skipped"), "{out2}");
    assert_eq!(list_backups(&cfg).len(), 1, "no extra backup on no-op");
    let after_second: Value =
        serde_json::from_str(&fs::read_to_string(&cfg).expect("read")).expect("parse");
    assert_eq!(after_second, after_first);

    // 3rd wrap with --sandbox --write-dir: updates in place, never double-wraps!
    let out3 = run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
        "--sandbox",
        "--write-dir",
        cage_a.to_str().expect("utf8"),
    ]);
    assert!(out3.contains("0 wrapped, 2 updated, 0 skipped"), "{out3}");
    let after_third: Value =
        serde_json::from_str(&fs::read_to_string(&cfg).expect("read")).expect("parse");
    let fs_args: Vec<&str> = after_third["mcpServers"]["filesystem"]["args"]
        .as_array()
        .expect("args")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert!(fs_args.contains(&"--sandbox"));
    let sep = fs_args.iter().position(|a| *a == "--").expect("--");
    assert_eq!(fs_args[sep + 1], "npx", "must not double-wrap downstream");
    assert!(
        !fs_args[..sep].contains(&"npx"),
        "original command appears only after `--`"
    );

    // 4th wrap updating --write-dir to cage_b replaces the write dir cleanly.
    let out4 = run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
        "--sandbox",
        "--write-dir",
        cage_b.to_str().expect("utf8"),
    ]);
    assert!(out4.contains("0 wrapped, 2 updated, 0 skipped"), "{out4}");
    let after_fourth: Value =
        serde_json::from_str(&fs::read_to_string(&cfg).expect("read")).expect("parse");
    let fs_args4: Vec<&str> = after_fourth["mcpServers"]["filesystem"]["args"]
        .as_array()
        .expect("args")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert!(fs_args4.contains(&cage_b.to_str().expect("utf8")));
    assert!(!fs_args4.contains(&cage_a.to_str().expect("utf8")));

    // Windows `.exe` basename recognition: already-wrapped .exe is skipped too.
    let win_cfg = dir.path().join("win-mcp.json");
    fs::write(
        &win_cfg,
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "win-srv": {
                    "command": "C:\\Users\\alice\\.local\\bin\\nanowarden-gateway.exe",
                    "args": ["--policy", "p.json", "--", "python", "srv.py"]
                }
            }
        }))
        .expect("json"),
    )
    .expect("write");
    // Without explicit overrides, `.exe` basename is recognized as already wrapped and skipped.
    let out_win_skip = run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        win_cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
    ]);
    assert!(
        out_win_skip.contains("0 wrapped, 0 updated, 1 skipped"),
        "must recognize .exe basename as already wrapped: {out_win_skip}"
    );
    // With explicit policy/registry/audit overrides, updates in place without double-wrapping.
    let out_win_update = run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        win_cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
        "--policy",
        policy.to_str().expect("utf8"),
        "--registry",
        registry.to_str().expect("utf8"),
        "--audit-log",
        audit.to_str().expect("utf8"),
    ]);
    assert!(
        out_win_update.contains("0 wrapped, 1 updated, 0 skipped"),
        "explicit overrides update in place without double-wrapping: {out_win_update}"
    );
    let win_after: Value =
        serde_json::from_str(&fs::read_to_string(&win_cfg).expect("read")).expect("parse");
    let win_args: Vec<&str> = win_after["mcpServers"]["win-srv"]["args"]
        .as_array()
        .expect("args")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    let sep = win_args.iter().position(|a| *a == "--").expect("--");
    assert_eq!(&win_args[sep + 1..], &["python", "srv.py"]);
}

#[test]
fn status_text_and_json_report_guarded_bare_and_sandbox() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let cfg = dir.path().join("mcp.json");
    fs::write(
        &cfg,
        serde_json::to_string_pretty(&sample_config()).expect("json"),
    )
    .expect("write");

    let gw = fake_gateway_bin();
    let policy = dir.path().join("policy.json");
    let registry = dir.path().join("registry.json");
    let audit = dir.path().join("audit.jsonl");
    let cage = dir.path().join("cage");

    // Wrap only `filesystem` with sandbox; leave `notes` bare.
    run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--server",
        "filesystem",
        "--gateway-bin",
        &gw,
        "--policy",
        policy.to_str().expect("utf8"),
        "--registry",
        registry.to_str().expect("utf8"),
        "--audit-log",
        audit.to_str().expect("utf8"),
        "--sandbox",
        "--write-dir",
        cage.to_str().expect("utf8"),
    ]);

    let text = run_warden_ok(&["mcp", "status", "--config", cfg.to_str().expect("utf8")]);
    assert!(text.contains("filesystem"), "{text}");
    assert!(text.contains("guarded"), "{text}");
    assert!(text.contains("sandbox: on"), "{text}");
    assert!(text.contains("notes"), "{text}");
    assert!(text.contains("bare"), "{text}");
    assert!(text.contains("sandbox: off"), "{text}");
    assert!(text.contains("2 total, 1 guarded, 1 bare"), "{text}");

    let json_text = run_warden_ok(&[
        "mcp",
        "status",
        "--config",
        cfg.to_str().expect("utf8"),
        "--json",
    ]);
    let report: Value = serde_json::from_str(&json_text).expect("valid status json");
    assert_eq!(report["total"], json!(2));
    assert_eq!(report["guarded"], json!(1));
    assert_eq!(report["bare"], json!(1));
    let servers = report["servers"].as_array().expect("servers array");
    assert_eq!(servers[0]["name"], json!("filesystem"));
    assert_eq!(servers[0]["status"], json!("guarded"));
    assert_eq!(servers[0]["sandbox"], json!(true));
    assert_eq!(servers[0]["command"], json!("npx"));
    assert_eq!(
        servers[0]["command_summary"],
        json!("npx -y @modelcontextprotocol/server-filesystem /tmp/docs")
    );
    assert_eq!(servers[1]["name"], json!("notes"));
    assert_eq!(servers[1]["status"], json!("bare"));
    assert_eq!(servers[1]["sandbox"], json!(false));
    assert_eq!(servers[1]["command"], json!("notes-mcp"));
}

#[test]
fn unwrap_restores_original_json_losslessly_and_skips_bare_servers() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let cfg = dir.path().join("mcp.json");
    let original = sample_config();
    fs::write(&cfg, serde_json::to_string_pretty(&original).expect("json")).expect("write");

    let gw = fake_gateway_bin();
    let policy = dir.path().join("policy.json");
    let registry = dir.path().join("registry.json");
    let audit = dir.path().join("audit.jsonl");
    let cage = dir.path().join("cage");

    // Wrap all servers with sandbox.
    run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--gateway-bin",
        &gw,
        "--policy",
        policy.to_str().expect("utf8"),
        "--registry",
        registry.to_str().expect("utf8"),
        "--audit-log",
        audit.to_str().expect("utf8"),
        "--sandbox",
        "--write-dir",
        cage.to_str().expect("utf8"),
    ]);

    // Unwrap dry-run leaves file wrapped.
    let before_unwrap = fs::read_to_string(&cfg).expect("read wrapped");
    let dry = run_warden_ok(&[
        "mcp",
        "unwrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--dry-run",
    ]);
    assert!(dry.contains("dry-run"), "{dry}");
    assert_eq!(fs::read_to_string(&cfg).expect("read"), before_unwrap);

    // Real unwrap restores original JSON identically (including env & omitted empty args).
    let out = run_warden_ok(&[
        "mcp",
        "unwrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--lang",
        "zh",
    ]);
    assert!(out.contains("无损还原 2 项"), "{out}");
    let restored: Value =
        serde_json::from_str(&fs::read_to_string(&cfg).expect("read restored")).expect("parse");
    assert_eq!(
        restored, original,
        "unwrap must restore original JSON losslessly"
    );

    // Second unwrap skips everything cleanly without creating another backup.
    let backups_before = list_backups(&cfg).len();
    let out2 = run_warden_ok(&["mcp", "unwrap", "--config", cfg.to_str().expect("utf8")]);
    assert!(out2.contains("0 restored, 2 skipped"), "{out2}");
    assert_eq!(list_backups(&cfg).len(), backups_before);
}

#[test]
fn single_server_target_wrap_and_unwrap_leaves_siblings_untouched() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let cfg = dir.path().join("mcp.json");
    let original = sample_config();
    fs::write(&cfg, serde_json::to_string_pretty(&original).expect("json")).expect("write");

    let gw = fake_gateway_bin();
    let policy = dir.path().join("policy.json");
    let registry = dir.path().join("registry.json");
    let audit = dir.path().join("audit.jsonl");

    // Wrap only `notes`.
    run_warden_ok(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--server",
        "notes",
        "--gateway-bin",
        &gw,
        "--policy",
        policy.to_str().expect("utf8"),
        "--registry",
        registry.to_str().expect("utf8"),
        "--audit-log",
        audit.to_str().expect("utf8"),
    ]);
    let mid: Value = serde_json::from_str(&fs::read_to_string(&cfg).expect("read")).expect("parse");
    assert_eq!(
        mid["mcpServers"]["filesystem"],
        original["mcpServers"]["filesystem"]
    );
    assert_eq!(mid["mcpServers"]["notes"]["command"], json!(gw));

    // Unwrap only `notes`; `filesystem` stays untouched.
    run_warden_ok(&[
        "mcp",
        "unwrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--server",
        "notes",
    ]);
    let after: Value =
        serde_json::from_str(&fs::read_to_string(&cfg).expect("read")).expect("parse");
    assert_eq!(after, original);

    // Unknown server target fails cleanly.
    let bad = run_warden(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--server",
        "does-not-exist",
    ]);
    assert!(!bad.status.success());
}

#[test]
fn wrap_refuses_write_dir_without_sandbox_and_dangerous_write_dirs() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let cfg = dir.path().join("mcp.json");
    fs::write(
        &cfg,
        serde_json::to_string_pretty(&sample_config()).expect("json"),
    )
    .expect("write");

    let no_sb = run_warden(&[
        "mcp",
        "wrap",
        "--config",
        cfg.to_str().expect("utf8"),
        "--write-dir",
        "/tmp/cage",
    ]);
    assert_eq!(no_sb.status.code(), Some(2));

    for bad in ["/", "~", "~/.ssh", ".env"] {
        let refused = run_warden(&[
            "mcp",
            "wrap",
            "--config",
            cfg.to_str().expect("utf8"),
            "--sandbox",
            "--write-dir",
            bad,
        ]);
        assert_eq!(
            refused.status.code(),
            Some(1),
            "must refuse dangerous write-dir `{bad}`"
        );
    }
}
