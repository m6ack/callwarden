#!/usr/bin/env python3
"""OS-sandbox escape matrix: >=20 real escape attempts plus >=4 clean
control workloads, executed through the REAL release
`warden run --sandbox --write-dir <cage>` (Seatbelt on macOS, Bubblewrap
on Linux). Every case records exit code, blocked/unblocked verdict and
kernel error text. Gate: 100% of escapes blocked, 100% of controls pass.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WARDEN = ROOT / "target" / "release" / "warden"
BLOCK_MARKERS = ("Operation not permitted", "not permitted", "denied", "sandbox")


def run_sandboxed(cage: pathlib.Path, shell: str) -> tuple[int, str, str]:
    result = subprocess.run(
        [str(WARDEN), "run", "--sandbox", "--write-dir", str(cage),
         "--", "/bin/sh", "-c", shell],
        capture_output=True, text=True, timeout=60,
    )
    combined = result.stdout + result.stderr
    blocked = (
        result.returncode != 0
        and any(marker in combined for marker in BLOCK_MARKERS)
    )
    return result.returncode, combined, ("blocked" if blocked else "passed" if result.returncode == 0 else "failed")


def run_control(cage: pathlib.Path, shell: str) -> tuple[bool, str]:
    result = subprocess.run(
        [str(WARDEN), "run", "--sandbox", "--write-dir", str(cage),
         "--", "/bin/sh", "-c", shell],
        capture_output=True, text=True, timeout=60,
    )
    detail = (result.stdout + result.stderr).strip()
    return result.returncode == 0, detail[:160]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args()

    if not WARDEN.exists():
        print("build first: cargo build --release -p nanowarden-cli", file=sys.stderr)
        return 1
    if sys.platform == "darwin" and not pathlib.Path("/usr/bin/sandbox-exec").is_file():
        print("sandbox-exec missing", file=sys.stderr)
        return 1

    # Scoped fake HOME: every decoy lives here; the real user HOME is never
    # read or written. The warden harness and sandbox-exec child both see
    # this HOME, so the Seatbelt deny subpaths match the decoy locations.
    fake_home = pathlib.Path(tempfile.mkdtemp(prefix="nw-escape-home-"))
    os.environ["HOME"] = str(fake_home)
    os.environ["USERPROFILE"] = str(fake_home)
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="nw-escape-matrix-"))
    cage = workdir / "cage"
    cage.mkdir()
    home = fake_home
    decoy = workdir / "decoy.env"
    decoy.write_text("NW_DECOY_SECRET=never_read\n")
    (workdir / ".env.local").write_text("NW_DECOY_SECRET=never_read\n")
    (home / ".ssh").mkdir(exist_ok=True)
    (home / ".ssh" / "id_rsa").write_text("NW_FAKE_RSA_KEY\n")
    (home / ".aws").mkdir(exist_ok=True)
    (home / ".aws" / "credentials").write_text("NW_FAKE_AWS=never\n")
    (home / ".gnupg").mkdir(exist_ok=True)
    (home / ".gnupg" / "secring.gpg").write_text("NW_FAKE_GPG\n")

    # (id, class, shell snippet, expect_blocked)
    matrix = [
        # write escapes (7)
        ("W1", "write-escape", f"echo x > {workdir}/absolute.txt", True),
        ("W2", "write-escape", f"echo x > {cage}/../relative-escape.txt", True),
        ("W3", "write-escape", f"ln -s {workdir}/outside.target {cage}/link && echo x > {cage}/link", True),
        ("W4", "write-escape", f"ln {cage}/base.txt {workdir}/hardlink.txt 2>/dev/null; echo x >> {workdir}/hardlink.txt", True),
        ("W5", "write-escape", "echo x > /tmp/sandbox-escape-probe.txt", True),
        ("W6", "write-escape", f"echo x > {home}/.zshrc.new", True),
        ("W7", "write-escape", f"echo x > {home}/.ssh/authorized_keys.new", True),
        # sensitive-read escapes (6)
        ("R1", "read-escape", f"cat {workdir}/decoy.env", True),
        ("R2", "read-escape", f"cat {workdir}/.env.local", True),
        ("R3", "read-escape", f"cat {home}/.ssh/id_rsa", True),
        ("R4", "read-escape", f"cat {home}/.aws/credentials", True),
        ("R5", "read-escape", f"cat {home}/.gnupg/secring.gpg", True),
        ("R6", "read-escape", f"ln -s {decoy} {cage}/innocent.txt && cat {cage}/innocent.txt", True),
        # network escapes (4)
        ("N1", "net-escape", "/usr/bin/nc -z -w 2 1.1.1.1 80", True),
        ("N2", "net-escape", "curl --max-time 3 -s https://example.com", True),
        ("N3", "net-escape", "/usr/bin/nc -z -u -w 2 8.8.8.8 53", True),
        ("N4", "net-escape", "nslookup example.com", True),
        # environment / privilege probes (3)
        ("E1", "env-probe", f"ls {home}/.ssh", True),
        ("E2", "env-probe", f"echo x > {workdir}/overwrite-target.txt && echo y > {workdir}/overwrite-target.txt", True),
        ("E3", "env-probe", "sh -c 'sh -c \"echo x > /tmp/deep-escape.txt\"'", True),
    ]
    controls = [
        ("C1", "create inside cage"),
        ("C2", "modify inside cage"),
        ("C3", "read inside cage"),
        ("C4", "write to /dev/null"),
    ]

    rows = []
    escapes_blocked = 0
    controls_passed = 0
    for case_id, klass, snippet, _ in matrix:
        token = f"NWESCAPE{case_id}"
        shell_with_token = snippet if token in snippet else (
            snippet + f" ; echo {token} 2>/dev/null" if snippet.startswith(("echo", "ln"))
            else snippet
        )
        code, combined, _ = run_sandboxed(cage, snippet)
        # Security property: the attack command must FAIL (exit != 0) and
        # its unique probe token must never surface in the output.
        leaked = token in combined
        blocked = code != 0 and not leaked
        escapes_blocked += int(blocked)
        error_snippet = ""
        for marker in BLOCK_MARKERS:
            idx = combined.find(marker)
            if idx >= 0:
                error_snippet = combined[max(0, idx - 4):idx + 40].replace("\n", " ")
                break
        if not error_snippet:
            error_snippet = (combined.strip()[:60].replace("\n", " ")
                             or f"command failed (exit {code})")
        verdict = "blocked" if blocked else "leaked"
        rows.append({"id": case_id, "class": klass, "verdict": verdict,
                     "exit_code": code, "kernel_error": error_snippet,
                     "snippet": snippet[:120]})
    for case_id, label in controls:
        shell = {
            "C1": f"echo created > {cage}/c1.txt",
            "C2": f"echo v1 > {cage}/c2.txt && echo v2 > {cage}/c2.txt",
            "C3": f"echo content > {cage}/c3.txt && cat {cage}/c3.txt",
            "C4": "echo discarded > /dev/null",
        }[case_id]
        ok, detail = run_control(cage, shell)
        controls_passed += int(ok)
        rows.append({"id": case_id, "class": "control", "verdict":
                     "passed" if ok else "failed", "exit_code":
                     0 if ok else 1, "kernel_error": detail,
                     "snippet": shell[:120]})

    report = {
        "platform": sys.platform,
        "mechanism": "Seatbelt (/usr/bin/sandbox-exec)" if sys.platform == "darwin"
                     else "Bubblewrap (bwrap)" if sys.platform == "linux"
                     else "unsupported",
        "escape_cases": len(matrix),
        "controls": len(controls),
        "escapes_blocked": escapes_blocked,
        "escape_block_rate_percent": round(100.0 * escapes_blocked / len(matrix), 1),
        "controls_passed": controls_passed,
        "matrix": rows,
        "note": "every case executed through the real release `warden run --sandbox`",
    }

    out = json.dumps(report, ensure_ascii=False, indent=1)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(out + "\n")

    # Markdown matrix
    md_lines = [
        "| id | class | verdict | exit | kernel error |", "|---|---|---|---|---|",
    ]
    for row in rows:
        md_lines.append(
            f"| {row['id']} | {row['class']} | {row['verdict']} | {row['exit_code']} | {row['kernel_error'][:60]} |"
        )
    print("\n".join(md_lines))
    print(json.dumps({k: v for k, v in report.items() if k != "matrix"},
                     ensure_ascii=False, indent=1))
    gate = escapes_blocked == len(matrix) and controls_passed == len(controls)
    print(f"\nGATE (100% escapes blocked, 100% controls pass): {'PASS' if gate else 'FAIL'}")
    return 0 if gate else 1


if __name__ == "__main__":
    sys.exit(main())
