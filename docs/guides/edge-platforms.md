# Edge Platforms — Raspberry Pi 4B (ARM64 Linux) & Android/Termux (Experimental)

CallWarden targets edge boxes and personal devices. This guide covers the
`aarch64-unknown-linux-gnu` release archive on Raspberry Pi 4B and an
experimental Termux build for Android. Both use the same pure-`std` binaries
and bundled policy as desktop releases.

> **Honesty note on Raspberry Pi 4B benchmarks.** This repository has **not**
> been benchmarked on a physical Raspberry Pi 4B yet. Do not trust invented
> millisecond numbers: we publish only what has actually been measured. If you
> have a Pi 4B, please open an issue or pull request with your output from the
> reproduction commands below; community measurements are welcome.

## 1. Raspberry Pi 4B (ARM64 Linux)

### 1.1 Install a prebuilt release

Use a 64-bit Raspberry Pi OS (aarch64) image. Download the ARM64 archive and
`SHA256SUMS.txt` from [GitHub Releases](https://github.com/m6ack/callwarden/releases):

```console
$ cd /tmp
$ curl -fLO https://github.com/m6ack/callwarden/releases/download/v1.2.1/callwarden-v1.2.1-aarch64-unknown-linux-gnu.tar.gz
$ curl -fLO https://github.com/m6ack/callwarden/releases/download/v1.2.1/SHA256SUMS.txt
$ sha256sum --ignore-missing -c SHA256SUMS.txt
$ mkdir -p /tmp/cw-pi && tar -xzf callwarden-v1.2.1-aarch64-unknown-linux-gnu.tar.gz -C /tmp/cw-pi
$ /tmp/cw-pi/bin/warden --version
```

Or use the one-line installer with explicit SHA-256 verification:

```console
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh \
    | sh -s -- --version v1.2.1 --prefix "$HOME/.local"
$ export PATH="$HOME/.local/bin:$PATH"
$ warden --version
```

The archive contains `bin/warden`, `bin/callwarden-gateway`,
`lib/libcallwarden_ffi.so`, `policies/personal-assistant-v1.json`,
`policies/example-registry.json`, `policies/openclaw-registry.example.json`,
`LICENSE` and `README.md`.

The optional read-only dashboard (`callwarden-dashboard`) is shipped as a
separate archive and is not part of the core package; add `--with-dashboard`
to the one-line installer if you want it on the Pi.

### 1.2 Build from source

On Raspberry Pi OS 64-bit:

```console
$ sudo apt-get update && sudo apt-get install -y build-essential pkg-config curl
$ curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
$ . "$HOME/.cargo/env"
$ git clone https://github.com/m6ack/callwarden.git
$ cd callwarden
$ cargo build --release --jobs 2 -p callwarden-cli -p callwarden-gateway -p callwarden-ffi
$ ./target/release/warden --version
```

Rust 1.101+ is required. Building with `--jobs 2` is friendlier on a 4 GB Pi 4B;
the crates use only the Rust standard library and a small vendored-dependency
tree (no async runtime, no TLS stack, no C toolchain beyond the system linker).

### 1.3 Run the offline 60-second check and reproduce performance

```console
$ warden redteam --lang zh                 # 57 attacks, 511 benign cases, dry-run
$ warden redteam --json > redteam.json     # machine-readable output
$ warden --help                            # all commands: init, discover, policy,
                                           # status, replay, learn, lock, redteam
$ callwarden-gateway proxy --help          # model-endpoint proxy flags
```

If you want to measure latency on your own Pi 4B, run the release benchmark
example and record the machine details alongside it:

```console
$ cargo run --release --example m1_demo
$ warden redteam --json                    # includes P50/P99 per category in µs
```

The public benchmark report additionally covers the MIT **InjecAgent** corpus
(1,054 unique cases; deterministic action gate blocks 99.91%–100%) and the
live **OpenClaw 2026 Bare vs Guarded** 24-task comparison (Bare ASR 100% →
Guarded ASR 0%, audit chain VALID).

Report the Pi model, RAM, OS image, Rust version and the command output in a
GitHub issue or PR if you would like your numbers added to a future benchmark
report. Until then, all published latency numbers remain Apple Silicon / GPU
host measurements and are explicitly not Pi 4B claims.

## 2. Android / Termux (Experimental)

Termux gives you a user-space Linux environment on Android. CallWarden builds
there with the Rust toolchain, but this path is **experimental**, has no
prebuilt package, and provides no OS-level sandbox beyond what Android itself
enforces.

```console
$ pkg update && pkg upgrade
$ pkg install -y rust clang git python
$ git clone https://github.com/m6ack/callwarden.git
$ cd callwarden
$ cargo build --release -p callwarden-cli -p callwarden-gateway
$ ./target/release/warden redteam --lang zh
```

Known limitations / honest boundaries:

- **User-space only.** Termux processes run with the Android app's UID; there
  is no systemd/daemon manager and no kernel sandbox such as seatbelt/AppArmor.
- **No prebuilt Android artifact.** The `aarch64-unknown-linux-gnu` archive
  links against glibc and does not run under Termux's Bionic libc; build from
  source. `callwarden-ffi` may build as a `.so`, but loading it from Python
  depends on Termux's `clang`/linker and is not covered by the test suite.
- **Background limits.** Android Doze and background-execution limits can
  suspend long-running gateway/proxy processes; keep the screen or a wake lock
  active while testing.
- **Probes need their host runtimes.** OpenClaw (Node), Open WebUI (Python +
  web stack) and Ollama are separate installs; only the Rust `warden` CLI and
  `callwarden-gateway` are built above.
- **Policy and trust model unchanged.** Deterministic verdicts and the audit
  chain work the same way, but the device's own app sandbox is the only
  runtime isolation layer.
