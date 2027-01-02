# NanoWarden Packaging & Maintainer Release Guide (Homebrew Tap + `crates.io`)

> 中文速览见文末。This guide explains how maintainers publish NanoWarden to a
> Homebrew Tap (`brew install m6ack/tap/nanowarden`) and to `crates.io`
> (`cargo install nanowarden-cli`).

---

## 1. Homebrew Tap (`m6ack/homebrew-tap`) — 2-Minute Setup

Every GitHub Release automatically renders `nanowarden.rb` with verified
SHA-256 digests for macOS arm64, Linux arm64, and Linux x86_64 via
`packaging/homebrew/render_formula.py` and attaches it to the Release assets.

### One-time tap repository setup (~2 minutes)

1. Create a public GitHub repository named `m6ack/homebrew-tap` with directory
   `Formula/`.
2. After pushing a release tag (e.g. `v1.6.0`) and waiting for `release.yml`
   to finish, copy the generated formula into the tap:

```console
$ gh repo create m6ack/homebrew-tap --public --clone --description "Homebrew tap for NanoWarden"
$ cd homebrew-tap && mkdir -p Formula
$ curl -fsSL https://github.com/m6ack/nanowarden/releases/download/v1.6.0/nanowarden.rb \
    -o Formula/nanowarden.rb
$ ruby -c Formula/nanowarden.rb
$ git add Formula/nanowarden.rb && git commit -m "nanowarden v1.6.0" && git push
```

3. End users can then install or upgrade in one line:

```console
$ brew install m6ack/tap/nanowarden
$ brew upgrade nanowarden
$ warden redteam
```

### Local verification / manual regeneration

```console
$ scripts/package-release.sh --tag v1.6.0 --out dist
$ python3 packaging/homebrew/render_formula.py \
    --version v1.6.0 --checksums dist/SHA256SUMS.txt \
    --out dist/nanowarden.rb --check-ruby
$ python3 -m unittest packaging/homebrew/test_render_formula.py
```

The formula installs:
- `bin/warden` and `bin/nanowarden-gateway`
- `lib/libnanowarden_ffi.{dylib,so}`
- `share/nanowarden/probes/openclaw/` (so `warden openclaw install` works offline)
- `share/nanowarden/policies/` (default personal-assistant policy & registries)

---

## 2. Publishing to `crates.io` (Topological Order)

Internal workspace crates are published in strict dependency order so each
dependent crate resolves its already-indexed predecessor on `crates.io`.
Wait ~15–30 seconds after each `cargo publish` for the sparse index to update
before running the next command.

> Always dry-run offline first with `cargo package --list` (or
> `cargo publish --dry-run --allow-dirty` for leaf crates).

```console
# 1. Login once (never commit your token)
$ cargo login

# 2. Publish in strict topological dependency order:
$ cargo publish -p nanowarden-schema
$ cargo publish -p nanowarden-audit
$ cargo publish -p nanowarden-scan
$ cargo publish -p nanowarden-core
$ cargo publish -p nanowarden-ffi
$ cargo publish -p nanowarden-gateway
$ cargo publish -p nanowarden-cli
```

Unpublished internal crates:
- `nanowarden-conformance` (`publish = false` — internal conformance test harness)
- `nanowarden-dashboard` (`publish = false` — optional standalone binary distributed via GitHub Releases and `install.sh --with-dashboard`)

Once published, Rust developers can install the CLI directly via `crates.io`:

```console
$ cargo install nanowarden-cli
$ warden --version
```

---

## 中文速览（维护者发布步骤）

1. **Homebrew Tap（2 分钟开通）**：每次推送 `v*` 标签，GitHub Actions 会自动运行 `packaging/homebrew/render_formula.py` 生成带 SHA-256 校验的 `nanowarden.rb` 并挂入 Release 资产。新建公开仓 `m6ack/homebrew-tap` 并把 `nanowarden.rb` 放入 `Formula/` 后，用户即可执行 `brew install m6ack/tap/nanowarden`。
2. **`crates.io` 按拓扑序发布**：依次执行 `cargo publish -p`：`nanowarden-schema` → `nanowarden-audit` → `nanowarden-scan` → `nanowarden-core` → `nanowarden-ffi` → `nanowarden-gateway` → `nanowarden-cli`（每发一包等 15–30 秒让索引同步）；发布后用户即可 `cargo install nanowarden-cli`。
