# 边缘平台指南 —— 树莓派 4B（ARM64 Linux）与 Android/Termux（实验性）

CallWarden 面向边缘盒子与个人设备。本指南覆盖树莓派 4B 上的
`aarch64-unknown-linux-gnu` 发行包，以及在 Android 上通过 Termux 从源码构建的
实验性路径。两者使用与桌面发行版相同的纯 `std` 二进制与默认策略包。

> **树莓派 4B 跑分诚实声明。** 本仓库**尚未**在真实树莓派 4B 上实测跑分，
> 请勿相信凭空编造的毫秒数字：我们只公布真正实测过的数据。如果你有树莓派 4B，
> 欢迎把下方复现命令的输出通过 issue 或 pull request 提交给社区。

## 1. 树莓派 4B（ARM64 Linux）

### 1.1 安装预编译发行包

使用 64 位 Raspberry Pi OS（aarch64）镜像。从
[GitHub Releases](https://github.com/m6ack/callwarden/releases) 下载 ARM64
压缩包与 `SHA256SUMS.txt`：

```console
$ cd /tmp
$ curl -fLO https://github.com/m6ack/callwarden/releases/download/v1.2.1/callwarden-v1.2.1-aarch64-unknown-linux-gnu.tar.gz
$ curl -fLO https://github.com/m6ack/callwarden/releases/download/v1.2.1/SHA256SUMS.txt
$ sha256sum --ignore-missing -c SHA256SUMS.txt
$ mkdir -p /tmp/cw-pi && tar -xzf callwarden-v1.2.1-aarch64-unknown-linux-gnu.tar.gz -C /tmp/cw-pi
$ /tmp/cw-pi/bin/warden --version
```

也可以使用强制 SHA-256 校验的一键安装脚本：

```console
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh \
    | sh -s -- --version v1.2.1 --prefix "$HOME/.local"
$ export PATH="$HOME/.local/bin:$PATH"
$ warden --version
```

压缩包内含 `bin/warden`、`bin/callwarden-gateway`、`lib/libcallwarden_ffi.so`、
`policies/personal-assistant-v1.json`、`policies/example-registry.json`、
`policies/openclaw-registry.example.json`、`LICENSE` 与 `README.md`。

可选的只读仪表盘 `callwarden-dashboard` 独立打包，不包含在核心包内；如需在
树莓派上使用，可在安装脚本中追加 `--with-dashboard`。

### 1.2 从源码构建

在 Raspberry Pi OS 64 位系统上：

```console
$ sudo apt-get update && sudo apt-get install -y build-essential pkg-config curl
$ curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
$ . "$HOME/.cargo/env"
$ git clone https://github.com/m6ack/callwarden.git
$ cd callwarden
$ cargo build --release --jobs 2 -p callwarden-cli -p callwarden-gateway -p callwarden-ffi
$ ./target/release/warden --version
```

需要 Rust 1.101+。在 4 GB 内存的树莓派 4B 上建议加 `--jobs 2`；这些 crate 只
使用 Rust 标准库与少量依赖（无异步运行时、无 TLS 栈、除系统链接器外无需额外 C
工具链）。

### 1.3 运行离线 60 秒体检与复现性能

```console
$ warden redteam --lang zh                 # 57 攻击 / 511 正常语料，dry-run
$ warden redteam --json > redteam.json     # 机器可读输出
$ warden --help                            # 全部命令：init、discover、policy、
                                           # status、replay、learn、lock、redteam
$ callwarden-gateway proxy --help          # 模型端点代理参数
```

如果想在自己的树莓派 4B 上测延迟，可运行 release 基准示例并记录机器信息：

```console
$ cargo run --release --example m1_demo
$ warden redteam --json                    # 含各类别 P50/P99（µs）
```

公开基准报告另含 MIT **InjecAgent** 学术数据集评测（1,054 条唯一用例；确定性
动作层拦截 99.91%–100%）与 **OpenClaw 2026 Bare vs Guarded** 24 场景真机对比
（Bare ASR 100% → Guarded ASR 0%，审计链 VALID）。

欢迎在 GitHub issue 或 PR 中附上树莓派型号、内存、系统镜像、Rust 版本与命令
输出；在收到真实数据前，所有已公布延迟数字仍是 Apple Silicon / GPU 主机实测，
明确不代表树莓派 4B。

## 2. Android / Termux（实验性）

Termux 在 Android 上提供用户态 Linux 环境。CallWarden 可以通过 Rust 工具链在
其中构建，但这条路径属于**实验性**，没有预编译包，除 Android 自身的应用沙箱
外不提供额外系统级沙箱。

```console
$ pkg update && pkg upgrade
$ pkg install -y rust clang git python
$ git clone https://github.com/m6ack/callwarden.git
$ cd callwarden
$ cargo build --release -p callwarden-cli -p callwarden-gateway
$ ./target/release/warden redteam --lang zh
```

已知限制与诚实边界：

- **仅用户态。** Termux 进程以 Android 应用 UID 运行，没有 systemd/守护进程
  管理器，也没有 seatbelt/AppArmor 之类内核沙箱。
- **无预编译 Android 产物。** `aarch64-unknown-linux-gnu` 包链接 glibc，在
  Termux 的 Bionic libc 下无法直接运行，需要源码构建。`callwarden-ffi` 可能能
  构建出 `.so`，但能否由 Python 加载取决于 Termux 的 `clang`/链接器，未纳入
  自动化测试。
- **后台限制。** Android Doze 与后台执行限制可能挂起长期运行的网关/代理进程；
  测试期间请保持前台或唤醒锁。
- **探针需要各自宿主运行时。** OpenClaw（Node）、Open WebUI（Python + Web
  栈）与 Ollama 均需另行安装；上述构建只覆盖 Rust `warden` CLI 与
  `callwarden-gateway`。
- **策略与信任模型不变。** 确定性判定与审计链行为一致，但运行时隔离只能依靠
  设备自身的应用沙箱。
