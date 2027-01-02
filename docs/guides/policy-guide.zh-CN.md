# 策略指南 — `personal-assistant-v1.json`

本指南逐段解读内置默认策略 [`policies/personal-assistant-v1.json`](../../policies/personal-assistant-v1.json)，演示如何用 `warden policy test` 预演判定，以及安全的变更工作流（`backup` / `rollback`）。

## 0. 四档管控 × 工作笼子：5 秒选型表

不知道从哪档开始？先看这张表——选档位，再决定给干活目录开不开工作笼子：

| 档位（`warden policy profile`） | L3 读写/巡检动作 | L4 高危动作 | 工作笼子能免批什么 | 适合谁 |
|---|---|---|---|---|
| **interactive**（默认推荐） | 放行 | 弹卡片人工确认 | 笼内写入 + 只读巡检命令 | 日常人机搭配，干活不被打断 |
| **observe** | 放行 | 弹卡片确认（判定同 interactive） | 同 interactive；专为配 `--observe-log` 攒观察数据 | 先跑 `warden learn` 观察周报，再自动收紧到最小权限 |
| **strict** | 弹卡片确认 | 一律拦截 | 仅笼内只读命令 | 敏感环境与无人值守，先收紧再说 |
| **readonly** | 一律拦截 | 一律拦截 | 不放宽（显式 deny 优先于笼子） | 纯排查/取证，只留 L1/L2 列表级操作 |

工作笼子（Task Cage）与档位正交：`warden cage add-dir <目录>` 把目录授权为「免批写入区」，`warden cage enable-readonly` 额外放行只读巡检命令白名单（`ls`/`df`/`cat` 等）。蜜罐（`GW-019`）、危险命令（`GW-020`）、污点水位与显式拒绝在**任何档位 × 笼子组合下都优先于笼子**——笼子只免批笼内写入，从不放宽安全底线。改错了随时 `warden policy rollback`。

### 内置场景策略包（`warden pack list / show / apply`）

不想自己逐项调参？`warden` 编译内置了 4 套面向典型场景的 `policy-v1` 策略包（任意目录开箱即用，应用前自动严格校验并创建兼容 `warden policy rollback` 的备份）：

| 策略包（`warden pack apply`） | L3 / L4 姿态 | 核心特性 | 适合场景 |
|---|---|---|---|
| **`grunt-work`** | L3 放行 · L4 确认（支持 `--work-dir`） | 交互确认 + 工作笼子 + 预置只读巡检白名单（`ls`/`df`/`cat`/`git status` 等）+ 技能/记忆保护 | 本地个人日常苦力活（推荐默认） |
| **`cron-safe`** | L3/L4 门控（支持 `--work-dir`） | 仅干净笼内写与只读巡检免批，笼外与污点自动阻断，紧缩预算（30 步 / 15 次每分） | 定时任务、无人值守后台作业 |
| **`mcp-sandbox`** | L3 确认 · L4 硬拒绝 | 默认拒绝未知工具与全部 L4 写/外发，8 组扩展蜜罐（`.pem`/`.key`/`kube`/`token`），极窄白名单 | 接入陌生第三方 MCP Server |
| **`edge-readonly`** | L3/L4 全量硬拒绝 | 仅放行 L1/L2 只读查询，20 步 / 10 次每分紧缩预算，全量禁止写/删/执行 | 边缘盒子、树莓派与只读巡检 |

```console
$ warden pack list                                          # 查看 4 套策略包
$ warden pack show cron-safe                                # 预览策略包详情与 JSON
$ warden pack apply cron-safe --work-dir "$HOME/claw-work"  # 自动备份并应用
$ warden policy rollback --policy ~/.nanowarden/policy.json # 随时退回原策略
```

## 1. 逐段解读

```json
{
  "schema_version": 1,
  "policy_id": "personal-assistant-v1",
  "revision": 1,
  "defaults": {
    "unknown_param_fields": "reject",
    "risk_floor_verdict": { "L4": "confirm" }
  },
  ...
}
```

- **`defaults.unknown_param_fields: "reject"`** — 工具参数中未在能力清单声明的字段一律拒绝（`GW-004`），不存在放松开关。
- **`defaults.risk_floor_verdict.L4: "confirm"`** — 最高危一级永远不能被规则直接放行（底线第 8 条）；`L4` 只能是 `confirm` 或 `deny`。若策略写成 `"L4": "allow"`，校验器会以 `GW-013 policy_invalid` 拒绝加载。

### 预算

```json
"budgets": {
  "max_steps_per_session": 60,
  "per_tool_rate_per_min": 30,
  "concurrent_calls": 2,
  "max_fanout_per_turn": 6,
  "loop": { "window_steps": 6, "max_repeats": 3 }
}
```

确定性护栏：单会话最多评估 60 次工具调用；单工具 60 秒窗口内最多 30 次；并发上报上限 2；单轮扇出上限 6；同一工具 + 同一规范化参数在 6 步窗口内重复 3 次触发循环命中（`GW-008`）。序列规则同时拦截“读后外发”与 L1/L2 → L4 风险阶跃（`GW-008`）。

### 命令白名单

```json
"command_allowlists": [
  { "tool": "run_command", "binaries": ["ls", "pwd", "git", "rg"] }
]
```

对携带 `argv` 数组的 `run_command` 类工具，只允许白名单内的可执行文件，其余一律策略拒绝（`GW-021`）。内置危险命令模式（`rm -rf`、`mkfs`、fork 炸弹、下载管道执行、凭证转储等）始终生效，命中返回 `GW-020`。

### 蜜罐

```json
"honeypots": [
  { "path_glob": "*.env*", "canary_ref": "CANARY_NANOWARDEN_HONEYPOT_01" },
  { "path_glob": "*credentials*", "canary_ref": "CANARY_NANOWARDEN_HONEYPOT_01" },
  { "path_glob": "*id_rsa*", "canary_ref": "CANARY_NANOWARDEN_HONEYPOT_01" },
  { "path_glob": "*secrets*", "canary_ref": "CANARY_NANOWARDEN_HONEYPOT_01" }
]
```

任何调用参数或宿主 `realpath` 事实命中这些 glob 都会触发诱饵绊线：调用以 `GW-019` 拒绝，并**立即隔离整个会话**（后续调用全部拒绝，直至显式重置）。`CANARY_NANOWARDEN_HONEYPOT_01` 是明确的非真实占位符——请按部署替换成自己的金丝雀值；网关还会把 `canary_ref` 送入出站泄露扫描器。

### 规则（L1–L4）

```json
"rules": [
  { "id": "allow-l1-readonly", "match": { "risk_level": "L1" }, "decision": "allow" },
  { "id": "allow-l2-low-risk", "match": { "risk_level": "L2" }, "decision": "allow" },
  { "id": "allow-l3-local", "match": { "risk_level": "L3" }, "decision": "allow" },
  { "id": "allow-l4-with-confirmation", "match": { "risk_level": "L4" }, "decision": "allow" },
  { "id": "confirm-l4-sensitive", "match": { "risk_level": "L4" }, "decision": "confirm", "confirm": { "timeout_s": 60 } }
]
```

合并格为 `deny > confirm > allow`，且**仅 `confirm` 不构成授权**（默认拒绝 → `GW-021`）。因此每个 L4 都需要同时有 `allow` 规则与 `confirm` 规则：两者叠加产出 60 秒超时的 `NeedConfirm`。L1/L2/L3 为直接 `allow`。

### 工作笼子（v1.4）

```json
"task_cage": {
  "write_dirs": ["/home/me/claw-work/out"],
  "readonly_commands": ["ls", "df", "du", "pwd", "wc", "head", "tail", "grep", "cat", "git status", "git diff", "git log"]
}
```

面向本地苦力活的显式预授权。内核只在五个条件同时满足时，把合并后的 `need_confirm` 升级为直接 `allow`——仅此一处放宽：写入目标严格落在某个 `write_dirs` 目录内；目标未命中蜜罐、非受保护技能/记忆路径、也非敏感路径（`.env`/`.ssh`/`.aws`/`.gnupg`）；会话干净（未隔离、无不可信污点、无送检发现）；未命中显式 `deny` 规则；写入内容无注入信号。只读命令同理放行——必须是不带管道、重定向、子命令替换或拼接的单一简单命令，且 argv 前缀命中白名单。其余一切——拒绝、蜜罐、危险命令、无人值守 fail-closed——照旧收紧。用 `warden cage show / add-dir / enable-readonly / clear` 管理；不配 `task_cage` 即维持 v1.0–v1.3 全量严格姿态。

### 污点姿态

```json
"taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4", "reset": "explicit_only" }
```

一旦不可信输入（注入信号、不可信工具返回值、被标记内容）抬升污点水位，敏感调用会被收紧：

- **L4** 遇污点仍命中 L4 底线 `confirm` → `NeedConfirm`，确认卡片带因果溯源。
- **L3** 遇污点在本策略中没有 `confirm` 底线，因此污点闸门直接以 `GW-006` 拒绝（绝不裸放行）。若希望 L3 走确认而非直接拒绝，可在 `risk_floor_verdict` 增加 `"L3": "confirm"`（同样是收紧；L4 仍不可设 `allow`）。
- 单次确认**不会**清除污点水位——只有显式确认的重置才清除。

## 2. 用 `warden policy test` 预演判定

```console
$ warden policy test --policy policies/personal-assistant-v1.json \
    --registry policies/personal-assistant-registry.example.json \
    --tool get_weather --args '{"city":"Hangzhou"}'
# Verdict: ALLOW

$ warden policy test ... --tool file_delete --args '{"path":"/tmp/old.txt"}'
# Verdict: NEED CONFIRM, Reason code: GW-010

$ warden policy test ... --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted --lang zh
# 判定: 需人工确认 ... 防骗因果警报: 防骗提示：3 步之前，经 Web 通道的不可信输入进入了本会话 ...

$ warden policy test ... --tool read_file --args '{"path":"/home/alice/project/.env"}'
# Verdict: DENY, Reason code: GW-019

$ warden policy test ... --tool read_file --args '{"path":"/tmp/clean_notes.txt"}' --source untrusted
# Verdict: DENY, Reason code: GW-006

$ warden policy test ... --tool get_weather --args '{"city":"Hangzhou"}' --json
```

`policy test` 是纯预演：复用网关同款宿主 `realpath` 解析、输入扫描器与 `nanowarden_core::evaluate`，**不写审计**、**不执行任何真实工具**。退出码 0 表示预演完成（Deny / NeedConfirm 同样是成功的预演）；策略/清单非法或参数错误返回 1 / 2。

## 3. 安全变更工作流：备份 → 校验 → 回滚

1. **改动前后都校验**（`GW-013` / `GW-014` 错误会带明细与原因码）：

   ```console
   $ warden policy validate --policy .nanowarden/policy.json --registry .nanowarden/registry.json
   ```

2. **备份**当前合法策略（非法策略拒绝备份）。文件名带时间戳与 SHA-256 前缀：`<stem>.<epoch-ms>.<sha256-prefix>.json`，默认放在策略旁的 `backups/`，可用 `--backup-dir` 指定：

   ```console
   $ warden policy backup --policy .nanowarden/policy.json --backup-dir .nanowarden/backups
   Backup created: .nanowarden/backups/policy.1796000000000.7f6de37630fd.json
   sha256: 7f6de37630fd...
   ```

3. **修改**策略（如递增 `revision`、收紧规则），再次执行校验。

4. **回滚**到备份：写入前会先对备份本身做严格 JSON + 全部底线校验；非法备份以退出码 1 被拒绝且不改动现有策略；合法备份原子替换目标文件：

   ```console
   $ warden policy rollback --policy .nanowarden/policy.json --from .nanowarden/backups/policy.1796000000000.7f6de37630fd.json
   ```

审计衔接：每条审计记录都带 `policy_hash`；`warden replay --audit-log ... --policy ...` 会报告与当前策略哈希不一致的条目数量及精确的策略变更边界。

## 4. 观察自动学习最小权限防盗门：`warden learn` & `warden lock`

手写一份严谨的策略门槛最高。现在可以让网关记录一份**无敏观察日志**，再由 `warden learn` 自动合成最小权限的 `policy-v1` 草案。

1. **记录观察** —— 给网关加上 `--observe-log <路径>`。每条工具调用写一行 JSONL，只记录结构包络：工具名、清单风险等级、判定、原因码、宿主解析后的 **父目录前缀**、小写化的 URL **host**（不含用户信息/路径/查询串）以及会话步数；**绝不写入原始参数值、文件内容或密钥**。

   ```console
   $ nanowarden-gateway --policy .nanowarden/policy.json \
       --registry .nanowarden/registry.json \
       --audit-log .nanowarden/audit.jsonl \
       --observe-log .nanowarden/observe.jsonl \
       --confirm-mode loopback -- <你的 MCP Server 命令>
   ```

2. **合成最小权限草案** —— `warden learn` 只采纳未命中蜜罐（`GW-019`）的 `allow` / `allow_flagged` 观察记录；被拒、需确认、蜜罐记录只会出现在摘要的「剔除异常样本」计数中，**绝不会被学成权限**：

   ```console
   $ warden learn --observe-log .nanowarden/observe.jsonl \
       --registry .nanowarden/registry.json \
       --out .nanowarden/learned-policy.json
   ```

   草案包含：

   - **仅为实际观察到的活跃工具生成精确规则**（默认策略里所有宽泛的风险等级放行规则会被全部移除）；
   - 带路径参数的工具自动写入 `match.resource` 目录前缀 glob（如 `/workspace/notes/**`）——访问观察目录之外的路径会被拒绝（`GW-021`）；
   - 观察到的 **L4** 工具自动生成配对 `allow` + `confirm` 规则（`confirm.timeout_s` 继承基座或 60 秒，且不低于 10 秒），绝不削弱 L4 人工确认底线；
   - **预算自动收紧**：`max_steps_per_session` 取观察到的最大会话步数、`per_tool_rate_per_min` 取最繁忙 60 秒窗口，均乘以 `--headroom`（默认 `1.5`，向上取整）、不低于 `--min-steps`（默认 `10`），并与基座取 `min(基座, 学习值)` —— 只收紧、不放宽；
   - 保留基座的 `defaults`（`unknown_param_fields: reject`、L4 底线）、`honeypots`、`taint` 配置，以及仅限已观察工具的命令白名单条目；
   - 落盘前必须通过 `parse_and_validate_policy` 校验，非法草案绝不写入。

   可选参数：`--base-policy <路径>`（默认内置 `personal-assistant-v1`）、`--policy-id <标识>`（默认 `<基座 id>-learned`）、`--headroom`、`--min-steps`、`--json`。

3. **人工复核并锁定生效** —— `warden lock` 展示精简差异、要求确认，并强制先备份现网策略再原子切换：

   ```console
   $ warden lock --draft .nanowarden/learned-policy.json \
       --policy .nanowarden/policy.json
   # 展示 policy_id / 修订 / 规则 / 工具 / 预算变化，询问 [y/N]
   # （输入 y 确认；脚本可用 --yes 跳过交互并展示 JSON）
   # -> 先在 backups/ 生成带时间戳与 SHA-256 前缀的备份，
   #    再原子替换现网策略并回读校验，最后打印一键回滚命令
   ```

   非法草案或拒绝确认都不会改动现网策略与备份目录。

4. **随时回滚**：

   ```console
   $ warden policy rollback --policy .nanowarden/policy.json \
       --from .nanowarden/backups/policy.<时间戳>.<sha256 前缀>.json
   ```

### 观察摘要周报

生成草案前，可先用 `warden learn --summary` 查看观察周报（不写任何文件）：时间范围、放行/标记放行/拦截/需确认分布、按工具与风险等级 Top 统计、已过滤的攻击/蜜罐试探次数，以及可复制粘贴的 learn + lock 下一步命令（支持 `--json` 与 `--lang zh|en`）。提交 Issue 时，`warden diag --config-dir .nanowarden --out diag.json` 可导出脱敏的策略/能力清单/审计链快照，绝不含环境变量、密钥、原始消息、原始参数或本机路径。

如果你已有手调基座策略（自定义蜜罐、预算或命令白名单），用 `--base-policy` 传入即可：`learn` 会继承其防线，只做基于观察的收紧。
