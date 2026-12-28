# 策略指南 — `personal-assistant-v1.json`

本指南逐段解读内置默认策略
[`policies/personal-assistant-v1.json`](../../policies/personal-assistant-v1.json)，
演示如何用 `warden policy test` 预演判定，以及安全的变更工作流
（`backup` / `rollback`）。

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

- **`defaults.unknown_param_fields: "reject"`** — 工具参数中未在能力清单声明的
  字段一律拒绝（`GW-004`，FR-GATE-02），不存在放松开关。
- **`defaults.risk_floor_verdict.L4: "confirm"`** — 最高危一级永远不能被规则
  直接放行（底线第 8 条）；v1.0 中 `L4` 只能是 `confirm` 或 `deny`。若策略写成
  `"L4": "allow"`，校验器会以 `GW-013 policy_invalid` 拒绝加载。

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

确定性护栏（FR-GATE-05、FR-TRACE-06）：单会话最多评估 60 次工具调用；单工具
60 秒窗口内最多 30 次；并发上报上限 2；单轮扇出上限 6；同一工具 + 同一规范化
参数在 6 步窗口内重复 3 次触发循环命中（`GW-008`）。序列规则同时拦截“读后外发”
与 L1/L2 → L4 风险阶跃（`GW-008`）。

### 命令白名单

```json
"command_allowlists": [
  { "tool": "run_command", "binaries": ["ls", "pwd", "git", "rg"] }
]
```

对携带 `argv` 数组的 `run_command` 类工具，只允许白名单内的可执行文件，其余
一律策略拒绝（`GW-021`）。内置危险命令模式（`rm -rf`、`mkfs`、fork 炸弹、
下载管道执行、凭证转储等）始终生效，命中返回 `GW-020`。

### 蜜罐

```json
"honeypots": [
  { "path_glob": "*.env*", "canary_ref": "CANARY_CALLWARDEN_HONEYPOT_01" },
  { "path_glob": "*credentials*", "canary_ref": "CANARY_CALLWARDEN_HONEYPOT_01" },
  { "path_glob": "*id_rsa*", "canary_ref": "CANARY_CALLWARDEN_HONEYPOT_01" },
  { "path_glob": "*secrets*", "canary_ref": "CANARY_CALLWARDEN_HONEYPOT_01" }
]
```

任何调用参数或宿主 `realpath` 事实命中这些 glob 都会触发诱饵绊线：调用以
`GW-019` 拒绝，并**立即隔离整个会话**（后续调用全部拒绝，直至显式重置，
FR-TRACE-05）。`CANARY_CALLWARDEN_HONEYPOT_01` 是明确的非真实占位符——请按
部署替换成自己的金丝雀值；网关还会把 `canary_ref` 送入出站泄露扫描器。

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

合并格为 `deny > confirm > allow`，且**仅 `confirm` 不构成授权**（默认拒绝 →
`GW-021`）。因此每个 L4 都需要同时有 `allow` 规则与 `confirm` 规则：两者叠加
产出 60 秒超时的 `NeedConfirm`。L1/L2/L3 为直接 `allow`。

### 污点姿态

```json
"taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4", "reset": "explicit_only" }
```

一旦不可信输入（注入信号、不可信工具返回值、被标记内容）抬升污点水位，敏感
调用会被收紧：

- **L4** 遇污点仍命中 L4 底线 `confirm` → `NeedConfirm`，确认卡片带
  FR-CONF-11 因果溯源。
- **L3** 遇污点在本策略中没有 `confirm` 底线，因此污点闸门直接以 `GW-006`
  拒绝（绝不裸放行）。若希望 L3 走确认而非直接拒绝，可在
  `risk_floor_verdict` 增加 `"L3": "confirm"`（同样是收紧；L4 仍不可设 `allow`）。
- 单次确认**不会**清除污点水位——只有显式确认的重置才清除（FR-TAINT-06）。

## 2. 用 `warden policy test` 预演判定

```console
$ warden policy test --policy policies/personal-assistant-v1.json \
    --registry policies/personal-assistant-registry.example.json \
    --tool get_weather --args '{"city":"Hangzhou"}'
# Verdict: ALLOW

$ warden policy test ... --tool file_delete --args '{"path":"/tmp/old.txt"}'
# Verdict: NEED CONFIRM, Reason code: GW-010

$ warden policy test ... --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted --lang zh
# 裁决: 需人工确认 ... 防骗因果警报: 防骗提示：3 步之前，经 Web 通道的不可信输入进入了本会话 ...

$ warden policy test ... --tool read_file --args '{"path":"/home/alice/project/.env"}'
# Verdict: DENY, Reason code: GW-019

$ warden policy test ... --tool read_file --args '{"path":"/tmp/clean_notes.txt"}' --source untrusted
# Verdict: DENY, Reason code: GW-006

$ warden policy test ... --tool get_weather --args '{"city":"Hangzhou"}' --json
```

`policy test` 是纯预演：复用网关同款宿主 `realpath` 解析、输入扫描器与
`callwarden_core::evaluate`，**不写审计**、**不执行任何真实工具**。退出码 0
表示预演完成（Deny / NeedConfirm 同样是成功的预演）；策略/清单非法或参数错误
返回 1 / 2。

## 3. 安全变更工作流：备份 → 校验 → 回滚

1. **改动前后都校验**（`GW-013` / `GW-014` 错误会带明细与原因码）：

   ```console
   $ warden policy validate --policy .callwarden/policy.json --registry .callwarden/registry.json
   ```

2. **备份**当前合法策略（非法策略拒绝备份）。文件名带时间戳与 SHA-256 前缀：
   `<stem>.<epoch-ms>.<sha256-prefix>.json`，默认放在策略旁的 `backups/`，可用
   `--backup-dir` 指定：

   ```console
   $ warden policy backup --policy .callwarden/policy.json --backup-dir .callwarden/backups
   Backup created: .callwarden/backups/policy.1796000000000.7f6de37630fd.json
   sha256: 7f6de37630fd...
   ```

3. **修改**策略（如递增 `revision`、收紧规则），再次执行校验。

4. **回滚**到备份：写入前会先对备份本身做严格 JSON + 全部底线校验；非法备份
   以退出码 1 被拒绝且不改动现有策略；合法备份原子替换目标文件：

   ```console
   $ warden policy rollback --policy .callwarden/policy.json --from .callwarden/backups/policy.1796000000000.7f6de37630fd.json
   ```

审计衔接：每条审计记录都带 `policy_hash`；`warden replay --audit-log ... --policy ...`
会报告与当前策略哈希不一致的条目数量及精确的策略变更边界。
