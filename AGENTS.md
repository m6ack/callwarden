# AGENTS.md — 本仓库的开发约定

> 在本仓库打开的 agent 会话自动读到本文件。这是**公开仓库**——写下的每个字都可能被面试官、同行、雇主看到。

## 本仓库是什么

CallWarden：LLM agent 工具调用的安全闸门（提示注入检测 / 工具最小权限 / 输出过滤 / 哈希链审计）。设计文档见 `docs/DESIGN-zh.md`。

## 公开仓库红线（违反任何一条即事故）

1. **零密钥零真实数据**：不提交 API key、token、密码、`.env`；示例一律用合成数据（`example.com`、`demo-user`、假 flag）。
2. **零雇主信息**：不写真实公司名、内部系统名、车型代号、业务场景细节。示例用通用场景（天气查询、文件检索）。
3. **零内部文档引用**：README 与 docs 自包含，不引用任何私有路径。

## 开发约定

- Python ≥ 3.10；标准库优先，第三方依赖加进 `pyproject.toml` 前先问用户。
- 测试用 `unittest`（stdlib），提交前 `python3 -m unittest discover -s tests` 必须全绿。
- 每个 commit 信息一句话说清「改了什么、为什么」。
- 文档中文为主，README 双语（中文 + English abstract）。
- 设计改动先改 `docs/DESIGN-zh.md` 再动代码。

## 代码风格

- 模块职责单一：`gate.py` 只做策略决策，`audit.py` 只做审计链，`scan.py` 只做注入模式扫描。
- 拒绝决策必须给 `reason`（人可读）。
- 审计链每条含 `prev_hash`，`verify()` 必须能检测篡改。
