"""工具调用闸门：模型提议的每次工具调用都按策略校验，不通过即拒。

设计原则（docs/DESIGN-zh.md）：
- 模型层不可信：本模块不信任任何来自模型的字段，只做确定性校验。
- 拒绝必须给 reason：人可读，供审计与调试。
- 每个决策同步进审计链。
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .audit import AuditChain
from .models import Decision, ToolCall
from .scan import InjectionScanner


@dataclass
class Policy:
    """工具调用的最小权限策略。"""

    allowed_tools: set[str]        # 允许调用的工具白名单
    sensitive_arg_keys: set[str] = field(
        default_factory=lambda: {"password", "token", "secret", "api_key"})
    max_arg_length: int = 4096     # 单个参数值的长度上限


class Gate:
    """策略闸门：evaluate() 是唯一入口，返回 Decision，绝不执行任何工具。"""

    def __init__(self, policy: Policy, audit: AuditChain | None = None,
                 scanner: InjectionScanner | None = None):
        self.policy = policy
        self.audit = audit or AuditChain()
        self.scanner = scanner or InjectionScanner()

    def evaluate(self, call: ToolCall, context_text: str = "") -> Decision:
        decision = self._decide(call, context_text)
        self.audit.record(call, decision)
        return decision

    def _decide(self, call: ToolCall, context_text: str) -> Decision:
        # 0. 上下文注入扫描：进入闸门的文本先过一遍注入模式
        hits = self.scanner.scan(context_text + " " + str(call.args))
        if hits:
            return Decision(False, f"疑似提示注入（{hits[0]}），已拦截")

        # 1. 白名单：模型只能调白名单里的工具
        if call.name not in self.policy.allowed_tools:
            return Decision(False, f"工具不在白名单：{call.name}")

        # 2. 敏感参数键：防数据经参数外带
        for key in call.args:
            if key.lower() in self.policy.sensitive_arg_keys:
                return Decision(False, f"参数含敏感键：{key}")

        # 3. 长度上限：防巨型参数填充
        for key, value in call.args.items():
            if isinstance(value, str) and len(value) > self.policy.max_arg_length:
                return Decision(False, f"参数超长：{key}（{len(value)} 字符）")

        return Decision(True, "通过策略校验")
