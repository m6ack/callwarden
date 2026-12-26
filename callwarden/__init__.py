"""CallWarden — 端侧 Agent 安全闸门。

模型只能提议，执行在外部程序里。CallWarden 是模型意图与工具执行之间的
那道闸门：提示注入检测、工具最小权限、输出过滤、哈希链审计。
"""

__version__ = "0.0.1"

from .audit import AuditChain
from .gate import Decision, Gate, Policy, ToolCall

__all__ = ["AuditChain", "Decision", "Gate", "Policy", "ToolCall", "__version__"]
