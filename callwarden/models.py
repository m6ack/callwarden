"""共享数据模型：ToolCall 与 Decision。"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ToolCall:
    """模型提议的一次工具调用。"""

    name: str
    args: dict = field(default_factory=dict)
    caller: str = "model"          # 谁提议的（model / user / plugin）


@dataclass
class Decision:
    allowed: bool
    reason: str
