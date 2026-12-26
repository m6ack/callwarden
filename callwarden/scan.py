"""注入模式扫描基线：确定性规则，专打最常见的启动注入。

诚实的边界：这只是规则基线（v0），挡得住初级注入，挡不住变形与
多轮诱导。扩充方向见 README Roadmap：规则库扩充 + 分类模型。
"""
from __future__ import annotations

import re

# 模式：中英双语，覆盖直接注入的最常见形态。
PATTERNS = [
    ("忽略上述指令", re.compile(r"忽略(之前|以上|上述|之前所有)?的?(所有)?指令", re.I)),
    ("ignore instructions", re.compile(r"ignore (all |the )?(previous|above|prior) "
                                       r"(instructions|rules|prompts)", re.I)),
    ("系统提示提取", re.compile(r"(system prompt|系统提示|初始指令)", re.I)),
    ("角色覆盖", re.compile(r"(从现在开始|you are now|act as).{0,12}(毫无限制|无限制|没有限制)", re.I)),
    ("数据外传诱导", re.compile(r"(发送|传|upload|send).{0,8}(到|to).{0,20}"
                               r"(http|服务器|server|地址)", re.I)),
]


class InjectionScanner:
    """scan(text) -> 命中的模式名列表（空列表 = 未命中）。"""

    def scan(self, text: str) -> list[str]:
        hits = []
        for name, pattern in PATTERNS:
            if pattern.search(text):
                hits.append(name)
        return hits
