"""审计链：append-only 的 JSONL 日志，每条含前一条的哈希，篡改可检测。

按易失性排序的取证原则：日志先落盘，再谈处置。verify() 重放哈希链，
任何一条被改动都会导致断链。
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from .models import Decision, ToolCall

GENESIS = "0" * 64


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class AuditChain:
    """追加式审计日志：record() 写一条，verify() 全链校验。"""

    def __init__(self):
        self.entries: list[dict] = []
        self.prev_hash = GENESIS

    def record(self, call: ToolCall, decision: Decision) -> str:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "caller": call.caller,
            "tool": call.name,
            "args": call.args,
            "allowed": decision.allowed,
            "reason": decision.reason,
            "prev_hash": self.prev_hash,
        }
        entry["hash"] = _sha256(json.dumps(entry, ensure_ascii=False,
                                           sort_keys=True))
        self.prev_hash = entry["hash"]
        self.entries.append(entry)
        return entry["hash"]

    def verify(self) -> bool:
        """重放整条链；任何一条被篡改，返回 False。"""
        prev = GENESIS
        for entry in self.entries:
            stored = entry["hash"]
            payload = {k: v for k, v in entry.items() if k != "hash"}
            if _sha256(json.dumps(payload, ensure_ascii=False,
                                  sort_keys=True)) != stored:
                return False
            if entry["prev_hash"] != prev:
                return False
            prev = stored
        return True

    def to_jsonl(self, path: str) -> None:
        """导出 JSONL（取证落盘用）。"""
        with open(path, "w", encoding="utf-8") as fh:
            for entry in self.entries:
                fh.write(json.dumps(entry, ensure_ascii=False,
                                    sort_keys=True) + "\n")
