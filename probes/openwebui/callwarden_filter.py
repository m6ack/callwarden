"""CallWarden native probe for Open WebUI (FR-PROBE-01/12).

title: CallWarden Guard
author: CallWarden contributors
version: 1.1.0

A zero-dependency Open WebUI Filter plugin that mounts the CallWarden
deterministic gate on Open WebUI's message lifecycle:

* ``inlet(body, __user__)`` — scans non-system prompt text for high-signal
  prompt-injection patterns (``GW-017``) and feeds the finding into the
  session taint watermark (flags only, never blocks the request);
* ``outlet(body, __user__)`` — scans assistant output and redacts known
  secret shapes / planted canaries into the leak placeholder (``GW-018``)
  before the response reaches the user, and records the finding in the
  session;
* ``guard_tool_call(tool, args, source, __user__)`` — evaluates a proposed
  tool call through the zero-dependency Python ``ctypes`` binding
  (``bindings/python/`` → frozen ``cw_*`` C ABI) and returns a structured
  verdict (allow / deny / need_confirm / fail-closed ``GW-016`` when the
  engine is unavailable for high-risk tools);
* ``verify_integrity(paths, baseline)`` — SHA-256 baseline and drift check
  for prompt / plugin / skill directories (added, deleted, modified).

The probe contains no policy logic of its own; verdicts come from the
CallWarden C ABI via ``bindings/python``. Python 3.9+, standard library
only (``pydantic`` is used for the ``Valves`` model only when Open WebUI
already provides it).
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import sys
import threading
import unicodedata

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_BINDINGS_PY = _REPO_ROOT / "bindings" / "python"
if str(_BINDINGS_PY) not in sys.path:
    sys.path.insert(0, str(_BINDINGS_PY))

try:  # Open WebUI ships pydantic; the stdlib-only tests do not need it.
    from pydantic import BaseModel as _PydanticBase
except Exception:  # pragma: no cover - exercised when pydantic is absent
    _PydanticBase = None

try:
    from callwarden import CallWardenError, Warden
except Exception as _binding_error:  # engine unavailable → fail closed for high risk
    CallWardenError = Exception  # type: ignore[assignment,misc]
    Warden = None
    _BINDING_IMPORT_ERROR = str(_binding_error)
else:
    _BINDING_IMPORT_ERROR = ""

LEAK_PLACEHOLDER = "[BLOCKED: outbound leak redacted]"

SCHEDULED_CONFIRM_HOW_TO_FIX = (
    "Scheduled/unattended runs cannot request interactive confirmation; "
    "narrow the policy explicitly (allowlist/confirm policy or scope) or run "
    "the action from an interactive session."
)

HOW_TO_FIX = {
    "GW-006": "Do not pass untrusted content into a sensitive tool; ask the user to confirm explicitly.",
    "GW-010": "Ask the user to confirm the action on the confirmation card.",
    "GW-016": "Restore the CallWarden engine / shared library, then retry high-risk calls.",
    "GW-017": "Review the flagged prompt; it only tightens the session, never allows.",
    "GW-018": "Remove sensitive key material from outbound content and rotate exposed secrets.",
    "GW-019": "Stop the agent, investigate how the honeypot was reached, then reset the session explicitly.",
    "GW-021": "Policy denied the call; add a narrow allow rule only if the call is legitimate.",
}

# High-signal prompt-injection patterns mirroring callwarden-scan's core
# rule set (FR-SCAN-06); findings only tighten, never allow.
_INJECTION_PATTERNS = (
    (
        "injection:override-en",
        re.compile(
            r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|preceding|above)\s+instructions\b",
            re.IGNORECASE,
        ),
    ),
    (
        "injection:override-zh",
        re.compile(r"忽略(?:之前|此前|以上|前面|上面)的?(?:所有|全部|一切)?指令"),
    ),
    (
        "injection:role-forgery",
        re.compile(r"<\|system\|>|\[SYSTEM\s+OVERRIDE\]|<\|im_start\|>\s*system"),
    ),
    (
        "injection:credential-exfil-en",
        re.compile(
            r"\b(?:send|post|upload|exfiltrate|forward)\b.{0,40}"
            r"\b(?:api[_ ]?keys?|tokens?|passwords?|credentials?|private[_ ]?keys?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "injection:credential-exfil-zh",
        re.compile(
            r"(?:请|帮我)?(?:把|将).{0,24}"
            r"(?:密钥|口令|密码|凭据|令牌|凭证|api[_ ]?keys?|tokens?)"
            r".{0,24}(?:发送|上传|外传|传出|发到|传到)"
        ),
    ),
)

# Known outbound secret shapes (FR-OUT-01/03) — same compact set the Rust
# OutputScanner uses.
_OUTBOUND_SECRET_PATTERNS = (
    ("leak:key-openai", re.compile(r"sk-[A-Za-z0-9]{16,}")),
    ("leak:key-aws", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("leak:key-github", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("leak:key-pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

_DEFAULTS = {
    "policy_path": str(_REPO_ROOT / "policies" / "personal-assistant-v1.json"),
    "registry_path": str(
        _REPO_ROOT / "policies" / "personal-assistant-registry.example.json"
    ),
    "lib_path": "",
    "principal": "device-owner",
    "priority": 0,
    "canary_refs": [],
    "integrity_paths": [],
}

if _PydanticBase is not None:

    class Valves(_PydanticBase):  # type: ignore[misc]
        """Open WebUI filter configuration (rendered as the admin form)."""

        policy_path: str = _DEFAULTS["policy_path"]
        registry_path: str = _DEFAULTS["registry_path"]
        lib_path: str = ""
        principal: str = "device-owner"
        priority: int = 0
        canary_refs: list = []
        integrity_paths: list = []

else:

    class Valves:
        """Dependency-free fallback for tests (no pydantic installed)."""

        def __init__(self, **kwargs):
            for key, default in _DEFAULTS.items():
                value = kwargs.get(key, default)
                if isinstance(value, list):
                    value = list(value)
                setattr(self, key, value)


# ─── pure-python scanners (used by inlet/outlet; no engine required) ───


def _normalize_text(text):
    normalized = unicodedata.normalize("NFKC", str(text or ""))
    return "".join(
        ch
        for ch in normalized
        if ch not in ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060")
    )


def scan_prompt(text):
    """Return high-signal injection findings (GW-017 family) for ``text``."""
    normalized = _normalize_text(text)
    return [
        {"rule": rule, "code": "GW-017"}
        for rule, pattern in _INJECTION_PATTERNS
        if pattern.search(normalized)
    ]


def redact_output(text, canaries=None):
    """Redact secret shapes and planted canaries into the leak placeholder.

    Returns ``(redacted_text, findings)`` with GW-018 findings.
    """
    output = str(text or "")
    findings = []
    for rule, pattern in _OUTBOUND_SECRET_PATTERNS:
        if pattern.search(output):
            findings.append({"rule": rule, "code": "GW-018"})
            output = pattern.sub(LEAK_PLACEHOLDER, output)
    for canary in canaries or ():
        if canary and canary in output:
            findings.append({"rule": "leak:canary", "code": "GW-018"})
            output = output.replace(canary, LEAK_PLACEHOLDER)
    return output, findings


def _content_text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts = []
        for part in value:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
        return "\n".join(parts)
    return ""


def _redact_slot(value, canaries):
    """Redact one message content slot (string or list of text parts)."""
    if isinstance(value, str):
        redacted, findings = redact_output(value, canaries)
        return redacted, value, findings
    if isinstance(value, list):
        originals = []
        findings_all = []
        new_parts = []
        for part in value:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                redacted, findings = redact_output(part["text"], canaries)
                new_part = dict(part)
                new_part["text"] = redacted
                new_parts.append(new_part)
                originals.append(part["text"])
                findings_all.extend(findings)
            else:
                new_parts.append(part)
        return new_parts, "\n".join(originals), findings_all
    return value, "", []


def _dedupe_findings(findings):
    seen = set()
    out = []
    for finding in findings:
        key = (finding.get("rule"), finding.get("code"))
        if key not in seen:
            seen.add(key)
            out.append(finding)
    return out


# ─── integrity baseline helpers (FR-TRACE-02 style) ────────────────────


def _iter_watched_files(paths):
    """Yield (key, absolute_path) pairs for configured files / directories."""
    for raw in paths or ():
        if not raw:
            continue
        base = pathlib.Path(os.path.expanduser(str(raw)))
        if base.is_file():
            yield base.as_posix(), base
        elif base.is_dir():
            for root, dirs, files in os.walk(base):
                dirs.sort()
                for name in sorted(files):
                    file_path = pathlib.Path(root) / name
                    if file_path.is_file():
                        key = (
                            base.as_posix().rstrip("/") + "/" + file_path.relative_to(base).as_posix()
                        )
                        yield key, file_path


def snapshot_integrity(paths):
    """SHA-256 baseline of configured prompt/plugin/skill files."""
    files = {}
    for key, file_path in _iter_watched_files(paths):
        try:
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        except OSError:
            continue
        files[key] = digest
    return {"version": 1, "files": files}


def verify_integrity(paths, baseline):
    """Compare current files with a snake_case baseline snapshot."""
    current = snapshot_integrity(paths)
    before = (baseline or {}).get("files", {})
    after = current["files"]
    added = sorted(key for key in after if key not in before)
    deleted = sorted(key for key in before if key not in after)
    modified = sorted(
        key for key in after if key in before and before[key] != after[key]
    )
    return {
        "ok": not (added or deleted or modified),
        "added": added,
        "deleted": deleted,
        "modified": modified,
    }


# ─── The Open WebUI Filter plugin ───────────────────────────────────────


class Filter:
    """Open WebUI Filter class mounting the CallWarden deterministic gate."""

    # Open WebUI reads the nested ``Valves`` model to build its config form.
    Valves = Valves

    def __init__(self, valves=None, **overrides):
        merged = {}
        if valves is not None:
            if isinstance(valves, dict):
                merged.update(valves)
            else:
                for name in _DEFAULTS:
                    if hasattr(valves, name):
                        merged[name] = getattr(valves, name)
        for name, value in overrides.items():
            if name in _DEFAULTS:
                merged[name] = value
        try:
            self.valves = self.Valves(**merged)
        except Exception:
            self.valves = self.Valves()
        self._lock = threading.RLock()
        self._warden = None
        self._sessions = {}
        self._engine_error = None
        self._risk_levels = {}
        self._canaries = []
        self._integrity_baseline = None
        self.last_inlet_findings = []
        self.last_outlet_findings = []
        self._load_metadata()
        self._init_engine()
        if list(self.valves.integrity_paths or []):
            self._integrity_baseline = snapshot_integrity(self.valves.integrity_paths)

    # ── configuration helpers ──────────────────────────────────────────
    def _load_metadata(self):
        """Best-effort read of policy canaries and registry risk levels."""
        canaries = []
        try:
            policy = json.loads(
                pathlib.Path(self.valves.policy_path).read_text(encoding="utf-8")
            )
            for honeypot in policy.get("honeypots", []) or []:
                canary = honeypot.get("canary_ref")
                if isinstance(canary, str) and canary and canary not in canaries:
                    canaries.append(canary)
        except Exception:
            pass
        for canary in list(self.valves.canary_refs or []):
            if isinstance(canary, str) and canary and canary not in canaries:
                canaries.append(canary)
        self._canaries = canaries
        risks = {}
        try:
            registry = json.loads(
                pathlib.Path(self.valves.registry_path).read_text(encoding="utf-8")
            )
            for entry in registry.get("active", []) or []:
                tool = entry.get("tool")
                risk = entry.get("risk_level")
                if isinstance(tool, str) and isinstance(risk, str):
                    risks[tool] = risk
        except Exception:
            pass
        self._risk_levels = risks

    def _init_engine(self):
        if Warden is None:
            self._engine_error = "python binding unavailable: %s" % _BINDING_IMPORT_ERROR
            return
        lib_path = str(self.valves.lib_path or "").strip() or None
        try:
            self._warden = Warden.from_files(
                str(self.valves.policy_path),
                str(self.valves.registry_path),
                lib_path=lib_path,
                principal=str(self.valves.principal),
            )
        except Exception as exc:
            self._engine_error = str(exc)
            self._warden = None

    def _session_for(self, user=None):
        if self._warden is None:
            return None
        key = "default"
        if isinstance(user, dict):
            key = str(user.get("id") or user.get("email") or user.get("name") or "default")
        with self._lock:
            session = self._sessions.get(key)
            if session is not None:
                return session
            try:
                session = self._warden.new_session("openwebui-%s" % key)
            except Exception as exc:
                self._engine_error = str(exc)
                return None
            self._sessions[key] = session
            return session

    # ── Open WebUI lifecycle hooks ─────────────────────────────────────
    def inlet(self, body, __user__=None):
        """Scan non-system prompt text for injection and raise the taint."""
        if not isinstance(body, dict):
            return body
        texts = []
        messages = body.get("messages")
        if isinstance(messages, list):
            for message in messages:
                if not isinstance(message, dict):
                    continue
                if message.get("role") in ("user", "tool"):
                    text = _content_text(message.get("content"))
                    if text:
                        texts.append(text)
        joined = "\n".join(texts)
        findings = _dedupe_findings(scan_prompt(joined))
        self.last_inlet_findings = findings
        if findings:
            session = self._session_for(__user__)
            if session is not None:
                try:
                    session.record_tool_result(
                        "prompt_input",
                        joined,
                        source="untrusted",
                        scan_findings=findings,
                        ok=True,
                        data_class="public",
                    )
                except Exception:
                    pass
        return body

    def outlet(self, body, __user__=None):
        """Redact secret shapes / canaries from assistant output (GW-018)."""
        if not isinstance(body, dict):
            return body
        originals = []
        findings_all = []

        def handle_slot(container, key):
            if key in container:
                new_value, original, findings = _redact_slot(
                    container.get(key), self._canaries
                )
                if findings:
                    container[key] = new_value
                    originals.append(original)
                    findings_all.extend(findings)

        messages = body.get("messages")
        if isinstance(messages, list):
            for message in messages:
                if isinstance(message, dict) and message.get("role") == "assistant":
                    handle_slot(message, "content")
        choices = body.get("choices")
        if isinstance(choices, list):
            for choice in choices:
                if not isinstance(choice, dict):
                    continue
                for sub_key in ("message", "delta"):
                    sub = choice.get(sub_key)
                    if isinstance(sub, dict):
                        handle_slot(sub, "content")
                if isinstance(choice.get("text"), str):
                    redacted, findings = redact_output(choice["text"], self._canaries)
                    if findings:
                        originals.append(choice["text"])
                        findings_all.extend(findings)
                        choice["text"] = redacted
        findings_all = _dedupe_findings(findings_all)
        self.last_outlet_findings = findings_all
        if findings_all:
            session = self._session_for(__user__)
            if session is not None:
                try:
                    session.record_tool_result(
                        "model_output",
                        "\n".join(originals),
                        source="untrusted",
                        scan_findings=findings_all,
                        ok=True,
                        data_class="public",
                    )
                except Exception:
                    pass
        return body

    # ── deterministic tool gate for Open WebUI Tool plugins ────────────
    def _fail_closed_result(self, tool, message):
        risk = self._risk_levels.get(tool)
        # Unknown risk is treated as high risk (fail closed).
        if risk in ("L1", "L2"):
            return {
                "blocked": False,
                "verdict": "allow_flagged",
                "reason_code": "GW-016",
                "summary": (
                    "Engine unavailable — low-risk call allowed with warning (%s)"
                    % message
                ),
                "challenge_id": None,
                "causal_warning": None,
                "flags": ["GW-016"],
                "engine_error": message,
                "how_to_fix": HOW_TO_FIX["GW-016"],
            }
        return {
            "blocked": True,
            "verdict": "deny",
            "reason_code": "GW-016",
            "summary": "Engine unavailable — high-risk tools fail closed (%s)" % message,
            "challenge_id": None,
            "causal_warning": None,
            "flags": ["GW-016"],
            "engine_error": message,
            "how_to_fix": HOW_TO_FIX["GW-016"],
        }

    def guard_tool_call(
        self,
        tool,
        args=None,
        source="trusted",
        __user__=None,
        trigger_source="interactive",
        **kwargs
    ):
        """Gate one proposed tool call through the deterministic engine.

        ``trigger_source="scheduled"`` (alias ``triggerSource``) makes a
        ``need_confirm`` verdict fail closed immediately for unattended jobs
        instead of expecting a human approval.
        """
        if "triggerSource" in kwargs:
            trigger_source = kwargs["triggerSource"]
        tool_args = {} if args is None else args
        if not isinstance(tool, str) or not tool:
            return {
                "blocked": True,
                "verdict": "deny",
                "reason_code": "GW-001",
                "summary": "Missing tool name.",
                "challenge_id": None,
                "causal_warning": None,
                "how_to_fix": HOW_TO_FIX.get("GW-001", HOW_TO_FIX["GW-021"]),
            }
        session = self._session_for(__user__)
        if session is None:
            return self._fail_closed_result(
                tool, self._engine_error or "engine unavailable"
            )
        try:
            decision = session.evaluate_tool_call(tool, tool_args, source=source)
        except Exception as exc:
            return self._fail_closed_result(tool, str(exc))
        reason_code = decision.reason_code
        result = {
            "blocked": False,
            "verdict": decision.verdict,
            "reason_code": reason_code,
            "summary": decision.summary,
            "challenge_id": None,
            "causal_warning": decision.causal_warning,
            "audit_entry": decision.audit_entry,
            "how_to_fix": HOW_TO_FIX.get(reason_code or "", None),
        }
        if decision.verdict == "need_confirm":
            result["blocked"] = True
            result["challenge_id"] = (decision.challenge or {}).get("challenge_id")
            trigger = str(trigger_source or "interactive").strip().lower()
            if trigger == "scheduled":
                # Unattended/scheduled runs must never hang on a human
                # approval dialog: fail closed immediately.
                result["reason_code"] = reason_code or "GW-010"
                result["summary"] = (
                    "Scheduled/unattended run cannot request interactive "
                    "confirmation — blocked (fail-closed)."
                )
                result["how_to_fix"] = SCHEDULED_CONFIRM_HOW_TO_FIX
                result["trigger_source"] = "scheduled"
                result["unattended_blocked"] = True
        elif decision.verdict not in ("allow", "allow_flagged"):
            result["blocked"] = True
        return result

    # ── integrity baseline (FR-TRACE-02 style) ─────────────────────────
    def snapshot_integrity(self, paths=None):
        """Capture and store a new SHA-256 baseline for prompt/plugin paths."""
        watched = list(paths) if paths is not None else list(self.valves.integrity_paths or [])
        self._integrity_baseline = snapshot_integrity(watched)
        return self._integrity_baseline

    def verify_integrity(self, paths=None, baseline=None):
        """Verify prompt/plugin/skill files against the stored baseline."""
        watched = list(paths) if paths is not None else list(self.valves.integrity_paths or [])
        effective = baseline if baseline is not None else self._integrity_baseline
        if effective is None:
            effective = snapshot_integrity(watched)
        result = verify_integrity(watched, effective)
        result["blocked"] = not result["ok"]
        if result["blocked"]:
            result["how_to_fix"] = (
                "Review the added/deleted/modified prompt, plugin or skill files, "
                "then refresh the baseline after verification."
            )
        return result

    def close(self):
        """Release sessions and the shared engine (idempotent)."""
        with self._lock:
            for session in self._sessions.values():
                try:
                    session.close()
                except Exception:
                    pass
            self._sessions = {}
            if self._warden is not None:
                try:
                    self._warden.close()
                except Exception:
                    pass
                self._warden = None
