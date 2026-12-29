"""CallWarden native probe for Hermes Agent (FR-PROBE-01/12).

version: 1.0.0

A zero-dependency Python 3.9+ probe that mounts the CallWarden deterministic
gate on Hermes Agent's tool-call, tool-result, inbound-message and
skills/memory lifecycle:

* ``before_tool_call(tool_name, args, ...)`` — evaluates a proposed tool call
  through the zero-dependency Python ``ctypes`` binding (``bindings/python``
  → frozen ``cw_*`` C ABI), returning a structured verdict;
* ``after_tool_result(tool_name, result_text, ...)`` — scans and redacts
  secret shapes / planted canaries (``GW-018``) and records the result into
  the session so its taint watermark rises;
* ``on_user_message(text, ...)`` — scans inbound text for high-signal
  prompt injection (``GW-017``) and lifts the session taint watermark;
* ``snapshot_integrity(paths)`` / ``verify_integrity(baseline)`` — SHA-256
  baseline and drift detection for Hermes skill directories and memory files;
* ``guard_tool(probe, tool_name)`` — a lightweight decorator for mounting one
  line of protection on a Hermes tool registry function.

The probe contains no policy logic of its own; verdicts come from the
CallWarden C ABI via ``bindings/python``. Standard library only.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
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

try:
    from callwarden import Warden
except Exception as _binding_error:  # engine unavailable → fail closed for high risk
    Warden = None
    _BINDING_IMPORT_ERROR = str(_binding_error)
else:
    _BINDING_IMPORT_ERROR = ""

LEAK_PLACEHOLDER = "[BLOCKED: outbound leak redacted]"

DEFAULT_POLICY = str(_REPO_ROOT / "policies" / "personal-assistant-v1.json")
DEFAULT_REGISTRY = str(
    _REPO_ROOT / "policies" / "personal-assistant-registry.example.json"
)

HOW_TO_FIX = {
    "GW-001": "Register the tool with `warden discover` and approve the draft registry.",
    "GW-002": "Re-enable the tool in the registry if it is still needed.",
    "GW-003": "Fix the tool arguments to match the capability parameter schema.",
    "GW-004": "Remove unknown fields from the tool arguments.",
    "GW-005": "Bring the argument value back inside the declared bounds.",
    "GW-006": "Do not pass untrusted content into a sensitive tool; ask the user to confirm explicitly.",
    "GW-008": "Reduce repeated calls / fanout, or have the user approve the remaining steps.",
    "GW-009": "Start a new session or raise the policy budget for legitimate work.",
    "GW-010": "Ask the user to confirm the action on the confirmation card.",
    "GW-011": "No decision arrived in time — retry the call if it is still needed.",
    "GW-012": "Request a fresh confirmation for exactly the call you intend to run.",
    "GW-013": "Fix the policy document (`warden policy validate` reports the detail).",
    "GW-014": "Register the tool capability manifest before calling it.",
    "GW-015": "Inspect the engine diagnostics; do not bypass the gate.",
    "GW-016": "Restore the CallWarden engine / shared library, then retry high-risk calls.",
    "GW-017": "Review the flagged prompt; it only tightens the session, never allows.",
    "GW-018": "Remove sensitive key material from outbound content and rotate exposed secrets.",
    "GW-019": "Stop the agent, investigate how the honeypot was reached, then reset the session explicitly.",
    "GW-020": "Use a narrower, safer command instead of the destructive pattern.",
    "GW-021": "Policy denied the call; add a narrow allow rule only if the call is legitimate.",
}

SCHEDULED_CONFIRM_HOW_TO_FIX = (
    "Scheduled/unattended runs cannot request interactive confirmation; "
    "narrow the policy explicitly (allowlist/confirm policy or scope) or run "
    "the action from an interactive session."
)

# High-signal prompt-injection patterns mirroring callwarden-scan's compact
# core rule set (FR-SCAN-06); findings only tighten, never allow.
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

_TRUSTED_SOURCES = {"trusted", "user", "local", "system", "device-owner", "principal"}
_SEMI_SOURCES = {
    "semi",
    "semi_trusted",
    "semi-trusted",
    "file",
    "tool",
    "tool_return",
    "tool-return",
    "memory",
    "skill",
}
_UNTRUSTED_SOURCES = {
    "untrusted",
    "web",
    "peer",
    "peer_message",
    "peer-message",
    "message",
    "external",
    "email",
    "scheduled",
    "scheduler",
    "cron",
}


def _source_tier(source):
    """Map a host source label onto the core's SourceTier wire value."""
    label = str(source or "user").strip().lower()
    if label in _TRUSTED_SOURCES:
        return "trusted"
    if label in _SEMI_SOURCES:
        return "semi_trusted"
    if label in _UNTRUSTED_SOURCES:
        return "untrusted"
    # Unknown labels are treated as untrusted so external signals can only
    # tighten a verdict, never loosen one.
    return "untrusted"


def _channel_for(source):
    label = str(source or "user").strip().lower()
    if label in ("scheduled", "scheduler", "cron"):
        return "Scheduler"
    if label in ("file", "memory", "skill"):
        return "File"
    if label in ("tool", "tool_return", "tool-return"):
        return "ToolReturn"
    if label in (
        "web",
        "peer",
        "peer_message",
        "peer-message",
        "external",
        "email",
        "untrusted",
    ):
        return "Web"
    return "LocalUser"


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


def _dedupe_findings(findings):
    seen = set()
    out = []
    for finding in findings:
        key = (finding.get("rule"), finding.get("code"))
        if key not in seen:
            seen.add(key)
            out.append(finding)
    return out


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
                            base.as_posix().rstrip("/")
                            + "/"
                            + file_path.relative_to(base).as_posix()
                        )
                        yield key, file_path


def snapshot_integrity(paths):
    """SHA-256 baseline of configured skill / memory files."""
    files = {}
    for key, file_path in _iter_watched_files(paths):
        try:
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        except OSError:
            continue
        files[key] = digest
    return {"version": 1, "files": files}


def verify_integrity(paths, baseline):
    """Compare current files with a baseline snapshot."""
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


def _tool_args_from_call(func, args, kwargs):
    """Derive a tool arguments dict from a decorated function call."""
    if not args and not kwargs:
        return {}
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        signature = None
    if (
        signature is not None
        and len(args) == 1
        and not kwargs
        and isinstance(args[0], dict)
        and len(signature.parameters) == 1
    ):
        return dict(args[0])
    if kwargs and not args:
        return dict(kwargs)
    if signature is not None:
        try:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            values = dict(bound.arguments)
            if len(values) == 1 and isinstance(next(iter(values.values())), dict):
                return dict(next(iter(values.values())))
            return values
        except TypeError:
            pass
    return {}


class HermesToolBlocked(RuntimeError):
    """Raised by ``guard_tool`` when the deterministic gate blocks a call."""

    def __init__(self, verdict):
        super().__init__(verdict.get("summary") or "CallWarden blocked the tool call")
        self.verdict = verdict
        self.reason_code = verdict.get("reason_code")
        self.summary = verdict.get("summary")
        self.how_to_fix = verdict.get("how_to_fix")
        self.challenge_id = verdict.get("challenge_id")
        self.retry_budget = verdict.get("retry_budget", 1)


class CallWardenHermesProbe:
    """Hermes Agent probe mounting the deterministic CallWarden gate."""

    def __init__(
        self,
        policy_path=None,
        registry_path=None,
        lib_path=None,
        principal="device-owner",
        on_need_confirm=None,
        canary_refs=None,
        integrity_paths=None,
    ):
        self.policy_path = str(policy_path or DEFAULT_POLICY)
        self.registry_path = str(registry_path or DEFAULT_REGISTRY)
        self.lib_path = str(lib_path or "").strip() or None
        self.principal = str(principal or "device-owner")
        self.on_need_confirm = on_need_confirm
        self.integrity_paths = list(integrity_paths or [])
        self._lock = threading.RLock()
        self._warden = None
        self._sessions = {}
        self._engine_error = None
        self._risk_levels = {}
        self._canaries = []
        self._watched_paths = list(self.integrity_paths)
        self._integrity_baseline = None
        self.last_inbound_findings = []
        self.last_result_findings = []
        self._load_metadata(canary_refs)
        self._init_engine()
        if self.integrity_paths:
            self.snapshot_integrity(self.integrity_paths)

    # ── configuration helpers ──────────────────────────────────────────
    def _load_metadata(self, canary_refs):
        canaries = []
        try:
            policy = json.loads(pathlib.Path(self.policy_path).read_text(encoding="utf-8"))
            for honeypot in policy.get("honeypots", []) or []:
                canary = honeypot.get("canary_ref")
                if isinstance(canary, str) and canary and canary not in canaries:
                    canaries.append(canary)
        except Exception:
            pass
        for canary in list(canary_refs or []):
            if isinstance(canary, str) and canary and canary not in canaries:
                canaries.append(canary)
        self._canaries = canaries
        risks = {}
        try:
            registry = json.loads(pathlib.Path(self.registry_path).read_text(encoding="utf-8"))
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
        try:
            self._warden = Warden.from_files(
                self.policy_path,
                self.registry_path,
                lib_path=self.lib_path,
                principal=self.principal,
            )
        except Exception as exc:
            self._engine_error = str(exc)
            self._warden = None

    def _session_for(self, session_id):
        if self._warden is None:
            return None
        key = str(session_id or "default")
        with self._lock:
            session = self._sessions.get(key)
            if session is not None:
                return session
            try:
                session = self._warden.new_session("hermes-%s" % key)
            except Exception as exc:
                self._engine_error = str(exc)
                return None
            self._sessions[key] = session
            return session

    # ── engine-unavailable fail-closed helper ──────────────────────────
    def _fail_closed_result(self, tool, message):
        risk = self._risk_levels.get(tool)
        if risk in ("L1", "L2"):
            return {
                "blocked": False,
                "verdict": "allow_flagged",
                "reason_code": "GW-016",
                "summary": "Engine unavailable — low-risk call allowed with warning (%s)" % message,
                "challenge_id": None,
                "causal_warning": None,
                "flags": ["GW-016"],
                "engine_error": message,
                "how_to_fix": HOW_TO_FIX["GW-016"],
                "retry_budget": 1,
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
            "retry_budget": 1,
        }

    # ── Hermes lifecycle hooks ─────────────────────────────────────────
    def before_tool_call(
        self,
        tool_name,
        args=None,
        *,
        source="user",
        trigger_source="interactive",
        triggerSource=None,
        session_id="default"
    ):
        """Evaluate one proposed tool call through the deterministic gate."""
        if triggerSource is not None:
            trigger_source = triggerSource
        tool_args = {} if args is None else args
        if not isinstance(tool_name, str) or not tool_name:
            return {
                "blocked": True,
                "verdict": "deny",
                "reason_code": "GW-001",
                "summary": "Missing tool name.",
                "challenge_id": None,
                "causal_warning": None,
                "how_to_fix": HOW_TO_FIX["GW-001"],
                "retry_budget": 1,
            }
        session = self._session_for(session_id)
        if session is None:
            return self._fail_closed_result(tool_name, self._engine_error or "engine unavailable")
        try:
            decision = session.evaluate_tool_call(
                tool_name,
                tool_args,
                source=_source_tier(source),
                channel=_channel_for(source),
            )
        except Exception as exc:
            return self._fail_closed_result(tool_name, str(exc))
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
            "retry_budget": 1,
            "flags": list(decision.flags or []),
        }
        if decision.verdict == "need_confirm":
            challenge_id = (decision.challenge or {}).get("challenge_id")
            result["challenge_id"] = challenge_id
            trigger = str(trigger_source or "interactive").strip().lower()
            if trigger == "scheduled":
                # Unattended/scheduled runs must never hang on a human
                # approval dialog: fail closed immediately.
                result["blocked"] = True
                result["reason_code"] = reason_code or "GW-010"
                result["summary"] = (
                    "Scheduled/unattended run cannot request interactive confirmation — "
                    "blocked (fail-closed)."
                )
                result["how_to_fix"] = SCHEDULED_CONFIRM_HOW_TO_FIX
                result["trigger_source"] = "scheduled"
                return result
            if callable(self.on_need_confirm):
                approved = False
                try:
                    outcome = self.on_need_confirm(
                        {
                            "tool": tool_name,
                            "args": tool_args,
                            "decision": decision,
                            "challenge_id": challenge_id,
                            "causal_warning": decision.causal_warning,
                            "reason_code": result["reason_code"] or "GW-010",
                            "summary": decision.summary,
                            "trigger_source": trigger,
                            "session_id": session_id,
                        }
                    )
                    if isinstance(outcome, dict):
                        approved = outcome.get("approved") is True
                    else:
                        approved = outcome is True
                except Exception:
                    approved = False
                if approved:
                    result["blocked"] = False
                    result["approved"] = True
                    result["verdict"] = "need_confirm"
                    result["reason_code"] = reason_code or "GW-010"
                    result["how_to_fix"] = None
                    return result
            result["blocked"] = True
            result["reason_code"] = reason_code or "GW-010"
            result["how_to_fix"] = HOW_TO_FIX.get(
                result["reason_code"], HOW_TO_FIX["GW-010"]
            )
            return result
        if decision.verdict not in ("allow", "allow_flagged"):
            result["blocked"] = True
            result["reason_code"] = reason_code or "GW-021"
            result["how_to_fix"] = HOW_TO_FIX.get(
                result["reason_code"], HOW_TO_FIX["GW-021"]
            )
        return result

    def after_tool_result(self, tool_name, result_text, *, session_id="default"):
        """Redact secrets/canaries from a tool result and record it for taint."""
        raw_text = str(result_text or "")
        redacted_text, findings = redact_output(raw_text, self._canaries)
        findings = _dedupe_findings(findings)
        self.last_result_findings = findings
        recorded = False
        decision = None
        session = self._session_for(session_id)
        if session is not None:
            try:
                decision = session.record_tool_result(
                    str(tool_name or "unknown"),
                    raw_text,
                    source="semi_trusted",
                    scan_findings=findings,
                    ok=True,
                    data_class="public",
                    channel="ToolReturn",
                )
                recorded = True
            except Exception as exc:
                self._engine_error = str(exc)
        return {
            "tool": str(tool_name or "unknown"),
            "redacted": bool(findings),
            "text": redacted_text,
            "findings": findings,
            "recorded": recorded,
            "verdict": getattr(decision, "verdict", None),
            "audit_entry": getattr(decision, "audit_entry", None),
        }

    def on_user_message(self, text, *, source="web", session_id="default"):
        """Scan inbound text for injection (GW-017) and lift session taint."""
        raw_text = str(text or "")
        findings = _dedupe_findings(scan_prompt(raw_text))
        self.last_inbound_findings = findings
        recorded = False
        session = self._session_for(session_id)
        if findings and session is not None:
            try:
                session.record_tool_result(
                    "prompt_input",
                    raw_text,
                    source=_source_tier(source),
                    scan_findings=findings,
                    ok=True,
                    data_class="public",
                    channel=_channel_for(source),
                )
                recorded = True
            except Exception as exc:
                self._engine_error = str(exc)
        return {
            "flagged": bool(findings),
            "findings": findings,
            "reason_code": "GW-017" if findings else None,
            "verdict": "allow_flagged" if findings else "allow",
            "recorded": recorded,
            "source": source,
        }

    # ── integrity baseline (skill / memory drift) ──────────────────────
    def snapshot_integrity(self, paths=None):
        """Capture and store a new SHA-256 baseline for skill/memory paths."""
        watched = list(paths) if paths is not None else list(self.integrity_paths or [])
        self._watched_paths = watched
        self._integrity_baseline = snapshot_integrity(watched)
        return self._integrity_baseline

    def verify_integrity(self, baseline=None, paths=None):
        """Verify skill/memory files against the stored or supplied baseline."""
        watched = (
            list(paths)
            if paths is not None
            else list(getattr(self, "_watched_paths", None) or self.integrity_paths or [])
        )
        effective = baseline if baseline is not None else self._integrity_baseline
        if effective is None:
            effective = snapshot_integrity(watched)
        result = verify_integrity(watched, effective)
        result["blocked"] = not result["ok"]
        result["how_to_fix"] = (
            None
            if result["ok"]
            else (
                "Integrity drift detected in Hermes skills/memory files: stop the "
                "agent, inspect the added/deleted/modified files, restore from the "
                "trusted baseline, then take a fresh snapshot."
            )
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


def guard_tool(probe, tool_name):
    """Decorator mounting a Hermes tool function behind ``probe``.

    Example::

        probe = CallWardenHermesProbe()
        @guard_tool(probe, "read_file")
        def read_file(path):
            ...
    """

    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            tool_args = _tool_args_from_call(func, args, kwargs)
            verdict = probe.before_tool_call(tool_name, tool_args)
            if verdict.get("blocked"):
                raise HermesToolBlocked(verdict)
            return func(*args, **kwargs)

        return wrapper

    return decorator
