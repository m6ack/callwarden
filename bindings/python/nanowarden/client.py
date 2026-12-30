"""High-level NanoWarden Python client (Python 3.9+, zero third-party deps).

Host responsibilities the deterministic core forbids itself from doing
live here: ``os.path.realpath`` path-fact resolution, per-call nonces and the
session key from ``secrets``, and the opaque FFI handle lifecycle.
"""

from __future__ import annotations

import ctypes
import functools
import hashlib
import inspect
import json
import os
import secrets
import threading
import time

from ._ffi import Ffi

__all__ = [
    "NanoWardenConfirmRequired",
    "NanoWardenDenied",
    "NanoWardenError",
    "Decision",
    "Session",
    "Warden",
]

PATH_FIELDS = ("path", "file", "dir", "directory", "target")

REASON_SUMMARIES = {
    "GW-001": "Tool not registered (denied by default).",
    "GW-002": "Tool is registered but disabled.",
    "GW-003": "Arguments violate the registered parameter schema.",
    "GW-004": "Unknown parameter field(s) in the call arguments.",
    "GW-005": "Parameter out of range.",
    "GW-006": "Untrusted source feeds a sensitive tool.",
    "GW-007": "Cross-channel data transfer needs confirmation.",
    "GW-008": "Sequence rule hit in the recent step window.",
    "GW-009": "A configured budget was exceeded.",
    "GW-010": "Human confirmation required.",
    "GW-011": "Confirmation timed out — not executed.",
    "GW-012": "Invalid confirmation token.",
    "GW-013": "Policy document invalid.",
    "GW-014": "Capability manifest missing — denied by default.",
    "GW-015": "Internal engine error.",
    "GW-016": "Engine unavailable — high-risk tools fail closed.",
    "GW-017": "Injection signal flagged (non-blocking).",
    "GW-018": "Outbound leak blocked.",
    "GW-019": "Decoy resource accessed — session quarantined.",
    "GW-020": "Dangerous command pattern blocked.",
    "GW-021": "Denied by policy.",
}


class NanoWardenError(RuntimeError):
    """Base error for NanoWarden binding failures."""

    def __init__(self, message, reason_code=None, error_code=None):
        super().__init__(message)
        self.message = message
        self.reason_code = reason_code
        self.error_code = error_code


class NanoWardenDenied(NanoWardenError):
    """Raised by ``@session.guard`` when a call is denied."""

    def __init__(self, reason_code, summary, decision):
        super().__init__(summary, reason_code=reason_code)
        self.reason_code = reason_code
        self.summary = summary
        self.decision = decision


class NanoWardenConfirmRequired(NanoWardenError):
    """Raised by ``@session.guard`` when human confirmation is required."""

    def __init__(self, challenge_id, decision, summary=None):
        if summary is None:
            summary = decision.summary if isinstance(decision, Decision) else "Human confirmation required."
        super().__init__(summary, reason_code="GW-010")
        self.challenge_id = challenge_id
        self.decision = decision
        self.summary = summary


def _summarize_reason(decision):
    reason = decision.get("reason") or {}
    code = reason.get("code")
    base = REASON_SUMMARIES.get(code or "", "Policy decision")
    detail = (reason.get("params") or {}).get("detail")
    tool = (decision.get("summary_facts") or {}).get("tool")
    if isinstance(detail, str) and detail:
        return "%s (%s): %s" % (base, tool, detail) if tool else "%s: %s" % (base, detail)
    if tool:
        return "%s (tool: %s)" % (base, tool)
    return base


class Decision:
    """Read-only view over one ``decision-v1`` object plus its audit entry."""

    def __init__(self, raw, audit_entry=None):
        self.raw = raw or {}
        self.raw_decision = self.raw
        self.audit_entry = audit_entry
        self.verdict = self.raw.get("verdict")
        reason = self.raw.get("reason") or {}
        self.reason = reason
        self.reason_code = reason.get("code")
        self.summary_facts = self.raw.get("summary_facts") or {}
        self.challenge = self.raw.get("challenge")
        self.flags = self.raw.get("flags") or []
        self.summary = _summarize_reason(self.raw)

    @property
    def causal_warning(self):
        context = self.summary_facts.get("causal_context")
        if not context:
            return None
        tool = self.summary_facts.get("tool", "?")
        return (
            "Causal warning: %s step(s) ago, untrusted input via %s entered this "
            "session -> the sensitive action `%s` is about to run."
            % (context.get("steps_ago"), context.get("recent_channel"), tool)
        )

    def __getitem__(self, key):
        return self.raw[key]

    def get(self, key, default=None):
        return self.raw.get(key, default)

    def to_dict(self):
        return dict(self.raw)


def _source_wire(source):
    mapping = {
        "trusted": "trusted",
        "semi": "semi",
        "semi_trusted": "semi",
        "untrusted": "untrusted",
    }
    try:
        return mapping[source]
    except KeyError:
        raise ValueError("unknown source %r (trusted|semi_trusted|untrusted)" % (source,))


def _lexical_fold(path):
    absolute = path.startswith("/")
    stack = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if stack and stack[-1] != "..":
                stack.pop()
            elif not absolute:
                stack.append("..")
        else:
            stack.append(segment)
    joined = os.sep.join(stack)
    return (os.sep + joined) if absolute else joined


def _resolve_one(raw):
    if not isinstance(raw, str) or not raw:
        return None
    if raw == "~" or raw.startswith("~/"):
        expanded = os.path.expanduser(raw)
    else:
        expanded = raw
    folded = _lexical_fold(expanded)
    if not os.path.isabs(folded):
        try:
            folded = os.path.join(os.getcwd(), folded)
        except OSError:
            return None
    ancestor = folded
    suffix = []
    while not os.path.exists(ancestor):
        head, tail = os.path.split(ancestor)
        if not tail or head == ancestor:
            return None
        suffix.append(tail)
        ancestor = head
    try:
        real = os.path.realpath(ancestor)
    except OSError:
        return None
    resolved = real
    for part in reversed(suffix):
        resolved = os.path.join(resolved, part)
    return resolved


def _collect_strings(value, out):
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_strings(item, out)


def resolve_path_facts(args):
    """Build immutable ``ResolvedPath`` facts for path-shaped arguments."""
    facts = []
    if not isinstance(args, dict):
        return facts
    for key, value in args.items():
        if key not in PATH_FIELDS:
            continue
        raws = []
        _collect_strings(value, raws)
        for raw in raws:
            resolved = _resolve_one(raw)
            if resolved is not None:
                facts.append({"path": raw, "resolved": resolved})
    return facts


def _tool_args_from_call(func, args, kwargs):
    """Derive the tool arguments dict from a decorated function call.

    A single parameter receiving a dict is treated as the tool-arg object;
    otherwise parameter names are bound to the passed values.
    """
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


class Session:
    """Opaque FFI session handle with ergonomic host helpers."""

    def __init__(self, warden, handle, session_id):
        self._warden = warden
        self._handle = handle
        self.session_id = session_id
        self.principal = warden.principal
        self.closed = False

    def _require_handle(self):
        if self.closed or not self._handle:
            raise NanoWardenError("session is closed")
        return self._handle

    def _ctx(self):
        return {
            "now_ms": int(time.time() * 1000),
            "nonce_hex": secrets.token_hex(16),
            "session_key_hex": self._warden.session_key_hex,
        }

    def _evaluate(self, event):
        payload = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ctx_payload = json.dumps(self._ctx(), separators=(",", ":")).encode("utf-8")
        with self._warden._lock:
            handle = self._require_handle()
            ptr = self._warden._ffi.lib.nw_session_evaluate(
                handle,
                self._warden._engine,
                ctx_payload,
                len(ctx_payload),
                payload,
                len(payload),
            )
            result = self._warden._ffi.take_json(ptr)
        if not result.get("ok"):
            error = result.get("error") or {}
            raise NanoWardenError(
                error.get("message", "evaluation failed"),
                reason_code=error.get("reason_code"),
                error_code=error.get("code"),
            )
        return Decision(result.get("decision") or {}, result.get("audit_entry"))

    def evaluate_tool_call(
        self,
        tool,
        args=None,
        source="trusted",
        confirm_token=None,
        channel="LocalUser",
        resolved_paths=None,
    ):
        tool_args = {} if args is None else args
        if resolved_paths is None:
            resolved_paths = resolve_path_facts(tool_args)
        event = {
            "type": "tool_call",
            "session": self.session_id,
            "principal": self.principal,
            "tool": tool,
            "args": tool_args,
            "source": _source_wire(source),
            "channel": channel,
        }
        if resolved_paths:
            event["resolved_paths"] = resolved_paths
        if confirm_token is not None:
            event["confirm_token"] = confirm_token
        return self._evaluate(event)

    def record_tool_result(
        self,
        tool,
        text_or_digest,
        source="semi_trusted",
        scan_findings=None,
        ok=True,
        data_class="public",
        channel="ToolReturn",
    ):
        if isinstance(text_or_digest, (bytes, bytearray)):
            digest = hashlib.sha256(bytes(text_or_digest)).hexdigest()
        else:
            text = str(text_or_digest)
            if len(text) == 64 and all(c in "0123456789abcdefABCDEF" for c in text):
                digest = text.lower()
            else:
                digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        event = {
            "type": "tool_result",
            "session": self.session_id,
            "source": _source_wire(source),
            "channel": channel,
            "tool": tool,
            "ok": bool(ok),
            "data_class": data_class,
            "content_digest": digest,
        }
        if scan_findings:
            event["scan_findings"] = scan_findings
        return self._evaluate(event)

    def guard(self, tool_name, fn=None):
        """Decorator: gate calls to ``fn`` through the Warden before running.

        Allowed calls run ``fn`` and return its value; denied calls raise
        :class:`NanoWardenDenied`; confirmation-required calls raise
        :class:`NanoWardenConfirmRequired`.
        """

        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                tool_args = _tool_args_from_call(func, args, kwargs)
                decision = self.evaluate_tool_call(tool_name, tool_args)
                if decision.verdict in ("allow", "allow_flagged"):
                    return func(*args, **kwargs)
                if decision.verdict == "need_confirm":
                    challenge_id = (decision.challenge or {}).get("challenge_id")
                    raise NanoWardenConfirmRequired(challenge_id, decision)
                raise NanoWardenDenied(
                    decision.reason_code or "GW-021", decision.summary, decision
                )

            return wrapper

        if fn is None:
            return decorator
        return decorator(fn)

    def export_state(self):
        with self._warden._lock:
            handle = self._require_handle()
            ptr = self._warden._ffi.lib.nw_session_export_json(handle)
            return self._warden._ffi.take_text(ptr)

    def close(self):
        """Idempotent session release (no double-free)."""
        with self._warden._lock:
            if self._handle:
                self._warden._ffi.lib.nw_session_free(self._handle)
                self._handle = None
            self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class Warden:
    """Engine handle + sessions over the frozen NanoWarden C ABI."""

    def __init__(self, ffi, engine, principal="device-owner"):
        self._ffi = ffi
        self._engine = engine
        self._closed = False
        self.principal = principal
        self.session_key_hex = secrets.token_hex(32)
        self._sessions = []
        self._lock = threading.RLock()

    @classmethod
    def from_files(cls, policy_path, registry_path, lib_path=None, principal="device-owner"):
        ffi = Ffi(lib_path)
        # Embed the raw document text so the Rust strict parser sees (and
        # rejects) duplicate keys / non-finite numbers verbatim.
        with open(policy_path, "r", encoding="utf-8") as handle:
            policy_text = handle.read()
        with open(registry_path, "r", encoding="utf-8") as handle:
            registry_text = handle.read()
        bundle = (
            '{"policies":[' + policy_text + '],"registry":' + registry_text + "}"
        ).encode("utf-8")
        out_err = ctypes.c_void_p()
        engine = ffi.lib.nw_engine_new(bundle, len(bundle), ctypes.byref(out_err))
        if not engine:
            error = ffi.take_error(out_err.value)
            raise NanoWardenError(
                error.get("message", "engine init failed"),
                reason_code=error.get("reason_code"),
                error_code=error.get("code"),
            )
        return cls(ffi, engine, principal=principal)

    def version(self):
        return self._ffi.version()

    def new_session(self, session_id="default"):
        session_bytes = str(session_id).encode("utf-8")
        out_err = ctypes.c_void_p()
        with self._lock:
            if self._closed:
                raise NanoWardenError("warden is closed")
            handle = self._ffi.lib.nw_session_new(
                self._engine, session_bytes, len(session_bytes), ctypes.byref(out_err)
            )
            if not handle:
                error = self._ffi.take_error(out_err.value)
                raise NanoWardenError(
                    error.get("message", "session create failed"),
                    reason_code=error.get("reason_code"),
                    error_code=error.get("code"),
                )
            session = Session(self, handle, str(session_id))
            self._sessions.append(session)
            return session

    def import_session(self, blob):
        if isinstance(blob, dict):
            blob = json.dumps(blob, separators=(",", ":"), ensure_ascii=False)
        data = blob.encode("utf-8")
        out_err = ctypes.c_void_p()
        with self._lock:
            if self._closed:
                raise NanoWardenError("warden is closed")
            handle = self._ffi.lib.nw_session_import_json(
                self._engine, data, len(data), ctypes.byref(out_err)
            )
            if not handle:
                error = self._ffi.take_error(out_err.value)
                raise NanoWardenError(
                    error.get("message", "session import failed"),
                    reason_code=error.get("reason_code"),
                    error_code=error.get("code"),
                )
            session = Session(self, handle, "imported")
            self._sessions.append(session)
            return session

    def verify_audit_chain(self, entries):
        payload = json.dumps(entries, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ptr = self._ffi.lib.nw_replay_verify(payload, len(payload))
        result = self._ffi.take_json(ptr)
        if not result.get("ok"):
            error = result.get("error") or {}
            raise NanoWardenError(
                error.get("message", "verify failed"),
                reason_code=error.get("reason_code"),
                error_code=error.get("code"),
            )
        return {
            "valid": bool(result.get("chain_valid")),
            "broken_at": result.get("broken_at"),
        }

    def close(self):
        """Idempotent engine + session release (safe to call twice)."""
        with self._lock:
            if self._closed:
                return
            for session in self._sessions:
                session.close()
            if self._engine:
                self._ffi.lib.nw_engine_free(self._engine)
                self._engine = None
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass
