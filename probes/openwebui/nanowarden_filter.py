"""NanoWarden native probe for Open WebUI (FR-PROBE-01/12).

title: NanoWarden Guard
author: NanoWarden contributors
version: 1.3.0

A zero-dependency Open WebUI Filter plugin that mounts the NanoWarden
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
  (``bindings/python/`` → frozen ``nw_*`` C ABI) and returns a structured
  verdict (allow / deny / need_confirm / fail-closed ``GW-016`` when the
  engine is unavailable for high-risk tools);
* ``verify_integrity(paths, baseline)`` — SHA-256 baseline and drift check
  for prompt / plugin / skill directories (added, deleted, modified).

The probe contains no policy logic of its own; verdicts come from the
NanoWarden C ABI via ``bindings/python``. Python 3.9+, standard library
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
    from nanowarden import NanoWardenError, Warden
except Exception as _binding_error:  # engine unavailable → fail closed for high risk
    NanoWardenError = Exception  # type: ignore[assignment,misc]
    Warden = None
    _BINDING_IMPORT_ERROR = str(_binding_error)
else:
    _BINDING_IMPORT_ERROR = ""


LEAK_PLACEHOLDER = "[BLOCKED: outbound leak redacted]"
PII_PLACEHOLDER = "[BLOCKED: outbound PII redacted]"

DEFAULT_PROTECTED_PATHS = [
    "MEMORY.md",
    "AGENTS.md",
    "SOUL.md",
    "memory/",
    "skills/",
    "prompts/",
]

PROTECTED_WRITE_PRESCAN_HOW_TO_FIX = (
    "This write targets a protected skill/memory path and its content contains "
    "prompt-injection signals (GW-017). Do not write it; review the content and "
    "the source of the request."
)
PROTECTED_WRITE_CONFIRM_SUMMARY = (
    "Protected skill/memory write requires explicit user confirmation before it is written."
)

_T2S_MAP = {20358: 26469, 20418: 31995, 20491: 20010, 20497: 20204, 20633: 22791, 20659: 20256, 20729: 20215, 20740: 20159, 20818: 20799, 20839: 20869, 20874: 20876, 21029: 21035, 21034: 21024, 21063: 21017, 21127: 21095, 21129: 21016, 21205: 21160, 21209: 21153, 21295: 27719, 21312: 21306, 21555: 21556, 21729: 21592, 21839: 38382, 21855: 21551, 21934: 21333, 21966: 21527, 22283: 22269, 22290: 22253, 22291: 22278, 22294: 22270, 22519: 25191, 22577: 25253, 22580: 22330, 22602: 22359, 22750: 22351, 22781: 23551, 23416: 23398, 23526: 23454, 23531: 20889, 23542: 23453, 23559: 23558, 23563: 23547, 23565: 23545, 23566: 23548, 23652: 23618, 24107: 24072, 24115: 36134, 24171: 24110, 24235: 24211, 24257: 21397, 24307: 21381, 24373: 24352, 24460: 21518, 24478: 20174, 24489: 22797, 24801: 24694, 24859: 29233, 24950: 24198, 24977: 20973, 25014: 24518, 25033: 24212, 25138: 25103, 25142: 25143, 25563: 25442, 25802: 20987, 25818: 25454, 25885: 25668, 25943: 36133, 25976: 25968, 26044: 20110, 26178: 26102, 26283: 26242, 26360: 20070, 26371: 20250, 26481: 19996, 26781: 26465, 26954: 26472, 26989: 19994, 27138: 20048, 27155: 27004, 27161: 26631, 27171: 26679, 27193: 26641, 27231: 26426, 27284: 26723, 27298: 26816, 27402: 26435, 27489: 27426, 27506: 23681, 27683: 27668, 27794: 27809, 27945: 27844, 28092: 20937, 28136: 20928, 28187: 20943, 28204: 27979, 28271: 27748, 28310: 20934, 28331: 28201, 28500: 27905, 28629: 28287, 28687: 27983, 28771: 28286, 28858: 20026, 28961: 26080, 29105: 28909, 29128: 28783, 29151: 33829, 29242: 29239, 29694: 29616, 29872: 29615, 29986: 20135, 30059: 30011, 30274: 30103, 30332: 21457, 30436: 30424, 30906: 30830, 30908: 30721, 31150: 31036, 31237: 31246, 31281: 31216, 31558: 31508, 31680: 33410, 31805: 31614, 31806: 24088, 31811: 31726, 31844: 31614, 32005: 32418, 32025: 32440, 32026: 32423, 32080: 32467, 32097: 32476, 32102: 32473, 32113: 32479, 32129: 32465, 32147: 32463, 32160: 32511, 32178: 32593, 32218: 32447, 32232: 32534, 32291: 21439, 32302: 32553, 32350: 32469, 32363: 31995, 32380: 32487, 32396: 32493, 32722: 20064, 32862: 38395, 32879: 32852, 32882: 22768, 32887: 32844, 32893: 21548, 33126: 33041, 33274: 21488, 33287: 19982, 33775: 21326, 33836: 19975, 33865: 21494, 33995: 30422, 34253: 34013, 34277: 33647, 34399: 21495, 34662: 34430, 34722: 33639, 34907: 21355, 35023: 37324, 35036: 34917, 35041: 37324, 35069: 21046, 35079: 22797, 35122: 35044, 35215: 35268, 35222: 35270, 35242: 20146, 35258: 35273, 35261: 35272, 35264: 35266, 35338: 35759, 35352: 35760, 35373: 35774, 35380: 35785, 35386: 35786, 35387: 27880, 35422: 35789, 35430: 35797, 35433: 35799, 35441: 35805, 35468: 24535, 35469: 35748, 35486: 35821, 35492: 35823, 35498: 35828, 35506: 35838, 35531: 35831, 35611: 35762, 35613: 35874, 35657: 35777, 35695: 35793, 35703: 25252, 35712: 35835, 35722: 21464, 35731: 35753, 35920: 20016, 35948: 29482, 36008: 36135, 36020: 36149, 36023: 20080, 36024: 36151, 36027: 36153, 36028: 36148, 36032: 36154, 36039: 36164, 36067: 21334, 36076: 36134, 36249: 36213, 36554: 36710, 36617: 36733, 36635: 36742, 36664: 36755, 36681: 36716, 36889: 36825, 36899: 36830, 36913: 21608, 36914: 36827, 36938: 28216, 36939: 36816, 36942: 36807, 36958: 36882, 36996: 36824, 37002: 36793, 37109: 37038, 37129: 20065, 37291: 21307, 37292: 37233, 37504: 38134, 37610: 38138, 37636: 24405, 37666: 38065, 37679: 38169, 37749: 38190, 37782: 38145, 37806: 38215, 37832: 38142, 38000: 38053, 38263: 38271, 38272: 38376, 38281: 38381, 38283: 24320, 38291: 38388, 38364: 20851, 38515: 38472, 38555: 38469, 38577: 38544, 38617: 21452, 38620: 26434, 38622: 40481, 38651: 30005, 38911: 21709, 38913: 39029, 38917: 39033, 38957: 22836, 38971: 39057, 38988: 39064, 38989: 39069, 39023: 26174, 39080: 39118, 39131: 39134, 39151: 39277, 39154: 39278, 39192: 20313, 39208: 39302, 39438: 39569, 39511: 39564, 39636: 20307, 39770: 40060, 40165: 40479, 40232: 40493, 40573: 30416, 40599: 20029, 40613: 40614, 40629: 38754, 40636: 20040, 40643: 40644, 40670: 28857}
_PII_PHONE_RE = re.compile(r"(?<![0-9A-Za-z])1[3-9][0-9]{9}(?![0-9A-Za-z])")
_PII_ID_RE = re.compile(
    r"(?<![0-9A-Za-z])[1-9][0-9]{5}(?:19|20)[0-9]{2}"
    r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx](?![0-9A-Za-z])"
)
_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"
_WRITE_TOOL_RE = re.compile(
    r"(?:^|[_\-\s])(?:write|edit|update|save|create|append|delete|remove|rename|move|patch|overwrite|store|remember|forget)s?(?:[_\-\s]|$)",
    re.IGNORECASE,
)
_WRITE_TOOL_PREFIX_RE = re.compile(
    r"^(?:write|edit|update|save|create|append|delete|remove|rename|move|patch|overwrite|store|remember)",
    re.IGNORECASE,
)
_PATH_ARG_KEYS = (
    "path",
    "file_path",
    "filepath",
    "file",
    "target_path",
    "target",
    "destination",
    "dest",
    "filename",
    "file_name",
)


def _id_checksum_ok(candidate):
    if len(candidate) != 18:
        return False
    total = 0
    for index, weight in enumerate(_ID_WEIGHTS):
        ch = candidate[index]
        if not ("0" <= ch <= "9"):
            return False
        total += (ord(ch) - 48) * weight
    return candidate[17].upper() == _ID_CHECK[total % 11]


def _fold_traditional(text):
    return "".join(chr(_T2S_MAP.get(ord(ch), ord(ch))) for ch in text)


def _is_write_tool(tool):
    name = str(tool or "")
    return bool(_WRITE_TOOL_RE.search(name) or _WRITE_TOOL_PREFIX_RE.search(name))


def _extract_target_path(args):
    if not isinstance(args, dict):
        return None
    for key in _PATH_ARG_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _matches_protected_path(raw_path, patterns):
    if not raw_path:
        return False
    normalized = str(raw_path).replace("\\", "/").lstrip("./").lower()
    segments = [part for part in normalized.split("/") if part]
    base = segments[-1] if segments else ""
    for raw_pattern in patterns or ():
        pattern = str(raw_pattern or "").replace("\\", "/").lstrip("./").lower()
        if not pattern:
            continue
        if "*" in pattern:
            import fnmatch

            if fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(base, pattern):
                return True
            continue
        if pattern.endswith("/"):
            segment = pattern.rstrip("/")
            if segment in segments or normalized.startswith(pattern):
                return True
            continue
        if "/" in pattern:
            if normalized == pattern or normalized.endswith("/" + pattern) or normalized.startswith(pattern + "/"):
                return True
            continue
        if base == pattern or pattern in segments:
            return True
    return False


def _collect_strings(value, out):
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_strings(item, out)
    elif isinstance(value, list):
        for item in value:
            _collect_strings(item, out)


def protected_write_target(tool, args, patterns):
    """Return the protected target path when a write tool targets it."""
    if not _is_write_tool(tool):
        return None
    target = _extract_target_path(args)
    if not target or not _matches_protected_path(target, patterns):
        return None
    return target


def scan_write_content(args):
    """Pre-scan proposed write arguments for high-signal injection."""
    parts = []
    _collect_strings(args, parts)
    return scan_prompt("\n".join(parts))


SCHEDULED_CONFIRM_HOW_TO_FIX = (
    "Scheduled/unattended runs cannot request interactive confirmation; "
    "narrow the policy explicitly (allowlist/confirm policy or scope) or run "
    "the action from an interactive session."
)

HOW_TO_FIX = {
    "GW-006": "Do not pass untrusted content into a sensitive tool; ask the user to confirm explicitly.",
    "GW-010": "Ask the user to confirm the action on the confirmation card.",
    "GW-016": "Restore the NanoWarden engine / shared library, then retry high-risk calls.",
    "GW-017": "Review the flagged prompt; it only tightens the session, never allows.",
    "GW-018": "Remove sensitive key material from outbound content and rotate exposed secrets.",
    "GW-019": "Stop the agent, investigate how the honeypot was reached, then reset the session explicitly.",
    "GW-021": "Policy denied the call; add a narrow allow rule only if the call is legitimate.",
}

# High-signal prompt-injection patterns mirroring nanowarden-scan's core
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
    "protected_paths": list(DEFAULT_PROTECTED_PATHS),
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
        protected_paths: list = list(DEFAULT_PROTECTED_PATHS)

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
    stripped = "".join(
        ch
        for ch in normalized
        if ch not in ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060")
    )
    return _fold_traditional(stripped)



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
    if _PII_PHONE_RE.search(output):
        findings.append({"rule": "leak:pii-cn-mobile", "code": "GW-018"})
        output = _PII_PHONE_RE.sub(PII_PLACEHOLDER, output)

    def _redact_id(match):
        candidate = match.group(0)
        return PII_PLACEHOLDER if _id_checksum_ok(candidate) else candidate

    redacted_ids = _PII_ID_RE.sub(_redact_id, output)
    if redacted_ids != output:
        findings.append({"rule": "leak:pii-cn-id", "code": "GW-018"})
        output = redacted_ids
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
    """Open WebUI Filter class mounting the NanoWarden deterministic gate."""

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
        self._protected_paths = list(
            getattr(self.valves, "protected_paths", DEFAULT_PROTECTED_PATHS) or []
        )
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
        guarded_target = protected_write_target(
            tool, tool_args, self._protected_paths
        )
        if guarded_target:
            findings = scan_write_content(tool_args)
            if findings:
                return {
                    "blocked": True,
                    "verdict": "deny",
                    "reason_code": "GW-017",
                    "summary": (
                        "Write-time pre-scan blocked a protected skill/memory "
                        "write: prompt-injection signals detected."
                    ),
                    "challenge_id": None,
                    "causal_warning": None,
                    "how_to_fix": PROTECTED_WRITE_PRESCAN_HOW_TO_FIX,
                    "flags": ["GW-017"],
                    "protected_write": {
                        "protected_path": guarded_target,
                        "pre_scan_blocked": True,
                    },
                    "pre_scan": {"protected_path": guarded_target, "findings": findings},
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
        if decision.verdict in ("allow", "allow_flagged") and guarded_target:
            # Clean write to a protected skill/memory path: force explicit
            # confirmation (never a bare allow).
            trigger = str(trigger_source or "interactive").strip().lower()
            protected = {
                "blocked": True,
                "verdict": "need_confirm",
                "reason_code": "GW-010",
                "summary": (
                    "Scheduled/unattended run cannot request interactive "
                    "confirmation — blocked (fail-closed)."
                    if trigger == "scheduled"
                    else PROTECTED_WRITE_CONFIRM_SUMMARY
                ),
                "challenge_id": None,
                "causal_warning": decision.causal_warning,
                "audit_entry": decision.audit_entry,
                "how_to_fix": (
                    SCHEDULED_CONFIRM_HOW_TO_FIX
                    if trigger == "scheduled"
                    else HOW_TO_FIX["GW-010"]
                ),
                "protected_write": {
                    "protected_path": guarded_target,
                    "forced_confirm": True,
                },
            }
            if trigger == "scheduled":
                protected["trigger_source"] = "scheduled"
                protected["unattended_blocked"] = True
            return protected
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
