"""CallWarden Python binding — zero-dependency ctypes wrapper over the frozen
``cw_*`` C ABI (callwarden.h).

Quick start::

    from callwarden import Warden, CallWardenDenied

    with Warden.from_files("policy.json", "registry.json") as warden:
        session = warden.new_session("my-session")
        decision = session.evaluate_tool_call("get_weather", {"city": "Hangzhou"})
"""

from ._ffi import Ffi, find_library
from .client import (
    CallWardenConfirmRequired,
    CallWardenDenied,
    CallWardenError,
    Decision,
    Session,
    Warden,
    resolve_path_facts,
)

__version__ = "0.2.0"

__all__ = [
    "CallWardenConfirmRequired",
    "CallWardenDenied",
    "CallWardenError",
    "Decision",
    "Ffi",
    "Session",
    "Warden",
    "__version__",
    "find_library",
    "resolve_path_facts",
    "version",
]


def version(lib_path=None):
    """Return the CallWarden engine version from ``cw_version``."""
    return Ffi(lib_path).version()
