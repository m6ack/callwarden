"""NanoWarden Python binding — zero-dependency ctypes wrapper over the frozen
``nw_*`` C ABI (nanowarden.h).

Quick start::

    from nanowarden import Warden, NanoWardenDenied

    with Warden.from_files("policy.json", "registry.json") as warden:
        session = warden.new_session("my-session")
        decision = session.evaluate_tool_call("get_weather", {"city": "Hangzhou"})
"""

from ._ffi import Ffi, find_library
from .client import (
    NanoWardenConfirmRequired,
    NanoWardenDenied,
    NanoWardenError,
    Decision,
    Session,
    Warden,
    resolve_path_facts,
)

__version__ = "1.4.0"

__all__ = [
    "NanoWardenConfirmRequired",
    "NanoWardenDenied",
    "NanoWardenError",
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
    """Return the NanoWarden engine version from ``nw_version``."""
    return Ffi(lib_path).version()
