"""ctypes loader for the frozen NanoWarden C ABI (`nw_*`, nanowarden.h).

Zero pip dependencies: only the Python standard library is used. The
dynamic library is located via ``NANOWARDEN_LIB`` (or an explicit
``lib_path``), then ``target/release`` and ``target/debug`` of the repository
checkout, and finally the directory next to this package.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
from pathlib import Path

__all__ = ["Ffi", "find_library"]


def _candidate_names():
    if sys.platform == "darwin":
        return ["libnanowarden_ffi.dylib"]
    if os.name == "nt":
        return ["nanowarden_ffi.dll", "libnanowarden_ffi.dll"]
    return ["libnanowarden_ffi.so"]


def _candidate_paths():
    names = _candidate_names()
    here = Path(__file__).resolve()
    candidates = []
    # Repository checkout layout: <repo>/bindings/python/nanowarden/_ffi.py
    parents = here.parents
    repo_root = parents[3] if len(parents) > 3 else None
    if repo_root is not None:
        for profile in ("release", "debug"):
            for name in names:
                candidates.append(repo_root / "target" / profile / name)
    for name in names:
        candidates.append(here.parent / name)
    return candidates


def find_library(lib_path=None):
    """Return the absolute path of the NanoWarden FFI shared library."""
    explicit = lib_path or os.environ.get("NANOWARDEN_LIB")
    if explicit:
        candidate = Path(explicit).expanduser()
        if not candidate.is_file():
            raise FileNotFoundError(
                "NanoWarden FFI library not found at %s (NANOWARDEN_LIB)" % candidate
            )
        return str(candidate)
    candidates = _candidate_paths()
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    searched = ", ".join(str(path) for path in candidates)
    raise FileNotFoundError(
        "NanoWarden FFI library not found. Run `cargo build -p nanowarden-ffi` "
        "or set NANOWARDEN_LIB. Searched: %s" % searched
    )


class Ffi:
    """Thin ctypes wrapper around the frozen ``nw_*`` symbols."""

    def __init__(self, lib_path=None):
        self.path = find_library(lib_path)
        self.lib = ctypes.CDLL(self.path)
        self._configure()

    def _configure(self):
        lib = self.lib
        lib.nw_version.restype = ctypes.c_char_p
        lib.nw_version.argtypes = []
        lib.nw_free_string.restype = None
        lib.nw_free_string.argtypes = [ctypes.c_void_p]
        lib.nw_engine_new.restype = ctypes.c_void_p
        lib.nw_engine_new.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.nw_engine_free.restype = None
        lib.nw_engine_free.argtypes = [ctypes.c_void_p]
        lib.nw_session_new.restype = ctypes.c_void_p
        lib.nw_session_new.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.nw_session_free.restype = None
        lib.nw_session_free.argtypes = [ctypes.c_void_p]
        lib.nw_session_evaluate.restype = ctypes.c_void_p
        lib.nw_session_evaluate.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.nw_session_export_json.restype = ctypes.c_void_p
        lib.nw_session_export_json.argtypes = [ctypes.c_void_p]
        lib.nw_session_import_json.restype = ctypes.c_void_p
        lib.nw_session_import_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.nw_replay_verify.restype = ctypes.c_void_p
        lib.nw_replay_verify.argtypes = [ctypes.c_char_p, ctypes.c_size_t]

    def version(self):
        """Static ``nw_version`` string (never freed)."""
        raw = self.lib.nw_version()
        return raw.decode("utf-8") if raw else ""

    def free(self, ptr):
        if ptr:
            self.lib.nw_free_string(ptr)

    def _read_text(self, ptr):
        raw = ctypes.cast(ptr, ctypes.c_char_p).value
        return (raw or b"").decode("utf-8")

    def take_json(self, ptr):
        """Copy a Rust-allocated JSON string and always free it."""
        if not ptr:
            raise RuntimeError("NanoWarden ABI returned NULL instead of JSON")
        try:
            return json.loads(self._read_text(ptr))
        finally:
            self.lib.nw_free_string(ptr)

    def take_text(self, ptr):
        """Copy a Rust-allocated text string and always free it."""
        if not ptr:
            raise RuntimeError("NanoWarden ABI returned NULL instead of text")
        try:
            return self._read_text(ptr)
        finally:
            self.lib.nw_free_string(ptr)

    def take_error(self, err_ptr):
        """Parse and free an ``out_err_json`` pointer; never raises."""
        if not err_ptr:
            return {
                "code": 4,
                "reason_code": "GW-015",
                "message": "NanoWarden ABI returned NULL error",
            }
        try:
            data = json.loads(self._read_text(err_ptr))
            return data.get("error", data)
        except Exception:  # pragma: no cover - defensive only
            return {"code": 4, "reason_code": "GW-015", "message": "unparseable ABI error"}
        finally:
            self.lib.nw_free_string(err_ptr)
