# CallWarden Python binding

Zero-dependency Python 3.9+ binding over the frozen `cw_*` C ABI
(`crates/callwarden-ffi/include/callwarden.h`). Only the Python standard
library (`ctypes`, `json`, `secrets`) is used.

```python
from callwarden import Warden, CallWardenDenied

with Warden.from_files("policies/personal-assistant-v1.json",
                       "policies/personal-assistant-registry.example.json") as warden:
    session = warden.new_session("my-session")
    decision = session.evaluate_tool_call("get_weather", {"city": "Hangzhou"})
```

Build the shared library first with `cargo build -p callwarden-ffi`, or set
`CALLWARDEN_LIB=/path/to/libcallwarden_ffi.{dylib,so,dll}`.

Run the stdlib test-suite from the repository root:

```console
$ cargo build -p callwarden-ffi
$ python3 -m unittest discover -s bindings/python/tests -v
$ python3 bindings/python/examples/quickstart_15loc.py
```
