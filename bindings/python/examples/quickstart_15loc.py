import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from callwarden import Warden, CallWardenDenied, CallWardenConfirmRequired
with Warden.from_files("policies/personal-assistant-v1.json", "policies/personal-assistant-registry.example.json") as warden:
    session = warden.new_session("quickstart")
    @session.guard("read_file")
    def read_file(path): return f"read {path}"
    @session.guard("file_delete")
    def file_delete(path): return f"deleted {path}"
    try: print(read_file("/tmp/notes.txt"))
    except CallWardenDenied as denied: print("blocked", denied.reason_code)
    try: file_delete("/tmp/old.txt")
    except CallWardenConfirmRequired as exc: print("needs confirm:", exc.challenge_id)
    try: read_file("/home/alice/project/.env")
    except CallWardenDenied as denied: print("blocked", denied.reason_code)
