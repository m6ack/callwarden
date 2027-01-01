# OS sandbox execution (`warden run --sandbox`)

Give a local agent command a kernel-enforced cage without containers:
`warden run --sandbox` executes one command under macOS Seatbelt or Linux
Bubblewrap with NanoWarden's fixed posture — reads open, credential
surfaces and `.env*` files closed, writes closed except the directories you
declare, network closed except loopback. Fail-closed: without a usable
sandbox binary the command refuses to run, never falls back to bare
execution.

```console
$ warden run --sandbox --write-dir /tmp/claw-out -- sh -c 'echo ok > /tmp/claw-out/result.txt'
$ warden run --sandbox --write-dir /tmp/claw-out -- python3 agent_task.py
$ warden run --sandbox --dry-run --write-dir /tmp/claw-out -- df -h   # print the plan only
```

## Rules the kernel enforces

| Dimension | Posture |
|---|---|
| Reads | system/runtime readable; `~/.ssh`, `~/.aws`, `~/.gnupg` and every `.env*` file (any directory, including your write dirs) are denied |
| Writes | denied everywhere except the declared `--write-dir`s (canonicalized, so `/tmp` ↔ `/private/tmp` aliases behave) and `/dev/null` |
| Network | denied except loopback (`Connection refused` instead of `Operation not permitted`); `--allow-net` lifts it |
| Arguments | `--write-dir` reuses the Task Cage validator — no `/`, no `~`, no globs, no `..`, no `.ssh`/`.aws`/`.gnupg`/`.env` targets |
| Failure | missing `sandbox-exec`/`bwrap`, unsupported OS, or a bad flag is a hard error (exit 1/2), never a bare run |

## Platform support

| Platform | Mechanism | Install |
|---|---|---|
| macOS 12+ | Seatbelt via `/usr/bin/sandbox-exec` | built in — nothing to install |
| Linux | Bubblewrap (`bwrap`): `--ro-bind / /`, writable re-bind per write dir, empty tmpfs over `~/.ssh`/`~/.aws`/`~/.gnupg`, `--unshare-net`, `--die-with-parent` | `apt install bubblewrap` / `dnf install bubblewrap` |
| Windows | no native kernel sandbox in v1.4 | run inside WSL2 or a container; the command fails closed otherwise |

## Pairing with the Task Cage

`warden cage add-dir` controls what the *policy* allows an agent to write;
`warden run --sandbox --write-dir` controls what the *kernel* allows a
subprocess to write. Use both for grunt work: the cage authorizes the
agent's `write` tool calls, and the same directory passed to `--sandbox`
keeps whatever the agent shells out to inside the same fence.

```console
$ warden cage add-dir ~/claw-work/out
$ warden run --sandbox --write-dir ~/claw-work/out -- bash /tmp/agent_generated.sh
```

## Limitations

- macOS Seatbelt is not a security boundary against the root user, and
  sandbox-exec profiles are string rules — audit the plan with `--dry-run`
  before trusting a run.
- Bubblewrap requires unprivileged user namespaces; some hardened distros
  disable them (`sysctl kernel.unprivileged_userns_clone`).
- v1.4 has no Windows-native sandbox; the command fails closed there.
- The sandbox fences processes, not model text — pair it with the NanoWarden
  policy engine (the OpenClaw probe or the MCP gateway) for action-layer
  decisions.
