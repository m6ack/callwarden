# CallWarden Node.js binding

Zero-dependency ESM binding (Node 20+) for the CallWarden deterministic gate.

- **Default `transport: "pipe"`** — spawns the local `warden eval-pipe` child
  process (built from `crates/callwarden-cli`) and exchanges newline-delimited
  JSON over stdin/stdout. No network port is opened (ADR-0005).
- **Optional `transport: "ffi"` hook** — hosts with the optional `koffi`
  package can call `loadKoffiHook()` and bind the frozen `cw_*` C ABI from
  `crates/callwarden-ffi/include/callwarden.h` directly.

```js
import { Warden, CallWardenDenied } from "callwarden";

const warden = Warden.fromFiles({
  policyPath: "policies/personal-assistant-v1.json",
  registryPath: "policies/personal-assistant-registry.example.json",
});
const session = warden.newSession("my-session");
const decision = await session.evaluateToolCall("get_weather", { city: "Hangzhou" });
await warden.close();
```

Build the CLI and run the built-in `node:test` suite from the repository root:

```console
$ cargo build --release -p callwarden-cli
$ node --test bindings/node/test/callwarden.test.mjs
$ node bindings/node/examples/quickstart_15loc.mjs
```
