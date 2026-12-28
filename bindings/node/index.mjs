// CallWarden Node.js binding — zero external dependencies, ESM, Node 20+.
//
// Default transport: `pipe` — spawns the local `warden eval-pipe` child
// process and speaks newline-delimited JSON over stdin/stdout. No network
// port is ever opened (ADR-0005: no resident daemon).
//
// Optional transport hook: `ffi` — hosts that have the optional `koffi`
// package may call `loadKoffiHook(libPath)` and bind the frozen `cw_*`
// symbols directly (see crates/callwarden-ffi/include/callwarden.h).

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const PATH_FIELDS = new Set(["path", "file", "dir", "directory", "target"]);

export const REASON_SUMMARIES = {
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
};

export class CallWardenError extends Error {
  constructor(message, { reasonCode = null, errorCode = null } = {}) {
    super(message);
    this.name = "CallWardenError";
    this.reasonCode = reasonCode;
    this.errorCode = errorCode;
  }
}

export class CallWardenDenied extends CallWardenError {
  constructor(reasonCode, summary, decision) {
    super(summary, { reasonCode });
    this.name = "CallWardenDenied";
    this.summary = summary;
    this.decision = decision;
  }
}

export class CallWardenConfirmRequired extends CallWardenError {
  constructor(challengeId, decision, summary = null) {
    super(summary ?? decision?.summary ?? "Human confirmation required.", {
      reasonCode: "GW-010",
    });
    this.name = "CallWardenConfirmRequired";
    this.challengeId = challengeId;
    this.decision = decision;
    this.summary = summary ?? decision?.summary ?? "Human confirmation required.";
  }
}

function summarizeReason(decision) {
  const reason = decision?.reason ?? {};
  const code = reason.code;
  const base = REASON_SUMMARIES[code] ?? "Policy decision";
  const detail = reason.params?.detail;
  const tool = decision?.summary_facts?.tool;
  if (typeof detail === "string" && detail) {
    return tool ? `${base} (${tool}): ${detail}` : `${base}: ${detail}`;
  }
  return tool ? `${base} (tool: ${tool})` : base;
}

export class Decision {
  constructor(raw, auditEntry = null) {
    this.raw = raw ?? {};
    this.rawDecision = this.raw;
    this.auditEntry = auditEntry;
    this.verdict = this.raw.verdict;
    this.reason = this.raw.reason ?? {};
    this.reasonCode = this.reason.code ?? null;
    this.summaryFacts = this.raw.summary_facts ?? {};
    this.challenge = this.raw.challenge ?? null;
    this.flags = this.raw.flags ?? [];
    this.summary = summarizeReason(this.raw);
  }

  get causalWarning() {
    const context = this.summaryFacts.causal_context;
    if (!context) return null;
    const tool = this.summaryFacts.tool ?? "?";
    return (
      `Causal warning: ${context.steps_ago} step(s) ago, untrusted input via ` +
      `${context.recent_channel} entered this session -> the sensitive action ` +
      `\`${tool}\` is about to run.`
    );
  }
}

function mapSource(source) {
  switch (source) {
    case "trusted":
      return "trusted";
    case "semi":
    case "semi_trusted":
      return "semi";
    case "untrusted":
      return "untrusted";
    default:
      throw new RangeError(`unknown source ${JSON.stringify(source)} (trusted|semi_trusted|untrusted)`);
  }
}

function errorFromResponse(response) {
  const error = response?.error ?? {};
  return new CallWardenError(error.message ?? "CallWarden request failed", {
    reasonCode: error.reason_code ?? null,
    errorCode: error.code ?? null,
  });
}

// ─── host-side realpath facts (leaf may not exist yet) ──────────────────

function expandTilde(raw) {
  if (raw === "~" || raw.startsWith("~/") || (process.platform === "win32" && raw.startsWith("~\\"))) {
    return path.join(os.homedir(), raw.slice(1));
  }
  return raw;
}

function lexicalFold(input) {
  let raw = input;
  let prefix = "";
  if (process.platform === "win32") {
    raw = raw.replace(/\\/g, "/");
    const drive = raw.match(/^([A-Za-z]:)(\/|$)/);
    if (drive) {
      prefix = drive[1];
      raw = raw.slice(drive[1].length);
    }
  }
  const absolute = raw.startsWith("/");
  const stack = [];
  for (const segment of raw.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") {
      if (stack.length && stack[stack.length - 1] !== "..") stack.pop();
      else if (!absolute) stack.push("..");
    } else {
      stack.push(segment);
    }
  }
  let joined = stack.join("/");
  if (absolute) joined = "/" + joined;
  let out = prefix + joined;
  if (out === "") out = absolute ? "/" : ".";
  return process.platform === "win32" ? out.replace(/\//g, "\\") : out;
}

export function resolveOne(raw) {
  if (typeof raw !== "string" || raw === "") return null;
  const expanded = expandTilde(raw);
  let folded = lexicalFold(expanded);
  if (!path.isAbsolute(folded)) folded = path.join(process.cwd(), folded);
  let ancestor = folded;
  const suffix = [];
  while (!fs.existsSync(ancestor)) {
    const base = path.basename(ancestor);
    const parent = path.dirname(ancestor);
    if (!base || parent === ancestor) return null;
    suffix.unshift(base);
    ancestor = parent;
  }
  let real;
  try {
    real = fs.realpathSync(ancestor);
  } catch {
    return null;
  }
  return suffix.length ? path.join(real, ...suffix) : real;
}

export function resolvePathFacts(args) {
  const facts = [];
  if (!args || typeof args !== "object" || Array.isArray(args)) return facts;
  const collect = (value, out) => {
    if (typeof value === "string") out.push(value);
    else if (Array.isArray(value)) for (const item of value) collect(item, out);
  };
  for (const [key, value] of Object.entries(args)) {
    if (!PATH_FIELDS.has(key)) continue;
    const raws = [];
    collect(value, raws);
    for (const raw of raws) {
      const resolved = resolveOne(raw);
      if (resolved !== null) facts.push({ path: raw, resolved });
    }
  }
  return facts;
}

export function findWardenBinary(explicit = undefined) {
  if (explicit) return explicit;
  if (process.env.CALLWARDEN_WARDEN_BIN) return process.env.CALLWARDEN_WARDEN_BIN;
  const ext = process.platform === "win32" ? ".exe" : "";
  const repoRoot = path.resolve(HERE, "../..");
  const candidates = [
    path.join(repoRoot, "target", "release", `warden${ext}`),
    path.join(repoRoot, "target", "debug", `warden${ext}`),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return `warden${ext}`;
}

/**
 * Optional FFI transport hook (not used by the default zero-dependency
 * `pipe` transport). If the optional `koffi` package is installed, this
 * loads the CallWarden FFI shared library so a host can bind the frozen
 * `cw_*` symbols from `crates/callwarden-ffi/include/callwarden.h`:
 *   cw_version, cw_free_string, cw_engine_new/free,
 *   cw_session_new/free/evaluate/export_json/import_json, cw_replay_verify.
 */
export async function loadKoffiHook(libPath = undefined) {
  let koffi;
  try {
    koffi = await import("koffi");
  } catch {
    throw new CallWardenError(
      "optional `koffi` package is not installed; the default zero-dependency transport is \"pipe\""
    );
  }
  const target = libPath ?? process.env.CALLWARDEN_LIB ?? "";
  if (!target) {
    throw new CallWardenError("loadKoffiHook requires libPath or CALLWARDEN_LIB");
  }
  const lib = koffi.load(target);
  return { koffi, lib };
}

function deriveToolArgs(fn, args) {
  if (!args.length) return {};
  if (
    args.length === 1 &&
    args[0] !== null &&
    typeof args[0] === "object" &&
    !Array.isArray(args[0])
  ) {
    return { ...args[0] };
  }
  return {};
}

export class Session {
  constructor(warden, sessionId = "default", principal = warden.principal) {
    this.warden = warden;
    this.sessionId = sessionId;
    this.principal = principal;
    this.closed = false;
  }

  _assertOpen() {
    if (this.closed || this.warden.closed) {
      throw new CallWardenError("session or warden is closed");
    }
  }

  _ctx() {
    return {
      now_ms: Date.now(),
      nonce_hex: crypto.randomBytes(16).toString("hex"),
      session_key_hex: this.warden.sessionKeyHex,
    };
  }

  async _evaluate(event) {
    this._assertOpen();
    const response = await this.warden._request({ action: "evaluate", ctx: this._ctx(), event });
    if (!response.ok) throw errorFromResponse(response);
    return new Decision(response.decision, response.audit_entry);
  }

  async evaluateToolCall(tool, args = {}, options = {}) {
    const {
      source = "trusted",
      confirmToken = null,
      channel = "LocalUser",
      resolvedPaths = null,
    } = options;
    const resolved = resolvedPaths ?? resolvePathFacts(args);
    const event = {
      type: "tool_call",
      session: this.sessionId,
      principal: this.principal,
      tool,
      args,
      source: mapSource(source),
      channel,
    };
    if (resolved.length) event.resolved_paths = resolved;
    if (confirmToken !== null) event.confirm_token = confirmToken;
    return this._evaluate(event);
  }

  async recordToolResult(tool, textOrDigest, options = {}) {
    const {
      source = "semi_trusted",
      scanFindings = null,
      ok = true,
      dataClass = "public",
      channel = "ToolReturn",
    } = options;
    let digest;
    if (Buffer.isBuffer(textOrDigest)) {
      digest = crypto.createHash("sha256").update(textOrDigest).digest("hex");
    } else {
      const text = String(textOrDigest);
      digest = /^[0-9a-fA-F]{64}$/.test(text)
        ? text.toLowerCase()
        : crypto.createHash("sha256").update(text, "utf8").digest("hex");
    }
    const event = {
      type: "tool_result",
      session: this.sessionId,
      source: mapSource(source),
      channel,
      tool,
      ok: Boolean(ok),
      data_class: dataClass,
      content_digest: digest,
    };
    if (scanFindings && scanFindings.length) event.scan_findings = scanFindings;
    return this._evaluate(event);
  }

  guard(tool, fn) {
    const session = this;
    return async function guarded(...args) {
      const toolArgs = deriveToolArgs(fn, args);
      const decision = await session.evaluateToolCall(tool, toolArgs);
      if (decision.verdict === "allow" || decision.verdict === "allow_flagged") {
        return fn.apply(this, args);
      }
      if (decision.verdict === "need_confirm") {
        throw new CallWardenConfirmRequired(decision.challenge?.challenge_id ?? null, decision);
      }
      throw new CallWardenDenied(decision.reasonCode || "GW-021", decision.summary, decision);
    };
  }

  async exportState() {
    this._assertOpen();
    const response = await this.warden._request({ action: "export_state" });
    if (!response.ok) throw errorFromResponse(response);
    return response.state;
  }

  async importState(blob) {
    this._assertOpen();
    const state = typeof blob === "string" ? JSON.parse(blob) : blob;
    const response = await this.warden._request({ action: "import_state", state });
    if (!response.ok) throw errorFromResponse(response);
  }

  close() {
    this.closed = true;
  }
}

export class Warden {
  constructor({ child, principal = "device-owner" }) {
    this.child = child;
    this.principal = principal;
    this.sessionKeyHex = crypto.randomBytes(32).toString("hex");
    this.closed = false;
    this.stderrText = "";
    this._pending = [];
    this._queue = Promise.resolve();
    this._installReaders();
  }

  static fromFiles(options = {}) {
    const {
      policyPath,
      registryPath,
      wardenBin = undefined,
      auditLog = undefined,
      principal = "device-owner",
      transport = "pipe",
      env = {},
    } = options;
    if (!policyPath || !registryPath) {
      throw new CallWardenError("policyPath and registryPath are required");
    }
    if (transport !== "pipe") {
      throw new CallWardenError(
        "transport \"ffi\" is an optional koffi hook (see loadKoffiHook); the zero-dependency default is \"pipe\""
      );
    }
    const binary = findWardenBinary(wardenBin);
    const args = ["eval-pipe", "--policy", policyPath, "--registry", registryPath];
    if (auditLog) args.push("--audit-log", auditLog);
    const child = spawn(binary, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, ...env },
    });
    return new Warden({ child, principal });
  }

  _installReaders() {
    this.child.stderr.on("data", (chunk) => {
      this.stderrText += chunk.toString();
    });
    const rl = readline.createInterface({ input: this.child.stdout, crlfDelay: Infinity });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      const resolver = this._pending.shift();
      if (!resolver) return;
      try {
        resolver.resolve(JSON.parse(trimmed));
      } catch (error) {
        resolver.reject(new CallWardenError(`invalid eval-pipe response: ${error.message}`));
      }
    });
    this.child.on("error", (error) => {
      this._failAll(new CallWardenError(`warden spawn error: ${error.message}`));
    });
    this.child.on("exit", (code, signal) => {
      this.closed = true;
      this._failAll(
        new CallWardenError(
          `warden eval-pipe exited (code=${code}, signal=${signal}): ${this.stderrText.trim()}`
        )
      );
    });
  }

  _failAll(error) {
    const pending = this._pending;
    this._pending = [];
    for (const entry of pending) entry.reject(error);
  }

  _request(payload) {
    if (this.closed) {
      return Promise.reject(new CallWardenError("warden is closed"));
    }
    const run = () =>
      new Promise((resolve, reject) => {
        if (this.closed) {
          reject(new CallWardenError("warden is closed"));
          return;
        }
        this._pending.push({ resolve, reject });
        this.child.stdin.write(`${JSON.stringify(payload)}\n`, () => {});
      });
    const result = this._queue.then(run, run);
    this._queue = result.catch(() => {});
    return result;
  }

  newSession(sessionId = "default") {
    return new Session(this, sessionId, this.principal);
  }

  async version() {
    const response = await this._request({ action: "version" });
    if (!response.ok) throw errorFromResponse(response);
    return response.version;
  }

  async verifyAuditChain(entries) {
    const response = await this._request({ action: "verify_chain", entries });
    if (!response.ok) throw errorFromResponse(response);
    return { valid: Boolean(response.chain_valid), brokenAt: response.broken_at ?? null };
  }

  async close() {
    if (this.closed) return;
    if (!this.child.stdin.destroyed) {
      try {
        this.child.stdin.end();
      } catch {
        // ignore: child may already be gone
      }
    }
    await new Promise((resolve) => {
      if (this.child.exitCode !== null) {
        resolve();
        return;
      }
      const timer = setTimeout(() => {
        try {
          this.child.kill();
        } catch {
          // ignore
        }
        resolve();
      }, 1500);
      this.child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
    this.closed = true;
  }
}
