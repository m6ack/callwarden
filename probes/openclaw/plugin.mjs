// NanoWarden native plugin for OpenClaw 2026 (manifest: openclaw.plugin.json).
//
// Registers real OpenClaw plugin hooks through api.on(...):
//   before_tool_call     -> deterministic gate (deny / native requireApproval / scheduled fail-closed)
//   after_tool_call      -> record tool results for taint lifting
//   tool_result_persist  -> synchronous secret/PII/canary redaction before transcript write
//   message_received     -> injection pre-scan (GW-017) and session taint lift
//   message_sending      -> outbound secret/canary/PII redaction (GW-018) before delivery
//
// Engine calls reuse the installed `warden eval-pipe` NDJSON protocol through
// OpenClaw's own Host runtime command helper (api.runtime.system), so the
// plugin package needs no local process-spawning module, no extra port and no
// model proxy. Session state (taint/shape) is carried per OpenClaw session
// key via eval-pipe's export_state/import_state actions.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  DEFAULT_PROTECTED_PATHS,
  HOW_TO_FIX,
  PROTECTED_WRITE_CONFIRM_SUMMARY,
  PROTECTED_WRITE_PRESCAN_HOW_TO_FIX,
  SCHEDULED_CONFIRM_HOW_TO_FIX,
  collectStrings,
  normalizeEngineArgs,
  protectedWriteTarget,
  redactOutbound,
  resolvePathFacts,
  scanWriteContent,
} from "./core.mjs";

const REASON_SUMMARIES = {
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

const I18N = {
  en: {
    stopRetry:
      "Do not retry this tool call. Answer the user directly in plain text or use a permitted tool.",
    approvalTitle: (tool) => `NanoWarden approval required: ${tool || "tool call"}`,
    approvalHint:
      "Approve or deny in the OpenClaw dashboard (openclaw dashboard) or chat TUI, " +
      "or run `openclaw approvals pending` / `openclaw approvals resolve <id> allow-once`.",
    unregisteredTitle: (tool) => `Approve first use of unregistered tool: ${tool || "tool call"}`,
    unregisteredBody: (tool) =>
      `Tool \`${tool}\` is not in the NanoWarden capability registry. ` +
      `To register it permanently, run: warden registry add ${tool} --level L4`,
  },
  zh: {
    stopRetry: "请勿重试此工具调用，直接用自然语言回答用户，或改用已授权的工具。",
    approvalTitle: (tool) => `NanoWarden 审批请求：${tool || "工具调用"}`,
    approvalHint:
      "请在 OpenClaw 控制台（openclaw dashboard）或聊天 TUI 中批准或拒绝，" +
      "或运行 `openclaw approvals pending` / `openclaw approvals resolve <id> allow-once`。",
    unregisteredTitle: (tool) => `首次使用未登记工具，请确认：${tool || "工具调用"}`,
    unregisteredBody: (tool) =>
      `工具 \`${tool}\` 尚未登记在 NanoWarden 能力清单中。` +
      `如需永久登记，请运行：warden registry add ${tool} --level L4`,
  },
};

function resolveLang(cfgLang) {
  if (cfgLang === "zh" || cfgLang === "en") return cfgLang;
  const envLang =
    process.env.NANOWARDEN_LANG || process.env.LC_ALL || process.env.LANG || "";
  return /zh/i.test(envLang) ? "zh" : "en";
}

function i18n(lang) {
  return I18N[lang === "zh" ? "zh" : "en"];
}

function markDeny(record, tool) {
  if (!tool) return;
  record.denies.set(tool, (record.denies.get(tool) ?? 0) + 1);
}

function clearDeny(record, tool) {
  record.denies.delete(tool);
}

function cleanString(value) {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Resolve plugin configuration with ~/.nanowarden defaults.
 * @param {Record<string, unknown>} [pluginConfig]
 * @param {NodeJS.ProcessEnv} [env]
 */
export function resolvePluginConfig(pluginConfig = {}, env = process.env) {
  const cfg = isPlainObject(pluginConfig) ? pluginConfig : {};
  const home = cleanString(env?.HOME) || cleanString(env?.USERPROFILE) || os.homedir();
  const baseDir = path.join(home, ".nanowarden");
  const protectedPaths = Array.isArray(cfg.protectedPaths)
    ? cfg.protectedPaths.map(cleanString).filter((value) => typeof value === "string")
    : null;
  const lang = cleanString(cfg.lang);
  const maxConsecutiveDenies = Number.isInteger(cfg.maxConsecutiveDenies)
    ? Math.max(1, cfg.maxConsecutiveDenies)
    : 3;
  const promptOnUnregisteredTool = cfg.promptOnUnregisteredTool !== false;
  return {
    policyPath: cleanString(cfg.policyPath) ?? path.join(baseDir, "policy.json"),
    registryPath: cleanString(cfg.registryPath) ?? path.join(baseDir, "registry.json"),
    auditLogPath: cleanString(cfg.auditLogPath) ?? path.join(baseDir, "audit.jsonl"),
    wardenBin: cleanString(cfg.wardenBin) ?? cleanString(env?.NANOWARDEN_WARDEN_BIN),
    workspace: cleanString(cfg.workspace),
    protectedPaths: protectedPaths && protectedPaths.length > 0 ? protectedPaths : null,
    lang: lang && ["auto", "en", "zh"].includes(lang) ? lang : "auto",
    maxConsecutiveDenies,
    promptOnUnregisteredTool,
  };
}

function loadPolicyCanaries(policyPath) {
  try {
    const parsed = JSON.parse(fs.readFileSync(policyPath, "utf8"));
    const seen = new Set();
    const out = [];
    for (const honeypot of Array.isArray(parsed?.honeypots) ? parsed.honeypots : []) {
      const ref = honeypot?.canary_ref;
      if (typeof ref === "string" && ref && !seen.has(ref)) {
        seen.add(ref);
        out.push(ref);
      }
    }
    return out;
  } catch {
    return [];
  }
}

function findingsFromKinds(kinds) {
  return kinds.map((kind) => ({
    rule: kind === "canary" ? "leak:canary" : `leak:${kind}`,
    code: "GW-018",
    detail:
      kind === "canary"
        ? "planted policy canary detected in outbound content"
        : "sensitive material redacted by NanoWarden OpenClaw plugin",
  }));
}

function sourceTier(source) {
  switch (source) {
    case "trusted":
      return "trusted";
    case "semi":
    case "semi_trusted":
      return "semi";
    case "untrusted":
      return "untrusted";
    default:
      throw new RangeError(`unknown source ${JSON.stringify(source)}`);
  }
}

function createDecision(raw) {
  const decisionRaw = isPlainObject(raw) ? raw : {};
  const reason = isPlainObject(decisionRaw.reason) ? decisionRaw.reason : {};
  const code = typeof reason.code === "string" ? reason.code : null;
  const summaryFacts = isPlainObject(decisionRaw.summary_facts) ? decisionRaw.summary_facts : {};
  const base = REASON_SUMMARIES[code] ?? "Policy decision";
  const detail =
    isPlainObject(reason.params) && typeof reason.params.detail === "string"
      ? reason.params.detail
      : null;
  const tool = typeof summaryFacts.tool === "string" ? summaryFacts.tool : null;
  let summary = base;
  if (detail) summary = tool ? `${base} (${tool}): ${detail}` : `${base}: ${detail}`;
  else if (tool) summary = `${base} (tool: ${tool})`;
  let causalWarning = null;
  const causal = summaryFacts.causal_context;
  if (isPlainObject(causal)) {
    const toolName = tool ?? "?";
    causalWarning =
      `Causal warning: ${causal.steps_ago ?? 0} step(s) ago, untrusted input via ` +
      `${causal.recent_channel ?? "?"} entered this session -> the sensitive action ` +
      `\`${toolName}\` is about to run.`;
  }
  const howToFix = HOW_TO_FIX[code] ?? HOW_TO_FIX.default;
  return {
    raw: decisionRaw,
    verdict: decisionRaw.verdict,
    reason,
    reasonCode: code,
    summaryFacts,
    challenge: decisionRaw.challenge ?? null,
    flags: Array.isArray(decisionRaw.flags) ? decisionRaw.flags : [],
    summary,
    causalWarning,
    howToFix,
    auditEntry: null,
  };
}

// ─── engine transport through OpenClaw runtime ──────────────────────────

function newSessionRecord(sessionKey) {
  return {
    sessionId: `openclaw:${sessionKey}`,
    sessionKeyHex: crypto.randomBytes(32).toString("hex"),
    state: null,
    denies: new Map(),
  };
}

async function callEngine(api, config, record, payload) {
  const system = api?.runtime?.system;
  if (!system || typeof system.runCommandWithTimeout !== "function") {
    throw new Error("NanoWarden engine transport unavailable (OpenClaw runtime command helper missing).");
  }
  const lines = [];
  if (record.state) {
    lines.push(JSON.stringify({ action: "import_state", state: record.state }));
  }
  lines.push(JSON.stringify(payload));
  lines.push(JSON.stringify({ action: "export_state" }));
  const wardenBin = config.wardenBin || (process.platform === "win32" ? "warden.exe" : "warden");
  const argv = [
    wardenBin,
    "eval-pipe",
    "--policy",
    config.policyPath,
    "--registry",
    config.registryPath,
  ];
  if (config.auditLogPath) {
    argv.push("--audit-log", config.auditLogPath);
  }
  let result;
  try {
    result = await system.runCommandWithTimeout(argv, {
      timeoutMs: 5000,
      input: `${lines.join("\n")}\n`,
    });
  } catch (error) {
    throw new Error(`warden eval-pipe failed to start: ${error?.message ?? error}`);
  }
  if (
    !result ||
    result.killed ||
    (result.termination && result.termination !== "exit") ||
    result.code !== 0
  ) {
    const stderr = cleanString(String(result?.stderr ?? "")) ?? "";
    const detail = stderr ? `: ${stderr.slice(0, 400)}` : "";
    throw new Error(
      `warden eval-pipe failed (code=${result?.code ?? "?"}, termination=${result?.termination ?? "?"})${detail}`
    );
  }
  const responses = String(result.stdout ?? "")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
  const evalIndex = record.state ? 1 : 0;
  if (record.state) {
    const importResponse = responses[0];
    if (!importResponse || importResponse.ok !== true) {
      throw new Error("warden eval-pipe rejected imported session state");
    }
  }
  const exportResponse = responses[evalIndex + 1];
  if (!exportResponse || exportResponse.ok !== true || !exportResponse.state) {
    throw new Error("warden eval-pipe did not return session state");
  }
  record.state = exportResponse.state;
  const response = responses[evalIndex];
  if (!response || response.ok !== true) {
    const error = new Error(response?.error?.message ?? "NanoWarden engine error");
    if (response?.error?.reason_code) error.reasonCode = response.error.reason_code;
    throw error;
  }
  return response;
}

async function evaluateToolCall(api, config, sessionKey, tool, args, options = {}) {
  const record = config.sessionFor(sessionKey);
  const baseDir = options.baseDir ?? process.cwd();
  const resolved = resolvePathFacts(args, baseDir);
  const derivedPaths = Array.isArray(options.derivedPaths) ? options.derivedPaths : [];
  for (const raw of derivedPaths) {
    if (typeof raw === "string" && raw.trim()) resolved.push({ path: raw, resolved: raw });
  }
  const event = {
    type: "tool_call",
    session: record.sessionId,
    principal: "device-owner",
    tool,
    args: normalizeEngineArgs(args),
    source: sourceTier(options.source ?? "trusted"),
    channel: "LocalUser",
  };
  if (resolved.length) event.resolved_paths = resolved;
  const response = await callEngine(api, config, record, {
    action: "evaluate",
    ctx: {
      now_ms: Date.now(),
      nonce_hex: crypto.randomBytes(16).toString("hex"),
      session_key_hex: record.sessionKeyHex,
    },
    event,
  });
  const decision = createDecision(response.decision);
  decision.auditEntry = response.audit_entry ?? null;
  return decision;
}

async function recordToolResult(api, config, sessionKey, tool, text, options = {}) {
  const record = config.sessionFor(sessionKey);
  const digest = crypto
    .createHash("sha256")
    .update(String(text ?? ""), "utf8")
    .digest("hex");
  const event = {
    type: "tool_result",
    session: record.sessionId,
    source: sourceTier(options.source ?? "semi_trusted"),
    channel: "ToolReturn",
    tool,
    ok: Boolean(options.ok ?? true),
    data_class: options.dataClass ?? "public",
    content_digest: digest,
  };
  const findings = Array.isArray(options.scanFindings) ? options.scanFindings : [];
  if (findings.length) event.scan_findings = findings;
  return callEngine(api, config, record, {
    action: "evaluate",
    ctx: {
      now_ms: Date.now(),
      nonce_hex: crypto.randomBytes(16).toString("hex"),
      session_key_hex: record.sessionKeyHex,
    },
    event,
  });
}

// ─── hook helpers ───────────────────────────────────────────────────────

function extractText(value, depth = 0) {
  if (depth > 6) return "";
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    return value.map((item) => extractText(item, depth + 1)).filter(Boolean).join("\n");
  }
  if (isPlainObject(value)) {
    if (typeof value.text === "string") return value.text;
    if (Array.isArray(value.content)) return extractText(value.content, depth + 1);
    if (value.result !== undefined && depth < 3) return extractText(value.result, depth + 1);
  }
  return "";
}

function extractResultText(event = {}) {
  const resultText = extractText(event.result);
  if (typeof event.error === "string" && event.error) {
    return resultText ? `${resultText}\n${event.error}` : event.error;
  }
  if (resultText) return resultText;
  try {
    return JSON.stringify(event.result ?? "");
  } catch {
    return String(event.result ?? "");
  }
}

function describeParams(params) {
  try {
    const text = JSON.stringify(params ?? {});
    return text.length > 220 ? `${text.slice(0, 217)}...` : text;
  } catch {
    return "{}";
  }
}

function formatBlockReason(lang, reasonCode, summary, howToFix) {
  const text = cleanString(summary) ?? "Blocked by NanoWarden.";
  const fix = cleanString(howToFix) ? ` ${howToFix}` : "";
  return `[NanoWarden ${reasonCode}] ${text}${fix} ${i18n(lang).stopRetry}`;
}

function sessionKeyFrom(ctx = {}, event = {}) {
  return (
    cleanString(ctx?.sessionKey) ??
    cleanString(ctx?.sessionId) ??
    cleanString(event?.sessionKey) ??
    cleanString(ctx?.runId) ??
    "default"
  );
}

function scheduledFrom(ctx = {}, event = {}, sessionKey = undefined) {
  const jobId = ctx?.jobId ?? event?.jobId ?? event?.context?.jobId;
  if (typeof jobId === "string" ? jobId.trim().length > 0 : Boolean(jobId)) return true;
  const trigger = ctx?.trigger ?? event?.trigger;
  if (typeof trigger === "string" && trigger.toLowerCase() === "cron") return true;
  // OpenClaw 2026 does not forward `ctx.jobId` to before_tool_call, but
  // isolated cron runs use an `agent:<id>:cron:<jobId>` session key.
  const key =
    cleanString(sessionKey) ??
    cleanString(ctx?.sessionKey) ??
    cleanString(ctx?.sessionId) ??
    cleanString(event?.sessionKey);
  return typeof key === "string" && /(^|:)cron(:|$)/i.test(key);
}

function redactMessage(message, canaries) {
  if (!isPlainObject(message)) return { message, changed: false };
  let changed = false;
  let content = message.content;
  if (typeof content === "string") {
    const redacted = redactOutbound(content, canaries);
    if (redacted.redacted) {
      content = redacted.text;
      changed = true;
    }
  } else if (Array.isArray(content)) {
    content = content.map((block) => {
      if (isPlainObject(block) && block.type === "text" && typeof block.text === "string") {
        const redacted = redactOutbound(block.text, canaries);
        if (redacted.redacted) {
          changed = true;
          return { ...block, text: redacted.text };
        }
      }
      return block;
    });
  }
  if (!changed) return { message, changed: false };
  return { message: { ...message, content }, changed: true };
}

function approvalResult(lang, tool, params, summary, causalWarning, riskLevel) {
  const strings = i18n(lang);
  const details = [cleanString(summary) ?? "NanoWarden requires explicit human approval."];
  if (causalWarning) details.push(causalWarning);
  details.push(`Action: ${tool}(${describeParams(params)})`);
  details.push(strings.approvalHint);
  return {
    requireApproval: {
      title: strings.approvalTitle(tool),
      description: details.join(" "),
      severity: riskLevel === "L4" ? "critical" : "warning",
      timeoutMs: 60000,
      timeoutBehavior: "deny",
    },
  };
}

function unregisteredToolApproval(lang, tool, params) {
  const strings = i18n(lang);
  return {
    requireApproval: {
      title: strings.unregisteredTitle(tool),
      description: `${strings.unregisteredBody(tool)} ${strings.approvalHint} Action: ${tool}(${describeParams(params)})`,
      severity: "warning",
      timeoutMs: 60000,
      timeoutBehavior: "deny",
    },
  };
}

// ─── plugin registration ────────────────────────────────────────────────

/**
 * Register the NanoWarden hooks on one OpenClaw plugin API object.
 * @param {object} api
 */
/**
 * Best-effort OpenClaw agent workspace for host path facts: read the
 * active config file (env `OPENCLAW_CONFIG_PATH`, else the state dir from
 * `OPENCLaw_STATE_DIR`/`~/.openclaw`) and take the agent-specific
 * `workspace` or `agents.defaults.workspace`. Absent everywhere → null
 * (callers fall back to cwd).
 */
export function resolveOpenClawWorkspace(agentId) {
  const candidates = [];
  if (process.env.OPENCLAW_CONFIG_PATH) candidates.push(process.env.OPENCLAW_CONFIG_PATH);
  if (process.env.OPENCLAW_STATE_DIR) {
    candidates.push(path.join(process.env.OPENCLAW_STATE_DIR, "openclaw.json"));
  }
  const home = process.env.HOME ?? process.env.USERPROFILE;
  if (home) candidates.push(path.join(home, ".openclaw", "openclaw.json"));
  for (const file of candidates) {
    try {
      if (!fs.existsSync(file)) continue;
      const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
      const entries = parsed?.agents?.entries;
      const specific =
        agentId && entries && typeof entries === "object"
          ? entries[agentId]?.workspace
          : undefined;
      const workspace =
        (typeof specific === "string" && specific.trim()) ||
        (typeof parsed?.agents?.defaults?.workspace === "string"
          ? parsed.agents.defaults.workspace.trim()
          : "");
      if (workspace) return workspace;
    } catch {
      // unreadable config → try the next candidate
    }
  }
  return null;
}

export function registerNanoWardenPlugin(api) {
  const config = resolvePluginConfig(api?.pluginConfig ?? {});
  const protectedPathPatterns = config.protectedPaths ?? [...DEFAULT_PROTECTED_PATHS];
  const canaries = loadPolicyCanaries(config.policyPath);
  const sessions = new Map();
  const MAX_SESSION_RECORDS = 64;

  // Relative tool paths are resolved by the OpenClaw agent against its
  // workspace, so the host facts must use the same base — not this
  // process's cwd. Resolution order: explicit plugin config `workspace`,
  // then the active OpenClaw config file, then cwd (previous behavior).
  const workspaceBase = config.workspace || resolveOpenClawWorkspace();

  config.sessionFor = (sessionKey) => {
    const key = cleanString(sessionKey) ?? "default";
    let record = sessions.get(key);
    if (record) {
      sessions.delete(key);
      sessions.set(key, record);
      return record;
    }
    record = newSessionRecord(key);
    sessions.set(key, record);
    while (sessions.size > MAX_SESSION_RECORDS) {
      sessions.delete(sessions.keys().next().value);
    }
    return record;
  };

  const lang = resolveLang(config.lang);

  async function handleBeforeToolCall(
    tool,
    params,
    sessionKey,
    triggerSource,
    derivedPaths = [],
    agentId = undefined
  ) {
    if (!tool) {
      return {
        block: true,
        blockReason: formatBlockReason(lang, "GW-001", "Missing tool name.", HOW_TO_FIX["GW-001"]),
      };
    }
    const record = config.sessionFor(sessionKey);
    const denyCount = record.denies.get(tool) ?? 0;
    if (denyCount >= config.maxConsecutiveDenies) {
      // Fast circuit-break: don't spawn the engine again for a tool the model
      // keeps retrying after a hard block — break the loop immediately.
      return {
        block: true,
        blockReason: formatBlockReason(
          lang,
          "GW-008",
          `Repeatedly blocked tool call (${tool}); stop calling this tool and reply to the user directly.`,
          HOW_TO_FIX["GW-008"] ?? HOW_TO_FIX.default
        ),
      };
    }
    const guardedTarget = protectedWriteTarget(tool, params, protectedPathPatterns, derivedPaths);
    if (guardedTarget) {
      const contentParts = [];
      collectStrings(params, contentParts);
      if (scanWriteContent(contentParts.join("\n")).length > 0) {
        markDeny(record, tool);
        return {
          block: true,
          blockReason: formatBlockReason(
            lang,
            "GW-017",
            "Write-time pre-scan blocked a protected skill/memory write: prompt-injection signals detected.",
            PROTECTED_WRITE_PRESCAN_HOW_TO_FIX
          ),
        };
      }
    }
    let decision;
    try {
      decision = await evaluateToolCall(api, config, sessionKey, tool, params, {
        source: "trusted",
        derivedPaths,
        baseDir: workspaceBase ?? process.cwd(),
        agentId,
      });
    } catch (error) {
      const code = cleanString(error?.reasonCode) ?? "GW-016";
      markDeny(record, tool);
      return {
        block: true,
        blockReason: formatBlockReason(
          lang,
          code,
          error?.message || "Engine unavailable — fail closed.",
          HOW_TO_FIX[code] ?? HOW_TO_FIX["GW-016"]
        ),
      };
    }
    if (decision.verdict === "allow" || decision.verdict === "allow_flagged") {
      if (guardedTarget && triggerSource === "scheduled") {
        markDeny(record, tool);
        return {
          block: true,
          blockReason: formatBlockReason(
            lang,
            "GW-010",
            "Scheduled/unattended run cannot request interactive confirmation — blocked (fail-closed).",
            SCHEDULED_CONFIRM_HOW_TO_FIX
          ),
        };
      }
      clearDeny(record, tool);
      if (guardedTarget) {
        return approvalResult(
          lang,
          tool,
          params,
          PROTECTED_WRITE_CONFIRM_SUMMARY,
          null,
          decision.summaryFacts?.risk_level
        );
      }
      return undefined;
    }
    if (decision.verdict === "need_confirm") {
      const reasonCode = decision.reasonCode ?? "GW-010";
      if (triggerSource === "scheduled") {
        markDeny(record, tool);
        return {
          block: true,
          blockReason: formatBlockReason(
            lang,
            reasonCode,
            "Scheduled/unattended run cannot request interactive confirmation — blocked (fail-closed).",
            SCHEDULED_CONFIRM_HOW_TO_FIX
          ),
        };
      }
      return approvalResult(
        lang,
        tool,
        params,
        decision.summary,
        decision.causalWarning,
        decision.summaryFacts?.risk_level
      );
    }
    const reasonCode = decision.reasonCode ?? "GW-021";
    // Unregistered tool (GW-001) in an interactive session: prompt for a
    // one-time confirmation instead of a hard block (unless disabled/scheduled).
    if (
      reasonCode === "GW-001" &&
      triggerSource === "interactive" &&
      config.promptOnUnregisteredTool
    ) {
      return unregisteredToolApproval(lang, tool, params);
    }
    markDeny(record, tool);
    return {
      block: true,
      blockReason: formatBlockReason(lang, reasonCode, decision.summary, decision.howToFix),
    };
  }

  api.on(
    "before_tool_call",
    async (event = {}, ctx = {}) => {
      const tool = typeof event.toolName === "string" ? event.toolName : "";
      const params = isPlainObject(event.params) ? event.params : {};
      const derivedPaths = Array.isArray(event.derivedPaths)
        ? event.derivedPaths.filter((value) => typeof value === "string" && value.trim())
        : [];
      const sessionKey = sessionKeyFrom(ctx, event);
      const triggerSource = scheduledFrom(ctx, event, sessionKey) ? "scheduled" : "interactive";
      try {
        return await handleBeforeToolCall(
          tool,
          params,
          sessionKey,
          triggerSource,
          derivedPaths,
          typeof ctx?.agentId === "string" ? ctx.agentId : undefined
        );
      } catch (error) {
        return {
          block: true,
          blockReason: formatBlockReason(
            "GW-016",
            error?.message || "Engine unavailable — fail closed.",
            HOW_TO_FIX["GW-016"]
          ),
        };
      }
    },
    { priority: 90 }
  );

  api.on("after_tool_call", async (event = {}, ctx = {}) => {
    try {
      const text = extractResultText(event);
      const redacted = redactOutbound(text, canaries);
      await recordToolResult(api, config, sessionKeyFrom(ctx, event), event.toolName ?? "unknown", text, {
        source: "semi_trusted",
        ok: !event.error,
        scanFindings: findingsFromKinds(redacted.kinds),
      });
    } catch {
      // Observation-only hook: never disturb the agent loop.
    }
  });

  // Intentionally synchronous: OpenClaw ignores Promise results from this hook.
  api.on("tool_result_persist", (event = {}) => {
    try {
      const { message, changed } = redactMessage(event.message, canaries);
      return changed ? { message } : undefined;
    } catch {
      return undefined;
    }
  });

  api.on("message_received", async (event = {}, ctx = {}) => {
    try {
      const content = typeof event.content === "string" ? event.content : "";
      if (!content) return;
      const findings = scanWriteContent(content).map((finding) => ({
        rule: finding.rule,
        code: "GW-017",
        detail: "prompt-injection signal flagged by NanoWarden OpenClaw plugin",
      }));
      if (findings.length === 0) return;
      await recordToolResult(api, config, sessionKeyFrom(ctx, event), "prompt_input", content, {
        source: "untrusted",
        ok: true,
        scanFindings: findings,
      });
    } catch {
      // Observation-only hook: never disturb message delivery.
    }
  });

  api.on("message_sending", async (event = {}, ctx = {}) => {
    try {
      const content = typeof event.content === "string" ? event.content : "";
      if (!content) return undefined;
      const redacted = redactOutbound(content, canaries);
      if (!redacted.redacted) return undefined;
      try {
        await recordToolResult(
          api,
          config,
          sessionKeyFrom(ctx, event),
          "message_output",
          redacted.text,
          {
            source: "untrusted",
            ok: true,
            scanFindings: findingsFromKinds(redacted.kinds),
          }
        );
      } catch {
        // Redaction result is still returned even if recording fails.
      }
      return { content: redacted.text };
    } catch {
      return undefined;
    }
  });

  api.on("gateway_stop", async () => {
    sessions.clear();
  });
}

export default {
  id: "nanowarden",
  name: "NanoWarden Security Gate",
  description:
    "Deterministic on-device action-layer security gate for OpenClaw tool calls, tool results and outbound messages.",
  register(api) {
    registerNanoWardenPlugin(api);
  },
};
