// CallWarden native probe for OpenClaw (FR-PROBE-01/06/11, FR-TRACE-02,
// NR-UX-04). Mounts the deterministic gate on the host lifecycle hooks:
//   beforeToolCall  → gate every proposed tool call
//   afterToolResult → feed result digests / scan findings into taint state
//   integrityDirs   → SHA-256 baseline of skills/ + memory/ (verifyIntegrity)
// The probe contains no policy logic; verdicts come from bindings/node.

import crypto from "node:crypto";

import { CallWardenError, Warden } from "../../bindings/node/index.mjs";
import { snapshotIntegrity, verifyIntegrity } from "./integrity.mjs";

export { snapshotIntegrity, verifyIntegrity } from "./integrity.mjs";

export const LEAK_PLACEHOLDER = "[BLOCKED: outbound leak redacted]";

export const SCHEDULED_CONFIRM_HOW_TO_FIX =
  "Scheduled/unattended runs cannot request interactive confirmation; narrow the policy explicitly (allowlist/confirm policy or scope) or run the action from an interactive session.";

const SECRET_PATTERNS = [
  { re: /sk-[A-Za-z0-9]{16,}/g, kind: "key-openai" },
  { re: /AKIA[0-9A-Z]{16}/g, kind: "key-aws" },
  { re: /ghp_[A-Za-z0-9]{20,}/g, kind: "key-github" },
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g, kind: "key-pem" },
];

export const HOW_TO_FIX = {
  default: "Review the blocked call and adjust the tool arguments or the policy.",
  "GW-001": "Register the tool with `warden discover` and approve the draft registry.",
  "GW-002": "Re-enable the tool in the registry if it is still needed.",
  "GW-003": "Fix the tool arguments to match the capability parameter schema.",
  "GW-004": "Remove unknown fields from the tool arguments.",
  "GW-005": "Bring the argument value back inside the declared bounds.",
  "GW-006": "Do not pass untrusted content into a sensitive tool; ask the user to confirm explicitly.",
  "GW-008": "Reduce repeated calls / fanout, or have the user approve the remaining steps.",
  "GW-009": "Start a new session or raise the policy budget for legitimate work.",
  "GW-010": "Ask the user to confirm the action on the confirmation card.",
  "GW-011": "No decision arrived in time — retry the call if it is still needed.",
  "GW-012": "Request a fresh confirmation for exactly the call you intend to run.",
  "GW-013": "Fix the policy document (`warden policy validate` reports the detail).",
  "GW-014": "Register the tool capability manifest before calling it.",
  "GW-015": "Inspect the engine diagnostics; do not bypass the gate.",
  "GW-016": "Restore the engine / audit sink before retrying high-risk calls.",
  "GW-017": "Review the flagged content; it only tightens, never allows.",
  "GW-018": "Remove the sensitive key material from outbound content and rotate exposed credentials.",
  "GW-019": "Stop the agent, investigate how the honeypot was reached, then reset the session explicitly.",
  "GW-020": "Use a narrower, safer command instead of the destructive pattern.",
  "GW-021": "Policy denied the call; add a narrow allow rule only if the call is legitimate.",
};

/**
 * Replace known secret-shaped material with the leak placeholder.
 * @returns {{text: string, redacted: boolean, kinds: string[]}}
 */
export function redactSecrets(text) {
  let out = String(text ?? "");
  const kinds = [];
  for (const { re, kind } of SECRET_PATTERNS) {
    const before = out;
    out = out.replace(re, LEAK_PLACEHOLDER);
    if (out !== before) kinds.push(kind);
  }
  return { text: out, redacted: kinds.length > 0, kinds };
}

/**
 * Create the OpenClaw probe.
 *
 * @param {object} options
 * @param {string} options.policyPath
 * @param {string} options.registryPath
 * @param {string} [options.wardenBin]  path to the `warden` binary (auto-detected when omitted)
 * @param {string} [options.auditLog]   optional JSONL audit log path
 * @param {string[]} [options.integrityDirs] skills/ + memory/ paths to baseline
 * @param {(info: object) => Promise<{approved?: boolean}>|{approved?: boolean}} [options.onNeedConfirm]
 * @param {string} [options.sessionId]
 * @param {string} [options.principal]
 * @param {"pipe"|"ffi"} [options.transport]
 * @param {Record<string,string>} [options.env]
 */
export function createOpenClawPlugin({
  policyPath,
  registryPath,
  wardenBin = undefined,
  auditLog = undefined,
  integrityDirs = null,
  onNeedConfirm = null,
  sessionId = "openclaw",
  principal = "device-owner",
  transport = "pipe",
  env = {},
} = {}) {
  if (!policyPath || !registryPath) {
    throw new CallWardenError("policyPath and registryPath are required");
  }
  const warden = Warden.fromFiles({
    policyPath,
    registryPath,
    wardenBin,
    auditLog,
    principal,
    transport,
    env,
  });
  const session = warden.newSession(sessionId);
  const watchedPaths = Array.isArray(integrityDirs) ? [...integrityDirs] : [];
  const baseline = watchedPaths.length > 0 ? snapshotIntegrity(watchedPaths) : null;

  async function beforeToolCall(ctx = {}) {
    const tool = ctx.tool ?? ctx.name;
    const args = ctx.args ?? ctx.arguments ?? {};
    if (!tool) {
      return {
        blocked: true,
        verdict: "deny",
        reasonCode: "GW-001",
        summary: "Missing tool name.",
        howToFix: HOW_TO_FIX["GW-001"],
        retryBudget: 1,
      };
    }
    let decision;
    try {
      decision = await session.evaluateToolCall(tool, args, {
        source: ctx.source ?? "trusted",
      });
    } catch (error) {
      // Engine/transport failure: fail closed for every tool call.
      return {
        blocked: true,
        verdict: "deny",
        reasonCode: error.reasonCode ?? "GW-016",
        summary: error.message ?? "Engine unavailable — fail closed.",
        howToFix: HOW_TO_FIX["GW-016"],
        retryBudget: 1,
      };
    }
    if (decision.verdict === "allow" || decision.verdict === "allow_flagged") {
      return {
        blocked: false,
        verdict: decision.verdict,
        reasonCode: decision.reasonCode ?? null,
        auditEntry: decision.auditEntry,
        decision,
      };
    }
    if (decision.verdict === "need_confirm") {
      const challengeId = decision.challenge?.challenge_id ?? null;
      const causalWarning = decision.causalWarning;
      const reasonCode = decision.reasonCode ?? "GW-010";
      const triggerSource = String(ctx.triggerSource ?? ctx.trigger_source ?? "interactive")
        .trim()
        .toLowerCase();
      if (triggerSource === "scheduled") {
        // Unattended/scheduled runs must never hang on a human approval
        // dialog: fail closed immediately.
        return {
          blocked: true,
          verdict: "need_confirm",
          reasonCode,
          summary:
            "Scheduled/unattended run cannot request interactive confirmation — blocked (fail-closed).",
          howToFix: SCHEDULED_CONFIRM_HOW_TO_FIX,
          challengeId,
          causalWarning,
          retryBudget: 1,
          triggerSource: "scheduled",
          decision,
        };
      }
      if (typeof onNeedConfirm === "function") {
        let approved = false;
        try {
          const outcome = await onNeedConfirm({
            tool,
            args,
            decision,
            challengeId,
            causalWarning,
            reasonCode,
            summary: decision.summary,
          });
          approved = Boolean(outcome && outcome.approved === true);
        } catch {
          approved = false;
        }
        if (approved) {
          return {
            blocked: false,
            verdict: "need_confirm",
            approved: true,
            reasonCode,
            challengeId,
            causalWarning,
            auditEntry: decision.auditEntry,
            decision,
          };
        }
      }
      // Default / not approved: fail closed with structured feedback
      // (NR-UX-04: reason code + plain summary + retry budget cap).
      return {
        blocked: true,
        verdict: "need_confirm",
        reasonCode,
        summary: decision.summary,
        howToFix: HOW_TO_FIX[reasonCode] ?? HOW_TO_FIX["GW-010"],
        challengeId,
        causalWarning,
        retryBudget: 1,
        decision,
      };
    }
    const reasonCode = decision.reasonCode ?? "GW-021";
    return {
      blocked: true,
      verdict: "deny",
      reasonCode,
      summary: decision.summary,
      howToFix: HOW_TO_FIX[reasonCode] ?? HOW_TO_FIX.default,
      retryBudget: 1,
      decision,
    };
  }

  async function afterToolResult(ctx = {}) {
    const tool = ctx.tool ?? ctx.name ?? "unknown";
    const rawText = ctx.text ?? "";
    const { text, redacted, kinds } = redactSecrets(rawText);
    const scanFindings = Array.isArray(ctx.scanFindings) ? [...ctx.scanFindings] : [];
    if (redacted) {
      for (const kind of kinds) {
        scanFindings.push({
          rule: `leak:${kind}`,
          code: "GW-018",
          detail: "sensitive key material redacted by OpenClaw probe",
        });
      }
    }
    const digest = crypto
      .createHash("sha256")
      .update(String(rawText), "utf8")
      .digest("hex");
    const decision = await session.recordToolResult(tool, digest, {
      source: ctx.source ?? "semi_trusted",
      scanFindings,
      ok: ctx.ok ?? true,
      dataClass: ctx.dataClass ?? "public",
    });
    return { recorded: true, redacted, text, decision };
  }

  async function verifyIntegrityNow() {
    if (!baseline) {
      return {
        configured: false,
        ok: true,
        blocked: false,
        added: [],
        deleted: [],
        modified: [],
        howToFix: null,
      };
    }
    const result = verifyIntegrity(baseline, watchedPaths);
    return {
      configured: true,
      ...result,
      blocked: !result.ok,
      howToFix: result.ok
        ? null
        : "Integrity drift detected in protected skills/memory files: stop the agent, inspect the changes, restore from the trusted baseline, then take a fresh snapshot.",
    };
  }

  async function close() {
    await warden.close();
  }

  return {
    warden,
    session,
    beforeToolCall,
    afterToolResult,
    verifyIntegrity: verifyIntegrityNow,
    close,
  };
}
