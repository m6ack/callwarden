// NanoWarden native probe for OpenClaw (FR-PROBE-01/06/11, FR-TRACE-02,
// NR-UX-04). Mounts the deterministic gate on the host lifecycle hooks:
//   beforeToolCall  → gate every proposed tool call
//   afterToolResult → feed result digests / scan findings into taint state
//   integrityDirs   → SHA-256 baseline of skills/ + memory/ (verifyIntegrity)
// The probe contains no policy logic; verdicts come from bindings/node.

import crypto from "node:crypto";

import { NanoWardenError, Warden } from "../../bindings/node/index.mjs";
import { snapshotIntegrity, verifyIntegrity } from "./integrity.mjs";
import {
  collectStrings,
  DEFAULT_PROTECTED_PATHS,
  HOW_TO_FIX,
  PROTECTED_WRITE_CONFIRM_SUMMARY,
  PROTECTED_WRITE_PRESCAN_HOW_TO_FIX,
  protectedWriteTarget,
  redactOutbound,
  redactSecrets,
  scanWriteContent,
  SCHEDULED_CONFIRM_HOW_TO_FIX,
} from "./core.mjs";

export { snapshotIntegrity, verifyIntegrity } from "./integrity.mjs";
export {
  DEFAULT_PROTECTED_PATHS,
  HOW_TO_FIX,
  LEAK_PLACEHOLDER,
  PII_PLACEHOLDER,
  PROTECTED_WRITE_CONFIRM_SUMMARY,
  PROTECTED_WRITE_PRESCAN_HOW_TO_FIX,
  SCHEDULED_CONFIRM_HOW_TO_FIX,
  redactOutbound,
  redactSecrets,
  scanWriteContent,
} from "./core.mjs";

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
  protectedPaths = null,
  onNeedConfirm = null,
  sessionId = "openclaw",
  principal = "device-owner",
  transport = "pipe",
  env = {},
} = {}) {
  if (!policyPath || !registryPath) {
    throw new NanoWardenError("policyPath and registryPath are required");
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
  const extraSessions = new Map();
  function sessionFor(sessionKey) {
    const normalized =
      sessionKey === undefined || sessionKey === null ? "" : String(sessionKey).trim();
    if (!normalized || normalized === sessionId) return session;
    let active = extraSessions.get(normalized);
    if (!active) {
      active = warden.newSession(`openclaw:${normalized}`);
      extraSessions.set(normalized, active);
    }
    return active;
  }
  const protectedPathPatterns = Array.isArray(protectedPaths)
    ? [...protectedPaths]
    : [...DEFAULT_PROTECTED_PATHS];
  const watchedPaths = Array.isArray(integrityDirs) ? [...integrityDirs] : [];
  const baseline = watchedPaths.length > 0 ? snapshotIntegrity(watchedPaths) : null;

  async function runBeforeToolCall(activeSession, ctx = {}) {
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
    // Write-time pre-scan for protected skill/memory paths: block obvious
    // prompt-injection payloads before anything is written (fail closed).
    const guardedTarget = protectedWriteTarget(tool, args, protectedPathPatterns);
    if (guardedTarget) {
      const contentParts = [];
      collectStrings(args, contentParts);
      const findings = scanWriteContent(contentParts.join("\n"));
      if (findings.length > 0) {
        return {
          blocked: true,
          verdict: "deny",
          reasonCode: "GW-017",
          summary:
            "Write-time pre-scan blocked a protected skill/memory write: prompt-injection signals detected.",
          howToFix: PROTECTED_WRITE_PRESCAN_HOW_TO_FIX,
          retryBudget: 1,
          protectedWrite: { protectedPath: guardedTarget, preScanBlocked: true },
          preScan: { protectedPath: guardedTarget, findings },
        };
      }
    }
    let decision;
    try {
      decision = await activeSession.evaluateToolCall(tool, args, {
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
      if (guardedTarget) {
        return await forceProtectedWriteConfirm(guardedTarget, tool, args, decision, ctx);
      }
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

  async function forceProtectedWriteConfirm(guardedTarget, tool, args, decision, ctx) {
    const reasonCode = "GW-010";
    const summary = PROTECTED_WRITE_CONFIRM_SUMMARY;
    const causalWarning = decision.causalWarning ?? null;
    const protectedWrite = { protectedPath: guardedTarget, forcedConfirm: true };
    const triggerSource = String(ctx.triggerSource ?? ctx.trigger_source ?? "interactive")
      .trim()
      .toLowerCase();
    if (triggerSource === "scheduled") {
      return {
        blocked: true,
        verdict: "need_confirm",
        reasonCode,
        summary:
          "Scheduled/unattended run cannot request interactive confirmation — blocked (fail-closed).",
        howToFix: SCHEDULED_CONFIRM_HOW_TO_FIX,
        challengeId: null,
        causalWarning,
        retryBudget: 1,
        triggerSource: "scheduled",
        protectedWrite,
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
          challengeId: null,
          causalWarning,
          reasonCode,
          summary,
          protectedWrite,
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
          summary,
          challengeId: null,
          causalWarning,
          auditEntry: decision.auditEntry,
          protectedWrite,
          decision,
        };
      }
    }
    return {
      blocked: true,
      verdict: "need_confirm",
      reasonCode,
      summary,
      howToFix: HOW_TO_FIX["GW-010"],
      challengeId: null,
      causalWarning,
      retryBudget: 1,
      protectedWrite,
      decision,
    };
  }

  async function recordAfterToolResult(activeSession, ctx = {}) {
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
    const decision = await activeSession.recordToolResult(tool, digest, {
      source: ctx.source ?? "semi_trusted",
      scanFindings,
      ok: ctx.ok ?? true,
      dataClass: ctx.dataClass ?? "public",
    });
    return { recorded: true, redacted, text, decision };
  }

  async function beforeToolCall(ctx = {}) {
    return runBeforeToolCall(session, ctx);
  }

  async function beforeToolCallFor(sessionKey, ctx = {}) {
    return runBeforeToolCall(sessionFor(sessionKey), ctx);
  }

  async function afterToolResult(ctx = {}) {
    return recordAfterToolResult(session, ctx);
  }

  async function afterToolResultFor(sessionKey, ctx = {}) {
    return recordAfterToolResult(sessionFor(sessionKey), ctx);
  }

  async function recordScanFor(activeSession, tool, text, findings, source = "untrusted") {
    const digest = crypto
      .createHash("sha256")
      .update(String(text ?? ""), "utf8")
      .digest("hex");
    const decision = await activeSession.recordToolResult(tool, digest, {
      source,
      scanFindings: Array.isArray(findings) ? [...findings] : [],
      ok: true,
      dataClass: "public",
    });
    return { recorded: true, decision };
  }

  async function recordInboundFor(sessionKey, text, findings) {
    return recordScanFor(sessionFor(sessionKey), "prompt_input", text, findings, "untrusted");
  }

  async function recordOutboundFor(sessionKey, text, findings) {
    return recordScanFor(sessionFor(sessionKey), "message_output", text, findings, "untrusted");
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
    for (const extra of extraSessions.values()) {
      try {
        extra.close();
      } catch {
        // ignore
      }
    }
    extraSessions.clear();
    await warden.close();
  }

  return {
    warden,
    session,
    beforeToolCall,
    beforeToolCallFor,
    afterToolResult,
    afterToolResultFor,
    recordInboundFor,
    recordOutboundFor,
    verifyIntegrity: verifyIntegrityNow,
    close,
  };
}
