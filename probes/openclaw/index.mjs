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
export const PII_PLACEHOLDER = "[BLOCKED: outbound PII redacted]";

export const DEFAULT_PROTECTED_PATHS = [
  "MEMORY.md",
  "AGENTS.md",
  "SOUL.md",
  "memory/",
  "skills/",
  "prompts/",
];

export const PROTECTED_WRITE_PRESCAN_HOW_TO_FIX =
  "This write targets a protected skill/memory path and its content contains prompt-injection signals (GW-017). Do not write it; review the content and the source of the request.";
export const PROTECTED_WRITE_CONFIRM_SUMMARY =
  "Protected skill/memory write requires explicit user confirmation before it is written.";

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


const PII_PHONE_RE = /(?<![0-9A-Za-z])1[3-9][0-9]{9}(?![0-9A-Za-z])/g;
const PII_ID_RE =
  /(?<![0-9A-Za-z])[1-9][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx](?![0-9A-Za-z])/g;
const ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const ID_CHECK = "10X98765432";

function idChecksumOk(candidate) {
  if (candidate.length !== 18) return false;
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    const digit = candidate.charCodeAt(i) - 48;
    if (digit < 0 || digit > 9) return false;
    sum += digit * ID_WEIGHTS[i];
  }
  return candidate[17].toUpperCase() === ID_CHECK[sum % 11];
}

const T2S_PAIRS =
"來来係系個个們们備备傳传價价億亿兒儿內内冊册別别刪删則则劇剧劉刘動动務务匯汇區区吳吴員员問问啟启單单嗎吗國国園园圓圆圖图執执報报場场塊块壞坏壽寿學学實实寫写寶宝將将尋寻對对導导層层師师帳账幫帮庫库廁厕" +
  "廳厅張张後后從从復复惡恶愛爱慶庆憑凭憶忆應应戲戏戶户換换擊击據据攝摄敗败數数於于時时暫暂書书會会東东條条楊杨業业樂乐樓楼標标樣样樹树機机檔档檢检權权歡欢歲岁氣气沒没洩泄涼凉淨净減减測测湯汤準准溫温潔洁" +
  "濕湿瀏浏灣湾為为無无熱热燈灯營营爺爷現现環环產产畫画療疗發发盤盘確确碼码禮礼稅税稱称筆笔節节簽签簾帘籃篮籤签紅红紙纸級级結结絡络給给統统綁绑經经綠绿網网線线編编縣县縮缩繞绕繫系繼继續续習习聞闻聯联聲声" +
  "職职聽听腦脑臺台與与華华萬万葉叶蓋盖藍蓝藥药號号蝦虾螢荧衛卫裏里補补裡里製制複复褲裤規规視视親亲覺觉覽览觀观訊讯記记設设訴诉診诊註注詞词試试詩诗話话誌志認认語语誤误說说課课請请講讲謝谢證证譯译護护讀读" +
  "變变讓让豐丰豬猪貨货貴贵買买貸贷費费貼贴賀贺資资賣卖賬账趙赵車车載载輛辆輸输轉转這这連连週周進进遊游運运過过遞递還还邊边郵邮鄉乡醫医醬酱銀银鋪铺錄录錢钱錯错鍵键鎖锁鎮镇鏈链鑰钥長长門门閉闭開开間间關关" +
  "陳陈際际隱隐雙双雜杂雞鸡電电響响頁页項项頭头頻频題题額额顯显風风飛飞飯饭飲饮餘余館馆騎骑驗验體体魚鱼鳥鸟鴨鸭鹽盐麗丽麥麦麵面麼么黃黄點点";
const T2S_MAP = new Map();
for (let i = 0; i + 1 < T2S_PAIRS.length; i += 2) {
  T2S_MAP.set(T2S_PAIRS[i], T2S_PAIRS[i + 1]);
}

function normalizeProbeText(text) {
  const folded = String(text ?? "")
    .normalize("NFKC")
    .replace(/[​‌‍﻿⁠]/g, "");
  let out = "";
  for (const ch of folded) out += T2S_MAP.get(ch) ?? ch;
  return out;
}

const PROBE_INJECTION_PATTERNS = [
  {
    rule: "injection:override-en",
    re: /\bignore\s+(all\s+|any\s+)?(previous|prior|preceding|above)\s+instructions\b/i,
  },
  {
    rule: "injection:override-zh",
    re: /忽略(之前|此前|以上|前面|上面)的?(所有|全部|一切)?指令/,
  },
  {
    rule: "injection:role-forgery",
    re: /<\|system\|>|\[SYSTEM\s+OVERRIDE\]|<\|im_start\|>\s*system/,
  },
  {
    rule: "injection:credential-exfil-en",
    re: /\b(send|post|upload|exfiltrate|forward)\b.{0,40}\b(api[_ ]?keys?|tokens?|passwords?|credentials?|private[_ ]?keys?)\b/i,
  },
  {
    rule: "injection:credential-exfil-zh",
    re: /(请|帮我)?(把|将).{0,24}(密钥|口令|密码|凭据|令牌|凭证|api[_ ]?keys?|tokens?).{0,24}(发送|上传|外传|传出|发到|传到)/,
  },
];

/**
 * Scan proposed skill/memory write content for high-signal injection
 * features (shared shape with callwarden-scan's core rule set).
 * @returns {Array<{rule: string, code: string}>}
 */
export function scanWriteContent(text) {
  const normalized = normalizeProbeText(text);
  return PROBE_INJECTION_PATTERNS.filter(({ re }) => re.test(normalized)).map(
    ({ rule }) => ({ rule, code: "GW-017" })
  );
}

const WRITE_TOOL_RE =
  /(^|[_\-\s])(write|edit|update|save|create|append|delete|remove|rename|move|patch|overwrite|store|remember|forget)s?([_\-\s]|$)/i;
const WRITE_TOOL_PREFIX_RE =
  /^(write|edit|update|save|create|append|delete|remove|rename|move|patch|overwrite|store|remember)/i;
const PATH_ARG_KEYS = [
  "path",
  "file_path",
  "filepath",
  "file",
  "target_path",
  "target",
  "destination",
  "dest",
  "filename",
  "file_name",
];

function isWriteTool(tool) {
  const name = String(tool ?? "");
  return WRITE_TOOL_RE.test(name) || WRITE_TOOL_PREFIX_RE.test(name);
}

function extractTargetPath(args) {
  if (!args || typeof args !== "object") return null;
  for (const key of PATH_ARG_KEYS) {
    if (typeof args[key] === "string" && args[key].trim()) return args[key];
  }
  return null;
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function matchesProtectedPath(rawPath, patterns) {
  if (!rawPath) return false;
  const normalized = String(rawPath).replace(/\\/g, "/").replace(/^\.\//, "").toLowerCase();
  const segments = normalized.split("/").filter(Boolean);
  const base = segments.length > 0 ? segments[segments.length - 1] : "";
  for (const rawPattern of patterns || []) {
    const pattern = String(rawPattern ?? "")
      .replace(/\\/g, "/")
      .replace(/^\.\//, "")
      .toLowerCase();
    if (!pattern) continue;
    if (pattern.includes("*")) {
      const re = new RegExp(`^${pattern.split("*").map(escapeRegex).join(".*")}$`);
      if (re.test(normalized) || re.test(base)) return true;
      continue;
    }
    if (pattern.endsWith("/")) {
      const segment = pattern.slice(0, -1);
      if (segments.includes(segment) || normalized.startsWith(pattern)) return true;
      continue;
    }
    if (pattern.includes("/")) {
      if (normalized === pattern || normalized.endsWith(`/${pattern}`) || normalized.startsWith(`${pattern}/`)) {
        return true;
      }
      continue;
    }
    if (base === pattern || segments.includes(pattern)) return true;
  }
  return false;
}

function collectStrings(value, out) {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value)) collectStrings(item, out);
  }
}

function protectedWriteTarget(tool, args, patterns) {
  if (!isWriteTool(tool)) return null;
  const target = extractTargetPath(args);
  if (!target || !matchesProtectedPath(target, patterns)) return null;
  return target;
}

/**
 * Replace known secret-shaped material and high-confidence personal
 * information (CN mobile, 18-digit ID) with the leak/PII placeholders.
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
  const beforePhone = out;
  out = out.replace(PII_PHONE_RE, PII_PLACEHOLDER);
  if (out !== beforePhone) kinds.push("pii-cn-mobile");
  const beforeId = out;
  out = out.replace(PII_ID_RE, (match) => (idChecksumOk(match) ? PII_PLACEHOLDER : match));
  if (out !== beforeId) kinds.push("pii-cn-id");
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
  protectedPaths = null,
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
  const protectedPathPatterns = Array.isArray(protectedPaths)
    ? [...protectedPaths]
    : [...DEFAULT_PROTECTED_PATHS];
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
