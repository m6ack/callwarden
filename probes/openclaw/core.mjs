// Pure NanoWarden probe helpers shared by the legacy OpenClaw lifecycle
// probe (index.mjs) and the native OpenClaw 2026 plugin (plugin.mjs):
// placeholders, redaction, injection pre-scan, protected write paths and
// host-side realpath facts. No child processes, no network, zero deps.
// Self-contained inside probes/openclaw so installed plugin copies work.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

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
 * features (shared shape with nanowarden-scan's core rule set).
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
  /^(write|edit|update|save|create|append|delete|remove|rename|move|patch|overwrite|store|remember|apply_patch$)/i;
// Path-shaped fields used across OpenClaw built-in tools and common MCP
// tools: `read`/`write`/`edit` use `path`, some hosts send `file_path` /
// `filePath`, memory tools use `path`, directory or view tools use `dir` /
// `directory` / `paths`.
const PATH_ARG_KEYS = [
  "path",
  "file_path",
  "filePath",
  "filepath",
  "file",
  "target_path",
  "target",
  "dir",
  "directory",
  "destination",
  "dest",
  "filename",
  "file_name",
  "paths",
];
const PATCH_PATH_MARKERS = [
  "*** Add File: ",
  "*** Update File: ",
  "*** Delete File: ",
  "*** Move to: ",
];

export function isWriteTool(tool) {
  const name = String(tool ?? "");
  if (/^apply_patch$/i.test(name)) return true;
  return WRITE_TOOL_RE.test(name) || WRITE_TOOL_PREFIX_RE.test(name);
}

/**
 * Translate camelCase tool argument keys (e.g. OpenClaw's `extractMode`,
 * `timeoutSeconds`, `filePath`) to the canonical snake_case capability
 * schema (`extract_mode`, `timeout_seconds`, `file_path`) before handing the
 * call to the deterministic engine. Values are never modified; keys that
 * would collide with an existing snake_case key are left untouched so the
 * engine rejects the ambiguity (fail-closed GW-004).
 */
export function normalizeEngineArgs(args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return args;
  let changed = false;
  const out = {};
  for (const [key, value] of Object.entries(args)) {
    if (!/[A-Z]/.test(key)) {
      out[key] = value;
      continue;
    }
    const snake = key
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
      .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
      .toLowerCase();
    if (snake === key || Object.hasOwn(args, snake) || Object.hasOwn(out, snake)) {
      // Ambiguous duplicate spelling: keep the original key so the engine
      // rejects it instead of silently picking one value.
      out[key] = value;
      continue;
    }
    out[snake] = value;
    changed = true;
  }
  return changed ? out : args;
}

/**
 * Extract target paths from the OpenClaw `apply_patch` envelope grammar
 * (`*** Add File:` / `*** Update File:` / `*** Delete File:` /
 * `*** Move to:`), mirroring the host's pre-execution path derivation.
 */
export function extractPatchPaths(text) {
  if (typeof text !== "string" || !text.includes("***")) return [];
  const paths = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trimStart();
    if (!line.startsWith("***")) continue;
    const trimmed = line.trimEnd();
    for (const marker of PATCH_PATH_MARKERS) {
      if (trimmed.startsWith(marker)) {
        const target = trimmed.slice(marker.length).trim();
        if (target) paths.push(target);
        break;
      }
    }
  }
  return paths;
}

export function extractTargetPaths(args) {
  if (!args || typeof args !== "object") return [];
  const paths = [];
  for (const key of PATH_ARG_KEYS) {
    const value = args[key];
    if (typeof value === "string" && value.trim()) {
      paths.push(value);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === "string" && item.trim()) paths.push(item);
      }
    }
  }
  if (typeof args.input === "string") {
    paths.push(...extractPatchPaths(args.input));
  }
  return paths;
}

export function extractTargetPath(args) {
  const paths = extractTargetPaths(args);
  return paths.length > 0 ? paths[0] : null;
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function matchesProtectedPath(rawPath, patterns) {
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

export function collectStrings(value, out) {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value)) collectStrings(item, out);
  }
}

export function protectedWriteTarget(tool, args, patterns, extraPaths = []) {
  if (!isWriteTool(tool)) return null;
  const candidates = [...extractTargetPaths(args), ...(Array.isArray(extraPaths) ? extraPaths : [])];
  for (const target of candidates) {
    if (typeof target === "string" && matchesProtectedPath(target, patterns)) return target;
  }
  return null;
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
 * Redact known secret shapes, high-confidence PII and planted policy
 * canaries from outbound text (used by native OpenClaw message_sending and
 * tool-result persistence hooks).
 * @returns {{text: string, redacted: boolean, kinds: string[]}}
 */
export function redactOutbound(text, canaries = []) {
  const result = redactSecrets(text);
  let out = result.text;
  const kinds = [...result.kinds];
  let canaryHit = false;
  for (const canary of canaries || []) {
    if (typeof canary === "string" && canary && out.includes(canary)) {
      out = out.split(canary).join(LEAK_PLACEHOLDER);
      canaryHit = true;
    }
  }
  if (canaryHit && !kinds.includes("canary")) kinds.push("canary");
  return { text: out, redacted: out !== String(text ?? ""), kinds };
}

// ─── host-side realpath facts (mirrors bindings/node; pure fs/path) ────

export const PATH_FIELDS = new Set(PATH_ARG_KEYS);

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

export function resolveOne(raw, baseDir = process.cwd()) {
  if (typeof raw !== "string" || raw === "") return null;
  const expanded = expandTilde(raw);
  let folded = lexicalFold(expanded);
  if (!path.isAbsolute(folded)) folded = path.join(baseDir, folded);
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

export function resolvePathFacts(args, baseDir = process.cwd()) {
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
      const resolved = resolveOne(raw, baseDir);
      if (resolved !== null) facts.push({ path: raw, resolved });
    }
  }
  if (typeof args.input === "string") {
    for (const raw of extractPatchPaths(args.input)) {
      const resolved = resolveOne(raw, baseDir);
      if (resolved !== null) facts.push({ path: raw, resolved });
    }
  }
  return facts;
}
