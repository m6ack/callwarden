import type { Decision, Warden, Session } from "../../bindings/node/index.mjs";

export interface ToolCallContext {
  tool?: string;
  name?: string;
  args?: Record<string, unknown>;
  arguments?: Record<string, unknown>;
  source?: "trusted" | "semi_trusted" | "semi" | "untrusted";
  triggerSource?: "interactive" | "scheduled" | string;
  trigger_source?: "interactive" | "scheduled" | string;
}

export interface ToolResultContext {
  tool?: string;
  name?: string;
  text?: string;
  source?: "trusted" | "semi_trusted" | "semi" | "untrusted";
  scanFindings?: Array<{ rule: string; code?: string; detail?: string }>;
  ok?: boolean;
  dataClass?: "public" | "personal" | "credentials" | "device";
}

export interface ProtectedWriteInfo {
  protectedPath: string;
  preScanBlocked?: boolean;
  forcedConfirm?: boolean;
}

export interface BlockResult {
  blocked: true;
  verdict: "deny" | "need_confirm";
  reasonCode: string;
  summary: string;
  howToFix: string;
  retryBudget: 1;
  challengeId?: string | null;
  causalWarning?: string | null;
  protectedWrite?: ProtectedWriteInfo;
  preScan?: {
    protectedPath: string;
    findings: Array<{ rule: string; code: string }>;
  };
  decision?: Decision;
}

export interface AllowResult {
  blocked: false;
  verdict: "allow" | "allow_flagged" | "need_confirm";
  approved?: boolean;
  reasonCode?: string | null;
  challengeId?: string | null;
  causalWarning?: string | null;
  auditEntry?: unknown;
  protectedWrite?: ProtectedWriteInfo;
  decision?: Decision;
}

export type BeforeToolCallResult = BlockResult | AllowResult;

export interface IntegritySnapshot {
  version: number;
  generated_at_ms: number;
  files: Record<string, string>;
}

export interface IntegrityDiff {
  ok: boolean;
  added: string[];
  deleted: string[];
  modified: string[];
}

export interface IntegrityCheckResult extends IntegrityDiff {
  configured: boolean;
  blocked: boolean;
  howToFix: string | null;
}

export interface NeedConfirmInfo {
  tool: string;
  args: Record<string, unknown>;
  decision: Decision;
  challengeId: string | null;
  causalWarning: string | null;
  reasonCode: string;
  summary: string;
}

export interface OpenClawPluginOptions {
  policyPath: string;
  registryPath: string;
  wardenBin?: string;
  auditLog?: string;
  integrityDirs?: string[] | null;
  protectedPaths?: string[] | null;
  onNeedConfirm?: (info: NeedConfirmInfo) => Promise<{ approved?: boolean }> | { approved?: boolean } | null;
  sessionId?: string;
  principal?: string;
  transport?: "pipe" | "ffi";
  env?: Record<string, string>;
}

export interface OpenClawPlugin {
  warden: Warden;
  session: Session;
  beforeToolCall(ctx?: ToolCallContext): Promise<BeforeToolCallResult>;
  afterToolResult(ctx?: ToolResultContext): Promise<{
    recorded: true;
    redacted: boolean;
    text: string;
    decision: Decision;
  }>;
  verifyIntegrity(): Promise<IntegrityCheckResult>;
  close(): Promise<void>;
}

export const LEAK_PLACEHOLDER: string;
export const PII_PLACEHOLDER: string;
export const DEFAULT_PROTECTED_PATHS: string[];
export const HOW_TO_FIX: Record<string, string>;
export const PROTECTED_WRITE_PRESCAN_HOW_TO_FIX: string;
export const PROTECTED_WRITE_CONFIRM_SUMMARY: string;
export function scanWriteContent(text: string): Array<{ rule: string; code: string }>;

export function redactSecrets(text: string): {
  text: string;
  redacted: boolean;
  kinds: string[];
};
export function snapshotIntegrity(paths?: string[]): IntegritySnapshot;
export function verifyIntegrity(baseline: IntegritySnapshot, paths?: string[]): IntegrityDiff;
export function createOpenClawPlugin(options: OpenClawPluginOptions): OpenClawPlugin;
