/**
 * Type declarations for the zero-dependency NanoWarden Node.js binding.
 */

export type Verdict = "allow" | "allow_flagged" | "need_confirm" | "deny";
export type SourceTier = "trusted" | "semi" | "semi_trusted" | "untrusted";

export interface ReasonDetail {
  code: string;
  params?: Record<string, string | number | boolean>;
}

export interface CausalContext {
  taint_source: string;
  recent_channel: string;
  steps_ago: number;
  blast_radius_hint?: string;
}

export interface SummaryFacts {
  tool: string;
  canonical_target?: string;
  risk_level?: string;
  irreversible?: boolean;
  causal_context?: CausalContext;
}

export interface ChallengeNotice {
  challenge_id: string;
  normalized_call_hash: string;
  expires_at_ms: number;
}

export interface ScanFinding {
  rule: string;
  code?: string;
  detail?: string;
}

export interface DecisionRaw {
  verdict: Verdict;
  reason?: ReasonDetail;
  summary_facts: SummaryFacts;
  challenge?: ChallengeNotice;
  flags: string[];
}

export interface AuditEntry {
  v: number;
  ts_ms: number;
  engine_version: string;
  policy_hash: string;
  rule_version: string;
  event_digest: string;
  decision: Verdict;
  reason_code?: string;
  state_fingerprint: string;
  params: { mode: string; keys?: string[]; summary_digest?: string };
  flags: string[];
  prev_hash: string;
  hash: string;
}

export class NanoWardenError extends Error {
  reasonCode: string | null;
  errorCode: number | null;
  constructor(message: string, options?: { reasonCode?: string | null; errorCode?: number | null });
}

export class NanoWardenDenied extends NanoWardenError {
  summary: string;
  decision: Decision;
  constructor(reasonCode: string, summary: string, decision: Decision);
}

export class NanoWardenConfirmRequired extends NanoWardenError {
  challengeId: string | null;
  decision: Decision;
  summary: string;
  constructor(challengeId: string | null, decision: Decision, summary?: string | null);
}

export class Decision {
  raw: DecisionRaw;
  rawDecision: DecisionRaw;
  auditEntry: AuditEntry | null;
  verdict: Verdict;
  reason: ReasonDetail;
  reasonCode: string | null;
  summaryFacts: SummaryFacts;
  challenge: ChallengeNotice | null;
  flags: string[];
  summary: string;
  readonly causalWarning: string | null;
}

export interface VerifyResult {
  valid: boolean;
  brokenAt: number | null;
}

export interface WardenFilesOptions {
  policyPath: string;
  registryPath: string;
  wardenBin?: string;
  auditLog?: string;
  principal?: string;
  transport?: "pipe" | "ffi";
  env?: Record<string, string>;
}

export class Session {
  readonly sessionId: string;
  readonly principal: string;
  closed: boolean;
  evaluateToolCall(
    tool: string,
    args?: unknown,
    options?: {
      source?: SourceTier;
      confirmToken?: { challenge_id: string; mac: string } | null;
      channel?: string;
      resolvedPaths?: Array<{ path: string; resolved: string }> | null;
    }
  ): Promise<Decision>;
  recordToolResult(
    tool: string,
    textOrDigest: string | Buffer,
    options?: {
      source?: SourceTier;
      scanFindings?: ScanFinding[] | null;
      ok?: boolean;
      dataClass?: "public" | "personal" | "credentials" | "device";
      channel?: string;
    }
  ): Promise<Decision>;
  guard<TArgs extends unknown[], TResult>(
    tool: string,
    fn: (args: { path?: string } & Record<string, unknown>) => TResult
  ): (args?: Record<string, unknown>) => Promise<TResult>;
  exportState(): Promise<Record<string, unknown>>;
  importState(blob: Record<string, unknown> | string): Promise<void>;
  close(): void;
}

export class Warden {
  readonly principal: string;
  readonly sessionKeyHex: string;
  readonly stderrText: string;
  closed: boolean;
  static fromFiles(options: WardenFilesOptions): Warden;
  newSession(sessionId?: string): Session;
  version(): Promise<string>;
  verifyAuditChain(entries: AuditEntry[]): Promise<VerifyResult>;
  close(): Promise<void>;
}

export const PATH_FIELDS: Set<string>;
export const REASON_SUMMARIES: Record<string, string>;
export function resolveOne(raw: string): string | null;
export function resolvePathFacts(args: unknown): Array<{ path: string; resolved: string }>;
export function findWardenBinary(explicit?: string): string;
export function loadKoffiHook(libPath?: string): Promise<{ koffi: unknown; lib: unknown }>;
