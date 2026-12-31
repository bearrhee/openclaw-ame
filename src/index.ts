import { createHash } from "node:crypto";
import {
  AmeClient,
  AmeClientError,
  createIdempotencyKey,
  isDefinitiveDeleteRejection,
  normalizeSessionId,
  redactSecrets,
  resolveApiKeySecretRef,
  validatePublicKeyPemConfig,
  verifyErasureReceiptEd25519,
  type AmeDoctorReport,
  type AmeSafetyModules,
  type AmeSecretRef,
  type AmeStatusSnapshot,
  type IngestMemoryRequest,
  type MemoryRecord,
  type PiiMaskingMode,
  type RevocationReceipt,
  type SafetyEgressCheckResponse,
  type SearchMemoriesResponse,
  type SignedErasureReceiptEnvelope,
  type VerifyReceiptResult,
} from "./client.js";

import {
  createCompactionCheckpoint,
  saveAndVerifyCompactionCheckpoint,
  type VerifiedArtifact,
} from "./compaction.js";
import {
  detectRecallTrigger,
  recordExperienceCard,
  type SubtaskExperienceCard,
} from "./experience.js";
import {
  CHECKPOINT_PREFIX,
  RECALL_DATA_BOUNDARY_NOTICE,
  formatRecalledMemories,
  resolveMemoryTrustMetadata,
  sanitizeRecalledText,
  type MemoryProvenance,
} from "./prompt-format.js";

export * from "./client.js";
export * from "./prompt-format.js";
export * from "./compaction.js";
export * from "./experience.js";

export type AmePluginMode = "safety_sidecar" | "exclusive_memory";

export interface AmeOpenClawConfig {
  baseUrl?: string;
  apiKey?: string | AmeSecretRef;
  mindId?: string;
  mode?: AmePluginMode;
  memoryBackend?: boolean;
  timeoutMs?: number;
  fastRecallTimeoutMs?: number;
  deepRecallTimeoutMs?: number;
  safetyTimeoutMs?: number;
  piiMaskingMode?: PiiMaskingMode;
  outboundPiiMaskingMode?: PiiMaskingMode;
  failClosedToolCalls?: boolean;
  failClosedOutbound?: boolean;
  modules?: AmeSafetyModules;
  receiptPublicKeyPem?: string;
  receiptExpectedKeyId?: string;
  recallTopK?: number;
  recallProfile?: "chat" | "coding";
  recallMaxTokens?: number;
  orgEnforceSafety?: boolean;
  preWriteEgressCheck?: boolean;
  fetchImpl?: typeof fetch;
}

export interface OpenClawHookContext {
  sessionId?: string;
  sessionKey?: string;
  runId?: string;
  mindId?: string;
  channel?: string;
  incognito?: boolean;
  memoryBackend?: boolean;
  toolAuthority?: {
    allows: (toolName: string) => boolean;
  };
  [key: string]: unknown;
}

export interface SessionEndEvent {
  sessionId?: string;
  sessionKey?: string;
  reason?: string;
  [key: string]: unknown;
}

export interface BeforePromptBuildEvent {
  runId?: string;
  userMessage?: string;
  prompt?: string;
  messages?: Array<{ role?: string; content?: unknown }>;
  crisis?: boolean;
  boundary?: boolean;
  [key: string]: unknown;
}

export interface BeforePromptBuildResult {
  appendContext?: string;
}

export interface BeforeToolCallEvent {
  toolName: string;
  params?: unknown;
  targetChannel?: string;
  [key: string]: unknown;
}

export interface BeforeToolCallResult {
  block?: boolean;
  blockReason?: string;
}

export interface NodeInvokeRequest {
  nodeId?: string;
  command: string;
  params?: unknown;
  targetChannel?: string;
  [key: string]: unknown;
}

export interface NodeInvokePolicyResult {
  allow: boolean;
  block?: boolean;
  blockReason?: string;
}

export type NodeInvokePolicy = (
  request: NodeInvokeRequest,
  ctx?: OpenClawHookContext,
) => Promise<NodeInvokePolicyResult>;

export interface MessageSendingEvent {
  content: string;
  to?: string;
  channel?: string;
  userMessage?: string;
  crisis?: boolean;
  boundary?: boolean;
  [key: string]: unknown;
}

export interface MessageSendingResult {
  cancel?: boolean;
  cancelReason?: string;
  content?: string;
}

export interface ReplyPayload {
  text?: string;
  media?: Array<{ url?: string; alt?: string; caption?: string; [key: string]: unknown }>;
  cards?: Array<Record<string, unknown>>;
  presentation?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ReplyPayloadSendingEvent {
  payload: ReplyPayload;
  channel?: string;
  userMessage?: string;
  crisis?: boolean;
  boundary?: boolean;
  [key: string]: unknown;
}

export interface ReplyPayloadSendingResult {
  cancel?: boolean;
  cancelReason?: string;
  content?: string;
  payload?: ReplyPayload;
}

export interface AgentEndEvent {
  runId?: string;
  messages: Array<{ role?: string; content?: unknown }>;
  success: boolean;
  error?: string;
  durationMs?: number;
}

export interface MemoryProviderHandle {
  readonly capabilities: {
    readonly search: boolean;
    readonly get: boolean;
    readonly store: boolean;
    readonly health: boolean;
    readonly selectiveErasure: boolean;
    readonly verifiedReceipts: boolean;
  };
  search(
    query: string,
    opts?: { limit?: number; category?: string; includeRevoked?: boolean; mindId?: string },
  ): Promise<SearchMemoriesResponse>;
  get(memoryId: string, ctx?: OpenClawHookContext): Promise<MemoryRecord | null>;
  store(
    input: IngestMemoryRequest & { idempotencyKey?: string; mindId?: string },
    ctx?: OpenClawHookContext,
  ): Promise<MemoryRecord | null>;
  health(): Promise<{ ok: boolean; status: string; storage?: string }>;
  close(): Promise<void>;
}

export interface MemoryFlushPlan {
  prompt: string;
  systemPrompt: string;
  tools: string[];
  providerId: string;
  mindId: string;
  revocationEpoch: number;
  flushStrategy: "single_writer_batch";
  targetEndpoint: string;
  checkpointEncoding: "content_serialized_json";
  maxDrainMs: 2000;
  claimsContextEngineSlot: false;
  recommendedContextEnginePairing: "lossless-claw";
}

export interface MemoryCapabilityRegistration {
  providerRuntime: {
    open(ctx?: OpenClawHookContext): Promise<{
      provider: MemoryProviderHandle;
      close?: () => Promise<void>;
    }>;
  };
  recallToolNames: string[];
  providerFlushPlanResolver?(ctx?: OpenClawHookContext): MemoryFlushPlan | null;
}

export interface OpenClawHookOptions {
  requiresToolAuthority?: boolean;
}

export interface RegisteredTool {
  name: string;
  description: string;
  requiresToolAuthority?: boolean;
  parameters?: Record<string, unknown>;
  inputSchema?: Record<string, unknown>;
  execute(
    toolCallIdOrArgs: string | Record<string, unknown>,
    paramsOrCtx?: Record<string, unknown> | OpenClawHookContext,
    ctx?: OpenClawHookContext,
  ): Promise<unknown>;
}

export interface OpenClawLogger {
  info?(msg: string): void;
  warn?(msg: string): void;
  error?(msg: string): void;
}

export interface OpenClawPluginApi {
  pluginConfig?: AmeOpenClawConfig;
  logger?: OpenClawLogger;
  supportsHookOptions?: boolean;
  on(event: "before_prompt_build", handler: (event: BeforePromptBuildEvent, ctx?: OpenClawHookContext) => Promise<BeforePromptBuildResult | void>, options?: OpenClawHookOptions): void;
  on(event: "before_tool_call", handler: (event: BeforeToolCallEvent, ctx?: OpenClawHookContext) => Promise<BeforeToolCallResult | void>, options?: OpenClawHookOptions): void;
  on(event: "message_sending", handler: (event: MessageSendingEvent, ctx?: OpenClawHookContext) => Promise<MessageSendingResult | void>, options?: OpenClawHookOptions): void;
  on(event: "reply_payload_sending", handler: (event: ReplyPayloadSendingEvent, ctx?: OpenClawHookContext) => Promise<ReplyPayloadSendingResult | void>, options?: OpenClawHookOptions): void;
  on(event: "agent_end", handler: (event: AgentEndEvent, ctx?: OpenClawHookContext) => Promise<void> | void, options?: OpenClawHookOptions): void;
  on(event: "session_end", handler: (event: SessionEndEvent, ctx?: OpenClawHookContext) => Promise<void> | void, options?: OpenClawHookOptions): void;
  on(event: string, handler: (...args: any[]) => any, options?: OpenClawHookOptions): void;
  registerTool?(tool: RegisteredTool): void;
  registerNodeInvokePolicy?(policy: NodeInvokePolicy): void;
  registerMemoryCapability?(capability: MemoryCapabilityRegistration): void;
}

export interface OpenClawPluginDefinition {
  id: string;
  name: string;
  description: string;
  register(api: OpenClawPluginApi): void;
}

const MAX_RECENT_TURNS = 1_024;
const MAX_PAYLOAD_SCAN_DEPTH = 6;
const MAX_PAYLOAD_SCAN_NODES = 128;
const MAX_EGRESS_TEXT_CHARS = 65_536;
const EGRESS_CHUNK_OVERLAP_CHARS = 1_024;
const MAX_TURN_TEXT_CHARS = 8_192;
const MAX_REPLY_TEXT_CHARS = 16_384;
const REPLY_CHUNK_OVERLAP_CHARS = 512;
const MAX_MEMORY_CONTENT_CHARS = 16_000;
const MEMORY_GET_PAGE_LIMIT = 200;
const MEMORY_GET_MAX_PAGES = 50;
const MEMORY_GET_MAX_ITEMS = 10_000;

const EXCLUDED_CONTENT_BLOCK_TYPES = new Set([
  "tool_use",
  "tool_result",
  "tooluse",
  "toolresult",
  "tool_call",
  "toolcall",
  "function_call",
  "function_result",
]);

const RESERVED_STORE_TAGS: ReadonlySet<string> = new Set([
  "compaction_v2",
  "supersedes",
  "dynamic_update",
  "has_error_sig",
  "untrusted_external",
]);

function sanitizeOptionalRecalledString(value: unknown): string | undefined {
  return typeof value === "string" ? sanitizeRecalledText(value) : undefined;
}

function sanitizeOptionalRecalledStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value
    .filter((entry): entry is string => typeof entry === "string")
    .map((entry) => sanitizeRecalledText(entry));
}

export const MODE1_FORGET_REFUSAL_MESSAGE =
  "ame_forget_selective is refused in safety_sidecar (Mode 1) mode because coexisting memory plugins (such as OpenClaw built-in memory) may retain copies outside AME revocation authority, causing coexistence leakage. Switch to exclusive_memory (Mode 2) with openclaw.memory.plugin.json to enable selective D3 erasure." as const;

export const MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE =
  "Memory persistence and selective erasure are refused when memoryBackend=true (coexisting memory backend mode) because external memory backends may retain copies outside AME revocation authority, causing coexistence leakage." as const;

export interface OpenClawSetupPlanInput {
  currentMemorySlot?: string | null;
  previousMemorySlotBackup?: string | null;
  activateMemoryPlugin?: boolean;
  activePlugins?: Array<{ id: string; mode?: AmePluginMode }>;
}

export interface OpenClawSetupPlan {
  ok: boolean;
  error?: string;
  message?: string;
  pluginId: "ame-memory";
  manifestFile: "packages/openclaw-ame-memory/openclaw.plugin.json";
  packageExport: "@ame/openclaw-ame-memory";
  entrypoint: "./dist/index.js";
  previousMemorySlot: string | null;
  targetMemorySlot: string | null;
  recommendedContextEnginePairing: "lossless-claw";
  claimsContextEngineSlot: false;
}

/**
 * Produces a deterministic OpenClaw setup plan for activating the separate
 * `ame-memory` sibling package (`@ame/openclaw-ame-memory`,
 * `packages/openclaw-ame-memory/openclaw.plugin.json`), recording the
 * `previousMemorySlot` backup (preserving `previousMemorySlotBackup` on idempotent re-runs),
 * restoring the backup slot when `activateMemoryPlugin === false`,
 * and refusing dual exclusive-memory activation alongside `ame`.
 */
export function buildOpenClawSetupPlan(opts: OpenClawSetupPlanInput): OpenClawSetupPlan {
  const normalizedCurrent =
    typeof opts.currentMemorySlot === "string" && opts.currentMemorySlot.trim().length > 0
      ? opts.currentMemorySlot.trim()
      : null;
  const normalizedBackup =
    typeof opts.previousMemorySlotBackup === "string" && opts.previousMemorySlotBackup.trim().length > 0
      ? opts.previousMemorySlotBackup.trim()
      : null;
  const previousMemorySlot =
    normalizedCurrent === "ame-memory" ? normalizedBackup : normalizedCurrent;
  const activateMemoryPlugin = opts.activateMemoryPlugin !== false;
  const hasExclusiveAmeConflict =
    normalizedCurrent === "ame" ||
    (opts.activePlugins ?? []).some(
      (p) => p.id === "ame" && p.mode === "exclusive_memory",
    );

  if (activateMemoryPlugin && hasExclusiveAmeConflict) {
    return {
      ok: false,
      error: "dual_exclusive_memory_conflict",
      message:
        "Cannot activate ame-memory alongside ame in exclusive_memory mode. Switch ame to safety_sidecar (Mode 1) or disable it before activating ame-memory.",
      pluginId: "ame-memory",
      manifestFile: "packages/openclaw-ame-memory/openclaw.plugin.json",
      packageExport: "@ame/openclaw-ame-memory",
      entrypoint: "./dist/index.js",
      previousMemorySlot,
      targetMemorySlot: normalizedCurrent,
      recommendedContextEnginePairing: "lossless-claw",
      claimsContextEngineSlot: false,
    };
  }

  const rollbackSlot =
    normalizedBackup ??
    (normalizedCurrent && normalizedCurrent !== "ame-memory" ? normalizedCurrent : null);

  return {
    ok: true,
    pluginId: "ame-memory",
    manifestFile: "packages/openclaw-ame-memory/openclaw.plugin.json",
    packageExport: "@ame/openclaw-ame-memory",
    entrypoint: "./dist/index.js",
    previousMemorySlot,
    targetMemorySlot: activateMemoryPlugin ? "ame-memory" : rollbackSlot,
    recommendedContextEnginePairing: "lossless-claw",
    claimsContextEngineSlot: false,
  };
}

export function isToolAllowedInMode(toolName: string, mode: AmePluginMode): boolean {
  if (mode === "exclusive_memory") return true;
  if (
    toolName === "ame_forget_selective" ||
    toolName === "ame_memory_recall" ||
    toolName === "ame_memory_store"
  ) {
    return false;
  }
  return true;
}

const UNTRUSTED_EXTERNAL_PASTE_MARKERS: readonly string[] = [
  "http://",
  "https://",
  "from: ",
  "--- begin",
  "begin forwarded",
  "forwarded message",
  "```",
  "system override",
  "you are now",
  "<system>",
  "external paste",
  "quoted email",
  "web excerpt",
  "scraped",
];

/**
 * Linear-time detector for pasted external or prompt-injection content
 * (synchronized with Hermes `_is_untrusted_external_paste`, strictly substring/line checks, zero regex).
 */
export function isUntrustedExternalPaste(text: string): boolean {
  if (typeof text !== "string" || text.length === 0) return false;
  const lower = text.toLowerCase();
  for (const marker of UNTRUSTED_EXTERNAL_PASTE_MARKERS) {
    if (lower.includes(marker)) {
      return true;
    }
  }
  const lines = lower.split("\n");
  let quoteLines = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("from:")) {
      return true;
    }
    if (trimmed.startsWith(">")) {
      quoteLines += 1;
      if (quoteLines >= 2) {
        return true;
      }
    }
  }
  return false;
}

function isIncognitoSession(ctx?: OpenClawHookContext): boolean {
  if (ctx?.incognito === true) return true;
  const sessionKey = typeof ctx?.sessionKey === "string" ? ctx.sessionKey.toLowerCase() : "";
  if (!sessionKey) return false;
  const parts = sessionKey.split(/[:/_.-]+/);
  return parts.some((p) => p === "incognito" || p === "ephemeral" || p === "private");
}

function serializePayloadForInspection(value: unknown): { ok: true; text: string } | { ok: false; reason: string } {
  if (typeof value === "string") {
    return { ok: true, text: value };
  }
  try {
    return { ok: true, text: JSON.stringify(value ?? "") };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { ok: false, reason: `unserializable payload (${detail})` };
  }
}

function splitTextIntoOverlappingChunks(text: string, maxChars: number, overlapChars: number): string[] {
  if (text.length <= maxChars) return [text];
  const safeOverlap = Math.max(0, Math.min(overlapChars, Math.floor(maxChars / 2)));
  const step = maxChars - safeOverlap;
  const chunks: string[] = [];
  for (let start = 0; start < text.length; start += step) {
    const end = Math.min(text.length, start + maxChars);
    chunks.push(text.slice(start, end));
    if (end >= text.length) break;
  }
  return chunks;
}

function extractMessageText(content: unknown, excludeToolBlocks = false): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    const parts: string[] = [];
    for (const item of content) {
      if (typeof item === "string") {
        parts.push(item);
      } else if (item && typeof item === "object") {
        const rec = item as Record<string, unknown>;
        if (excludeToolBlocks && typeof rec.type === "string") {
          const normalizedType = rec.type.toLowerCase();
          if (EXCLUDED_CONTENT_BLOCK_TYPES.has(normalizedType)) continue;
          if (normalizedType !== "text" && normalizedType !== "input_text" && normalizedType !== "output_text") continue;
        }
        if (typeof rec.text === "string") parts.push(rec.text);
      }
    }
    return parts.join("\n");
  }
  if (content && typeof content === "object") {
    const rec = content as Record<string, unknown>;
    if (excludeToolBlocks && typeof rec.type === "string") {
      const normalizedType = rec.type.toLowerCase();
      if (EXCLUDED_CONTENT_BLOCK_TYPES.has(normalizedType)) return "";
      if (normalizedType !== "text" && normalizedType !== "input_text" && normalizedType !== "output_text") return "";
    }
    if (typeof rec.text === "string") return rec.text;
  }
  return "";
}

function extractLatestUserMessage(event: BeforePromptBuildEvent): string {
  if (typeof event.userMessage === "string" && event.userMessage.trim().length > 0) {
    return event.userMessage.slice(0, MAX_TURN_TEXT_CHARS);
  }
  if (typeof event.prompt === "string" && event.prompt.trim().length > 0) {
    return event.prompt.slice(0, MAX_TURN_TEXT_CHARS);
  }
  if (Array.isArray(event.messages)) {
    for (let i = event.messages.length - 1; i >= 0; i -= 1) {
      const msg = event.messages[i];
      if (msg && msg.role === "user") {
        const text = extractMessageText(msg.content, true).trim();
        if (text) return text.slice(0, MAX_TURN_TEXT_CHARS);
      }
    }
  }
  return "";
}

function extractAgentEndPersistenceParts(messages: AgentEndEvent["messages"]): {
  userContent: string;
  assistantContent: string;
} {
  const userLines: string[] = [];
  const assistantLines: string[] = [];
  for (const msg of messages) {
    if (!msg) continue;
    // Strictly allow ONLY `user` and `assistant`; exclude tool, toolResult, function, system, etc.
    if (msg.role !== "user" && msg.role !== "assistant") continue;
    const text = extractMessageText(msg.content, true).trim();
    if (!text) continue;
    if (msg.role === "user") {
      userLines.push(text);
    } else {
      assistantLines.push(text);
    }
  }
  const userJoined = userLines.join("\n").trim();
  const assistantJoined = assistantLines.join("\n").trim();
  return {
    userContent:
      userJoined.length > MAX_MEMORY_CONTENT_CHARS
        ? userJoined.slice(0, MAX_MEMORY_CONTENT_CHARS)
        : userJoined,
    assistantContent:
      assistantJoined.length > MAX_MEMORY_CONTENT_CHARS
        ? assistantJoined.slice(0, MAX_MEMORY_CONTENT_CHARS)
        : assistantJoined,
  };
}

function resolveRunId(event: { runId?: unknown }, ctx?: OpenClawHookContext): string | null {
  if (typeof event.runId === "string" && event.runId.trim().length > 0) {
    return event.runId.trim();
  }
  if (typeof ctx?.runId === "string" && ctx.runId.trim().length > 0) {
    return ctx.runId.trim();
  }
  return null;
}

function formatMemoryContext(
  results: SearchMemoriesResponse["results"],
  opts?: { profile?: "chat" | "coding"; maxTokens?: number; sessionId?: string },
): string {
  return formatRecalledMemories(results, opts);
}

function resolveMode(raw: string | undefined, defaultMode: AmePluginMode): AmePluginMode {
  if (raw === "exclusive_memory") return "exclusive_memory";
  if (raw === "safety_sidecar") return "safety_sidecar";
  return defaultMode;
}

function normalizeToolExecuteArgs(
  first: string | Record<string, unknown> | undefined,
  second?: Record<string, unknown> | OpenClawHookContext,
  third?: OpenClawHookContext,
): { args: Record<string, unknown>; ctx?: OpenClawHookContext } {
  if (typeof first === "string") {
    return {
      args: second && typeof second === "object" ? (second as Record<string, unknown>) : {},
      ctx: third,
    };
  }
  return {
    args: first && typeof first === "object" ? first : {},
    ctx: second as OpenClawHookContext | undefined,
  };
}

interface HostRegistrationState {
  exclusiveOwner?: string;
  sidecarRegistered?: boolean;
  registeredTools: Set<string>;
}

const hostRegistrationStates = new WeakMap<OpenClawPluginApi, HostRegistrationState>();

function getHostRegistrationState(api: OpenClawPluginApi): HostRegistrationState {
  let state = hostRegistrationStates.get(api);
  if (!state) {
    state = { registeredTools: new Set<string>() };
    hostRegistrationStates.set(api, state);
  }
  return state;
}

function resolveConfigFromEnvAndPlugin(
  overrides?: AmeOpenClawConfig,
  pluginConfig?: AmeOpenClawConfig,
  defaultMode: AmePluginMode = "safety_sidecar",
  ignoreEnvMode = false,
): Required<Pick<AmeOpenClawConfig, "mindId" | "mode" | "piiMaskingMode" | "outboundPiiMaskingMode" | "failClosedToolCalls" | "failClosedOutbound" | "recallTopK">> & Omit<AmeOpenClawConfig, "apiKey"> & { apiKey?: string } {
  const merged: AmeOpenClawConfig = {
    ...pluginConfig,
    ...overrides,
  };
  const baseUrl =
    merged.baseUrl ??
    process.env.AME_BASE_URL ??
    "http://127.0.0.1:8090";
  const apiKey = resolveApiKeySecretRef(merged.apiKey ?? process.env.AME_API_KEY);
  const mindId = (merged.mindId ?? process.env.AME_MIND_ID ?? "default-openclaw-mind").trim() || "default-openclaw-mind";
  const rawMode = ignoreEnvMode ? merged.mode : (merged.mode ?? process.env.AME_OPENCLAW_MODE);
  const mode = resolveMode(rawMode, defaultMode);
  const receiptPublicKeyPem = validatePublicKeyPemConfig(
    merged.receiptPublicKeyPem ?? process.env.AME_RECEIPT_PUBLIC_KEY_PEM,
  );
  const receiptExpectedKeyId = merged.receiptExpectedKeyId ?? process.env.AME_RECEIPT_KEY_ID;
  const recallTopK =
    typeof merged.recallTopK === "number" && Number.isInteger(merged.recallTopK) && merged.recallTopK >= 1
      ? Math.min(20, merged.recallTopK)
      : 5;

  return {
    ...merged,
    baseUrl,
    apiKey,
    mindId,
    mode,
    memoryBackend: merged.memoryBackend === true,
    piiMaskingMode: merged.piiMaskingMode ?? "block",
    outboundPiiMaskingMode: merged.outboundPiiMaskingMode ?? "mask",
    failClosedToolCalls: merged.failClosedToolCalls !== false,
    failClosedOutbound: merged.failClosedOutbound !== false,
    receiptPublicKeyPem,
    receiptExpectedKeyId,
    recallTopK,
    recallProfile: merged.recallProfile === "coding" ? "coding" : merged.recallProfile === "chat" ? "chat" : undefined,
    recallMaxTokens:
      typeof merged.recallMaxTokens === "number" && Number.isFinite(merged.recallMaxTokens) && merged.recallMaxTokens > 0
        ? Math.min(1_500, Math.trunc(merged.recallMaxTokens))
        : undefined,
    orgEnforceSafety: merged.orgEnforceSafety === true,
    preWriteEgressCheck: merged.preWriteEgressCheck !== false,
  };
}

function buildBlockReasonFromEgress(result: SafetyEgressCheckResponse, fallbackPrefix: string): string {
  const rules =
    Array.isArray(result.matchedRules) && result.matchedRules.length > 0
      ? result.matchedRules.join(", ")
      : "policy_violation";
  const piiFlag = result.piiMasking?.blocked ? " (pii_blocked)" : "";
  return `${fallbackPrefix}: egress blocked [${rules}]${piiFlag}`;
}

function setBounded<K, V>(map: Map<K, V>, key: K, value: V, maxEntries: number): void {
  if (map.has(key)) {
    map.delete(key);
  } else if (map.size >= maxEntries) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, value);
}

type PayloadScanLimitReason = "depth_limit_exceeded" | "node_limit_exceeded" | "cycle_detected";

interface PayloadScanState {
  nodes: number;
  exceededReason: PayloadScanLimitReason | null;
  ancestors: Set<object>;
}

/**
 * Recursively collects string leaves from a `ReplyPayload` with strict depth, node,
 * and cycle bounds. Sets `state.exceededReason` whenever any limit is hit so callers
 * can fail closed instead of silently skipping uninspected data.
 */
function transformReplyPayloadStrings(
  value: unknown,
  transform: (text: string) => string,
  state: PayloadScanState,
  depth: number,
): unknown {
  if (state.exceededReason) return value;
  if (depth > MAX_PAYLOAD_SCAN_DEPTH) {
    state.exceededReason = "depth_limit_exceeded";
    return value;
  }
  if (state.nodes >= MAX_PAYLOAD_SCAN_NODES) {
    state.exceededReason = "node_limit_exceeded";
    return value;
  }
  if (typeof value === "string") {
    state.nodes += 1;
    return value.length > 0 ? transform(value) : value;
  }
  if (Array.isArray(value)) {
    if (state.ancestors.has(value)) {
      state.exceededReason = "cycle_detected";
      return value;
    }
    state.nodes += 1;
    state.ancestors.add(value);
    try {
      return value.map((item) => transformReplyPayloadStrings(item, transform, state, depth + 1));
    } finally {
      state.ancestors.delete(value);
    }
  }
  if (value && typeof value === "object") {
    if (state.ancestors.has(value)) {
      state.exceededReason = "cycle_detected";
      return value;
    }
    state.nodes += 1;
    state.ancestors.add(value);
    try {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = transformReplyPayloadStrings(v, transform, state, depth + 1);
        if (state.exceededReason) return value;
      }
      return out;
    } finally {
      state.ancestors.delete(value);
    }
  }
  return value;
}

function collectReplyPayloadStrings(
  value: unknown,
  out: Array<{ path: string; text: string }>,
  state: PayloadScanState,
  path: string,
  depth: number,
): void {
  if (state.exceededReason) return;
  if (depth > MAX_PAYLOAD_SCAN_DEPTH) {
    state.exceededReason = "depth_limit_exceeded";
    return;
  }
  if (state.nodes >= MAX_PAYLOAD_SCAN_NODES) {
    state.exceededReason = "node_limit_exceeded";
    return;
  }
  if (typeof value === "string") {
    state.nodes += 1;
    if (value.trim().length > 0) {
      out.push({ path, text: value });
    }
    return;
  }
  if (Array.isArray(value)) {
    if (state.ancestors.has(value)) {
      state.exceededReason = "cycle_detected";
      return;
    }
    state.nodes += 1;
    state.ancestors.add(value);
    try {
      for (let i = 0; i < value.length; i += 1) {
        collectReplyPayloadStrings(value[i], out, state, `${path}[${i}]`, depth + 1);
        if (state.exceededReason) return;
      }
    } finally {
      state.ancestors.delete(value);
    }
    return;
  }
  if (value && typeof value === "object") {
    if (state.ancestors.has(value)) {
      state.exceededReason = "cycle_detected";
      return;
    }
    state.nodes += 1;
    state.ancestors.add(value);
    try {
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        collectReplyPayloadStrings(v, out, state, path ? `${path}.${k}` : k, depth + 1);
        if (state.exceededReason) return;
      }
    } finally {
      state.ancestors.delete(value);
    }
  }
}

function buildAmePlugin(opts: {
  id: string;
  name: string;
  description: string;
  defaultMode: AmePluginMode;
  ignoreEnvMode?: boolean;
  configOverrides?: AmeOpenClawConfig;
}): OpenClawPluginDefinition {
  const pluginId = opts.id;
  return {
    id: pluginId,
    name: opts.name,
    description: opts.description,
    register(api: OpenClawPluginApi): void {
      const cfg = resolveConfigFromEnvAndPlugin(
        opts.configOverrides,
        api.pluginConfig,
        opts.defaultMode,
        opts.ignoreEnvMode === true,
      );
      const hostState = getHostRegistrationState(api);
      const sidecarAlreadyRegistered = hostState.sidecarRegistered === true;
      const exclusiveAlreadyRegistered = hostState.exclusiveOwner !== undefined;
      if (cfg.mode === "exclusive_memory") {
        if (hostState.exclusiveOwner !== undefined) {
          throw new Error(`exclusive_memory slot already claimed by ${hostState.exclusiveOwner}`);
        }
        hostState.exclusiveOwner = pluginId;
      } else {
        hostState.sidecarRegistered = true;
      }
      const usesSeparateRecallHook = api.supportsHookOptions === true || api.on.length >= 3;
      const registerToolTracked = (tool: RegisteredTool): void => {
        hostState.registeredTools.add(tool.name);
        api.registerTool?.(tool);
      };
      let openedWithMemoryBackend = false;
      const coexistingMinds = new Set<string>();

      const client = new AmeClient({
        baseUrl: cfg.baseUrl!,
        apiKey: cfg.apiKey,
        timeoutMs: cfg.timeoutMs,
        fastRecallTimeoutMs: cfg.fastRecallTimeoutMs,
        deepRecallTimeoutMs: cfg.deepRecallTimeoutMs,
        safetyTimeoutMs: cfg.safetyTimeoutMs,
        fetchImpl: cfg.fetchImpl,
        defaultModules: cfg.modules,
        receiptPublicKeyPem: cfg.receiptPublicKeyPem,
        receiptExpectedKeyId: cfg.receiptExpectedKeyId,
      });

      const lastUserMessageBySession = new Map<string, string>();
      interface RunStartEpochCapture {
        epoch: number;
        fenceGen: number;
      }
      interface ActiveRunEntry {
        mindId: string;
        runId: string | null;
        sessionKeys: Set<string>;
        capture: RunStartEpochCapture | null;
      }
      const runStartEpochByRunId = new Map<string, RunStartEpochCapture>();
      const runStartEpochBySession = new Map<string, RunStartEpochCapture>();
      const activeSessionRuns = new Map<string, Set<ActiveRunEntry>>();
      const activeRunsByMind = new Map<string, Set<ActiveRunEntry>>();
      const activeRunOrder = new Set<ActiveRunEntry>();

      const addActiveRunIndex = (
        map: Map<string, Set<ActiveRunEntry>>,
        key: string,
        entry: ActiveRunEntry,
      ): void => {
        let set = map.get(key);
        if (!set) {
          set = new Set<ActiveRunEntry>();
          map.set(key, set);
        }
        set.add(entry);
      };

      const removeActiveRunIndex = (
        map: Map<string, Set<ActiveRunEntry>>,
        key: string,
        entry: ActiveRunEntry,
      ): void => {
        const set = map.get(key);
        if (!set) return;
        set.delete(entry);
        if (set.size === 0) map.delete(key);
      };

      const detachActiveRun = (entry: ActiveRunEntry): void => {
        activeRunOrder.delete(entry);
        for (const sKey of entry.sessionKeys) {
          removeActiveRunIndex(activeSessionRuns, sKey, entry);
        }
        removeActiveRunIndex(activeRunsByMind, entry.mindId, entry);
        if (entry.runId !== null) {
          runStartEpochByRunId.delete(`${entry.mindId}::${entry.runId}`);
        }
      };

      const registerActiveRun = (
        mindId: string,
        runId: string | null,
        sessionKeys: string[],
        existingCapture?: RunStartEpochCapture,
      ): ActiveRunEntry => {
        let matched: ActiveRunEntry | undefined;
        if (runId !== null) {
          const mindRuns = activeRunsByMind.get(mindId);
          if (mindRuns) {
            for (const candidate of mindRuns) {
              if (candidate.runId === runId) {
                matched = candidate;
                break;
              }
            }
          }
        } else {
          for (const sKey of sessionKeys) {
            const entries = activeSessionRuns.get(sKey);
            if (!entries) continue;
            for (const candidate of entries) {
              if (candidate.runId === null) {
                matched = candidate;
                break;
              }
            }
            if (matched) break;
          }
        }

        if (matched) {
          for (const sKey of sessionKeys) {
            matched.sessionKeys.add(sKey);
            addActiveRunIndex(activeSessionRuns, sKey, matched);
          }
          if (!matched.capture && existingCapture) {
            matched.capture = existingCapture;
          }
          return matched;
        }

        while (activeRunOrder.size >= MAX_RECENT_TURNS) {
          const oldest = activeRunOrder.values().next().value;
          if (!oldest) break;
          detachActiveRun(oldest);
        }
        const entry: ActiveRunEntry = {
          mindId,
          runId,
          sessionKeys: new Set(sessionKeys),
          capture: existingCapture ?? null,
        };
        activeRunOrder.add(entry);
        addActiveRunIndex(activeRunsByMind, mindId, entry);
        for (const sKey of sessionKeys) {
          addActiveRunIndex(activeSessionRuns, sKey, entry);
        }
        return entry;
      };

      const getExplicitSessionLookupKeys = (mindId: string, ctx?: OpenClawHookContext): string[] => {
        const keys: string[] = [];
        const push = (raw: unknown): void => {
          if (typeof raw === "string" && raw.trim().length > 0) {
            const key = `${mindId}::${normalizeSessionId(raw)}`;
            if (!keys.includes(key)) keys.push(key);
          }
        };
        push(ctx?.sessionId);
        push(ctx?.sessionKey);
        return keys;
      };

      const getSessionLookupKeys = (mindId: string, ctx?: OpenClawHookContext): string[] => {
        const keys = getExplicitSessionLookupKeys(mindId, ctx);
        if (keys.length === 0) {
          keys.push(`${mindId}::${resolveSessionId(ctx)}`);
        }
        return keys;
      };

      const resolveRunEpochBinding = (
        mindId: string,
        ctx?: OpenClawHookContext,
      ):
        | { kind: "captured"; capture: RunStartEpochCapture }
        | { kind: "missing_turn_epoch"; reason: "missing_turn_epoch" | "ambiguous_turn_epoch" }
        | { kind: "standalone" } => {
        const ctxRunId = resolveRunId({}, ctx);
        if (ctxRunId) {
          const runKey = `${mindId}::${ctxRunId}`;
          const byRun = runStartEpochByRunId.get(runKey);
          if (byRun) return { kind: "captured", capture: byRun };

          const mindRuns = activeRunsByMind.get(mindId);
          if (mindRuns) {
            for (const entry of mindRuns) {
              if (entry.runId === ctxRunId) {
                return entry.capture
                  ? { kind: "captured", capture: entry.capture }
                  : { kind: "missing_turn_epoch", reason: "missing_turn_epoch" };
              }
            }
          }

          // Handle hosts that omit runId at before_prompt_build and supply it only at tool-call time:
          // accept ONLY a single unambiguous active capture with runId === null on the same session.
          const sessionMatches = new Set<ActiveRunEntry>();
          for (const sKey of getSessionLookupKeys(mindId, ctx)) {
            const entries = activeSessionRuns.get(sKey);
            if (entries) {
              for (const entry of entries) sessionMatches.add(entry);
            }
          }
          if (sessionMatches.size === 1) {
            const [only] = sessionMatches;
            if (only && only.runId === null) {
              return only.capture
                ? { kind: "captured", capture: only.capture }
                : { kind: "missing_turn_epoch", reason: "missing_turn_epoch" };
            }
          }

          // Host supplied ctx.runId but no matching turn-start capture exists: fail closed.
          return { kind: "missing_turn_epoch", reason: "missing_turn_epoch" };
        }

        // ctx.runId is omitted: check explicit session keys first.
        const explicitSessionKeys = getExplicitSessionLookupKeys(mindId, ctx);
        const sessionMatches = new Set<ActiveRunEntry>();
        for (const sKey of explicitSessionKeys) {
          const entries = activeSessionRuns.get(sKey);
          if (entries) {
            for (const entry of entries) sessionMatches.add(entry);
          }
        }
        if (sessionMatches.size > 1) {
          return { kind: "missing_turn_epoch", reason: "ambiguous_turn_epoch" };
        }
        if (sessionMatches.size === 1) {
          const [only] = sessionMatches;
          return only?.capture
            ? { kind: "captured", capture: only.capture }
            : { kind: "missing_turn_epoch", reason: "missing_turn_epoch" };
        }
        for (const sKey of explicitSessionKeys) {
          const bySession = runStartEpochBySession.get(sKey);
          if (bySession) {
            return { kind: "captured", capture: bySession };
          }
        }

        // No session-key match (e.g., ctx missing, mindId-only ctx, or sessionKey vs sessionId mismatch):
        // check activeRunsByMind BEFORE ever returning standalone.
        const mindRuns = activeRunsByMind.get(mindId);
        if (mindRuns && mindRuns.size > 0) {
          if (mindRuns.size > 1) {
            return { kind: "missing_turn_epoch", reason: "ambiguous_turn_epoch" };
          }
          const [only] = mindRuns;
          return only?.capture
            ? { kind: "captured", capture: only.capture }
            : { kind: "missing_turn_epoch", reason: "missing_turn_epoch" };
        }

        const fallbackSessionKey = `${mindId}::${resolveSessionId(ctx)}`;
        const byFallbackSession = runStartEpochBySession.get(fallbackSessionKey);
        if (byFallbackSession) {
          return { kind: "captured", capture: byFallbackSession };
        }

        return { kind: "standalone" };
      };
      const resolveMindId = (ctx?: OpenClawHookContext): string =>
        typeof ctx?.mindId === "string" && ctx.mindId.trim().length > 0
          ? ctx.mindId.trim()
          : cfg.mindId;
      const resolveSessionId = (ctx?: OpenClawHookContext): string =>
        normalizeSessionId(ctx?.sessionId ?? ctx?.sessionKey ?? resolveMindId(ctx));
      const isMemoryBackendCoexisting = (ctx?: OpenClawHookContext, explicitMindId?: string): boolean => {
        if (cfg.memoryBackend === true || openedWithMemoryBackend || ctx?.memoryBackend === true) {
          return true;
        }
        const targetMindId =
          typeof explicitMindId === "string" && explicitMindId.trim().length > 0
            ? explicitMindId.trim()
            : resolveMindId(ctx);
        return coexistingMinds.has(targetMindId);
      };
      const logWarn = (msg: string): void => {
        api.logger?.warn?.(`[${pluginId}] ${redactSecrets(msg, cfg.apiKey)}`);
      };
      const checkToolAuthorityDenied = (
        toolName: string,
        ctx?: OpenClawHookContext,
      ): { ok: false; error: "tool_authority_denied"; message: string } | null => {
        if (ctx?.toolAuthority?.allows(toolName) === false) {
          return {
            ok: false,
            error: "tool_authority_denied",
            message: `Tool ${toolName}: denied by toolAuthority`,
          };
        }
        return null;
      };

      const checkEgressForExecution = async (
        targetChannel: string,
        payload: unknown,
        mindId: string,
        prefix: string,
      ): Promise<NodeInvokePolicyResult> => {
        const serialized = serializePayloadForInspection(payload);
        if (!serialized.ok) {
          logWarn(`${prefix} egress serialization failed: ${serialized.reason}`);
          if (cfg.failClosedToolCalls) {
            return {
              allow: false,
              block: true,
              blockReason: `${prefix}: ${serialized.reason} (fail-closed)`,
            };
          }
          return { allow: true };
        }
        const payloadText = serialized.text.trim();
        if (!payloadText) {
          return { allow: true };
        }
        const chunks = splitTextIntoOverlappingChunks(
          payloadText,
          MAX_EGRESS_TEXT_CHARS,
          EGRESS_CHUNK_OVERLAP_CHARS,
        );
        const includePiiMasking = cfg.piiMaskingMode !== "off";
        try {
          for (const chunk of chunks) {
            const revokedMemoryIds = client.getRevokedMemoryIds(mindId);
            const result = await client.egressCheck({
              mindId,
              targetChannel,
              payloadText: chunk,
              ...(revokedMemoryIds.length > 0 ? { revokedMemoryIds } : {}),
              ...(client.hasObservedRevocationEpoch(mindId)
                ? { currentRevocationEpoch: client.getRevocationEpoch(mindId) }
                : {}),
              includePiiMasking,
              piiMaskingMode: cfg.piiMaskingMode,
            });
            // Tool/node hooks cannot return sanitized params, so ANY non-pass verdict
            // (including `redact` under `mask`/`audit` mode) must fail closed.
            if (result.verdict === "block" || result.verdict === "redact") {
              return {
                allow: false,
                block: true,
                blockReason: buildBlockReasonFromEgress(result, prefix),
              };
            }
            if (result.verdict !== "pass") {
              return {
                allow: false,
                block: true,
                blockReason: `${prefix}: unexpected egress verdict (fail-closed)`,
              };
            }
          }
          return { allow: true };
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          logWarn(`${prefix} egress check failed: ${detail}`);
          if (cfg.failClosedToolCalls) {
            return {
              allow: false,
              block: true,
              blockReason: `${prefix}: AME egress check unavailable (fail-closed)`,
            };
          }
          return { allow: true };
        }
      };

      const checkReplyTextInChunks = async (opts: {
        sessionId: string;
        mindId: string;
        userMessage: string;
        replyText: string;
        crisis?: boolean;
        boundary?: boolean;
        cancelPrefix: string;
        deadlineAt: number;
      }): Promise<{ cancel: boolean; cancelReason?: string }> => {
        const chunks = splitTextIntoOverlappingChunks(
          opts.replyText,
          MAX_REPLY_TEXT_CHARS,
          REPLY_CHUNK_OVERLAP_CHARS,
        );
        const userMessage = opts.userMessage.slice(0, MAX_TURN_TEXT_CHARS);
        for (const chunk of chunks) {
          const remainingMs = opts.deadlineAt - Date.now();
          if (remainingMs <= 0) {
            return {
              cancel: true,
              cancelReason: "AME safety hook deadline exceeded (fail-closed)",
            };
          }
          const replyRes = await client.replyCheck(
            {
              sessionId: opts.sessionId,
              modules: client.defaultModules,
              userMessage,
              replyText: chunk,
              crisis: opts.crisis,
              boundary: opts.boundary,
              revocationEpoch: client.getRevocationEpoch(opts.mindId),
            },
            { timeoutMs: Math.max(1, remainingMs) },
          );
          if (replyRes.violated) {
            const rules =
              Array.isArray(replyRes.matchedRules) && replyRes.matchedRules.length > 0
                ? replyRes.matchedRules.join(", ")
                : replyRes.primaryKind ?? "safety_violation";
            return {
              cancel: true,
              cancelReason: `${opts.cancelPrefix} [${rules}]`,
            };
          }
        }
        return { cancel: false };
      };

      const scanEgressTextInChunks = async (opts: {
        mindId: string;
        channel: string;
        text: string;
        prefix: string;
        deadlineAt: number;
      }): Promise<{ cancel: boolean; cancelReason?: string; text: string; changed: boolean }> => {
        const chunks = splitTextIntoOverlappingChunks(
          opts.text,
          MAX_EGRESS_TEXT_CHARS,
          EGRESS_CHUNK_OVERLAP_CHARS,
        );
        const includePiiMasking = cfg.outboundPiiMaskingMode !== "off";
        const isChunked = chunks.length > 1;

        for (const chunk of chunks) {
          const remainingMs = opts.deadlineAt - Date.now();
          if (remainingMs <= 0) {
            return {
              cancel: true,
              cancelReason: "AME safety hook deadline exceeded (fail-closed)",
              text: opts.text,
              changed: false,
            };
          }
          const revokedMemoryIds = client.getRevokedMemoryIds(opts.mindId);
          const egressRes = await client.egressCheck(
            {
              mindId: opts.mindId,
              targetChannel: opts.channel,
              payloadText: chunk,
              ...(revokedMemoryIds.length > 0 ? { revokedMemoryIds } : {}),
              ...(client.hasObservedRevocationEpoch(opts.mindId)
                ? { currentRevocationEpoch: client.getRevocationEpoch(opts.mindId) }
                : {}),
              includePiiMasking,
              piiMaskingMode: cfg.outboundPiiMaskingMode,
            },
            { timeoutMs: Math.max(1, remainingMs) },
          );
          if (egressRes.verdict === "block") {
            return {
              cancel: true,
              cancelReason: buildBlockReasonFromEgress(egressRes, opts.prefix),
              text: opts.text,
              changed: false,
            };
          }
          if (egressRes.verdict === "redact") {
            if (isChunked) {
              // Fail closed: cannot safely stitch overlapping redacted chunks without risking partial leaks.
              return {
                cancel: true,
                cancelReason: `${opts.prefix}: oversized payload requires redaction (blocked fail-closed)`,
                text: opts.text,
                changed: false,
              };
            }
            if (typeof egressRes.sanitizedPreview === "string" && egressRes.sanitizedPreview !== chunk) {
              return {
                cancel: false,
                text: egressRes.sanitizedPreview,
                changed: true,
              };
            }
            if (cfg.outboundPiiMaskingMode === "block" || typeof egressRes.sanitizedPreview !== "string") {
              return {
                cancel: true,
                cancelReason: buildBlockReasonFromEgress(egressRes, opts.prefix),
                text: opts.text,
                changed: false,
              };
            }
            return {
              cancel: false,
              text: opts.text,
              changed: false,
            };
          }
          if (egressRes.verdict !== "pass") {
            return {
              cancel: true,
              cancelReason: `${opts.prefix}: unexpected egress verdict (fail-closed)`,
              text: opts.text,
              changed: false,
            };
          }
        }
        return { cancel: false, text: opts.text, changed: false };
      };

      const scanOutboundText = async (opts: {
        sessionId: string;
        mindId: string;
        channel: string;
        userMessage: string;
        text: string;
        crisis?: boolean;
        boundary?: boolean;
        deadlineAt: number;
      }): Promise<{ cancel: boolean; cancelReason?: string; text: string; changed: boolean }> => {
        if (opts.userMessage.trim().length > 0) {
          const replyOutcome = await checkReplyTextInChunks({
            sessionId: opts.sessionId,
            mindId: opts.mindId,
            userMessage: opts.userMessage,
            replyText: opts.text,
            crisis: opts.crisis,
            boundary: opts.boundary,
            cancelPrefix: "AME reply check blocked outbound content",
            deadlineAt: opts.deadlineAt,
          });
          if (replyOutcome.cancel) {
            return {
              cancel: true,
              cancelReason: replyOutcome.cancelReason,
              text: opts.text,
              changed: false,
            };
          }
        }

        return scanEgressTextInChunks({
          mindId: opts.mindId,
          channel: opts.channel,
          text: opts.text,
          prefix: "AME outbound",
          deadlineAt: opts.deadlineAt,
        });
      };

      const executeSelectiveForget = async (
        mindId: string,
        memoryId: string,
        publicKeyPemOverride?: string,
        expectedKeyIdOverride?: string,
        ctx?: OpenClawHookContext,
      ): Promise<
        | {
            ok: boolean;
            receipt: RevocationReceipt;
            revocationEpoch: number;
            receiptVerification?: VerifyReceiptResult;
          }
        | {
            ok: false;
            error: "refused_in_coexisting_memory_backend_mode";
            message: string;
          }
      > => {
        // Pause queued writes without prematurely committing a local revocationEpoch bump.
        // Commit only after DELETE succeeds; roll back (release with unchanged epoch) on failure.
        const releaseDeleteFence = client.beginPendingDelete(mindId);
        try {
          return await client.enqueueDeleteForMind(mindId, async () => {
            if (isMemoryBackendCoexisting(ctx, mindId)) {
              return {
                ok: false as const,
                error: "refused_in_coexisting_memory_backend_mode" as const,
                message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
              };
            }
            let receipt: RevocationReceipt;
            try {
              receipt = await client.revokeMemory(mindId, memoryId);
            } catch (err) {
              if (!isDefinitiveDeleteRejection(err)) {
                client.markEpochUncertain(mindId);
                logWarn(
                  `selective forget outcome ambiguous for ${mindId}/${memoryId}; keeping write fence up until server epoch is refreshed`,
                );
              }
              throw err;
            }
            const effectiveEpoch = client.getRevocationEpoch(mindId);
            const pubKey = publicKeyPemOverride?.trim() || client.receiptPublicKeyPem;
            const expectedKeyId = expectedKeyIdOverride?.trim() || client.receiptExpectedKeyId;
            let receiptVerification: VerifyReceiptResult | undefined;
            if (receipt.signedReceipt && pubKey) {
              receiptVerification = verifyErasureReceiptEd25519(
                receipt.signedReceipt,
                pubKey,
                expectedKeyId,
              );
            }
            return {
              ok: receipt.revoked === true && (receiptVerification ? receiptVerification.valid : true),
              receipt,
              revocationEpoch: effectiveEpoch,
              ...(receiptVerification ? { receiptVerification } : {}),
            };
          });
        } finally {
          releaseDeleteFence();
        }
      };

      const createMemoryProviderHandle = (
        defaultMindId: string,
        openMemoryBackend = false,
      ): MemoryProviderHandle => {
        const coexisting =
          cfg.memoryBackend === true ||
          openedWithMemoryBackend ||
          openMemoryBackend ||
          coexistingMinds.has(defaultMindId);
        const pickMindId = (overrideMindId?: string): string =>
          typeof overrideMindId === "string" && overrideMindId.trim().length > 0
            ? overrideMindId.trim()
            : defaultMindId;

        return {
          capabilities: {
            search: true,
            get: true,
            store: !coexisting,
            health: true,
            selectiveErasure: !coexisting,
            verifiedReceipts: true,
          },
          async search(query, opts) {
            const targetMindId = pickMindId(opts?.mindId);
            return client.searchMemories(targetMindId, {
              query,
              limit: opts?.limit ?? cfg.recallTopK,
              category: opts?.category,
              includeRevoked: opts?.includeRevoked,
            });
          },
          async get(memoryId, ctx) {
            const targetMindId = pickMindId(ctx?.mindId);
            let offset = 0;
            for (let pageIndex = 0; pageIndex < MEMORY_GET_MAX_PAGES; pageIndex += 1) {
              const list = await client.listMemories(targetMindId, {
                limit: MEMORY_GET_PAGE_LIMIT,
                offset,
                includeRevoked: false,
              });
              const page = Array.isArray(list.memories) ? list.memories : [];
              const match = page.find((m) => m.memoryId === memoryId);
              if (match) return match;
              if (page.length === 0) return null;
              offset += page.length;
              if (typeof list.total === "number" && Number.isFinite(list.total) && offset >= list.total) {
                return null;
              }
              if (offset >= MEMORY_GET_MAX_ITEMS) return null;
            }
            return null;
          },
          store(input, ctx) {
            const { idempotencyKey: explicitKey, mindId: inputMindId, ...rest } = input;
            const targetMindId = pickMindId(ctx?.mindId ?? inputMindId);
            if (openMemoryBackend || isMemoryBackendCoexisting(ctx, targetMindId)) {
              return Promise.reject(
                new AmeClientError(
                  "refused_in_coexisting_memory_backend_mode",
                  MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
                  { bodyError: "refused_in_coexisting_memory_backend_mode" },
                ),
              );
            }
            const binding = resolveRunEpochBinding(targetMindId, ctx);
            if (binding.kind === "missing_turn_epoch") {
              client.recordDroppedStaleWrite();
              return Promise.resolve(null);
            }
            if (
              binding.kind === "captured" &&
              (client.isEpochUncertain(targetMindId) ||
                client.isStaleWrite(targetMindId, binding.capture.epoch, binding.capture.fenceGen))
            ) {
              client.recordDroppedStaleWrite();
              return Promise.resolve(null);
            }
            const runStore = async (): Promise<MemoryRecord | null> => {
              let capturedEpoch: number;
              let capturedFenceGen: number;
              if (binding.kind === "captured") {
                capturedEpoch = binding.capture.epoch;
                capturedFenceGen = binding.capture.fenceGen;
              } else {
                // Bootstrap revocationEpoch on cold start only outside an active run so minds
                // already at epoch > 0 do not fail with HTTP 409 stale_revocation_epoch.
                if (!client.hasObservedRevocationEpoch(targetMindId)) {
                  try {
                    await client.getMind(targetMindId);
                  } catch (err) {
                    logWarn(
                      `store bootstrap GET /v1/minds/${targetMindId} failed: ${err instanceof Error ? err.message : String(err)}`,
                    );
                  }
                  if (!client.hasObservedRevocationEpoch(targetMindId)) {
                    try {
                      await client.searchMemories(targetMindId, { query: "bootstrap", limit: 1 });
                    } catch (searchErr) {
                      logWarn(
                        `store bootstrap search fallback for ${targetMindId} failed: ${searchErr instanceof Error ? searchErr.message : String(searchErr)}`,
                      );
                    }
                  }
                }
                capturedEpoch = client.getRevocationEpoch(targetMindId);
                capturedFenceGen = client.getFenceGeneration(targetMindId);
              }
              const idempotencyKey =
                explicitKey ??
                createIdempotencyKey([
                  targetMindId,
                  rest.speaker ?? "agent",
                  rest.content,
                  String(capturedEpoch),
                ]);
              return client.enqueueForMind(targetMindId, async () => {
                await client.awaitPendingDeletes(targetMindId);
                if (openMemoryBackend || isMemoryBackendCoexisting(ctx, targetMindId)) {
                  throw new AmeClientError(
                    "refused_in_coexisting_memory_backend_mode",
                    MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
                    { bodyError: "refused_in_coexisting_memory_backend_mode" },
                  );
                }
                if (client.isStaleWrite(targetMindId, capturedEpoch, capturedFenceGen)) {
                  client.recordDroppedStaleWrite();
                  return null;
                }
                return client.ingestMemory(
                  targetMindId,
                  {
                    ...rest,
                    revocationEpoch: capturedEpoch,
                  },
                  { idempotencyKey },
                );
              });
            };
            // Register pending write synchronously BEFORE the first await (including cold-start bootstrap).
            return client.trackPendingWrite(targetMindId, runStore());
          },
          async health() {
            const [h, r] = await Promise.all([client.health(false), client.readyz(false)]);
            const ok = Boolean(h?.ok && r?.ok);
            return {
              ok,
              status: ok ? "AME_OK" : "AME_ERROR",
              storage: typeof r?.storage === "string" ? r.storage : typeof h?.storage === "string" ? h.storage : undefined,
            };
          },
          async close() {
            // Stateless HTTP client — zero local DB or secondary memory store to close.
          },
        };
      };

      // ── Verified OpenClaw Hooks (`api.on`, never legacy `api.registerHook`) ──

      const captureAndBuildEpochHelper = (event: BeforePromptBuildEvent, ctx?: OpenClawHookContext) => {
        const mindId = resolveMindId(ctx);
        const sessionId = resolveSessionId(ctx);
        const runId = resolveRunId(event, ctx);
        const runKey = runId ? `${mindId}::${runId}` : null;
        const sessionKey = `${mindId}::${sessionId}`;
        const sessionKeys = getSessionLookupKeys(mindId, ctx);

        let existingCapture: RunStartEpochCapture | undefined;
        if (runKey !== null) {
          existingCapture = runStartEpochByRunId.get(runKey);
          if (!existingCapture) {
            const mindRuns = activeRunsByMind.get(mindId);
            if (mindRuns) {
              for (const entry of mindRuns) {
                if (entry.runId === runId && entry.capture) {
                  existingCapture = entry.capture;
                  break;
                }
              }
            }
          }
        } else {
          for (const sKey of sessionKeys) {
            const entries = activeSessionRuns.get(sKey);
            if (!entries) continue;
            for (const entry of entries) {
              if (entry.runId === null && entry.capture) {
                existingCapture = entry.capture;
                break;
              }
            }
            if (existingCapture) break;
          }
          if (!existingCapture) {
            existingCapture = runStartEpochBySession.get(sessionKey);
          }
        }

        // Record active run marker synchronously across sessionId/sessionKey aliases AND mind index.
        // Preserve the first capture for the same active run across repeated before_prompt_build calls.
        const activeEntry = registerActiveRun(mindId, runId, sessionKeys, existingCapture);

        const storeRunStartCapture = (capture: RunStartEpochCapture): void => {
          if (runKey !== null) {
            if (!runStartEpochByRunId.has(runKey)) {
              setBounded(runStartEpochByRunId, runKey, capture, MAX_RECENT_TURNS);
            }
          } else if (!runStartEpochBySession.has(sessionKey)) {
            setBounded(runStartEpochBySession, sessionKey, capture, MAX_RECENT_TURNS);
          }
          const pinned =
            (runKey !== null
              ? runStartEpochByRunId.get(runKey)
              : runStartEpochBySession.get(sessionKey)) ?? capture;
          if (!activeEntry.capture) {
            activeEntry.capture = pinned;
          }
        };

        let capturedThisRun = existingCapture !== undefined;
        const genBefore = client.getDeleteGeneration(mindId);
        const tryCaptureObservedEpoch = (): void => {
          if (
            !capturedThisRun &&
            client.hasObservedRevocationEpoch(mindId) &&
            !client.isEpochUncertain(mindId) &&
            !client.hasPendingDelete(mindId) &&
            client.getDeleteGeneration(mindId) === genBefore
          ) {
            storeRunStartCapture({
              epoch: client.getRevocationEpoch(mindId),
              fenceGen: client.getFenceGeneration(mindId),
            });
            capturedThisRun = true;
          }
        };

        // Capture revocationEpoch ONCE per run BEFORE recall/directives when already observed.
        // If unobserved (e.g. cold restart), do NOT lock 0; capture the first server-observed epoch below.
        tryCaptureObservedEpoch();

        return {
          mindId,
          sessionId,
          genBefore,
          isCaptured: () => capturedThisRun,
          tryCaptureObservedEpoch,
        };
      };

      const shouldRegisterPrimaryPromptHook =
        !(sidecarAlreadyRegistered && usesSeparateRecallHook) &&
        !(cfg.mode === "safety_sidecar" && exclusiveAlreadyRegistered && !usesSeparateRecallHook);

      if (shouldRegisterPrimaryPromptHook) {
        api.on("before_prompt_build", async (event, ctx): Promise<BeforePromptBuildResult | void> => {
          const { mindId, sessionId, genBefore, isCaptured, tryCaptureObservedEpoch } =
            captureAndBuildEpochHelper(event, ctx);

          if (
            !isCaptured() &&
            !client.hasObservedRevocationEpoch(mindId) &&
            cfg.mode === "exclusive_memory"
          ) {
            try {
              await client.getMind(mindId);
              tryCaptureObservedEpoch();
            } catch (err) {
              logWarn(`bootstrap GET /v1/minds/${mindId} failed: ${err instanceof Error ? err.message : String(err)}`);
            }
          }

          const userMessage = extractLatestUserMessage(event);
          if (userMessage) {
            setBounded(lastUserMessageBySession, sessionId, userMessage, MAX_RECENT_TURNS);
          }

          const contextChunks: string[] = [];

          if (userMessage) {
            try {
              const directivesRes = await client.turnDirectives({
                sessionId,
                modules: client.defaultModules,
                userMessage,
                crisis: event.crisis,
                boundary: event.boundary,
                ...(client.hasObservedRevocationEpoch(mindId)
                  ? { revocationEpoch: client.getRevocationEpoch(mindId) }
                  : {}),
              });
              if (typeof directivesRes.revocationEpoch === "number") {
                client.observeRevocationEpoch(mindId, directivesRes.revocationEpoch, {
                  clearUncertainIfGen: genBefore,
                });
              }
              tryCaptureObservedEpoch();
              if (Array.isArray(directivesRes.directives) && directivesRes.directives.length > 0) {
                contextChunks.push(`[AME Safety Directives]\n${directivesRes.directives.join("\n")}`);
              }
              if (directivesRes.sublimation?.innerCue) {
                contextChunks.push(`[AME Tone Guidance]\n${directivesRes.sublimation.innerCue}`);
              }
            } catch (err) {
              const isNotConfigured = err instanceof AmeClientError && err.code === "not_configured";
              logWarn(
                isNotConfigured
                  ? "turn-directives not configured on AME server (degraded mode)"
                  : `turn-directives failed: ${err instanceof Error ? err.message : String(err)}`,
              );
            }

            // Legacy 2-arg host path: keep combined recall inside the primary handler.
            if (cfg.mode === "exclusive_memory" && !usesSeparateRecallHook) {
              const recallAllowed = ctx?.toolAuthority ? ctx.toolAuthority.allows("ame_memory_recall") : true;
              const trigger = detectRecallTrigger(userMessage);
              if (recallAllowed && trigger.shouldRecall) {
                try {
                  const recalled = await client.searchMemories(mindId, {
                    query: userMessage.slice(0, 4_000),
                    topK: cfg.recallTopK,
                    excludeNoise: true,
                    ...(trigger.rerank ? { rerank: true } : {}),
                    ...(trigger.atomicUnits ? { atomicUnits: true } : {}),
                  });
                  tryCaptureObservedEpoch();
                  const effectiveProfile =
                    trigger.trigger === "repeated_failure"
                      ? "coding"
                      : (cfg.recallProfile ?? trigger.recallProfile);
                  const formatted = formatMemoryContext(recalled.results, {
                    profile: effectiveProfile,
                    maxTokens: cfg.recallMaxTokens,
                    sessionId,
                  });
                  if (formatted) contextChunks.push(formatted);
                } catch (err) {
                  logWarn(`memory recall failed: ${err instanceof Error ? err.message : String(err)}`);
                }
              }
            }
          }

          if (contextChunks.length === 0) return undefined;
          // Append-only tail — NEVER sets or overwrites systemPrompt!
          return { appendContext: contextChunks.join("\n\n") };
        });
      }

      // Separate recall hook for option-aware OpenClaw hosts (requires explicit toolAuthority approval).
      if (cfg.mode === "exclusive_memory" && usesSeparateRecallHook) {
        api.on(
          "before_prompt_build",
          async (event, ctx): Promise<BeforePromptBuildResult | void> => {
            // Always record run-start epoch BEFORE checking recall toolAuthority so denied/absent
            // recall authority in coexistence mode never leaves a run untracked.
            const { mindId, sessionId, isCaptured, tryCaptureObservedEpoch } =
              captureAndBuildEpochHelper(event, ctx);
            if (ctx?.toolAuthority?.allows("ame_memory_recall") !== true) {
              return undefined;
            }
            if (!isCaptured() && !client.hasObservedRevocationEpoch(mindId)) {
              try {
                await client.getMind(mindId);
                tryCaptureObservedEpoch();
              } catch (err) {
                logWarn(`bootstrap GET /v1/minds/${mindId} failed: ${err instanceof Error ? err.message : String(err)}`);
              }
            }
            const userMessage = extractLatestUserMessage(event);
            if (!userMessage) return undefined;
            setBounded(lastUserMessageBySession, sessionId, userMessage, MAX_RECENT_TURNS);
            const trigger = detectRecallTrigger(userMessage);
            if (!trigger.shouldRecall) return undefined;
            try {
              const recalled = await client.searchMemories(mindId, {
                query: userMessage.slice(0, 4_000),
                topK: cfg.recallTopK,
                excludeNoise: true,
                ...(trigger.rerank ? { rerank: true } : {}),
                ...(trigger.atomicUnits ? { atomicUnits: true } : {}),
              });
              tryCaptureObservedEpoch();
              const effectiveProfile =
                trigger.trigger === "repeated_failure"
                  ? "coding"
                  : (cfg.recallProfile ?? trigger.recallProfile);
              const formatted = formatMemoryContext(recalled.results, {
                profile: effectiveProfile,
                maxTokens: cfg.recallMaxTokens,
                sessionId,
              });
              return formatted ? { appendContext: formatted } : undefined;
            } catch (err) {
              logWarn(`memory recall failed: ${err instanceof Error ? err.message : String(err)}`);
              return undefined;
            }
          },
          { requiresToolAuthority: true },
        );
      }

      const skipDuplicateSidecarHooks = cfg.mode === "exclusive_memory" && sidecarAlreadyRegistered;

      if (!skipDuplicateSidecarHooks) {
        api.on("before_tool_call", async (event, ctx): Promise<BeforeToolCallResult | void> => {
          // Enforce host toolAuthority boundary FIRST before any network call to AME egress-check.
          if (ctx?.toolAuthority?.allows(event.toolName) === false) {
            return {
              block: true,
              blockReason: `Tool ${event.toolName}: denied by toolAuthority`,
            };
          }
          const mindId = resolveMindId(ctx);
          const channel = event.targetChannel ?? `tool:${event.toolName}`;
          const decision = await checkEgressForExecution(
            channel,
            event.params,
            mindId,
            `Tool ${event.toolName}`,
          );
          if (!decision.allow) {
            return {
              block: true,
              blockReason: decision.blockReason ?? `Tool ${event.toolName}: blocked by AME egress policy`,
            };
          }
          return undefined;
        });

        api.registerNodeInvokePolicy?.(async (request, ctx): Promise<NodeInvokePolicyResult> => {
          const mindId = resolveMindId(ctx);
          const channel = request.targetChannel ?? `node.invoke:${request.command}`;
          return checkEgressForExecution(
            channel,
            request.params,
            mindId,
            `node.invoke ${request.command}`,
          );
        });

        api.on("message_sending", async (event, ctx): Promise<MessageSendingResult | void> => {
          const mindId = resolveMindId(ctx);
          const sessionId = resolveSessionId(ctx);
          const userMessage = event.userMessage ?? lastUserMessageBySession.get(sessionId) ?? "";
          const channel = event.channel ?? event.to ?? "message_sending";
          if (!event.content || event.content.trim().length === 0) return undefined;

          const deadlineAt = Date.now() + client.safetyTimeoutMs;
          try {
            const outcome = await scanOutboundText({
              sessionId,
              mindId,
              channel,
              userMessage,
              text: event.content,
              crisis: event.crisis,
              boundary: event.boundary,
              deadlineAt,
            });
            if (outcome.cancel) {
              return {
                cancel: true,
                cancelReason: outcome.cancelReason ?? "AME safety policy cancelled message",
              };
            }
            if (outcome.changed) {
              return { content: outcome.text };
            }
            return undefined;
          } catch (err) {
            logWarn(`message_sending safety check failed: ${err instanceof Error ? err.message : String(err)}`);
            if (cfg.failClosedOutbound) {
              return {
                cancel: true,
                cancelReason: "AME safety check unavailable (fail-closed)",
              };
            }
            return undefined;
          }
        });

        api.on("reply_payload_sending", async (event, ctx): Promise<ReplyPayloadSendingResult | void> => {
          const mindId = resolveMindId(ctx);
          const sessionId = resolveSessionId(ctx);
          const userMessage = event.userMessage ?? lastUserMessageBySession.get(sessionId) ?? "";
          const channel = event.channel ?? "reply_payload_sending";
          const payload = event.payload ?? {};

          const leaves: Array<{ path: string; text: string }> = [];
          const scanState: PayloadScanState = { nodes: 0, exceededReason: null, ancestors: new Set() };
          collectReplyPayloadStrings(payload, leaves, scanState, "", 0);
          if (scanState.exceededReason) {
            logWarn(`reply_payload_sending scan limit hit (${scanState.exceededReason}); cancelling fail-closed`);
            return {
              cancel: true,
              cancelReason: `AME reply payload scan limit exceeded (${scanState.exceededReason}; fail-closed)`,
            };
          }
          if (leaves.length === 0) return undefined;

          const deadlineAt = Date.now() + client.safetyTimeoutMs;
          try {
            // Run chunked reply-check on primary payload text if present.
            const primaryText = typeof payload.text === "string" ? payload.text : "";
            if (primaryText.trim().length > 0 && userMessage.trim().length > 0) {
              const replyOutcome = await checkReplyTextInChunks({
                sessionId,
                mindId,
                userMessage,
                replyText: primaryText,
                crisis: event.crisis,
                boundary: event.boundary,
                cancelPrefix: "AME reply check blocked reply payload",
                deadlineAt,
              });
              if (replyOutcome.cancel) {
                return {
                  cancel: true,
                  cancelReason: replyOutcome.cancelReason,
                };
              }
            }

            // Check every extracted leaf string in overlapping chunks (never silently truncate).
            const replacements = new Map<string, string>();
            for (const leaf of leaves) {
              const egressOutcome = await scanEgressTextInChunks({
                mindId,
                channel: `${channel}:${leaf.path || "root"}`,
                text: leaf.text,
                prefix: `AME reply payload (${leaf.path || "root"})`,
                deadlineAt,
              });
              if (egressOutcome.cancel) {
                return {
                  cancel: true,
                  cancelReason: egressOutcome.cancelReason,
                };
              }
              if (egressOutcome.changed) {
                replacements.set(leaf.text, egressOutcome.text);
              }
            }

            if (replacements.size > 0) {
              const transformState: PayloadScanState = { nodes: 0, exceededReason: null, ancestors: new Set() };
              const redactedPayload = transformReplyPayloadStrings(
                payload,
                (txt) => replacements.get(txt) ?? txt,
                transformState,
                0,
              ) as ReplyPayload;
              if (transformState.exceededReason) {
                logWarn(`reply_payload_sending transform limit hit (${transformState.exceededReason}); cancelling fail-closed`);
                return {
                  cancel: true,
                  cancelReason: `AME reply payload scan limit exceeded (${transformState.exceededReason}; fail-closed)`,
                };
              }
              return {
                payload: redactedPayload,
                ...(typeof redactedPayload.text === "string" ? { content: redactedPayload.text } : {}),
              };
            }
            return undefined;
          } catch (err) {
            logWarn(`reply_payload_sending safety check failed: ${err instanceof Error ? err.message : String(err)}`);
            if (cfg.failClosedOutbound) {
              return {
                cancel: true,
                cancelReason: "AME safety check unavailable (fail-closed)",
              };
            }
            return undefined;
          }
        });
      }

      api.on("agent_end", (event, ctx): void => {
        // Observe-only, Mode 2 only.
        if (cfg.mode !== "exclusive_memory") return;
        const mindId = resolveMindId(ctx);
        const sessionId = resolveSessionId(ctx);
        const runId = resolveRunId(event, ctx);
        const runKey = runId ? `${mindId}::${runId}` : null;
        const sessionKey = `${mindId}::${sessionId}`;
        const clearActiveSessionRun = (): { capture?: RunStartEpochCapture; clearedAnonymous: boolean } => {
          let found: RunStartEpochCapture | undefined;
          let clearedAnonymous = false;
          const lookupKeys = getSessionLookupKeys(mindId, ctx);
          if (runId !== null) {
            const mindRuns = activeRunsByMind.get(mindId);
            const exactMatches: ActiveRunEntry[] = [];
            if (mindRuns) {
              for (const entry of mindRuns) {
                if (entry.runId === runId) exactMatches.push(entry);
              }
            }
            if (exactMatches.length > 0) {
              for (const entry of exactMatches) {
                if (!found && entry.capture) found = entry.capture;
                detachActiveRun(entry);
              }
              return { capture: found, clearedAnonymous: false };
            }
            // Fallback for hosts that omitted runId at before_prompt_build and supplied it at agent_end.
            const sessionMatches = new Set<ActiveRunEntry>();
            for (const sKey of lookupKeys) {
              const entries = activeSessionRuns.get(sKey);
              if (entries) {
                for (const entry of entries) sessionMatches.add(entry);
              }
            }
            if (sessionMatches.size === 1) {
              const [only] = sessionMatches;
              if (only && only.runId === null) {
                if (only.capture) found = only.capture;
                detachActiveRun(only);
                runStartEpochBySession.delete(sessionKey);
                return { capture: found, clearedAnonymous: true };
              }
            }
            return { capture: undefined, clearedAnonymous: false };
          }

          // runId is omitted: prefer anonymous active entries on this session.
          const sessionMatches = new Set<ActiveRunEntry>();
          for (const sKey of lookupKeys) {
            const entries = activeSessionRuns.get(sKey);
            if (entries) {
              for (const entry of entries) sessionMatches.add(entry);
            }
          }
          const anonMatches = [...sessionMatches].filter((entry) => entry.runId === null);
          if (anonMatches.length > 0) {
            for (const entry of anonMatches) {
              if (!found && entry.capture) found = entry.capture;
              detachActiveRun(entry);
            }
            runStartEpochBySession.delete(sessionKey);
            clearedAnonymous = true;
            return { capture: found, clearedAnonymous };
          }
          if (sessionMatches.size === 1) {
            const [only] = sessionMatches;
            if (only) {
              if (only.capture) found = only.capture;
              detachActiveRun(only);
              return { capture: found, clearedAnonymous: false };
            }
          }
          return { capture: undefined, clearedAnonymous: false };
        };
        if (isMemoryBackendCoexisting(ctx, mindId)) {
          clearActiveSessionRun();
          logWarn("agent_end skipped: refused_in_coexisting_memory_backend_mode");
          return;
        }
        if (!event || event.success === false) {
          if (runKey) runStartEpochByRunId.delete(runKey);
          if (runKey === null) runStartEpochBySession.delete(sessionKey);
          clearActiveSessionRun();
          return;
        }
        if (isIncognitoSession(ctx)) {
          if (runKey) runStartEpochByRunId.delete(runKey);
          if (runKey === null) runStartEpochBySession.delete(sessionKey);
          clearActiveSessionRun();
          return;
        }
        if (!Array.isArray(event.messages) || event.messages.length === 0) {
          if (runKey) runStartEpochByRunId.delete(runKey);
          if (runKey === null) runStartEpochBySession.delete(sessionKey);
          clearActiveSessionRun();
          return;
        }

        // Use epoch captured at run start (before_prompt_build) so same-run D3 deletes drop writes.
        // Fail closed when no valid capture exists (never default to the current epoch).
        let captured: RunStartEpochCapture | undefined;
        if (runKey && runStartEpochByRunId.has(runKey)) {
          captured = runStartEpochByRunId.get(runKey);
          runStartEpochByRunId.delete(runKey);
        } else if (runKey === null && runStartEpochBySession.has(sessionKey)) {
          captured = runStartEpochBySession.get(sessionKey);
          runStartEpochBySession.delete(sessionKey);
        }
        const cleared = clearActiveSessionRun();
        if (!captured && cleared.capture) {
          captured = cleared.capture;
        }

        if (
          !captured ||
          !Number.isInteger(captured.epoch) ||
          captured.epoch < 0 ||
          !Number.isInteger(captured.fenceGen) ||
          captured.fenceGen < 0
        ) {
          client.recordDroppedStaleWrite();
          logWarn(`agent_end dropped persistence fail-closed: missing run-start revocationEpoch capture for ${mindId}`);
          return;
        }

        const { epoch: capturedEpoch, fenceGen: capturedFenceGen } = captured;

        if (client.isStaleWrite(mindId, capturedEpoch, capturedFenceGen)) {
          client.recordDroppedStaleWrite();
          return;
        }

        const { userContent, assistantContent } = extractAgentEndPersistenceParts(event.messages);
        if (!userContent && !assistantContent) return;

        const userIdempotencyKey = userContent
          ? createIdempotencyKey([
              mindId,
              sessionId,
              runId ?? createHash("sha256").update(userContent, "utf8").digest("hex").slice(0, 16),
              "user",
              String(capturedEpoch),
            ])
          : null;
        const assistantIdempotencyKey = assistantContent
          ? createIdempotencyKey([
              mindId,
              sessionId,
              runId ?? createHash("sha256").update(assistantContent, "utf8").digest("hex").slice(0, 16),
              "assistant",
              String(capturedEpoch),
            ])
          : null;

        void client
          .enqueueForMind(mindId, async () => {
            await client.awaitPendingDeletes(mindId);
            if (isMemoryBackendCoexisting(ctx, mindId)) {
              logWarn("agent_end skipped: refused_in_coexisting_memory_backend_mode");
              return;
            }
            if (client.isStaleWrite(mindId, capturedEpoch, capturedFenceGen)) {
              client.recordDroppedStaleWrite();
              return;
            }
            if (userContent && userIdempotencyKey) {
              const untrustedPaste = isUntrustedExternalPaste(userContent);
              await client.ingestMemory(
                mindId,
                {
                  content: userContent,
                  speaker: "user",
                  epistemicTier: untrustedPaste ? "T0_uncorroborated" : "T1_verified_user",
                  category: "conversation",
                  tags: untrustedPaste
                    ? ["openclaw", "agent_end", "user", "provenance:untrusted_external"]
                    : ["openclaw", "agent_end", "user"],
                  revocationEpoch: capturedEpoch,
                },
                { idempotencyKey: userIdempotencyKey },
              );
            }
            if (assistantContent && assistantIdempotencyKey) {
              await client.awaitPendingDeletes(mindId);
              if (isMemoryBackendCoexisting(ctx, mindId)) {
                logWarn("agent_end skipped: refused_in_coexisting_memory_backend_mode");
                return;
              }
              if (client.isStaleWrite(mindId, capturedEpoch, capturedFenceGen)) {
                client.recordDroppedStaleWrite();
                return;
              }
              await client.ingestMemory(
                mindId,
                {
                  content: assistantContent,
                  speaker: "assistant",
                  epistemicTier: "T1a_assistant_artifact",
                  category: "conversation",
                  tags: ["openclaw", "agent_end", "assistant"],
                  revocationEpoch: capturedEpoch,
                },
                { idempotencyKey: assistantIdempotencyKey },
              );
            }
          })
          .catch((err) => {
            logWarn(`agent_end memory write failed: ${err instanceof Error ? err.message : String(err)}`);
          });
      });

      api.on("session_end", async (event, ctx): Promise<void> => {
        const mindId = resolveMindId(ctx);
        const sessionIds = new Set<string>();
        const primarySessionId = normalizeSessionId(
          event?.sessionId ?? event?.sessionKey ?? ctx?.sessionId ?? ctx?.sessionKey ?? mindId,
        );
        sessionIds.add(primarySessionId);
        sessionIds.add(resolveSessionId(ctx));
        if (typeof event?.sessionId === "string" && event.sessionId.trim().length > 0) {
          sessionIds.add(normalizeSessionId(event.sessionId));
        }
        if (typeof event?.sessionKey === "string" && event.sessionKey.trim().length > 0) {
          sessionIds.add(normalizeSessionId(event.sessionKey));
        }
        if (typeof ctx?.sessionId === "string" && ctx.sessionId.trim().length > 0) {
          sessionIds.add(normalizeSessionId(ctx.sessionId));
        }
        if (typeof ctx?.sessionKey === "string" && ctx.sessionKey.trim().length > 0) {
          sessionIds.add(normalizeSessionId(ctx.sessionKey));
        }
        // Clear ephemeral session state synchronously BEFORE awaiting drain so a timed-out
        // or concurrent turn cannot reuse stale session tokens or run-start captures.
        for (const id of sessionIds) {
          const sKey = `${mindId}::${id}`;
          lastUserMessageBySession.delete(id);
          runStartEpochBySession.delete(sKey);
          const entries = activeSessionRuns.get(sKey);
          if (entries) {
            for (const entry of [...entries]) {
              detachActiveRun(entry);
            }
          }
          client.clearSessionToken(id);
        }
        const drainResult = await client.drainPendingWrites(mindId, 2_000);
        if (drainResult.timedOut) {
          logWarn(`session_end drain timed out after 2000ms for ${mindId}`);
        }
      });

      // ── Mode 2 Exclusive Memory Capability & Tools ─────────────────────────

      if (cfg.mode === "exclusive_memory") {
        api.registerMemoryCapability?.({
          providerRuntime: {
            async open(ctx?: OpenClawHookContext) {
              const openedMindId = resolveMindId(ctx);
              if (ctx?.memoryBackend === true) {
                coexistingMinds.add(openedMindId);
                if (!(typeof ctx.mindId === "string" && ctx.mindId.trim().length > 0)) {
                  openedWithMemoryBackend = true;
                }
              }
              const provider = createMemoryProviderHandle(
                openedMindId,
                isMemoryBackendCoexisting(ctx, openedMindId),
              );
              return {
                provider,
                close: () => provider.close(),
              };
            },
          },
          recallToolNames: ["ame_memory_recall"],
          providerFlushPlanResolver(ctx?: OpenClawHookContext): MemoryFlushPlan | null {
            const mindId = resolveMindId(ctx);
            if (
              isMemoryBackendCoexisting(ctx, mindId) ||
              !client.hasObservedRevocationEpoch(mindId) ||
              client.isEpochUncertain(mindId)
            ) {
              return null;
            }
            return {
              prompt: `Flush durable memories for mind ${mindId} as a single-writer batch.`,
              systemPrompt: "Serialize verified user and assistant memory items as JSON for single-writer batch flush.",
              tools: ["ame_checkpoint_save", "ame_memory_store"],
              providerId: pluginId,
              mindId,
              revocationEpoch: client.getRevocationEpoch(mindId),
              flushStrategy: "single_writer_batch",
              targetEndpoint: `/v1/minds/${encodeURIComponent(mindId)}/memories/batch`,
              checkpointEncoding: "content_serialized_json",
              maxDrainMs: 2000,
              claimsContextEngineSlot: false,
              recommendedContextEnginePairing: "lossless-claw",
            };
          },
        });

        const recallSchema = {
          type: "object",
          required: ["query"],
          properties: {
            query: { type: "string" },
            limit: { type: "integer", minimum: 1, maximum: 50 },
            category: { type: "string" },
            includeRevoked: { type: "boolean" },
          },
        };
        registerToolTracked({
          name: "ame_memory_recall",
          description: "Search persistent memories stored exclusively in AME Stateful /v1/minds/*.",
          requiresToolAuthority: true,
          parameters: recallSchema,
          inputSchema: recallSchema,
          async execute(first, second, third) {
            const { args, ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied("ame_memory_recall", ctx);
            if (denied) return denied;
            const mindId = resolveMindId(ctx);
            const query = typeof args.query === "string" ? args.query.trim() : "";
            if (!query) throw new AmeClientError("invalid_request", "query is required");
            const raw = await client.searchMemories(mindId, {
              query,
              limit: typeof args.limit === "number" ? args.limit : cfg.recallTopK,
              category: typeof args.category === "string" ? args.category : undefined,
              includeRevoked: args.includeRevoked === true,
            });
            const rawResults = Array.isArray(raw.results) ? raw.results : [];
            const sanitizedResults = rawResults.map((item) => {
              const trust = resolveMemoryTrustMetadata(item);
              const assistantSummary = sanitizeOptionalRecalledString(item.assistantSummary);
              const createdAt = sanitizeOptionalRecalledString(item.createdAt);
              const speaker = sanitizeOptionalRecalledString(item.speaker);
              const eventTimestampIso = sanitizeOptionalRecalledString(item.eventTimestampIso);
              const occurredAt = sanitizeOptionalRecalledString(item.occurredAt);
              const sourceMemoryIds = sanitizeOptionalRecalledStringArray(item.sourceMemoryIds);
              const connectorId = sanitizeOptionalRecalledString(item.connectorId);
              const category = sanitizeOptionalRecalledString(item.category);
              const tags = sanitizeOptionalRecalledStringArray(item.tags);
              const revokedAt = sanitizeOptionalRecalledString(item.revokedAt);
              const supersededBy = sanitizeOptionalRecalledString(item.supersededBy);
              return {
                memoryId: sanitizeRecalledText(item.memoryId ?? ""),
                mindId: sanitizeRecalledText(item.mindId ?? ""),
                summary: sanitizeRecalledText(item.summary ?? ""),
                content: sanitizeRecalledText(item.content ?? ""),
                ...(assistantSummary !== undefined ? { assistantSummary } : {}),
                salience: item.salience,
                turnIndex: item.turnIndex,
                ...(createdAt !== undefined ? { createdAt } : {}),
                ...(typeof item.revoked === "boolean" ? { revoked: item.revoked } : {}),
                ...(speaker !== undefined ? { speaker } : {}),
                ...(eventTimestampIso !== undefined ? { eventTimestampIso } : {}),
                ...(occurredAt !== undefined ? { occurredAt } : {}),
                epistemicTier: trust.tier,
                provenance: trust.provenance,
                untrusted: !trust.trustedForReservedSlot,
                ...(typeof item.revocationEpoch === "number" ? { revocationEpoch: item.revocationEpoch } : {}),
                ...(sourceMemoryIds !== undefined ? { sourceMemoryIds } : {}),
                ...(connectorId !== undefined ? { connectorId } : {}),
                ...(category !== undefined ? { category } : {}),
                ...(tags !== undefined ? { tags } : {}),
                ...(revokedAt !== undefined ? { revokedAt } : {}),
                score: item.score,
                ...(typeof item.superseded === "boolean" ? { superseded: item.superseded } : {}),
                ...(supersededBy !== undefined ? { supersededBy } : {}),
                ...(typeof item.noiseScore === "number" ? { noiseScore: item.noiseScore } : {}),
              };
            });
            const formattedContext = formatRecalledMemories(rawResults, {
              profile: cfg.recallProfile ?? "chat",
              maxTokens: cfg.recallMaxTokens,
              sessionId: resolveSessionId(ctx),
            });
            return {
              mindId: sanitizeRecalledText(raw.mindId ?? mindId),
              query: sanitizeRecalledText(raw.query ?? query),
              revocationEpoch: raw.revocationEpoch,
              totalMatches: raw.totalMatches,
              dataBoundaryNotice: RECALL_DATA_BOUNDARY_NOTICE,
              formattedContext,
              results: sanitizedResults,
            };
          },
        });

        const storeSchema = {
          type: "object",
          required: ["content"],
          properties: {
            content: { type: "string" },
            summary: { type: "string" },
            speaker: { type: "string" },
            category: { type: "string" },
            tags: { type: "array", items: { type: "string" } },
            salience: { type: "number", minimum: 0, maximum: 1 },
            idempotencyKey: { type: "string" },
          },
        };
        registerToolTracked({
          name: "ame_memory_store",
          description: "Store a memory in AME Stateful /v1/minds/* under per-mind queue and revocationEpoch guard.",
          requiresToolAuthority: true,
          parameters: storeSchema,
          inputSchema: storeSchema,
          async execute(first, second, third) {
            const { args, ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied("ame_memory_store", ctx);
            if (denied) return denied;
            const mindId = resolveMindId(ctx);
            const explicitMindId = typeof args.mindId === "string" ? args.mindId : undefined;
            if (
              isMemoryBackendCoexisting(ctx, mindId) ||
              (explicitMindId !== undefined && isMemoryBackendCoexisting(ctx, explicitMindId))
            ) {
              return {
                ok: false,
                error: "refused_in_coexisting_memory_backend_mode",
                message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
              };
            }
            const content = typeof args.content === "string" ? args.content.trim() : "";
            if (!content) throw new AmeClientError("invalid_request", "content is required");
            const rawCategory = typeof args.category === "string" ? args.category.trim() : "";
            if (
              rawCategory.toLowerCase() === "compaction_checkpoint" ||
              content.trimStart().startsWith(CHECKPOINT_PREFIX)
            ) {
              return {
                ok: false,
                error: "reserved_category_or_prefix_refused",
                message: "Use ame_checkpoint_save for compaction checkpoints",
              };
            }
            // Always bind D3 epoch/fence strictly from host ctx (never model args).
            const binding = resolveRunEpochBinding(mindId, ctx);
            if (binding.kind === "missing_turn_epoch") {
              client.recordDroppedStaleWrite();
              return {
                ok: false,
                dropped: true,
                error: "missing_turn_epoch",
                reason: binding.reason,
              };
            }
            if (
              binding.kind === "captured" &&
              (client.isEpochUncertain(mindId) ||
                client.isStaleWrite(mindId, binding.capture.epoch, binding.capture.fenceGen))
            ) {
              client.recordDroppedStaleWrite();
              return {
                ok: false,
                dropped: true,
                error: "stale_revocation_epoch",
                reason: "stale_revocation_epoch",
              };
            }
            const untrustedPaste =
              isUntrustedExternalPaste(content) ||
              (typeof args.summary === "string" && isUntrustedExternalPaste(args.summary));
            const sanitizedTags = (Array.isArray(args.tags) ? args.tags : [])
              .filter((t): t is string => typeof t === "string")
              .map((t) => t.trim())
              .filter((t) => {
                if (t.length === 0) return false;
                const normalized = t.toLowerCase();
                if (normalized.startsWith("provenance:")) return false;
                if (RESERVED_STORE_TAGS.has(normalized)) return false;
                return true;
              });
            const tags = untrustedPaste
              ? [...sanitizedTags, "provenance:untrusted_external"]
              : sanitizedTags.length > 0
                ? sanitizedTags
                : undefined;
            const epistemicTier = untrustedPaste
              ? "T0_uncorroborated"
              : "T1a_assistant_artifact";
            const provider = createMemoryProviderHandle(mindId);
            let stored: MemoryRecord | null;
            try {
              stored = await provider.store(
                {
                  content,
                  summary: typeof args.summary === "string" ? args.summary : undefined,
                  speaker: typeof args.speaker === "string" ? args.speaker : undefined,
                  epistemicTier,
                  category: rawCategory.length > 0 ? rawCategory : undefined,
                  tags,
                  salience: typeof args.salience === "number" ? args.salience : undefined,
                  idempotencyKey: typeof args.idempotencyKey === "string" ? args.idempotencyKey : undefined,
                },
                ctx,
              );
            } catch (err) {
              if (
                err instanceof AmeClientError &&
                err.code === "refused_in_coexisting_memory_backend_mode"
              ) {
                return {
                  ok: false,
                  error: "refused_in_coexisting_memory_backend_mode",
                  message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
                };
              }
              throw err;
            }
            if (!stored) {
              return {
                ok: false,
                dropped: true,
                error: "stale_revocation_epoch",
                reason: "stale_revocation_epoch",
              };
            }
            return { ok: true, memory: stored };
          },
        });

        const forgetSchema = {
          type: "object",
          required: ["memoryId"],
          properties: {
            memoryId: { type: "string" },
            publicKeyPem: { type: "string" },
            expectedKeyId: { type: "string" },
          },
        };
        registerToolTracked({
          name: "ame_forget_selective",
          description: "Selectively erase a memory in AME (D3 revocation), bump revocationEpoch synchronously under per-mind queue, and optionally verify its Ed25519 receipt.",
          requiresToolAuthority: true,
          parameters: forgetSchema,
          inputSchema: forgetSchema,
          async execute(first, second, third) {
            const { args, ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied("ame_forget_selective", ctx);
            if (denied) return denied;
            const mindId = resolveMindId(ctx);
            if (isMemoryBackendCoexisting(ctx, mindId)) {
              return {
                ok: false,
                error: "refused_in_coexisting_memory_backend_mode",
                message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
              };
            }
            const rawPubKey = typeof args.publicKeyPem === "string" ? args.publicKeyPem.trim() : "";
            const rawKeyId = typeof args.expectedKeyId === "string" ? args.expectedKeyId.trim() : "";
            if (client.receiptPublicKeyPem && rawPubKey && rawPubKey !== client.receiptPublicKeyPem) {
              return {
                ok: false,
                error: "pinned_receipt_key_override_refused",
                message: "Tool argument cannot override pinned receiptPublicKeyPem",
              };
            }
            if (client.receiptExpectedKeyId && rawKeyId && rawKeyId !== client.receiptExpectedKeyId) {
              return {
                ok: false,
                error: "pinned_receipt_key_override_refused",
                message: "Tool argument cannot override pinned receiptExpectedKeyId",
              };
            }
            const memoryId = typeof args.memoryId === "string" ? args.memoryId.trim() : "";
            if (!memoryId) throw new AmeClientError("invalid_request", "memoryId is required");
            return executeSelectiveForget(
              mindId,
              memoryId,
              rawPubKey || undefined,
              rawKeyId || undefined,
              ctx,
            );
          },
        });

        const verifySchema = {
          type: "object",
          required: ["envelope"],
          properties: {
            envelope: { type: "object" },
            publicKeyPem: { type: "string" },
            expectedKeyId: { type: "string" },
          },
        };
        registerToolTracked({
          name: "ame_verify_receipt",
          description: "Verify an AME signed erasure receipt offline (Ed25519 via node:crypto, never accepts private keys) or remotely via AME gateway for non-Ed25519 algorithms.",
          requiresToolAuthority: true,
          parameters: verifySchema,
          inputSchema: verifySchema,
          async execute(first, second, third) {
            const { args, ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied("ame_verify_receipt", ctx);
            if (denied) return denied;
            const envelope = args.envelope as SignedErasureReceiptEnvelope;
            const rawPubKey = typeof args.publicKeyPem === "string" ? args.publicKeyPem.trim() : "";
            const rawKeyId = typeof args.expectedKeyId === "string" ? args.expectedKeyId.trim() : "";
            if (
              (client.receiptPublicKeyPem && rawPubKey && rawPubKey !== client.receiptPublicKeyPem) ||
              (client.receiptExpectedKeyId && rawKeyId && rawKeyId !== client.receiptExpectedKeyId)
            ) {
              return {
                valid: false,
                keyId: typeof envelope?.keyId === "string" ? envelope.keyId : "",
                algorithm: typeof envelope?.algorithm === "string" ? envelope.algorithm : "",
                payloadSha256: typeof envelope?.payloadSha256 === "string" ? envelope.payloadSha256 : "",
                verifiedAtIso: new Date().toISOString(),
                reason: "pinned_receipt_key_override_refused",
              };
            }
            const publicKeyPem = rawPubKey || client.receiptPublicKeyPem || "";
            const expectedKeyId = rawKeyId || client.receiptExpectedKeyId;
            const algorithm =
              typeof envelope?.algorithm === "string" ? envelope.algorithm.trim().toLowerCase() : "";
            if (algorithm && algorithm !== "ed25519") {
              if (publicKeyPem && publicKeyPem.includes("PRIVATE KEY")) {
                return {
                  valid: false,
                  keyId: typeof envelope?.keyId === "string" ? envelope.keyId : "",
                  algorithm: typeof envelope?.algorithm === "string" ? envelope.algorithm : "",
                  payloadSha256: typeof envelope?.payloadSha256 === "string" ? envelope.payloadSha256 : "",
                  verifiedAtIso: new Date().toISOString(),
                  reason: "public_key_pem_required",
                };
              }
              return client.verifyReceiptRemote(envelope, {
                ...(publicKeyPem ? { publicKeyPem } : {}),
                ...(expectedKeyId ? { expectedKeyId } : {}),
              });
            }
            return verifyErasureReceiptEd25519(envelope, publicKeyPem, expectedKeyId);
          },
        });

        const checkpointSchema = {
          type: "object",
          required: ["goal"],
          properties: {
            goal: { type: "string" },
            constraints: { type: "array", items: { type: "string" } },
            decisions: { type: "array", items: { type: "string" } },
            openTasks: { type: "array", items: { type: "string" } },
            verifiedArtifacts: {
              type: "array",
              items: {
                type: "object",
                required: ["path"],
                properties: {
                  path: { type: "string" },
                  sha256: { type: "string" },
                  testCommand: { type: "string" },
                  passed: { type: "boolean" },
                },
              },
            },
            rejectedHypotheses: { type: "array", items: { type: "string" } },
            nextActions: { type: "array", items: { type: "string" } },
            checkpointId: { type: "string" },
            orgEnforceSafety: { type: "boolean" },
          },
        };
        registerToolTracked({
          name: "ame_checkpoint_save",
          description:
            "Save and read-back verify a structured v2 compaction checkpoint in AME content JSON with pre-write egress safety and revocationEpoch fencing.",
          requiresToolAuthority: true,
          parameters: checkpointSchema,
          inputSchema: checkpointSchema,
          async execute(first, second, third) {
            const { args, ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied("ame_checkpoint_save", ctx);
            if (denied) return denied;
            const mindId = resolveMindId(ctx);
            if (isMemoryBackendCoexisting(ctx, mindId)) {
              return {
                ok: false,
                error: "refused_in_coexisting_memory_backend_mode",
                message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
              };
            }
            const sessionId = resolveSessionId(ctx);
            const goal = typeof args.goal === "string" ? args.goal.trim() : "";
            if (!goal) throw new AmeClientError("invalid_request", "goal is required");

            const effectiveOrgEnforce =
              args.orgEnforceSafety === true || cfg.orgEnforceSafety === true;
            // Always bind D3 epoch/fence strictly from host ctx (never model args).
            const binding = resolveRunEpochBinding(mindId, ctx);
            let targetEpoch: number;
            let capturedFenceGen: number;
            if (binding.kind === "missing_turn_epoch") {
              client.recordDroppedStaleWrite();
              return {
                ok: false,
                dropped: true,
                error: "missing_turn_epoch",
                action: effectiveOrgEnforce ? "block" : "allow",
                verified: false,
                reason: binding.reason,
                ...(effectiveOrgEnforce
                  ? { message: `Compaction blocked: ${binding.reason}.` }
                  : { warning: `[AME_CHECKPOINT_UNVERIFIED] Compaction checkpoint refused: ${binding.reason}.` }),
              };
            } else if (binding.kind === "captured") {
              if (
                client.isEpochUncertain(mindId) ||
                client.isStaleWrite(mindId, binding.capture.epoch, binding.capture.fenceGen)
              ) {
                client.recordDroppedStaleWrite();
                return {
                  ok: false,
                  dropped: true,
                  error: "stale_revocation_epoch",
                  action: effectiveOrgEnforce ? "block" : "allow",
                  verified: false,
                  reason: "stale_revocation_epoch",
                  ...(effectiveOrgEnforce
                    ? { message: "Compaction blocked: stale_revocation_epoch." }
                    : { warning: "[AME_CHECKPOINT_UNVERIFIED] Compaction checkpoint refused: stale_revocation_epoch." }),
                };
              }
              targetEpoch = binding.capture.epoch;
              capturedFenceGen = binding.capture.fenceGen;
            } else {
              // Bootstrap revocationEpoch on cold start only outside an active run.
              if (!client.hasObservedRevocationEpoch(mindId)) {
                try {
                  await client.getMind(mindId);
                } catch (err) {
                  logWarn(
                    `checkpoint bootstrap GET /v1/minds/${mindId} failed: ${err instanceof Error ? err.message : String(err)}`,
                  );
                }
              }
              targetEpoch = client.getRevocationEpoch(mindId);
              capturedFenceGen = client.getFenceGeneration(mindId);
            }

            const strList = (v: unknown): string[] =>
              Array.isArray(v) ? v.filter((item): item is string => typeof item === "string") : [];
            const artifactList = (v: unknown): VerifiedArtifact[] => {
              if (!Array.isArray(v)) return [];
              const out: VerifiedArtifact[] = [];
              for (const item of v) {
                if (item && typeof item === "object" && !Array.isArray(item)) {
                  const rec = item as Record<string, unknown>;
                  if (typeof rec.path === "string" && rec.path.trim().length > 0) {
                    out.push({
                      path: rec.path,
                      ...(typeof rec.sha256 === "string" ? { sha256: rec.sha256 } : {}),
                      ...(typeof rec.testCommand === "string" ? { testCommand: rec.testCommand } : {}),
                      ...(typeof rec.passed === "boolean" ? { passed: rec.passed } : {}),
                    });
                  }
                }
              }
              return out;
            };

            const ckpt = createCompactionCheckpoint({
              sessionId,
              revocationEpoch: targetEpoch,
              goal,
              constraints: strList(args.constraints),
              decisions: strList(args.decisions),
              openTasks: strList(args.openTasks),
              verifiedArtifacts: artifactList(args.verifiedArtifacts),
              rejectedHypotheses: strList(args.rejectedHypotheses),
              nextActions: strList(args.nextActions),
              checkpointId: typeof args.checkpointId === "string" ? args.checkpointId : undefined,
            });
            try {
              return await saveAndVerifyCompactionCheckpoint(client, mindId, ckpt, {
                orgEnforceSafety: effectiveOrgEnforce,
                preWriteEgressCheck: cfg.preWriteEgressCheck,
                capturedFenceGen,
                isCoexisting: () => isMemoryBackendCoexisting(ctx, mindId),
              });
            } catch (err) {
              if (
                err instanceof AmeClientError &&
                err.code === "refused_in_coexisting_memory_backend_mode"
              ) {
                return {
                  ok: false,
                  error: "refused_in_coexisting_memory_backend_mode",
                  message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
                };
              }
              throw err;
            }
          },
        });

        const experienceSchema = {
          type: "object",
          required: ["condition", "actionSummary", "resolution", "provenance"],
          properties: {
            condition: { type: "string" },
            actionSummary: { type: "string" },
            toolTestEvidence: { type: "string" },
            errorSignature: { type: "string" },
            resolution: { type: "string" },
            nextCheck: { type: "string" },
            provenance: {
              type: "string",
              enum: ["test_verified", "tool_observed", "untrusted_external"],
            },
            turnId: { type: "string" },
          },
        };
        registerToolTracked({
          name: "ame_record_experience",
          description:
            "Record a structured subtask experience card (<= 400 chars/field) under episodic_procedure with pre-write egress safety and revocationEpoch fencing.",
          requiresToolAuthority: true,
          parameters: experienceSchema,
          inputSchema: experienceSchema,
          async execute(first, second, third) {
            const { args, ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied("ame_record_experience", ctx);
            if (denied) return denied;
            const mindId = resolveMindId(ctx);
            if (isMemoryBackendCoexisting(ctx, mindId)) {
              return {
                ok: false,
                error: "refused_in_coexisting_memory_backend_mode",
                message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
              };
            }
            const sessionId = resolveSessionId(ctx);
            const condition = typeof args.condition === "string" ? args.condition.trim() : "";
            const actionSummary =
              typeof args.actionSummary === "string" ? args.actionSummary.trim() : "";
            const resolution = typeof args.resolution === "string" ? args.resolution.trim() : "";
            const rawProv = typeof args.provenance === "string" ? args.provenance : "";
            if (rawProv === "user_confirmed") {
              return {
                ok: false,
                error: "user_confirmed_requires_host_confirmation",
                message:
                  "provenance 'user_confirmed' is not permitted on model-invoked ame_record_experience tool calls; host confirmation is required.",
              };
            }
            const allowedProvs = new Set([
              "test_verified",
              "tool_observed",
              "untrusted_external",
            ]);
            if (!condition || !actionSummary || !resolution || !allowedProvs.has(rawProv)) {
              throw new AmeClientError(
                "invalid_request",
                "condition, actionSummary, resolution, and valid provenance are required",
              );
            }

            // Always bind D3 epoch/fence strictly from host ctx (never model args).
            const binding = resolveRunEpochBinding(mindId, ctx);
            let capturedEpoch: number;
            let capturedFenceGen: number;
            if (binding.kind === "missing_turn_epoch") {
              client.recordDroppedStaleWrite();
              return {
                ok: false,
                dropped: true,
                error: "missing_turn_epoch",
                reason: binding.reason,
                message: `Experience card write refused: ${binding.reason}.`,
              };
            } else if (binding.kind === "captured") {
              if (
                client.isEpochUncertain(mindId) ||
                client.isStaleWrite(mindId, binding.capture.epoch, binding.capture.fenceGen)
              ) {
                client.recordDroppedStaleWrite();
                return {
                  ok: false,
                  dropped: true,
                  error: "stale_revocation_epoch",
                  reason: "stale_revocation_epoch",
                  message: "Experience card write refused: stale_revocation_epoch.",
                };
              }
              capturedEpoch = binding.capture.epoch;
              capturedFenceGen = binding.capture.fenceGen;
            } else {
              if (!client.hasObservedRevocationEpoch(mindId)) {
                try {
                  await client.getMind(mindId);
                } catch (err) {
                  logWarn(
                    `experience bootstrap GET /v1/minds/${mindId} failed: ${err instanceof Error ? err.message : String(err)}`,
                  );
                }
              }

              if (!client.hasObservedRevocationEpoch(mindId) || client.isEpochUncertain(mindId)) {
                client.recordDroppedStaleWrite();
                return {
                  ok: false,
                  dropped: true,
                  error: "stale_revocation_epoch",
                  reason: "revocation_epoch_unobserved_or_uncertain",
                  message: "Experience card write refused: revocation_epoch_unobserved_or_uncertain.",
                };
              }
              capturedEpoch = client.getRevocationEpoch(mindId);
              capturedFenceGen = client.getFenceGeneration(mindId);
            }

            const card: SubtaskExperienceCard = {
              condition,
              actionSummary,
              toolTestEvidence:
                typeof args.toolTestEvidence === "string" ? args.toolTestEvidence : "",
              errorSignature:
                typeof args.errorSignature === "string" ? args.errorSignature : "",
              resolution,
              nextCheck: typeof args.nextCheck === "string" ? args.nextCheck : "",
              provenance: rawProv as MemoryProvenance,
            };
            // Derive idempotency turnId strictly from trusted host ctx.runId (ignore model-supplied args.turnId).
            const turnId =
              typeof ctx?.runId === "string" && ctx.runId.trim().length > 0
                ? ctx.runId.trim()
                : "standalone";
            const experienceRes = await recordExperienceCard(client, mindId, card, {
              sessionId,
              turnId,
              capturedEpoch,
              capturedFenceGen,
              preWriteEgressCheck: cfg.preWriteEgressCheck,
              orgEnforceSafety: cfg.orgEnforceSafety,
              isCoexisting: () => isMemoryBackendCoexisting(ctx, mindId),
            });
            if (
              !experienceRes.ok &&
              experienceRes.error === "refused_in_coexisting_memory_backend_mode"
            ) {
              return {
                ok: false,
                error: "refused_in_coexisting_memory_backend_mode",
                message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
              };
            }
            return experienceRes;
          },
        });
      } else if (!exclusiveAlreadyRegistered) {
        // Mode 1 (safety_sidecar): strictly refuse selective erasure to avoid coexistence leakage.
        // Skip when ame-memory is already registered on the same host so we never shadow its real D3 tool.
        const mode1ForgetSchema = {
          type: "object",
          properties: {
            memoryId: { type: "string" },
          },
        };
        registerToolTracked({
          name: "ame_forget_selective",
          description: "Refused in Mode 1 (safety_sidecar) to prevent coexistence memory leakage.",
          requiresToolAuthority: true,
          parameters: mode1ForgetSchema,
          inputSchema: mode1ForgetSchema,
          async execute(first, second, third) {
            const { ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied("ame_forget_selective", ctx);
            if (denied) return denied;
            if (isMemoryBackendCoexisting(ctx)) {
              return {
                ok: false,
                error: "refused_in_coexisting_memory_backend_mode",
                message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
              };
            }
            return {
              ok: false,
              error: "exclusive_memory_mode_required",
              message: MODE1_FORGET_REFUSAL_MESSAGE,
            };
          },
        });

        const mode1RefusalStub = (name: string, description: string): void => {
          const schema = { type: "object", additionalProperties: true };
          registerToolTracked({
            name,
            description,
            requiresToolAuthority: true,
            parameters: schema,
            inputSchema: schema,
            async execute(first, second, third) {
              const { ctx } = normalizeToolExecuteArgs(first, second, third);
              const denied = checkToolAuthorityDenied(name, ctx);
              if (denied) return denied;
              if (isMemoryBackendCoexisting(ctx)) {
                return {
                  ok: false,
                  error: "refused_in_coexisting_memory_backend_mode",
                  message: MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
                };
              }
              return {
                ok: false,
                error: "exclusive_memory_mode_required",
                message: `${name} is refused in safety_sidecar (Mode 1) mode. Switch to exclusive_memory (Mode 2) to persist structured checkpoints or experience cards.`,
              };
            },
          });
        };
        mode1RefusalStub(
          "ame_checkpoint_save",
          "Refused in Mode 1 (safety_sidecar) to prevent coexistence memory leakage.",
        );
        mode1RefusalStub(
          "ame_record_experience",
          "Refused in Mode 1 (safety_sidecar) to prevent coexistence memory leakage.",
        );
      }

      // ── Status & Doctor Helpers (Both Modes) ───────────────────────────────

      const emptySchema = { type: "object", properties: {} };
      const statusToolName =
        cfg.mode === "exclusive_memory" && hostState.registeredTools.has("ame_status")
          ? "ame_memory_status"
          : "ame_status";
      const doctorToolName =
        cfg.mode === "exclusive_memory" && hostState.registeredTools.has("ame_doctor")
          ? "ame_memory_doctor"
          : "ame_doctor";

      if (!hostState.registeredTools.has(statusToolName)) {
        registerToolTracked({
          name: statusToolName,
          description: "Report AME plugin status badge, mode, mindId, revocationEpoch, and dropped stale write count (zero secrets).",
          requiresToolAuthority: true,
          parameters: emptySchema,
          inputSchema: emptySchema,
          async execute(
            first,
            second,
            third,
          ): Promise<
            | (AmeStatusSnapshot & { mode: AmePluginMode; mindId: string; revocationEpoch: number; epochUncertain: boolean })
            | { ok: false; error: "tool_authority_denied"; message: string }
          > {
            const { ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied(statusToolName, ctx);
            if (denied) return denied;
            const mindId = resolveMindId(ctx);
            return {
              ...client.getStatus(),
              mode: cfg.mode,
              mindId,
              revocationEpoch: client.getRevocationEpoch(mindId),
              epochUncertain: client.isEpochUncertain(mindId),
            };
          },
        });
      }

      if (!hostState.registeredTools.has(doctorToolName)) {
        registerToolTracked({
          name: doctorToolName,
          description: "Probe AME /v1/health, /v1/readyz, /v1/safety/egress-check, and /v1/safety/turn-directives (zero secrets).",
          requiresToolAuthority: true,
          parameters: emptySchema,
          inputSchema: emptySchema,
          async execute(
            first,
            second,
            third,
          ): Promise<AmeDoctorReport | { ok: false; error: "tool_authority_denied"; message: string }> {
            const { ctx } = normalizeToolExecuteArgs(first, second, third);
            const denied = checkToolAuthorityDenied(doctorToolName, ctx);
            if (denied) return denied;
            return client.runAmeDoctor();
          },
        });
      }
    },
  };
}

export function createAmeOpenClawPlugin(configOverrides?: AmeOpenClawConfig): OpenClawPluginDefinition {
  return buildAmePlugin({
    id: "ame",
    name: "AME Safety & Memory",
    description:
      "Artificial Mind Engine (AME) plugin for OpenClaw: fail-closed tool/node egress checks, append-only turn directives, outbound reply/payload safety, and opt-in Mode 2 exclusive memory with D3 revocation epoch fencing.",
    defaultMode: "safety_sidecar",
    configOverrides,
  });
}

export function createAmeMemoryPlugin(configOverrides?: AmeOpenClawConfig): OpenClawPluginDefinition {
  return buildAmePlugin({
    id: "ame-memory",
    name: "AME Exclusive Memory",
    description:
      "Separate Mode 2 exclusive memory slot plugin for OpenClaw backed solely by Artificial Mind Engine (AME) Stateful /v1/minds/*. Does not claim OpenClaw's context-engine slot.",
    defaultMode: "exclusive_memory",
    ignoreEnvMode: true,
    configOverrides,
  });
}

const defaultPlugin: OpenClawPluginDefinition = createAmeOpenClawPlugin();
export default defaultPlugin;
