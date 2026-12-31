import { createHash } from "node:crypto";
import type { AmeMemoryNamespace, MemoryRecord, SearchMemoryHit } from "./client.js";

export const RECALL_BUDGET_CHAT_TOKENS = 800;
export const RECALL_BUDGET_CODING_TOKENS = 1_400;
export const RECALL_BUDGET_MAX_CODING_TOKENS = 1_500;

export const DEFAULT_RECALL_HEADER = "[AME Recalled Memory]";

export const COMPACTION_CHECKPOINT_SCHEMA_VERSION = 2 as const;
export const CHECKPOINT_PREFIX = "[AME_COMPACTION_CHECKPOINT v2]" as const;

export interface VerifiedArtifact {
  path: string;
  sha256?: string;
  testCommand?: string;
  passed?: boolean;
}

export interface CompactionCheckpoint {
  schemaVersion: 2;
  checkpointId: string;
  sessionId: string;
  revocationEpoch: number;
  goal: string;
  constraints: string[];
  decisions: string[];
  openTasks: string[];
  verifiedArtifacts: VerifiedArtifact[];
  rejectedHypotheses: string[];
  nextActions: string[];
}

export type LogicalMemoryDomain =
  | "personal_preference"
  | "project_fact"
  | "episodic_procedure"
  | "safety_event";

export type MemoryProvenance =
  | "user_confirmed"
  | "test_verified"
  | "tool_observed"
  | "untrusted_external";

export type SupportedEpistemicTier =
  | "T1_verified_user"
  | "T1a_assistant_artifact"
  | "T0a_tool_result"
  | "T0_uncorroborated";

export interface ClassifiedMemoryRecord {
  memoryNamespace: AmeMemoryNamespace;
  category: LogicalMemoryDomain;
  tags: string[];
  epistemicTier: SupportedEpistemicTier;
}

const PROVENANCE_TO_EPISTEMIC_TIER: Record<MemoryProvenance, SupportedEpistemicTier> = {
  user_confirmed: "T1_verified_user",
  test_verified: "T1a_assistant_artifact",
  tool_observed: "T0a_tool_result",
  untrusted_external: "T0_uncorroborated",
};

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isVerifiedArtifactArray(value: unknown): value is VerifiedArtifact[] {
  if (!Array.isArray(value)) return false;
  for (const item of value) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return false;
    const rec = item as Record<string, unknown>;
    if (typeof rec.path !== "string") return false;
    if (rec.sha256 !== undefined && typeof rec.sha256 !== "string") return false;
    if (rec.testCommand !== undefined && typeof rec.testCommand !== "string") return false;
    if (rec.passed !== undefined && typeof rec.passed !== "boolean") return false;
  }
  return true;
}

/** Deterministic linear-time tag component sanitizer shared by checkpoint write & recall. */
export function sanitizeTagComponent(raw: string, maxLen = 48): string {
  let out = "";
  for (let i = 0; i < raw.length && out.length < maxLen; i += 1) {
    const c = raw.charCodeAt(i);
    const valid =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 ||
      c === 95 ||
      c === 46;
    out += valid ? raw[i]! : "_";
  }
  return out || "unknown";
}

/** Parses a structured v2 compaction checkpoint from `content`. */
export function parseCheckpointContent(content: string): CompactionCheckpoint | null {
  if (typeof content !== "string") return null;
  if (!content.startsWith(CHECKPOINT_PREFIX)) return null;
  const rest = content.slice(CHECKPOINT_PREFIX.length).trimStart();
  if (!rest.startsWith("{")) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(rest);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const rec = parsed as Record<string, unknown>;
  if (rec.schemaVersion !== COMPACTION_CHECKPOINT_SCHEMA_VERSION) return null;
  if (typeof rec.checkpointId !== "string" || rec.checkpointId.length === 0) return null;
  if (typeof rec.sessionId !== "string" || rec.sessionId.length === 0) return null;
  if (
    typeof rec.revocationEpoch !== "number" ||
    !Number.isInteger(rec.revocationEpoch) ||
    rec.revocationEpoch < 0
  ) {
    return null;
  }
  if (typeof rec.goal !== "string") return null;
  if (
    !isStringArray(rec.constraints) ||
    !isStringArray(rec.decisions) ||
    !isStringArray(rec.openTasks) ||
    !isVerifiedArtifactArray(rec.verifiedArtifacts) ||
    !isStringArray(rec.rejectedHypotheses) ||
    !isStringArray(rec.nextActions)
  ) {
    return null;
  }
  return {
    schemaVersion: 2,
    checkpointId: rec.checkpointId,
    sessionId: rec.sessionId,
    revocationEpoch: rec.revocationEpoch,
    goal: rec.goal,
    constraints: rec.constraints,
    decisions: rec.decisions,
    openTasks: rec.openTasks,
    verifiedArtifacts: rec.verifiedArtifacts,
    rejectedHypotheses: rec.rejectedHypotheses,
    nextActions: rec.nextActions,
  };
}

/**
 * Maps a logical memory domain + provenance strictly onto server-allowed
 * `memoryNamespace`, `category`, `tags`, and `SUPPORTED_EPISTEMIC_TIERS`.
 */
export function classifyMemoryRecord(
  domain: LogicalMemoryDomain,
  provenance: MemoryProvenance,
): ClassifiedMemoryRecord {
  const memoryNamespace: AmeMemoryNamespace =
    domain === "safety_event" ? "safety_ledger" : "user_context";
  const epistemicTier = PROVENANCE_TO_EPISTEMIC_TIER[provenance];
  return {
    memoryNamespace,
    category: domain,
    tags: [`domain:${domain}`, `provenance:${provenance}`],
    epistemicTier,
  };
}

/** Deterministic token estimator (~4 chars/token). */
export function estimateTokens(text: string): number {
  return text.length === 0 ? 0 : Math.max(1, Math.ceil(text.length / 4));
}

/** Linear-time newline collapser (zero backtracking regexes) to prevent bullet/header spoofing. */
function collapseNewlines(text: string): string {
  let out = "";
  let pendingSpace = false;
  let started = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    if (c === 10 || c === 13) {
      if (started) pendingSpace = true;
    } else if (c === 32 || c === 9 || c === 11 || c === 12) {
      if (pendingSpace) continue;
      if (started) out += text[i]!;
    } else {
      if (pendingSpace) {
        out += " ";
        pendingSpace = false;
      }
      out += text[i]!;
      started = true;
    }
  }
  return out.trim();
}

function truncateToMaxChars(text: string, maxChars: number): string {
  if (maxChars <= 0) return "";
  if (text.length <= maxChars) return text;
  if (maxChars <= 3) return text.slice(0, maxChars);
  return `${text.slice(0, maxChars - 3)}...`;
}

/** Linear whitespace normalizer (zero backtracking regexes). */
function normalizeContentForHash(text: string): string {
  let out = "";
  let inWhitespace = true;
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    const isWs = c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12;
    if (isWs) {
      if (!inWhitespace) {
        out += " ";
        inWhitespace = true;
      }
    } else {
      out += text[i]!.toLowerCase();
      inWhitespace = false;
    }
  }
  if (out.endsWith(" ")) {
    out = out.slice(0, -1);
  }
  return out;
}

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export type RecalledMemoryInput = MemoryRecord & { score?: number };

export interface FormatRecalledMemoriesOptions {
  profile?: "chat" | "coding";
  maxTokens?: number;
  header?: string;
  sessionId?: string;
}

function hasTag(item: RecalledMemoryInput, tag: string): boolean {
  if (!Array.isArray(item.tags)) return false;
  for (const t of item.tags) {
    if (typeof t === "string" && t === tag) return true;
  }
  return false;
}

function isCompactionCheckpoint(item: RecalledMemoryInput): boolean {
  return (
    item.category === "compaction_checkpoint" ||
    hasTag(item, "compaction_v2") ||
    hasTag(item, "checkpoint") ||
    (typeof item.content === "string" && item.content.startsWith(CHECKPOINT_PREFIX))
  );
}

function isDynamicUpdate(item: RecalledMemoryInput): boolean {
  if (item.category === "dynamic_update") return true;
  if (
    item.category === "personal_preference" &&
    (hasTag(item, "dynamic_update") || hasTag(item, "supersedes"))
  ) {
    return true;
  }
  return false;
}

function isFailureSignatureProcedure(item: RecalledMemoryInput): boolean {
  if (item.category !== "episodic_procedure") return false;
  if (hasTag(item, "has_error_sig")) return true;
  return (
    typeof item.content === "string" &&
    item.content.includes("[AME_EXPERIENCE_CARD]") &&
    item.content.includes("errorSignature")
  );
}

function compareAscMemoryId(a: RecalledMemoryInput, b: RecalledMemoryInput): number {
  const idA = a.memoryId ?? "";
  const idB = b.memoryId ?? "";
  if (idA < idB) return -1;
  if (idA > idB) return 1;
  return 0;
}

function getTimestampMillis(item: RecalledMemoryInput): number {
  const candidates = [item.occurredAt, item.eventTimestampIso, item.createdAt];
  for (const c of candidates) {
    if (typeof c === "string" && c.length > 0) {
      const parsed = Date.parse(c);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return -1;
}

function renderCheckpointCompact(ckpt: CompactionCheckpoint, maxChars?: number): string {
  const sections: Array<{ label: string; value: string; weight: number }> = [];
  const goal = collapseNewlines(ckpt.goal);
  if (goal) sections.push({ label: "Goal", value: goal, weight: 0.4 });
  if (ckpt.decisions.length > 0) {
    const val = ckpt.decisions.map((d) => collapseNewlines(d)).filter(Boolean).join("; ");
    if (val) sections.push({ label: "Decisions", value: val, weight: 0.2 });
  }
  if (ckpt.openTasks.length > 0) {
    const val = ckpt.openTasks.map((t) => collapseNewlines(t)).filter(Boolean).join("; ");
    if (val) sections.push({ label: "Open", value: val, weight: 0.2 });
  }
  if (ckpt.nextActions.length > 0) {
    const val = ckpt.nextActions.map((n) => collapseNewlines(n)).filter(Boolean).join("; ");
    if (val) sections.push({ label: "Next", value: val, weight: 0.2 });
  }
  if (sections.length === 0) {
    return truncateToMaxChars(collapseNewlines(ckpt.checkpointId), maxChars ?? Number.MAX_SAFE_INTEGER);
  }

  const full = sections.map((s) => `${s.label}: ${s.value}`).join(" | ");
  if (maxChars === undefined || full.length <= maxChars) {
    return full;
  }

  const sepCost = (sections.length - 1) * 3; // " | "
  const labelCost = sections.reduce((sum, s) => sum + s.label.length + 2, 0); // "<Label>: "
  const available = maxChars - sepCost - labelCost;
  if (available <= sections.length * 4) {
    return truncateToMaxChars(full, maxChars);
  }

  // Allocate budget proportionally, then redistribute unused chars from short sections.
  const totalWeight = sections.reduce((sum, s) => sum + s.weight, 0);
  const alloc = sections.map((s) => Math.max(4, Math.floor((available * s.weight) / totalWeight)));
  let surplus = 0;
  const needsMore: number[] = [];
  for (let i = 0; i < sections.length; i += 1) {
    const need = sections[i]!.value.length;
    if (need <= alloc[i]!) {
      surplus += alloc[i]! - need;
      alloc[i] = need;
    } else {
      needsMore.push(i);
    }
  }
  if (surplus > 0 && needsMore.length > 0) {
    const share = Math.floor(surplus / needsMore.length);
    for (const idx of needsMore) {
      alloc[idx] = Math.min(sections[idx]!.value.length, alloc[idx]! + share);
    }
  }

  const bounded = sections
    .map((s, i) => `${s.label}: ${truncateToMaxChars(s.value, alloc[i]!)}`)
    .join(" | ");
  return truncateToMaxChars(bounded, maxChars);
}

function getItemText(item: RecalledMemoryInput, maxChars?: number): string {
  if (isCompactionCheckpoint(item) && typeof item.content === "string") {
    const parsed = parseCheckpointContent(item.content);
    if (parsed) {
      return renderCheckpointCompact(parsed, maxChars);
    }
  }
  const summary = typeof item.summary === "string" ? collapseNewlines(item.summary) : "";
  const content = typeof item.content === "string" ? collapseNewlines(item.content) : "";
  const raw = content || summary;
  return maxChars !== undefined ? truncateToMaxChars(raw, maxChars) : raw;
}

function resolveBudgetTokens(opts?: FormatRecalledMemoriesOptions): number {
  const profile = opts?.profile ?? "chat";
  const defaultBudget =
    profile === "coding" ? RECALL_BUDGET_CODING_TOKENS : RECALL_BUDGET_CHAT_TOKENS;
  const maxAllowed = RECALL_BUDGET_MAX_CODING_TOKENS;
  if (typeof opts?.maxTokens === "number" && Number.isFinite(opts.maxTokens) && opts.maxTokens > 0) {
    return Math.min(maxAllowed, Math.trunc(opts.maxTokens));
  }
  return defaultBudget;
}

interface SlotCandidate {
  item: RecalledMemoryInput;
  slotCapChars?: number;
}

/**
 * Formats recalled memories into a deterministic, token-budgeted, tail-only block:
 * - Ranks by descending numeric `score` (ascending `memoryId` tie-break) FIRST,
 *   then deduplicates by `memoryId` and normalized content SHA-256.
 * - For `compaction_checkpoint` entries, always renders parsed v2 fields (`goal`,
 *   `decisions`, `openTasks`, `nextActions`) rather than a goal-only `summary`.
 * - Collapses newlines inside bullet lines so untrusted text cannot spoof headers/bullets.
 * - Reserves bounded 3K compaction category slots FIRST (with per-slot char caps):
 *   1. Latest `compaction_checkpoint` (up to 1, preferring matching `sessionId`, <= 35% budget)
 *   2. `dynamic_update` (up to 2, <= 15% budget each)
 *   3. Failure-signature `episodic_procedure` (up to 2, <= 15% budget each)
 * - Fills remaining token budget with highest-relevance remaining hits.
 * - Emits 0-indent `[AME Recalled Memory]` header + `- (<memoryId>) <text>` bullets.
 */
export function formatRecalledMemories(
  results: ReadonlyArray<SearchMemoryHit | RecalledMemoryInput>,
  opts?: FormatRecalledMemoriesOptions,
): string {
  if (!Array.isArray(results) || results.length === 0) return "";

  const budgetTokens = resolveBudgetTokens(opts);
  const totalBudgetChars = budgetTokens * 4;
  const checkpointSlotCapChars = Math.floor(totalBudgetChars * 0.35);
  const secondarySlotCapChars = Math.floor(totalBudgetChars * 0.15);
  const header = collapseNewlines(opts?.header ?? DEFAULT_RECALL_HEADER);
  const requestedSessionId =
    typeof opts?.sessionId === "string" && opts.sessionId.trim().length > 0
      ? opts.sessionId.trim()
      : null;

  const hasAnyNumericScore = results.some(
    (item) => typeof item.score === "number" && Number.isFinite(item.score),
  );

  // Rank candidates first so deduplication keeps the highest-ranked entry deterministically.
  const indexed = results.map((item, idx) => ({ item, idx }));
  indexed.sort((a, b) => {
    if (hasAnyNumericScore) {
      const scoreA =
        typeof a.item.score === "number" && Number.isFinite(a.item.score)
          ? a.item.score
          : Number.NEGATIVE_INFINITY;
      const scoreB =
        typeof b.item.score === "number" && Number.isFinite(b.item.score)
          ? b.item.score
          : Number.NEGATIVE_INFINITY;
      if (scoreA !== scoreB) return scoreB - scoreA;
      const idCmp = compareAscMemoryId(a.item, b.item);
      if (idCmp !== 0) return idCmp;
    }
    return a.idx - b.idx;
  });

  const seenIds = new Set<string>();
  const seenHashes = new Set<string>();
  const deduped: RecalledMemoryInput[] = [];
  for (const { item } of indexed) {
    // When a specific sessionId is requested, strictly exclude checkpoints from other sessions
    // (or non-v2/unparseable checkpoints) using exact parsed.sessionId comparison.
    if (requestedSessionId !== null && isCompactionCheckpoint(item)) {
      const parsed = typeof item.content === "string" ? parseCheckpointContent(item.content) : null;
      if (!parsed || parsed.sessionId !== requestedSessionId) continue;
    }
    const text = getItemText(item);
    if (!text) continue;
    const id = item.memoryId ?? "";
    if (id && seenIds.has(id)) continue;
    const contentHash = sha256Hex(normalizeContentForHash(text));
    if (seenHashes.has(contentHash)) continue;
    if (id) seenIds.add(id);
    seenHashes.add(contentHash);
    deduped.push(item);
  }

  if (deduped.length === 0) return "";

  // 3K Compaction Category Reservation Slots (reserved BEFORE general fill, each bounded).
  const selected: SlotCandidate[] = [];
  const selectedIds = new Set<string>();
  const selectedSet = new Set<RecalledMemoryInput>();

  const reserve = (item: RecalledMemoryInput, slotCapChars: number): void => {
    selected.push({ item, slotCapChars });
    selectedSet.add(item);
    if (item.memoryId) selectedIds.add(item.memoryId);
  };

  // Slot 1: Latest compaction_checkpoint (up to 1, already strictly filtered by sessionId when provided)
  const checkpoints = deduped.filter((item) => isCompactionCheckpoint(item));
  if (checkpoints.length > 0) {
    checkpoints.sort((a, b) => {
      const tsA = getTimestampMillis(a);
      const tsB = getTimestampMillis(b);
      if (tsA !== tsB) return tsB - tsA;
      const turnA = typeof a.turnIndex === "number" ? a.turnIndex : -1;
      const turnB = typeof b.turnIndex === "number" ? b.turnIndex : -1;
      if (turnA !== turnB) return turnB - turnA;
      return compareAscMemoryId(a, b);
    });
    reserve(checkpoints[0]!, checkpointSlotCapChars);
  }

  // Slot 2: dynamic_update (up to 2)
  let dynamicCount = 0;
  for (const item of deduped) {
    if (dynamicCount >= 2) break;
    if (selectedSet.has(item)) continue;
    if (isDynamicUpdate(item)) {
      reserve(item, secondarySlotCapChars);
      dynamicCount += 1;
    }
  }

  // Slot 3: failure-signature episodic_procedure (up to 2)
  let failureSigCount = 0;
  for (const item of deduped) {
    if (failureSigCount >= 2) break;
    if (selectedSet.has(item)) continue;
    if (isFailureSignatureProcedure(item)) {
      reserve(item, secondarySlotCapChars);
      failureSigCount += 1;
    }
  }

  // Build ordered candidate list: reserved slots first, then remaining hits by relevance.
  const ordered: SlotCandidate[] = [...selected];
  for (const item of deduped) {
    if (selectedSet.has(item) || (item.memoryId && selectedIds.has(item.memoryId))) continue;
    ordered.push({ item });
  }

  const lines: string[] = [header];
  for (const { item, slotCapChars } of ordered) {
    const safeId = collapseNewlines(item.memoryId ?? "");
    const prefix = `- (${safeId}) `;
    const maxTextChars =
      slotCapChars !== undefined ? Math.max(0, slotCapChars - prefix.length) : undefined;
    const text = getItemText(item, maxTextChars);
    if (!text) continue;
    const bullet = `${prefix}${text}`;
    const currentText = lines.join("\n");
    const candidate = `${currentText}\n${bullet}`;
    if (estimateTokens(candidate) <= budgetTokens) {
      lines.push(bullet);
      continue;
    }
    if (slotCapChars !== undefined) continue;
    const remainingChars = totalBudgetChars - (currentText.length + 1);
    if (remainingChars <= 0) continue;
    const summaryText = typeof item.summary === "string" ? collapseNewlines(item.summary) : "";
    if (summaryText) {
      const summaryBullet = `${prefix}${summaryText}`;
      if (estimateTokens(`${currentText}\n${summaryBullet}`) <= budgetTokens) {
        lines.push(summaryBullet);
        continue;
      }
    }
    if (remainingChars >= 32) {
      const bulletTextMax = remainingChars - prefix.length;
      const fittedBullet =
        bulletTextMax >= 4
          ? `${prefix}${truncateToMaxChars(text, bulletTextMax)}`
          : truncateToMaxChars(bullet, remainingChars);
      if (fittedBullet && estimateTokens(`${currentText}\n${fittedBullet}`) <= budgetTokens) {
        lines.push(fittedBullet);
      }
    }
  }

  return lines.length > 1 ? lines.join("\n") : "";
}

/** Computes a deterministic SHA-256 hex hash of the system prompt prefix. */
export function computeSystemPrefixHash(systemPrompt: string): string {
  return sha256Hex(systemPrompt);
}

export interface TailOnlyContext {
  systemPrompt: string;
  systemPrefixHash: string;
  userTurn: string;
  appendContext: string;
  tailOnly: true;
}

/**
 * Assembles prompt context strictly in the tail so the system prompt prefix
 * remains byte-for-byte invariant (verified via `systemPrefixHash`).
 */
export function assembleTailOnlyContext(
  systemPrompt: string,
  userTurn: string,
  recalledBlock: string,
): TailOnlyContext {
  const safeSystemPrompt = systemPrompt;
  return {
    systemPrompt: safeSystemPrompt,
    systemPrefixHash: computeSystemPrefixHash(safeSystemPrompt),
    userTurn,
    appendContext: recalledBlock,
    tailOnly: true,
  };
}
