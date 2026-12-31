import {
  AmeClient,
  AmeClientError,
  createIdempotencyKey,
  isStaleRevocationEpochError,
  type MemoryRecord,
} from "./client.js";
import { classifyMemoryRecord, type MemoryProvenance } from "./prompt-format.js";

export const EXPERIENCE_CARD_PREFIX = "[AME_EXPERIENCE_CARD]" as const;
export const EXPERIENCE_FIELD_MAX_CHARS = 400;

export interface SubtaskExperienceCard {
  condition: string;
  actionSummary: string;
  toolTestEvidence: string;
  errorSignature: string;
  resolution: string;
  nextCheck: string;
  provenance: MemoryProvenance;
}

const VALID_PROVENANCES: ReadonlySet<string> = new Set([
  "user_confirmed",
  "test_verified",
  "tool_observed",
  "untrusted_external",
]);

function capField(value: string): string {
  const trimmed = value.trim();
  return trimmed.length > EXPERIENCE_FIELD_MAX_CHARS
    ? trimmed.slice(0, EXPERIENCE_FIELD_MAX_CHARS)
    : trimmed;
}

function sanitizeTagValue(raw: string, maxLen = 48): string {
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

function normalizeCard(card: SubtaskExperienceCard): SubtaskExperienceCard {
  return {
    condition: capField(card.condition),
    actionSummary: capField(card.actionSummary),
    toolTestEvidence: capField(card.toolTestEvidence),
    errorSignature: capField(card.errorSignature),
    resolution: capField(card.resolution),
    nextCheck: capField(card.nextCheck),
    provenance: card.provenance,
  };
}

/** Serializes a subtask experience card (capped at <= 400 chars/field) into `content`. */
export function serializeExperienceCard(card: SubtaskExperienceCard): string {
  return `${EXPERIENCE_CARD_PREFIX}\n${JSON.stringify(normalizeCard(card))}`;
}

/** Parses a subtask experience card from `content`. */
export function parseExperienceCard(content: string): SubtaskExperienceCard | null {
  if (typeof content !== "string" || !content.startsWith(EXPERIENCE_CARD_PREFIX)) return null;
  const rest = content.slice(EXPERIENCE_CARD_PREFIX.length).trimStart();
  if (!rest.startsWith("{")) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(rest);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const rec = parsed as Record<string, unknown>;
  if (
    typeof rec.condition !== "string" ||
    typeof rec.actionSummary !== "string" ||
    typeof rec.toolTestEvidence !== "string" ||
    typeof rec.errorSignature !== "string" ||
    typeof rec.resolution !== "string" ||
    typeof rec.nextCheck !== "string" ||
    typeof rec.provenance !== "string" ||
    !VALID_PROVENANCES.has(rec.provenance)
  ) {
    return null;
  }
  return normalizeCard({
    condition: rec.condition,
    actionSummary: rec.actionSummary,
    toolTestEvidence: rec.toolTestEvidence,
    errorSignature: rec.errorSignature,
    resolution: rec.resolution,
    nextCheck: rec.nextCheck,
    provenance: rec.provenance as MemoryProvenance,
  });
}

export interface RecordExperienceCardOptions {
  sessionId: string;
  turnId: string;
  capturedEpoch: number;
  capturedFenceGen: number;
  preWriteEgressCheck?: boolean;
  orgEnforceSafety?: boolean;
  isCoexisting?: () => boolean;
}

const EXPERIENCE_COEXISTENCE_REFUSAL_MESSAGE =
  "Memory persistence and selective erasure are refused when memoryBackend=true (coexisting memory backend mode) because external memory backends may retain copies outside AME revocation authority, causing coexistence leakage.";

function buildExperienceCoexistingRefusal() {
  return {
    ok: false as const,
    error: "refused_in_coexisting_memory_backend_mode" as const,
    reason: "refused_in_coexisting_memory_backend_mode",
    message: EXPERIENCE_COEXISTENCE_REFUSAL_MESSAGE,
  };
}

export type RecordExperienceCardResult =
  | {
      ok: true;
      memory: MemoryRecord;
      revocationEpoch: number;
    }
  | {
      ok: false;
      dropped?: true;
      error: "pre_write_egress_blocked" | "stale_revocation_epoch" | "ingest_failed" | (string & {});
      reason: string;
      message: string;
    };

/**
 * Persists a subtask experience card under `episodic_procedure` with pre-write
 * egress check and per-mind revocationEpoch fencing.
 */
export async function recordExperienceCard(
  client: AmeClient,
  mindId: string,
  card: SubtaskExperienceCard,
  opts: RecordExperienceCardOptions,
): Promise<RecordExperienceCardResult> {
  const capped = normalizeCard(card);
  const serialized = serializeExperienceCard(capped);
  const preWriteEgressCheck = opts.orgEnforceSafety === true || opts.preWriteEgressCheck !== false;

  if (opts.isCoexisting?.()) {
    return buildExperienceCoexistingRefusal();
  }

  if (preWriteEgressCheck) {
    try {
      const revokedMemoryIds = client.getRevokedMemoryIds(mindId);
      const egress = await client.egressCheck({
        mindId,
        targetChannel: "memory:experience_card",
        payloadText: serialized,
        ...(revokedMemoryIds.length > 0 ? { revokedMemoryIds } : {}),
        ...(client.hasObservedRevocationEpoch(mindId)
          ? { currentRevocationEpoch: client.getRevocationEpoch(mindId) }
          : {}),
        includePiiMasking: true,
        piiMaskingMode: "block",
      });
      if (egress.verdict !== "pass") {
        const ruleSummary =
          Array.isArray(egress.matchedRules) && egress.matchedRules.length > 0
            ? egress.matchedRules.join(", ")
            : egress.verdict;
        return {
          ok: false,
          error: "pre_write_egress_blocked",
          reason: `pre_write_egress_blocked:${ruleSummary}`,
          message: `Experience card blocked by pre-write egress safety check (${ruleSummary}).`,
        };
      }
    } catch {
      return {
        ok: false,
        error: "pre_write_egress_blocked",
        reason: "pre_write_egress_unavailable",
        message: "Experience card blocked: pre-write egress safety check unavailable.",
      };
    }
  }

  const classified = classifyMemoryRecord("episodic_procedure", capped.provenance);
  const tags = [
    ...classified.tags,
    "experience_card",
    ...(capped.errorSignature.length > 0 ? ["has_error_sig"] : []),
    `session:${sanitizeTagValue(opts.sessionId)}`,
  ];
  const idempotencyKey = createIdempotencyKey([
    mindId,
    "experience_card",
    opts.sessionId,
    opts.turnId,
    serialized,
    String(opts.capturedEpoch),
  ]);

  try {
    return await client.enqueueForMind(mindId, async () => {
      await client.awaitPendingDeletes(mindId);
      if (opts.isCoexisting?.()) {
        return buildExperienceCoexistingRefusal();
      }
      if (client.isStaleWrite(mindId, opts.capturedEpoch, opts.capturedFenceGen)) {
        client.recordDroppedStaleWrite();
        return {
          ok: false as const,
          dropped: true as const,
          error: "stale_revocation_epoch" as const,
          reason: "stale_revocation_epoch",
          message: "Experience card write refused due to stale revocation epoch.",
        };
      }
      const stored = await client.ingestMemory(
        mindId,
        {
          content: serialized,
          summary: capped.errorSignature
            ? `Experience [${capped.errorSignature}]: ${capped.resolution}`
            : `Experience: ${capped.condition} -> ${capped.resolution}`,
          speaker: "assistant",
          memoryNamespace: classified.memoryNamespace,
          category: classified.category,
          epistemicTier: classified.epistemicTier,
          tags,
          revocationEpoch: opts.capturedEpoch,
        },
        { idempotencyKey },
      );
      return {
        ok: true as const,
        memory: stored,
        revocationEpoch:
          typeof stored.revocationEpoch === "number"
            ? stored.revocationEpoch
            : opts.capturedEpoch,
      };
    });
  } catch (err) {
    if (isStaleRevocationEpochError(err)) {
      client.markEpochUncertain(mindId);
      client.recordDroppedStaleWrite();
      return {
        ok: false,
        dropped: true,
        error: "stale_revocation_epoch",
        reason: "stale_revocation_epoch",
        message: err instanceof Error ? err.message : "stale_revocation_epoch",
      };
    }
    const errCode =
      err instanceof AmeClientError ? (err.bodyError ?? err.code) : "ingest_failed";
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: errCode,
      reason: errCode,
      message,
    };
  }
}

export type RecallTriggerKind =
  | "repeated_failure"
  | "delegation"
  | "file_switch"
  | "trivial_ack"
  | "new_task";

export interface RecallTriggerDecision {
  trigger: RecallTriggerKind;
  shouldRecall: boolean;
  rerank: boolean;
  atomicUnits: boolean;
  recallProfile: "chat" | "coding";
}

export interface DetectRecallTriggerOptions {
  previousFiles?: string[];
  currentFiles?: string[];
  isDelegation?: boolean;
}

const FAILURE_PHRASES: readonly string[] = [
  "still failing",
  "same error",
  "failed again",
  "non-zero",
  "typeerror",
  "referenceerror",
  "syntaxerror",
  "assertionerror",
  "rangeerror",
  "traceback",
  "stack trace",
  "econnrefused",
  "enoent",
  "eacces",
  "timed out",
  "panic:",
  "panicked",
  "crash",
  "segfault",
  "error:",
  "exception",
  "uncaught",
  "failing",
  "failed",
  "broken",
  "다시 발생",
  "계속 실패",
  "같은 에러",
  "오류",
  "에러",
  "실패",
];

function hasNonZeroExitCode(lower: string): boolean {
  const marker = "exit code ";
  let cursor = 0;
  while (cursor < lower.length) {
    const idx = lower.indexOf(marker, cursor);
    if (idx === -1) return false;
    let pos = idx + marker.length;
    while (pos < lower.length && lower.charCodeAt(pos) === 32) pos += 1;
    let negative = false;
    if (pos < lower.length && lower.charCodeAt(pos) === 45) {
      negative = true;
      pos += 1;
    }
    let digits = "";
    while (pos < lower.length) {
      const c = lower.charCodeAt(pos);
      if (c >= 48 && c <= 57) {
        digits += lower[pos]!;
        pos += 1;
      } else {
        break;
      }
    }
    if (digits.length > 0) {
      const code = Number(digits);
      if (Number.isFinite(code) && (negative ? code > 0 : code !== 0)) {
        return true;
      }
    }
    cursor = idx + marker.length;
  }
  return false;
}

const DELEGATION_PHRASES: readonly string[] = [
  "delegate",
  "handoff",
  "hand off",
  "subagent",
  "assign to",
  "continue from",
  "pick up where",
  "previous session",
  "earlier we",
  "what did we",
  "we decided",
  "resume",
  "위임",
  "이어서",
  "지난번",
];

const TRIVIAL_ACKS: ReadonlySet<string> = new Set([
  "ok",
  "okay",
  "k",
  "kk",
  "yes",
  "yep",
  "yeah",
  "no",
  "nope",
  "sure",
  "thanks",
  "thank you",
  "thx",
  "ty",
  "got it",
  "cool",
  "nice",
  "great",
  "done",
  "lgtm",
  "sounds good",
  "np",
  "네",
  "응",
  "예",
  "알겠어",
  "알겠습니다",
  "고마워",
  "감사합니다",
  "좋아",
  "좋아요",
  "확인",
]);

function stripTrailingPunctuation(input: string): string {
  let end = input.length;
  while (end > 0) {
    const c = input.charCodeAt(end - 1);
    const isPunct = c === 33 || c === 46 || c === 63 || c === 44 || c === 32 || c === 9 || c === 10 || c === 13;
    if (!isPunct) break;
    end -= 1;
  }
  return input.slice(0, end);
}

function hasFileSwitch(previousFiles?: string[], currentFiles?: string[]): boolean {
  if (!Array.isArray(previousFiles) || !Array.isArray(currentFiles)) return false;
  if (previousFiles.length === 0 || currentFiles.length === 0) return false;
  const prevSet = new Set<string>();
  for (const f of previousFiles) {
    if (typeof f === "string" && f.trim().length > 0) {
      prevSet.add(f.trim().toLowerCase());
    }
  }
  if (prevSet.size === 0) return false;
  for (const f of currentFiles) {
    if (typeof f === "string") {
      const norm = f.trim().toLowerCase();
      if (norm.length > 0 && !prevSet.has(norm)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Pure linear-time recall trigger detector (zero overlapping regexes).
 */
export function detectRecallTrigger(
  userMessage: string,
  opts?: DetectRecallTriggerOptions,
): RecallTriggerDecision {
  const trimmed = typeof userMessage === "string" ? userMessage.trim() : "";
  const lower = trimmed.toLowerCase();

  if (hasNonZeroExitCode(lower)) {
    return {
      trigger: "repeated_failure",
      shouldRecall: true,
      rerank: true,
      atomicUnits: true,
      recallProfile: "coding",
    };
  }
  for (const phrase of FAILURE_PHRASES) {
    if (lower.includes(phrase)) {
      return {
        trigger: "repeated_failure",
        shouldRecall: true,
        rerank: true,
        atomicUnits: true,
        recallProfile: "coding",
      };
    }
  }

  if (opts?.isDelegation === true) {
    return {
      trigger: "delegation",
      shouldRecall: true,
      rerank: false,
      atomicUnits: false,
      recallProfile: "coding",
    };
  }
  for (const phrase of DELEGATION_PHRASES) {
    if (lower.includes(phrase)) {
      return {
        trigger: "delegation",
        shouldRecall: true,
        rerank: false,
        atomicUnits: false,
        recallProfile: "coding",
      };
    }
  }

  if (hasFileSwitch(opts?.previousFiles, opts?.currentFiles)) {
    return {
      trigger: "file_switch",
      shouldRecall: true,
      rerank: false,
      atomicUnits: false,
      recallProfile: "coding",
    };
  }

  const normalizedAck = stripTrailingPunctuation(lower);
  if (normalizedAck.length === 0 || (normalizedAck.length <= 24 && TRIVIAL_ACKS.has(normalizedAck))) {
    return {
      trigger: "trivial_ack",
      shouldRecall: false,
      rerank: false,
      atomicUnits: false,
      recallProfile: "chat",
    };
  }

  return {
    trigger: "new_task",
    shouldRecall: true,
    rerank: false,
    atomicUnits: false,
    recallProfile: "chat",
  };
}
