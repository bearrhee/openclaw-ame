import { createHash } from "node:crypto";
import {
  AmeClient,
  AmeClientError,
  createIdempotencyKey,
  isStaleRevocationEpochError,
  isStaleRevocationEpochText,
  normalizeSessionId,
  type MemoryRecord,
} from "./client.js";
import {
  CHECKPOINT_PREFIX,
  COMPACTION_CHECKPOINT_SCHEMA_VERSION,
  classifyMemoryRecord,
  parseCheckpointContent,
  sanitizeTagComponent,
  type CompactionCheckpoint,
  type VerifiedArtifact,
} from "./prompt-format.js";

export {
  CHECKPOINT_PREFIX,
  COMPACTION_CHECKPOINT_SCHEMA_VERSION,
  parseCheckpointContent,
  type CompactionCheckpoint,
  type VerifiedArtifact,
};

export const CHECKPOINT_MAX_SERIALIZED_CHARS = 28_000;
const CHECKPOINT_READBACK_PAGE_LIMIT = 200;
const CHECKPOINT_READBACK_MAX_PAGES = 20;

export interface CreateCompactionCheckpointInput {
  sessionId: string;
  revocationEpoch: number;
  goal: string;
  constraints?: string[];
  decisions?: string[];
  openTasks?: string[];
  verifiedArtifacts?: VerifiedArtifact[];
  rejectedHypotheses?: string[];
  nextActions?: string[];
  checkpointId?: string;
}

function stringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function verifiedArtifactsEqual(
  a: readonly VerifiedArtifact[],
  b: readonly VerifiedArtifact[],
): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i]!;
    const y = b[i]!;
    if (
      x.path !== y.path ||
      x.sha256 !== y.sha256 ||
      x.testCommand !== y.testCommand ||
      x.passed !== y.passed
    ) {
      return false;
    }
  }
  return true;
}

function checkpointsEqual(a: CompactionCheckpoint, b: CompactionCheckpoint): boolean {
  return (
    a.schemaVersion === b.schemaVersion &&
    a.checkpointId === b.checkpointId &&
    a.sessionId === b.sessionId &&
    a.revocationEpoch === b.revocationEpoch &&
    a.goal === b.goal &&
    stringArraysEqual(a.constraints, b.constraints) &&
    stringArraysEqual(a.decisions, b.decisions) &&
    stringArraysEqual(a.openTasks, b.openTasks) &&
    verifiedArtifactsEqual(a.verifiedArtifacts, b.verifiedArtifacts) &&
    stringArraysEqual(a.rejectedHypotheses, b.rejectedHypotheses) &&
    stringArraysEqual(a.nextActions, b.nextActions)
  );
}

function isRetryableCheckpointError(err: unknown): boolean {
  if (isStaleRevocationEpochError(err)) return false;
  if (!(err instanceof AmeClientError)) return false;
  if (err.code === "timeout" || err.code === "network_error") return true;
  if (err.code === "http_error" && typeof err.httpStatus === "number") {
    return err.httpStatus === 408 || err.httpStatus === 429 || err.httpStatus >= 500;
  }
  return false;
}

function capText(value: string, maxLen: number): string {
  return value.length > maxLen ? value.slice(0, maxLen) : value;
}

function trimCheckpointCopy(ckpt: CompactionCheckpoint, maxFieldLen: number): CompactionCheckpoint {
  return {
    schemaVersion: 2,
    checkpointId: ckpt.checkpointId,
    sessionId: ckpt.sessionId,
    revocationEpoch: ckpt.revocationEpoch,
    goal: capText(ckpt.goal, maxFieldLen),
    constraints: ckpt.constraints.map((s) => capText(s, maxFieldLen)),
    decisions: ckpt.decisions.map((s) => capText(s, maxFieldLen)),
    openTasks: ckpt.openTasks.map((s) => capText(s, maxFieldLen)),
    verifiedArtifacts: ckpt.verifiedArtifacts.map((a) => ({
      path: capText(a.path, maxFieldLen),
      ...(a.sha256 !== undefined ? { sha256: capText(a.sha256, maxFieldLen) } : {}),
      ...(a.testCommand !== undefined ? { testCommand: capText(a.testCommand, maxFieldLen) } : {}),
      ...(a.passed !== undefined ? { passed: a.passed } : {}),
    })),
    rejectedHypotheses: ckpt.rejectedHypotheses.map((s) => capText(s, maxFieldLen)),
    nextActions: ckpt.nextActions.map((s) => capText(s, maxFieldLen)),
  };
}

/** Creates a validated v2 checkpoint with a deterministic SHA-256 `checkpointId`. */
export function createCompactionCheckpoint(
  input: CreateCompactionCheckpointInput,
): CompactionCheckpoint {
  const normalizedSession = normalizeSessionId(input.sessionId);
  const basePayload = {
    schemaVersion: COMPACTION_CHECKPOINT_SCHEMA_VERSION,
    sessionId: normalizedSession,
    revocationEpoch: input.revocationEpoch,
    goal: input.goal,
    constraints: [...(input.constraints ?? [])],
    decisions: [...(input.decisions ?? [])],
    openTasks: [...(input.openTasks ?? [])],
    verifiedArtifacts: (input.verifiedArtifacts ?? []).map((a) => ({
      path: a.path,
      ...(a.sha256 !== undefined ? { sha256: a.sha256 } : {}),
      ...(a.testCommand !== undefined ? { testCommand: a.testCommand } : {}),
      ...(a.passed !== undefined ? { passed: a.passed } : {}),
    })),
    rejectedHypotheses: [...(input.rejectedHypotheses ?? [])],
    nextActions: [...(input.nextActions ?? [])],
  };

  const checkpointId =
    typeof input.checkpointId === "string" && input.checkpointId.trim().length > 0
      ? input.checkpointId.trim()
      : `ckpt-${createHash("sha256")
          .update(JSON.stringify(basePayload), "utf8")
          .digest("hex")
          .slice(0, 16)}`;

  return {
    ...basePayload,
    checkpointId,
  };
}

/**
 * Serializes the full structured checkpoint JSON into `content` (server strips custom metadata).
 * Deterministically bounds/trims fields so the serialized output NEVER exceeds 28,000 chars.
 */
export function serializeCheckpointContent(ckpt: CompactionCheckpoint): string {
  const encode = (candidate: CompactionCheckpoint): string =>
    `${CHECKPOINT_PREFIX}\n${JSON.stringify(candidate)}`;

  const full = encode(ckpt);
  if (full.length <= CHECKPOINT_MAX_SERIALIZED_CHARS) return full;

  // Pass 1: progressively trim individual field lengths deterministically.
  const fieldCaps = [4_000, 2_000, 1_000, 500, 250, 120, 60];
  let bounded = ckpt;
  for (const cap of fieldCaps) {
    bounded = trimCheckpointCopy(bounded, cap);
    const encoded = encode(bounded);
    if (encoded.length <= CHECKPOINT_MAX_SERIALIZED_CHARS) return encoded;
  }

  // Pass 2: drop tail entries from the longest array until the payload fits.
  const arrayKeys: Array<
    "rejectedHypotheses" | "verifiedArtifacts" | "constraints" | "decisions" | "openTasks" | "nextActions"
  > = [
    "rejectedHypotheses",
    "verifiedArtifacts",
    "constraints",
    "decisions",
    "openTasks",
    "nextActions",
  ];
  while (encode(bounded).length > CHECKPOINT_MAX_SERIALIZED_CHARS) {
    let longestKey: (typeof arrayKeys)[number] | null = null;
    let longestLen = 0;
    for (const key of arrayKeys) {
      const len = bounded[key].length;
      if (len > longestLen) {
        longestLen = len;
        longestKey = key;
      }
    }
    if (!longestKey || longestLen === 0) break;
    bounded = {
      ...bounded,
      [longestKey]: bounded[longestKey].slice(0, -1),
    };
  }

  // Pass 3: as a final guarantee, shrink goal if metadata + goal alone still exceed 28,000 chars.
  if (encode(bounded).length > CHECKPOINT_MAX_SERIALIZED_CHARS) {
    let goalMax = bounded.goal.length;
    while (goalMax > 0 && encode({ ...bounded, goal: bounded.goal.slice(0, goalMax) }).length > CHECKPOINT_MAX_SERIALIZED_CHARS) {
      goalMax = Math.floor(goalMax / 2);
    }
    bounded = { ...bounded, goal: bounded.goal.slice(0, goalMax) };
  }

  return encode(bounded);
}

export interface SaveCompactionCheckpointOptions {
  orgEnforceSafety?: boolean;
  preWriteEgressCheck?: boolean;
  capturedFenceGen?: number;
  isCoexisting?: () => boolean;
}

const COEXISTENCE_REFUSAL_MESSAGE =
  "Memory persistence and selective erasure are refused when memoryBackend=true (coexisting memory backend mode) because external memory backends may retain copies outside AME revocation authority, causing coexistence leakage.";

function throwCoexistingRefusal(): never {
  throw new AmeClientError(
    "refused_in_coexisting_memory_backend_mode",
    COEXISTENCE_REFUSAL_MESSAGE,
    { bodyError: "refused_in_coexisting_memory_backend_mode" },
  );
}

export type SaveCompactionCheckpointResult =
  | {
      action: "allow";
      verified: true;
      memoryId: string;
      checkpointId: string;
      revocationEpoch: number;
    }
  | {
      action: "block";
      verified: false;
      reason: "pre_write_egress_blocked" | "checkpoint_unverified_org_policy";
      message: string;
    }
  | {
      action: "allow";
      verified: false;
      reason?: "pre_write_egress_blocked";
      warning: string;
    };

function buildUnverifiedOutcome(
  orgEnforceSafety: boolean,
  reason: "pre_write_egress_blocked" | "checkpoint_unverified_org_policy",
  blockMessage: string,
  warning: string,
): SaveCompactionCheckpointResult {
  if (orgEnforceSafety) {
    return {
      action: "block",
      verified: false,
      reason,
      message: blockMessage,
    };
  }
  return {
    action: "allow",
    verified: false,
    ...(reason === "pre_write_egress_blocked" ? { reason } : {}),
    warning,
  };
}

/**
 * Persists a v2 compaction checkpoint into AME via `/memories/batch` with:
 * 1. Observed, non-uncertain, non-stale revocationEpoch & fenceGeneration guard.
 * 2. Mandatory pre-write `/v1/safety/egress-check` when `orgEnforceSafety === true`
 *    (cannot be bypassed) or `preWriteEgressCheck !== false`.
 * 3. Deterministic <= 28,000-char `content`-serialized JSON + paginated Read-Back
 *    Verification (`limit: 200`, up to 20 pages) verifying exact `memoryId`,
 *    exact full `content` equality, and all parsed fields.
 * 4. Single retry ONLY on transient retryable errors (network/timeout, 408/429/>=500,
 *    or transient read-back miss while epoch/fence remain valid). Never retries 400/403/409.
 * 5. Adopted Decision D-3: returns `action: "block"` if `orgEnforceSafety === true`,
 *    else loud fail-open warning.
 */
export async function saveAndVerifyCompactionCheckpoint(
  client: AmeClient,
  mindId: string,
  ckpt: CompactionCheckpoint,
  opts?: SaveCompactionCheckpointOptions,
): Promise<SaveCompactionCheckpointResult> {
  const orgEnforceSafety = opts?.orgEnforceSafety === true;
  const preWriteEgressCheck = orgEnforceSafety || opts?.preWriteEgressCheck !== false;
  const startFenceGen = opts?.capturedFenceGen ?? client.getFenceGeneration(mindId);

  if (opts?.isCoexisting?.()) {
    throwCoexistingRefusal();
  }

  const isGuardInvalid = (): boolean =>
    !client.hasObservedRevocationEpoch(mindId) ||
    client.isEpochUncertain(mindId) ||
    client.getFenceGeneration(mindId) !== startFenceGen ||
    client.isStaleWrite(mindId, ckpt.revocationEpoch, startFenceGen);

  // Fail closed when epoch has never been observed, is ambiguous, or fence/epoch advanced.
  if (isGuardInvalid()) {
    return buildUnverifiedOutcome(
      orgEnforceSafety,
      "checkpoint_unverified_org_policy",
      "Compaction blocked: AME checkpoint could not be verified.",
      "[AME_CHECKPOINT_UNVERIFIED] Compaction checkpoint could not be verified on AME; prior work state may not survive compaction.",
    );
  }

  const serialized = serializeCheckpointContent(ckpt);
  const expected = parseCheckpointContent(serialized) ?? ckpt;

  if (preWriteEgressCheck) {
    try {
      const revokedMemoryIds = client.getRevokedMemoryIds(mindId);
      const egress = await client.egressCheck({
        mindId,
        targetChannel: "memory:compaction_checkpoint",
        payloadText: serialized,
        ...(revokedMemoryIds.length > 0 ? { revokedMemoryIds } : {}),
        ...(client.hasObservedRevocationEpoch(mindId)
          ? { currentRevocationEpoch: client.getRevocationEpoch(mindId) }
          : {}),
        includePiiMasking: true,
        piiMaskingMode: "block",
      });
      if (egress.verdict !== "pass") {
        return buildUnverifiedOutcome(
          orgEnforceSafety,
          "pre_write_egress_blocked",
          "Compaction blocked: checkpoint failed pre-write egress safety check.",
          "[AME_CHECKPOINT_UNVERIFIED] Pre-write egress check blocked compaction checkpoint; prior work state was not persisted.",
        );
      }
    } catch {
      return buildUnverifiedOutcome(
        orgEnforceSafety,
        "pre_write_egress_blocked",
        "Compaction blocked: checkpoint pre-write egress safety check unavailable.",
        "[AME_CHECKPOINT_UNVERIFIED] Pre-write egress check unavailable; compaction checkpoint was not persisted.",
      );
    }
  }

  const classified = classifyMemoryRecord("project_fact", "test_verified");
  const contentHash16 = createHash("sha256")
    .update(serialized, "utf8")
    .digest("hex")
    .slice(0, 16);
  const idempotencyKey = createIdempotencyKey([
    mindId,
    "compaction_v2",
    ckpt.sessionId,
    ckpt.checkpointId,
    contentHash16,
    String(ckpt.revocationEpoch),
  ]);
  const summaryGoal = expected.goal.length > 160 ? `${expected.goal.slice(0, 160)}...` : expected.goal;
  const item = {
    content: serialized,
    summary: `Compaction checkpoint v2 (${expected.checkpointId}): ${summaryGoal}`,
    speaker: "assistant",
    memoryNamespace: classified.memoryNamespace,
    category: "compaction_checkpoint",
    epistemicTier: "T1a_assistant_artifact" as const,
    tags: [
      "checkpoint",
      "compaction_v2",
      `session:${sanitizeTagComponent(expected.sessionId)}`,
      `ckpt:${sanitizeTagComponent(expected.checkpointId)}`,
    ],
    revocationEpoch: ckpt.revocationEpoch,
  };

  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (opts?.isCoexisting?.()) {
      throwCoexistingRefusal();
    }
    if (isGuardInvalid()) {
      break;
    }

    try {
      const outcome = await client.enqueueForMind(mindId, async () => {
        await client.awaitPendingDeletes(mindId);
        if (opts?.isCoexisting?.()) {
          return { coexisting: true as const, stale: false as const, retryable: false as const };
        }
        if (isGuardInvalid()) {
          return { coexisting: false as const, stale: true as const, retryable: false as const };
        }
        const batchRes = await client.ingestMemoriesBatch(mindId, [item], { idempotencyKey });
        const first = Array.isArray(batchRes.results) ? batchRes.results[0] : undefined;
        if (typeof first?.error === "string" && isStaleRevocationEpochText(first.error)) {
          client.markEpochUncertain(mindId);
          return { coexisting: false as const, stale: true as const, retryable: false as const };
        }
        if (!first || first.ok !== true || !first.memoryId) {
          const nonRetryable =
            typeof first?.error === "string" && first.error.trim().length > 0;
          return {
            coexisting: false as const,
            stale: false as const,
            verified: false as const,
            retryable: !nonRetryable,
          };
        }

        const targetMemoryId = first.memoryId;
        let offset = 0;
        let matched: MemoryRecord | undefined;
        for (let pageIndex = 0; pageIndex < CHECKPOINT_READBACK_MAX_PAGES; pageIndex += 1) {
          const listed = await client.listMemories(mindId, {
            limit: CHECKPOINT_READBACK_PAGE_LIMIT,
            offset,
            category: "compaction_checkpoint",
          });
          const page = Array.isArray(listed.memories) ? listed.memories : [];
          matched = page.find((m) => {
            if (targetMemoryId && m.memoryId !== targetMemoryId) return false;
            if (m.content !== serialized) return false;
            const parsed = parseCheckpointContent(m.content);
            if (!parsed) return false;
            return (
              parsed.checkpointId === ckpt.checkpointId &&
              parsed.sessionId === ckpt.sessionId &&
              parsed.revocationEpoch === ckpt.revocationEpoch &&
              checkpointsEqual(parsed, expected)
            );
          });
          if (matched) break;
          if (page.length === 0) break;
          offset += page.length;
          if (
            typeof listed.total === "number" &&
            Number.isFinite(listed.total) &&
            offset >= listed.total
          ) {
            break;
          }
        }

        if (!matched) {
          return {
            coexisting: false as const,
            stale: false as const,
            verified: false as const,
            retryable: !isGuardInvalid(),
          };
        }

        // Re-validate epoch certainty, fence generation, and exact epoch BEFORE returning verified: true.
        if (
          client.isEpochUncertain(mindId) ||
          client.getFenceGeneration(mindId) !== startFenceGen ||
          client.getRevocationEpoch(mindId) !== ckpt.revocationEpoch
        ) {
          return { coexisting: false as const, stale: true as const, retryable: false as const };
        }

        return {
          coexisting: false as const,
          stale: false as const,
          verified: true as const,
          retryable: false as const,
          memoryId: matched.memoryId,
          revocationEpoch:
            typeof batchRes.revocationEpoch === "number"
              ? batchRes.revocationEpoch
              : ckpt.revocationEpoch,
        };
      });

      if (outcome.coexisting) {
        throwCoexistingRefusal();
      }
      if (outcome.stale) {
        break;
      }
      if (outcome.verified) {
        return {
          action: "allow",
          verified: true,
          memoryId: outcome.memoryId,
          checkpointId: ckpt.checkpointId,
          revocationEpoch: outcome.revocationEpoch,
        };
      }
      if (!outcome.retryable) {
        break;
      }
    } catch (err) {
      if (
        err instanceof AmeClientError &&
        err.code === "refused_in_coexisting_memory_backend_mode"
      ) {
        throw err;
      }
      if (isStaleRevocationEpochError(err)) {
        client.markEpochUncertain(mindId);
        break;
      }
      if (!isRetryableCheckpointError(err)) {
        break;
      }
      // Transient retryable error: fall through to single retry with exact same idempotencyKey.
    }
  }

  return buildUnverifiedOutcome(
    orgEnforceSafety,
    "checkpoint_unverified_org_policy",
    "Compaction blocked: AME checkpoint could not be verified.",
    "[AME_CHECKPOINT_UNVERIFIED] Compaction checkpoint could not be verified on AME; prior work state may not survive compaction.",
  );
}
