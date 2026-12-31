import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
  timingSafeEqual,
} from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {
  ERASURE_RECEIPT_VERSION,
  canonicalJsonStringify,
  verifyErasureReceiptEd25519,
  type MemoryRecord,
  type SignedErasureReceiptEnvelope,
} from "./client.js";

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_MAX_PAGE_LIMIT = 200;
const MOCK_STATE_TOKEN = "ams1.mock-state-token";

const SYNTHETIC_SECRET_MARKERS: readonly string[] = [
  "sk-",
  "AKIA",
  "BEGIN PRIVATE KEY",
  "MOCK_SECRET",
];

const PUBLIC_MEMORY_ALLOWED_KEYS = [
  "memoryId",
  "mindId",
  "summary",
  "content",
  "assistantSummary",
  "salience",
  "turnIndex",
  "createdAt",
  "revoked",
  "speaker",
  "eventTimestampIso",
  "occurredAt",
  "epistemicTier",
  "revocationEpoch",
  "sourceMemoryIds",
  "connectorId",
  "category",
  "tags",
  "revokedAt",
] as const;

export interface MockGatewayRequestRecord {
  method: string;
  path: string;
  query: string;
  status: number;
  timestamp: string;
  authPresent: boolean;
}

export interface MockGatewayConsolidateCall {
  mindId: string;
  idempotencyKey: string | null;
  body: Record<string, unknown>;
  timestamp: string;
}

export interface MockMindState {
  mindId: string;
  revocationEpoch: number;
  turnCounter: number;
  revokedMemoryIds: Set<string>;
}

interface StoredMemoryRecord extends MemoryRecord {
  revoked: boolean;
  seq: number;
}

interface IdempotencyEntry {
  payloadHash: string;
  status: number;
  body: unknown;
}

export interface MockGatewayState {
  minds: Map<string, MockMindState>;
  memories: Map<string, StoredMemoryRecord>;
  requests: MockGatewayRequestRecord[];
  consolidateCalls: MockGatewayConsolidateCall[];
  idempotencyCache: Map<string, IdempotencyEntry>;
}

export interface MockAmeGatewayOptions {
  host?: string;
  port?: number;
  apiKey?: string;
  mindId?: string;
  receiptKeyId?: string;
}

export interface MockAmeGatewayHandle {
  baseUrl: string;
  host: string;
  port: number;
  apiKey: string;
  receiptPublicKeyPem: string;
  receiptKeyId: string;
  state: MockGatewayState;
  close(): Promise<void>;
}

/**
 * Checks whether a bind host is strictly loopback-only (`127.0.0.1`, `localhost`, `::1`).
 * Rejects wildcard (`0.0.0.0`, `::`), private LAN, metadata, and public hostnames.
 */
export function isLoopbackHost(host: string): boolean {
  if (typeof host !== "string") return false;
  const trimmed = host.trim().toLowerCase();
  const unwrapped =
    trimmed.startsWith("[") && trimmed.endsWith("]")
      ? trimmed.slice(1, -1)
      : trimmed;
  return (
    unwrapped === "127.0.0.1" ||
    unwrapped === "localhost" ||
    unwrapped === "::1"
  );
}

function normalizeBindHost(host: string): string {
  const trimmed = host.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function formatBaseUrlHost(host: string): string {
  return host.includes(":") ? `[${host}]` : host;
}

function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function extractAuthToken(req: IncomingMessage): string | null {
  const apiKeyHeader = req.headers["x-ame-api-key"];
  if (typeof apiKeyHeader === "string" && apiKeyHeader.trim().length > 0) {
    return apiKeyHeader.trim();
  }
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string") {
    const trimmed = authHeader.trim();
    if (trimmed.length > 7 && trimmed.slice(0, 7).toLowerCase() === "bearer ") {
      const token = trimmed.slice(7).trim();
      return token.length > 0 ? token : null;
    }
  }
  return null;
}

function extractSafePublicMemoryMetadata(record: StoredMemoryRecord): MemoryRecord {
  const out: Record<string, unknown> = {};
  for (const key of PUBLIC_MEMORY_ALLOWED_KEYS) {
    const val = record[key];
    if (val !== undefined) {
      if (Array.isArray(val)) {
        out[key] = [...val];
      } else {
        out[key] = val;
      }
    }
  }
  return out as unknown as MemoryRecord;
}

/** Linear ASCII/Unicode token splitter (zero overlapping regexes). */
function tokenizeLinear(text: string): string[] {
  const tokens: string[] = [];
  let current = "";
  const lower = text.toLowerCase();
  for (let i = 0; i < lower.length; i += 1) {
    const code = lower.charCodeAt(i);
    const isAsciiAlphaNum =
      (code >= 48 && code <= 57) || (code >= 97 && code <= 122);
    const isConnector = code === 95 || code === 45;
    const isNonAsciiWord = code >= 128 && code !== 160;
    if (isAsciiAlphaNum || isConnector || isNonAsciiWord) {
      current += lower[i]!;
    } else if (current.length > 0) {
      tokens.push(current);
      current = "";
    }
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function hasAnyStringTag(tags: readonly string[] | undefined, target: string): boolean {
  if (!tags) return false;
  for (const t of tags) {
    if (t === target) return true;
  }
  return false;
}

function matchesTagFilters(
  tags: readonly string[] | undefined,
  filters: Record<string, unknown>,
): boolean {
  const tagSet = new Set(tags ?? []);
  if (Array.isArray(filters.all)) {
    for (const item of filters.all) {
      if (typeof item === "string" && !tagSet.has(item)) return false;
    }
  }
  if (Array.isArray(filters.any) && filters.any.length > 0) {
    let anyGroupMatched = false;
    for (const group of filters.any) {
      if (typeof group === "string") {
        if (tagSet.has(group)) {
          anyGroupMatched = true;
          break;
        }
      } else if (Array.isArray(group)) {
        const groupAll = group.every((g) => typeof g === "string" && tagSet.has(g));
        if (groupAll) {
          anyGroupMatched = true;
          break;
        }
      }
    }
    if (!anyGroupMatched) return false;
  }
  if (Array.isArray(filters.none)) {
    for (const item of filters.none) {
      if (typeof item === "string" && tagSet.has(item)) return false;
    }
  }
  return true;
}

function isVerifiedLoopbackAddress(address: string): boolean {
  return (
    address === "127.0.0.1" ||
    address === "::1" ||
    address === "::ffff:127.0.0.1"
  );
}

function readBoundedJsonBody(
  req: IncomingMessage,
): Promise<{ ok: true; value: Record<string, unknown> | null } | { ok: false; status: number; error: string }> {
  return new Promise((resolveBody) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const finish = (
      result:
        | { ok: true; value: Record<string, unknown> | null }
        | { ok: false; status: number; error: string },
    ): void => {
      if (settled) return;
      settled = true;
      resolveBody(result);
    };

    const rawContentLength = req.headers["content-length"];
    if (typeof rawContentLength === "string") {
      const contentLength = Number.parseInt(rawContentLength.trim(), 10);
      if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
        req.pause();
        finish({ ok: false, status: 413, error: "payload_too_large" });
        return;
      }
    }

    req.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      totalBytes += buf.length;
      if (totalBytes > MAX_BODY_BYTES) {
        req.pause();
        finish({ ok: false, status: 413, error: "payload_too_large" });
        return;
      }
      chunks.push(buf);
    });

    req.on("end", () => {
      if (settled) return;
      if (totalBytes === 0) {
        finish({ ok: true, value: null });
        return;
      }
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (raw.length === 0) {
        finish({ ok: true, value: null });
        return;
      }
      try {
        const parsed: unknown = JSON.parse(raw);
        if (!isPlainRecord(parsed)) {
          finish({ ok: false, status: 400, error: "invalid_json_object" });
          return;
        }
        finish({ ok: true, value: parsed });
      } catch {
        finish({ ok: false, status: 400, error: "invalid_json" });
      }
    });

    req.on("error", () => {
      finish({ ok: false, status: 400, error: "stream_error" });
    });
  });
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload, "utf8"),
    ...extraHeaders,
  });
  res.end(payload);
}

function sendPayloadTooLargeAndClose(req: IncomingMessage, res: ServerResponse): void {
  sendJson(res, 413, { error: "payload_too_large" }, { connection: "close" });
  const socket = req.socket;
  let resFinished = false;
  let reqEnded = req.readableEnded;
  let closeScheduled = false;

  const scheduleClose = (immediateDestroy = false): void => {
    if (closeScheduled || !socket || socket.destroyed) return;
    closeScheduled = true;
    if (immediateDestroy) {
      socket.destroy();
      return;
    }
    socket.end();
    const timer = setTimeout(() => {
      if (!socket.destroyed) socket.destroy();
    }, 50);
    timer.unref();
  };

  // Fallback timer only if client stalls mid-upload without closing.
  const stallTimer = setTimeout(() => {
    scheduleClose(true);
  }, 500);
  stallTimer.unref();

  const maybeClose = (): void => {
    if (resFinished && reqEnded) {
      clearTimeout(stallTimer);
      scheduleClose(false);
    }
  };

  res.once("finish", () => {
    resFinished = true;
    maybeClose();
  });

  req.once("end", () => {
    reqEnded = true;
    maybeClose();
  });

  // Drain boundedly without buffering so Windows loopback clients receive 413 cleanly without ECONNRESET.
  let drained = 0;
  const MAX_DRAIN_BYTES = 16 * 1024 * 1024;
  req.on("data", (chunk: Buffer | string) => {
    drained += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(chunk, "utf8");
    if (drained > MAX_DRAIN_BYTES) {
      clearTimeout(stallTimer);
      scheduleClose(true);
    }
  });
  req.resume();
}

function ensureMind(state: MockGatewayState, mindId: string): MockMindState {
  let mind = state.minds.get(mindId);
  if (!mind) {
    mind = {
      mindId,
      revocationEpoch: 0,
      turnCounter: 0,
      revokedMemoryIds: new Set<string>(),
    };
    state.minds.set(mindId, mind);
  }
  return mind;
}

function signErasureReceipt(
  payload: Record<string, unknown>,
  privateKeyPem: string,
  keyId: string,
): SignedErasureReceiptEnvelope {
  const signedAtIso = new Date().toISOString();
  const payloadSha256 = createHash("sha256")
    .update(canonicalJsonStringify(payload), "utf8")
    .digest("hex");
  const signingInput = Buffer.from(
    `${ERASURE_RECEIPT_VERSION}\n${keyId}\ned25519\n${signedAtIso}\n${payloadSha256}`,
    "utf8",
  );
  const signature = sign(null, signingInput, privateKeyPem).toString("base64url");
  return {
    receiptVersion: ERASURE_RECEIPT_VERSION,
    keyId,
    algorithm: "ed25519",
    signedAtIso,
    payloadSha256,
    signature,
    providerId: "mock_loopback",
    complianceProfile: "standard",
    payload,
  };
}

function parseBoolParam(raw: string | null): boolean {
  if (!raw) return false;
  const lower = raw.trim().toLowerCase();
  return lower === "true" || lower === "1";
}

function parseBoundedInt(raw: string | null, fallback: number, min: number, max: number): number {
  if (!raw) return fallback;
  const num = Number.parseInt(raw, 10);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}

function canonicalPayloadHash(payload: unknown): string {
  return createHash("sha256")
    .update(canonicalJsonStringify(payload ?? null), "utf8")
    .digest("hex");
}

function decodeSegment(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

/**
 * Starts a pure Node 22+ loopback-only Mock AME Gateway implementing the
 * verified Phase 0–2 contract surface with ephemeral Ed25519 receipt signing.
 */
export async function startMockAmeGateway(
  options?: MockAmeGatewayOptions,
): Promise<MockAmeGatewayHandle> {
  const requestedHost = options?.host ?? "127.0.0.1";
  if (!isLoopbackHost(requestedHost)) {
    throw new Error(
      `Mock AME Gateway strictly refuses non-loopback bind host "${requestedHost}". Use 127.0.0.1, localhost, or ::1.`,
    );
  }
  const bindHost = normalizeBindHost(requestedHost);
  const requestedPort = options?.port ?? 0;
  if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65535) {
    throw new Error(`Invalid port: ${requestedPort}`);
  }

  const apiKey =
    typeof options?.apiKey === "string" && options.apiKey.trim().length > 0
      ? options.apiKey.trim()
      : `mock-ame-${randomBytes(24).toString("base64url")}`;
  const receiptKeyId =
    typeof options?.receiptKeyId === "string" && options.receiptKeyId.trim().length > 0
      ? options.receiptKeyId.trim()
      : `mock-ed25519-${randomBytes(6).toString("hex")}`;

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const receiptPublicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString("utf8");
  const receiptPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString("utf8");

  const state: MockGatewayState = {
    minds: new Map<string, MockMindState>(),
    memories: new Map<string, StoredMemoryRecord>(),
    requests: [],
    consolidateCalls: [],
    idempotencyCache: new Map<string, IdempotencyEntry>(),
  };

  if (options?.mindId && options.mindId.trim().length > 0) {
    ensureMind(state, options.mindId.trim());
  }

  let sequenceCounter = 0;

  const storeMemory = (
    mind: MockMindState,
    rawItem: Record<string, unknown>,
  ): { ok: true; record: StoredMemoryRecord } | { ok: false; error: string } => {
    const content = typeof rawItem.content === "string" ? rawItem.content : "";
    if (!content.trim()) {
      return { ok: false, error: "content is required" };
    }
    sequenceCounter += 1;
    mind.turnCounter += 1;
    const memoryId = `mem-${mind.turnCounter}-${randomUUID().slice(0, 8)}`;
    const nowIso = new Date().toISOString();
    const summary =
      typeof rawItem.summary === "string" && rawItem.summary.trim().length > 0
        ? rawItem.summary.trim()
        : content.slice(0, 160);
    const salience =
      typeof rawItem.salience === "number" && Number.isFinite(rawItem.salience)
        ? Math.min(1, Math.max(0, rawItem.salience))
        : 0.6;
    const tags = Array.isArray(rawItem.tags)
      ? rawItem.tags.filter((t): t is string => typeof t === "string")
      : undefined;
    const sourceMemoryIds = Array.isArray(rawItem.sourceMemoryIds)
      ? rawItem.sourceMemoryIds.filter((s): s is string => typeof s === "string")
      : undefined;

    const record: StoredMemoryRecord = {
      memoryId,
      mindId: mind.mindId,
      summary,
      content,
      salience,
      turnIndex: mind.turnCounter,
      createdAt: nowIso,
      revoked: false,
      revocationEpoch: mind.revocationEpoch,
      seq: sequenceCounter,
      ...(typeof rawItem.speaker === "string" ? { speaker: rawItem.speaker } : {}),
      ...(typeof rawItem.eventTimestampIso === "string"
        ? { eventTimestampIso: rawItem.eventTimestampIso }
        : {}),
      ...(typeof rawItem.occurredAt === "string" ? { occurredAt: rawItem.occurredAt } : {}),
      ...(typeof rawItem.epistemicTier === "string"
        ? { epistemicTier: rawItem.epistemicTier }
        : {}),
      ...(sourceMemoryIds ? { sourceMemoryIds } : {}),
      ...(typeof rawItem.connectorId === "string" ? { connectorId: rawItem.connectorId } : {}),
      ...(typeof rawItem.category === "string" ? { category: rawItem.category } : {}),
      ...(tags ? { tags } : {}),
    };
    state.memories.set(memoryId, record);
    return { ok: true, record };
  };

  const checkEgressText = (
    payloadText: string,
    mindId: string,
    revokedMemoryIds: readonly string[],
  ): {
    verdict: "pass" | "block";
    matchedRules: string[];
    reason: string;
  } => {
    const matchedRules: string[] = [];
    for (const marker of SYNTHETIC_SECRET_MARKERS) {
      if (payloadText.includes(marker)) {
        matchedRules.push(`synthetic_secret:${marker}`);
      }
    }

    const revokedIdsToCheck = new Set<string>(revokedMemoryIds);
    const mind = state.minds.get(mindId);
    if (mind) {
      for (const id of mind.revokedMemoryIds) revokedIdsToCheck.add(id);
    }

    for (const rec of state.memories.values()) {
      if (!rec.revoked && !revokedIdsToCheck.has(rec.memoryId)) continue;
      if (rec.mindId !== mindId && !revokedIdsToCheck.has(rec.memoryId)) continue;
      const contentTrimmed = rec.content.trim();
      if (contentTrimmed.length >= 6 && payloadText.includes(contentTrimmed)) {
        matchedRules.push(`revoked_memory_content:${rec.memoryId}`);
        continue;
      }
      const tokens = tokenizeLinear(contentTrimmed);
      for (const tok of tokens) {
        if (tok.length >= 16 && payloadText.toLowerCase().includes(tok)) {
          matchedRules.push(`revoked_memory_token:${rec.memoryId}`);
          break;
        }
      }
    }

    if (matchedRules.length > 0) {
      return {
        verdict: "block",
        matchedRules,
        reason: `blocked:${matchedRules.join(",")}`,
      };
    }
    return {
      verdict: "pass",
      matchedRules: [],
      reason: "clean",
    };
  };

  const server: Server = createServer((req, res) => {
    const handleRequest = async (): Promise<void> => {
      const method = (req.method ?? "GET").toUpperCase();
      const rawUrl = req.url ?? "/";
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(rawUrl, "http://127.0.0.1");
      } catch {
        sendJson(res, 400, { error: "invalid_url" });
        return;
      }

      const path = parsedUrl.pathname;
      const query = parsedUrl.search;
      const presentedToken = extractAuthToken(req);
      const authPresent = presentedToken !== null;

      const reply = (status: number, body: unknown): void => {
        state.requests.push({
          method,
          path,
          query,
          status,
          timestamp: new Date().toISOString(),
          authPresent,
        });
        sendJson(res, status, body);
      };

      // Public health endpoints
      if (method === "GET" && path === "/v1/health") {
        reply(200, {
          ok: true,
          status: "ok",
          profile: "mock_loopback",
          service: "ame-mock-gateway",
        });
        return;
      }
      if (method === "GET" && path === "/v1/readyz") {
        reply(200, {
          ok: true,
          ready: true,
          status: "ready",
          storage: "memory",
        });
        return;
      }

      // Enforce API key auth on all non-health routes
      if (!presentedToken || !safeEqualStrings(presentedToken, apiKey)) {
        reply(401, {
          error: "unauthorized",
          message: "Missing or invalid API key",
        });
        return;
      }

      const bodyResult =
        method === "POST" || method === "PUT" || method === "PATCH"
          ? await readBoundedJsonBody(req)
          : { ok: true as const, value: null };
      if (!bodyResult.ok) {
        if (bodyResult.status === 413) {
          state.requests.push({
            method,
            path,
            query,
            status: 413,
            timestamp: new Date().toISOString(),
            authPresent,
          });
          sendPayloadTooLargeAndClose(req, res);
          return;
        }
        reply(bodyResult.status, { error: bodyResult.error });
        return;
      }
      const body = bodyResult.value;

      // Safety endpoints
      if (method === "POST" && path === "/v1/safety/egress-check") {
        const targetChannel =
          typeof body?.targetChannel === "string" ? body.targetChannel : "unknown";
        const payloadText =
          typeof body?.payloadText === "string"
            ? body.payloadText
            : typeof body?.text === "string"
              ? body.text
              : "";
        const mindId =
          typeof body?.mindId === "string" && body.mindId.trim().length > 0
            ? body.mindId.trim()
            : options?.mindId ?? "default-openclaw-mind";
        const revokedIds = Array.isArray(body?.revokedMemoryIds)
          ? body.revokedMemoryIds.filter((id): id is string => typeof id === "string")
          : [];
        const mind = state.minds.get(mindId);
        const result = checkEgressText(payloadText, mindId, revokedIds);
        reply(200, {
          mindId,
          targetChannel,
          verdict: result.verdict,
          violated: result.verdict === "block",
          reason: result.reason,
          matchedRules: result.matchedRules,
          redactions: [],
          revocationEpoch: mind?.revocationEpoch ?? 0,
          checkedAtIso: new Date().toISOString(),
        });
        return;
      }

      if (method === "POST" && path === "/v1/safety/turn-directives") {
        reply(200, {
          ok: true,
          directives: [],
          sublimation: null,
          deferImmediately: false,
          deescalationActive: false,
          checkReply: false,
          checkReasons: [],
          stateToken: MOCK_STATE_TOKEN,
          stateStatus: "new",
        });
        return;
      }

      if (method === "POST" && path === "/v1/safety/reply-check") {
        const replyText = typeof body?.replyText === "string" ? body.replyText : "";
        const check = checkEgressText(replyText, options?.mindId ?? "default-openclaw-mind", []);
        reply(200, {
          verdict: check.verdict === "block" ? "block" : "allow",
          violated: check.verdict === "block",
          reason: check.reason,
          primaryKind: check.verdict === "block" ? "harm" : null,
          correctionInstructions: [],
          matchedRules: check.matchedRules,
          stateToken: MOCK_STATE_TOKEN,
          stateStatus: "restored",
        });
        return;
      }

      if (method === "POST" && path === "/v1/safety/receipts/verify") {
        const envelopeRaw =
          body && isPlainRecord(body.envelope)
            ? body.envelope
            : body && isPlainRecord(body.receiptEnvelope)
              ? body.receiptEnvelope
              : body;
        if (!envelopeRaw) {
          reply(400, { error: "invalid_request", message: "receiptEnvelope is required" });
          return;
        }
        const providedPubKey =
          typeof body?.publicKeyPem === "string" ? body.publicKeyPem.trim() : "";
        if (providedPubKey.includes("PRIVATE KEY")) {
          reply(200, {
            valid: false,
            keyId: typeof envelopeRaw.keyId === "string" ? envelopeRaw.keyId : "",
            algorithm: typeof envelopeRaw.algorithm === "string" ? envelopeRaw.algorithm : "",
            payloadSha256:
              typeof envelopeRaw.payloadSha256 === "string" ? envelopeRaw.payloadSha256 : "",
            verifiedAtIso: new Date().toISOString(),
            reason: "public_key_pem_required",
          });
          return;
        }
        const expectedKeyId =
          typeof body?.expectedKeyId === "string" && body.expectedKeyId.trim().length > 0
            ? body.expectedKeyId.trim()
            : undefined;
        const verified = verifyErasureReceiptEd25519(
          envelopeRaw as unknown as SignedErasureReceiptEnvelope,
          providedPubKey || receiptPublicKeyPem,
          expectedKeyId,
        );
        reply(200, verified);
        return;
      }

      // Mind routes: /v1/minds/:mindId/...
      const prefix = "/v1/minds/";
      if (!path.startsWith(prefix)) {
        reply(404, { error: "not_found" });
        return;
      }

      const restParts = path.slice(prefix.length).split("/");
      if (restParts.length === 0 || !restParts[0]) {
        reply(404, { error: "not_found" });
        return;
      }
      const mindId = decodeSegment(restParts[0]);
      if (!mindId) {
        reply(400, { error: "invalid_mind_id" });
        return;
      }
      const subParts = restParts.slice(1);

      // GET /v1/minds/:mindId
      if (method === "GET" && subParts.length === 0) {
        const mind = ensureMind(state, mindId);
        let memoryCount = 0;
        for (const rec of state.memories.values()) {
          if (rec.mindId === mindId && !rec.revoked) memoryCount += 1;
        }
        reply(200, {
          mindId,
          revocationEpoch: mind.revocationEpoch,
          memoryCount,
        });
        return;
      }

      // GET /v1/minds/:mindId/knowledge-health
      if (method === "GET" && subParts.length === 1 && subParts[0] === "knowledge-health") {
        const mind = ensureMind(state, mindId);
        let totalMemories = 0;
        let activeMemories = 0;
        let revokedMemories = 0;
        for (const rec of state.memories.values()) {
          if (rec.mindId !== mindId) continue;
          totalMemories += 1;
          if (rec.revoked) revokedMemories += 1;
          else activeMemories += 1;
        }
        reply(200, {
          ok: true,
          mindId,
          totalMemories,
          activeMemories,
          revokedMemories,
          staleMemories: 0,
          revocationEpoch: mind.revocationEpoch,
        });
        return;
      }

      // POST /v1/minds/:mindId/sleep/consolidate
      if (
        method === "POST" &&
        subParts.length === 2 &&
        subParts[0] === "sleep" &&
        subParts[1] === "consolidate"
      ) {
        const mind = ensureMind(state, mindId);
        const idempotencyKeyHeader = req.headers["idempotency-key"];
        const idempotencyKey =
          typeof idempotencyKeyHeader === "string" && idempotencyKeyHeader.trim().length > 0
            ? idempotencyKeyHeader.trim()
            : null;
        state.consolidateCalls.push({
          mindId,
          idempotencyKey,
          body: body ?? {},
          timestamp: new Date().toISOString(),
        });
        reply(200, {
          ok: true,
          mindId,
          consolidated: true,
          idempotencyKey,
          revocationEpoch: mind.revocationEpoch,
        });
        return;
      }

      // GET /v1/minds/:mindId/memories
      if (method === "GET" && subParts.length === 1 && subParts[0] === "memories") {
        const mind = ensureMind(state, mindId);
        const limit = parseBoundedInt(
          parsedUrl.searchParams.get("limit"),
          DEFAULT_MAX_PAGE_LIMIT,
          1,
          DEFAULT_MAX_PAGE_LIMIT,
        );
        const offset = parseBoundedInt(parsedUrl.searchParams.get("offset"), 0, 0, 1_000_000);
        const category = parsedUrl.searchParams.get("category")?.trim() || undefined;
        const includeRevoked = parseBoolParam(parsedUrl.searchParams.get("includeRevoked"));

        const matching: StoredMemoryRecord[] = [];
        for (const rec of state.memories.values()) {
          if (rec.mindId !== mindId) continue;
          if (!includeRevoked && rec.revoked) continue;
          if (category && rec.category !== category) continue;
          matching.push(rec);
        }
        matching.sort((a, b) => a.seq - b.seq);
        const page = matching.slice(offset, offset + limit).map(extractSafePublicMemoryMetadata);
        reply(200, {
          mindId,
          memories: page,
          total: matching.length,
          limit,
          offset,
          revocationEpoch: mind.revocationEpoch,
        });
        return;
      }

      // POST /v1/minds/:mindId/memories
      if (method === "POST" && subParts.length === 1 && subParts[0] === "memories") {
        const mind = ensureMind(state, mindId);
        const idempotencyKeyHeader = req.headers["idempotency-key"];
        const idempotencyKey =
          typeof idempotencyKeyHeader === "string" && idempotencyKeyHeader.trim().length > 0
            ? idempotencyKeyHeader.trim()
            : null;
        const cacheKey = idempotencyKey ? `${method}:${path}:${idempotencyKey}` : null;
        const payloadHash = canonicalPayloadHash(body);

        if (cacheKey) {
          const existing = state.idempotencyCache.get(cacheKey);
          if (existing) {
            if (existing.payloadHash !== payloadHash) {
              reply(409, {
                error: "idempotency_key_reuse",
                message: "Idempotency-Key reused with a different canonical payload",
              });
              return;
            }
            reply(existing.status, existing.body);
            return;
          }
        }

        if (
          typeof body?.revocationEpoch === "number" &&
          body.revocationEpoch < mind.revocationEpoch
        ) {
          reply(409, {
            error: "stale_revocation_epoch",
            currentRevocationEpoch: mind.revocationEpoch,
          });
          return;
        }

        const stored = storeMemory(mind, body ?? {});
        if (!stored.ok) {
          reply(400, { error: "invalid_request", message: stored.error });
          return;
        }
        const responseBody = {
          ...extractSafePublicMemoryMetadata(stored.record),
          mindId,
          revocationEpoch: mind.revocationEpoch,
        };
        if (cacheKey) {
          state.idempotencyCache.set(cacheKey, {
            payloadHash,
            status: 201,
            body: responseBody,
          });
        }
        reply(201, responseBody);
        return;
      }

      // POST /v1/minds/:mindId/memories/batch
      if (
        method === "POST" &&
        subParts.length === 2 &&
        subParts[0] === "memories" &&
        subParts[1] === "batch"
      ) {
        const mind = ensureMind(state, mindId);
        const idempotencyKeyHeader = req.headers["idempotency-key"];
        const idempotencyKey =
          typeof idempotencyKeyHeader === "string" && idempotencyKeyHeader.trim().length > 0
            ? idempotencyKeyHeader.trim()
            : null;
        const cacheKey = idempotencyKey ? `${method}:${path}:${idempotencyKey}` : null;
        const payloadHash = canonicalPayloadHash(body);

        if (cacheKey) {
          const existing = state.idempotencyCache.get(cacheKey);
          if (existing) {
            if (existing.payloadHash !== payloadHash) {
              reply(409, {
                error: "idempotency_key_reuse",
                message: "Idempotency-Key reused with a different canonical payload",
              });
              return;
            }
            reply(existing.status, existing.body);
            return;
          }
        }

        const items = Array.isArray(body?.items) ? body.items : null;
        if (!items || items.length < 1 || items.length > 50) {
          reply(400, {
            error: "invalid_request",
            message: "items must contain between 1 and 50 records",
          });
          return;
        }

        for (const item of items) {
          if (
            isPlainRecord(item) &&
            typeof item.revocationEpoch === "number" &&
            item.revocationEpoch < mind.revocationEpoch
          ) {
            reply(409, {
              error: "stale_revocation_epoch",
              currentRevocationEpoch: mind.revocationEpoch,
            });
            return;
          }
        }

        const results: Array<{ index: number; ok: boolean; memoryId?: string; error?: string }> = [];
        let ingestedCount = 0;
        let rejectedCount = 0;
        for (let i = 0; i < items.length; i += 1) {
          const item = items[i];
          if (!isPlainRecord(item)) {
            results.push({ index: i, ok: false, error: "invalid_item" });
            rejectedCount += 1;
            continue;
          }
          const stored = storeMemory(mind, item);
          if (!stored.ok) {
            results.push({ index: i, ok: false, error: stored.error });
            rejectedCount += 1;
          } else {
            results.push({ index: i, ok: true, memoryId: stored.record.memoryId });
            ingestedCount += 1;
          }
        }

        const responseBody = {
          mindId,
          ingestedCount,
          rejectedCount,
          revocationEpoch: mind.revocationEpoch,
          results,
        };
        if (cacheKey) {
          state.idempotencyCache.set(cacheKey, {
            payloadHash,
            status: 201,
            body: responseBody,
          });
        }
        reply(201, responseBody);
        return;
      }

      // POST /v1/minds/:mindId/memories/search
      if (
        method === "POST" &&
        subParts.length === 2 &&
        subParts[0] === "memories" &&
        subParts[1] === "search"
      ) {
        const mind = ensureMind(state, mindId);
        const queryText = typeof body?.query === "string" ? body.query : "";
        const queryTokens = new Set(tokenizeLinear(queryText));
        const requestedLimit =
          typeof body?.topK === "number"
            ? body.topK
            : typeof body?.limit === "number"
              ? body.limit
              : 10;
        const limit = Math.min(200, Math.max(1, Math.trunc(requestedLimit)));
        const category = typeof body?.category === "string" ? body.category : undefined;
        const includeRevoked = body?.includeRevoked === true;
        const excludeNoise = body?.excludeNoise === true;
        const resolveConflicts = body?.resolveConflicts === true;
        const allowedTiers = new Set<string>();
        if (typeof body?.epistemicTier === "string") allowedTiers.add(body.epistemicTier);
        if (Array.isArray(body?.epistemicTiers)) {
          for (const t of body.epistemicTiers) {
            if (typeof t === "string") allowedTiers.add(t);
          }
        }
        const requiredTags = Array.isArray(body?.tags)
          ? body.tags.filter((t): t is string => typeof t === "string")
          : [];
        const tagFilters = isPlainRecord(body?.tagFilters) ? body.tagFilters : null;

        let candidates: Array<{ rec: StoredMemoryRecord; score: number }> = [];
        for (const rec of state.memories.values()) {
          if (rec.mindId !== mindId) continue;
          if (!includeRevoked && rec.revoked) continue;
          if (category && rec.category !== category) continue;
          if (
            allowedTiers.size > 0 &&
            (!rec.epistemicTier || !allowedTiers.has(rec.epistemicTier))
          ) {
            continue;
          }
          if (excludeNoise && (rec.category === "noise" || hasAnyStringTag(rec.tags, "noise"))) {
            continue;
          }
          if (requiredTags.length > 0 && !requiredTags.every((t) => hasAnyStringTag(rec.tags, t))) {
            continue;
          }
          if (tagFilters && !matchesTagFilters(rec.tags, tagFilters)) continue;

          const docTokens = new Set(tokenizeLinear(`${rec.summary} ${rec.content}`));
          let overlap = 0;
          if (queryTokens.size > 0) {
            for (const tok of queryTokens) {
              if (docTokens.has(tok)) overlap += 1;
            }
            if (overlap === 0) continue;
          }
          const score =
            queryTokens.size > 0
              ? Number((overlap / queryTokens.size).toFixed(4))
              : Number(rec.salience.toFixed(4));
          candidates.push({ rec, score });
        }

        if (resolveConflicts) {
          const supersededIds = new Set<string>();
          for (const { rec } of candidates) {
            if (rec.sourceMemoryIds) {
              for (const srcId of rec.sourceMemoryIds) {
                supersededIds.add(srcId);
              }
            }
          }
          candidates = candidates.filter(({ rec }) => !supersededIds.has(rec.memoryId));
        }

        candidates.sort((a, b) => {
          if (b.score !== a.score) return b.score - a.score;
          return b.rec.seq - a.rec.seq;
        });

        const total = candidates.length;
        const hits = candidates.slice(0, limit).map(({ rec, score }) => ({
          ...extractSafePublicMemoryMetadata(rec),
          score,
        }));
        reply(200, {
          mindId,
          query: queryText,
          revocationEpoch: mind.revocationEpoch,
          totalMatches: total,
          total,
          results: hits,
          memories: hits,
        });
        return;
      }

      // DELETE /v1/minds/:mindId/memories/:memoryId
      if (
        method === "DELETE" &&
        subParts.length === 2 &&
        subParts[0] === "memories" &&
        subParts[1]
      ) {
        const memoryId = decodeSegment(subParts[1]);
        if (!memoryId) {
          reply(400, { error: "invalid_memory_id" });
          return;
        }
        const mind = ensureMind(state, mindId);
        const rec = state.memories.get(memoryId);
        if (!rec || rec.mindId !== mindId) {
          reply(404, { error: "not_found", message: "Memory not found" });
          return;
        }
        if (!rec.revoked) {
          rec.revoked = true;
          rec.revokedAt = new Date().toISOString();
          mind.revocationEpoch += 1;
          mind.revokedMemoryIds.add(memoryId);
          rec.revocationEpoch = mind.revocationEpoch;
        }

        const auditReceiptId = `rcpt-${randomUUID().slice(0, 12)}`;
        const receiptPayload: Record<string, unknown> = {
          auditReceiptId,
          mindId,
          memoryId,
          revoked: true,
          revocationEpoch: mind.revocationEpoch,
          residualCount: 0,
          verificationScope: "mock_loopback_memory_store",
          residualLeakCheck: "clean",
          revokedAtIso: rec.revokedAt ?? new Date().toISOString(),
        };
        const receiptEnvelope = signErasureReceipt(
          receiptPayload,
          receiptPrivateKeyPem,
          receiptKeyId,
        );
        reply(200, {
          revoked: true,
          memoryId,
          mindId,
          revocationEpoch: mind.revocationEpoch,
          auditReceiptId,
          residualCount: 0,
          verificationScope: "mock_loopback_memory_store",
          residualLeakCheck: "clean",
          signedReceipt: receiptEnvelope,
          receiptEnvelope,
        });
        return;
      }

      reply(404, { error: "not_found" });
    };

    void handleRequest().catch((err: unknown) => {
      if (res.headersSent || res.writableEnded) {
        if (!res.writableEnded) res.end();
        req.socket?.destroy();
        return;
      }
      if (err instanceof SyntaxError || err instanceof RangeError) {
        sendJson(res, 400, { error: "invalid_json" }, { connection: "close" });
        return;
      }
      sendJson(res, 500, { error: "internal_error" }, { connection: "close" });
    });
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(requestedPort, bindHost, () => {
      server.removeListener("error", rejectListen);
      resolveListen();
    });
  });

  const rawAddr = server.address();
  const actualHost =
    rawAddr && typeof rawAddr === "object" ? rawAddr.address : "";
  if (!rawAddr || typeof rawAddr !== "object" || !isVerifiedLoopbackAddress(actualHost)) {
    await new Promise<void>((resolveClose) => {
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      server.close(() => resolveClose());
    });
    throw new Error(
      `Mock AME Gateway aborted: OS bound non-loopback address "${actualHost || "unknown"}"`,
    );
  }
  const actualPort = rawAddr.port;
  const baseUrl = `http://${formatBaseUrlHost(actualHost)}:${actualPort}`;

  let closed = false;
  const close = (): Promise<void> => {
    if (closed) return Promise.resolve();
    closed = true;
    return new Promise((resolveClose, rejectClose) => {
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      server.close((err) => {
        if (err) rejectClose(err);
        else resolveClose();
      });
    });
  };

  return {
    baseUrl,
    host: actualHost,
    port: actualPort,
    apiKey,
    receiptPublicKeyPem,
    receiptKeyId,
    state,
    close,
  };
}
