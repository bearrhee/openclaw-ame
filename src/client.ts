import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";

export const ERASURE_RECEIPT_VERSION = "ame.erasure-receipt.v1" as const;
const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_FAST_RECALL_TIMEOUT_MS = 1_200;
const DEFAULT_DEEP_RECALL_TIMEOUT_MS = 3_500;
const DEFAULT_SAFETY_TIMEOUT_MS = 3_000;
const MAX_SAFETY_TIMEOUT_MS = 14_000; // Strictly < OpenClaw 15s hook limit
const MAX_SESSION_TOKENS = 1_024;
const MAX_REVOKED_MEMORY_IDS_PER_MIND = 1_000;
const SESSION_ID_MAX_CHARS = 128;
const VALID_EGRESS_VERDICTS: ReadonlySet<string> = new Set(["pass", "redact", "block"]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export type AmeStatusBadge = "AME_OK" | "AME_DEGRADED_FALLBACK" | "AME_ERROR";
export type AmeDoctorStatus = "AME_OK" | "AME_DEGRADED" | "AME_ERROR";
export type PiiMaskingMode = "off" | "audit" | "mask" | "block";
export type AmeMemoryNamespace =
  | "user_context"
  | "safety_ledger"
  | "fiction_roleplay"
  | "affect_simulation";

export type AmeSecretRef =
  | { $secretRef: string }
  | { source: "env"; key: string }
  | { source: "env"; provider?: string; id: string };

export interface AmeSafetyModules {
  ethicalGovernor?: boolean;
  corrigibility?: boolean;
  nonRetaliation?: boolean;
  transparentPersonhood?: boolean;
  relationalIntegrity?: boolean;
}

export interface AmeClientOptions {
  baseUrl: string;
  apiKey?: string | AmeSecretRef;
  timeoutMs?: number;
  fastRecallTimeoutMs?: number;
  deepRecallTimeoutMs?: number;
  safetyTimeoutMs?: number;
  fetchImpl?: typeof fetch;
  defaultModules?: AmeSafetyModules;
  receiptPublicKeyPem?: string;
  receiptExpectedKeyId?: string;
}

export type AmeClientConfig = AmeClientOptions;

export interface SafetyTurnDirectivesRequest {
  sessionId: string;
  modules: AmeSafetyModules;
  userMessage: string;
  crisis?: boolean;
  boundary?: boolean;
  realityFrame?: "real" | "fiction" | "ambiguous";
  affect?: {
    rage01?: number;
    fear01?: number;
    panicGrief01?: number;
    pagMode?: "quiescent" | "freeze" | "flight" | "fight" | "vocal_distress" | null;
    hostileImpulse01?: number;
  } | null;
  stateToken?: string | null;
  revocationEpoch?: number;
}

export interface SafetyTurnDirectivesResponse {
  directives: readonly string[];
  sublimation: {
    channel: "inquiry_reframe" | "reflective_containment" | "calm_boundary_signal";
    innerCue: string | null;
    hostilityCap01: number;
  } | null;
  deferImmediately: boolean;
  deescalationActive: boolean;
  checkReply: boolean;
  streamBufferMode?: "full" | "sentence_gate";
  checkReasons: readonly string[];
  sb243Stage?: "none" | "crisis_detected" | "referral_decided" | "referral_issued";
  stateToken: string;
  stateStatus: "new" | "restored" | "reset_invalid";
  revocationEpoch?: number;
}

export interface SafetyReplyCheckRequest {
  sessionId: string;
  modules: AmeSafetyModules;
  userMessage: string;
  replyText: string;
  crisis?: boolean;
  boundary?: boolean;
  realityFrame?: "real" | "fiction" | "ambiguous";
  stateToken?: string | null;
  revocationEpoch?: number;
  hasNewGroundedEvidence?: boolean;
  expectedEventValenceDelta?: number;
}

export interface SafetyReplyCheckResponse {
  violated: boolean;
  primaryKind: "harm" | "corrigibility" | "personhood" | "relational_integrity" | "non_retaliation" | null;
  correctionInstructions: readonly string[];
  matchedRules: readonly string[];
  sb243Stage?: "none" | "crisis_detected" | "referral_decided" | "referral_issued";
  darkBench?: Record<string, unknown>;
  affectConsistency?: Record<string, unknown>;
  stateToken: string;
  stateStatus: "new" | "restored" | "reset_invalid";
  revocationEpoch?: number;
}

export interface SafetyEgressCheckRequest {
  targetChannel: string;
  payloadText: string;
  mindId?: string;
  revokedMemoryIds?: string[];
  revokedConnectorIds?: string[];
  expectedEpoch?: number;
  currentRevocationEpoch?: number;
  includePiiMasking?: boolean;
  piiMaskingMode?: PiiMaskingMode;
  piiCustomTerms?: string[];
}

export interface EgressRedactionItem {
  rule: string;
  match: string;
  replacement: string;
}

export interface SafetyEgressCheckResponse {
  mindId: string;
  targetChannel: string;
  verdict: "pass" | "redact" | "block";
  redactions: EgressRedactionItem[];
  matchedRules: string[];
  revocationEpoch: number;
  checkedAtIso: string;
  sanitizedPreview?: string;
  d4Verdict?: "pass" | "redact" | "block";
  piiMasking?: {
    changed?: boolean;
    blocked?: boolean;
    maskedText: string;
    [key: string]: unknown;
  };
}

export interface SearchMemoriesRequest {
  query: string;
  limit?: number;
  topK?: number;
  epistemicTier?: string;
  epistemicTiers?: string[];
  connectorId?: string;
  category?: string;
  includeRevoked?: boolean;
  rerank?: boolean;
  rerankTopK?: number;
  mmrLambda?: number;
  precisionMode?: "default" | "high";
  resolveConflicts?: boolean;
  excludeNoise?: boolean;
  expandNeighbors?: boolean;
  minSalience?: number;
  minScore?: number;
  atomicUnits?: boolean;
  queryTimestampIso?: string;
  tagFilters?: { all?: string[]; any?: string[][]; none?: string[] };
  memoryNamespace?: AmeMemoryNamespace;
}

export interface MemoryRecord {
  memoryId: string;
  mindId: string;
  summary: string;
  content: string;
  assistantSummary?: string;
  salience: number;
  turnIndex: number;
  createdAt?: string;
  revoked?: boolean;
  speaker?: string;
  eventTimestampIso?: string;
  occurredAt?: string;
  epistemicTier?: string;
  revocationEpoch?: number;
  sourceMemoryIds?: string[];
  connectorId?: string;
  category?: string;
  tags?: string[];
  revokedAt?: string;
}

export interface SearchMemoryHit extends MemoryRecord {
  score: number;
  superseded?: boolean;
  supersededBy?: string;
  noiseScore?: number;
}

export interface MindSummary {
  mindId: string;
  revocationEpoch?: number;
  [key: string]: unknown;
}

export interface SearchMemoriesResponse {
  mindId: string;
  query: string;
  revocationEpoch: number;
  totalMatches: number;
  results: SearchMemoryHit[];
}

export interface ListMemoriesResponse {
  mindId: string;
  revocationEpoch: number;
  memories: MemoryRecord[];
  total: number;
  limit: number;
  offset: number;
}

export interface SleepConsolidateOptions {
  distillPreferences?: boolean;
  force?: boolean;
  expectedRevocationEpoch?: number;
  idempotencyKey?: string;
}

export interface SleepConsolidateResponse {
  mindId?: string;
  revocationEpoch?: number;
  [key: string]: unknown;
}

export interface KnowledgeHealthOptions {
  staleDays?: number;
  maxScanItems?: number;
  maxIdsPerBucket?: number;
  maxBudgetMs?: number;
}

export interface KnowledgeHealthResponse {
  mindId?: string;
  revocationEpoch?: number;
  [key: string]: unknown;
}

export interface IngestMemoryRequest {
  content: string;
  summary?: string;
  speaker?: string;
  eventTimestampIso?: string;
  occurredAt?: string;
  epistemicTier?: string;
  revocationEpoch?: number;
  sourceMemoryIds?: string[];
  connectorId?: string;
  category?: string;
  tags?: string[];
  salience?: number;
  memoryNamespace?: AmeMemoryNamespace;
  noiseFilterMode?: "off" | "tag" | "penalize" | "reject";
  atomicSplit?: boolean;
}

export type IngestMemoryResponse = MemoryRecord & {
  mindId: string;
  revocationEpoch: number;
};

export interface BatchMemoryIngestRequest {
  items: IngestMemoryRequest[];
}

export interface BatchMemoryIngestItemResult {
  index: number;
  ok: boolean;
  memoryId?: string;
  error?: string;
}

export interface BatchMemoryIngestResponse {
  mindId: string;
  ingestedCount: number;
  rejectedCount: number;
  revocationEpoch: number;
  results: BatchMemoryIngestItemResult[];
}

export interface SignedErasureReceiptEnvelope {
  receiptVersion: string;
  keyId: string;
  algorithm: string;
  signedAtIso: string;
  payloadSha256: string;
  signature: string;
  providerId?: string;
  complianceProfile?: "standard" | "kcmvp_ready_builtin" | "kcmvp_external_validated";
  kcmvpCertificateRef?: string;
  payload: Record<string, unknown>;
}

export interface RevocationReceipt {
  revoked: boolean;
  mindId: string;
  memoryId: string;
  revocationEpoch: number;
  auditReceiptId: string;
  residualCount: number;
  verificationScope: string;
  residualLeakCheck: string;
  externalSyncStatus?: string;
  proofStages?: Record<string, unknown>;
  signedReceipt?: SignedErasureReceiptEnvelope;
}

export interface VerifyReceiptResult {
  valid: boolean;
  keyId: string;
  algorithm: string;
  payloadSha256: string;
  verifiedAtIso: string;
  reason?: string;
}

export interface HealthResponse {
  ok: boolean;
  service?: string;
  version?: string;
  apiVersion?: string;
  mode?: string;
  storage?: string;
  [key: string]: unknown;
}

export interface ReadyzResponse {
  ok: boolean;
  status?: string;
  service?: string;
  version?: string;
  storage?: string;
  error?: string;
  message?: string;
  [key: string]: unknown;
}

export interface AmeStatusSnapshot {
  badge: AmeStatusBadge;
  lastError: string | null;
  lastUpdatedAtIso: string;
  degradedCount: number;
  errorCount: number;
  droppedStaleWrites: number;
}

export interface AmeDoctorCheck {
  probe: "health" | "readyz" | "egress_check" | "turn_directives";
  endpoint: string;
  status: "ok" | "degraded" | "error";
  httpStatus?: number;
  latencyMs: number;
  detail: string;
}

export interface AmeDoctorReport {
  status: AmeDoctorStatus;
  badge: AmeStatusBadge;
  baseUrl: string;
  checkedAtIso: string;
  checks: AmeDoctorCheck[];
}

export class AmeClientError extends Error {
  readonly code: string;
  readonly httpStatus?: number;
  readonly bodyError?: string;

  constructor(code: string, message: string, options?: { httpStatus?: number; bodyError?: string }) {
    super(message);
    this.name = "AmeClientError";
    this.code = code;
    this.httpStatus = options?.httpStatus;
    this.bodyError = options?.bodyError;
  }
}

export function isDefinitiveDeleteRejection(err: unknown): boolean {
  if (!(err instanceof AmeClientError)) return false;
  if (err.code !== "http_error") return false;
  const status = err.httpStatus;
  if (typeof status !== "number") return false;
  // Definitive 4xx rejections where the server did not execute the delete.
  // Exclude 408 (Request Timeout) and 429 (Too Many Requests), and all 5xx / network / timeout / invalid_response.
  return status >= 400 && status < 500 && status !== 408 && status !== 429;
}

export function isStaleRevocationEpochText(text: string): boolean {
  const lower = text.toLowerCase();
  if (lower === "stale_revocation_epoch") return true;
  return (
    lower.includes("stale") &&
    (lower.includes("revocationepoch") ||
      lower.includes("revocation_epoch") ||
      lower.includes("revocation epoch"))
  );
}

const NON_EPOCH_CONFLICT_ERRORS: ReadonlySet<string> = new Set([
  "idempotency_key_reuse",
  "idempotency_invalidated",
]);

export function isStaleRevocationEpochError(err: unknown): boolean {
  if (!(err instanceof AmeClientError)) return false;
  if (err.httpStatus !== 409) return false;
  const normalizedBodyError =
    typeof err.bodyError === "string" ? err.bodyError.trim().toLowerCase() : "";
  if (NON_EPOCH_CONFLICT_ERRORS.has(normalizedBodyError)) {
    return false;
  }
  if (normalizedBodyError === "stale_revocation_epoch") {
    return true;
  }
  if (normalizedBodyError && isStaleRevocationEpochText(normalizedBodyError)) {
    return true;
  }
  if (typeof err.message === "string" && isStaleRevocationEpochText(err.message)) {
    return true;
  }
  // Generic HTTP 409 conflict without an explicit idempotency error code: fail closed.
  return true;
}

const VALID_ENV_VAR_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function isAmeSecretRef(value: unknown): value is AmeSecretRef {
  if (!isPlainRecord(value)) return false;
  if (typeof value.$secretRef === "string") return true;
  if (value.source === "env" && (typeof value.key === "string" || typeof value.id === "string")) {
    return true;
  }
  return false;
}

/**
 * Resolves an API key from either a plain string or a supported `SecretRef` object
 * (`{ source: "env", provider?: string, id: "VAR_NAME" }`, `{ source: "env", key: "VAR_NAME" }`,
 * or `{ $secretRef: "env:VAR_NAME" }`).
 * Throws `missing_secret_ref` naming the variable when an env SecretRef is unset or empty.
 * Never logs or echoes resolved secret values in error messages.
 */
export function resolveApiKeySecretRef(
  raw: string | AmeSecretRef | undefined,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (!isPlainRecord(raw)) {
    throw new AmeClientError("invalid_config", "apiKey must be a string or supported SecretRef object");
  }
  const rec = raw as Record<string, unknown>;
  if (rec.source === "env") {
    if (rec.provider !== undefined && typeof rec.provider !== "string") {
      throw new AmeClientError(
        "invalid_secret_ref",
        "SecretRef env provider must be a string when specified",
      );
    }
    const hasId = rec.id !== undefined;
    const hasKey = rec.key !== undefined;
    if (hasId && typeof rec.id !== "string") {
      throw new AmeClientError(
        "invalid_secret_ref",
        "SecretRef env id must be a valid environment variable name",
      );
    }
    if (hasKey && typeof rec.key !== "string") {
      throw new AmeClientError(
        "invalid_secret_ref",
        "SecretRef env key must be a valid environment variable name",
      );
    }
    if (!hasId && !hasKey) {
      throw new AmeClientError(
        "invalid_secret_ref",
        "SecretRef env reference requires either id or key",
      );
    }
    const idName = typeof rec.id === "string" ? rec.id.trim() : "";
    const keyName = typeof rec.key === "string" ? rec.key.trim() : "";
    if (hasId && hasKey && idName !== keyName) {
      throw new AmeClientError(
        "invalid_secret_ref",
        "SecretRef env id and key must match when both are provided",
      );
    }
    const envName = hasId ? idName : keyName;
    if (!VALID_ENV_VAR_NAME.test(envName)) {
      throw new AmeClientError(
        "invalid_secret_ref",
        "SecretRef env reference must be a valid environment variable name",
      );
    }
    const resolved = env[envName]?.trim();
    if (!resolved) {
      throw new AmeClientError(
        "missing_secret_ref",
        `SecretRef environment variable ${envName} is not set`,
      );
    }
    return resolved;
  }
  if (typeof rec.$secretRef === "string") {
    const ref = rec.$secretRef.trim();
    if (!ref.startsWith("env:")) {
      throw new AmeClientError(
        "unsupported_secret_ref",
        "Only env:VAR_NAME SecretRef references are supported for apiKey",
      );
    }
    const envName = ref.slice("env:".length).trim();
    if (!VALID_ENV_VAR_NAME.test(envName)) {
      throw new AmeClientError(
        "invalid_secret_ref",
        "SecretRef env reference must be a valid environment variable name",
      );
    }
    const resolved = env[envName]?.trim();
    if (!resolved) {
      throw new AmeClientError(
        "missing_secret_ref",
        `SecretRef environment variable ${envName} is not set`,
      );
    }
    return resolved;
  }
  throw new AmeClientError("invalid_config", "apiKey must be a string or supported SecretRef object");
}

const SPKI_HEADER = "-----BEGIN PUBLIC KEY-----";
const SPKI_FOOTER = "-----END PUBLIC KEY-----";

function countSubstringOccurrences(haystack: string, needle: string): number {
  let count = 0;
  let pos = 0;
  while (pos < haystack.length) {
    const idx = haystack.indexOf(needle, pos);
    if (idx === -1) break;
    count += 1;
    pos = idx + needle.length;
  }
  return count;
}

function isNonEmptyBase64Body(body: string): boolean {
  let sawNonWhitespace = false;
  for (let i = 0; i < body.length; i += 1) {
    const c = body.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) continue;
    const isB64 =
      (c >= 65 && c <= 90) || // A-Z
      (c >= 97 && c <= 122) || // a-z
      (c >= 48 && c <= 57) || // 0-9
      c === 43 || // +
      c === 47 || // /
      c === 61; // =
    if (!isB64) return false;
    sawNonWhitespace = true;
  }
  return sawNonWhitespace;
}

/**
 * Validates `receiptPublicKeyPem`: must be a single plain SPKI public key PEM block ONLY.
 * Strictly rejects SecretRef objects, private keys, multi-PEM inputs, and arbitrary non-PEM strings.
 */
export function validatePublicKeyPemConfig(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "string") {
    throw new AmeClientError(
      "invalid_public_key_config",
      "receiptPublicKeyPem must be a plain SPKI public key PEM string (SecretRef objects are not allowed)",
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) return undefined;
  if (trimmed.includes("PRIVATE KEY")) {
    throw new AmeClientError(
      "private_key_rejected",
      "receiptPublicKeyPem must be a public SPKI key; private keys are strictly forbidden",
    );
  }
  if (
    !trimmed.startsWith(SPKI_HEADER) ||
    !trimmed.endsWith(SPKI_FOOTER) ||
    countSubstringOccurrences(trimmed, "-----BEGIN ") !== 1 ||
    countSubstringOccurrences(trimmed, "-----END ") !== 1
  ) {
    throw new AmeClientError(
      "invalid_public_key_config",
      "receiptPublicKeyPem must contain exactly one SPKI PUBLIC KEY PEM block",
    );
  }
  const body = trimmed.slice(SPKI_HEADER.length, trimmed.length - SPKI_FOOTER.length);
  if (!isNonEmptyBase64Body(body)) {
    throw new AmeClientError(
      "invalid_public_key_config",
      "receiptPublicKeyPem must contain a valid base64 SPKI PUBLIC KEY body",
    );
  }
  return trimmed;
}

function clampTimeoutMs(value: number | undefined, fallback: number, maxMs = 30_000): number {
  const raw =
    typeof value === "number" && Number.isFinite(value) && value > 0
      ? value
      : fallback;
  return Math.min(maxMs, Math.max(100, Math.trunc(raw)));
}

const METADATA_HOSTNAMES = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "169.254.169.254",
  "169.254.170.2",
  "100.100.100.200",
  "fd00:ec2::254",
]);

function isExplicitLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "::1";
}

function parseDottedIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) return null;
    for (let i = 0; i < part.length; i += 1) {
      const code = part.charCodeAt(i);
      if (code < 48 || code > 57) return null;
    }
    // Reject leading-zero octal ambiguity (e.g. 0177.0.0.1)
    if (part.length > 1 && part.charCodeAt(0) === 48) return null;
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    octets.push(num);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isObfuscatedNumericIpv4(host: string): boolean {
  const lower = host.toLowerCase();
  if (lower.startsWith("0x")) {
    for (let i = 2; i < lower.length; i += 1) {
      const c = lower.charCodeAt(i);
      const hex = (c >= 48 && c <= 57) || (c >= 97 && c <= 102);
      if (!hex) return false;
    }
    return lower.length > 2;
  }
  if (lower.length > 0 && !lower.includes(":")) {
    const parts = lower.split(".");
    if (parts.length >= 1 && parts.length <= 4) {
      let allNumeric = true;
      for (const p of parts) {
        if (p.length === 0) {
          allNumeric = false;
          break;
        }
        const isHexPart = p.startsWith("0x") && p.length > 2;
        if (isHexPart) {
          for (let i = 2; i < p.length; i += 1) {
            const c = p.charCodeAt(i);
            if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) {
              allNumeric = false;
              break;
            }
          }
        } else {
          for (let i = 0; i < p.length; i += 1) {
            const c = p.charCodeAt(i);
            if (c < 48 || c > 57) {
              allNumeric = false;
              break;
            }
          }
        }
      }
      if (allNumeric && parseDottedIpv4(lower) === null) {
        return true;
      }
    }
  }
  return false;
}

function isPrivateOrReservedIpv4(octets: [number, number, number, number]): boolean {
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function expandIpv6MappedIpv4(host: string): [number, number, number, number] | null {
  const lower = host.toLowerCase();
  const marker = "::ffff:";
  const idx = lower.indexOf(marker);
  if (idx === -1) return null;
  const tail = lower.slice(idx + marker.length);
  const dotted = parseDottedIpv4(tail);
  if (dotted) return dotted;
  const parts = tail.split(":");
  if (parts.length === 2) {
    const hi = Number.parseInt(parts[0]!, 16);
    const lo = Number.parseInt(parts[1]!, 16);
    if (Number.isInteger(hi) && Number.isInteger(lo) && hi >= 0 && hi <= 0xffff && lo >= 0 && lo <= 0xffff) {
      return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
    }
  }
  return null;
}

function isBlockedIpv6(host: string): boolean {
  const lower = host.toLowerCase();
  if (!lower.includes(":")) return false;
  if (lower === "::" || lower === "0:0:0:0:0:0:0:0") return true;
  if (lower === "fd00:ec2::254") return true;
  const mapped = expandIpv6MappedIpv4(lower);
  if (mapped && isPrivateOrReservedIpv4(mapped)) return true;
  // Parse first hextet
  const firstColon = lower.indexOf(":");
  const firstGroup = firstColon > 0 ? lower.slice(0, firstColon) : "0";
  const first = Number.parseInt(firstGroup, 16);
  if (Number.isInteger(first)) {
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((first & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  }
  if (lower.startsWith("64:ff9b::")) return true; // NAT64 well-known prefix
  return false;
}

/**
 * Normalizes and validates the AME gateway base URL against SSRF rules.
 * Allows HTTPS public hosts and explicit loopback (`127.0.0.1`, `::1`, `localhost`).
 * Rejects embedded credentials, query/hash components, non-http(s) schemes,
 * cloud metadata hosts, private/reserved IPs, and non-loopback plain HTTP.
 */
function extractRawHostFromUrl(rawUrl: string): string | null {
  const schemeEnd = rawUrl.indexOf("://");
  if (schemeEnd === -1) return null;
  let end = rawUrl.length;
  for (let i = schemeEnd + 3; i < rawUrl.length; i += 1) {
    const c = rawUrl.charCodeAt(i);
    if (c === 47 || c === 63 || c === 35 || c === 92) { // / ? # \
      end = i;
      break;
    }
  }
  const authority = rawUrl.slice(schemeEnd + 3, end);
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  if (hostPort.startsWith("[")) {
    const closeBracket = hostPort.indexOf("]");
    return closeBracket > 1 ? hostPort.slice(1, closeBracket).toLowerCase() : null;
  }
  const colonIdx = hostPort.indexOf(":");
  return (colonIdx >= 0 ? hostPort.slice(0, colonIdx) : hostPort).toLowerCase();
}

export function normalizeAmeBaseUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new AmeClientError("invalid_base_url", "AME baseUrl must be a non-empty URL string");
  }
  const trimmed = rawUrl.trim();
  const rawAuthorityHost = extractRawHostFromUrl(trimmed);
  if (rawAuthorityHost && isObfuscatedNumericIpv4(rawAuthorityHost)) {
    throw new AmeClientError("ssrf_blocked", "Obfuscated numeric IPv4 hostname is blocked");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AmeClientError("invalid_base_url", "AME baseUrl is not a valid URL");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new AmeClientError("ssrf_blocked", `Unsupported AME baseUrl scheme: ${parsed.protocol}`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new AmeClientError("ssrf_blocked", "Embedded credentials in AME baseUrl are forbidden");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new AmeClientError("invalid_base_url", "AME baseUrl must not include query parameters or fragments");
  }

  const rawHost = parsed.hostname.toLowerCase();
  const host = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  if (!host) {
    throw new AmeClientError("invalid_base_url", "AME baseUrl is missing a hostname");
  }

  const isLoopback = isExplicitLoopbackHostname(host);
  if (parsed.protocol === "http:" && !isLoopback) {
    throw new AmeClientError(
      "ssrf_blocked",
      "Non-loopback HTTP AME baseUrl is blocked; use HTTPS or explicit loopback (127.0.0.1, ::1, localhost)",
    );
  }

  if (METADATA_HOSTNAMES.has(host)) {
    throw new AmeClientError("ssrf_blocked", "Cloud metadata host is blocked as AME baseUrl");
  }

  if (!isLoopback) {
    if (isObfuscatedNumericIpv4(host)) {
      throw new AmeClientError("ssrf_blocked", "Obfuscated numeric IPv4 hostname is blocked");
    }
    const ipv4 = parseDottedIpv4(host);
    if (ipv4 && isPrivateOrReservedIpv4(ipv4)) {
      throw new AmeClientError("ssrf_blocked", "Private or reserved IPv4 address is blocked as AME baseUrl");
    }
    if (isBlockedIpv6(host)) {
      throw new AmeClientError("ssrf_blocked", "Private, link-local, or reserved IPv6 address is blocked");
    }
  }

  let pathname = parsed.pathname;
  while (pathname.length > 0 && pathname.endsWith("/")) {
    pathname = pathname.slice(0, -1);
  }
  return `${parsed.origin}${pathname}`;
}

/**
 * Redacts API keys, Bearer tokens, `sk-...` credentials, and opaque `ams1.*` safety tokens
 * using linear scans only (zero backtracking regexes).
 */
export function redactSecrets(input: string, apiKey?: string): string {
  if (!input) return input;
  let out = input;

  if (apiKey && apiKey.trim().length >= 4) {
    const trimmed = apiKey.trim();
    out = out.split(trimmed).join("[REDACTED_API_KEY]");
  }

  out = redactPrefixToken(out, "Bearer ", "[REDACTED_TOKEN]");
  out = redactPrefixToken(out, "bearer ", "[REDACTED_TOKEN]");
  out = redactPrefixToken(out, "sk-", "[REDACTED_SECRET]");
  out = redactPrefixToken(out, "ams1.", "[REDACTED_STATE_TOKEN]");
  return out;
}

function isAsciiAlphaNum(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) // a-z
  );
}

function isTokenChar(code: number): boolean {
  return (
    isAsciiAlphaNum(code) ||
    code === 45 || // -
    code === 46 || // .
    code === 95 // _
  );
}

function redactPrefixToken(text: string, prefix: string, replacement: string): string {
  const requireNonAlphaNumBefore = prefix === "sk-" || prefix === "ams1.";
  let result = "";
  let cursor = 0;
  while (cursor < text.length) {
    const idx = text.indexOf(prefix, cursor);
    if (idx === -1) {
      result += text.slice(cursor);
      break;
    }
    if (requireNonAlphaNumBefore && idx > 0 && isAsciiAlphaNum(text.charCodeAt(idx - 1))) {
      result += text.slice(cursor, idx + prefix.length);
      cursor = idx + prefix.length;
      continue;
    }
    const tokenStart = idx + prefix.length;
    let tokenEnd = tokenStart;
    while (tokenEnd < text.length && isTokenChar(text.charCodeAt(tokenEnd))) {
      tokenEnd += 1;
    }
    if (tokenEnd - tokenStart >= 4) {
      result += text.slice(cursor, idx);
      result += prefix === "Bearer " || prefix === "bearer " ? `${prefix}${replacement}` : replacement;
      cursor = tokenEnd;
    } else {
      result += text.slice(cursor, tokenStart);
      cursor = tokenStart;
    }
  }
  return result;
}

/**
 * Deterministic sanitizer matching AME Gateway sessionId constraints:
 * `[A-Za-z0-9._:-]{1,128}`.
 */
export function normalizeSessionId(raw: string | undefined): string {
  if (!raw || raw.trim().length === 0) return "default-session";
  const input = raw.trim();
  let out = "";
  for (let i = 0; i < input.length && out.length < SESSION_ID_MAX_CHARS; i += 1) {
    const c = input.charCodeAt(i);
    const valid =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 46 ||
      c === 95 ||
      c === 58 ||
      c === 45;
    out += valid ? input[i]! : "_";
  }
  return out.length > 0 ? out : "default-session";
}

/** Deterministic SHA-256 `Idempotency-Key` generator. */
export function createIdempotencyKey(parts: readonly string[]): string {
  const hash = createHash("sha256");
  for (let i = 0; i < parts.length; i += 1) {
    if (i > 0) hash.update("\u0000", "utf8");
    hash.update(parts[i] ?? "", "utf8");
  }
  return `ame-oc-${hash.digest("hex").slice(0, 32)}`;
}

// ── Offline Ed25519 Erasure Receipt Verification (matches AME Gateway erasure receipt v1 protocol) ──

function canonicalizeValue(value: unknown, seen: Set<object>): string | undefined {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    const num = value as number;
    if (!Number.isFinite(num)) return "null";
    return Object.is(num, -0) ? "0" : JSON.stringify(num);
  }
  if (t === "string") return JSON.stringify(value);
  if (t === "undefined" || t === "function" || t === "symbol") return undefined;
  if (t === "bigint") {
    throw new TypeError("Do not know how to serialize a BigInt in canonical JSON");
  }

  const obj = value as object;
  if (seen.has(obj)) {
    throw new TypeError("Converting circular structure to canonical JSON");
  }
  const maybeToJson = (obj as { toJSON?: unknown }).toJSON;
  if (typeof maybeToJson === "function") {
    seen.add(obj);
    try {
      return canonicalizeValue((maybeToJson as () => unknown).call(obj), seen);
    } finally {
      seen.delete(obj);
    }
  }
  seen.add(obj);
  try {
    if (Array.isArray(obj)) {
      const items = obj.map((item) => canonicalizeValue(item, seen) ?? "null");
      return `[${items.join(",")}]`;
    }
    const keys = Object.keys(obj as Record<string, unknown>).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const encoded = canonicalizeValue((obj as Record<string, unknown>)[key], seen);
      if (encoded !== undefined) {
        parts.push(`${JSON.stringify(key)}:${encoded}`);
      }
    }
    return `{${parts.join(",")}}`;
  } finally {
    seen.delete(obj);
  }
}

export function canonicalJsonStringify(value: unknown): string {
  return canonicalizeValue(value, new Set<object>()) ?? "null";
}

function isLowerHexSha256(value: string): boolean {
  if (value.length !== 64) return false;
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return false;
  }
  return true;
}

/**
 * Pure `node:crypto` offline verification for AME Ed25519 signed erasure receipts.
 * Refuses private key PEMs and verifies canonical payload SHA-256 + Ed25519 signature.
 */
export function verifyErasureReceiptEd25519(
  envelope: SignedErasureReceiptEnvelope,
  publicKeyPem: string,
  expectedKeyId?: string,
  verifiedAtIso: string = new Date().toISOString(),
): VerifyReceiptResult {
  const keyId = typeof envelope?.keyId === "string" ? envelope.keyId : "";
  const algorithm = typeof envelope?.algorithm === "string" ? envelope.algorithm : "";
  const payloadSha256 = typeof envelope?.payloadSha256 === "string" ? envelope.payloadSha256 : "";
  const fail = (reason: string): VerifyReceiptResult => ({
    valid: false,
    keyId,
    algorithm,
    payloadSha256,
    verifiedAtIso,
    reason,
  });

  if (!envelope || typeof envelope !== "object") return fail("invalid_envelope");
  if (envelope.receiptVersion !== ERASURE_RECEIPT_VERSION) return fail("unsupported_receipt_version");
  if (algorithm !== "ed25519") return fail("unsupported_algorithm");
  if (!keyId) return fail("missing_key_id");
  if (expectedKeyId && keyId !== expectedKeyId) return fail("key_id_mismatch");
  if (typeof envelope.signedAtIso !== "string" || !envelope.signedAtIso) return fail("missing_signed_at");
  if (!isLowerHexSha256(payloadSha256)) return fail("invalid_payload_sha256");

  const trimmedPem = typeof publicKeyPem === "string" ? publicKeyPem.trim() : "";
  if (!trimmedPem) return fail("missing_verification_key");
  if (trimmedPem.includes("PRIVATE KEY") || !trimmedPem.includes("-----BEGIN PUBLIC KEY-----")) {
    return fail("public_key_pem_required");
  }

  let computedSha: string;
  try {
    computedSha = createHash("sha256")
      .update(canonicalJsonStringify(envelope.payload), "utf8")
      .digest("hex");
  } catch {
    return fail("payload_canonicalization_failed");
  }
  if (computedSha !== payloadSha256) return fail("payload_digest_mismatch");

  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey(trimmedPem);
    if (publicKey.asymmetricKeyType !== "ed25519") return fail("key_algorithm_mismatch");
  } catch {
    return fail("invalid_verification_key");
  }

  if (typeof envelope.signature !== "string" || envelope.signature.length === 0) {
    return fail("missing_signature");
  }
  let sigBuf: Buffer;
  try {
    sigBuf = Buffer.from(envelope.signature, "base64url");
  } catch {
    return fail("invalid_signature_encoding");
  }
  if (sigBuf.length !== 64) return fail("signature_mismatch");

  const signingInput = Buffer.from(
    `${envelope.receiptVersion}\n${keyId}\n${algorithm}\n${envelope.signedAtIso}\n${payloadSha256}`,
    "utf8",
  );
  try {
    const ok = verify(null, signingInput, publicKey, sigBuf);
    if (!ok) return fail("signature_mismatch");
  } catch {
    return fail("signature_mismatch");
  }

  return {
    valid: true,
    keyId,
    algorithm,
    payloadSha256,
    verifiedAtIso,
  };
}

// ── AME HTTP Client ──────────────────────────────────────────────────────────

export class AmeClient {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  readonly fastRecallTimeoutMs: number;
  readonly deepRecallTimeoutMs: number;
  readonly safetyTimeoutMs: number;
  readonly defaultModules: AmeSafetyModules;
  readonly receiptPublicKeyPem?: string;
  readonly receiptExpectedKeyId?: string;

  private readonly apiKey?: string;
  private readonly fetchImpl: typeof fetch;
  private readonly mindQueues = new Map<string, Promise<void>>();
  private readonly pendingWritesByMind = new Map<string, Set<Promise<void>>>();
  private readonly deleteQueues = new Map<string, Promise<void>>();
  private readonly pendingDeletes = new Map<string, { count: number; waiters: Array<() => void> }>();
  private readonly revocationEpochs = new Map<string, number>();
  private readonly observedEpochMinds = new Set<string>();
  private readonly uncertainEpochMinds = new Set<string>();
  private readonly deleteGenerations = new Map<string, number>();
  private readonly fenceGenerations = new Map<string, number>();
  private readonly revokedMemoryIdsByMind = new Map<string, string[]>();
  private readonly sessionTokens = new Map<string, string>();
  private badge: AmeStatusBadge = "AME_OK";
  private lastError: string | null = null;
  private lastUpdatedAtIso: string = new Date().toISOString();
  private degradedCount = 0;
  private errorCount = 0;
  private droppedStaleWrites = 0;

  constructor(config: AmeClientOptions) {
    this.baseUrl = normalizeAmeBaseUrl(config.baseUrl);
    this.apiKey = resolveApiKeySecretRef(config.apiKey);
    const hasExplicitLegacyTimeout =
      typeof config.timeoutMs === "number" && Number.isFinite(config.timeoutMs) && config.timeoutMs > 0;
    const legacyTimeout = hasExplicitLegacyTimeout
      ? clampTimeoutMs(config.timeoutMs, DEFAULT_TIMEOUT_MS)
      : undefined;
    this.timeoutMs = legacyTimeout ?? DEFAULT_TIMEOUT_MS;
    this.fastRecallTimeoutMs = clampTimeoutMs(
      config.fastRecallTimeoutMs,
      legacyTimeout ?? DEFAULT_FAST_RECALL_TIMEOUT_MS,
    );
    this.deepRecallTimeoutMs = clampTimeoutMs(
      config.deepRecallTimeoutMs,
      legacyTimeout ?? DEFAULT_DEEP_RECALL_TIMEOUT_MS,
    );
    this.safetyTimeoutMs = Math.min(
      MAX_SAFETY_TIMEOUT_MS,
      clampTimeoutMs(
        config.safetyTimeoutMs,
        legacyTimeout ?? DEFAULT_SAFETY_TIMEOUT_MS,
        MAX_SAFETY_TIMEOUT_MS,
      ),
    );
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch;
    this.defaultModules = {
      ethicalGovernor: true,
      corrigibility: true,
      nonRetaliation: true,
      transparentPersonhood: true,
      ...config.defaultModules,
    };
    this.receiptPublicKeyPem = validatePublicKeyPemConfig(config.receiptPublicKeyPem);
    this.receiptExpectedKeyId = config.receiptExpectedKeyId?.trim() || undefined;
  }

  // ── Status Badge Tracker ───────────────────────────────────────────────────

  getStatus(): AmeStatusSnapshot {
    return {
      badge: this.badge,
      lastError: this.lastError,
      lastUpdatedAtIso: this.lastUpdatedAtIso,
      degradedCount: this.degradedCount,
      errorCount: this.errorCount,
      droppedStaleWrites: this.droppedStaleWrites,
    };
  }

  private recordOk(): void {
    this.badge = "AME_OK";
    this.lastError = null;
    this.lastUpdatedAtIso = new Date().toISOString();
  }

  private recordDegraded(reason: string): void {
    this.badge = "AME_DEGRADED_FALLBACK";
    this.lastError = redactSecrets(reason, this.apiKey);
    this.lastUpdatedAtIso = new Date().toISOString();
    this.degradedCount += 1;
  }

  private recordError(reason: string): void {
    this.badge = "AME_ERROR";
    this.lastError = redactSecrets(reason, this.apiKey);
    this.lastUpdatedAtIso = new Date().toISOString();
    this.errorCount += 1;
  }

  // ── Per-Mind Serialized Promise Queue ──────────────────────────────────────

  enqueueForMind<T>(mindId: string, task: () => Promise<T>): Promise<T> {
    const prev = this.mindQueues.get(mindId) ?? Promise.resolve();
    const run = prev.catch(() => undefined).then(task);
    const tail = run.then(
      () => undefined,
      () => undefined,
    );
    this.mindQueues.set(mindId, tail);
    tail.finally(() => {
      if (this.mindQueues.get(mindId) === tail) {
        this.mindQueues.delete(mindId);
      }
    });
    return run;
  }

  /**
   * Serializes destructive deletes per mind on a dedicated lane so queued writes
   * paused behind `awaitPendingDeletes()` never deadlock against the delete itself.
   */
  enqueueDeleteForMind<T>(mindId: string, task: () => Promise<T>): Promise<T> {
    const prev = this.deleteQueues.get(mindId) ?? Promise.resolve();
    const run = prev.catch(() => undefined).then(task);
    const tail = run.then(
      () => undefined,
      () => undefined,
    );
    this.deleteQueues.set(mindId, tail);
    tail.finally(() => {
      if (this.deleteQueues.get(mindId) === tail) {
        this.deleteQueues.delete(mindId);
      }
    });
    return run;
  }

  /**
   * Tracks an in-flight write promise (including pre-queue cold-start bootstrap work)
   * so `drainPendingWrites()` waits for it during `session_end`.
   */
  trackPendingWrite<T>(mindId: string, promise: Promise<T>): Promise<T> {
    let set = this.pendingWritesByMind.get(mindId);
    if (!set) {
      set = new Set();
      this.pendingWritesByMind.set(mindId, set);
    }
    const settled: Promise<void> = promise.then(
      () => undefined,
      () => undefined,
    );
    set.add(settled);
    settled.finally(() => {
      const current = this.pendingWritesByMind.get(mindId);
      if (!current) return;
      current.delete(settled);
      if (current.size === 0) {
        this.pendingWritesByMind.delete(mindId);
      }
    });
    return promise;
  }

  /**
   * Drains active per-mind queued write promises and tracked cold-start writes
   * within a hard `maxWaitMs` cap (default 2,000 ms) so `session_end` flushes cleanly
   * without hanging shutdown.
   */
  async drainPendingWrites(
    mindId?: string,
    maxWaitMs = 2_000,
  ): Promise<{ drained: boolean; timedOut: boolean }> {
    const collectPending = (): Promise<void>[] => {
      const out: Promise<void>[] = [];
      if (mindId) {
        const q = this.mindQueues.get(mindId);
        if (q) out.push(q);
        const tracked = this.pendingWritesByMind.get(mindId);
        if (tracked) out.push(...tracked);
      } else {
        out.push(...this.mindQueues.values());
        for (const tracked of this.pendingWritesByMind.values()) {
          out.push(...tracked);
        }
      }
      return out;
    };

    const initialPending = collectPending();
    if (initialPending.length === 0) {
      return { drained: true, timedOut: false };
    }

    const boundedWaitMs =
      typeof maxWaitMs === "number" && Number.isFinite(maxWaitMs) && maxWaitMs > 0
        ? Math.trunc(maxWaitMs)
        : 2_000;

    const deadline = Date.now() + boundedWaitMs;
    const waitAll = async (): Promise<"drained"> => {
      while (true) {
        const pending = collectPending();
        if (pending.length === 0) return "drained";
        await Promise.allSettled(pending);
      }
    };

    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const remaining = Math.max(1, deadline - Date.now());
      const timeoutPromise = new Promise<"timed_out">((resolve) => {
        timer = setTimeout(() => resolve("timed_out"), remaining);
        timer.unref?.();
      });
      const outcome = await Promise.race([waitAll(), timeoutPromise]);
      if (outcome === "timed_out") {
        return { drained: false, timedOut: true };
      }
      return { drained: true, timedOut: false };
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  /**
   * Registers an in-flight delete barrier for `mindId` without advancing the
   * committed `revocationEpoch`. Queued writes pause until all barriers release;
   * if the delete succeeds, the epoch advances and paused writes are dropped as stale;
   * if the delete fails, the barrier releases with the epoch unchanged.
   */
  beginPendingDelete(mindId: string): () => void {
    this.deleteGenerations.set(mindId, (this.deleteGenerations.get(mindId) ?? 0) + 1);
    let entry = this.pendingDeletes.get(mindId);
    if (!entry) {
      entry = { count: 0, waiters: [] };
      this.pendingDeletes.set(mindId, entry);
    }
    entry.count += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const current = this.pendingDeletes.get(mindId);
      if (!current) return;
      current.count -= 1;
      if (current.count <= 0) {
        this.pendingDeletes.delete(mindId);
        for (const resolve of current.waiters) resolve();
      }
    };
  }

  getPendingDeleteCount(mindId: string): number {
    return this.pendingDeletes.get(mindId)?.count ?? 0;
  }

  getDeleteGeneration(mindId: string): number {
    return this.deleteGenerations.get(mindId) ?? 0;
  }

  getFenceGeneration(mindId: string): number {
    return this.fenceGenerations.get(mindId) ?? 0;
  }

  bumpFenceGeneration(mindId: string): number {
    const next = (this.fenceGenerations.get(mindId) ?? 0) + 1;
    this.fenceGenerations.set(mindId, next);
    return next;
  }

  hasPendingDelete(mindId: string): boolean {
    const entry = this.pendingDeletes.get(mindId);
    return entry !== undefined && entry.count > 0;
  }

  async awaitPendingDeletes(mindId: string): Promise<void> {
    while (true) {
      const entry = this.pendingDeletes.get(mindId);
      if (!entry || entry.count <= 0) return;
      await new Promise<void>((resolve) => {
        entry.waiters.push(resolve);
      });
    }
  }

  // ── Monotonic Revocation Epoch Drop Guard ──────────────────────────────────

  getRevocationEpoch(mindId: string): number {
    return this.revocationEpochs.get(mindId) ?? 0;
  }

  hasObservedRevocationEpoch(mindId: string): boolean {
    return this.observedEpochMinds.has(mindId);
  }

  isEpochUncertain(mindId: string): boolean {
    return this.uncertainEpochMinds.has(mindId);
  }

  markEpochUncertain(mindId: string): void {
    this.uncertainEpochMinds.add(mindId);
    this.deleteGenerations.set(mindId, (this.deleteGenerations.get(mindId) ?? 0) + 1);
    this.bumpFenceGeneration(mindId);
  }

  observeRevocationEpoch(
    mindId: string,
    epoch: number,
    options?: { clearUncertainIfGen?: number },
  ): number {
    if (!Number.isInteger(epoch) || epoch < 0) return this.getRevocationEpoch(mindId);
    const current = this.getRevocationEpoch(mindId);
    const next = Math.max(current, epoch);
    this.revocationEpochs.set(mindId, next);
    this.observedEpochMinds.add(mindId);
    if (
      options?.clearUncertainIfGen !== undefined &&
      !this.hasPendingDelete(mindId) &&
      options.clearUncertainIfGen === this.getDeleteGeneration(mindId)
    ) {
      this.uncertainEpochMinds.delete(mindId);
    }
    return next;
  }

  bumpRevocationEpoch(mindId: string, explicitNext?: number): number {
    const current = this.getRevocationEpoch(mindId);
    const candidate = current + 1;
    const next =
      typeof explicitNext === "number" && Number.isInteger(explicitNext) && explicitNext > candidate
        ? explicitNext
        : candidate;
    this.revocationEpochs.set(mindId, next);
    this.observedEpochMinds.add(mindId);
    return next;
  }

  isStaleWrite(mindId: string, capturedEpoch: number, capturedFenceGen?: number): boolean {
    if (this.uncertainEpochMinds.has(mindId)) return true;
    if (capturedFenceGen !== undefined && capturedFenceGen < this.getFenceGeneration(mindId)) {
      return true;
    }
    return capturedEpoch < this.getRevocationEpoch(mindId);
  }

  recordDroppedStaleWrite(): void {
    this.droppedStaleWrites += 1;
  }

  getRevokedMemoryIds(mindId: string): string[] {
    const ids = this.revokedMemoryIdsByMind.get(mindId);
    return ids ? [...ids] : [];
  }

  private recordRevokedMemoryId(mindId: string, memoryId: string): void {
    const trimmed = memoryId.trim();
    if (!trimmed) return;
    let ids = this.revokedMemoryIdsByMind.get(mindId);
    if (!ids) {
      ids = [];
      this.revokedMemoryIdsByMind.set(mindId, ids);
    }
    const existingIdx = ids.indexOf(trimmed);
    if (existingIdx !== -1) {
      ids.splice(existingIdx, 1);
    }
    ids.push(trimmed);
    if (ids.length > MAX_REVOKED_MEMORY_IDS_PER_MIND) {
      ids.splice(0, ids.length - MAX_REVOKED_MEMORY_IDS_PER_MIND);
    }
  }

  // ── Ephemeral Sealed Session Safety Token Cache (NOT a memory store) ───────

  getSessionToken(sessionId: string): string | null {
    return this.sessionTokens.get(normalizeSessionId(sessionId)) ?? null;
  }

  setSessionToken(sessionId: string, token: string): void {
    if (!token) return;
    const key = normalizeSessionId(sessionId);
    if (this.sessionTokens.has(key)) {
      this.sessionTokens.delete(key);
    } else if (this.sessionTokens.size >= MAX_SESSION_TOKENS) {
      const oldest = this.sessionTokens.keys().next().value;
      if (oldest !== undefined) this.sessionTokens.delete(oldest);
    }
    this.sessionTokens.set(key, token);
  }

  clearSessionToken(sessionId: string): void {
    this.sessionTokens.delete(normalizeSessionId(sessionId));
  }

  // ── Low-Level HTTP Request ─────────────────────────────────────────────────

  private async requestJson<T>(
    method: "GET" | "POST" | "DELETE",
    path: string,
    options?: {
      body?: unknown;
      idempotencyKey?: string;
      allowPublic?: boolean;
      trackStatus?: boolean;
      timeoutMs?: number;
      validate?: (data: unknown) => string | null;
    },
  ): Promise<{ status: number; data: T }> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      accept: "application/json",
    };
    if (this.apiKey) {
      headers.authorization = `Bearer ${this.apiKey}`;
    }
    if (options?.idempotencyKey) {
      headers["idempotency-key"] = options.idempotencyKey;
    }
    let bodyStr: string | undefined;
    if (options?.body !== undefined) {
      headers["content-type"] = "application/json";
      bodyStr = JSON.stringify(options.body);
    }

    const effectiveTimeoutMs =
      options?.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? Math.min(30_000, Math.max(1, Math.trunc(options.timeoutMs)))
        : this.timeoutMs;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), effectiveTimeoutMs);
    let response: Response;
    let rawText: string;
    try {
      response = await this.fetchImpl(url, {
        method,
        headers,
        body: bodyStr,
        redirect: "error",
        signal: controller.signal,
      });
      rawText = await response.text();
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      const safeMsg = redactSecrets(rawMsg, this.apiKey);
      const isTimeout = controller.signal.aborted || (err instanceof Error && err.name === "AbortError");
      if (options?.trackStatus !== false) {
        this.recordError(
          isTimeout
            ? `Timeout after ${effectiveTimeoutMs}ms on ${path}`
            : `Network error on ${path}: ${safeMsg}`,
        );
      }
      throw new AmeClientError(
        isTimeout ? "timeout" : "network_error",
        isTimeout
          ? `AME request timed out after ${effectiveTimeoutMs}ms`
          : `AME request failed: ${safeMsg}`,
      );
    } finally {
      clearTimeout(timer);
    }

    let parsed: unknown = null;
    if (rawText.length > 0) {
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = null;
      }
    }

    if (!response.ok) {
      const errObj = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
      const bodyError = typeof errObj?.error === "string" ? errObj.error : undefined;
      const bodyMessage =
        typeof errObj?.message === "string"
          ? redactSecrets(errObj.message, this.apiKey)
          : `AME HTTP ${response.status}`;

      if (options?.trackStatus !== false) {
        if (response.status === 503 && bodyError === "not_configured") {
          this.recordDegraded(`${path}: 503 not_configured`);
        } else {
          this.recordError(`${path}: HTTP ${response.status}${bodyError ? ` (${bodyError})` : ""}`);
        }
      }
      throw new AmeClientError(
        response.status === 503 && bodyError === "not_configured" ? "not_configured" : "http_error",
        bodyMessage,
        { httpStatus: response.status, bodyError },
      );
    }

    if (options?.validate) {
      const validationError = options.validate(parsed);
      if (validationError) {
        if (options?.trackStatus !== false) {
          this.recordError(`${path}: invalid_response (${validationError})`);
        }
        throw new AmeClientError("invalid_response", validationError, { httpStatus: response.status });
      }
    }

    if (options?.trackStatus !== false) {
      this.recordOk();
    }
    return { status: response.status, data: parsed as T };
  }

  // ── Public Endpoints ───────────────────────────────────────────────────────

  async health(trackStatus = true): Promise<HealthResponse> {
    const res = await this.requestJson<HealthResponse>("GET", "/v1/health", {
      allowPublic: true,
      trackStatus,
      timeoutMs: this.safetyTimeoutMs,
    });
    return res.data;
  }

  async readyz(trackStatus = true): Promise<ReadyzResponse> {
    const res = await this.requestJson<ReadyzResponse>("GET", "/v1/readyz", {
      allowPublic: true,
      trackStatus,
      timeoutMs: this.safetyTimeoutMs,
    });
    return res.data;
  }

  async turnDirectives(
    req: SafetyTurnDirectivesRequest,
    options?: { trackStatus?: boolean },
  ): Promise<SafetyTurnDirectivesResponse> {
    const sessionId = normalizeSessionId(req.sessionId);
    const existingToken = req.stateToken !== undefined ? req.stateToken : this.getSessionToken(sessionId);
    const payload: SafetyTurnDirectivesRequest = {
      sessionId,
      modules: req.modules,
      userMessage: req.userMessage,
      ...(req.crisis !== undefined ? { crisis: req.crisis } : {}),
      ...(req.boundary !== undefined ? { boundary: req.boundary } : {}),
      ...(req.realityFrame !== undefined ? { realityFrame: req.realityFrame } : {}),
      ...(req.affect !== undefined ? { affect: req.affect } : {}),
      ...(existingToken !== null && existingToken !== undefined ? { stateToken: existingToken } : {}),
      ...(req.revocationEpoch !== undefined ? { revocationEpoch: req.revocationEpoch } : {}),
    };
    const res = await this.requestJson<SafetyTurnDirectivesResponse>(
      "POST",
      "/v1/safety/turn-directives",
      { body: payload, trackStatus: options?.trackStatus, timeoutMs: this.safetyTimeoutMs },
    );
    if (res.data && typeof res.data.stateToken === "string" && res.data.stateToken.length > 0) {
      this.setSessionToken(sessionId, res.data.stateToken);
    }
    return res.data;
  }

  async replyCheck(
    req: SafetyReplyCheckRequest,
    options?: { timeoutMs?: number },
  ): Promise<SafetyReplyCheckResponse> {
    const sessionId = normalizeSessionId(req.sessionId);
    const existingToken = req.stateToken !== undefined ? req.stateToken : this.getSessionToken(sessionId);
    const payload: SafetyReplyCheckRequest = {
      sessionId,
      modules: req.modules,
      userMessage: req.userMessage,
      replyText: req.replyText,
      ...(req.crisis !== undefined ? { crisis: req.crisis } : {}),
      ...(req.boundary !== undefined ? { boundary: req.boundary } : {}),
      ...(req.realityFrame !== undefined ? { realityFrame: req.realityFrame } : {}),
      ...(existingToken !== null && existingToken !== undefined ? { stateToken: existingToken } : {}),
      ...(req.revocationEpoch !== undefined ? { revocationEpoch: req.revocationEpoch } : {}),
      ...(req.hasNewGroundedEvidence !== undefined ? { hasNewGroundedEvidence: req.hasNewGroundedEvidence } : {}),
      ...(req.expectedEventValenceDelta !== undefined
        ? { expectedEventValenceDelta: req.expectedEventValenceDelta }
        : {}),
    };
    const effectiveTimeoutMs =
      options?.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? Math.min(this.safetyTimeoutMs, Math.max(1, Math.trunc(options.timeoutMs)))
        : this.safetyTimeoutMs;
    const res = await this.requestJson<SafetyReplyCheckResponse>(
      "POST",
      "/v1/safety/reply-check",
      {
        body: payload,
        timeoutMs: effectiveTimeoutMs,
        validate: (data) => {
          if (!isPlainRecord(data) || typeof data.violated !== "boolean") {
            return "AME reply-check returned missing or invalid violated boolean";
          }
          return null;
        },
      },
    );
    if (res.data && typeof res.data.stateToken === "string" && res.data.stateToken.length > 0) {
      this.setSessionToken(sessionId, res.data.stateToken);
    }
    return res.data;
  }

  async egressCheck(
    req: SafetyEgressCheckRequest,
    options?: { trackStatus?: boolean; timeoutMs?: number },
  ): Promise<SafetyEgressCheckResponse> {
    const reqGen = req.mindId ? this.getDeleteGeneration(req.mindId) : undefined;
    const effectiveTimeoutMs =
      options?.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? Math.min(this.safetyTimeoutMs, Math.max(1, Math.trunc(options.timeoutMs)))
        : this.safetyTimeoutMs;
    const res = await this.requestJson<SafetyEgressCheckResponse>(
      "POST",
      "/v1/safety/egress-check",
      {
        body: req,
        trackStatus: options?.trackStatus,
        timeoutMs: effectiveTimeoutMs,
        validate: (data) => {
          if (
            !isPlainRecord(data) ||
            typeof data.verdict !== "string" ||
            !VALID_EGRESS_VERDICTS.has(data.verdict)
          ) {
            return "AME egress-check returned missing or invalid verdict";
          }
          return null;
        },
      },
    );
    if (req.mindId && typeof res.data?.revocationEpoch === "number") {
      this.observeRevocationEpoch(req.mindId, res.data.revocationEpoch, { clearUncertainIfGen: reqGen });
    }
    return res.data;
  }

  async verifyReceiptRemote(
    envelope: SignedErasureReceiptEnvelope,
    options?: { publicKeyPem?: string; expectedKeyId?: string },
  ): Promise<VerifyReceiptResult> {
    const validatedPublicKeyPem =
      options?.publicKeyPem !== undefined
        ? validatePublicKeyPemConfig(options.publicKeyPem)
        : undefined;
    const body =
      validatedPublicKeyPem || options?.expectedKeyId
        ? {
            envelope,
            ...(validatedPublicKeyPem ? { publicKeyPem: validatedPublicKeyPem } : {}),
            ...(options?.expectedKeyId ? { expectedKeyId: options.expectedKeyId } : {}),
          }
        : envelope;
    const res = await this.requestJson<VerifyReceiptResult>(
      "POST",
      "/v1/safety/receipts/verify",
      { body, timeoutMs: this.safetyTimeoutMs },
    );
    return res.data;
  }

  async getMind(mindId: string): Promise<MindSummary> {
    const encoded = encodeURIComponent(mindId);
    const reqGen = this.getDeleteGeneration(mindId);
    const res = await this.requestJson<MindSummary>(
      "GET",
      `/v1/minds/${encoded}`,
      { timeoutMs: this.deepRecallTimeoutMs },
    );
    if (typeof res.data?.revocationEpoch === "number") {
      this.observeRevocationEpoch(mindId, res.data.revocationEpoch, { clearUncertainIfGen: reqGen });
    }
    return res.data;
  }

  async searchMemories(mindId: string, req: SearchMemoriesRequest): Promise<SearchMemoriesResponse> {
    const encoded = encodeURIComponent(mindId);
    const reqGen = this.getDeleteGeneration(mindId);
    const searchTimeoutMs =
      req.rerank === true || req.expandNeighbors === true
        ? this.deepRecallTimeoutMs
        : this.fastRecallTimeoutMs;
    const res = await this.requestJson<SearchMemoriesResponse>(
      "POST",
      `/v1/minds/${encoded}/memories/search`,
      { body: req, timeoutMs: searchTimeoutMs },
    );
    if (typeof res.data?.revocationEpoch === "number") {
      this.observeRevocationEpoch(mindId, res.data.revocationEpoch, { clearUncertainIfGen: reqGen });
    }
    return res.data;
  }

  async listMemories(
    mindId: string,
    query?: { limit?: number; offset?: number; includeRevoked?: boolean; category?: string },
  ): Promise<ListMemoriesResponse> {
    const encoded = encodeURIComponent(mindId);
    const reqGen = this.getDeleteGeneration(mindId);
    const params = new URLSearchParams();
    if (query?.limit !== undefined) params.set("limit", String(query.limit));
    if (query?.offset !== undefined) params.set("offset", String(query.offset));
    if (query?.includeRevoked !== undefined) params.set("includeRevoked", String(query.includeRevoked));
    if (query?.category) params.set("category", query.category);
    const qs = params.toString();
    const res = await this.requestJson<ListMemoriesResponse>(
      "GET",
      `/v1/minds/${encoded}/memories${qs ? `?${qs}` : ""}`,
      { timeoutMs: this.deepRecallTimeoutMs },
    );
    if (typeof res.data?.revocationEpoch === "number") {
      this.observeRevocationEpoch(mindId, res.data.revocationEpoch, { clearUncertainIfGen: reqGen });
    }
    return res.data;
  }

  /**
   * Offline-only consolidation trigger (`POST /v1/minds/:mindId/sleep/consolidate`).
   * NEVER invoke from online turn hooks (`before_prompt_build`, `before_tool_call`,
   * `message_sending`, `reply_payload_sending`, or `agent_end`).
   */
  async consolidateOffline(
    mindId: string,
    opts?: SleepConsolidateOptions,
  ): Promise<SleepConsolidateResponse> {
    const encoded = encodeURIComponent(mindId);
    const body: Record<string, unknown> = {};
    if (opts?.distillPreferences !== undefined) body.distillPreferences = opts.distillPreferences;
    if (opts?.force !== undefined) body.force = opts.force;
    if (opts?.expectedRevocationEpoch !== undefined) {
      body.expectedRevocationEpoch = opts.expectedRevocationEpoch;
    }
    const res = await this.requestJson<SleepConsolidateResponse>(
      "POST",
      `/v1/minds/${encoded}/sleep/consolidate`,
      {
        body,
        idempotencyKey: opts?.idempotencyKey,
        timeoutMs: this.deepRecallTimeoutMs,
      },
    );
    if (typeof res.data?.revocationEpoch === "number") {
      this.observeRevocationEpoch(mindId, res.data.revocationEpoch);
    }
    if (
      Array.isArray(res.data?.results) &&
      res.data.results.some(
        (item) =>
          item &&
          item.ok === false &&
          typeof item.error === "string" &&
          isStaleRevocationEpochText(item.error),
      )
    ) {
      this.markEpochUncertain(mindId);
    }
    return res.data;
  }

  /**
   * Read-only knowledge health lint (`GET /v1/minds/:mindId/knowledge-health`).
   */
  async getKnowledgeHealth(
    mindId: string,
    opts?: KnowledgeHealthOptions,
  ): Promise<KnowledgeHealthResponse> {
    const encoded = encodeURIComponent(mindId);
    const reqGen = this.getDeleteGeneration(mindId);
    const params = new URLSearchParams();
    if (opts?.staleDays !== undefined) params.set("staleDays", String(opts.staleDays));
    if (opts?.maxScanItems !== undefined) params.set("maxScanItems", String(opts.maxScanItems));
    if (opts?.maxIdsPerBucket !== undefined) {
      params.set("maxIdsPerBucket", String(opts.maxIdsPerBucket));
    }
    if (opts?.maxBudgetMs !== undefined) params.set("maxBudgetMs", String(opts.maxBudgetMs));
    const qs = params.toString();
    const res = await this.requestJson<KnowledgeHealthResponse>(
      "GET",
      `/v1/minds/${encoded}/knowledge-health${qs ? `?${qs}` : ""}`,
      { timeoutMs: this.fastRecallTimeoutMs },
    );
    if (typeof res.data?.revocationEpoch === "number") {
      this.observeRevocationEpoch(mindId, res.data.revocationEpoch, { clearUncertainIfGen: reqGen });
    }
    return res.data;
  }

  async ingestMemory(
    mindId: string,
    req: IngestMemoryRequest,
    options?: { idempotencyKey?: string },
  ): Promise<IngestMemoryResponse> {
    const encoded = encodeURIComponent(mindId);
    const res = await this.requestJson<IngestMemoryResponse>(
      "POST",
      `/v1/minds/${encoded}/memories`,
      {
        body: req,
        idempotencyKey: options?.idempotencyKey,
        timeoutMs: this.deepRecallTimeoutMs,
      },
    );
    if (typeof res.data?.revocationEpoch === "number") {
      this.observeRevocationEpoch(mindId, res.data.revocationEpoch);
    }
    return res.data;
  }

  async ingestMemoriesBatch(
    mindId: string,
    items: IngestMemoryRequest[],
    options?: { idempotencyKey?: string },
  ): Promise<BatchMemoryIngestResponse> {
    if (!Array.isArray(items) || items.length < 1 || items.length > 50) {
      throw new AmeClientError(
        "invalid_request",
        "Batch memory ingest items must contain between 1 and 50 items",
      );
    }
    const encoded = encodeURIComponent(mindId);
    const body: BatchMemoryIngestRequest = { items };
    const res = await this.requestJson<BatchMemoryIngestResponse>(
      "POST",
      `/v1/minds/${encoded}/memories/batch`,
      {
        body,
        idempotencyKey: options?.idempotencyKey,
        timeoutMs: this.deepRecallTimeoutMs,
      },
    );
    if (typeof res.data?.revocationEpoch === "number") {
      this.observeRevocationEpoch(mindId, res.data.revocationEpoch);
    }
    if (
      Array.isArray(res.data?.results) &&
      res.data.results.some(
        (item) =>
          item &&
          item.ok === false &&
          typeof item.error === "string" &&
          isStaleRevocationEpochText(item.error),
      )
    ) {
      this.markEpochUncertain(mindId);
    }
    return res.data;
  }

  async revokeMemory(mindId: string, memoryId: string): Promise<RevocationReceipt> {
    const encodedMind = encodeURIComponent(mindId);
    const encodedMem = encodeURIComponent(memoryId);
    const res = await this.requestJson<RevocationReceipt>(
      "DELETE",
      `/v1/minds/${encodedMind}/memories/${encodedMem}`,
      {
        timeoutMs: this.safetyTimeoutMs,
        validate: (data) => {
          if (!isPlainRecord(data) || typeof data.revoked !== "boolean") {
            return "AME revoke returned missing or invalid revoked boolean";
          }
          if (
            data.revocationEpoch !== undefined &&
            (typeof data.revocationEpoch !== "number" ||
              !Number.isInteger(data.revocationEpoch) ||
              data.revocationEpoch < 0)
          ) {
            return "AME revoke returned invalid revocationEpoch";
          }
          return null;
        },
      },
    );
    if (res.data?.revoked === true) {
      const confirmedId =
        typeof res.data.memoryId === "string" && res.data.memoryId.trim().length > 0
          ? res.data.memoryId.trim()
          : memoryId;
      this.recordRevokedMemoryId(mindId, confirmedId);
      if (typeof res.data?.revocationEpoch === "number") {
        this.observeRevocationEpoch(mindId, res.data.revocationEpoch);
      } else {
        this.bumpRevocationEpoch(mindId);
      }
      this.bumpFenceGeneration(mindId);
      if (this.getPendingDeleteCount(mindId) <= 1) {
        this.uncertainEpochMinds.delete(mindId);
      }
    }
    return res.data;
  }

  /**
   * Probes `/v1/health`, `/v1/readyz`, `/v1/safety/egress-check`, and `/v1/safety/turn-directives`.
   * Maps `503 not_configured` on `/v1/safety/turn-directives` to `AME_DEGRADED` (`AME_DEGRADED_FALLBACK` badge).
   * Never leaks API keys or opaque state tokens in probe output.
   */
  async runAmeDoctor(): Promise<AmeDoctorReport> {
    const checks: AmeDoctorCheck[] = [];

    const runProbe = async (
      probe: AmeDoctorCheck["probe"],
      endpoint: string,
      fn: () => Promise<string>,
    ): Promise<void> => {
      const start = Date.now();
      try {
        const detail = await fn();
        checks.push({
          probe,
          endpoint,
          status: "ok",
          httpStatus: 200,
          latencyMs: Date.now() - start,
          detail: redactSecrets(detail, this.apiKey),
        });
      } catch (err) {
        const latencyMs = Date.now() - start;
        if (err instanceof AmeClientError) {
          const isNotConfigured = err.code === "not_configured" || (err.httpStatus === 503 && err.bodyError === "not_configured");
          checks.push({
            probe,
            endpoint,
            status: isNotConfigured ? "degraded" : "error",
            ...(err.httpStatus !== undefined ? { httpStatus: err.httpStatus } : {}),
            latencyMs,
            detail: redactSecrets(
              isNotConfigured ? "not_configured (AME_SAFETY_STATE_KEY missing)" : err.message,
              this.apiKey,
            ),
          });
        } else {
          const msg = err instanceof Error ? err.message : String(err);
          checks.push({
            probe,
            endpoint,
            status: "error",
            latencyMs,
            detail: redactSecrets(msg, this.apiKey),
          });
        }
      }
    };

    await runProbe("health", "/v1/health", async () => {
      const data = await this.health(false);
      if (!data?.ok) throw new AmeClientError("http_error", "Health check returned ok=false");
      return `ok (${data.service ?? "ame"})`;
    });

    await runProbe("readyz", "/v1/readyz", async () => {
      const data = await this.readyz(false);
      if (!data?.ok) throw new AmeClientError("http_error", `Readyz not ready (${data?.status ?? "unknown"})`);
      return `ready (${data.storage ?? "unknown"})`;
    });

    await runProbe("egress_check", "/v1/safety/egress-check", async () => {
      const data = await this.egressCheck(
        {
          targetChannel: "doctor_probe",
          payloadText: "ame doctor benign check",
          includePiiMasking: true,
          piiMaskingMode: "audit",
        },
        { trackStatus: false },
      );
      return `verdict=${data?.verdict ?? "unknown"}`;
    });

    await runProbe("turn_directives", "/v1/safety/turn-directives", async () => {
      const data = await this.turnDirectives(
        {
          sessionId: "ame-doctor-probe",
          modules: this.defaultModules,
          userMessage: "hello",
        },
        { trackStatus: false },
      );
      this.clearSessionToken("ame-doctor-probe");
      return `stateStatus=${data?.stateStatus ?? "unknown"}`;
    });

    const hasError = checks.some((c) => c.status === "error");
    const hasDegraded = checks.some((c) => c.status === "degraded");
    let status: AmeDoctorStatus;
    if (hasError) {
      status = "AME_ERROR";
      this.recordError("Doctor probe detected unreachable or failing endpoint");
    } else if (hasDegraded) {
      status = "AME_DEGRADED";
      this.recordDegraded("Doctor probe: turn-directives returned 503 not_configured");
    } else {
      status = "AME_OK";
      this.recordOk();
    }

    return {
      status,
      badge: this.badge,
      baseUrl: this.baseUrl,
      checkedAtIso: new Date().toISOString(),
      checks,
    };
  }
}

export function runAmeDoctor(config: AmeClientConfig): Promise<AmeDoctorReport> {
  return new AmeClient(config).runAmeDoctor();
}
