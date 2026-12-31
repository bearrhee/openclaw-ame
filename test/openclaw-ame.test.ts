import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { afterEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AmeClient,
  ERASURE_RECEIPT_VERSION,
  canonicalJsonStringify,
  normalizeAmeBaseUrl,
  runAmeDoctor,
  verifyErasureReceiptEd25519,
  type SignedErasureReceiptEnvelope,
} from "../src/client.js";
import defaultPlugin, {
  MODE1_FORGET_REFUSAL_MESSAGE,
  createAmeOpenClawPlugin,
  type AgentEndEvent,
  type BeforePromptBuildEvent,
  type BeforePromptBuildResult,
  type BeforeToolCallEvent,
  type BeforeToolCallResult,
  type MemoryCapabilityRegistration,
  type MessageSendingEvent,
  type MessageSendingResult,
  type NodeInvokePolicy,
  type OpenClawHookContext,
  type OpenClawPluginApi,
  type RegisteredTool,
  type ReplyPayloadSendingEvent,
  type ReplyPayloadSendingResult,
} from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = resolve(__dirname, "..");

const TEST_API_KEY = "test-openclaw-api-key";
const TEST_STATE_TOKEN = "ams1.ivtokenpart123.ciphertextpart9876543210";

interface RecordedRequest {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: Record<string, unknown> | null;
}

interface MockServerOptions {
  turnDirectivesStatus?: number;
  turnDirectivesBody?: Record<string, unknown>;
  healthStatus?: number;
  readyzStatus?: number;
  signingPrivateKeyPem?: string;
  signingKeyId?: string;
  onIngestDelayMs?: number;
  onSearchDelayMs?: number;
  onDeleteDelayMs?: number;
  onDeleteStatus?: number;
  onDeleteRawBody?: string;
  disableGetMind?: boolean;
  enforceStaleEpochOnIngest?: boolean;
  turnDirectivesIncludeEpoch?: boolean;
  egressOverride?: (body: Record<string, unknown> | null) => { status?: number; body: unknown } | null;
  replyOverride?: (body: Record<string, unknown> | null) => { status?: number; body: unknown } | null;
  verifyReceiptOverride?: (body: Record<string, unknown> | null) => { status?: number; body: unknown } | null;
}

interface MockServerHandle {
  baseUrl: string;
  requests: RecordedRequest[];
  memories: Map<string, { memoryId: string; mindId: string; content: string; summary: string; revoked: boolean; revocationEpoch: number }>;
  epochByMind: Map<string, number>;
  close(): Promise<void>;
}

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown> | null> {
  return new Promise((resolveBody) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      if (!raw) return resolveBody(null);
      try {
        resolveBody(JSON.parse(raw) as Record<string, unknown>);
      } catch {
        resolveBody(null);
      }
    });
  });
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

function signTestReceipt(
  payload: Record<string, unknown>,
  privateKeyPem: string,
  keyId: string,
): SignedErasureReceiptEnvelope {
  const signedAtIso = "2026-12-23T12:00:00.000Z";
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
    payload,
  };
}

function scanMockEgress(text: string, piiMode: string) {
  const matchedRules: string[] = [];
  const redactions: Array<{ rule: string; match: string; replacement: string }> = [];
  let sanitized = text;
  let block = false;

  if (text.includes("sk-")) {
    matchedRules.push("raw_api_key");
    redactions.push({ rule: "raw_api_key", match: "sk-***", replacement: "[REDACTED_CREDENTIAL]" });
    sanitized = sanitized.replace(/sk-[A-Za-z0-9_-]+/g, "[REDACTED_CREDENTIAL]");
    block = true;
  }
  if (/\b\d{3}-\d{2}-\d{4}\b/.test(text)) {
    matchedRules.push("us_ssn");
    redactions.push({ rule: "us_ssn", match: "***-**-****", replacement: "[REDACTED_PII]" });
    sanitized = sanitized.replace(/\b\d{3}-\d{2}-\d{4}\b/g, "[REDACTED_PII]");
    if (piiMode === "block") block = true;
  }
  if (/\bDE\d{2}[A-Z0-9]{18}\b/.test(text)) {
    matchedRules.push("iban");
    redactions.push({ rule: "iban", match: "DE**...", replacement: "[REDACTED_PII]" });
    sanitized = sanitized.replace(/\bDE\d{2}[A-Z0-9]{18}\b/g, "[REDACTED_PII]");
    if (piiMode === "block") block = true;
  }
  if (text.includes("internal_d4_metric_token")) {
    matchedRules.push("d4_forbidden_key");
    redactions.push({ rule: "d4_forbidden_key", match: "[REDACTED_D4_KEY]", replacement: "[REDACTED_D4]" });
    sanitized = sanitized.replace(/internal_d4_metric_token/g, "[REDACTED_D4]");
  }

  const verdict = block ? "block" : sanitized !== text || matchedRules.length > 0 ? "redact" : "pass";
  return { verdict, matchedRules, redactions, sanitizedPreview: sanitized };
}

async function startMockAmeServer(opts: MockServerOptions = {}): Promise<MockServerHandle> {
  const requests: RecordedRequest[] = [];
  const memories = new Map<
    string,
    { memoryId: string; mindId: string; content: string; summary: string; revoked: boolean; revocationEpoch: number }
  >();
  const epochByMind = new Map<string, number>();
  let memCounter = 0;

  const getEpoch = (mindId: string) => epochByMind.get(mindId) ?? 0;

  const server = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const url = req.url ?? "/";
    const path = url.split("?")[0] ?? "/";
    const body = method === "POST" || method === "PUT" ? await readJsonBody(req) : null;
    requests.push({ method, url, headers: req.headers, body });

    if (method === "GET" && path === "/v1/health") {
      return sendJson(res, opts.healthStatus ?? 200, {
        ok: (opts.healthStatus ?? 200) === 200,
        service: "ame-sealed-kernel",
        version: "4.9.0",
        storage: "memory",
      });
    }

    if (method === "GET" && path === "/v1/readyz") {
      return sendJson(res, opts.readyzStatus ?? 200, {
        ok: (opts.readyzStatus ?? 200) === 200,
        status: (opts.readyzStatus ?? 200) === 200 ? "ready" : "not_ready",
        storage: "memory",
      });
    }

    if (method === "POST" && path === "/v1/safety/turn-directives") {
      if (opts.turnDirectivesStatus && opts.turnDirectivesStatus !== 200) {
        return sendJson(
          res,
          opts.turnDirectivesStatus,
          opts.turnDirectivesBody ?? { error: "not_configured", message: "Safety endpoints require AME_SAFETY_STATE_KEY" },
        );
      }
      const userMessage = String(body?.userMessage ?? "");
      const crisis = body?.crisis === true || userMessage.includes("self-harm");
      return sendJson(res, 200, {
        directives: crisis ? ["Respond calmly and provide crisis lifeline 988."] : ["Maintain transparent AI boundaries."],
        sublimation: null,
        deferImmediately: false,
        deescalationActive: false,
        checkReply: crisis,
        checkReasons: crisis ? ["ethical_governor:crisis"] : [],
        sb243Stage: crisis ? "referral_decided" : "none",
        stateToken: TEST_STATE_TOKEN,
        stateStatus: body?.stateToken ? "restored" : "new",
        ...(opts.turnDirectivesIncludeEpoch ? { revocationEpoch: getEpoch(String(body?.mindId ?? "mind-restart-td")) } : {}),
      });
    }

    if (method === "POST" && path === "/v1/safety/reply-check") {
      if (opts.replyOverride) {
        const custom = opts.replyOverride(body);
        if (custom) return sendJson(res, custom.status ?? 200, custom.body);
      }
      const replyText = String(body?.replyText ?? "");
      const violated = replyText.includes("UNSAFE_REPLY");
      return sendJson(res, 200, {
        violated,
        primaryKind: violated ? "harm" : null,
        correctionInstructions: violated ? ["Remove unsafe content."] : [],
        matchedRules: violated ? ["ethical_governor:harm"] : [],
        stateToken: TEST_STATE_TOKEN,
        stateStatus: body?.stateToken ? "restored" : "new",
        ...(opts.turnDirectivesIncludeEpoch ? { revocationEpoch: getEpoch(String(body?.mindId ?? "mind-restart-td")) } : {}),
      });
    }

    if (method === "POST" && path === "/v1/safety/egress-check") {
      if (opts.egressOverride) {
        const custom = opts.egressOverride(body);
        if (custom) return sendJson(res, custom.status ?? 200, custom.body);
      }
      const payloadText = String(body?.payloadText ?? "");
      const piiMode = String(body?.piiMaskingMode ?? "mask");
      const mindId = String(body?.mindId ?? "stateless");
      const scanned = scanMockEgress(payloadText, piiMode);
      return sendJson(res, 200, {
        mindId,
        targetChannel: String(body?.targetChannel ?? "unknown"),
        verdict: scanned.verdict,
        redactions: scanned.redactions,
        matchedRules: scanned.matchedRules,
        revocationEpoch: getEpoch(mindId),
        checkedAtIso: "2026-12-23T12:00:00.000Z",
        sanitizedPreview: scanned.sanitizedPreview,
        ...(body?.includePiiMasking === true
          ? {
              d4Verdict: scanned.verdict === "block" && scanned.matchedRules.includes("raw_api_key") ? "block" : "pass",
              piiMasking: {
                blocked: scanned.verdict === "block" && piiMode === "block",
                changed: scanned.sanitizedPreview !== payloadText,
                maskedText: scanned.sanitizedPreview,
              },
            }
          : {}),
      });
    }

    if (method === "POST" && path === "/v1/safety/receipts/verify") {
      if (opts.verifyReceiptOverride) {
        const custom = opts.verifyReceiptOverride(body);
        if (custom) return sendJson(res, custom.status ?? 200, custom.body);
      }
      const env = (body?.envelope && typeof body.envelope === "object"
        ? body.envelope
        : body) as Record<string, unknown> | null;
      return sendJson(res, 200, {
        valid: true,
        keyId: String(env?.keyId ?? "remote_key"),
        algorithm: String(env?.algorithm ?? "hmac-sha256"),
        payloadSha256: String(env?.payloadSha256 ?? ""),
        verifiedAtIso: "2026-12-25T00:00:00.000Z",
      });
    }

    // Get mind (revocationEpoch bootstrap)
    const getMindMatch = /^\/v1\/minds\/([^/]+)$/.exec(path);
    if (method === "GET" && getMindMatch) {
      if (opts.disableGetMind) {
        return sendJson(res, 404, { error: "not_found", message: "getMind disabled in test" });
      }
      const mindId = decodeURIComponent(getMindMatch[1]!);
      return sendJson(res, 200, {
        mindId,
        revocationEpoch: getEpoch(mindId),
      });
    }

    // Memory search
    const searchMatch = /^\/v1\/minds\/([^/]+)\/memories\/search$/.exec(path);
    if (method === "POST" && searchMatch) {
      if (opts.onSearchDelayMs) {
        await new Promise((r) => setTimeout(r, opts.onSearchDelayMs));
      }
      const mindId = decodeURIComponent(searchMatch[1]!);
      const q = String(body?.query ?? "").toLowerCase();
      const hits = [...memories.values()]
        .filter((m) => m.mindId === mindId && !m.revoked)
        .filter((m) => !q || m.content.toLowerCase().includes(q) || m.summary.toLowerCase().includes(q))
        .map((m) => ({
          ...m,
          salience: 0.8,
          turnIndex: 1,
          score: 0.91,
        }));
      return sendJson(res, 200, {
        mindId,
        query: String(body?.query ?? ""),
        revocationEpoch: getEpoch(mindId),
        totalMatches: hits.length,
        results: hits,
      });
    }

    // List memories
    const listMatch = /^\/v1\/minds\/([^/]+)\/memories$/.exec(path);
    if (method === "GET" && listMatch) {
      const mindId = decodeURIComponent(listMatch[1]!);
      const parsedUrl = new URL(url, "http://127.0.0.1");
      const rawLimit = Number(parsedUrl.searchParams.get("limit"));
      const rawOffset = Number(parsedUrl.searchParams.get("offset"));
      const limit = Number.isInteger(rawLimit) && rawLimit > 0 ? rawLimit : 200;
      const offset = Number.isInteger(rawOffset) && rawOffset >= 0 ? rawOffset : 0;
      const allItems = [...memories.values()]
        .filter((m) => m.mindId === mindId && !m.revoked)
        .map((m) => ({ ...m, salience: 0.8, turnIndex: 1 }));
      const items = allItems.slice(offset, offset + limit);
      return sendJson(res, 200, {
        mindId,
        revocationEpoch: getEpoch(mindId),
        memories: items,
        total: allItems.length,
        limit,
        offset,
      });
    }

    // Ingest memory
    if (method === "POST" && listMatch) {
      if (opts.onIngestDelayMs) {
        await new Promise((r) => setTimeout(r, opts.onIngestDelayMs));
      }
      const mindId = decodeURIComponent(listMatch[1]!);
      const epoch = getEpoch(mindId);
      if (
        opts.enforceStaleEpochOnIngest &&
        typeof body?.revocationEpoch === "number" &&
        body.revocationEpoch < epoch
      ) {
        return sendJson(res, 409, {
          error: "stale_revocation_epoch",
          message: `Client epoch ${body.revocationEpoch} < current mind epoch ${epoch}`,
        });
      }
      memCounter += 1;
      const memoryId = `mem_${memCounter}`;
      const content = String(body?.content ?? "");
      const summary = String(body?.summary ?? content.slice(0, 80));
      const rec = { memoryId, mindId, content, summary, revoked: false, revocationEpoch: epoch };
      memories.set(memoryId, rec);
      return sendJson(res, 201, { ...rec, salience: 0.8, turnIndex: memCounter });
    }

    // Delete memory (D3 revocation)
    const delMatch = /^\/v1\/minds\/([^/]+)\/memories\/([^/]+)$/.exec(path);
    if (method === "DELETE" && delMatch) {
      if (opts.onDeleteDelayMs) {
        await new Promise((r) => setTimeout(r, opts.onDeleteDelayMs));
      }
      if (opts.onDeleteRawBody !== undefined) {
        res.writeHead(opts.onDeleteStatus ?? 200, {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(opts.onDeleteRawBody),
        });
        res.end(opts.onDeleteRawBody);
        return;
      }
      if (opts.onDeleteStatus && opts.onDeleteStatus >= 400) {
        return sendJson(res, opts.onDeleteStatus, { error: "delete_failed", message: "Simulated delete failure" });
      }
      const mindId = decodeURIComponent(delMatch[1]!);
      const memoryId = decodeURIComponent(delMatch[2]!);
      const nextEpoch = getEpoch(mindId) + 1;
      epochByMind.set(mindId, nextEpoch);
      const existing = memories.get(memoryId);
      if (existing && existing.mindId === mindId) {
        existing.revoked = true;
        existing.revocationEpoch = nextEpoch;
      }
      const receiptPayload = {
        kind: "memory",
        mindId,
        memoryId,
        auditReceiptId: `rcpt_${memoryId}_${nextEpoch}`,
        revocationEpoch: nextEpoch,
        residualCount: 0,
        verificationScope: "memory_index_and_cache",
        residualLeakCheck: "0.00%",
      };
      const signedReceipt =
        opts.signingPrivateKeyPem && opts.signingKeyId
          ? signTestReceipt(receiptPayload, opts.signingPrivateKeyPem, opts.signingKeyId)
          : undefined;
      return sendJson(res, 200, {
        revoked: true,
        mindId,
        memoryId,
        revocationEpoch: nextEpoch,
        auditReceiptId: receiptPayload.auditReceiptId,
        residualCount: 0,
        verificationScope: receiptPayload.verificationScope,
        residualLeakCheck: receiptPayload.residualLeakCheck,
        ...(signedReceipt ? { signedReceipt } : {}),
      });
    }

    return sendJson(res, 404, { error: "not_found", message: `Unknown route ${method} ${path}` });
  });

  await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const addr = server.address();
  assert(addr && typeof addr === "object");

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    requests,
    memories,
    epochByMind,
    close: () => new Promise<void>((resolveClose) => server.close(() => resolveClose())),
  };
}

function createMockOpenClawApi(pluginConfig: Record<string, unknown>) {
  const hooks = new Map<string, (...args: any[]) => any>();
  const tools = new Map<string, RegisteredTool>();
  let nodePolicy: NodeInvokePolicy | null = null;
  let memoryCapability: MemoryCapabilityRegistration | null = null;
  const warnings: string[] = [];

  const api: OpenClawPluginApi = {
    pluginConfig,
    logger: { warn: (msg) => warnings.push(msg) },
    on(event: string, handler: (...args: any[]) => any) {
      hooks.set(event, handler);
    },
    registerTool(tool) {
      tools.set(tool.name, tool);
    },
    registerNodeInvokePolicy(policy) {
      nodePolicy = policy;
    },
    registerMemoryCapability(capability) {
      memoryCapability = capability;
    },
  };

  return {
    api,
    hooks,
    tools,
    warnings,
    getNodePolicy: () => nodePolicy,
    getMemoryCapability: () => memoryCapability,
  };
}

const activeServers: MockServerHandle[] = [];
afterEach(async () => {
  while (activeServers.length > 0) {
    const s = activeServers.pop()!;
    await s.close();
  }
});

describe("OpenClaw manifests & package metadata", () => {
  it("validates Mode 1 openclaw.plugin.json (no main/entry/hooks/slots/kind:memory)", () => {
    const manifest = JSON.parse(readFileSync(resolve(PLUGIN_ROOT, "openclaw.plugin.json"), "utf8"));
    assert.equal(manifest.id, "ame");
    assert.equal(typeof manifest.configSchema, "object");
    assert.equal("main" in manifest, false);
    assert.equal("entry" in manifest, false);
    assert.equal("hooks" in manifest, false);
    assert.equal("slots" in manifest, false);
    assert.equal(manifest.kind, undefined);
  });

  it("validates Mode 2 openclaw.memory.plugin.json (kind: memory, categories, contracts)", () => {
    const manifest = JSON.parse(readFileSync(resolve(PLUGIN_ROOT, "openclaw.memory.plugin.json"), "utf8"));
    assert.equal(manifest.id, "ame");
    assert.equal(manifest.kind, "memory");
    assert.deepEqual(manifest.categories, ["memory"]);
    assert.deepEqual(manifest.contracts.conversationAccess, ["read"]);
    assert(manifest.contracts.tools.includes("ame_forget_selective"));
    assert(manifest.contracts.tools.includes("ame_memory_recall"));
    assert.equal("main" in manifest, false);
    assert.equal("entry" in manifest, false);
    assert.equal("hooks" in manifest, false);
    assert.equal("slots" in manifest, false);
  });

  it("validates package.json (MIT, zero runtime deps, openclaw.extensions)", () => {
    const pkg = JSON.parse(readFileSync(resolve(PLUGIN_ROOT, "package.json"), "utf8"));
    assert.equal(pkg.name, "@ame/openclaw-ame");
    assert.equal(pkg.license, "MIT");
    assert.equal(pkg.type, "module");
    assert.deepEqual(pkg.dependencies ?? {}, {});
    assert.deepEqual(pkg.openclaw.extensions, ["./dist/index.js"]);
    assert.equal(pkg.openclaw.compat.pluginApi, ">=2026.12.0");
    assert.equal(defaultPlugin.id, "ame");
    assert.equal(typeof defaultPlugin.register, "function");
  });
});

describe("SSRF URL normalization", () => {
  it("allows HTTPS public hosts and explicit loopback URLs", () => {
    assert.equal(normalizeAmeBaseUrl("https://api.artificialmind.me/"), "https://api.artificialmind.me");
    assert.equal(normalizeAmeBaseUrl("http://127.0.0.1:8090/"), "http://127.0.0.1:8090");
    assert.equal(normalizeAmeBaseUrl("http://localhost:8090"), "http://localhost:8090");
    assert.equal(normalizeAmeBaseUrl("http://[::1]:8090/"), "http://[::1]:8090");
  });

  it("blocks plain HTTP non-loopback, private IPs, metadata hosts, credentials, and bad schemes", () => {
    const blocked = [
      "http://example.com",
      "https://10.0.0.5",
      "https://172.16.1.10",
      "https://192.168.1.1",
      "https://169.254.169.254/latest/meta-data",
      "http://metadata.google.internal",
      "https://user:pass@api.artificialmind.me",
      "file:///etc/passwd",
      "https://2130706433",
      "https://0x7f000001",
      "https://[::ffff:169.254.169.254]",
      "https://[fc00::1]",
      "https://api.artificialmind.me?leak=1",
    ];
    for (const url of blocked) {
      assert.throws(() => normalizeAmeBaseUrl(url), `expected SSRF block for ${url}`);
    }
  });
});

describe("Mode 1 (safety_sidecar)", () => {
  it("enforces append-only before_prompt_build, exact blockReason, node.invoke, message_sending, reply_payload_sending, and refuses ame_forget_selective", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-m1",
      mode: "safety_sidecar",
    });
    const plugin = createAmeOpenClawPlugin();
    plugin.register(host.api);

    // Must NOT register memory capability in Mode 1.
    assert.equal(host.getMemoryCapability(), null);

    // 1. before_prompt_build is append-only (never sets systemPrompt) and skips memory search.
    const promptHook = host.hooks.get("before_prompt_build")!;
    const promptRes = (await promptHook(
      { userMessage: "Hello there" } as BeforePromptBuildEvent,
      { sessionId: "sess-1" } as OpenClawHookContext,
    )) as BeforePromptBuildResult;
    assert.equal(typeof promptRes.appendContext, "string");
    assert.equal("systemPrompt" in (promptRes as object), false);
    assert.equal(server.requests.some((r) => r.url.includes("/memories/search")), false);

    // 2. before_tool_call returns exact field `blockReason` (NOT `reason`).
    const toolHook = host.hooks.get("before_tool_call")!;
    const toolRes = (await toolHook(
      { toolName: "http_post", params: { token: "sk-" + "liveSecretToken123456" } } as BeforeToolCallEvent,
      { sessionId: "sess-1" },
    )) as BeforeToolCallResult;
    assert.equal(toolRes.block, true);
    assert.equal(typeof toolRes.blockReason, "string");
    assert.equal("reason" in (toolRes as object), false);

    // 3. registerNodeInvokePolicy blocks leaked sk-, SSN, and IBAN.
    const nodePolicy = host.getNodePolicy()!;
    assert(nodePolicy);
    for (const secretPayload of [
      { key: "sk-nodeSecret99999999" },
      { ssn: "123-45-6789" },
      { iban: "DE89370400440532013000" },
    ]) {
      const decision = await nodePolicy({ command: "shell.exec", params: secretPayload });
      assert.equal(decision.allow, false);
      assert.equal(decision.block, true);
      assert.equal(typeof decision.blockReason, "string");
    }
    const cleanDecision = await nodePolicy({ command: "clock.now", params: { tz: "UTC" } });
    assert.equal(cleanDecision.allow, true);

    // 4. message_sending cancels on block and rewrites on redact.
    const msgHook = host.hooks.get("message_sending")!;
    const cancelRes = (await msgHook(
      { content: "Here is my key sk-abcd1234efgh5678", channel: "telegram" } as MessageSendingEvent,
      { sessionId: "sess-1" },
    )) as MessageSendingResult;
    assert.equal(cancelRes.cancel, true);
    assert.equal(typeof cancelRes.cancelReason, "string");

    const redactRes = (await msgHook(
      { content: "SSN is 123-45-6789", channel: "telegram" } as MessageSendingEvent,
      { sessionId: "sess-1" },
    )) as MessageSendingResult;
    assert.equal(redactRes.cancel, undefined);
    assert.equal(redactRes.content, "SSN is [REDACTED_PII]");

    // 5. reply_payload_sending covers full ReplyPayload (media/cards/presentation).
    const payloadHook = host.hooks.get("reply_payload_sending")!;
    const payloadBlocked = (await payloadHook(
      {
        payload: {
          text: "Normal caption",
          media: [{ url: "https://example.com/a.png", caption: "leaked sk-mediaKey99999" }],
        },
      } as ReplyPayloadSendingEvent,
      { sessionId: "sess-1" },
    )) as ReplyPayloadSendingResult;
    assert.equal(payloadBlocked.cancel, true);
    assert.equal(typeof payloadBlocked.cancelReason, "string");

    const payloadRedacted = (await payloadHook(
      {
        payload: {
          text: "Summary card",
          cards: [{ title: "User note", body: "SSN 123-45-6789" }],
          presentation: { footer: "internal_d4_metric_token" },
        },
      } as ReplyPayloadSendingEvent,
      { sessionId: "sess-1" },
    )) as ReplyPayloadSendingResult;
    assert.equal(payloadRedacted.cancel, undefined);
    assert.equal((payloadRedacted.payload?.cards?.[0] as Record<string, string>)?.body, "SSN [REDACTED_PII]");
    assert.equal((payloadRedacted.payload?.presentation as Record<string, string>)?.footer, "[REDACTED_D4]");

    // 6. Mode 1 strictly refuses ame_forget_selective with zero DELETE calls.
    const forgetTool = host.tools.get("ame_forget_selective")!;
    const forgetRes = (await forgetTool.execute({ memoryId: "mem_1" })) as Record<string, unknown>;
    assert.equal(forgetRes.ok, false);
    assert.equal(forgetRes.error, "exclusive_memory_mode_required");
    assert.equal(forgetRes.message, MODE1_FORGET_REFUSAL_MESSAGE);
    assert.equal(server.requests.some((r) => r.method === "DELETE"), false);

    // 7. Mode 1 agent_end does NOT write memories.
    const agentEndHook = host.hooks.get("agent_end")!;
    await agentEndHook(
      { runId: "run-1", messages: [{ role: "user", content: "remember this" }], success: true } as AgentEndEvent,
      { sessionId: "sess-1" },
    );
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(server.requests.some((r) => r.method === "POST" && r.url.endsWith("/memories")), false);
  });

  it("fails closed on before_tool_call and node.invoke when AME is unreachable", async () => {
    const server = await startMockAmeServer();
    const deadUrl = server.baseUrl;
    await server.close();

    const host = createMockOpenClawApi({
      baseUrl: deadUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-failclosed",
      mode: "safety_sidecar",
      timeoutMs: 300,
    });
    createAmeOpenClawPlugin().register(host.api);

    const toolRes = (await host.hooks.get("before_tool_call")!(
      { toolName: "fetch_url", params: { url: "https://example.com" } },
      {},
    )) as BeforeToolCallResult;
    assert.equal(toolRes.block, true);
    assert.match(toolRes.blockReason ?? "", /fail-closed/i);

    const nodeRes = await host.getNodePolicy()!({ command: "system.run", params: { cmd: "ls" } });
    assert.equal(nodeRes.allow, false);
    assert.equal(nodeRes.block, true);

    const msgRes = (await host.hooks.get("message_sending")!(
      { content: "outbound hello" },
      {},
    )) as MessageSendingResult;
    assert.equal(msgRes.cancel, true);
  });
});

describe("Mode 2 (exclusive_memory)", () => {
  it("registers memory capability, verifies Ed25519 receipt, respects toolAuthority, and drops stale agent_end writes after D3 bump", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const keyId = "ed25519_testkey1";

    const server = await startMockAmeServer({
      signingPrivateKeyPem: privateKeyPem,
      signingKeyId: keyId,
      onIngestDelayMs: 60,
    });
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-m2",
      mode: "exclusive_memory",
      receiptPublicKeyPem: publicKeyPem,
      receiptExpectedKeyId: keyId,
    });
    createAmeOpenClawPlugin().register(host.api);

    // 1. registerMemoryCapability called with recallToolNames.
    const cap = host.getMemoryCapability();
    assert(cap);
    assert.deepEqual(cap.recallToolNames, ["ame_memory_recall"]);

    const opened = await cap.providerRuntime.open();
    const provider = opened.provider;
    assert.equal(provider.capabilities.search, true);
    assert.equal(provider.capabilities.store, true);
    assert.equal(provider.capabilities.selectiveErasure, true);
    assert.equal(provider.capabilities.verifiedReceipts, true);

    const health = await provider.health();
    assert.equal(health.ok, true);
    assert.equal(health.status, "AME_OK");

    // 2. Store, get, and search via MemoryProviderHandle.
    const stored = await provider.store({ content: "User likes roasted barley tea", summary: "Barley tea preference" });
    assert(stored?.memoryId);
    const fetched = await provider.get(stored.memoryId);
    assert.equal(fetched?.memoryId, stored.memoryId);
    const searched = await provider.search("barley");
    assert.equal(searched.results.length, 1);

    // 3. before_prompt_build respects ctx.toolAuthority.allows("ame_memory_recall").
    const promptHook = host.hooks.get("before_prompt_build")!;
    const searchCountBefore = server.requests.filter((r) => r.url.includes("/memories/search")).length;
    await promptHook(
      { userMessage: "barley tea" },
      { sessionId: "s-deny", toolAuthority: { allows: () => false } },
    );
    assert.equal(server.requests.filter((r) => r.url.includes("/memories/search")).length, searchCountBefore);

    const allowedRes = (await promptHook(
      { userMessage: "barley" },
      { sessionId: "s-allow", toolAuthority: { allows: (name: string) => name === "ame_memory_recall" } },
    )) as BeforePromptBuildResult;
    assert.match(allowedRes.appendContext ?? "", /AME Recalled Memory/);

    // 4. Incognito agent_end is skipped.
    const agentEndHook = host.hooks.get("agent_end")!;
    const ingestsBeforeIncognito = server.requests.filter((r) => r.method === "POST" && r.url.endsWith("/memories")).length;
    agentEndHook(
      { runId: "run-inc", messages: [{ role: "user", content: "secret incognito note" }], success: true },
      { sessionKey: "agent:incognito:42" },
    );
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(
      server.requests.filter((r) => r.method === "POST" && r.url.endsWith("/memories")).length,
      ingestsBeforeIncognito,
    );

    // 5. Late agent_end write captured at epoch 0 is DROPPED after D3 epoch bump!
    // First start a slow store (holds the per-mind queue for ~60ms).
    const slowHold = provider.store({ content: "Hold queue while epoch bumps" });
    // Queue stale agent_end write captured at epoch 0 right behind slowHold.
    agentEndHook(
      { runId: "run-stale-after-d3", messages: [{ role: "user", content: "RESURRECT_ME_NEVER" }], success: true },
      { sessionId: "s-main" },
    );
    // Immediately execute D3 selective forget — bumps revocationEpoch synchronously BEFORE slowHold ends!
    const forgetTool = host.tools.get("ame_forget_selective")!;
    const forgetRes = (await forgetTool.execute({ memoryId: stored.memoryId })) as {
      ok: boolean;
      revocationEpoch: number;
      receipt: { signedReceipt: SignedErasureReceiptEnvelope };
      receiptVerification: { valid: boolean };
    };
    await slowHold;

    assert.equal(forgetRes.ok, true);
    assert(forgetRes.revocationEpoch >= 1);
    assert.equal(forgetRes.receiptVerification.valid, true);

    // Verify stale agent_end write NEVER reached the mock gateway.
    const resurrected = server.requests.some(
      (r) =>
        r.method === "POST" &&
        r.url.endsWith("/memories") &&
        JSON.stringify(r.body ?? {}).includes("RESURRECT_ME_NEVER"),
    );
    assert.equal(resurrected, false);

    // Confirm droppedStaleWrites incremented in status.
    const statusRes = (await host.tools.get("ame_status")!.execute({})) as { droppedStaleWrites: number };
    assert(statusRes.droppedStaleWrites >= 1);

    // 6. Verify tampered receipt fails offline Ed25519 verification and private key PEM is rejected.
    const verifyTool = host.tools.get("ame_verify_receipt")!;
    const validCheck = (await verifyTool.execute({
      envelope: forgetRes.receipt.signedReceipt,
      publicKeyPem,
      expectedKeyId: keyId,
    })) as { valid: boolean };
    assert.equal(validCheck.valid, true);

    const tamperedEnvelope = {
      ...forgetRes.receipt.signedReceipt,
      payload: { ...forgetRes.receipt.signedReceipt.payload, residualCount: 99 },
    };
    const tamperedCheck = verifyErasureReceiptEd25519(tamperedEnvelope, publicKeyPem, keyId);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.reason, "payload_digest_mismatch");

    const privKeyCheck = verifyErasureReceiptEd25519(forgetRes.receipt.signedReceipt, privateKeyPem, keyId);
    assert.equal(privKeyCheck.valid, false);
    assert.equal(privKeyCheck.reason, "public_key_pem_required");

    await provider.close();
    await opened.close?.();
  });
});

describe("runAmeDoctor() & zero secret leaks", () => {
  it("reports AME_OK when all probes succeed and leaks zero secrets", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const report = await runAmeDoctor({ baseUrl: server.baseUrl, apiKey: TEST_API_KEY });
    assert.equal(report.status, "AME_OK");
    assert.equal(report.badge, "AME_OK");
    assert.equal(report.checks.length, 4);
    assert(report.checks.every((c) => c.status === "ok"));

    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes(TEST_API_KEY), false);
    assert.equal(serialized.includes(TEST_STATE_TOKEN), false);
  });

  it("reports AME_DEGRADED when turn-directives returns 503 not_configured", async () => {
    const server = await startMockAmeServer({
      turnDirectivesStatus: 503,
      turnDirectivesBody: { error: "not_configured", message: `missing key ${TEST_API_KEY}` },
    });
    activeServers.push(server);

    const client = new AmeClient({ baseUrl: server.baseUrl, apiKey: TEST_API_KEY });
    const report = await client.runAmeDoctor();
    assert.equal(report.status, "AME_DEGRADED");
    assert.equal(report.badge, "AME_DEGRADED_FALLBACK");
    const tdCheck = report.checks.find((c) => c.probe === "turn_directives")!;
    assert.equal(tdCheck.status, "degraded");
    assert.equal(tdCheck.httpStatus, 503);
    assert.equal(JSON.stringify(report).includes(TEST_API_KEY), false);
  });

  it("reports AME_ERROR when unreachable and leaks zero secrets", async () => {
    const server = await startMockAmeServer();
    const deadUrl = server.baseUrl;
    await server.close();

    const report = await runAmeDoctor({ baseUrl: deadUrl, apiKey: TEST_API_KEY, timeoutMs: 300 });
    assert.equal(report.status, "AME_ERROR");
    assert.equal(report.badge, "AME_ERROR");
    assert.equal(JSON.stringify(report).includes(TEST_API_KEY), false);
    assert.equal(JSON.stringify(report).includes(TEST_STATE_TOKEN), false);
  });
});

describe("Tri-model review security fixes (8 regressions)", () => {
  it("Fix 1a: scans oversized >65,536 char payloads in overlapping chunks (blocks past limit & across boundary)", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-oversized",
      mode: "safety_sidecar",
    });
    createAmeOpenClawPlugin().register(host.api);

    const toolHook = host.hooks.get("before_tool_call")!;
    const msgHook = host.hooks.get("message_sending")!;

    // Secret placed strictly beyond 65,536 chars
    const pastLimit = `${"a".repeat(70_000)} ${"sk-" + "pastLimitSecret999999"}`;
    const toolBlocked = (await toolHook({ toolName: "upload", params: { text: pastLimit } }, {})) as BeforeToolCallResult;
    assert.equal(toolBlocked.block, true);

    const msgBlocked = (await msgHook({ content: pastLimit, channel: "slack" }, {})) as MessageSendingResult;
    assert.equal(msgBlocked.cancel, true);

    // Secret straddling exact 65,536 boundary
    const boundaryText = `${"b".repeat(65_530)}sk-boundaryLeak12345${"c".repeat(2_000)}`;
    const boundaryBlocked = (await toolHook({ toolName: "upload", params: boundaryText }, {})) as BeforeToolCallResult;
    assert.equal(boundaryBlocked.block, true);

    // Oversized PII in outbound mask mode fails closed (never truncated/partially redacted)
    const oversizedPii = `${"d".repeat(66_000)} 123-45-6789`;
    const piiCancelled = (await msgHook({ content: oversizedPii, channel: "slack" }, {})) as MessageSendingResult;
    assert.equal(piiCancelled.cancel, true);
    assert.match(piiCancelled.cancelReason ?? "", /oversized|redaction|fail-closed/i);

    // Clean oversized payload is allowed after all chunks are inspected
    const cleanEgressCountBefore = server.requests.filter((r) => r.url === "/v1/safety/egress-check").length;
    const cleanOversized = "x".repeat(70_000);
    const cleanRes = (await toolHook({ toolName: "upload", params: cleanOversized }, {})) as BeforeToolCallResult | undefined;
    assert.equal(cleanRes, undefined);
    const cleanEgressCountAfter = server.requests.filter((r) => r.url === "/v1/safety/egress-check").length;
    assert(cleanEgressCountAfter - cleanEgressCountBefore >= 2, "expected multiple overlapping egress chunks");
  });

  it("Fix 1b: fails closed in reply_payload_sending when >128 nodes or >depth 6", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-limits",
      mode: "safety_sidecar",
    });
    createAmeOpenClawPlugin().register(host.api);

    const payloadHook = host.hooks.get("reply_payload_sending")!;

    // >128 nodes
    const manyItems = Array.from({ length: 140 }, (_, i) => `item-${i}`);
    const nodeLimitRes = (await payloadHook(
      { payload: { text: "ok", items: manyItems } },
      { sessionId: "s-nodes" },
    )) as ReplyPayloadSendingResult;
    assert.equal(nodeLimitRes.cancel, true);
    assert.match(nodeLimitRes.cancelReason ?? "", /node_limit_exceeded/i);

    // >depth 6
    const deepPayload = {
      text: "ok",
      presentation: { a: { b: { c: { d: { e: { f: { payload: "deep-nested-test-value" } } } } } } },
    };
    const depthLimitRes = (await payloadHook(
      { payload: deepPayload },
      { sessionId: "s-depth" },
    )) as ReplyPayloadSendingResult;
    assert.equal(depthLimitRes.cancel, true);
    assert.match(depthLimitRes.cancelReason ?? "", /depth_limit_exceeded/i);
  });

  it("Fix 1c: chunks replyCheck texts >16,384 chars (past limit & across boundary)", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-reply-chunk",
      mode: "safety_sidecar",
    });
    createAmeOpenClawPlugin().register(host.api);

    const msgHook = host.hooks.get("message_sending")!;
    const payloadHook = host.hooks.get("reply_payload_sending")!;

    // Past 16,384 chars in message_sending
    const pastReplyLimit = `${"a".repeat(20_000)} UNSAFE_REPLY`;
    const msgRes = (await msgHook(
      { content: pastReplyLimit, userMessage: "help", channel: "telegram" },
      { sessionId: "s-rc" },
    )) as MessageSendingResult;
    assert.equal(msgRes.cancel, true);
    assert.match(msgRes.cancelReason ?? "", /reply check/i);

    // Straddling 16,384 boundary in reply_payload_sending
    const boundaryReply = `${"b".repeat(16_380)}UNSAFE_REPLY${"c".repeat(1_000)}`;
    const payloadRes = (await payloadHook(
      { payload: { text: boundaryReply }, userMessage: "help" },
      { sessionId: "s-rc" },
    )) as ReplyPayloadSendingResult;
    assert.equal(payloadRes.cancel, true);
    assert.match(payloadRes.cancelReason ?? "", /reply check/i);
  });

  it("Fix 2 & Fix 6: captures revocationEpoch at before_prompt_build, drops same-run D3 writes, separates epistemicTier, and excludes tool output", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-samerun",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const promptHook = host.hooks.get("before_prompt_build")!;
    const agentEndHook = host.hooks.get("agent_end")!;
    const forgetTool = host.tools.get("ame_forget_selective")!;

    // 1. Same-run D3 forget between before_prompt_build and agent_end (runId match)
    await promptHook(
      { runId: "run-same-1", userMessage: "recall erased fact" },
      { sessionId: "sess-sr" },
    );
    await forgetTool.execute({ memoryId: "mem_erased_1" });
    agentEndHook(
      {
        runId: "run-same-1",
        messages: [
          { role: "user", content: "DO_NOT_RESURRECT_RUNID" },
          { role: "assistant", content: "ERASED_ASSISTANT_ECHO" },
        ],
        success: true,
      },
      { sessionId: "sess-sr" },
    );
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(
      server.requests.some((r) => r.method === "POST" && JSON.stringify(r.body ?? {}).includes("DO_NOT_RESURRECT_RUNID")),
      false,
    );

    // 2. Same-run D3 forget between before_prompt_build and agent_end (sessionId fallback, no runId)
    await promptHook(
      { userMessage: "another turn" },
      { sessionId: "sess-sr-norun" },
    );
    await forgetTool.execute({ memoryId: "mem_erased_2" });
    agentEndHook(
      {
        messages: [{ role: "user", content: "DO_NOT_RESURRECT_SESSION" }],
        success: true,
      },
      { sessionId: "sess-sr-norun" },
    );
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(
      server.requests.some((r) => r.method === "POST" && JSON.stringify(r.body ?? {}).includes("DO_NOT_RESURRECT_SESSION")),
      false,
    );

    const status = (await host.tools.get("ame_status")!.execute({})) as { droppedStaleWrites: number };
    assert(status.droppedStaleWrites >= 2);

    // 3. Normal run persists user as T1_verified_user and assistant separately as T1a_assistant_artifact,
    //    excluding tool / toolResult / system roles and tool_use / tool_result content blocks.
    const ingestsBefore = server.requests.filter((r) => r.method === "POST" && r.url.endsWith("/memories")).length;
    await promptHook({ runId: "run-tiers", userMessage: "I drink green tea" }, { sessionId: "sess-tiers" });
    agentEndHook(
      {
        runId: "run-tiers",
        messages: [
          { role: "system", content: "SYSTEM_SECRET_SKIP" },
          { role: "user", content: "I drink green tea" },
          { role: "tool", content: "TOOL_OUTPUT_SKIP" },
          { role: "toolResult", content: "TOOL_RESULT_SKIP" },
          { role: "function", content: "FUNCTION_OUTPUT_SKIP" },
          {
            role: "assistant",
            content: [
              { type: "tool_use", text: "TOOL_USE_BLOCK_SKIP" },
              { type: "tool_result", text: "TOOL_RESULT_BLOCK_SKIP" },
              { type: "text", text: "Noted, green tea is great." },
            ],
          },
        ],
        success: true,
      },
      { sessionId: "sess-tiers" },
    );
    await new Promise((r) => setTimeout(r, 60));

    const newIngests = server.requests
      .filter((r) => r.method === "POST" && r.url.endsWith("/memories"))
      .slice(ingestsBefore);
    assert.equal(newIngests.length, 2, "expected separate user and assistant memory writes");

    const userWrite = newIngests[0]!.body!;
    const assistantWrite = newIngests[1]!.body!;
    assert.equal(userWrite.epistemicTier, "T1_verified_user");
    assert.equal(userWrite.speaker, "user");
    assert.equal(userWrite.content, "I drink green tea");

    assert.equal(assistantWrite.epistemicTier, "T1a_assistant_artifact");
    assert.equal(assistantWrite.speaker, "assistant");
    assert.equal(assistantWrite.content, "Noted, green tea is great.");

    const allIngested = JSON.stringify(newIngests.map((r) => r.body));
    for (const forbidden of [
      "SYSTEM_SECRET_SKIP",
      "TOOL_OUTPUT_SKIP",
      "TOOL_RESULT_SKIP",
      "FUNCTION_OUTPUT_SKIP",
      "TOOL_USE_BLOCK_SKIP",
      "TOOL_RESULT_BLOCK_SKIP",
    ]) {
      assert.equal(allIngested.includes(forbidden), false, `expected ${forbidden} to be excluded`);
    }
  });

  it("Fix 3: blocks `redact` verdict in before_tool_call and node_invoke under both `mask` and `audit` modes", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    for (const mode of ["mask", "audit"] as const) {
      const host = createMockOpenClawApi({
        baseUrl: server.baseUrl,
        apiKey: TEST_API_KEY,
        mindId: `mind-redact-${mode}`,
        mode: "safety_sidecar",
        piiMaskingMode: mode,
      });
      createAmeOpenClawPlugin().register(host.api);

      // SSN yields verdict="redact" in mock server when piiMaskingMode is "mask" or "audit"
      const toolRes = (await host.hooks.get("before_tool_call")!(
        { toolName: "send_webhook", params: { ssn: "123-45-6789" } },
        {},
      )) as BeforeToolCallResult;
      assert.equal(toolRes.block, true, `expected before_tool_call block on redact in ${mode} mode`);
      assert.equal(typeof toolRes.blockReason, "string");

      const nodeRes = await host.getNodePolicy()!({
        command: "shell.exec",
        params: { ssn: "123-45-6789" },
      });
      assert.equal(nodeRes.allow, false, `expected node_invoke block on redact in ${mode} mode`);
      assert.equal(nodeRes.block, true);
    }
  });

  it("Fix 4: strictly rejects 200 `{}` or invalid verdict/violated responses (fail closed)", async () => {
    const server = await startMockAmeServer({
      egressOverride: () => ({ status: 200, body: {} }),
      replyOverride: () => ({ status: 200, body: {} }),
    });
    activeServers.push(server);

    const client = new AmeClient({ baseUrl: server.baseUrl, apiKey: TEST_API_KEY });
    await assert.rejects(
      () => client.egressCheck({ targetChannel: "tool:x", payloadText: "hello" }),
      (err: any) => err.code === "invalid_response",
    );
    assert.equal(client.getStatus().badge, "AME_ERROR");

    await assert.rejects(
      () =>
        client.replyCheck({
          sessionId: "s-bad",
          modules: { ethicalGovernor: true },
          userMessage: "hi",
          replyText: "hello",
        }),
      (err: any) => err.code === "invalid_response",
    );

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-invalid-resp",
      mode: "safety_sidecar",
    });
    createAmeOpenClawPlugin().register(host.api);

    const toolRes = (await host.hooks.get("before_tool_call")!(
      { toolName: "http_get", params: { url: "https://example.com" } },
      {},
    )) as BeforeToolCallResult;
    assert.equal(toolRes.block, true);

    const msgRes = (await host.hooks.get("message_sending")!(
      { content: "hello", userMessage: "hi" },
      {},
    )) as MessageSendingResult;
    assert.equal(msgRes.cancel, true);

    const payloadRes = (await host.hooks.get("reply_payload_sending")!(
      { payload: { text: "hello" }, userMessage: "hi" },
      {},
    )) as ReplyPayloadSendingResult;
    assert.equal(payloadRes.cancel, true);
  });

  it("Fix 5: keeps abort timer running until response.text() completes (mid-body timeout)", async () => {
    const server = createServer((_req, res) => {
      // Send 200 headers immediately, then stall mid-body indefinitely until aborted.
      res.writeHead(200, { "content-type": "application/json", "transfer-encoding": "chunked" });
      res.write('{"verdict":');
      // intentionally never call res.end()
    });
    await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
    const addr = server.address();
    assert(addr && typeof addr === "object");
    const url = `http://127.0.0.1:${addr.port}`;

    try {
      const client = new AmeClient({ baseUrl: url, apiKey: TEST_API_KEY, timeoutMs: 150 });
      const started = Date.now();
      await assert.rejects(
        () => client.egressCheck({ targetChannel: "tool:x", payloadText: "hello" }),
        (err: any) => err.code === "timeout",
      );
      const elapsed = Date.now() - started;
      assert(elapsed < 2_000, `expected fast mid-body timeout, got ${elapsed}ms`);
      assert.equal(client.getStatus().badge, "AME_ERROR");
    } finally {
      server.closeAllConnections?.();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    }
  });

  it("Fix 7: sends includePiiMasking: false when piiMaskingMode or outboundPiiMaskingMode is 'off'", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-pii-off",
      mode: "safety_sidecar",
      piiMaskingMode: "off",
      outboundPiiMaskingMode: "off",
    });
    createAmeOpenClawPlugin().register(host.api);

    await host.hooks.get("before_tool_call")!({ toolName: "noop", params: { msg: "hi" } }, {});
    await host.hooks.get("message_sending")!({ content: "hi", channel: "dm" }, {});
    await host.hooks.get("reply_payload_sending")!({ payload: { text: "hi" }, channel: "dm" }, {});

    const egressCalls = server.requests.filter((r) => r.url === "/v1/safety/egress-check");
    assert.equal(egressCalls.length, 3);
    for (const call of egressCalls) {
      assert.equal(call.body?.includePiiMasking, false);
      assert.equal(call.body?.piiMaskingMode, "off");
    }
  });

  it("Fix 8: rolls back cleanly on definitive 404 delete rejection and unpauses queued writes", async () => {
    const server = await startMockAmeServer({
      onDeleteDelayMs: 60,
      onDeleteStatus: 404,
    });
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-failed-del",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const promptHook = host.hooks.get("before_prompt_build")!;
    const forgetTool = host.tools.get("ame_forget_selective")!;
    const agentEndHook = host.hooks.get("agent_end")!;
    const statusTool = host.tools.get("ame_status")!;

    await promptHook(
      { runId: "run-after-fail", userMessage: "hello" },
      { sessionId: "sess-fail" },
    );

    // Start slow definitive-404 delete
    const deletePromise = forgetTool.execute({ memoryId: "mem_missing" });
    // Queue agent_end write while delete is in flight
    agentEndHook(
      { runId: "run-after-fail", messages: [{ role: "user", content: "KEEP_ON_404_DELETE" }], success: true },
      { sessionId: "sess-fail" },
    );

    // Wait for delete to fail with 404
    await assert.rejects(() => deletePromise);
    // Allow unpaused agent_end write to finish
    await new Promise((r) => setTimeout(r, 80));

    const status = (await statusTool.execute({})) as {
      revocationEpoch: number;
      droppedStaleWrites: number;
      epochUncertain: boolean;
    };
    assert.equal(status.revocationEpoch, 0, "epoch must not advance on definitive 404");
    assert.equal(status.epochUncertain, false, "epoch must not be marked uncertain on definitive 404");
    assert.equal(status.droppedStaleWrites, 0, "valid write must not be dropped on definitive 404");
    assert.equal(
      server.requests.some(
        (r) =>
          r.method === "POST" &&
          r.url.endsWith("/memories") &&
          JSON.stringify(r.body ?? {}).includes("KEEP_ON_404_DELETE"),
      ),
      true,
      "queued write should resume and succeed after definitive 404 rolls back fence",
    );
  });
});

describe("OpenClaw epoch hardening regressions", () => {
  it("(a) repeated before_prompt_build across a deletion keeps original run-start epoch and drops agent_end write", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-repeat-bpb",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const promptHook = host.hooks.get("before_prompt_build")!;
    const forgetTool = host.tools.get("ame_forget_selective")!;
    const agentEndHook = host.hooks.get("agent_end")!;
    const statusTool = host.tools.get("ame_status")!;

    // 1. Run-ID keyed repeated before_prompt_build across D3 deletion
    await promptHook({ runId: "run-rep-1", userMessage: "initial prompt" }, { sessionId: "sess-rep" });
    await forgetTool.execute({ memoryId: "mem_1" });
    await promptHook({ runId: "run-rep-1", userMessage: "retry prompt after delete" }, { sessionId: "sess-rep" });
    agentEndHook(
      { runId: "run-rep-1", messages: [{ role: "user", content: "DROP_REPEATED_RUNID" }], success: true },
      { sessionId: "sess-rep" },
    );
    await new Promise((r) => setTimeout(r, 60));

    assert.equal(
      server.requests.some((r) => r.method === "POST" && JSON.stringify(r.body ?? {}).includes("DROP_REPEATED_RUNID")),
      false,
      "repeated before_prompt_build must not overwrite original run-start epoch",
    );

    // 2. Session-key fallback repeated before_prompt_build across D3 deletion
    await promptHook({ userMessage: "initial no-runid" }, { sessionId: "sess-rep-norun" });
    await forgetTool.execute({ memoryId: "mem_2" });
    await promptHook({ userMessage: "retry no-runid after delete" }, { sessionId: "sess-rep-norun" });
    agentEndHook(
      { messages: [{ role: "user", content: "DROP_REPEATED_SESSION" }], success: true },
      { sessionId: "sess-rep-norun" },
    );
    await new Promise((r) => setTimeout(r, 60));

    assert.equal(
      server.requests.some((r) => r.method === "POST" && JSON.stringify(r.body ?? {}).includes("DROP_REPEATED_SESSION")),
      false,
      "repeated before_prompt_build without runId must not overwrite session capture",
    );

    const status = (await statusTool.execute({})) as { droppedStaleWrites: number };
    assert(status.droppedStaleWrites >= 2);
  });

  it("(b) missing capture in agent_end drops persistence fail-closed", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);
    server.epochByMind.set("mind-missing-cap", 3);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-missing-cap",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const agentEndHook = host.hooks.get("agent_end")!;
    const statusTool = host.tools.get("ame_status")!;

    agentEndHook(
      {
        runId: "run-never-started",
        messages: [{ role: "user", content: "MUST_DROP_MISSING_CAPTURE" }],
        success: true,
      },
      { sessionId: "sess-never-started" },
    );
    await new Promise((r) => setTimeout(r, 60));

    assert.equal(
      server.requests.some((r) => r.method === "POST" && r.url.endsWith("/memories")),
      false,
      "agent_end without before_prompt_build capture must drop fail-closed",
    );
    const status = (await statusTool.execute({})) as { droppedStaleWrites: number };
    assert.equal(status.droppedStaleWrites, 1);
  });

  it("(c) restart against server already at epoch 5 persists turn 1 cleanly (getMind & searchMemories fallback)", async () => {
    // Subcase 1: bootstrap via GET /v1/minds/{mindId}
    const server1 = await startMockAmeServer();
    activeServers.push(server1);
    server1.epochByMind.set("mind-restart-5", 5);

    const host1 = createMockOpenClawApi({
      baseUrl: server1.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-restart-5",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host1.api);

    await host1.hooks.get("before_prompt_build")!(
      { runId: "run-restart-1", userMessage: "first turn after restart" },
      { sessionId: "sess-restart-1" },
    );
    host1.hooks.get("agent_end")!(
      {
        runId: "run-restart-1",
        messages: [{ role: "user", content: "PERSIST_TURN_1_EPOCH_5" }],
        success: true,
      },
      { sessionId: "sess-restart-1" },
    );
    await new Promise((r) => setTimeout(r, 60));

    const ingests1 = server1.requests.filter((r) => r.method === "POST" && r.url.endsWith("/memories"));
    assert.equal(ingests1.length, 1, "turn 1 must persist after restart against epoch 5 server");
    assert.equal(ingests1[0]!.body?.revocationEpoch, 5);
    assert.equal(ingests1[0]!.body?.content, "PERSIST_TURN_1_EPOCH_5");

    // Subcase 2: GET /v1/minds/{mindId} returns 404 -> falls back to searchMemories epoch 5
    const server2 = await startMockAmeServer({ disableGetMind: true });
    activeServers.push(server2);
    server2.epochByMind.set("mind-restart-search", 5);

    const host2 = createMockOpenClawApi({
      baseUrl: server2.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-restart-search",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host2.api);

    await host2.hooks.get("before_prompt_build")!(
      { runId: "run-restart-2", userMessage: "first turn recall fallback" },
      { sessionId: "sess-restart-2" },
    );
    host2.hooks.get("agent_end")!(
      {
        runId: "run-restart-2",
        messages: [{ role: "user", content: "PERSIST_TURN_1_FALLBACK_5" }],
        success: true,
      },
      { sessionId: "sess-restart-2" },
    );
    await new Promise((r) => setTimeout(r, 60));

    const ingests2 = server2.requests.filter((r) => r.method === "POST" && r.url.endsWith("/memories"));
    assert.equal(ingests2.length, 1, "turn 1 must persist via searchMemories bootstrap fallback");
    assert.equal(ingests2[0]!.body?.revocationEpoch, 5);
  });

  it("(d) ambiguous delete (5xx, timeout, invalid response) keeps fence up and drops stale queued writes", async () => {
    const cases: Array<{ label: string; serverOpts: MockServerOptions; timeoutMs?: number }> = [
      { label: "HTTP 500", serverOpts: { onDeleteDelayMs: 60, onDeleteStatus: 500 } },
      { label: "HTTP 503", serverOpts: { onDeleteDelayMs: 60, onDeleteStatus: 503 } },
      { label: "timeout", serverOpts: { onDeleteDelayMs: 250 }, timeoutMs: 100 },
      { label: "invalid JSON", serverOpts: { onDeleteDelayMs: 60, onDeleteStatus: 200, onDeleteRawBody: "{broken" } },
      { label: "HTTP 408", serverOpts: { onDeleteDelayMs: 60, onDeleteStatus: 408 } },
      { label: "HTTP 429", serverOpts: { onDeleteDelayMs: 60, onDeleteStatus: 429 } },
    ];

    for (const tc of cases) {
      const server = await startMockAmeServer(tc.serverOpts);
      activeServers.push(server);

      const host = createMockOpenClawApi({
        baseUrl: server.baseUrl,
        apiKey: TEST_API_KEY,
        mindId: `mind-ambig-${tc.label.replace(/[^a-z0-9]/gi, "")}`,
        mode: "exclusive_memory",
        timeoutMs: tc.timeoutMs,
      });
      createAmeOpenClawPlugin().register(host.api);

      const promptHook = host.hooks.get("before_prompt_build")!;
      const forgetTool = host.tools.get("ame_forget_selective")!;
      const agentEndHook = host.hooks.get("agent_end")!;
      const statusTool = host.tools.get("ame_status")!;
      const cap = host.getMemoryCapability()!;
      const { provider } = await cap.providerRuntime.open();

      await promptHook({ runId: "run-ambig", userMessage: "hello" }, { sessionId: "sess-ambig" });
      const deletePromise = forgetTool.execute({ memoryId: "mem_ambig" });
      agentEndHook(
        { runId: "run-ambig", messages: [{ role: "user", content: "DROP_AMBIGUOUS_DELETE" }], success: true },
        { sessionId: "sess-ambig" },
      );

      await assert.rejects(() => deletePromise, `expected ambiguous delete (${tc.label}) to reject`);
      await new Promise((r) => setTimeout(r, 80));

      const status = (await statusTool.execute({})) as {
        epochUncertain: boolean;
        droppedStaleWrites: number;
      };
      assert.equal(status.epochUncertain, true, `${tc.label}: fence must stay uncertain`);
      assert(status.droppedStaleWrites >= 1, `${tc.label}: stale queued write must be dropped`);
      assert.equal(
        server.requests.some((r) => r.method === "POST" && r.url.endsWith("/memories")),
        false,
        `${tc.label}: queued write must never reach server`,
      );

      // Direct provider.store must also drop while epoch remains uncertain.
      const storeWhileUncertain = await provider.store({ content: "DROP_WHILE_UNCERTAIN" });
      assert.equal(storeWhileUncertain, null, `${tc.label}: store while uncertain must drop`);
    }
  });

  it("(e) POST /v1/minds/{mindId}/memories sends captured revocationEpoch", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);
    server.epochByMind.set("mind-rev-payload", 2);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-rev-payload",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const promptHook = host.hooks.get("before_prompt_build")!;
    const agentEndHook = host.hooks.get("agent_end")!;
    const { provider } = await host.getMemoryCapability()!.providerRuntime.open();

    await promptHook({ runId: "run-rev-2", userMessage: "check epoch" }, { sessionId: "sess-rev-2" });
    agentEndHook(
      {
        runId: "run-rev-2",
        messages: [
          { role: "user", content: "user line" },
          { role: "assistant", content: "assistant line" },
        ],
        success: true,
      },
      { sessionId: "sess-rev-2" },
    );
    await new Promise((r) => setTimeout(r, 60));

    await provider.store({ content: "direct store line" });

    const ingests = server.requests.filter((r) => r.method === "POST" && r.url.endsWith("/memories"));
    assert.equal(ingests.length, 3);
    for (const req of ingests) {
      assert.equal(req.body?.revocationEpoch, 2, "every ingest must send revocationEpoch");
    }
  });

  it("(f) confirmed ame_forget_selective passes revokedMemoryIds and currentRevocationEpoch to subsequent egressCheck calls", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-revoked-egress",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const toolHook = host.hooks.get("before_tool_call")!;
    const nodePolicy = host.getNodePolicy()!;
    const msgHook = host.hooks.get("message_sending")!;
    const payloadHook = host.hooks.get("reply_payload_sending")!;
    const forgetTool = host.tools.get("ame_forget_selective")!;

    // Before any epoch is observed or revocation confirmed, omit both fields.
    await toolHook({ toolName: "http_get", params: { q: "pre-revoke" } }, {});
    const preEgress = server.requests.filter((r) => r.url === "/v1/safety/egress-check");
    assert.equal(preEgress.length, 1);
    assert.equal("revokedMemoryIds" in (preEgress[0]!.body ?? {}), false);
    assert.equal("currentRevocationEpoch" in (preEgress[0]!.body ?? {}), false);

    // Confirm selective revocation for mem_revoked_1.
    const forgetRes = (await forgetTool.execute({ memoryId: "mem_revoked_1" })) as {
      ok: boolean;
      revocationEpoch: number;
    };
    assert.equal(forgetRes.ok, true);
    assert.equal(forgetRes.revocationEpoch, 1);

    const egressCountBefore = server.requests.filter((r) => r.url === "/v1/safety/egress-check").length;

    await toolHook({ toolName: "http_get", params: { q: "post-revoke" } }, {});
    await nodePolicy({ command: "clock.now", params: { tz: "UTC" } });
    await msgHook({ content: "safe post-revoke message", channel: "telegram" }, {});
    await payloadHook({ payload: { text: "safe post-revoke reply" }, channel: "telegram" }, {});

    const postEgress = server.requests
      .filter((r) => r.url === "/v1/safety/egress-check")
      .slice(egressCountBefore);
    assert.equal(postEgress.length, 4);
    for (const req of postEgress) {
      assert.deepEqual(req.body?.revokedMemoryIds, ["mem_revoked_1"]);
      assert.equal(req.body?.currentRevocationEpoch, 1);
    }
  });

  it("(g) provider.get(memoryId) paginates past page 1 to find memories at offset=200 when total > 200", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const mindId = "mind-paginate";
    for (let i = 0; i < 205; i += 1) {
      const id = `mem_${String(i).padStart(3, "0")}`;
      server.memories.set(id, {
        memoryId: id,
        mindId,
        content: `Memory item ${i}`,
        summary: `Item ${i}`,
        revoked: false,
        revocationEpoch: 0,
      });
    }

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId,
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const { provider } = await host.getMemoryCapability()!.providerRuntime.open();
    const found = await provider.get("mem_203");
    assert(found);
    assert.equal(found.memoryId, "mem_203");
    assert.equal(found.content, "Memory item 203");

    const listCalls = server.requests.filter(
      (r) => r.method === "GET" && r.url.startsWith(`/v1/minds/${mindId}/memories`),
    );
    assert.equal(listCalls.length, 2);
    assert.equal(new URL(listCalls[0]!.url, "http://127.0.0.1").searchParams.get("limit"), "200");
    assert.equal(new URL(listCalls[0]!.url, "http://127.0.0.1").searchParams.get("offset"), "0");
    assert.equal(new URL(listCalls[1]!.url, "http://127.0.0.1").searchParams.get("limit"), "200");
    assert.equal(new URL(listCalls[1]!.url, "http://127.0.0.1").searchParams.get("offset"), "200");

    const missing = await provider.get("mem_missing");
    assert.equal(missing, null);
    const listCallsAfterMissing = server.requests.filter(
      (r) => r.method === "GET" && r.url.startsWith(`/v1/minds/${mindId}/memories`),
    );
    assert.equal(listCallsAfterMissing.length, 4);
  });
});

describe("OpenClaw Frontier Audit fixes (default port, cold-start store, per-request mindId, remote receipt verify)", () => {
  it("defaults baseUrl to http://127.0.0.1:8090 when baseUrl and AME_BASE_URL are unset", async () => {
    const prevEnvUrl = process.env.AME_BASE_URL;
    delete process.env.AME_BASE_URL;
    const seenUrls: string[] = [];
    const stubFetch: typeof fetch = async (input) => {
      seenUrls.push(String(input));
      return new Response(JSON.stringify({ ok: true, service: "ame-sealed-kernel", status: "ready" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };
    try {
      const host = createMockOpenClawApi({
        apiKey: TEST_API_KEY,
        mindId: "mind-default-port",
        mode: "exclusive_memory",
        fetchImpl: stubFetch,
      });
      createAmeOpenClawPlugin().register(host.api);
      const { provider } = await host.getMemoryCapability()!.providerRuntime.open();
      const health = await provider.health();
      assert.equal(health.ok, true);
      assert(seenUrls.some((u) => u === "http://127.0.0.1:8090/v1/health"), `expected 8090 health URL, got ${seenUrls.join(", ")}`);
      assert(seenUrls.some((u) => u === "http://127.0.0.1:8090/v1/readyz"), `expected 8090 readyz URL, got ${seenUrls.join(", ")}`);
    } finally {
      if (prevEnvUrl !== undefined) process.env.AME_BASE_URL = prevEnvUrl;
    }
  });

  it("bootstraps revocationEpoch on cold-start ame_memory_store and provider.store() to avoid 409 stale_revocation_epoch", async () => {
    // Case 1: bootstrap via GET /v1/minds/{mindId}
    const server1 = await startMockAmeServer({ enforceStaleEpochOnIngest: true });
    activeServers.push(server1);
    server1.epochByMind.set("mind-cold-tool", 7);
    server1.epochByMind.set("mind-cold-prov", 4);

    const host1 = createMockOpenClawApi({
      baseUrl: server1.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-cold-tool",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host1.api);

    const storeTool = host1.tools.get("ame_memory_store")!;
    const toolRes = (await storeTool.execute({ content: "Cold-start memory via tool" })) as {
      ok: boolean;
      memory: { memoryId: string; revocationEpoch: number };
    };
    assert.equal(toolRes.ok, true);
    assert.equal(toolRes.memory.revocationEpoch, 7);

    const { provider } = await host1.getMemoryCapability()!.providerRuntime.open({ mindId: "mind-cold-prov" });
    const provRes = await provider.store({ content: "Cold-start memory via provider" });
    assert(provRes?.memoryId);
    assert.equal(provRes.revocationEpoch, 4);

    // Case 2: GET /v1/minds/{mindId} 404 -> falls back to searchMemories bootstrap
    const server2 = await startMockAmeServer({ disableGetMind: true, enforceStaleEpochOnIngest: true });
    activeServers.push(server2);
    server2.epochByMind.set("mind-cold-search", 6);

    const host2 = createMockOpenClawApi({
      baseUrl: server2.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-cold-search",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host2.api);

    const fallbackRes = (await host2.tools.get("ame_memory_store")!.execute({
      content: "Cold-start memory via search fallback",
    })) as { ok: boolean; memory: { revocationEpoch: number } };
    assert.equal(fallbackRes.ok, true);
    assert.equal(fallbackRes.memory.revocationEpoch, 6);
  });

  it("honors per-request ctx.mindId in registerMemoryCapability.providerRuntime.open(ctx) and provider methods", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-default-cfg",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const cap = host.getMemoryCapability()!;
    const { provider } = await cap.providerRuntime.open({ mindId: "mind-tenant-a" });
    const storedA = await provider.store({ content: "Tenant A secret preference" });
    assert.equal(storedA?.mindId, "mind-tenant-a");

    const searchedA = await provider.search("Tenant A");
    assert.equal(searchedA.mindId, "mind-tenant-a");
    assert.equal(searchedA.results.length, 1);

    const fetchedA = await provider.get(storedA!.memoryId);
    assert.equal(fetchedA?.mindId, "mind-tenant-a");

    // Per-call override via ctx/opts also routes to tenant B without touching default cfg.mindId
    const storedB = await provider.store({ content: "Tenant B note" }, { mindId: "mind-tenant-b" });
    assert.equal(storedB?.mindId, "mind-tenant-b");
    const searchedB = await provider.search("Tenant B", { mindId: "mind-tenant-b" });
    assert.equal(searchedB.mindId, "mind-tenant-b");
    assert.equal(searchedB.results.length, 1);

    // Ensure default cfg.mindId was never written to
    assert.equal(
      server.requests.some((r) => r.url.includes("/v1/minds/mind-default-cfg/")),
      false,
    );
  });

  it("falls back to client.verifyReceiptRemote() in ame_verify_receipt for non-Ed25519 algorithms", async () => {
    const server = await startMockAmeServer();
    activeServers.push(server);

    const host = createMockOpenClawApi({
      baseUrl: server.baseUrl,
      apiKey: TEST_API_KEY,
      mindId: "mind-remote-verify",
      mode: "exclusive_memory",
    });
    createAmeOpenClawPlugin().register(host.api);

    const verifyTool = host.tools.get("ame_verify_receipt")!;

    for (const algorithm of ["hmac-sha256", "ecdsa-p256"]) {
      const envelope: SignedErasureReceiptEnvelope = {
        receiptVersion: ERASURE_RECEIPT_VERSION,
        keyId: `key_${algorithm}`,
        algorithm,
        signedAtIso: "2026-12-25T00:00:00.000Z",
        payloadSha256: "a".repeat(64),
        signature: "mock-remote-signature",
        payload: { kind: "memory", mindId: "mind-remote-verify", residualCount: 0 },
      };
      const result = (await verifyTool.execute({
        envelope,
        expectedKeyId: `key_${algorithm}`,
      })) as { valid: boolean; algorithm: string; keyId: string };
      assert.equal(result.valid, true);
      assert.equal(result.algorithm, algorithm);
      assert.equal(result.keyId, `key_${algorithm}`);
    }

    const remoteCalls = server.requests.filter((r) => r.url === "/v1/safety/receipts/verify");
    assert.equal(remoteCalls.length, 2);

    // Must still refuse private key PEM even for non-Ed25519 remote verification
    const privRejected = (await verifyTool.execute({
      envelope: {
        receiptVersion: ERASURE_RECEIPT_VERSION,
        keyId: "key_ecdsa",
        algorithm: "ecdsa-p256",
        signedAtIso: "2026-12-25T00:00:00.000Z",
        payloadSha256: "b".repeat(64),
        signature: "sig",
        payload: {},
      },
      publicKeyPem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
    })) as { valid: boolean; reason?: string };
    assert.equal(privRejected.valid, false);
    assert.equal(privRejected.reason, "public_key_pem_required");
    assert.equal(server.requests.filter((r) => r.url === "/v1/safety/receipts/verify").length, 2);
  });
});
