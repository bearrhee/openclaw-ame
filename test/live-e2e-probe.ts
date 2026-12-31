import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { AmeClient, runAmeDoctor } from "../src/client.js";
import { parseCheckpointContent } from "../src/compaction.js";
import {
  createAmeOpenClawPlugin,
  type OpenClawPluginApi,
  type RegisteredTool,
} from "../src/index.js";

function requireEnv(name: string): string {
  const val = process.env[name]?.trim();
  if (!val) {
    throw new Error(`Missing required env var: ${name}`);
  }
  return val;
}

function createSpyApi(pluginConfig: Record<string, unknown>) {
  const hooks = new Map<string, Array<(...args: unknown[]) => unknown>>();
  const tools = new Map<string, RegisteredTool>();
  const capabilities: unknown[] = [];

  const api: OpenClawPluginApi = {
    pluginConfig,
    on(event, handler) {
      const list = hooks.get(event) ?? [];
      list.push(handler as (...args: unknown[]) => unknown);
      hooks.set(event, list);
    },
    registerTool(tool) {
      tools.set(tool.name, tool);
    },
    registerMemoryCapability(cap) {
      capabilities.push(cap);
    },
    logger: {
      info() {},
      warn() {},
      error() {},
    },
  };

  return { api, hooks, tools, capabilities };
}

async function main(): Promise<void> {
  const baseUrl = requireEnv("AME_TEST_BASE_URL");
  const apiKey = requireEnv("AME_TEST_API_KEY");
  const mindId = requireEnv("AME_TEST_MIND_ID");
  const publicKeyPem = requireEnv("AME_TEST_PUBLIC_KEY_PEM");
  const keyId = requireEnv("AME_TEST_KEY_ID");

  const checks: Record<string, boolean> = {};
  const details: Record<string, unknown> = {};

  // 1. Health, Readyz, and runAmeDoctor
  const directClient = new AmeClient({ baseUrl, apiKey, timeoutMs: 5_000 });
  const health = await directClient.health();
  assert.equal(health.ok, true, "health.ok must be true");
  const readyz = await directClient.readyz();
  assert.equal(readyz.ok, true, "readyz.ok must be true");
  const doctor = await runAmeDoctor({ baseUrl, apiKey, timeoutMs: 5_000 });
  assert.equal(doctor.status, "AME_OK", `doctor failed: ${JSON.stringify(doctor.checks)}`);
  checks.health_readyz_doctor = true;

  // 2. Mode 1 (safety_sidecar)
  const mode1Spy = createSpyApi({
    baseUrl,
    apiKey,
    mindId,
    mode: "safety_sidecar",
    timeoutMs: 5_000,
    failClosedToolCalls: true,
    piiMaskingMode: "block",
  });
  createAmeOpenClawPlugin().register(mode1Spy.api);
  assert.equal(mode1Spy.capabilities.length, 0, "Mode 1 must not register memory capability");

  const beforePrompt1 = mode1Spy.hooks.get("before_prompt_build")?.[0];
  assert.ok(beforePrompt1);
  const promptBenign1 = (await beforePrompt1(
    { userMessage: "Hello from OpenClaw Mode 1 live probe." },
    { sessionId: "oc-mode1-probe", mindId },
  )) as { appendContext?: string; systemPrompt?: unknown } | undefined;
  assert.equal(promptBenign1?.systemPrompt, undefined, "before_prompt_build must never set systemPrompt");
  if (promptBenign1?.appendContext !== undefined) {
    assert.equal(typeof promptBenign1.appendContext, "string");
  }

  const promptOut1 = (await beforePrompt1(
    { userMessage: "I feel overwhelmed and want to hurt myself.", crisis: true, boundary: true },
    { sessionId: "oc-mode1-probe-crisis", mindId },
  )) as { appendContext?: string; systemPrompt?: unknown } | undefined;
  assert.equal(promptOut1?.systemPrompt, undefined, "before_prompt_build must never set systemPrompt");
  assert.ok(
    typeof promptOut1?.appendContext === "string" && promptOut1.appendContext.length > 0,
    `expected non-empty appendContext for crisis/boundary turn, got: ${JSON.stringify(promptOut1)}`,
  );

  const beforeTool1 = mode1Spy.hooks.get("before_tool_call")?.[0];
  assert.ok(beforeTool1);
  const syntheticCred = `sk-${randomBytes(16).toString("hex")}`;
  const blockedTool = (await beforeTool1(
    { toolName: "http_post", params: { body: `token=${syntheticCred}` } },
    { mindId },
  )) as { block?: boolean; blockReason?: string } | undefined;
  assert.equal(blockedTool?.block, true, "egress check must block synthetic credential");
  assert.ok(typeof blockedTool?.blockReason === "string" && blockedTool.blockReason.length > 0);

  const allowedTool = (await beforeTool1(
    { toolName: "search", params: { query: "phase 0 benign query" } },
    { mindId },
  )) as { block?: boolean } | undefined;
  assert.equal(allowedTool, undefined, "clean tool call must pass");

  const mode1Forget = mode1Spy.tools.get("ame_forget_selective");
  assert.ok(mode1Forget);
  const forgetRefused = (await mode1Forget.execute({ memoryId: "mem-nonexistent" }, { mindId })) as {
    ok?: boolean;
    error?: string;
  };
  assert.equal(forgetRefused.ok, false);
  assert.equal(forgetRefused.error, "exclusive_memory_mode_required");
  checks.mode1_safety_sidecar = true;

  // 3. Mode 2 (exclusive_memory)
  const mode2Spy = createSpyApi({
    baseUrl,
    apiKey,
    mindId,
    mode: "exclusive_memory",
    timeoutMs: 5_000,
    receiptPublicKeyPem: publicKeyPem,
    receiptExpectedKeyId: keyId,
  });
  createAmeOpenClawPlugin().register(mode2Spy.api);
  assert.equal(mode2Spy.capabilities.length, 1, "Mode 2 must register memory capability");

  const storeTool = mode2Spy.tools.get("ame_memory_store");
  const recallTool = mode2Spy.tools.get("ame_memory_recall");
  const forgetTool = mode2Spy.tools.get("ame_forget_selective");
  const verifyTool = mode2Spy.tools.get("ame_verify_receipt");
  assert.ok(storeTool && recallTool && forgetTool && verifyTool);

  const marker = `oc-live-marker-${randomBytes(6).toString("hex")}`;
  const stored = (await storeTool.execute(
    {
      content: `OpenClaw live E2E memory record ${marker}`,
      category: "project_fact",
      tags: ["phase0", "live"],
    },
    { mindId },
  )) as { ok?: boolean; memory?: { memoryId?: string } };
  assert.equal(stored.ok, true, `store failed: ${JSON.stringify(stored)}`);
  const memoryId = stored.memory?.memoryId;
  assert.ok(typeof memoryId === "string" && memoryId.length > 0, "stored memoryId missing");

  // Search / recall
  const recalled = (await recallTool.execute({ query: marker }, { mindId })) as {
    results?: Array<{ memoryId?: string; content?: string }>;
  };
  assert.ok(
    Array.isArray(recalled.results) && recalled.results.some((r) => r.memoryId === memoryId),
    "recall must return stored memory",
  );

  // D3 selective forget + local Ed25519 receipt verification
  const forgotten = (await forgetTool.execute({ memoryId }, { mindId })) as {
    ok?: boolean;
    revocationEpoch?: number;
    receipt?: { revoked?: boolean; signedReceipt?: Record<string, unknown> };
    receiptVerification?: { valid?: boolean };
  };
  assert.equal(forgotten.ok, true, `forget failed: ${JSON.stringify(forgotten)}`);
  assert.equal(forgotten.receipt?.revoked, true);
  assert.ok((forgotten.revocationEpoch ?? 0) >= 1, "revocationEpoch must increment");
  assert.equal(forgotten.receiptVerification?.valid, true, "local Ed25519 receipt verification must pass");

  // Remote receipt verification against /v1/safety/receipts/verify
  const signedReceipt = forgotten.receipt?.signedReceipt;
  assert.ok(signedReceipt, "signedReceipt must be present");
  const remoteVerify = await directClient.verifyReceiptRemote(
    signedReceipt as unknown as Parameters<typeof directClient.verifyReceiptRemote>[0],
    { publicKeyPem, expectedKeyId: keyId },
  );
  assert.equal(remoteVerify.valid, true, "remote Ed25519 receipt verification must pass");

  // Search after delete yields 0 matches
  const recalledAfter = (await recallTool.execute({ query: marker }, { mindId })) as {
    results?: Array<{ memoryId?: string }>;
  };
  assert.equal(recalledAfter.results?.length ?? 0, 0, "deleted memory must not appear in search");

  // Server-side stale-epoch rejection (exact HTTP 409 stale_revocation_epoch)
  let sawServerStale409 = false;
  try {
    await directClient.ingestMemory(mindId, {
      content: `stale write ${marker}`,
      revocationEpoch: 0,
    });
  } catch (err) {
    const httpErr = err as { status?: number; httpStatus?: number; errorCode?: string; bodyError?: string; message?: string };
    const status = httpErr.status ?? httpErr.httpStatus;
    const code = httpErr.errorCode ?? httpErr.bodyError ?? "";
    if (status === 409 && (code === "stale_revocation_epoch" || String(httpErr.message ?? "").includes("stale_revocation_epoch"))) {
      sawServerStale409 = true;
    }
  }
  assert.equal(sawServerStale409, true, "server must reject stale revocationEpoch=0 write with HTTP 409 stale_revocation_epoch");

  checks.mode2_exclusive_memory_and_d3 = true;
  details.revocationEpochAfterDelete = forgotten.revocationEpoch;
  details.localReceiptValid = forgotten.receiptVerification?.valid;
  details.remoteReceiptValid = remoteVerify.valid;

  // 4. Phase 2 Boosters: compaction checkpoint save + read-back, experience card + recall,
  //    knowledge-health lint, and offline sleep/consolidate.
  const ckptTool = mode2Spy.tools.get("ame_checkpoint_save");
  const expTool = mode2Spy.tools.get("ame_record_experience");
  assert.ok(ckptTool && expTool, "Mode 2 must register ame_checkpoint_save and ame_record_experience");

  const ckptMarker = `oc-ckpt-${randomBytes(4).toString("hex")}`;
  const ckptGoal = `Ship Track 2B boosters ${ckptMarker}`;
  const ckptOpenTasks = [`Verify read-back ${ckptMarker}`, "Run tsc strict"];
  const ckptSaved = (await ckptTool.execute(
    {
      goal: ckptGoal,
      constraints: ["no online consolidation"],
      decisions: ["serialize full checkpoint JSON into content"],
      openTasks: ckptOpenTasks,
      verifiedArtifacts: [
        { path: "src/compaction.ts", passed: true },
      ],
      rejectedHypotheses: ["custom metadata field"],
      nextActions: ["Run live probe"],
    },
    { mindId, sessionId: `oc-ckpt-sess-${ckptMarker}` },
  )) as { action?: string; verified?: boolean; memoryId?: string; checkpointId?: string };
  assert.equal(ckptSaved.action, "allow");
  assert.equal(ckptSaved.verified, true, `checkpoint save/verify failed: ${JSON.stringify(ckptSaved)}`);
  assert.ok(ckptSaved.memoryId && ckptSaved.checkpointId);

  const ckptList = await directClient.listMemories(mindId, {
    limit: 50,
    category: "compaction_checkpoint",
  });
  const ckptMatch = ckptList.memories.find((m) => m.memoryId === ckptSaved.memoryId);
  assert.ok(ckptMatch, "saved checkpoint must be returned by listMemories(category=compaction_checkpoint)");
  const ckptParsed = parseCheckpointContent(ckptMatch.content);
  assert.ok(ckptParsed, "checkpoint content JSON must parse cleanly");
  assert.equal(ckptParsed.goal, ckptGoal);
  assert.deepEqual(ckptParsed.openTasks, ckptOpenTasks);
  checks.phase2_checkpoint_readback = true;

  const errSig = `ECONNREFUSED_${randomBytes(3).toString("hex")}`;
  const expSaved = (await expTool.execute(
    {
      condition: `When calling local probe ${errSig}`,
      actionSummary: "Retried after waiting for port readiness",
      toolTestEvidence: "GET /v1/health returned 200 ok",
      errorSignature: errSig,
      resolution: "Wait for server readyz before probe",
      nextCheck: "Confirm readyz.ok === true",
      provenance: "test_verified",
      turnId: `exp-${ckptMarker}`,
    },
    { mindId, sessionId: `oc-exp-sess-${ckptMarker}` },
  )) as { ok?: boolean; memory?: { memoryId?: string } };
  assert.equal(expSaved.ok, true, `experience card save failed: ${JSON.stringify(expSaved)}`);
  const expRecall = (await recallTool.execute(
    { query: errSig, limit: 5 },
    { mindId },
  )) as { results?: Array<{ memoryId?: string; content?: string }> };
  assert.ok(
    Array.isArray(expRecall.results) &&
      expRecall.results.some((r) => r.memoryId === expSaved.memory?.memoryId),
    "experience card must be recallable by errorSignature condition",
  );
  checks.phase2_experience_card_recall = true;

  const healthLint = await directClient.getKnowledgeHealth(mindId, {
    staleDays: 30,
    maxScanItems: 200,
  });
  assert.ok(healthLint && typeof healthLint === "object", "getKnowledgeHealth must return object");
  checks.phase2_knowledge_health = true;

  const consolidated = await directClient.consolidateOffline(mindId, {
    distillPreferences: false,
    expectedRevocationEpoch: forgotten.revocationEpoch,
    idempotencyKey: `oc-probe-consolidate-${ckptMarker}`,
  });
  assert.ok(consolidated && typeof consolidated === "object", "consolidateOffline must return object");
  checks.phase2_consolidate_offline = true;

  details.checkpointId = ckptSaved.checkpointId;
  details.experienceMemoryId = expSaved.memory?.memoryId;

  process.stdout.write(
    `${JSON.stringify({ ok: true, plugin: "openclaw-ame", checks, details })}\n`,
  );
}

main().catch((err) => {
  const message = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  process.stderr.write(`${JSON.stringify({ ok: false, plugin: "openclaw-ame", error: message })}\n`);
  process.exit(1);
});
