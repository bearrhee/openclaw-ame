import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AmeClient,
  AmeClientError,
  ERASURE_RECEIPT_VERSION,
  resolveApiKeySecretRef,
  validatePublicKeyPemConfig,
} from "../src/client.js";
import defaultPlugin, {
  MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE,
  buildOpenClawSetupPlan,
  createAmeMemoryPlugin,
  createAmeOpenClawPlugin,
  type BeforePromptBuildResult,
  type BeforeToolCallResult,
  type MemoryCapabilityRegistration,
  type MessageSendingResult,
  type OpenClawHookOptions,
  type OpenClawPluginApi,
  type RegisteredTool,
} from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = resolve(__dirname, "..");
const SIBLING_MEMORY_ROOT = resolve(__dirname, "..", "packages", "openclaw-ame-memory");

function readJson(relPath: string): Record<string, unknown> {
  return JSON.parse(readFileSync(resolve(PLUGIN_ROOT, relPath), "utf8")) as Record<string, unknown>;
}

function createHarness(pluginConfig: Record<string, unknown>) {
  const hooks = new Map<string, (...args: any[]) => any>();
  const tools = new Map<string, RegisteredTool>();
  const warnings: string[] = [];
  let memoryCapability: MemoryCapabilityRegistration | null = null;

  const api: OpenClawPluginApi = {
    pluginConfig,
    logger: {
      warn(msg: string) {
        warnings.push(msg);
      },
    },
    on(event: string, handler: (...args: any[]) => any) {
      hooks.set(event, handler);
    },
    registerTool(tool: RegisteredTool) {
      tools.set(tool.name, tool);
    },
    registerMemoryCapability(cap: MemoryCapabilityRegistration) {
      memoryCapability = cap;
    },
  };

  return {
    api,
    hooks,
    tools,
    warnings,
    getMemoryCapability: () => memoryCapability,
  };
}

describe("OpenClaw Phase 1 — Plugin IDs, Manifests, package.json & SKILL.md", () => {
  it("keeps createAmeOpenClawPlugin (id: ame, Mode 1 default) and exports createAmeMemoryPlugin (id: ame-memory, Mode 2 default)", () => {
    const mode1 = createAmeOpenClawPlugin();
    assert.equal(mode1.id, "ame");
    assert.equal(defaultPlugin.id, "ame");

    const mode1Host = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-m1-check",
    });
    mode1.register(mode1Host.api);
    assert.equal(mode1Host.getMemoryCapability(), null);

    const mode2 = createAmeMemoryPlugin();
    assert.equal(mode2.id, "ame-memory");

    const mode2Host = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-m2-check",
    });
    mode2.register(mode2Host.api);
    assert.ok(mode2Host.getMemoryCapability(), "ame-memory must register exclusive memory capability by default");
  });

  it("validates two-root packaging (openclaw-ame single extension + sibling openclaw-ame-memory manifest)", () => {
    const ameMemory = JSON.parse(
      readFileSync(resolve(SIBLING_MEMORY_ROOT, "openclaw.plugin.json"), "utf8"),
    ) as Record<string, unknown>;
    assert.equal(ameMemory.id, "ame-memory");
    assert.equal(ameMemory.kind, "memory");
    assert.deepEqual(ameMemory.categories, ["memory"]);
    assert.equal("main" in ameMemory, false);
    assert.equal("entry" in ameMemory, false);
    assert.equal("hooks" in ameMemory, false);
    assert.equal("slots" in ameMemory, false);
    assert.deepEqual(ameMemory.commandAliases, ["ame-memory", "ame-status", "ame-doctor"]);
    assert.equal("controlUi" in ameMemory, false);
    const memUiHints = ameMemory.uiHints as Record<string, Record<string, unknown>>;
    assert.equal(memUiHints.apiKey?.sensitive, true);
    assert.equal(memUiHints.apiKey?.secretRef, true);
    assert.equal(memUiHints.receiptPublicKeyPem?.sensitive, false);
    assert.equal(memUiHints.receiptPublicKeyPem?.secretRef, false);
    const memSchema = ameMemory.configSchema as { properties?: Record<string, { default?: unknown }> };
    assert.equal(memSchema.properties?.mode?.default, "exclusive_memory");
    assert.equal(memSchema.properties?.fastRecallTimeoutMs?.default, 1200);
    assert.equal(memSchema.properties?.deepRecallTimeoutMs?.default, 3500);
    assert.equal(memSchema.properties?.safetyTimeoutMs?.default, 3000);
    assert.equal(memSchema.properties?.memoryBackend?.default, false);

    for (const file of ["openclaw.plugin.json", "openclaw.memory.plugin.json"]) {
      const m = readJson(file);
      assert.deepEqual(m.commandAliases, ["ame", "ame-status", "ame-doctor"]);
      assert.equal("controlUi" in m, false);
      const hints = m.uiHints as Record<string, Record<string, unknown>>;
      assert.equal(hints.apiKey?.sensitive, true);
      assert.equal(hints.apiKey?.secretRef, true);
      assert.equal(hints.receiptPublicKeyPem?.sensitive, false);
      assert.equal(hints.receiptPublicKeyPem?.secretRef, false);
      const schema = m.configSchema as { properties?: Record<string, unknown> };
      assert.ok(schema.properties?.fastRecallTimeoutMs);
      assert.ok(schema.properties?.deepRecallTimeoutMs);
      assert.ok(schema.properties?.safetyTimeoutMs);
      assert.ok(schema.properties?.memoryBackend);
    }

    const pkg = readJson("package.json");
    assert.equal(pkg.version, "0.2.1");
    assert.equal(pkg.license, "MIT");
    assert.deepEqual(pkg.dependencies ?? {}, {});
    const oc = pkg.openclaw as { extensions?: string[]; build?: { openclawVersion?: string } };
    assert.equal(oc.build?.openclawVersion, ">=2026.12.0");
    assert.deepEqual(oc.extensions, ["./dist/index.js"]);
    const exportsMap = pkg.exports as Record<string, { default?: string; types?: string }>;
    assert.equal(exportsMap["./memory"], undefined);
    const files = pkg.files as string[];
    assert.equal(files.includes("openclaw.ame-memory.plugin.json"), false);
    assert.ok(files.includes("SKILL.md"));
    const scripts = pkg.scripts as { test?: string };
    assert.ok(scripts.test?.includes("test/phase1-core.test.ts"));

    // All 3 manifests allow official OpenClaw SecretRef { source: "env", id, provider? }
    for (const m of [readJson("openclaw.plugin.json"), readJson("openclaw.memory.plugin.json"), ameMemory]) {
      const schema = m.configSchema as {
        properties?: {
          apiKey?: { oneOf?: Array<{ required?: string[]; properties?: Record<string, unknown> }> };
        };
      };
      const hasOfficialEnvRef = (schema.properties?.apiKey?.oneOf ?? []).some(
        (branch) =>
          Array.isArray(branch.required) &&
          branch.required.includes("source") &&
          branch.required.includes("id") &&
          Boolean(branch.properties?.provider),
      );
      assert.ok(hasOfficialEnvRef, "manifest must allow official OpenClaw { source: 'env', id, provider? } SecretRef");
    }
  });

  it("validates SKILL.md policy honesty disclosures", () => {
    const skill = readFileSync(resolve(PLUGIN_ROOT, "SKILL.md"), "utf8");
    assert.match(skill, /Hosted Free is NOT local-first/i);
    assert.match(skill, /(?:sent|transmitted) to AME servers/i);
    assert.match(skill, /ClawScan[\s\S]{0,60}not[\s\S]{0,20}security guarantee/i);
    assert.match(skill, /lossless-claw/);
    assert.match(skill, /previousMemorySlot/);
    assert.match(skill, /packages\/openclaw-ame-memory\/openclaw\.plugin\.json/);
    const forbiddenDocPattern = new RegExp(
      ["free" + "Energy", "H" + "_hat", "V" + "_hat", "A" + "_hat", "patent" + "-pending"].join("|"),
      "i",
    );
    assert.doesNotMatch(skill, forbiddenDocPattern);
  });
});

describe("OpenClaw Phase 1 — Setup Plan & Flush Plan", () => {
  it("buildOpenClawSetupPlan records previousMemorySlot backup, rolls back properly, and refuses dual exclusive activation", () => {
    const okPlan = buildOpenClawSetupPlan({
      currentMemorySlot: "memory-core",
      activateMemoryPlugin: true,
      activePlugins: [{ id: "ame", mode: "safety_sidecar" }],
    });
    assert.equal(okPlan.ok, true);
    assert.equal(okPlan.pluginId, "ame-memory");
    assert.equal(okPlan.manifestFile, "packages/openclaw-ame-memory/openclaw.plugin.json");
    assert.equal(okPlan.packageExport, "@ame/openclaw-ame-memory");
    assert.equal(okPlan.entrypoint, "./dist/index.js");
    assert.equal(okPlan.previousMemorySlot, "memory-core");
    assert.equal(okPlan.targetMemorySlot, "ame-memory");
    assert.equal(okPlan.claimsContextEngineSlot, false);
    assert.equal(okPlan.recommendedContextEnginePairing, "lossless-claw");

    // Idempotent re-run while ame-memory is already active preserves prior backup (never overwrites with "ame-memory")
    const rerunPlan = buildOpenClawSetupPlan({
      currentMemorySlot: "ame-memory",
      previousMemorySlotBackup: "memory-core",
      activateMemoryPlugin: true,
      activePlugins: [{ id: "ame", mode: "safety_sidecar" }],
    });
    assert.equal(rerunPlan.ok, true);
    assert.equal(rerunPlan.previousMemorySlot, "memory-core");
    assert.equal(rerunPlan.targetMemorySlot, "ame-memory");

    // Rollback (activateMemoryPlugin: false) restores backup slot instead of returning "ame-memory"
    const rollbackPlan = buildOpenClawSetupPlan({
      currentMemorySlot: "ame-memory",
      previousMemorySlotBackup: "memory-core",
      activateMemoryPlugin: false,
    });
    assert.equal(rollbackPlan.ok, true);
    assert.equal(rollbackPlan.targetMemorySlot, "memory-core");

    const rollbackNoBackup = buildOpenClawSetupPlan({
      currentMemorySlot: "ame-memory",
      activateMemoryPlugin: false,
    });
    assert.equal(rollbackNoBackup.ok, true);
    assert.equal(rollbackNoBackup.targetMemorySlot, null);

    // Omitted activePlugins when currentMemorySlot === "ame" MUST still conflict
    const omittedPluginsConflict = buildOpenClawSetupPlan({
      currentMemorySlot: "ame",
      activateMemoryPlugin: true,
    });
    assert.equal(omittedPluginsConflict.ok, false);
    assert.equal(omittedPluginsConflict.error, "dual_exclusive_memory_conflict");

    // Omitted mode on active plugin `ame` when currentMemorySlot === "ame" is treated as conflict
    const omittedModeConflict = buildOpenClawSetupPlan({
      currentMemorySlot: "ame",
      activateMemoryPlugin: true,
      activePlugins: [{ id: "ame" }],
    });
    assert.equal(omittedModeConflict.ok, false);
    assert.equal(omittedModeConflict.error, "dual_exclusive_memory_conflict");

    const refusedPlan = buildOpenClawSetupPlan({
      currentMemorySlot: "ame",
      activateMemoryPlugin: true,
      activePlugins: [{ id: "ame", mode: "exclusive_memory" }],
    });
    assert.equal(refusedPlan.ok, false);
    assert.equal(refusedPlan.error, "dual_exclusive_memory_conflict");
    assert.equal(refusedPlan.previousMemorySlot, "ame");
    assert.equal(refusedPlan.targetMemorySlot, "ame");

    const inactivePlan = buildOpenClawSetupPlan({
      currentMemorySlot: null,
      activateMemoryPlugin: false,
      activePlugins: [{ id: "ame", mode: "exclusive_memory" }],
    });
    assert.equal(inactivePlan.ok, true);
    assert.equal(inactivePlan.previousMemorySlot, null);
    assert.equal(inactivePlan.targetMemorySlot, null);
  });

  it("providerFlushPlanResolver returns null under memoryBackend=true or unobserved epoch, and full plan when observed", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/v1/minds/mind-ctx-42")) {
        return new Response(JSON.stringify({ mindId: "mind-ctx-42", revocationEpoch: 3 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.includes("/v1/minds/") && !url.includes("/memories")) {
        return new Response(JSON.stringify({ mindId: "encoded", revocationEpoch: 1 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const host = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-flush",
      fetchImpl: mockFetch,
    });
    createAmeMemoryPlugin().register(host.api);

    const cap = host.getMemoryCapability()!;
    assert.equal(typeof cap.providerFlushPlanResolver, "function");

    // Unobserved epoch -> null
    assert.equal(cap.providerFlushPlanResolver!({ mindId: "mind-ctx-42" }), null);

    // Observe epoch via before_prompt_build -> returns full flush plan with prompt, systemPrompt, tools
    await host.hooks.get("before_prompt_build")!(
      { runId: "r-obs", userMessage: "" },
      { mindId: "mind-ctx-42", sessionId: "s-obs" },
    );
    const plan = cap.providerFlushPlanResolver!({ mindId: "mind-ctx-42" });
    assert.deepEqual(plan, {
      prompt: "Flush durable memories for mind mind-ctx-42 as a single-writer batch.",
      systemPrompt: "Serialize verified user and assistant memory items as JSON for single-writer batch flush.",
      tools: ["ame_checkpoint_save", "ame_memory_store"],
      providerId: "ame-memory",
      mindId: "mind-ctx-42",
      revocationEpoch: 3,
      flushStrategy: "single_writer_batch",
      targetEndpoint: "/v1/minds/mind-ctx-42/memories/batch",
      checkpointEncoding: "content_serialized_json",
      maxDrainMs: 2000,
      claimsContextEngineSlot: false,
      recommendedContextEnginePairing: "lossless-claw",
    });

    // URL-encodes mindId once observed
    await host.hooks.get("before_prompt_build")!(
      { runId: "r-enc", userMessage: "" },
      { mindId: "a/../b?x", sessionId: "s-enc" },
    );
    const encodedPlan = cap.providerFlushPlanResolver!({ mindId: "a/../b?x" });
    assert.equal(encodedPlan?.targetEndpoint, "/v1/minds/a%2F..%2Fb%3Fx/memories/batch");

    // Flush ctx memoryBackend: true -> null
    assert.equal(cap.providerFlushPlanResolver!({ mindId: "mind-ctx-42", memoryBackend: true }), null);

    // Config memoryBackend: true -> null
    const coexistHost = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-ctx-42",
      memoryBackend: true,
      fetchImpl: mockFetch,
    });
    createAmeMemoryPlugin().register(coexistHost.api);
    assert.equal(coexistHost.getMemoryCapability()!.providerFlushPlanResolver!({ mindId: "mind-ctx-42" }), null);

    // open({ memoryBackend: true }) -> null and capabilities.store/selectiveErasure === false
    const openedCoexist = await cap.providerRuntime.open({ mindId: "mind-ctx-42", memoryBackend: true });
    assert.equal(openedCoexist.provider.capabilities.store, false);
    assert.equal(openedCoexist.provider.capabilities.selectiveErasure, false);
    assert.equal(cap.providerFlushPlanResolver!({ mindId: "mind-ctx-42" }), null);
  });
});

describe("OpenClaw Phase 1 — Coexisting memoryBackend Refusal", () => {
  it("refuses ame_forget_selective, ame_memory_store, provider.store(), and agent_end with zero mutations when memoryBackend=true", async () => {
    const calls: Array<{ method: string; url: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url });
      if (url.endsWith("/v1/safety/turn-directives")) {
        return new Response(
          JSON.stringify({
            directives: [],
            sublimation: null,
            deferImmediately: false,
            deescalationActive: false,
            checkReply: false,
            checkReasons: [],
            stateToken: "ams1.syn.mb",
            stateStatus: "new",
            revocationEpoch: 0,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/minds/mind-coexist")) {
        return new Response(JSON.stringify({ mindId: "mind-coexist", revocationEpoch: 0 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/memories/search")) {
        return new Response(
          JSON.stringify({ mindId: "mind-coexist", query: "hi", revocationEpoch: 0, totalMatches: 0, results: [] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ error: "unexpected" }), { status: 500 });
    };

    // Case 1: config memoryBackend=true
    const cfgHost = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-coexist",
      memoryBackend: true,
      fetchImpl: mockFetch,
    });
    createAmeMemoryPlugin().register(cfgHost.api);

    const forgetRes = (await cfgHost.tools.get("ame_forget_selective")!.execute({ memoryId: "mem_1" })) as Record<string, unknown>;
    assert.equal(forgetRes.ok, false);
    assert.equal(forgetRes.error, "refused_in_coexisting_memory_backend_mode");
    assert.equal(forgetRes.message, MEMORY_BACKEND_COEXISTENCE_REFUSAL_MESSAGE);

    const storeRes = (await cfgHost.tools.get("ame_memory_store")!.execute({ content: "should block" })) as Record<string, unknown>;
    assert.equal(storeRes.ok, false);
    assert.equal(storeRes.error, "refused_in_coexisting_memory_backend_mode");

    const { provider } = await cfgHost.getMemoryCapability()!.providerRuntime.open();
    await assert.rejects(
      () => provider.store({ content: "should reject" }),
      (err: unknown) => err instanceof AmeClientError && err.code === "refused_in_coexisting_memory_backend_mode",
    );

    const promptHook = cfgHost.hooks.get("before_prompt_build")!;
    await promptHook({ runId: "r-mb", userMessage: "hello" }, { sessionId: "s-mb" });
    const agentEndHook = cfgHost.hooks.get("agent_end")!;
    agentEndHook(
      { runId: "r-mb", messages: [{ role: "user", content: "MUST_NOT_PERSIST" }], success: true },
      { sessionId: "s-mb" },
    );

    // Case 2: per-hook ctx.memoryBackend=true overrides config default false
    const ctxHost = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-coexist",
      memoryBackend: false,
      fetchImpl: mockFetch,
    });
    createAmeMemoryPlugin().register(ctxHost.api);
    const ctxForget = (await ctxHost.tools
      .get("ame_forget_selective")!
      .execute({ memoryId: "mem_2" }, { memoryBackend: true })) as Record<string, unknown>;
    assert.equal(ctxForget.error, "refused_in_coexisting_memory_backend_mode");
    const ctxStore = (await ctxHost.tools
      .get("ame_memory_store")!
      .execute({ content: "ctx blocked" }, { memoryBackend: true })) as Record<string, unknown>;
    assert.equal(ctxStore.error, "refused_in_coexisting_memory_backend_mode");
    const { provider: ctxProvider } = await ctxHost.getMemoryCapability()!.providerRuntime.open();
    await assert.rejects(
      () => ctxProvider.store({ content: "ctx reject" }, { memoryBackend: true }),
      (err: unknown) => err instanceof AmeClientError && err.code === "refused_in_coexisting_memory_backend_mode",
    );
    // Case 3: open({ memoryBackend: true }) persists flag even when store() omits per-call ctx
    const { provider: openedCoexistProvider } = await ctxHost
      .getMemoryCapability()!
      .providerRuntime.open({ memoryBackend: true });
    await assert.rejects(
      () => openedCoexistProvider.store({ content: "opened coexist reject" }),
      (err: unknown) => err instanceof AmeClientError && err.code === "refused_in_coexisting_memory_backend_mode",
    );
    await ctxHost.hooks.get("before_prompt_build")!({ runId: "r-ctx-mb", userMessage: "hi" }, { sessionId: "s-ctx-mb" });
    ctxHost.hooks.get("agent_end")!(
      { runId: "r-ctx-mb", messages: [{ role: "user", content: "MUST_NOT_PERSIST_CTX" }], success: true },
      { sessionId: "s-ctx-mb", memoryBackend: true },
    );

    await new Promise((r) => setTimeout(r, 40));

    assert.equal(calls.some((c) => c.method === "DELETE"), false, "zero DELETE calls expected");
    assert.equal(
      calls.some((c) => c.method === "POST" && c.url.endsWith("/memories")),
      false,
      "zero POST /memories calls expected",
    );
  });

  it("persists coexistence mode after providerRuntime.open({ memoryBackend: true }) and scopes per-mind open({ mindId, memoryBackend: true })", async () => {
    const mutatedPaths: string[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (method === "DELETE" || (method === "POST" && (url.endsWith("/memories") || url.endsWith("/memories/batch")))) {
        mutatedPaths.push(`${method} ${url}`);
      }
      if (url.endsWith("/v1/safety/turn-directives")) {
        return new Response(
          JSON.stringify({
            directives: [],
            sublimation: null,
            deferImmediately: false,
            deescalationActive: false,
            checkReply: false,
            checkReasons: [],
            stateToken: "ams1.syn.p1",
            stateStatus: "new",
            revocationEpoch: 1,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/safety/egress-check")) {
        return new Response(
          JSON.stringify({
            mindId: "mind-solo",
            targetChannel: "memory",
            verdict: "pass",
            redactions: [],
            matchedRules: [],
            revocationEpoch: 1,
            checkedAtIso: new Date().toISOString(),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/v1/minds/") && !url.includes("/memories")) {
        const mindId = decodeURIComponent(url.split("/v1/minds/")[1] ?? "mind");
        return new Response(JSON.stringify({ mindId, revocationEpoch: 1 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/memories/search")) {
        return new Response(
          JSON.stringify({ mindId: "mind", query: "q", revocationEpoch: 1, totalMatches: 0, results: [] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/memories") && method === "POST") {
        return new Response(
          JSON.stringify({ memoryId: "mem-solo-1", mindId: "mind-solo", content: "ok", summary: "ok", salience: 0.6, turnIndex: 1, revocationEpoch: 1 }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    // Case A: plugin-wide open({ memoryBackend: true }) (no mindId) blocks all subsequent hooks & tools omitting memoryBackend
    const globalHost = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-default",
      memoryBackend: false,
      fetchImpl: mockFetch,
    });
    createAmeMemoryPlugin().register(globalHost.api);
    await globalHost.getMemoryCapability()!.providerRuntime.open({ memoryBackend: true });

    await globalHost.hooks.get("before_prompt_build")!(
      { runId: "r-glob", userMessage: "Hello" },
      { mindId: "mind-default", sessionId: "s-glob", runId: "r-glob" },
    );
    globalHost.hooks.get("agent_end")!(
      { runId: "r-glob", messages: [{ role: "user", content: "MUST_NOT_WRITE" }], success: true },
      { mindId: "mind-default", sessionId: "s-glob", runId: "r-glob" },
    );
    const gStore = (await globalHost.tools
      .get("ame_memory_store")!
      .execute({ content: "blocked" }, { mindId: "mind-default", sessionId: "s-glob", runId: "r-glob" })) as Record<string, unknown>;
    assert.equal(gStore.error, "refused_in_coexisting_memory_backend_mode");
    const gForget = (await globalHost.tools
      .get("ame_forget_selective")!
      .execute({ memoryId: "m1" }, { mindId: "mind-default" })) as Record<string, unknown>;
    assert.equal(gForget.error, "refused_in_coexisting_memory_backend_mode");
    const gCkpt = (await globalHost.tools
      .get("ame_checkpoint_save")!
      .execute({ goal: "blocked" }, { mindId: "mind-default", sessionId: "s-glob", runId: "r-glob" })) as Record<string, unknown>;
    assert.equal(gCkpt.error, "refused_in_coexisting_memory_backend_mode");
    const gExp = (await globalHost.tools
      .get("ame_record_experience")!
      .execute(
        { condition: "c", actionSummary: "a", resolution: "r", provenance: "test_verified" },
        { mindId: "mind-default", sessionId: "s-glob", runId: "r-glob" },
      )) as Record<string, unknown>;
    assert.equal(gExp.error, "refused_in_coexisting_memory_backend_mode");
    assert.equal(
      globalHost.getMemoryCapability()!.providerFlushPlanResolver!({ mindId: "mind-default" }),
      null,
    );

    // Case B: per-mind open({ mindId: "mind-coex", memoryBackend: true }) blocks mind-coex while leaving mind-solo unaffected
    const scopedHost = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-solo",
      memoryBackend: false,
      fetchImpl: mockFetch,
    });
    createAmeMemoryPlugin().register(scopedHost.api);
    await scopedHost.getMemoryCapability()!.providerRuntime.open({
      mindId: "mind-coex",
      memoryBackend: true,
    });

    await scopedHost.hooks.get("before_prompt_build")!(
      { runId: "r-coex", userMessage: "Start coex" },
      { mindId: "mind-coex", sessionId: "s-coex", runId: "r-coex" },
    );
    scopedHost.hooks.get("agent_end")!(
      { runId: "r-coex", messages: [{ role: "user", content: "MUST_NOT_WRITE_COEX" }], success: true },
      { mindId: "mind-coex", sessionId: "s-coex", runId: "r-coex" },
    );
    for (const [toolName, args] of [
      ["ame_memory_store", { content: "blocked" }],
      ["ame_forget_selective", { memoryId: "m1" }],
      ["ame_checkpoint_save", { goal: "blocked" }],
      ["ame_record_experience", { condition: "c", actionSummary: "a", resolution: "r", provenance: "test_verified" }],
    ] as const) {
      const res = (await scopedHost.tools
        .get(toolName)!
        .execute(args, { mindId: "mind-coex", sessionId: "s-coex", runId: "r-coex" })) as Record<string, unknown>;
      assert.equal(res.error, "refused_in_coexisting_memory_backend_mode", `${toolName} must refuse mind-coex`);
    }
    assert.equal(
      scopedHost.getMemoryCapability()!.providerFlushPlanResolver!({ mindId: "mind-coex" }),
      null,
    );

    // Also refuse if args.mindId targets mind-coex even when ctx omits mindId
    const spoofedStore = (await scopedHost.tools
      .get("ame_memory_store")!
      .execute({ content: "blocked", mindId: "mind-coex" })) as Record<string, unknown>;
    assert.equal(spoofedStore.error, "refused_in_coexisting_memory_backend_mode");

    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(mutatedPaths, [], "zero mutations expected for coexisting minds");

    // mind-solo remains unaffected and can write normally
    await scopedHost.hooks.get("before_prompt_build")!(
      { runId: "r-solo", userMessage: "Start solo" },
      { mindId: "mind-solo", sessionId: "s-solo", runId: "r-solo" },
    );
    const soloStore = (await scopedHost.tools
      .get("ame_memory_store")!
      .execute({ content: "allowed solo memory" }, { mindId: "mind-solo", sessionId: "s-solo", runId: "r-solo" })) as Record<string, unknown>;
    assert.equal(soloStore.ok, true, "mind-solo must remain unaffected by mind-coex coexistence");
    assert.ok(
      scopedHost.getMemoryCapability()!.providerFlushPlanResolver!({ mindId: "mind-solo" }) !== null,
      "mind-solo flush plan must remain available",
    );
  });
});

describe("OpenClaw Phase 1 — toolAuthority Security Boundary", () => {
  it("sets requiresToolAuthority=true on all tools and blocks before_tool_call & execute() with ZERO network calls", async () => {
    const fetchUrls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      fetchUrls.push(String(input));
      return new Response(JSON.stringify({ verdict: "pass", mindId: "m", targetChannel: "t", redactions: [], matchedRules: [], revocationEpoch: 0, checkedAtIso: new Date().toISOString() }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const host = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-auth",
      fetchImpl: mockFetch,
    });
    createAmeMemoryPlugin().register(host.api);

    for (const toolName of [
      "ame_memory_recall",
      "ame_memory_store",
      "ame_forget_selective",
      "ame_verify_receipt",
      "ame_status",
      "ame_doctor",
    ]) {
      const tool = host.tools.get(toolName);
      assert.ok(tool, `expected tool ${toolName} to be registered`);
      assert.equal(tool.requiresToolAuthority, true, `${toolName} must declare requiresToolAuthority: true`);
    }

    // before_tool_call must deny BEFORE calling /v1/safety/egress-check
    const beforeTool = host.hooks.get("before_tool_call")!;
    const denied = (await beforeTool(
      { toolName: "shell_exec", params: { cmd: "id" } },
      { toolAuthority: { allows: () => false } },
    )) as BeforeToolCallResult;
    assert.equal(denied.block, true);
    assert.equal(denied.blockReason, "Tool shell_exec: denied by toolAuthority");
    assert.equal(
      fetchUrls.some((u) => u.includes("/v1/safety/egress-check")),
      false,
      "ZERO egress-check requests allowed when toolAuthority denies",
    );

    // Individual tool execute() handlers (ALL 6 tools) must deny with ZERO network requests
    const denyCtx = { toolAuthority: { allows: () => false } };
    for (const [name, args] of [
      ["ame_memory_recall", { query: "test" }],
      ["ame_memory_store", { content: "test" }],
      ["ame_forget_selective", { memoryId: "mem_1" }],
      ["ame_verify_receipt", { envelope: { algorithm: "hmac-sha256" } }],
      ["ame_status", {}],
      ["ame_doctor", {}],
    ] as const) {
      const res = (await host.tools.get(name)!.execute(args, denyCtx)) as Record<string, unknown>;
      assert.equal(res.ok, false, `${name} must return ok: false when denied`);
      assert.equal(res.error, "tool_authority_denied", `${name} must return tool_authority_denied`);
    }
    assert.equal(fetchUrls.length, 0, "zero HTTP requests allowed when toolAuthority denies execute()");

    // Verify Mode 1 tools also declare requiresToolAuthority: true
    const mode1Host = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-auth-m1",
      fetchImpl: mockFetch,
    });
    createAmeOpenClawPlugin().register(mode1Host.api);
    for (const [, tool] of mode1Host.tools) {
      assert.equal(tool.requiresToolAuthority, true);
    }
  });
});

describe("OpenClaw Phase 1 — session_end Drain Cap", () => {
  it("drains fast writes cleanly and caps hung writes within ~2s without hanging or throwing", async () => {
    const client = new AmeClient({ baseUrl: "http://127.0.0.1:8090" });
    let finishedFast = false;
    void client.enqueueForMind("mind-fast", async () => {
      await new Promise((r) => setTimeout(r, 30));
      finishedFast = true;
    });
    const fastDrain = await client.drainPendingWrites("mind-fast", 2_000);
    assert.deepEqual(fastDrain, { drained: true, timedOut: false });
    assert.equal(finishedFast, true);

    // Hung write capped cleanly at 150ms directly via drainPendingWrites.
    // Simulate an active ref'd I/O handle (as a hung HTTP socket would hold in production)
    // because drainPendingWrites intentionally calls timer.unref?.().
    let releaseHung!: () => void;
    const hungGate = new Promise<void>((resolveGate) => {
      releaseHung = resolveGate;
    });
    const simulatedIoHandle = setInterval(() => {}, 1_000);
    let timedOutDrain: { drained: boolean; timedOut: boolean };
    let elapsed: number;
    try {
      void client.enqueueForMind("mind-hung", () => hungGate);
      const t0 = Date.now();
      timedOutDrain = await client.drainPendingWrites("mind-hung", 150);
      elapsed = Date.now() - t0;
    } finally {
      clearInterval(simulatedIoHandle);
      releaseHung();
    }
    assert.deepEqual(timedOutDrain, { drained: false, timedOut: true });
    assert.ok(elapsed >= 120 && elapsed < 1_000, `expected bounded timeout ~150ms, got ${elapsed}ms`);
    await client.drainPendingWrites("mind-hung", 500);

    // session_end hook drains fast write cleanly, clears stateToken, and cleans up session state
    const fetchCalls: string[] = [];
    const seenStateTokens: Array<string | null> = [];
    const sessionEndFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      fetchCalls.push(url);
      if (url.endsWith("/v1/safety/turn-directives")) {
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        seenStateTokens.push(typeof body.stateToken === "string" ? body.stateToken : null);
        return new Response(
          JSON.stringify({ directives: [], sublimation: null, deferImmediately: false, deescalationActive: false, checkReply: false, checkReasons: [], stateToken: "ams1.s.e", stateStatus: "new", revocationEpoch: 0 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/memories")) {
        await new Promise((r) => setTimeout(r, 35));
        return new Response(
          JSON.stringify({ memoryId: "m1", mindId: "mind-sess-end", content: "ok", summary: "ok", salience: 0.5, turnIndex: 1, revocationEpoch: 0 }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/minds/mind-sess-end")) {
        return new Response(JSON.stringify({ mindId: "mind-sess-end", revocationEpoch: 0 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };
    const host = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-sess-end",
      fetchImpl: sessionEndFetch,
    });
    createAmeMemoryPlugin().register(host.api);

    await host.hooks.get("before_prompt_build")!({ runId: "r-se", userMessage: "remember me" }, { sessionId: "sess-drain-1" });
    host.hooks.get("agent_end")!(
      { runId: "r-se", messages: [{ role: "user", content: "drain this write" }], success: true },
      { sessionId: "sess-drain-1" },
    );
    await host.hooks.get("session_end")!({ sessionId: "sess-drain-1" }, { sessionId: "sess-drain-1" });
    assert.ok(fetchCalls.some((u) => u.endsWith("/memories")), "session_end must await fast queued write completion");

    // Subsequent turn on reused sessionId must NOT send stale stateToken
    await host.hooks.get("before_prompt_build")!({ runId: "r-se-2", userMessage: "fresh turn" }, { sessionId: "sess-drain-1" });
    assert.deepEqual(seenStateTokens, [null, null], "session_end must clear cached stateToken");

    // Cold-start provider.store() (getMind bootstrap in flight before enqueueForMind) must also be drained by session_end
    let coldIngestCompleted = false;
    const coldFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/v1/minds/mind-cold-drain")) {
        await new Promise((r) => setTimeout(r, 40));
        return new Response(JSON.stringify({ mindId: "mind-cold-drain", revocationEpoch: 3 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/v1/minds/mind-cold-drain/memories")) {
        await new Promise((r) => setTimeout(r, 40));
        coldIngestCompleted = true;
        return new Response(
          JSON.stringify({ memoryId: "m-cold", mindId: "mind-cold-drain", content: "cold", summary: "cold", salience: 0.5, turnIndex: 1, revocationEpoch: 3 }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };
    const coldHost = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-cold-drain",
      fetchImpl: coldFetch,
    });
    createAmeMemoryPlugin().register(coldHost.api);
    const { provider: coldProvider } = await coldHost.getMemoryCapability()!.providerRuntime.open();
    const storePromise = coldProvider.store({ content: "cold start store" });
    await coldHost.hooks.get("session_end")!({ sessionId: "sess-cold" }, { sessionId: "sess-cold" });
    assert.equal(coldIngestCompleted, true, "session_end must wait for cold-start provider.store() including bootstrap");
    await storePromise;
  });
});

describe("OpenClaw Phase 1 — Split Timeouts & Batch Ingest", () => {
  it("applies default split timeouts (1200/3500/3000), legacy timeoutMs fallback, and routes calls properly", async () => {
    const defaultClient = new AmeClient({ baseUrl: "http://127.0.0.1:8090" });
    assert.equal(defaultClient.fastRecallTimeoutMs, 1200);
    assert.equal(defaultClient.deepRecallTimeoutMs, 3500);
    assert.equal(defaultClient.safetyTimeoutMs, 3000);

    const legacyClient = new AmeClient({ baseUrl: "http://127.0.0.1:8090", timeoutMs: 420 });
    assert.equal(legacyClient.fastRecallTimeoutMs, 420);
    assert.equal(legacyClient.deepRecallTimeoutMs, 420);
    assert.equal(legacyClient.safetyTimeoutMs, 420);

    // High legacy timeoutMs MUST still clamp safetyTimeoutMs to <= 14000ms
    const highLegacyClient = new AmeClient({ baseUrl: "http://127.0.0.1:8090", timeoutMs: 30_000 });
    assert.equal(highLegacyClient.fastRecallTimeoutMs, 30_000);
    assert.equal(highLegacyClient.deepRecallTimeoutMs, 30_000);
    assert.equal(highLegacyClient.safetyTimeoutMs, 14_000);

    const slowFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const delay = url.includes("slow-fast") ? 300 : 120;
      await new Promise<void>((resolveWait, rejectWait) => {
        const t = setTimeout(resolveWait, delay);
        init?.signal?.addEventListener("abort", () => {
          clearTimeout(t);
          const err = new Error("aborted");
          err.name = "AbortError";
          rejectWait(err);
        });
      });
      if (url.endsWith("/memories/search")) {
        return new Response(
          JSON.stringify({ mindId: "m-split", query: "q", revocationEpoch: 0, totalMatches: 0, results: [] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/memories/batch")) {
        return new Response(
          JSON.stringify({
            mindId: "m-split",
            ingestedCount: 2,
            rejectedCount: 0,
            revocationEpoch: 2,
            results: [
              { index: 0, ok: true, memoryId: "mem_b1" },
              { index: 1, ok: true, memoryId: "mem_b2" },
            ],
          }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const splitClient = new AmeClient({
      baseUrl: "http://127.0.0.1:8090",
      fastRecallTimeoutMs: 100,
      deepRecallTimeoutMs: 500,
      safetyTimeoutMs: 500,
      fetchImpl: slowFetch,
    });

    // Fast search times out at 100ms (< 120ms mock delay)
    await assert.rejects(
      () => splitClient.searchMemories("m-split", { query: "fast" }),
      (err: unknown) => err instanceof AmeClientError && err.code === "timeout",
    );

    // Deep search with rerank: true or expandNeighbors: true succeeds under 500ms deepRecallTimeoutMs
    const rerankRes = await splitClient.searchMemories("m-split", {
      query: "deep",
      rerank: true,
      rerankTopK: 10,
      mmrLambda: 0.7,
      precisionMode: "high",
      memoryNamespace: "user_context",
      tagFilters: { all: ["a"], any: [["b", "c"]], none: ["d"] },
      queryTimestampIso: "2026-12-30T00:00:00.000Z",
    });
    assert.equal(rerankRes.mindId, "m-split");

    const neighborRes = await splitClient.searchMemories("m-split", {
      query: "neighbors",
      expandNeighbors: true,
    });
    assert.equal(neighborRes.mindId, "m-split");

    // Batch ingest hits /v1/minds/{mindId}/memories/batch and updates revocationEpoch
    const batchRes = await splitClient.ingestMemoriesBatch("m-split", [
      { content: "one", memoryNamespace: "user_context", noiseFilterMode: "tag" },
      { content: "two", memoryNamespace: "safety_ledger", noiseFilterMode: "reject" },
    ]);
    assert.equal(batchRes.ingestedCount, 2);
    assert.equal(batchRes.rejectedCount, 0);
    assert.equal(batchRes.results.length, 2);
    assert.equal(batchRes.results[0]?.ok, true);
    assert.equal(batchRes.results[0]?.memoryId, "mem_b1");
    assert.equal(splitClient.getRevocationEpoch("m-split"), 2);

    // Reject 0 items and >50 items before hitting network
    await assert.rejects(
      () => splitClient.ingestMemoriesBatch("m-split", []),
      (err: unknown) => err instanceof AmeClientError && err.code === "invalid_request",
    );
    await assert.rejects(
      () =>
        splitClient.ingestMemoriesBatch(
          "m-split",
          Array.from({ length: 51 }, (_, idx) => ({ content: `item-${idx}` })),
        ),
      (err: unknown) => err instanceof AmeClientError && err.code === "invalid_request",
    );
  });
});

describe("OpenClaw Phase 1 — SecretRef Boundaries", () => {
  it("resolves apiKey SecretRef objects safely without echoing and rejects SecretRef / PRIVATE KEY for receiptPublicKeyPem", async () => {
    const envVar = `AME_TEST_KEY_${randomBytes(4).toString("hex").toUpperCase()}`;
    const secretVal = `syn-api-${randomBytes(12).toString("hex")}`;
    const env: NodeJS.ProcessEnv = { [envVar]: secretVal };

    assert.equal(resolveApiKeySecretRef({ source: "env", key: envVar }, env), secretVal);
    assert.equal(resolveApiKeySecretRef({ source: "env", provider: "default", id: envVar }, env), secretVal);
    assert.equal(resolveApiKeySecretRef({ $secretRef: `env:${envVar}` }, env), secretVal);
    assert.throws(
      () => resolveApiKeySecretRef({ source: "env", provider: "default", id: "UNSET_AME_VAR_123" }, {}),
      (err: unknown) =>
        err instanceof AmeClientError &&
        err.code === "missing_secret_ref" &&
        err.message.includes("UNSET_AME_VAR_123") &&
        !err.message.includes(secretVal),
    );
    assert.throws(
      () => resolveApiKeySecretRef({ source: "env", key: "UNSET_AME_KEY_456" }, {}),
      (err: unknown) =>
        err instanceof AmeClientError &&
        err.code === "missing_secret_ref" &&
        err.message.includes("UNSET_AME_KEY_456"),
    );
    assert.throws(
      () => resolveApiKeySecretRef({ $secretRef: "env:UNSET_AME_REF_789" }, {}),
      (err: unknown) =>
        err instanceof AmeClientError &&
        err.code === "missing_secret_ref" &&
        err.message.includes("UNSET_AME_REF_789"),
    );
    assert.throws(
      () => resolveApiKeySecretRef({ $secretRef: "vault:not-supported" }, env),
      (err: unknown) => err instanceof AmeClientError && err.code === "unsupported_secret_ref",
    );

    // Ensure resolved env SecretRef is sent as Bearer token and never echoed in ame_status
    process.env[envVar] = secretVal;
    let capturedAuth: string | null = null;
    try {
      const secretRefFetch: typeof fetch = async (_input, init) => {
        const hdrs = new Headers(init?.headers);
        capturedAuth = hdrs.get("authorization");
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      };
      const host = createHarness({
        baseUrl: "http://127.0.0.1:8090",
        apiKey: { $secretRef: `env:${envVar}` },
        mindId: "mind-sref",
        fetchImpl: secretRefFetch,
      });
      createAmeMemoryPlugin().register(host.api);
      await host.tools.get("ame_doctor")!.execute({});
      assert.equal(capturedAuth, `Bearer ${secretVal}`);
      const statusStr = JSON.stringify(await host.tools.get("ame_status")!.execute({}));
      assert.equal(statusStr.includes(secretVal), false);
    } finally {
      delete process.env[envVar];
    }

    // receiptPublicKeyPem must reject SecretRef objects, PRIVATE KEY, multi-PEM, and non-PEM strings
    assert.throws(
      () => validatePublicKeyPemConfig({ $secretRef: "env:SOME_KEY" }),
      (err: unknown) => err instanceof AmeClientError && err.code === "invalid_public_key_config",
    );
    assert.throws(
      () => validatePublicKeyPemConfig({ source: "env", key: "SOME_KEY" }),
      (err: unknown) => err instanceof AmeClientError && err.code === "invalid_public_key_config",
    );
    assert.throws(
      () => validatePublicKeyPemConfig("not-a-valid-PRIVATE KEY-string"),
      (err: unknown) => err instanceof AmeClientError && err.code === "private_key_rejected",
    );
    assert.throws(
      () => validatePublicKeyPemConfig("not-a-pem-at-all"),
      (err: unknown) => err instanceof AmeClientError && err.code === "invalid_public_key_config",
    );
    const multiPem =
      "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n-----BEGIN PUBLIC KEY-----\nBBBB\n-----END PUBLIC KEY-----";
    assert.throws(
      () => validatePublicKeyPemConfig(multiPem),
      (err: unknown) => err instanceof AmeClientError && err.code === "invalid_public_key_config",
    );
    assert.equal(
      validatePublicKeyPemConfig("-----BEGIN PUBLIC KEY-----\nSYNTHETICSPKIONLY0000\n-----END PUBLIC KEY-----"),
      "-----BEGIN PUBLIC KEY-----\nSYNTHETICSPKIONLY0000\n-----END PUBLIC KEY-----",
    );
  });
});

describe("OpenClaw Round-2 Hardening", () => {
  it("throws on dual exclusive_memory registration and coordinates sidecar + ame-memory companion cleanly", async () => {
    // 1. Dual exclusive_memory throws
    const dualHost = createHarness({ baseUrl: "http://127.0.0.1:8090", mindId: "mind-dual" });
    createAmeMemoryPlugin().register(dualHost.api);
    assert.throws(
      () => createAmeOpenClawPlugin({ mode: "exclusive_memory" }).register(dualHost.api),
      /exclusive_memory slot already claimed by ame-memory/,
    );

    // 2. ame (sidecar) then ame-memory avoids double-registering sidecar hooks & renames status/doctor
    const hookCounts = new Map<string, number>();
    const toolMap = new Map<string, RegisteredTool>();
    let nodePolicyCount = 0;
    const companionApi: OpenClawPluginApi = {
      pluginConfig: { baseUrl: "http://127.0.0.1:8090", mindId: "mind-comp" },
      on(event: string) {
        hookCounts.set(event, (hookCounts.get(event) ?? 0) + 1);
      },
      registerTool(tool) {
        toolMap.set(tool.name, tool);
      },
      registerNodeInvokePolicy() {
        nodePolicyCount += 1;
      },
      registerMemoryCapability() {},
    };
    createAmeOpenClawPlugin().register(companionApi);
    createAmeMemoryPlugin().register(companionApi);

    assert.equal(hookCounts.get("before_tool_call"), 1);
    assert.equal(hookCounts.get("message_sending"), 1);
    assert.equal(hookCounts.get("reply_payload_sending"), 1);
    assert.equal(nodePolicyCount, 1);
    assert.ok(toolMap.has("ame_status"));
    assert.ok(toolMap.has("ame_doctor"));
    assert.ok(toolMap.has("ame_memory_status"));
    assert.ok(toolMap.has("ame_memory_doctor"));
    const forgetRes = (await toolMap.get("ame_forget_selective")!.execute({ memoryId: "m1" }, { memoryBackend: true })) as Record<string, unknown>;
    assert.equal(forgetRes.error, "refused_in_coexisting_memory_backend_mode");

    // 3. ame-memory then ame (sidecar) skips Mode 1 refusal stub ame_forget_selective
    const revToolMap = new Map<string, RegisteredTool>();
    const revApi: OpenClawPluginApi = {
      pluginConfig: { baseUrl: "http://127.0.0.1:8090", mindId: "mind-rev" },
      on() {},
      registerTool(tool) {
        revToolMap.set(tool.name, tool);
      },
      registerMemoryCapability() {},
    };
    createAmeMemoryPlugin().register(revApi);
    const ownedForget = revToolMap.get("ame_forget_selective")!;
    createAmeOpenClawPlugin().register(revApi);
    assert.equal(revToolMap.get("ame_forget_selective"), ownedForget, "sidecar must not shadow ame-memory's ame_forget_selective");
  });

  it("supports native execute(toolCallId, params, ctx) + parameters schema on tools", async () => {
    const fetchImpl: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/memories/search")) {
        return new Response(
          JSON.stringify({ mindId: "mind-native", query: "tea", revocationEpoch: 0, totalMatches: 1, results: [] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };
    const host = createHarness({ baseUrl: "http://127.0.0.1:8090", mindId: "mind-native", fetchImpl });
    createAmeMemoryPlugin().register(host.api);

    const recallTool = host.tools.get("ame_memory_recall")!;
    assert.ok(recallTool.parameters, "parameters schema must be present");
    assert.deepEqual(recallTool.parameters, recallTool.inputSchema);

    const nativeRes = (await recallTool.execute("call-123", { query: "tea" }, { mindId: "mind-native" })) as { query: string };
    assert.equal(nativeRes.query, "tea");

    const deniedNative = (await recallTool.execute(
      "call-124",
      { query: "tea" },
      { mindId: "mind-native", toolAuthority: { allows: () => false } },
    )) as { error: string };
    assert.equal(deniedNative.error, "tool_authority_denied");
  });

  it("registers separate before_prompt_build recall hook with { requiresToolAuthority: true } on option-aware hosts", async () => {
    let searchCalls = 0;
    const fetchImpl: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/v1/safety/turn-directives")) {
        return new Response(
          JSON.stringify({
            directives: ["Be safe."],
            sublimation: null,
            deferImmediately: false,
            deescalationActive: false,
            checkReply: false,
            checkReasons: [],
            stateToken: "ams1.sep.hook",
            stateStatus: "new",
            revocationEpoch: 0,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/memories/search")) {
        searchCalls += 1;
        return new Response(
          JSON.stringify({
            mindId: "mind-sep",
            query: "fact",
            revocationEpoch: 0,
            totalMatches: 1,
            results: [{ memoryId: "m1", mindId: "mind-sep", content: "fact", summary: "fact", salience: 0.9, turnIndex: 1 }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/minds/mind-sep")) {
        return new Response(JSON.stringify({ mindId: "mind-sep", revocationEpoch: 0 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };

    const promptHandlers: Array<{
      fn: (...args: any[]) => Promise<BeforePromptBuildResult | void>;
      options?: OpenClawHookOptions;
    }> = [];
    const api: OpenClawPluginApi = {
      pluginConfig: { baseUrl: "http://127.0.0.1:8090", mindId: "mind-sep", fetchImpl },
      supportsHookOptions: true,
      on(event: string, handler: (...args: any[]) => any, options?: OpenClawHookOptions) {
        if (event === "before_prompt_build") {
          promptHandlers.push({ fn: handler, options });
        }
      },
    };
    createAmeMemoryPlugin().register(api);

    assert.equal(promptHandlers.length, 2, "expected separate directives and recall before_prompt_build handlers");
    assert.equal(promptHandlers[0]!.options?.requiresToolAuthority, undefined);
    assert.equal(promptHandlers[1]!.options?.requiresToolAuthority, true);

    // Missing toolAuthority denies recall in separate hook
    const missingAuth = await promptHandlers[1]!.fn({ userMessage: "fact" }, { sessionId: "s-sep" });
    assert.equal(missingAuth, undefined);
    assert.equal(searchCalls, 0);

    // Explicit approval allows recall
    const allowed = await promptHandlers[1]!.fn(
      { userMessage: "fact" },
      { sessionId: "s-sep", toolAuthority: { allows: (n: string) => n === "ame_memory_recall" } },
    );
    assert.match(allowed?.appendContext ?? "", /AME Recalled Memory/);
    assert.equal(searchCalls, 1);
  });

  it("refuses pinned receipt key overrides and validates PEM in verifyReceiptRemote before HTTP", async () => {
    const pinnedPem = "-----BEGIN PUBLIC KEY-----\nPINNEDKEYMATERIAL0001\n-----END PUBLIC KEY-----";
    const otherPem = "-----BEGIN PUBLIC KEY-----\nOTHERKEYMATERIAL00002\n-----END PUBLIC KEY-----";
    let httpCalls = 0;
    const fetchImpl: typeof fetch = async () => {
      httpCalls += 1;
      return new Response(JSON.stringify({ valid: true }), { status: 200, headers: { "content-type": "application/json" } });
    };

    const host = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "mind-pin",
      receiptPublicKeyPem: pinnedPem,
      receiptExpectedKeyId: "pinned_kid",
      fetchImpl,
    });
    createAmeMemoryPlugin().register(host.api);

    const forgetOverride = (await host.tools.get("ame_forget_selective")!.execute({
      memoryId: "m1",
      publicKeyPem: otherPem,
    })) as { ok: boolean; error: string };
    assert.equal(forgetOverride.ok, false);
    assert.equal(forgetOverride.error, "pinned_receipt_key_override_refused");

    const verifyOverride = (await host.tools.get("ame_verify_receipt")!.execute({
      envelope: {
        receiptVersion: ERASURE_RECEIPT_VERSION,
        keyId: "other_kid",
        algorithm: "ed25519",
        signedAtIso: "2026-12-30T00:00:00.000Z",
        payloadSha256: "a".repeat(64),
        signature: "sig",
        payload: {},
      },
      expectedKeyId: "other_kid",
    })) as { valid: boolean; reason: string };
    assert.equal(verifyOverride.valid, false);
    assert.equal(verifyOverride.reason, "pinned_receipt_key_override_refused");

    const client = new AmeClient({ baseUrl: "http://127.0.0.1:8090", fetchImpl });
    await assert.rejects(
      () =>
        client.verifyReceiptRemote(
          {
            receiptVersion: ERASURE_RECEIPT_VERSION,
            keyId: "k",
            algorithm: "ecdsa-p256",
            signedAtIso: "2026-12-30T00:00:00.000Z",
            payloadSha256: "a".repeat(64),
            signature: "sig",
            payload: {},
          },
          { publicKeyPem: "not-a-pem" },
        ),
      (err: unknown) => err instanceof AmeClientError && err.code === "invalid_public_key_config",
    );
    assert.equal(httpCalls, 0, "invalid PEM must be rejected before any HTTP call");
  });

  it("enforces hook-level total deadline across sequential replyCheck and egressCheck", async () => {
    let calls = 0;
    const slowFetch: typeof fetch = async (input, init) => {
      calls += 1;
      const url = String(input);
      await new Promise<void>((res, rej) => {
        const t = setTimeout(res, 180);
        init?.signal?.addEventListener("abort", () => {
          clearTimeout(t);
          const err = new Error("aborted");
          err.name = "AbortError";
          rej(err);
        });
      });
      if (url.endsWith("/v1/safety/reply-check")) {
        return new Response(
          JSON.stringify({ violated: false, primaryKind: null, correctionInstructions: [], matchedRules: [], stateToken: "ams1.dl", stateStatus: "new" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({ mindId: "m-dl", targetChannel: "ch", verdict: "pass", redactions: [], matchedRules: [], revocationEpoch: 0, checkedAtIso: new Date().toISOString() }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };

    const host = createHarness({
      baseUrl: "http://127.0.0.1:8090",
      mindId: "m-dl",
      safetyTimeoutMs: 250,
      fetchImpl: slowFetch,
    });
    createAmeOpenClawPlugin().register(host.api);

    const t0 = Date.now();
    const res = (await host.hooks.get("message_sending")!(
      { content: "outbound text", userMessage: "user question", channel: "dm" },
      { sessionId: "s-dl" },
    )) as MessageSendingResult;
    const elapsed = Date.now() - t0;

    assert.equal(res.cancel, true);
    assert.equal(calls, 2);
    assert.ok(elapsed < 340, `expected combined deadline <= ~250ms, got ${elapsed}ms`);
  });

  it("clears session state before awaiting session_end write drain", async () => {
    const events: string[] = [];
    const seenTokens: Array<string | null> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/v1/safety/turn-directives")) {
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        seenTokens.push(typeof body.stateToken === "string" ? body.stateToken : null);
        return new Response(
          JSON.stringify({ directives: [], sublimation: null, deferImmediately: false, deescalationActive: false, checkReply: false, checkReasons: [], stateToken: "ams1.order.tok", stateStatus: "new", revocationEpoch: 0 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/minds/mind-order")) {
        return new Response(JSON.stringify({ mindId: "mind-order", revocationEpoch: 0 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/memories")) {
        events.push("drain_start");
        await new Promise((r) => setTimeout(r, 80));
        events.push("drain_end");
        return new Response(
          JSON.stringify({ memoryId: "m-ord", mindId: "mind-order", content: "x", summary: "x", salience: 0.5, turnIndex: 1, revocationEpoch: 0 }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };

    const host = createHarness({ baseUrl: "http://127.0.0.1:8090", mindId: "mind-order", fetchImpl: mockFetch });
    createAmeMemoryPlugin().register(host.api);

    await host.hooks.get("before_prompt_build")!({ runId: "r-ord", userMessage: "first" }, { sessionId: "s-ord" });
    host.hooks.get("agent_end")!(
      { runId: "r-ord", messages: [{ role: "user", content: "persist me" }], success: true },
      { sessionId: "s-ord" },
    );

    const endPromise = host.hooks.get("session_end")!({ sessionId: "s-ord" }, { sessionId: "s-ord" });
    // Before drain completes, stateToken must already be cleared!
    await host.hooks.get("before_prompt_build")!({ runId: "r-ord-2", userMessage: "second" }, { sessionId: "s-ord" });
    await endPromise;

    assert.deepEqual(seenTokens, [null, null], "session_end must clear sessionToken BEFORE awaiting drain");
    assert.ok(events.includes("drain_end"));
  });
});
