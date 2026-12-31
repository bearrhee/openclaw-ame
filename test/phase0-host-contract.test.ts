import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { BlockList, isIPv4 } from "node:net";
import { dirname, relative, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  createAmeOpenClawPlugin,
  type BeforePromptBuildResult,
  type BeforeToolCallResult,
  type MemoryCapabilityRegistration,
  type OpenClawPluginApi,
} from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = resolve(__dirname, "..");

function readJson(relPath: string): Record<string, unknown> {
  return JSON.parse(readFileSync(resolve(PLUGIN_ROOT, relPath), "utf8")) as Record<string, unknown>;
}

function createNonGlobalIpv4BlockList(): BlockList {
  const list = new BlockList();
  list.addSubnet("0.0.0.0", 8, "ipv4");
  list.addSubnet("10.0.0.0", 8, "ipv4");
  list.addSubnet("100.64.0.0", 10, "ipv4");
  list.addSubnet("127.0.0.0", 8, "ipv4");
  list.addSubnet("169.254.0.0", 16, "ipv4");
  list.addSubnet("172.16.0.0", 12, "ipv4");
  list.addSubnet("192.0.0.0", 24, "ipv4");
  list.addSubnet("192.0.2.0", 24, "ipv4");
  list.addSubnet("192.88.99.0", 24, "ipv4");
  list.addSubnet("192.168.0.0", 16, "ipv4");
  list.addSubnet("198.18.0.0", 15, "ipv4");
  list.addSubnet("198.51.100.0", 24, "ipv4");
  list.addSubnet("203.0.113.0", 24, "ipv4");
  list.addSubnet("224.0.0.0", 4, "ipv4");
  list.addSubnet("240.0.0.0", 4, "ipv4");
  return list;
}

const NON_GLOBAL_IPV4 = createNonGlobalIpv4BlockList();

function isForbiddenSecretFilename(name: string): boolean {
  const lower = name.toLowerCase();
  if (lower === ".env" || lower.startsWith(".env.")) return true;
  if (lower.startsWith("id_rsa") || lower.startsWith("id_ed25519")) return true;
  if (
    lower.endsWith(".key") ||
    lower.endsWith(".pem") ||
    lower.endsWith(".p12") ||
    lower.endsWith(".pfx")
  ) {
    return true;
  }
  return false;
}

function collectFilesAndViolations(rootDir: string): { files: string[]; violations: string[] } {
  if (!existsSync(rootDir)) return { files: [], violations: [] };
  const skipDirs = new Set(["node_modules", "dist", ".git"]);
  const files: string[] = [];
  const violations: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const full = resolve(dir, entry.name);
      const rel = relative(rootDir, full).replaceAll("\\", "/");
      if (entry.isSymbolicLink()) {
        violations.push(`${rel}: forbidden_symlink`);
        continue;
      }
      if (isForbiddenSecretFilename(entry.name)) {
        violations.push(`${rel}: forbidden_secret_filename`);
        continue;
      }
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        files.push(full);
      }
    }
  };
  walk(rootDir);
  return { files: files.sort(), violations };
}

function findGlobalIpv4Literals(text: string): string[] {
  const hits: string[] = [];
  const ipv4Re = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
  for (const match of text.matchAll(ipv4Re)) {
    const candidate = match[1]!;
    if (!isIPv4(candidate)) continue;
    if (!NON_GLOBAL_IPV4.check(candidate, "ipv4")) {
      hits.push(candidate);
    }
  }
  return hits;
}

describe("OpenClaw Phase 0 Host & Manifest Contract", () => {
  it("preserves Mode 1 openclaw.plugin.json vs Mode 2 openclaw.memory.plugin.json boundaries", () => {
    const mode1 = readJson("openclaw.plugin.json");
    assert.equal(mode1.id, "ame");
    assert.equal(mode1.kind, undefined, "Mode 1 manifest must NOT declare kind: 'memory'");
    const mode1Schema = mode1.configSchema as { properties?: Record<string, unknown> };
    assert.ok(mode1Schema?.properties?.failClosedToolCalls, "Mode 1 must declare failClosedToolCalls");
    assert.equal(mode1.main, undefined, "Mode 1 manifest must not declare legacy main field");

    const mode2 = readJson("openclaw.memory.plugin.json");
    assert.equal(mode2.id, "ame");
    assert.equal(mode2.kind, "memory");
    assert.deepEqual(mode2.categories, ["memory"]);
    const contracts = mode2.contracts as { tools?: string[]; conversationAccess?: string[] };
    assert.ok(Array.isArray(contracts?.tools));
    assert.ok(contracts.tools!.includes("ame_memory_recall"));
    assert.ok(contracts.tools!.includes("ame_memory_store"));
    assert.ok(contracts.tools!.includes("ame_forget_selective"));
    assert.ok(contracts.tools!.includes("ame_verify_receipt"));
    assert.deepEqual(contracts.conversationAccess, ["read"]);
  });

  it("validates package.json MIT license, zero runtime deps, single extension, and compat.pluginApi", () => {
    const pkg = readJson("package.json");
    assert.equal(pkg.license, "MIT");
    assert.deepEqual(pkg.dependencies ?? {}, {});
    const oc = pkg.openclaw as { extensions?: string[]; compat?: { pluginApi?: string } };
    assert.deepEqual(oc?.extensions, ["./dist/index.js"]);
    const exportsMap = pkg.exports as Record<string, { default?: string; types?: string }> | undefined;
    assert.equal(exportsMap?.["./memory"], undefined);
    assert.ok(typeof oc?.compat?.pluginApi === "string" && oc.compat.pluginApi.length > 0);
  });

  it("enforces registerMemoryCapability, append-only before_prompt_build, toolAuthority, fail-closed blockReason, and SecretRef boundary", async () => {
    const syntheticApiKey = `oc-secret-${randomBytes(16).toString("hex")}`;
    const publicKeyMarker = "-----BEGIN PUBLIC KEY-----\nSYNTHETICSPKIONLY0000\n-----END PUBLIC KEY-----";
    const recordedUrls: string[] = [];
    const loggedWarnings: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      recordedUrls.push(url);
      if (url.endsWith("/v1/safety/turn-directives")) {
        return new Response(
          JSON.stringify({
            directives: ["Keep grounded boundaries."],
            sublimation: null,
            deferImmediately: false,
            deescalationActive: false,
            checkReply: false,
            checkReasons: [],
            stateToken: "ams1.synthetic.phase0",
            stateStatus: "new",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/minds/m-host/memories/search")) {
        return new Response(
          JSON.stringify({
            mindId: "m-host",
            query: "test",
            revocationEpoch: 0,
            totalMatches: 1,
            results: [{ memoryId: "mem-1", mindId: "m-host", content: "remembered fact", summary: "fact", salience: 0.8, turnIndex: 1 }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/minds/m-host")) {
        return new Response(JSON.stringify({ mindId: "m-host", revocationEpoch: 0 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/v1/safety/egress-check")) {
        // Echoing synthetic apiKey in an upstream error must still be redacted by plugin logger
        const body = init?.body ? String(init.body) : "";
        if (body.includes("TRIGGER_ERROR")) {
          return new Response(JSON.stringify({ error: "boom", message: `err ${syntheticApiKey}` }), {
            status: 500,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({
            mindId: "m-host",
            targetChannel: "tool:test",
            verdict: "pass",
            redactions: [],
            matchedRules: [],
            revocationEpoch: 0,
            checkedAtIso: new Date().toISOString(),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
    };

    const hooks = new Map<string, (...args: unknown[]) => Promise<unknown>>();
    const memoryCaps: MemoryCapabilityRegistration[] = [];
    const tools = new Map<string, { execute: (args: Record<string, unknown>, ctx?: Record<string, unknown>) => Promise<unknown> }>();

    const api: OpenClawPluginApi = {
      pluginConfig: {
        baseUrl: "http://127.0.0.1:8090",
        apiKey: syntheticApiKey,
        mindId: "m-host",
        mode: "exclusive_memory",
        failClosedToolCalls: true,
        receiptPublicKeyPem: publicKeyMarker,
        fetchImpl: mockFetch,
      },
      logger: {
        warn(msg: string) {
          loggedWarnings.push(msg);
        },
      },
      on(event, handler) {
        hooks.set(event, handler as (...args: unknown[]) => Promise<unknown>);
      },
      registerMemoryCapability(cap) {
        memoryCaps.push(cap);
      },
      registerTool(tool) {
        tools.set(tool.name, tool);
      },
    };

    createAmeOpenClawPlugin().register(api);

    // 1. registerMemoryCapability called once with ame_memory_recall
    assert.equal(memoryCaps.length, 1);
    assert.deepEqual(memoryCaps[0]!.recallToolNames, ["ame_memory_recall"]);

    // 2. before_prompt_build is append-only (appendContext, never systemPrompt)
    const beforePrompt = hooks.get("before_prompt_build")!;
    const allowedOut = (await beforePrompt(
      { userMessage: "Recall my project fact" },
      { sessionId: "s-host", mindId: "m-host", toolAuthority: { allows: () => true } },
    )) as BeforePromptBuildResult & { systemPrompt?: unknown };
    assert.equal(allowedOut.systemPrompt, undefined);
    assert.ok(allowedOut.appendContext?.includes("[AME Recalled Memory]"));

    // 3. ctx.toolAuthority gating suppresses memory search when disallowed
    const searchesBefore = recordedUrls.filter((u) => u.endsWith("/memories/search")).length;
    const deniedOut = (await beforePrompt(
      { userMessage: "Recall denied turn" },
      { sessionId: "s-host", mindId: "m-host", toolAuthority: { allows: () => false } },
    )) as BeforePromptBuildResult;
    const searchesAfter = recordedUrls.filter((u) => u.endsWith("/memories/search")).length;
    assert.equal(searchesAfter, searchesBefore, "toolAuthority disallow must prevent memory search");
    assert.ok(!deniedOut.appendContext?.includes("[AME Recalled Memory]"));

    // 4. before_tool_call fail-closed blockReason & zero apiKey leak in blockReason or warnings
    const beforeTool = hooks.get("before_tool_call")!;
    const failClosed = (await beforeTool(
      { toolName: "http_post", params: { body: "TRIGGER_ERROR" } },
      { mindId: "m-host" },
    )) as BeforeToolCallResult;
    assert.equal(failClosed.block, true);
    assert.ok(typeof failClosed.blockReason === "string" && failClosed.blockReason.length > 0);
    assert.equal(failClosed.blockReason.includes(syntheticApiKey), false, "blockReason must not echo API key");
    assert.equal(
      loggedWarnings.some((w) => w.includes(syntheticApiKey)),
      false,
      "API key must NEVER be echoed in logger warnings",
    );

    // 5. Public key PEM is plain string config (non-SecretRef boundary) & apiKey never echoed in ame_status
    const statusOut = JSON.stringify(await tools.get("ame_status")!.execute({}, { mindId: "m-host" }));
    assert.equal(statusOut.includes(syntheticApiKey), false);
    const mode1Manifest = readJson("openclaw.plugin.json");
    const pubProp = (mode1Manifest.configSchema as { properties?: Record<string, { type?: string }> })?.properties?.receiptPublicKeyPem;
    assert.equal(pubProp?.type, "string");
  });

  it("passes static confidentiality scan across standalone openclaw-ame repository", () => {
    const prodForbidden: Array<{ name: string; regex: RegExp }> = [
      { name: "relative_src_import", regex: new RegExp("\\.\\./\\.\\./src|\\.\\./\\.\\./\\.\\./src", "u") },
      { name: "kernel_pkg_import", regex: new RegExp("@ame/" + "kernel", "u") },
      { name: "docs_ip_ref", regex: new RegExp("docs/" + "IP", "u") },
      { name: "patent_id", regex: new RegExp("KR-" + "PAT-", "u") },
      { name: "private_cognition_route", regex: new RegExp("/v1/" + "cognition/", "u") },
      { name: "static_private_key", regex: new RegExp("-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?" + "PRIVATE KEY-----", "u") },
    ];
    const testForbidden: Array<{ name: string; regex: RegExp }> = [
      { name: "relative_src_import", regex: new RegExp("\\.\\./\\.\\./src|\\.\\./\\.\\./\\.\\./src", "u") },
      { name: "kernel_pkg_import", regex: new RegExp("@ame/" + "kernel", "u") },
      { name: "docs_ip_ref", regex: new RegExp("docs/" + "IP", "u") },
      { name: "patent_id", regex: new RegExp("KR-" + "PAT-", "u") },
      { name: "private_cognition_route", regex: new RegExp("/v1/" + "cognition/", "u") },
      {
        name: "real_static_private_key_block",
        regex: new RegExp("-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?" + "PRIVATE KEY-----\\r?\\n[A-Za-z0-9+/=]{20,}", "u"),
      },
    ];

    const { files, violations } = collectFilesAndViolations(PLUGIN_ROOT);
    for (const file of files) {
      const rel = relative(PLUGIN_ROOT, file).replaceAll("\\", "/");
      const rawText = readFileSync(file, "utf8");
      const allowedSiblingImport = `from "${"../".repeat(3)}src/index.js";`;
      const text =
        rel === "packages/openclaw-ame-memory/test/openclaw-ame-memory.test.ts"
          ? rawText.replace(allowedSiblingImport, 'from "<standalone-root>/src/index.js";')
          : rawText;
      const rules = rel.startsWith("test/") || rel.startsWith("packages/openclaw-ame-memory/test/")
        ? testForbidden
        : prodForbidden;
      for (const rule of rules) {
        if (rule.regex.test(text)) {
          violations.push(`${rel}: matched ${rule.name}`);
        }
      }
      for (const ip of findGlobalIpv4Literals(text)) {
        violations.push(`${rel}: globally_routable_ipv4 (${ip})`);
      }
    }
    assert.deepEqual(violations, [], `Confidentiality scan violations:\n${violations.join("\n")}`);
  });
});
