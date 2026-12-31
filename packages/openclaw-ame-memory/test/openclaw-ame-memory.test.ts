import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  createAmeMemoryPlugin,
  type MemoryCapabilityRegistration,
  type OpenClawPluginApi,
  type RegisteredTool,
} from "../../../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = resolve(__dirname, "..");

function readJson(relPath: string): Record<string, unknown> {
  return JSON.parse(readFileSync(resolve(PKG_ROOT, relPath), "utf8")) as Record<string, unknown>;
}

describe("@ame/openclaw-ame-memory sibling package", () => {
  it("exposes canonical root openclaw.plugin.json (id: ame-memory, kind: memory)", () => {
    const manifest = readJson("openclaw.plugin.json");
    assert.equal(manifest.id, "ame-memory");
    assert.equal(manifest.kind, "memory");
    assert.deepEqual(manifest.categories, ["memory"]);
    assert.deepEqual(manifest.commandAliases, ["ame-memory", "ame-status", "ame-doctor"]);
    assert.equal("main" in manifest, false);
    assert.equal("entry" in manifest, false);
    assert.equal("hooks" in manifest, false);
    assert.equal("slots" in manifest, false);

    const contracts = manifest.contracts as { tools?: string[]; conversationAccess?: string[] };
    assert.deepEqual(contracts.tools, [
      "ame_memory_recall",
      "ame_memory_store",
      "ame_forget_selective",
      "ame_verify_receipt",
      "ame_checkpoint_save",
      "ame_record_experience",
    ]);
    assert.deepEqual(contracts.conversationAccess, ["read"]);

    const uiHints = manifest.uiHints as Record<string, Record<string, unknown>>;
    assert.equal(uiHints.apiKey?.sensitive, true);
    assert.equal(uiHints.apiKey?.secretRef, true);
    assert.equal(uiHints.receiptPublicKeyPem?.sensitive, false);
    assert.equal(uiHints.receiptPublicKeyPem?.secretRef, false);

    const schema = manifest.configSchema as {
      properties?: {
        mode?: { default?: string };
        apiKey?: { oneOf?: Array<{ required?: string[]; properties?: Record<string, unknown> }> };
      };
    };
    assert.equal(schema.properties?.mode?.default, "exclusive_memory");
    const hasOfficialEnvRef = (schema.properties?.apiKey?.oneOf ?? []).some(
      (branch) =>
        Array.isArray(branch.required) &&
        branch.required.includes("source") &&
        branch.required.includes("id") &&
        Boolean(branch.properties?.provider),
    );
    assert.equal(hasOfficialEnvRef, true);
  });

  it("validates package.json metadata and src/index.ts re-export", () => {
    const pkg = readJson("package.json");
    assert.equal(pkg.name, "@ame/openclaw-ame-memory");
    assert.equal(pkg.version, "0.2.1");
    assert.equal(pkg.license, "MIT");
    assert.equal(pkg.type, "module");
    assert.equal(pkg.main, "./dist/index.js");
    assert.equal(pkg.types, "./dist/index.d.ts");
    assert.deepEqual(pkg.exports, {
      ".": {
        types: "./dist/index.d.ts",
        default: "./dist/index.js",
      },
    });
    assert.deepEqual(pkg.files, ["dist", "openclaw.plugin.json", "README.md", "SKILL.md", "LICENSE"]);
    const scripts = pkg.scripts as Record<string, string>;
    assert.equal(scripts.prepack, "npm run build");
    const oc = pkg.openclaw as {
      extensions?: string[];
      compat?: { pluginApi?: string };
      build?: { openclawVersion?: string };
    };
    assert.deepEqual(oc.extensions, ["./dist/index.js"]);
    assert.equal(oc.compat?.pluginApi, ">=2026.12.0");
    assert.equal(oc.build?.openclawVersion, ">=2026.12.0");

    const deps = pkg.dependencies as Record<string, string>;
    assert.equal(deps["@ame/openclaw-ame"], "^0.2.1");

    const entrySource = readFileSync(resolve(PKG_ROOT, "src/index.ts"), "utf8");
    assert.match(entrySource, /import\s*\{\s*createAmeMemoryPlugin\s*\}\s*from\s*"@ame\/openclaw-ame"/);
    assert.match(entrySource, /export\s*\{\s*createAmeMemoryPlugin\s*\}/);
    assert.match(entrySource, /export\s+default\s+/);
  });

  it("registers Mode 2 cleanly even when shared AME_OPENCLAW_MODE=safety_sidecar", () => {
    const prevMode = process.env.AME_OPENCLAW_MODE;
    process.env.AME_OPENCLAW_MODE = "safety_sidecar";
    try {
      const tools = new Map<string, RegisteredTool>();
      let cap: MemoryCapabilityRegistration | null = null;
      const api: OpenClawPluginApi = {
        pluginConfig: {
          baseUrl: "http://127.0.0.1:8090",
          mindId: "mind-sibling",
        },
        on() {},
        registerTool(tool) {
          tools.set(tool.name, tool);
        },
        registerMemoryCapability(c) {
          cap = c;
        },
      };

      const plugin = createAmeMemoryPlugin();
      assert.equal(plugin.id, "ame-memory");
      plugin.register(api);

      assert.ok(cap, "ame-memory must register memory capability even when AME_OPENCLAW_MODE=safety_sidecar");
      for (const name of [
        "ame_memory_recall",
        "ame_memory_store",
        "ame_forget_selective",
        "ame_verify_receipt",
        "ame_status",
        "ame_doctor",
      ]) {
        assert.ok(tools.has(name), `expected ${name} to be registered`);
        assert.ok(tools.get(name)?.parameters, `expected ${name}.parameters schema`);
      }
    } finally {
      if (prevMode === undefined) {
        delete process.env.AME_OPENCLAW_MODE;
      } else {
        process.env.AME_OPENCLAW_MODE = prevMode;
      }
    }
  });
});
