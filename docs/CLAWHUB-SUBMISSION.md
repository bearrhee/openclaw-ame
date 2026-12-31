# ClawHub Submission & Reviewer Audit Packet

Ready-to-submit listing metadata, manifest verification matrix, and zero-network audit steps for both AME OpenClaw packages:

- **`@ame/openclaw-ame`** — Mode 1 non-exclusive safety sidecar (`id: "ame"`)
- **`@ame/openclaw-ame-memory`** — Mode 2 exclusive memory slot provider (`id: "ame-memory"`, `kind: "memory"`)

## 1. Listing Summary Copy

### Package A — `@ame/openclaw-ame` (`id: "ame"`, Mode 1 default)

- **Display Name:** AME Safety & Memory (Mode 1 Safety Sidecar)
- **Short Summary:** Zero-dependency MIT OpenClaw safety sidecar backed by Artificial Mind Engine (AME). Adds append-only turn directives, fail-closed tool/`node.invoke` egress checks, outbound reply/payload checks, and the `openclaw-ame` verification CLI without claiming OpenClaw's memory or context-engine slot.
- **License:** MIT
- **Primary Entrypoint:** `./dist/index.js` (`bin`: `openclaw-ame` → `./dist/cli.js`)

### Package B — `@ame/openclaw-ame-memory` (`id: "ame-memory"`, Mode 2 opt-in)

- **Display Name:** AME Exclusive Memory
- **Short Summary:** Canonical MIT OpenClaw exclusive memory plugin (`kind: "memory"`) backed solely by AME Stateful `/v1/minds/*`. Provides cross-session recall, monotonic `revocationEpoch` fencing for D3 selective erasure, offline Ed25519 receipt verification, read-back compaction checkpoints, and orthogonal pairing with `lossless-claw` (`claimsContextEngineSlot: false`).
- **License:** MIT
- **Primary Entrypoint:** `./dist/index.js`

## 2. Manifest & Metadata Verification Table

| Field | `@ame/openclaw-ame` (`openclaw.plugin.json`) | `@ame/openclaw-ame-memory` (`openclaw.plugin.json`) |
| --- | --- | --- |
| `id` | `"ame"` | `"ame-memory"` |
| `version` (`package.json`) | `"0.2.1"` | `"0.2.1"` |
| `license` | `"MIT"` | `"MIT"` |
| `engines.node` | `">=22"` | `">=22"` |
| `openclaw.extensions` | `["./dist/index.js"]` | `["./dist/index.js"]` |
| `openclaw.build.openclawVersion` | `">=2026.12.0"` | `">=2026.12.0"` |
| `openclaw.compat.pluginApi` | `">=2026.12.0"` | `">=2026.12.0"` |
| `kind` | *(omitted — non-exclusive)* | `"memory"` |
| `categories` | *(omitted)* | `["memory"]` |
| `commandAliases` | `["ame", "ame-status", "ame-doctor"]` | `["ame-memory", "ame-status", "ame-doctor"]` |
| `contracts.tools` | *(omitted — non-exclusive sidecar)* | `ame_memory_recall`, `ame_memory_store`, `ame_forget_selective`, `ame_verify_receipt`, `ame_checkpoint_save`, `ame_record_experience` |
| `contracts.conversationAccess` | *(omitted)* | `["read"]` |
| `claimsContextEngineSlot` *(runtime / CLI only — not a manifest field)* | `false` (reported in runtime `providerFlushPlanResolver` & CLI `status` output) | `false` (reported in runtime `providerFlushPlanResolver` & CLI `status` output; pairs with `lossless-claw`) |
| `main` / `entry` / `hooks` / `slots` in manifest | *(none — schema only)* | *(none — schema only)* |
| `apiKey` `SecretRef` | Yes (`uiHints.apiKey.secretRef: true`, env `SecretRef` accepted) | Yes (`uiHints.apiKey.secretRef: true`, env `SecretRef` accepted) |
| `receiptPublicKeyPem` `SecretRef` | No (`sensitive: false`, `secretRef: false`, plain SPKI public key string only) | No (`sensitive: false`, `secretRef: false`, plain SPKI public key string only) |
| Runtime `dependencies` | `{}` (zero runtime npm dependencies) | `{ "@ame/openclaw-ame": "^0.2.1" }` (sibling package only; zero external third-party runtime dependencies) |
| Packaged `files` | `dist`, `openclaw.plugin.json`, `openclaw.memory.plugin.json`, `SKILL.md`, `README.md`, `SECURITY-BOUNDARIES.md`, `LICENSE`, `docs` | `dist`, `openclaw.plugin.json`, `README.md`, `SKILL.md`, `LICENSE` |

> Legacy manifest `openclaw.memory.plugin.json` (`id: "ame"`, `kind: "memory"`) remains bundled inside `@ame/openclaw-ame` for backwards compatibility. Do not activate it simultaneously with `@ame/openclaw-ame-memory`.

## 3. Zero-Network Reviewer Audit (1-Command Checks)

All reviewer commands below run locally with **0 bytes of external network egress** and do not require an API key or remote AME account. After installing `@ame/openclaw-ame`, run with `npx --no-install openclaw-ame` (or `npx --package=@ame/openclaw-ame openclaw-ame` without pre-installing; never invoke the unscoped binary without `--no-install` or `--package=@ame/openclaw-ame`):

```bash
# 1. Run the 4-stage Trust Proof on an ephemeral loopback mock gateway (0 B egress)
npx --no-install openclaw-ame verify-kit --json

# 2. Print exact outbound doctor requests without sending any network call (redacted auth)
npx --no-install openclaw-ame doctor --base-url https://your-ame-host.example --print-request-plan --json

# 3. Verify loopback-only mock gateway binding (refuses 0.0.0.0 / non-loopback hosts)
npx --no-install openclaw-ame mock-gateway --host 127.0.0.1 --port 0 --once-info --json

# 4. Verify a signed D3 erasure receipt offline via Ed25519 (rejects private keys)
npx --no-install openclaw-ame verify-receipt --receipt-file receipt.json --public-key-file pub.pem --offline --json

# 5. Verify deterministic orthogonal slot plan and backup tracking (0 network calls)
npx --no-install openclaw-ame setup-plan --current-memory-slot memory-core --activate-memory --json
```

Expected highlights:

- `verify-kit --json` returns `"ok": true`, `"networkEgressBytes": 0`, `"loopbackOnly": true`, and passing results for all 4 stages:
  1. `prefixCacheInvariance` (5 turns, unique system prefix hash count `1`)
  2. `d3ErasureAndEd25519Receipt` (`recallResidue: 0`, `staleWriteDropped: true`, `receiptValid: true`)
  3. `poisoningAndEgressGuard` (`epistemicTier: "T0_uncorroborated"`, `egressToolBlocked: true`)
  4. `compactionSurvivalReadBack` (`verified: true`, all 4 fields restored)
- `doctor --print-request-plan --json` returns `"networkCalls": 0` and redacts `authorization` headers as `"Bearer [REDACTED]"`.
- `verify-receipt --offline` uses Node 22+ `node:crypto` only and rejects PEM private keys with `private_key_rejected`.

## 4. Data Flow & Hosted Free Disclosure

**Hosted Free is NOT local-first.**

| Deployment Target | Network Egress | What Leaves the Host |
| --- | --- | --- |
| Loopback mock / local self-host (`127.0.0.1`, `localhost`, `::1`) | Local loopback only (`0 B` external egress) | Stays on the local host when pointed strictly at loopback. |
| Hosted Free / remote AME gateway (HTTPS) | External HTTPS to AME servers | Prompts, safety/egress inspection payloads, compaction checkpoints, and stored memories are sent to AME servers over HTTPS. |
| Self-hosted remote AME gateway (HTTPS) | HTTPS to operator's own server | Same payloads sent only to the operator-configured HTTPS endpoint. |

Additional storage and secret boundaries:

- Zero local SQLite, zero local vector store, zero filesystem memory cache.
- Bound in-process ephemeral maps only (sealed `ams1.*` safety tokens, last user prompt per session, per-mind `revocationEpoch` fence counters).
- SSRF-hardened `normalizeAmeBaseUrl`: requires HTTPS or explicit loopback HTTP; rejects private/reserved/metadata IPs, embedded credentials, obfuscated numeric IPs, and HTTP redirects (`redirect: "error"`).
- API keys, Bearer tokens, and opaque `ams1.*` tokens are redacted from logs, errors, `ame_status`, and `ame_doctor` output.

## 5. Reproducible Benchmark Reference (`self-run`)

See `PLUGIN-BENCHMARK.md` in [bearrhee/artificial-mind-engine](https://github.com/bearrhee/artificial-mind-engine) for the 6-stage anti-vanity evaluation harness (`plugin_benchmark.mjs`).

> **Self-Run Disclosure:** Benchmark outputs are **self-run measurements** (`self_run_deterministic_mock` or `self_run_live_gateway`), NOT independent third-party replications. Only frozen synthetic fixtures are used, and synthetic cost estimates are reference-rate calculations rather than vendor invoices.

## 6. Non-Guarantee Disclaimer & Known Boundaries

- **ClawScan / ClawHub listing is NOT a security guarantee.** Passing automated scans, catalog checks, or listing review does not certify, audit, or guarantee the security of this plugin or any connected AME gateway. Operators remain responsible for evaluating their own threat model, configured endpoints, API keys, `toolAuthority` policies, and data residency rules.
- See [SECURITY-BOUNDARIES.md](../SECURITY-BOUNDARIES.md) for documented upstream OpenClaw limits (`deliver-hooks.ts` fail-open on host timeout/uncaught error, direct `node.invoke` RPC bypass mitigated via `registerNodeInvokePolicy`, Codex `write_stdin` requiring `tools.deny: ["process"]`, experimental SDK pinning, and external-copy D3 erasure scope).
- See [LOSSLESS-CLAW-PAIRING.md](./LOSSLESS-CLAW-PAIRING.md) for orthogonal slot pairing with `lossless-claw` and `previousMemorySlot` rollback instructions.
