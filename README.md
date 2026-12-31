# @ame/openclaw-ame (MIT)

**Audit the wrapper; verify the erasure receipt.**

Zero-dependency OpenClaw plugin for **Artificial Mind Engine (AME)** targeting verified `openclaw/openclaw @ 516d08f` plugin contracts.

- **Zero runtime npm dependencies** (pure Node 22+ built-ins: `fetch`, `node:crypto`).
- **Zero local SQLite or secondary memory store** — all persistent memory and selective D3 erasure live exclusively in AME Stateful `/v1/minds/*`.
- **Two operating modes**:
  - **Mode 1 (`safety_sidecar`, default — `openclaw.plugin.json`)**: non-exclusive safety sidecar (`before_prompt_build` append-only directives, fail-closed `before_tool_call` with `blockReason`, `registerNodeInvokePolicy`, `message_sending`, `reply_payload_sending`, `ame_status`, `ame_doctor`). Strictly refuses `ame_forget_selective` to prevent coexistence memory leakage.
  - **Mode 2 (`exclusive_memory`, opt-in — `@ame/openclaw-ame-memory` / `packages/openclaw-ame-memory/openclaw.plugin.json`, legacy `openclaw.memory.plugin.json`)**: declares `"kind": "memory"` and registers `api.registerMemoryCapability({ providerRuntime, recallToolNames: ["ame_memory_recall"], providerFlushPlanResolver })`, plus `ame_memory_recall`, `ame_memory_store`, `ame_forget_selective` (monotonic `revocationEpoch` fence + optional Ed25519 receipt verification), `ame_verify_receipt`, and `agent_end` serialized writeback (skipping incognito sessions and dropping stale writes after D3 delete). Does not claim OpenClaw's context-engine slot; pair with `lossless-claw` if you need context compaction.

## Verified Manifest Layout

- `openclaw.plugin.json` — Mode 1 non-exclusive manifest (`id: "ame"`, `configSchema` only; **no** `main`/`entry`, `hooks`, `slots`, or `kind: "memory"`).
- `packages/openclaw-ame-memory/openclaw.plugin.json` — Canonical Mode 2 opt-in exclusive slot manifest (`id: "ame-memory"`, `kind: "memory"`, `categories: ["memory"]`, `contracts.tools`, `contracts.conversationAccess: ["read"]`, packaged separately as `@ame/openclaw-ame-memory` with `./dist/index.js`).
- `openclaw.memory.plugin.json` — Legacy Mode 2 exclusive slot manifest (`id: "ame"`, `kind: "memory"`).
- `package.json` — Single entrypoint declared under `"openclaw": { "extensions": ["./dist/index.js"], "compat": { "pluginApi": ">=2026.12.0" } }`.

## Trust & Verification CLI (`openclaw-ame`)

Zero-dependency Node 22+ CLI bundled with `@ame/openclaw-ame`:

```powershell
# Run the 4-stage zero-network Trust Proof on an ephemeral loopback mock gateway
openclaw-ame verify-kit --json

# Inspect exact outbound requests without making any network calls (redacted auth)
openclaw-ame doctor --base-url https://your-ame-host.example --print-request-plan --json

# Verify a D3 erasure receipt offline using Ed25519 (rejects private keys)
openclaw-ame verify-receipt --receipt-file receipt.json --public-key-file pub.pem --offline --json

# Export memories (JSONL or Markdown, paginated <= 200/page with truncation warning)
openclaw-ame export --format jsonl --output memories.jsonl --limit 500 --base-url https://your-ame-host.example

# Print deterministic slot activation plan (pairs with lossless-claw)
openclaw-ame setup-plan --current-memory-slot memory-core --activate-memory --json

# Start a loopback-only mock gateway (refuses 0.0.0.0 / non-loopback hosts)
openclaw-ame mock-gateway --host 127.0.0.1 --port 0 --once-info --json
```

Additional commands: `status`, `consolidate`, `health-lint`.

## Build & Test

From the repository root (with Node 22+, `typescript`, `tsx`, and `@types/node` available):

```powershell
npx tsc -p tsconfig.json --noEmit
npx tsc -p packages/openclaw-ame-memory/tsconfig.json --noEmit
npx tsx --test test/openclaw-ame.test.ts test/phase0-host-contract.test.ts test/phase1-core.test.ts test/phase2-boosters.test.ts test/phase3-trust-kit.test.ts packages/openclaw-ame-memory/test/openclaw-ame-memory.test.ts
```

Or build `dist/` for both packages:

```powershell
npx tsc -p tsconfig.json
npx tsc -p packages/openclaw-ame-memory/tsconfig.json
```

## Configuration

| Option | Env Fallback | Default | Description |
| --- | --- | --- | --- |
| `baseUrl` | `AME_BASE_URL` | `http://127.0.0.1:8090` | HTTPS URL or explicit loopback HTTP only (SSRF-hardened). |
| `apiKey` | `AME_API_KEY` | — | AME tenant API key or env `SecretRef` (`{ source: "env", provider?, id }`, `{ source: "env", key }`, or `{ $secretRef: "env:VAR" }`). Throws if a referenced env var is unset; never logged or echoed. |
| `mindId` | `AME_MIND_ID` | `default-openclaw-mind` | Target AME mind ID. |
| `mode` | `AME_OPENCLAW_MODE` | `safety_sidecar` | `safety_sidecar` (Mode 1) or `exclusive_memory` (Mode 2). |
| `memoryBackend` | — | `false` | Set `true` when another memory backend coexists; strictly refuses AME writes and selective erasure. |
| `fastRecallTimeoutMs` | — | `1200` | Timeout in ms for fast memory recall (no rerank or neighbor expansion). |
| `deepRecallTimeoutMs` | — | `3500` | Timeout in ms for deep recall, memory ingest, batch ingest, list, and `getMind`. |
| `safetyTimeoutMs` | — | `3000` | Timeout in ms for safety, health, readyz, and revoke calls (clamped to `<= 14000` ms even when falling back to legacy `timeoutMs`). |
| `timeoutMs` | — | `5000` | Legacy fallback per-request timeout in ms when split timeouts are unset. |
| `piiMaskingMode` | — | `block` | Mode for tool/node egress checks (`off`/`audit`/`mask`/`block`). |
| `outboundPiiMaskingMode` | — | `mask` | Mode for `message_sending` / `reply_payload_sending`. |
| `failClosedToolCalls` | — | `true` | Block tool calls and `node.invoke` if AME fails/times out. |
| `failClosedOutbound` | — | `true` | Return `{ cancel: true }` inside plugin if AME fails/times out. |
| `receiptPublicKeyPem` | `AME_RECEIPT_PUBLIC_KEY_PEM` | — | Optional Ed25519 SPKI public key PEM string for offline receipt verification (no SecretRef, no private keys). |
| `receiptExpectedKeyId` | `AME_RECEIPT_KEY_ID` | — | Optional expected keyId for receipt verification. |

## Data Flow & Hosted Free Disclosure

**Hosted Free is NOT local-first.** When configured against a hosted AME gateway, prompts, safety/egress inspection payloads, and stored memories are transmitted to AME servers over HTTPS. Self-hosted loopback HTTP (`127.0.0.1`, `localhost`, `::1`) is allowed only when explicitly configured for local development.

## Documentation & Ecosystem Guides

- [SKILL.md](./SKILL.md) — Mode 1 / Mode 2 operator and skill guide.
- [docs/LOSSLESS-CLAW-PAIRING.md](./docs/LOSSLESS-CLAW-PAIRING.md) — Orthogonal `memory` (`ame-memory`) + `contextEngine` (`lossless-claw`) slot pairing, backup, and rollback guide.
- [docs/CLAWHUB-SUBMISSION.md](./docs/CLAWHUB-SUBMISSION.md) — ClawHub listing metadata, manifest verification matrix, and zero-network reviewer audit packet.
- [Artificial Mind Engine](https://github.com/bearrhee/artificial-mind-engine) — Upstream gateway & reproducible anti-vanity evaluation harness (`PLUGIN-BENCHMARK.md`, `self-run` methodology).

## Security Boundaries

Automated checks, ClawScan results, or plugin catalog listings are **not** a security guarantee. Operators remain responsible for reviewing configured endpoints, API keys, `toolAuthority` policies, and data residency requirements.

See [SECURITY-BOUNDARIES.md](./SECURITY-BOUNDARIES.md) for verified upstream bypasses (`deliver-hooks.ts` fail-open, Codex `write_stdin` without `tools.deny: ["process"]`, `node.invoke`), experimental SDK pinning, ClawHub/ClawScan non-certification disclaimer, and the Meta Hermes JS (`32.87 MB`) vs Nous Hermes Agent note.

## License

MIT
