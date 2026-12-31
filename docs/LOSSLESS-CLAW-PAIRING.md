# Pairing `ame-memory` with `lossless-claw` (Orthogonal Slots)

This guide explains how to run **AME Exclusive Memory** (`@ame/openclaw-ame-memory`) alongside **`lossless-claw`** without slot conflicts, mode bleed, or coexistence leakage.

## Slot Architecture

OpenClaw separates **persistent cross-session memory** from **in-session context compaction** into two orthogonal slots. AME intentionally sets `claimsContextEngineSlot: false` so it never competes with your context engine.

| OpenClaw Slot | Recommended Plugin | Package / ID | Role |
| --- | --- | --- | --- |
| `memory` | AME Exclusive Memory | `@ame/openclaw-ame-memory` (`id: "ame-memory"`, `kind: "memory"`) | Cross-session persistence in AME `/v1/minds/*`, verified D3 selective erasure, Ed25519 erasure receipts, read-back compaction checkpoints (`ame_checkpoint_save`), and `providerFlushPlanResolver`. |
| `contextEngine` | `lossless-claw` | `lossless-claw` | Lossless in-session DAG context compaction and turn-window management inside OpenClaw. |
| Optional sidecar | AME Safety Sidecar (Mode 1) | `@ame/openclaw-ame` (`id: "ame"`, `mode: "safety_sidecar"`) | Non-exclusive turn directives, fail-closed `before_tool_call` / `node.invoke` egress screening, and outbound `message_sending` / `reply_payload_sending` checks. |

> **Never activate two exclusive AME memory plugins at once.** Keep `ame` in `safety_sidecar` (Mode 1) mode (or disabled) whenever `ame-memory` occupies the `memory` slot. The `@ame/openclaw-ame-memory` package ignores `AME_OPENCLAW_MODE` so both packages can run side by side without mode bleed.

## Why Both Slots Complement Each Other

- **`lossless-claw` (`contextEngine`)** compresses long in-session conversations into a lossless DAG so active sessions stay within the model's context window without dropping working details.
- **`ame-memory` (`memory`)** governs durable, cross-session state outside the session window:
  - **D3 selective erasure with monotonic epoch fencing:** `ame_forget_selective` synchronously advances the per-mind `revocationEpoch` before queuing deletion, dropping stale pre-delete writes so erased facts are not resurrected.
  - **Cryptographic erasure receipts:** verifies signed Ed25519 erasure receipts offline via `ame_verify_receipt` or `openclaw-ame verify-receipt --offline`.
  - **Read-back compaction checkpoints:** before compaction runs, `providerFlushPlanResolver` emits a `single_writer_batch` flush plan targeting `ame_checkpoint_save` and `ame_memory_store` (`maxDrainMs: 2000`, `checkpointEncoding: "content_serialized_json"`). `ame_checkpoint_save` stores and reads back structured v2 checkpoints (`goal`, `decisions`, `openTasks`, `nextActions`, `verifiedArtifacts`, `constraints`, `rejectedHypotheses`) so critical state survives aggressive compaction.
  - **Tail-only memory injection:** recalled memories are appended in the turn tail rather than rewriting the system prompt prefix, preserving prompt-cache invariance.
  - **Fail-closed safety gates:** pre-write egress checks (`preWriteEgressCheck`, default `true`) and optional `orgEnforceSafety: true` screen checkpoint and experience writes before persistence.

## Step-by-Step Setup (`openclaw-ame setup-plan`)

The `openclaw-ame setup-plan` command is deterministic and makes zero network calls. Run it before modifying your OpenClaw slot configuration.

### 1. Generate the activation plan and capture `previousMemorySlot`

Replace `memory-core` with whichever plugin currently owns your `memory` slot (for example `memory-core` or omit `--current-memory-slot` if none is set):

```bash
npx --no-install openclaw-ame setup-plan --current-memory-slot memory-core --activate-memory --json
```

Example output:

```json
{
  "ok": true,
  "pluginId": "ame-memory",
  "manifestFile": "packages/openclaw-ame-memory/openclaw.plugin.json",
  "packageExport": "@ame/openclaw-ame-memory",
  "entrypoint": "./dist/index.js",
  "previousMemorySlot": "memory-core",
  "targetMemorySlot": "ame-memory",
  "recommendedContextEnginePairing": "lossless-claw",
  "claimsContextEngineSlot": false
}
```

Save the `previousMemorySlot` value (for example `memory-core`) in your operator runbook or config backup before switching slots.

### 2. Verify no dual exclusive-memory conflict

If you run `@ame/openclaw-ame` as a companion safety sidecar, verify your active plugin list explicitly:

```bash
# Allowed: Mode 1 companion alongside ame-memory
npx --no-install openclaw-ame setup-plan \
  --current-memory-slot memory-core \
  --active-plugins ame:safety_sidecar \
  --activate-memory \
  --json

# Refused (exit 1, error: dual_exclusive_memory_conflict):
npx --no-install openclaw-ame setup-plan \
  --current-memory-slot memory-core \
  --active-plugins ame:exclusive_memory \
  --activate-memory \
  --json
```

### 3. Re-run idempotently without losing the backup

When `ame-memory` already occupies the `memory` slot, pass `--previous-memory-slot-backup` so the original slot name is preserved instead of overwritten:

```bash
npx --no-install openclaw-ame setup-plan \
  --current-memory-slot ame-memory \
  --previous-memory-slot-backup memory-core \
  --activate-memory \
  --json
```

### 4. Configure OpenClaw slots and credentials

Mount the plugins into their respective slots (keep `lossless-claw` in `contextEngine`):

- `memory` slot → `ame-memory` (`@ame/openclaw-ame-memory`, manifest `packages/openclaw-ame-memory/openclaw.plugin.json`)
- `contextEngine` slot → `lossless-claw`
- Optional companion → `ame` (`@ame/openclaw-ame`, `mode: "safety_sidecar"`)

Configure `apiKey` with an environment `SecretRef` rather than a literal secret string:

```json
{
  "baseUrl": "https://your-ame-host.example",
  "apiKey": { "source": "env", "id": "AME_API_KEY" },
  "mindId": "default-openclaw-mind",
  "mode": "exclusive_memory",
  "memoryBackend": false,
  "receiptPublicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "recallProfile": "coding",
  "preWriteEgressCheck": true,
  "orgEnforceSafety": false
}
```

#### `SecretRef` and Key Boundaries

- **`apiKey` only:** supports a plain string or env `SecretRef` in any of these forms:
  - `{ "source": "env", "provider": "...", "id": "AME_API_KEY" }` (official OpenClaw `SecretRef`)
  - `{ "source": "env", "key": "AME_API_KEY" }`
  - `{ "$secretRef": "env:AME_API_KEY" }`
  - If the referenced env var is unset, the plugin throws rather than falling back silently. Keys are never logged or echoed.
- **`receiptPublicKeyPem` is NOT a `SecretRef`:** pass a plain Ed25519 SPKI **public key** PEM string only. `SecretRef` objects and PEM private keys are strictly rejected.

### 5. Verify without network traffic before going live

```bash
npx --no-install openclaw-ame verify-kit --json
npx --no-install openclaw-ame doctor --base-url https://your-ame-host.example --print-request-plan --json
npx --no-install openclaw-ame status --base-url https://your-ame-host.example --mode exclusive_memory --json
```

Confirm `status` reports `"claimsContextEngineSlot": false` and `"recommendedContextEngine": "lossless-claw"`.

## Rollback Workflow (`previousMemorySlot`)

To restore your prior memory slot cleanly without losing track of what was active before `ame-memory`:

```bash
npx --no-install openclaw-ame setup-plan \
  --current-memory-slot ame-memory \
  --previous-memory-slot-backup memory-core \
  --activate-memory=false \
  --json
```

This returns `"ok": true` with `"targetMemorySlot": "memory-core"` and `"previousMemorySlot": "memory-core"`. Switch OpenClaw's `memory` slot back to `targetMemorySlot` (`memory-core` or whichever plugin you backed up). Your `lossless-claw` `contextEngine` slot remains untouched.

## Coexistence Safeguard (`memoryBackend: true`)

If an external memory backend coexists alongside AME (so copies can live outside AME revocation authority), set:

```json
{
  "memoryBackend": true
}
```

When `memoryBackend: true` (at plugin config level, during `providerRuntime.open(ctx)`, or per hook context):

- `ame_memory_store`, `ame_forget_selective`, `ame_checkpoint_save`, and `ame_record_experience` strictly refuse execution with `error: "refused_in_coexisting_memory_backend_mode"`.
- `providerFlushPlanResolver` returns `null` so no batch flush plan is scheduled against AME.
- This prevents coexistence leakage and false erasure claims.

> Note: `lossless-claw` occupies the `contextEngine` slot, not a duplicate `memory` slot. Keep `memoryBackend: false` for the standard `ame-memory` + `lossless-claw` pairing, and set `memoryBackend: true` only when a **second memory backend** also retains durable memories outside AME.

## External Copy & Compaction Boundary

- D3 selective erasure and Ed25519 receipts attest strictly to **AME-controlled storage and recall** (`kernel_recall_zero_residual`).
- In-session DAG nodes already captured inside `lossless-claw`, model provider logs, chat transcripts, or caller-retained exports sit outside AME's revocation authority. Reset or prune the active session after sensitive D3 erasures if you need in-session history cleared as well.

## Data Flow & Hosted Free Disclosure

**Hosted Free is NOT local-first.** When configured against a hosted AME gateway, prompts, safety/egress inspection payloads, compaction checkpoints, and stored memories are transmitted to AME servers over HTTPS. Loopback HTTP (`127.0.0.1`, `localhost`, `::1`) is accepted only when explicitly configured for local development or self-hosted loopback testing.

## Security Review Disclaimer

Automated checks, ClawScan results, or ClawHub / plugin catalog listings are **not** a security guarantee. Operators remain responsible for reviewing configured endpoints, API keys, `toolAuthority` policies, upstream OpenClaw hooks, and data residency requirements before production use. See [SECURITY-BOUNDARIES.md](../SECURITY-BOUNDARIES.md) for known upstream limits.
