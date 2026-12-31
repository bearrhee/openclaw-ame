# AME Exclusive Memory (`@ame/openclaw-ame-memory`) Skill Guide

Canonical **Mode 2 (`exclusive_memory`)** OpenClaw memory slot plugin (`id: "ame-memory"`, `kind: "memory"`), backed solely by **Artificial Mind Engine (AME)** Stateful `/v1/minds/*`.

- Zero local SQLite, vector store, or filesystem memory cache.
- Zero external third-party runtime dependencies (delegates runtime logic to sibling `@ame/openclaw-ame`).
- Ignores `AME_OPENCLAW_MODE` so a companion Mode 1 `ame` (`safety_sidecar`) plugin can run alongside `ame-memory` without mode bleed.
- Never activate `ame` in `exclusive_memory` mode at the same time as `ame-memory`.

## Registered Tools

All memory and verification tools enforce `toolAuthority` checks when provided by the host.

| Tool | Purpose & Key Guardrails |
| --- | --- |
| `ame_memory_recall` | Searches persistent memories in AME `/v1/minds/*` (`query`, optional `limit` 1–50, `category`, `includeRevoked`). |
| `ame_memory_store` | Stores a memory (`content`, optional `summary`, `speaker`, `category`, `tags`, `salience`, `idempotencyKey`) under the per-mind queue and host-bound `revocationEpoch` fence. Drops stale writes with `stale_revocation_epoch` or `missing_turn_epoch`. |
| `ame_forget_selective` | Performs D3 selective erasure (`memoryId`, optional unpinned `publicKeyPem` / `expectedKeyId`). Synchronously bumps the mind's `revocationEpoch` before queuing deletion so queued stale writes cannot resurrect erased memories. Refuses overrides when `receiptPublicKeyPem` / `receiptExpectedKeyId` are pinned in config. |
| `ame_verify_receipt` | Verifies a signed erasure receipt envelope offline via Ed25519 (`node:crypto`; rejects private keys and pinned-key overrides) or remotely via AME for non-Ed25519 algorithms. |
| `ame_checkpoint_save` | Saves and read-back verifies a structured v2 compaction checkpoint (`goal`, optional `constraints`, `decisions`, `openTasks`, `verifiedArtifacts`, `rejectedHypotheses`, `nextActions`, `checkpointId`, `orgEnforceSafety`) with pre-write egress safety (`preWriteEgressCheck`) and host-bound `revocationEpoch` fencing. Returns `action: "block"` on unverified checkpoint when `orgEnforceSafety: true`. |
| `ame_record_experience` | Records a structured subtask experience card (`condition`, `actionSummary`, `resolution`, `provenance` in `test_verified` \| `tool_observed` \| `untrusted_external`) under `episodic_procedure` with pre-write egress checks and `revocationEpoch` fencing. Model-invoked `user_confirmed` provenance is strictly refused (`user_confirmed_requires_host_confirmation`). Untrusted external claims are downgraded to `T0_uncorroborated`. |

Also registers `ame_status` and `ame_doctor` diagnostic commands (aliases: `ame-memory`, `ame-status`, `ame-doctor`).

## Lifecycle & Compaction Behavior

- **Memory capability:** registers `api.registerMemoryCapability({ providerRuntime, recallToolNames: ["ame_memory_recall"], providerFlushPlanResolver })`.
- **`providerFlushPlanResolver`:** returns a `single_writer_batch` flush plan targeting `ame_checkpoint_save` and `ame_memory_store` (`maxDrainMs: 2000`, `checkpointEncoding: "content_serialized_json"`, `claimsContextEngineSlot: false`, `recommendedContextEnginePairing: "lossless-claw"`). Returns `null` when `memoryBackend: true` or when the mind's `revocationEpoch` is unobserved or uncertain.
- **Incognito sessions:** `agent_end` writeback skips sessions marked `incognito: true` or whose `sessionKey` contains segment `incognito`, `ephemeral`, or `private`.
- **Tail-only recall:** recalled memories are appended at the turn tail (budgeted by `recallProfile`: `chat` 800 tokens / `coding` 1400 tokens, capped by `recallMaxTokens <= 1500`) to keep the system prompt prefix invariant.

## Orthogonal `lossless-claw` Pairing

AME sets `claimsContextEngineSlot: false`. Pair cleanly without slot overlap:

- `memory` slot: `ame-memory` (`@ame/openclaw-ame-memory`)
- `contextEngine` slot: `lossless-claw`
- Optional companion sidecar: `ame` (`@ame/openclaw-ame`, `mode: "safety_sidecar"`)

Before changing slots, run `npx --no-install openclaw-ame setup-plan --current-memory-slot <prior> --activate-memory --json` (after installing `@ame/openclaw-ame`, or `npx --package=@ame/openclaw-ame openclaw-ame ...`) to record `previousMemorySlot` for rollback. See [LOSSLESS-CLAW-PAIRING.md](../../docs/LOSSLESS-CLAW-PAIRING.md).

## Coexistence Refusal (`memoryBackend: true`)

If another durable memory backend coexists alongside AME, set `memoryBackend: true`. In coexisting mode, `ame_memory_store`, `ame_forget_selective`, `ame_checkpoint_save`, and `ame_record_experience` all refuse execution with `refused_in_coexisting_memory_backend_mode`, and `providerFlushPlanResolver` returns `null`, preventing coexistence leakage and false erasure claims.

## `SecretRef` & Key Boundaries

- **`apiKey` only:** accepts a plain string or an env `SecretRef` (`{ source: "env", provider?, id }`, `{ source: "env", key }`, or `{ $secretRef: "env:AME_API_KEY" }`). Throws if the referenced env var is unset; never logged or echoed.
- **`receiptPublicKeyPem`:** plain Ed25519 SPKI **public key** PEM string **only**. `SecretRef` objects and PEM private keys are strictly rejected.
- **Split timeouts:** `fastRecallTimeoutMs` (`1200`), `deepRecallTimeoutMs` (`3500`), `safetyTimeoutMs` (`3000`, strictly `<= 14000` ms below OpenClaw's 15s hook limit).

## Data Flow Disclosure (Hosted Free)

**Hosted Free is NOT local-first.** When configured against a hosted AME gateway, prompts, safety/egress inspection payloads, compaction checkpoints, and stored memories are transmitted to AME servers over HTTPS. Self-hosted loopback HTTP (`127.0.0.1`, `localhost`, `::1`) is allowed only when explicitly configured for local development.

## Security Review Disclaimer

Automated checks, ClawScan results, or ClawHub / plugin catalog listings are **not** a security guarantee. Operators remain responsible for reviewing configured endpoints, API keys, `toolAuthority` policies, external copy boundaries, and data residency requirements before enabling this plugin. See [SECURITY-BOUNDARIES.md](../../SECURITY-BOUNDARIES.md) and [CLAWHUB-SUBMISSION.md](../../docs/CLAWHUB-SUBMISSION.md).
