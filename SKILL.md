# AME OpenClaw Plugin Skill Guide

This package provides two operating modes backed by Artificial Mind Engine (AME) over HTTP with zero runtime dependencies.

## Operating Modes

- **Mode 1 (`ame`, `safety_sidecar`)** — manifest: `openclaw.plugin.json`
  - Non-exclusive safety sidecar.
  - Registers append-only `before_prompt_build` directives, fail-closed `before_tool_call` and `node.invoke` egress checks, outbound `message_sending` / `reply_payload_sending` checks, and `session_end` cleanup.
  - Does **not** register an exclusive memory slot and strictly refuses `ame_forget_selective` to prevent coexistence memory leakage.
- **Mode 2 (`ame-memory`, `exclusive_memory`)** — sibling package `@ame/openclaw-ame-memory` (`packages/openclaw-ame-memory/openclaw.plugin.json`)
  - Exclusive memory provider backed solely by AME `/v1/minds/*` endpoints.
  - Adds `ame_memory_recall`, `ame_memory_store`, `ame_forget_selective`, and `ame_verify_receipt` with revocation epoch fencing and offline Ed25519 receipt verification.
  - Legacy manifest `openclaw.memory.plugin.json` (`id: "ame"`) remains included for backwards compatibility.
  - Never activate `ame` in `exclusive_memory` mode at the same time as `ame-memory`.

## Orthogonal `lossless-claw` Pairing

AME does **not** claim OpenClaw's `context-engine` slot (`claimsContextEngineSlot: false`). Pair both cleanly:

- `memory` slot: `ame-memory`
- `contextEngine` slot: `lossless-claw`

## Setup & `previousMemorySlot` Backup

Use `buildOpenClawSetupPlan({ currentMemorySlot, activateMemoryPlugin, activePlugins })` before changing slots:

1. Records `previousMemorySlot` so operators can restore the prior memory slot during rollback.
2. Selects `packages/openclaw-ame-memory/openclaw.plugin.json` (`pluginId: "ame-memory"`, `@ame/openclaw-ame-memory`).
3. Refuses activation if `ame` is already active in `exclusive_memory` mode alongside `ame-memory`.

If an external memory backend coexists alongside AME, set `memoryBackend: true` to strictly refuse memory persistence and selective erasure (`refused_in_coexisting_memory_backend_mode`).

## Key & Configuration Boundaries

- `apiKey`: accepts a plain string or an env `SecretRef` (`{ source: "env", key: "AME_API_KEY" }` or `{ $secretRef: "env:AME_API_KEY" }`). Never logged or echoed.
- `receiptPublicKeyPem`: plain Ed25519 SPKI public key string **only** (`SecretRef` objects and private key material are rejected).
- Split timeouts default to `fastRecallTimeoutMs: 1200`, `deepRecallTimeoutMs: 3500`, and `safetyTimeoutMs: 3000` (strictly below OpenClaw's 15s hook limit).
- Command aliases: `ame`, `ame-status`, `ame-doctor`.

## Data Flow Disclosure (Hosted Free)

**Hosted Free is NOT local-first.** When connected to a hosted AME gateway, prompts, safety/egress inspection payloads, and stored memories are transmitted to AME servers over HTTPS. Self-hosted loopback HTTP (`127.0.0.1`, `localhost`, `::1`) is supported only when explicitly configured for local development.

## Security Review Disclaimer

Automated checks, ClawScan results, or plugin catalog listings are **not** a security guarantee. Operators remain responsible for reviewing configured endpoints, API keys, `toolAuthority` policies, and data residency requirements before enabling this plugin.
