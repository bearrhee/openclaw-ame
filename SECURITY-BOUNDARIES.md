# Security Boundaries & Known Upstream Limitations

This document records the verified security boundaries, non-guarantees, and upstream limitations of `@ame/openclaw-ame` when paired with `openclaw/openclaw @ 516d08f`.

## 1. Zero Local Memory Store

- This plugin contains **no SQLite database, no local vector store, no filesystem memory cache, and zero runtime npm dependencies**.
- All persistent memory and selective D3 erasure live exclusively in **AME Stateful `/v1/minds/*`**.
- The plugin keeps only bounded in-process ephemeral maps:
  - AME-sealed opaque session safety tokens (`ams1.*`, max 1,024 entries) to link `turn-directives` → `reply-check`.
  - Last user prompt text per session (max 1,024 entries) for current-turn `reply-check`.
  - Per-mind `revocationEpoch` fence counters and serialized promise queues.

## 2. Mode 1 vs Mode 2 Selective Erasure Boundary

- **Mode 1 (`safety_sidecar`, default, `openclaw.plugin.json`)**:
  - Does **not** claim OpenClaw's exclusive memory slot (`kind: "memory"` is omitted).
  - Because coexisting memory plugins (including OpenClaw built-in memory) can retain independent copies outside AME authority, **`ame_forget_selective` is strictly refused** with `exclusive_memory_mode_required` to prevent false erasure claims (coexistence leakage).
- **Mode 2 (`exclusive_memory`, opt-in, `openclaw.memory.plugin.json`)**:
  - Registers via `api.registerMemoryCapability({ providerRuntime, recallToolNames: ["ame_memory_recall"] })`.
  - `ame_forget_selective` synchronously bumps the mind's monotonic `revocationEpoch` before queuing the D3 `DELETE /v1/minds/{mindId}/memories/{memoryId}` call, guaranteeing that already-queued stale `agent_end` writes captured at an earlier epoch are **dropped** and cannot resurrect erased memories.
  - Incognito/ephemeral/private sessions (`ctx.incognito === true` or `ctx.sessionKey` segment matching `incognito`, `ephemeral`, or `private`) are skipped by `agent_end`.

## 3. Verified OpenClaw Upstream Bypasses & Limits (`openclaw/openclaw @ 516d08f`)

1. **`message_sending` fails open on timeout/error inside OpenClaw `deliver-hooks.ts`**:
   - This plugin catches internal AME errors and explicitly returns `{ cancel: true, cancelReason: ... }` when `failClosedOutbound` is enabled (default `true`).
   - However, if OpenClaw's host hook runner itself hits an external timeout or uncaught exception inside `deliver-hooks.ts`, upstream OpenClaw **fails open** and delivers the message. Set `timeoutMs` comfortably below the host hook timeout.
2. **Direct Gateway `node.invoke` RPC bypasses `before_tool_call`**:
   - Calls routed straight to Gateway `node.invoke` do not trigger `before_tool_call`.
   - This plugin mitigates the bypass by registering `api.registerNodeInvokePolicy?.(policy)` to run the exact same fail-closed AME egress check. Operators must run an OpenClaw build that enforces `registerNodeInvokePolicy`.
3. **Codex `write_stdin` bypass unless `tools.deny: ["process"]`**:
   - Interactive stdin injection via process/Codex `write_stdin` can bypass tool-call argument inspection.
   - Unless your security policy explicitly denies interactive process control, add `tools.deny: ["process"]` in your OpenClaw configuration.
4. **Experimental SDK Version Pinning**:
   - The manifest pins `openclaw.compat.pluginApi: ">=2026.12.0"` against verified contracts at `openclaw/openclaw @ 516d08f`.
   - Upstream hook shapes (notably `before_tool_call` returning `blockReason`, `registerMemoryCapability`, and `reply_payload_sending`) may evolve across minor/nightly releases. Pin OpenClaw versions in production and run `ame_doctor` after upgrades.
5. **External Copy Boundary (D3 Erasure Scope)**:
   - AME D3 revocation and Ed25519 erasure receipts attest only to AME-controlled storage and recall (`kernel_recall_zero_residual`).
   - Copies already exported outside AME control — including downstream LLM context windows, third-party model provider logs, user chat transcripts, or caller-retained exports — are outside kernel erasure authority.
6. **SSRF & Secret Handling**:
   - `normalizeAmeBaseUrl` enforces HTTPS or explicit loopback (`127.0.0.1`, `::1`, `localhost`) only, blocks embedded credentials, private/reserved IPv4 & IPv6 literals, obfuscated numeric IPs, cloud metadata endpoints, and uses `redirect: "error"`.
   - API keys, Bearer tokens, `sk-*` secrets, and opaque `ams1.*` tokens are redacted from all error strings, logs, status snapshots, and `ame_doctor` output.
   - Offline Ed25519 receipt verification (`verifyErasureReceiptEd25519`) strictly rejects PEM private keys.

## 4. Non-Certification Disclaimer

- **ClawHub / ClawScan**: This package is **not** certified, audited, or endorsed by ClawHub or ClawScan. Evaluate it under your own threat model and security review process before production deployment.

## 5. Terminology Note: Meta Hermes JS vs Nous Hermes Agent

- **Meta Hermes JS** (`32.87 MB` JS engine/runtime) is an unrelated JavaScript runtime artifact and must not be confused with **Nous Hermes Agent** (an LLM agent harness). `@ame/openclaw-ame` targets OpenClaw only and does not bundle Hermes JS or Nous Hermes Agent dependencies.
