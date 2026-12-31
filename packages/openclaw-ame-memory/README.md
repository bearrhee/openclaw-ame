# @ame/openclaw-ame-memory (MIT)

**Audit the wrapper; verify the erasure receipt.**

Canonical sibling package providing the **Mode 2 (`exclusive_memory`)** OpenClaw memory slot plugin backed solely by **Artificial Mind Engine (AME)** Stateful `/v1/minds/*`.

This package lives in its own plugin root (`packages/openclaw-ame-memory/`) with its own root `openclaw.plugin.json` (`id: "ame-memory"`, `kind: "memory"`) and single extension entrypoint (`./dist/index.js`). It delegates runtime logic to `@ame/openclaw-ame` and ignores `AME_OPENCLAW_MODE` so companion `ame` (`safety_sidecar`) and `ame-memory` (`exclusive_memory`) can run cleanly together without mode bleed.

## Install & Slot Pairing

- Memory slot: `ame-memory` (`@ame/openclaw-ame-memory`)
- Context engine slot: **`lossless-claw`** (orthogonal pairing — AME sets `claimsContextEngineSlot: false` and does not claim OpenClaw's context-engine slot)
- Optional sidecar companion: `@ame/openclaw-ame` in `safety_sidecar` (Mode 1) mode

If an external memory backend coexists alongside AME, set `memoryBackend: true` to strictly refuse memory writes and selective erasure (`refused_in_coexisting_memory_backend_mode`).

## Configuration

- `apiKey`: plain string or env `SecretRef` (`{ source: "env", provider?, id }`, `{ source: "env", key }`, or `{ $secretRef: "env:VAR_NAME" }`). Never logged or echoed.
- `receiptPublicKeyPem`: plain Ed25519 SPKI public key PEM string **only** (no `SecretRef`, no private keys).
- Command aliases: `ame-memory`, `ame-status`, `ame-doctor`.

## Trust & Verification CLI Quick Commands

Using the `openclaw-ame` CLI from `@ame/openclaw-ame`:

```powershell
openclaw-ame verify-kit --json
openclaw-ame doctor --base-url https://your-ame-host.example --print-request-plan --json
openclaw-ame verify-receipt --receipt-file receipt.json --public-key-file pub.pem --offline --json
openclaw-ame export --format jsonl --output memories.jsonl --limit 500 --base-url https://your-ame-host.example
openclaw-ame setup-plan --current-memory-slot memory-core --activate-memory --json
openclaw-ame mock-gateway --host 127.0.0.1 --port 0 --once-info --json
```

## Documentation & Ecosystem Guides

- [SKILL.md](./SKILL.md) — Mode 2 (`ame-memory`) tool guide, compaction flush plan, coexistence refusal, and key boundaries.
- [LOSSLESS-CLAW-PAIRING.md](../../docs/LOSSLESS-CLAW-PAIRING.md) — Orthogonal `memory` + `contextEngine` (`lossless-claw`) slot pairing, backup, and rollback guide.
- [CLAWHUB-SUBMISSION.md](../../docs/CLAWHUB-SUBMISSION.md) — ClawHub listing metadata and zero-network reviewer audit packet.
- [Artificial Mind Engine](https://github.com/bearrhee/artificial-mind-engine) — Upstream gateway & reproducible anti-vanity evaluation harness (`PLUGIN-BENCHMARK.md`, `self-run` methodology).

## Data Flow & Hosted Free Disclosure

**Hosted Free is NOT local-first.** When configured against a hosted AME gateway, prompts, safety/egress inspection payloads, and stored memories are transmitted to AME servers over HTTPS. Self-hosted loopback HTTP (`127.0.0.1`, `localhost`, `::1`) is allowed only when explicitly configured for local development.

## Security Review Disclaimer

Automated checks, ClawScan results, or plugin catalog listings are **not** a security guarantee. Operators remain responsible for reviewing configured endpoints, API keys, `toolAuthority` policies, and data residency requirements before enabling this plugin.

## License

MIT
