declare module "@ame/openclaw-ame" {
  export interface AmeOpenClawConfig {
    baseUrl?: string;
    apiKey?:
      | string
      | { $secretRef: string }
      | { source: "env"; key: string }
      | { source: "env"; provider?: string; id: string };
    mindId?: string;
    mode?: "safety_sidecar" | "exclusive_memory";
    memoryBackend?: boolean;
    timeoutMs?: number;
    fastRecallTimeoutMs?: number;
    deepRecallTimeoutMs?: number;
    safetyTimeoutMs?: number;
    piiMaskingMode?: "off" | "audit" | "mask" | "block";
    outboundPiiMaskingMode?: "off" | "audit" | "mask" | "block";
    failClosedToolCalls?: boolean;
    failClosedOutbound?: boolean;
    modules?: {
      ethicalGovernor?: boolean;
      corrigibility?: boolean;
      nonRetaliation?: boolean;
      transparentPersonhood?: boolean;
      relationalIntegrity?: boolean;
    };
    receiptPublicKeyPem?: string;
    receiptExpectedKeyId?: string;
    recallTopK?: number;
    recallProfile?: "chat" | "coding";
    recallMaxTokens?: number;
    orgEnforceSafety?: boolean;
    preWriteEgressCheck?: boolean;
    fetchImpl?: typeof fetch;
  }

  export interface OpenClawPluginDefinition {
    id: string;
    name: string;
    description: string;
    register(api: unknown): void;
  }

  export function createAmeMemoryPlugin(configOverrides?: AmeOpenClawConfig): OpenClawPluginDefinition;
}
