import { VulnContext, CodeFix } from '../../goose/types';

export type ProviderType = 'claude' | 'openai' | 'copilot' | 'goose';

export interface ModelInsight {
  priority: 'high' | 'medium' | 'low';
  explanation: string;
  recommendedActions: string[];
  codeFix?: CodeFix;
  impactOnProject?: string;
  severityRationale?: string;
}

export interface AIProvider {
  readonly type: ProviderType;
  /** Throws if provider is not usable (missing key, CLI not found, etc.) */
  validateConfig(): Promise<void>;
  /** Optional lightweight live reachability probe used by setup flows. */
  probeConnection?(): Promise<void>;
  /** Main analysis call. Must respect the AbortSignal. */
  analyze(context: VulnContext, signal: AbortSignal): Promise<ModelInsight>;
  /** Stable key for caching, typically the configured model identifier. */
  getCacheKey(): string;
}

export interface ProviderError {
  kind: 'model_deprecated' | 'auth' | 'network' | 'unknown';
  /** VS Code setting key to open on "Update Model Setting" click. Omit for Copilot. */
  settingKey?: string;
  original: unknown;
}
