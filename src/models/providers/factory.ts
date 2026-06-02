import * as vscode from 'vscode';

import type { VulnContext } from '../../goose/types';
import { ConcurrencyLimiter } from '../../goose/concurrency';
import { computeContextHash } from '../../goose/cache';
import { createModelInsightValidator } from '../validator';

import { createClaudeProvider } from './claude';
import { CopilotProvider } from './copilot';
import { GooseProvider } from './goose';
import { OpenAIProvider } from './openai';
import type { AIProvider, ModelInsight, ProviderError, ProviderType } from './types';

// Shared limiter for all provider analyze calls. This is intentionally module-scoped so all
// callers share the same concurrency budget.
const sharedProviderLimiter = new ConcurrencyLimiter(2);
const providerAnalysisCache = new Map<string, { expiresAt: number; insight: ModelInsight; schemaVersion: string }>();
const providerAnalysisCacheTtlMs = 5 * 60 * 1000;
const PROVIDER_SCHEMA_VERSION = 'v3-impact-severity';
const providerAnalysisCacheMaxEntries = 128;

function providerLabel(type: ProviderType): string {
  return {
    claude: 'Claude',
    openai: 'OpenAI',
    copilot: 'Copilot',
    goose: 'Goose (disabled)',
  }[type];
}

function safeStringify(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return '';
  }
}

function errorToSearchText(error: unknown): string {
  if (typeof error === 'string') return error;
  if (error instanceof Error) return error.message || error.toString();
  if (error && typeof error === 'object' && 'message' in error && typeof (error as { message?: unknown }).message === 'string') {
    return (error as { message: string }).message;
  }
  return safeStringify(error) || String(error);
}

function computeSettingKeyForType(type: ProviderType): string | undefined {
  if (type === 'copilot') return undefined;
  return `trident.${type}.model`;
}

function getProviderCacheKey(provider: AIProvider, context: VulnContext): string {
  return `${provider.type}:${provider.getCacheKey()}:${computeContextHash(context)}`;
}

function pruneProviderAnalysisCache(): void {
  const now = Date.now();
  for (const [key, entry] of providerAnalysisCache.entries()) {
    if (entry.expiresAt <= now) {
      providerAnalysisCache.delete(key);
    }
  }
  while (providerAnalysisCache.size > providerAnalysisCacheMaxEntries) {
    const oldestKey = providerAnalysisCache.keys().next().value as string | undefined;
    if (!oldestKey) break;
    providerAnalysisCache.delete(oldestKey);
  }
}

export function createProvider(type: ProviderType, extensionContext: vscode.ExtensionContext): AIProvider {
  switch (type) {
    case 'claude':
      return createClaudeProvider(extensionContext);
    case 'openai':
      return new OpenAIProvider(extensionContext);
    case 'copilot':
      return new CopilotProvider();
    case 'goose':
      // Goose stays wired for internal/legacy use only.
      // When re-enabling it, revisit the cache key (recipePath/dataMode are not included yet)
      // and the Goose config validation path (OpenRouter credentials are not validated here).
      return new GooseProvider(extensionContext);
    default: {
      const _exhaustive: never = type;
      throw new Error(`Unknown provider type: ${String(_exhaustive)}`);
    }
  }
}

export function classifyProviderError(error: unknown, type: ProviderType): ProviderError {
  const text = errorToSearchText(error);
  const haystack = `${text}\n${safeStringify(error)}`.toLowerCase();

  const modelDeprecatedPatterns = [
    'model_not_found',
    'does not exist',
    'no longer supported',
    'deprecated',
  ];
  for (const pat of modelDeprecatedPatterns) {
    if (haystack.includes(pat)) {
      return { kind: 'model_deprecated', settingKey: computeSettingKeyForType(type), original: error };
    }
  }

  const authPatterns = ['invalid_api_key', 'unauthorized', 'authentication', '401'];
  for (const pat of authPatterns) {
    if (haystack.includes(pat)) {
      return { kind: 'auth', original: error };
    }
  }

  const networkPatterns = ['econnrefused', 'enotfound', 'timeout', 'network'];
  for (const pat of networkPatterns) {
    if (haystack.includes(pat)) {
      return { kind: 'network', original: error };
    }
  }

  return { kind: 'unknown', original: error };
}

export async function analyzeWithProvider(
  provider: AIProvider,
  context: VulnContext,
  signal: AbortSignal
): Promise<ModelInsight> {
  // Keep concurrency aligned with existing Goose setting (applies to all providers).
  const maxConcurrency = vscode.workspace
    .getConfiguration('trident.goose')
    .get<number>('maxConcurrency', 2);
  // This limiter still reads Goose's concurrency setting because it was shared with the legacy
  // workflow. If Goose comes back, verify this does not unintentionally govern the Copilot/
  // Claude path more tightly than desired.
  sharedProviderLimiter.setMaxConcurrency(maxConcurrency);

  try {
    const cacheKey = getProviderCacheKey(provider, context);
    const cached = providerAnalysisCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now() && cached.schemaVersion === PROVIDER_SCHEMA_VERSION) {
      return cached.insight;
    }

    const raw = await sharedProviderLimiter.run(() => provider.analyze(context, signal));

    // Providers should already validate, but the factory is the final backstop and sanitization layer.
    const validator = createModelInsightValidator();
    const validated = validator.validate(raw);
    providerAnalysisCache.set(cacheKey, {
      expiresAt: Date.now() + providerAnalysisCacheTtlMs,
      insight: validated,
      schemaVersion: PROVIDER_SCHEMA_VERSION,
    });
    pruneProviderAnalysisCache();
    return validated;
  } catch (error) {
    const classified = classifyProviderError(error, provider.type);
    if (classified.kind === 'model_deprecated') {
      void vscode.window
        .showWarningMessage(
          `The configured ${providerLabel(provider.type)} model is no longer available.`,
          'Update Model Setting'
        )
        .then((choice) => {
          if (choice === 'Update Model Setting' && classified.settingKey) {
            void vscode.commands.executeCommand('workbench.action.openSettings', classified.settingKey);
          }
        });
    }
    throw error;
  }
}
