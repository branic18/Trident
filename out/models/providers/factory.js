"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.createProvider = createProvider;
exports.classifyProviderError = classifyProviderError;
exports.analyzeWithProvider = analyzeWithProvider;
const vscode = __importStar(require("vscode"));
const concurrency_1 = require("../../goose/concurrency");
const cache_1 = require("../../goose/cache");
const validator_1 = require("../validator");
const claude_1 = require("./claude");
const copilot_1 = require("./copilot");
const goose_1 = require("./goose");
const openai_1 = require("./openai");
// Shared limiter for all provider analyze calls. This is intentionally module-scoped so all
// callers share the same concurrency budget.
const sharedProviderLimiter = new concurrency_1.ConcurrencyLimiter(2);
const providerAnalysisCache = new Map();
const providerAnalysisCacheTtlMs = 5 * 60 * 1000;
const PROVIDER_SCHEMA_VERSION = 'v3-impact-severity';
const providerAnalysisCacheMaxEntries = 128;
function providerLabel(type) {
    return {
        claude: 'Claude',
        openai: 'OpenAI',
        copilot: 'Copilot',
        goose: 'Goose (disabled)',
    }[type];
}
function safeStringify(value) {
    try {
        return JSON.stringify(value);
    }
    catch {
        return '';
    }
}
function errorToSearchText(error) {
    if (typeof error === 'string')
        return error;
    if (error instanceof Error)
        return error.message || error.toString();
    if (error && typeof error === 'object' && 'message' in error && typeof error.message === 'string') {
        return error.message;
    }
    return safeStringify(error) || String(error);
}
function computeSettingKeyForType(type) {
    if (type === 'copilot')
        return undefined;
    return `trident.${type}.model`;
}
function getProviderCacheKey(provider, context) {
    return `${provider.type}:${provider.getCacheKey()}:${(0, cache_1.computeContextHash)(context)}`;
}
function pruneProviderAnalysisCache() {
    const now = Date.now();
    for (const [key, entry] of providerAnalysisCache.entries()) {
        if (entry.expiresAt <= now) {
            providerAnalysisCache.delete(key);
        }
    }
    while (providerAnalysisCache.size > providerAnalysisCacheMaxEntries) {
        const oldestKey = providerAnalysisCache.keys().next().value;
        if (!oldestKey)
            break;
        providerAnalysisCache.delete(oldestKey);
    }
}
function createProvider(type, extensionContext) {
    switch (type) {
        case 'claude':
            return (0, claude_1.createClaudeProvider)(extensionContext);
        case 'openai':
            return new openai_1.OpenAIProvider(extensionContext);
        case 'copilot':
            return new copilot_1.CopilotProvider();
        case 'goose':
            // Goose stays wired for internal/legacy use only.
            // When re-enabling it, revisit the cache key (recipePath/dataMode are not included yet)
            // and the Goose config validation path (OpenRouter credentials are not validated here).
            return new goose_1.GooseProvider(extensionContext);
        default: {
            const _exhaustive = type;
            throw new Error(`Unknown provider type: ${String(_exhaustive)}`);
        }
    }
}
function classifyProviderError(error, type) {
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
async function analyzeWithProvider(provider, context, signal) {
    // Keep concurrency aligned with existing Goose setting (applies to all providers).
    const maxConcurrency = vscode.workspace
        .getConfiguration('trident.goose')
        .get('maxConcurrency', 2);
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
        const validator = (0, validator_1.createModelInsightValidator)();
        const validated = validator.validate(raw);
        providerAnalysisCache.set(cacheKey, {
            expiresAt: Date.now() + providerAnalysisCacheTtlMs,
            insight: validated,
            schemaVersion: PROVIDER_SCHEMA_VERSION,
        });
        pruneProviderAnalysisCache();
        return validated;
    }
    catch (error) {
        const classified = classifyProviderError(error, provider.type);
        if (classified.kind === 'model_deprecated') {
            void vscode.window
                .showWarningMessage(`The configured ${providerLabel(provider.type)} model is no longer available.`, 'Update Model Setting')
                .then((choice) => {
                if (choice === 'Update Model Setting' && classified.settingKey) {
                    void vscode.commands.executeCommand('workbench.action.openSettings', classified.settingKey);
                }
            });
        }
        throw error;
    }
}
//# sourceMappingURL=factory.js.map