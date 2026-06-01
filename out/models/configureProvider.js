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
exports.configureProvider = configureProvider;
const vscode = __importStar(require("vscode"));
const defaults_1 = require("./providers/defaults");
const factory_1 = require("./providers/factory");
function providerLabel(provider) {
    switch (provider) {
        case 'claude':
            return 'Claude';
        case 'openai':
            return 'OpenAI';
        case 'copilot':
            return 'GitHub Copilot';
        case 'goose':
            return 'Goose CLI (disabled)';
        default: {
            const _exhaustive = provider;
            return String(_exhaustive);
        }
    }
}
async function updateWorkspaceSetting(key, value) {
    await vscode.workspace
        .getConfiguration('trident')
        .update(key, value, vscode.ConfigurationTarget.Workspace);
}
async function pickModel(title, currentModel, suggestedModels) {
    const distinct = Array.from(new Set(suggestedModels.filter(Boolean)));
    const items = [
        ...distinct.map((m) => ({
            label: m,
            description: currentModel === m ? 'Current' : undefined,
        })),
        { label: 'Enter custom model ID...', description: 'Type any supported model ID' },
    ];
    const picked = await vscode.window.showQuickPick(items, {
        title,
        placeHolder: currentModel ? `Current: ${currentModel}` : 'Select a model',
        ignoreFocusOut: true,
    });
    if (!picked)
        return undefined;
    if (picked.label === 'Enter custom model ID...') {
        const custom = await vscode.window.showInputBox({
            title,
            prompt: 'Enter a model ID (exact, case-sensitive)',
            value: currentModel,
            ignoreFocusOut: true,
            validateInput: (v) => (v.trim().length ? undefined : 'Model ID is required'),
        });
        if (!custom)
            return undefined;
        return custom.trim();
    }
    return picked.label;
}
async function promptAndStoreApiKey(context, provider) {
    const key = await vscode.window.showInputBox({
        title: `${providerLabel(provider)} API Key`,
        prompt: `Enter your ${providerLabel(provider)} API key`,
        password: true,
        ignoreFocusOut: true,
        validateInput: (v) => (v.trim().length ? undefined : 'API key is required'),
    });
    if (!key)
        return false;
    await context.secrets.store(`trident.${provider}.apiKey`, key.trim());
    return true;
}
async function ensureApiKey(context, provider) {
    const secretKey = `trident.${provider}.apiKey`;
    const existingKey = (await context.secrets.get(secretKey))?.trim();
    if (existingKey) {
        const choice = await vscode.window.showQuickPick([
            { label: 'Keep Existing API Key', description: 'Use the stored key and continue' },
            { label: 'Update API Key', description: 'Replace the stored key' },
        ], {
            title: `${providerLabel(provider)} API Key`,
            placeHolder: 'An API key is already stored',
            ignoreFocusOut: true,
        });
        if (!choice)
            return false;
        if (choice.label === 'Update API Key') {
            return promptAndStoreApiKey(context, provider);
        }
        return true;
    }
    return promptAndStoreApiKey(context, provider);
}
async function verifyProviderConnection(context, provider) {
    const instance = (0, factory_1.createProvider)(provider, context);
    await instance.validateConfig();
    if (typeof instance.probeConnection === 'function') {
        await instance.probeConnection();
    }
}
async function configureProvider(context) {
    const cfg = vscode.workspace.getConfiguration('trident');
    const currentProvider = cfg.get('ai.provider') ?? undefined;
    const items = [
        { label: 'Claude', description: 'Anthropic', provider: 'claude' },
        { label: 'OpenAI', description: 'OpenAI API', provider: 'openai' },
        { label: 'GitHub Copilot', description: 'Requires GitHub Copilot extension installed and signed in', provider: 'copilot' },
        // Goose is intentionally hidden from the user-facing provider picker for now.
        // Re-enable only after we fix the stale-cache key, provider credential validation,
        // and the provider-selection UX so Goose does not look "available" when it is not.
    ];
    const picked = await vscode.window.showQuickPick(items, {
        title: 'Configure AI Provider',
        placeHolder: currentProvider ? `Current: ${providerLabel(currentProvider)}` : 'Select a provider',
        ignoreFocusOut: true,
    });
    if (!picked)
        return;
    const provider = picked.provider;
    try {
        if (provider === 'claude') {
            const currentModel = cfg.get('claude.model') ?? defaults_1.DEFAULT_MODELS.claude;
            const model = await pickModel('Select Claude Model', currentModel, [currentModel, defaults_1.DEFAULT_MODELS.claude, 'claude-sonnet-4-6', 'claude-haiku-4-5-20251001']);
            if (!model)
                return;
            const stored = await ensureApiKey(context, 'claude');
            if (!stored)
                return;
            await verifyProviderConnection(context, 'claude');
            await updateWorkspaceSetting('claude.model', model);
            await updateWorkspaceSetting('ai.provider', provider);
            vscode.window.showInformationMessage('Claude configuration saved and verified.');
            return;
        }
        if (provider === 'openai') {
            const currentModel = cfg.get('openai.model') ?? defaults_1.DEFAULT_MODELS.openai;
            const model = await pickModel('Select OpenAI Model', currentModel, [currentModel, defaults_1.DEFAULT_MODELS.openai, 'gpt-5.4-mini']);
            if (!model)
                return;
            const stored = await ensureApiKey(context, 'openai');
            if (!stored)
                return;
            await verifyProviderConnection(context, 'openai');
            await updateWorkspaceSetting('openai.model', model);
            await updateWorkspaceSetting('ai.provider', provider);
            vscode.window.showInformationMessage('OpenAI configuration saved and verified.');
            return;
        }
        // Copilot: validate config and probe connection to confirm generation actually works.
        // Goose remains implemented internally, but it is intentionally not selectable here.
        if (provider === 'copilot') {
            const currentFamily = cfg.get('copilot.modelFamily') ?? 'gpt-4o-mini';
            const family = await pickModel('Select Copilot Model Family', currentFamily, [currentFamily, 'gpt-4o-mini', 'gpt-5', 'claude-3.5-sonnet']);
            if (!family)
                return;
            await updateWorkspaceSetting('copilot.modelFamily', family);
        }
        const instance = (0, factory_1.createProvider)(provider, context);
        await instance.validateConfig();
        if (typeof instance.probeConnection === 'function') {
            await instance.probeConnection();
        }
        await updateWorkspaceSetting('ai.provider', provider);
        vscode.window.showInformationMessage(`${providerLabel(provider)} is configured and ready.`);
    }
    catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        vscode.window.showErrorMessage(`${providerLabel(provider)} configuration error: ${message}`);
    }
}
//# sourceMappingURL=configureProvider.js.map