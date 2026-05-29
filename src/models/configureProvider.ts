import * as vscode from 'vscode';
import type { ProviderType } from './providers/types';
import { DEFAULT_MODELS } from './providers/defaults';
import { createProvider } from './providers/factory';

type ProviderPickItem = vscode.QuickPickItem & { provider: ProviderType };

function providerLabel(provider: ProviderType): string {
  switch (provider) {
    case 'claude':
      return 'Claude';
    case 'openai':
      return 'OpenAI';
    case 'copilot':
      return 'GitHub Copilot';
    case 'goose':
      return 'Goose CLI';
    default: {
      const _exhaustive: never = provider;
      return String(_exhaustive);
    }
  }
}

async function updateWorkspaceSetting(key: string, value: unknown): Promise<void> {
  await vscode.workspace
    .getConfiguration('trident')
    .update(key, value, vscode.ConfigurationTarget.Workspace);
}

async function pickModel(
  title: string,
  currentModel: string | undefined,
  suggestedModels: string[],
): Promise<string | undefined> {
  const distinct = Array.from(new Set(suggestedModels.filter(Boolean)));

  const items: vscode.QuickPickItem[] = [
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
  if (!picked) return undefined;

  if (picked.label === 'Enter custom model ID...') {
    const custom = await vscode.window.showInputBox({
      title,
      prompt: 'Enter a model ID (exact, case-sensitive)',
      value: currentModel,
      ignoreFocusOut: true,
      validateInput: (v) => (v.trim().length ? undefined : 'Model ID is required'),
    });
    if (!custom) return undefined;
    return custom.trim();
  }

  return picked.label;
}

async function promptAndStoreApiKey(
  context: vscode.ExtensionContext,
  provider: Extract<ProviderType, 'claude' | 'openai'>,
): Promise<boolean> {
  const key = await vscode.window.showInputBox({
    title: `${providerLabel(provider)} API Key`,
    prompt: `Enter your ${providerLabel(provider)} API key`,
    password: true,
    ignoreFocusOut: true,
    validateInput: (v) => (v.trim().length ? undefined : 'API key is required'),
  });

  if (!key) return false;
  await context.secrets.store(`trident.${provider}.apiKey`, key.trim());
  return true;
}

export async function configureProvider(context: vscode.ExtensionContext): Promise<void> {
  const cfg = vscode.workspace.getConfiguration('trident');
  const currentProvider = (cfg.get<string>('ai.provider') as ProviderType | undefined) ?? undefined;

  const items: ProviderPickItem[] = [
    { label: 'Claude', description: 'Anthropic', provider: 'claude' },
    { label: 'OpenAI', description: 'OpenAI API', provider: 'openai' },
    { label: 'GitHub Copilot', description: 'Use Copilot chat backing model', provider: 'copilot' },
    {
      label: 'Goose CLI',
      description: 'Run Goose locally',
      detail: 'Uses the Goose CLI. Configure Goose settings under trident.goose.*',
      provider: 'goose',
    },
  ];

  const picked = await vscode.window.showQuickPick(items, {
    title: 'Configure AI Provider',
    placeHolder: currentProvider ? `Current: ${providerLabel(currentProvider)}` : 'Select a provider',
    ignoreFocusOut: true,
  });
  if (!picked) return;

  const provider = picked.provider;

  try {
    if (provider === 'claude') {
      const currentModel = cfg.get<string>('claude.model') ?? DEFAULT_MODELS.claude;
      const model = await pickModel(
        'Select Claude Model',
        currentModel,
        [currentModel, DEFAULT_MODELS.claude, 'claude-sonnet-4-0', 'claude-haiku-4-0'],
      );
      if (!model) return;

      const stored = await promptAndStoreApiKey(context, 'claude');
      if (!stored) return;

      await updateWorkspaceSetting('claude.model', model);
      await updateWorkspaceSetting('ai.provider', provider);
      vscode.window.showInformationMessage('Claude configuration saved.');
      return;
    }

    if (provider === 'openai') {
      const currentModel = cfg.get<string>('openai.model') ?? DEFAULT_MODELS.openai;
      const model = await pickModel(
        'Select OpenAI Model',
        currentModel,
        [currentModel, DEFAULT_MODELS.openai, 'gpt-4.1', 'gpt-4o-mini'],
      );
      if (!model) return;

      const stored = await promptAndStoreApiKey(context, 'openai');
      if (!stored) return;

      await updateWorkspaceSetting('openai.model', model);
      await updateWorkspaceSetting('ai.provider', provider);
      vscode.window.showInformationMessage('OpenAI configuration saved.');
      return;
    }

    // Copilot + Goose: validate immediately and report status.
    const instance = createProvider(provider, context);
    await instance.validateConfig();
    await updateWorkspaceSetting('ai.provider', provider);
    vscode.window.showInformationMessage(`${providerLabel(provider)} is configured and ready.`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`${providerLabel(provider)} configuration error: ${message}`);
  }
}
