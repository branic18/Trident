import * as vscode from 'vscode';
import { exec } from 'child_process';
import * as path from 'path';
import * as fs from 'fs';
import { promisify } from 'util';
import { buildVulnContext } from './goose/buildVulnContext';
import { secureGooseExecution } from './goose/security';
import { sanitizeId, sanitizePackageName, sanitizeVersion } from './goose/security';
import { GooseCache, computeContextHash } from './goose/cache';
import { ConcurrencyLimiter } from './goose/concurrency';
import { configureProvider } from './models/configureProvider';
import { analyzeWithProvider, createProvider } from './models/providers/factory';
import { ProviderType } from './models/providers/types';
import { 
    ACCESSIBILITY_CSS,
    ACCESSIBILITY_JS
} from './goose/accessibility';

const execAsync = promisify(exec);
const gooseCache = new GooseCache<unknown>({ maxEntries: 200, maxAgeMs: 7 * 24 * 60 * 60 * 1000 });
// Bump this string whenever the AI prompt schema changes to invalidate old cached responses
const AI_CACHE_VERSION = 'v3-impact-severity';
const gooseLimiter = new ConcurrencyLimiter(2);
const gooseAbortControllers = new Map<string, AbortController>();
let currentPanel: vscode.WebviewPanel | null = null;
let gooseOutput: vscode.OutputChannel | null = null;
let gooseChecked = false;
let gooseAvailable = false;
let gooseLogPath: string | null = null;
let gooseCachePath: string | null = null;
let gooseSharedCachePath: string | null = null;
let extensionContext: vscode.ExtensionContext | null = null;
let currentSelectedVuln: VulnerabilitySelection | null = null;
const MAX_CODE_FIX_CHARS = 20000;
const gooseMetrics = {
    totalRequests: 0,
    cacheHits: 0,
    errors: 0,
    totalTimeMs: 0
};

function getProviderDisplayName(provider: ProviderType | null | undefined): string {
    switch (provider) {
        case 'claude':
            return 'Claude';
        case 'openai':
            return 'OpenAI';
        case 'copilot':
            return 'GitHub Copilot';
        case 'goose':
            return 'AI provider';
        default:
            return 'AI provider';
    }
}

function sendAiInsight(vulnId: string, data: unknown, provider?: ProviderType | null) {
    // TODO(goose-cleanup): Drop the legacy gooseInsight alias once all webview callers are migrated.
    sendToWebview({ type: 'aiInsight', vulnId, data, provider });
}

function sendAiInsightError(
    vulnId: string,
    error: string,
    metadata?: Record<string, unknown>,
    provider?: ProviderType | null
) {
    // TODO(goose-cleanup): Drop the legacy gooseInsightError alias once all webview callers are migrated.
    sendToWebview({ type: 'aiInsightError', vulnId, error, metadata, provider });
}

export function activate(context: vscode.ExtensionContext) {
    extensionContext = context;

    // Register the tree view provider immediately — before any other async or heavy work —
    // so the Explorer sidebar never shows "no data provider registered".
    const treeViewProvider = new VulnerabilityTreeViewProvider();
    (globalThis as { __vulnTreeProvider?: VulnerabilityTreeViewProvider }).__vulnTreeProvider = treeViewProvider;
    vscode.window.registerTreeDataProvider('vulnerabilityView', treeViewProvider);

    if (!gooseOutput && typeof vscode.window.createOutputChannel === 'function') {
        gooseOutput = vscode.window.createOutputChannel('Trident AI');
    }
    try {
        fs.mkdirSync(context.globalStorageUri.fsPath, { recursive: true });
        gooseLogPath = path.join(context.globalStorageUri.fsPath, 'goose-metrics.jsonl');
        gooseCachePath = path.join(context.globalStorageUri.fsPath, 'trident-cache.json');
    } catch {
        gooseLogPath = null;
        gooseCachePath = null;
    }
    initializeSharedCachePath();
    loadPersistentGooseCache();
    // Register the command for scanning
    const scanCommand = vscode.commands.registerCommand('vulnerability-scanner.scan', async () => {
        const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
        if (!workspaceFolder) {
            vscode.window.showWarningMessage(
                'In order to use scanning features, you can open a Node project folder.'
            );
            return;
        }

        const projectRoot = workspaceFolder.uri.fsPath;
        const packageJsonPath = path.join(projectRoot, 'package.json');
        if (!fs.existsSync(packageJsonPath)) {
            vscode.window.showWarningMessage('No package.json found in the opened folder.');
            return;
        }

        const panel = vscode.window.createWebviewPanel(
            'vulnerabilityScanner',
            'Vulnerability Scanner',
            vscode.ViewColumn.One,
            {
                enableScripts: true,
                retainContextWhenHidden: true
            }
        );
        currentPanel = panel;
        panel.onDidDispose(() => {
            if (currentPanel === panel) currentPanel = null;
        });
        panel.webview.onDidReceiveMessage(async (msg) => {
            if (!msg || !msg.command) return;
            if (msg.command === 'vulnSelected' && msg.vuln) {
                await onVulnSelected(msg.vuln);
                return;
            }
            if (msg.command === 'aiRetry') {
                if (currentSelectedVuln) {
                    await onVulnSelected(currentSelectedVuln);
                }
                return;
            }
            if (msg.command === 'applyCodeFix') {
                await applyCodeFixFromWebview(msg.codeFix);
            }
            if ((msg.command === 'aiCancel' || msg.command === 'gooseCancel') && msg.vulnId) {
                cancelGooseAnalysis(String(msg.vulnId));
            }
            if ((msg.command === 'aiFeedback' || msg.command === 'gooseFeedback') && msg.vulnId) {
                const helpful = Boolean(msg.helpful);
                const reason = typeof msg.reason === 'string' ? msg.reason : '';
                recordGooseEvent({ type: 'feedback', vulnId: msg.vulnId, helpful, reason });
                logGoose(`Feedback: vulnId=${msg.vulnId} helpful=${helpful} reason=${reason}`);
                vscode.window.showInformationMessage('Thanks for the feedback.');
            }
            if (msg.command === 'openApiKeySettings') {
                openApiKeySettings(context);
            }
            if (msg.command === 'configureAiProvider') {
                void vscode.commands.executeCommand('trident.configureAIProvider');
            }
        });
        await runNpmAudit(panel, projectRoot);
    });

    // Register a command to open the webview from the view's context
    const openWebviewCommand = vscode.commands.registerCommand('vulnerabilityView.openWebview', () => {
        vscode.commands.executeCommand('vulnerability-scanner.scan');
    });

    // Register command to show logs
    const showLogsCommand = vscode.commands.registerCommand('vulnerability-scanner.showLogs', () => {
        treeViewProvider.showLogs();
    });

    // Register command to open API Key settings
    const apiKeySettingsCommand = vscode.commands.registerCommand('trident.openApiKeySettings', () => {
        openApiKeySettings(context);
    });

    // Keep the legacy command name wired to the generic AI provider setup flow for compatibility.
    const addAiInsightsCommand = vscode.commands.registerCommand('trident.addAiInsights', () => {
        openApiKeySettings(context);
    });

    const configureAiProviderCommand = vscode.commands.registerCommand('trident.configureAIProvider', () => {
        void configureProvider(context);
    });

    context.subscriptions.push(
        scanCommand,
        openWebviewCommand,
        showLogsCommand,
        apiKeySettingsCommand,
        addAiInsightsCommand,
        configureAiProviderCommand
    );
}

let lastAuditPayload: unknown = null;

class VulnerabilityTreeViewProvider implements vscode.TreeDataProvider<VulnerabilityItem> {

    private _onDidChangeTreeData: vscode.EventEmitter<VulnerabilityItem | undefined | null | void> = new vscode.EventEmitter<VulnerabilityItem | undefined | null | void>();
    readonly onDidChangeTreeData: vscode.Event<VulnerabilityItem | undefined | null | void> = this._onDidChangeTreeData.event;

    setAuditPayload(payload: unknown) {
        lastAuditPayload = payload;
        this._onDidChangeTreeData.fire();
    }

    showLogs() {
        const payload = lastAuditPayload;
        const jsonStr = payload !== null
            ? JSON.stringify(payload, null, 2)
            : 'No scan data yet. Run a vulnerability scan first.';
        const panel = vscode.window.createWebviewPanel(
            'vulnerabilityLogs',
            'Audit Logs',
            vscode.ViewColumn.One,
            { enableScripts: false }
        );
        panel.webview.html = `<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Audit Logs</title>
<style>body{font-family:'IBM Plex Mono',monospace;background:#1e1e1e;color:#F7F7F7;padding:20px;white-space:pre-wrap;word-break:break-all;}</style>
</head><body><code>${escapeHtml(jsonStr)}</code></body></html>`;
    }

    getTreeItem(element: VulnerabilityItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: VulnerabilityItem): Thenable<VulnerabilityItem[]> {
        if (element) return Promise.resolve([]);
        const runScanner = new VulnerabilityItem("Run Scanner", "vulnerabilityView.openWebview", "run-scanner");
        runScanner.collapsibleState = vscode.TreeItemCollapsibleState.None;
        const configureAiProvider = new VulnerabilityItem(
            "Configure AI Provider",
            'trident.configureAIProvider',
            'configure-ai-provider'
        );
        configureAiProvider.collapsibleState = vscode.TreeItemCollapsibleState.None;
        return Promise.resolve([runScanner, configureAiProvider]);
    }
}

function escapeHtml(str: string): string {
    return str
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

const TRIDENT_OPENROUTER_API_KEY = 'trident.openrouter.apiKey';

async function openApiKeySettings(context: vscode.ExtensionContext): Promise<void> {
    const panel = vscode.window.createWebviewPanel(
        'tridentApiKeySettings',
        'AI Provider Setup',
        vscode.ViewColumn.One,
        { enableScripts: true }
    );

    const provider = (vscode.workspace.getConfiguration('trident').get<string>('ai.provider') as ProviderType | undefined) ?? undefined;
    const providerLabel = getProviderDisplayName(provider);
    const providerModelKey = provider === 'claude'
        ? 'claude.model'
        : provider === 'openai'
            ? 'openai.model'
            : provider === 'copilot'
                ? 'copilot.modelFamily'
                : undefined;
    const secretKey = provider === 'claude'
        ? 'trident.claude.apiKey'
        : provider === 'openai'
            ? 'trident.openai.apiKey'
            : TRIDENT_OPENROUTER_API_KEY;

    let providerModel = providerModelKey ? vscode.workspace.getConfiguration('trident').get<string>(providerModelKey) : undefined;
    // Copilot has no API key — hasKey only tracks secrets for claude/openai
    const hasKey = (provider === 'copilot') ? false : !!(await context.secrets.get(secretKey));
    await context.globalState.update('trident.hasApiKey', hasKey);
    panel.webview.html = getApiKeySettingsWebviewContent(hasKey, provider, providerLabel, providerModel);

    panel.webview.onDidReceiveMessage(async (msg) => {
        if (msg.command === 'saveApiKey' && typeof msg.apiKey === 'string') {
            await context.secrets.store(secretKey, msg.apiKey.trim());
            if (typeof msg.model === 'string' && msg.model.trim() && providerModelKey) {
                await vscode.workspace.getConfiguration('trident').update(
                    providerModelKey, msg.model.trim(), vscode.ConfigurationTarget.Workspace
                );
                providerModel = msg.model.trim();
            }
            await context.globalState.update('trident.hasApiKey', true);
            vscode.window.showInformationMessage('API key saved securely.');
            panel.webview.html = getApiKeySettingsWebviewContent(true, provider, providerLabel, providerModel);
        } else if (msg.command === 'saveModel' && typeof msg.model === 'string' && msg.model.trim() && providerModelKey) {
            await vscode.workspace.getConfiguration('trident').update(
                providerModelKey, msg.model.trim(), vscode.ConfigurationTarget.Workspace
            );
            providerModel = msg.model.trim();
            vscode.window.showInformationMessage('Model updated.');
            panel.webview.html = getApiKeySettingsWebviewContent(true, provider, providerLabel, providerModel);
        } else if (msg.command === 'deleteApiKey') {
            await context.secrets.delete(secretKey);
            await context.globalState.update('trident.hasApiKey', false);
            vscode.window.showInformationMessage('API key deleted.');
            panel.webview.html = getApiKeySettingsWebviewContent(false, provider, providerLabel, providerModel);
        } else if (msg.command === 'configureAiProvider') {
            await vscode.commands.executeCommand('trident.configureAIProvider');
        }
    });
}

function getApiKeySettingsWebviewContent(hasKey: boolean, provider: ProviderType | undefined, providerLabel: string, providerModel?: string): string {
    const isCopilot = provider === 'copilot';
    const isApiKeyProvider = provider === 'claude' || provider === 'openai';
    const modelLabel = isCopilot ? 'Model family' : 'Model ID';
    const modelPlaceholder = provider === 'claude' ? 'e.g. claude-opus-4-8'
        : provider === 'openai' ? 'e.g. gpt-5.5'
        : provider === 'copilot' ? 'e.g. gpt-4o-mini, gpt-5, claude-3.5-sonnet'
        : '';
    const modelNote = isCopilot
        ? 'Controls which Copilot model family is used. Leave blank to use gpt-4o-mini.'
        : 'The full model ID is required (exact, case-sensitive).';
    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AI Provider Setup</title>
  <style>
    body { font-family: 'IBM Plex Sans', -apple-system, sans-serif; background: #1e1e1e; color: #F7F7F7; padding: 24px; line-height: 1.6; max-width: 600px; }
    h2 { font-size: 18px; margin-bottom: 16px; color: #F7F7F7; }
    h3 { font-size: 15px; margin: 24px 0 8px 0; color: #F7F7F7; }
    p { font-size: 14px; color: #BBBBBB; margin-bottom: 12px; }
    .label { font-size: 14px; color: #F7F7F7; margin: 16px 0 6px 0; display: block; }
    textarea { width: 100%; min-height: 80px; padding: 12px; background: #252526; border: 1px solid #555; border-radius: 4px; color: #F7F7F7; font-family: inherit; font-size: 13px; resize: vertical; box-sizing: border-box; }
    textarea:focus { outline: none; border-color: #0678CF; }
    textarea::placeholder { color: #666; }
    input[type="text"] { width: 100%; padding: 10px 12px; background: #252526; border: 1px solid #555; border-radius: 4px; color: #F7F7F7; font-family: 'IBM Plex Mono', monospace; font-size: 13px; box-sizing: border-box; }
    input[type="text"]:focus { outline: none; border-color: #0678CF; }
    input[type="text"]::placeholder { color: #666; }
    button { background: #0678CF; color: #F7F7F7; border: none; padding: 10px 20px; border-radius: 4px; font-size: 14px; cursor: pointer; margin-top: 8px; margin-right: 8px; }
    button:hover { background: #0568b8; }
    button.secondary { background: #555; }
    button.secondary:hover { background: #666; }
    .status { font-size: 12px; color: #22c55e; margin-top: 8px; }
    .note { font-size: 12px; color: #888; margin-top: 8px; font-style: italic; }
    .section { margin-bottom: 20px; padding-bottom: 20px; border-bottom: 1px solid #333; }
    .section:last-of-type { border-bottom: none; }
    .provider-chip { display: inline-flex; align-items: center; gap: 6px; background: rgba(6,120,207,0.15); color: #CFE8FF; padding: 4px 8px; border-radius: 999px; font-size: 12px; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: flex-start; margin-top: 8px; }
  </style>
</head>
<body>
  <h2>AI Provider Setup</h2>
  <p>Configure the active AI provider for vulnerability analysis.</p>

  <div class="section">
    <h3>Selected provider</h3>
    <div class="provider-chip">${escapeHtml(providerLabel)}</div>
    <p class="note" style="margin-top:10px;">To switch providers, use the "Configure AI Provider" button below.</p>
    <button id="configure-btn">Configure AI provider</button>
  </div>

  ${isCopilot ? `
  <div class="section">
    <h3>Copilot model family</h3>
    <p>GitHub Copilot uses your GitHub account — no API key required. Make sure the GitHub Copilot extension is installed and you are signed in.</p>
    <label class="label" for="model-id">${escapeHtml(modelLabel)} <span style="color:#888;font-size:12px;">(optional — leave blank to use default)</span></label>
    <input type="text" id="model-id" value="${escapeHtml(providerModel || 'gpt-4o-mini')}" placeholder="${escapeHtml(modelPlaceholder)}" />
    <p class="note">${escapeHtml(modelNote)}</p>
    <button id="update-model-btn">Save preference</button>
  </div>
  ` : isApiKeyProvider ? `
  <div class="section">
    <h3>Credentials</h3>
    ${hasKey ? `
    <div class="status" style="margin-bottom:8px;">API key is configured.</div>
    <div style="font-family:monospace;font-size:13px;color:#BBBBBB;letter-spacing:2px;padding:8px 0;user-select:none;">${'*'.repeat(48)}</div>
    <label class="label" for="model-id">${escapeHtml(modelLabel)}</label>
    <input type="text" id="model-id" value="${escapeHtml(providerModel || '')}" placeholder="${escapeHtml(modelPlaceholder)}" />
    <p class="note">${escapeHtml(modelNote)}</p>
    <div class="row">
      <button id="update-model-btn">Update Model</button>
      <button id="delete-btn" class="secondary">Delete API Key</button>
    </div>
    ` : `
    <label class="label" for="api-key">API key</label>
    <textarea id="api-key" placeholder="Paste your ${escapeHtml(providerLabel)} API key here" rows="3"></textarea>
    <label class="label" for="model-id">${escapeHtml(modelLabel)} <span style="color:#888;font-size:12px;">(optional — leave blank to use default)</span></label>
    <input type="text" id="model-id" value="${escapeHtml(providerModel || '')}" placeholder="${escapeHtml(modelPlaceholder)}" />
    <button id="save-btn">Save</button>
    `}
  </div>
  ` : ''}

  <script>
    const vscode = acquireVsCodeApi();
    const saveBtn = document.getElementById('save-btn');
    if (saveBtn) saveBtn.addEventListener('click', () => {
      const key = document.getElementById('api-key') ? document.getElementById('api-key').value.trim() : '';
      const modelEl = document.getElementById('model-id');
      const model = modelEl ? modelEl.value.trim() : '';
      if (key) {
        vscode.postMessage({ command: 'saveApiKey', apiKey: key, model: model || undefined });
      } else {
        alert('Please enter an API key.');
      }
    });
    const updateModelBtn = document.getElementById('update-model-btn');
    if (updateModelBtn) updateModelBtn.addEventListener('click', () => {
      const modelEl = document.getElementById('model-id');
      const model = modelEl ? modelEl.value.trim() : '';
      if (model) {
        vscode.postMessage({ command: 'saveModel', model });
      } else {
        alert('Please enter a value.');
      }
    });
    const deleteBtn = document.getElementById('delete-btn');
    if (deleteBtn) deleteBtn.addEventListener('click', () => vscode.postMessage({ command: 'deleteApiKey' }));
    const configureBtn = document.getElementById('configure-btn');
    if (configureBtn) configureBtn.addEventListener('click', () => vscode.postMessage({ command: 'configureAiProvider' }));
  </script>
</body>
</html>`;
}

class VulnerabilityItem extends vscode.TreeItem {
    id?: string;
    constructor(label: string, commandId?: string, id?: string) {
        super(label);
        this.id = id;
        this.command = commandId ? {
            command: commandId,
            title: label
        } : undefined;
    }
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return !!value && typeof value === 'object' && !Array.isArray(value);
}

type AuditError = {
    summary?: string;
    detail?: string;
};

function getAuditError(auditResults: unknown): AuditError | null {
    if (!isRecord(auditResults)) return null;
    const err = isRecord(auditResults.error) ? auditResults.error : null;
    if (!err) return null;
    const summary = typeof err.summary === 'string' ? err.summary : undefined;
    const detail = typeof err.detail === 'string' ? err.detail : undefined;
    return summary || detail ? { summary, detail } : { };
}

type VulnerabilitySelection = {
    id?: string | number;
    packageName?: string;
    version?: string;
    title?: string;
    severity?: string;
    cvss?: { score?: number; vectorString?: string };
    cweIds?: string[];
    cweNames?: string[];
    githubAdvisoryId?: string;
    githubSummary?: string;
    githubUrl?: string;
    paths?: string[];
    usedInFiles?: string[];
    environment?: string;
    fixAvailable?: Record<string, unknown>;
    codeSnippet?: string | null;
};

type FixInfo = {
    type: "auto" | "manual" | "none";
    name?: string;
    version?: string;
    isSemVerMajor?: boolean;
    resolvesCount?: number;
};

type CodeSnippet = {
    filePath: string;
    startLine: number;
    endLine: number;
    before: string;
};

function normalizeSeverity(value: unknown): "low" | "moderate" | "high" | "critical" {
    return value === "low" || value === "moderate" || value === "high" || value === "critical"
        ? value
        : "moderate";
}

function normalizeEnvironment(value: unknown): "dev" | "staging" | "prod" | undefined {
    return value === "dev" || value === "staging" || value === "prod" ? value : undefined;
}

function normalizePaths(value: unknown): string[][] {
    if (!Array.isArray(value)) return [];
    if (value.every((item) => typeof item === "string")) {
        return (value as string[]).map((item) => [item]);
    }
    if (value.every((item) => Array.isArray(item) && item.every((entry) => typeof entry === "string"))) {
        return value as string[][];
    }
    return [];
}

function normalizeFixInfo(value: unknown): FixInfo {
    if (!isRecord(value)) return { type: "none" };
    const type = value.type === "auto" || value.type === "manual" || value.type === "none" ? value.type : "none";
    const name = typeof value.name === "string" ? value.name : undefined;
    const version = typeof value.version === "string" ? value.version : undefined;
    const isSemVerMajor = typeof value.isSemVerMajor === "boolean" ? value.isSemVerMajor : undefined;
    const resolvesCount = typeof value.resolvesCount === "number" ? value.resolvesCount : undefined;
    return { type, name, version, isSemVerMajor, resolvesCount };
}

function normalizeCodeSnippet(value: unknown): CodeSnippet | undefined {
    if (!isRecord(value)) return undefined;
    const filePath = typeof value.filePath === "string" ? value.filePath : undefined;
    const startLine = typeof value.startLine === "number" ? value.startLine : undefined;
    const endLine = typeof value.endLine === "number" ? value.endLine : undefined;
    const before = typeof value.before === "string" ? value.before : undefined;
    if (!filePath || startLine === undefined || endLine === undefined || !before) return undefined;
    return { filePath, startLine, endLine, before };
}

const NPM_AUDIT_TIMEOUT_MS = 90_000;
const NPM_INSTALL_TIMEOUT_MS = 120_000;
const EXEC_MAX_BUFFER = 50 * 1024 * 1024;

async function runNpmAudit(panel: vscode.WebviewPanel, projectRoot: string): Promise<void> {
    panel.webview.html = getWebviewContent(panel.webview);

    await new Promise<void>((resolve) => {
        const timeout = setTimeout(resolve, 3000);
        const disposable = panel.webview.onDidReceiveMessage((msg: { command?: string }) => {
            if (msg?.command === 'webviewReady') {
                clearTimeout(timeout);
                disposable.dispose();
                resolve();
            }
        });
    });

    try {
        if (!hasLockfile(projectRoot)) {
            panel.webview.postMessage({ command: 'loadStatus', status: 'Creating lockfile...' });
        } else {
            panel.webview.postMessage({ command: 'loadStatus', status: 'Running npm audit...' });
        }
        const auditResults = await runAuditWithLockfileFallback(projectRoot);
        const auditError = getAuditError(auditResults);
        if (auditError) {
            const message = auditError.summary ?? auditError.detail ?? 'npm audit failed';
            vscode.window.showErrorMessage(`npm audit failed: ${message}`);
            panel.webview.postMessage({ command: 'loadError', error: message });
            return;
        }
        const provider = (globalThis as { __vulnTreeProvider?: { setAuditPayload: (p: unknown) => void } }).__vulnTreeProvider;
        if (provider) provider.setAuditPayload(auditResults);
        let apiKeyInstalled = false;
        try {
            const configuredProvider = vscode.workspace.getConfiguration('trident').get<string>('ai.provider');
            if (configuredProvider === 'copilot') {
                apiKeyInstalled = true; // Copilot uses GitHub OAuth — no separate API key needed
            } else if (configuredProvider === 'claude' && extensionContext) {
                apiKeyInstalled = !!(await extensionContext.secrets.get('trident.claude.apiKey'));
            } else if (configuredProvider === 'openai' && extensionContext) {
                apiKeyInstalled = !!(await extensionContext.secrets.get('trident.openai.apiKey'));
            }
        } catch {
            // Don't block canvas load if secrets API fails
        }
        panel.webview.postMessage({ command: 'loadData', data: auditResults, apiKeyInstalled });
        pruneCacheByAuditResults(auditResults);
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        vscode.window.showErrorMessage(`npm audit failed: ${message}`);
        panel.webview.postMessage({ command: 'loadError', error: message });
    }
}

function sendToWebview(message: unknown) {
    if (!currentPanel) return;
    currentPanel.webview.postMessage(message);
}

function getGooseConfig() {
    const cfg = vscode.workspace.getConfiguration('trident.goose');
    return {
        enabled: cfg.get<boolean>('enabled', true),
        recipePath: cfg.get<string>('recipePath', './recipes/trident_vuln_explainer.yaml'),
        maxRetries: cfg.get<number>('maxRetries', 1),
        timeoutMs: cfg.get<number>('timeoutMs', 120000),
        maxConcurrency: cfg.get<number>('maxConcurrency', 2),
        cacheMaxEntries: cfg.get<number>('cacheMaxEntries', 200),
        cacheMaxAgeMs: cfg.get<number>('cacheMaxAgeMs', 7 * 24 * 60 * 60 * 1000),
        dataMode: cfg.get<string>('dataMode', 'full'),
        sharedCacheEnabled: cfg.get<boolean>('sharedCacheEnabled', true)
    };
}

function resolveRecipePathForExtension(recipePath: string, projectRoot?: string): string {
    if (path.isAbsolute(recipePath)) return recipePath;
    const candidates: string[] = [];
    if (extensionContext?.extensionPath) {
        candidates.push(path.resolve(extensionContext.extensionPath, recipePath));
    }
    if (projectRoot) {
        candidates.push(path.resolve(projectRoot, recipePath));
    }
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) return candidate;
    }
    return recipePath;
}

 
function _getRecipeVersion(recipePath: string): string {
    try {
        const resolved = resolveRecipePathForExtension(recipePath, vscode.workspace.workspaceFolders?.[0]?.uri.fsPath);
        const stat = fs.statSync(resolved);
        return `${stat.mtimeMs}:${stat.size}`;
    } catch {
        return 'unknown';
    }
}

function logGooseMetrics(executionTimeMs?: number) {
    const total = Math.max(1, gooseMetrics.totalRequests);
    const cacheHitRate = gooseMetrics.cacheHits / total;
    const errorRate = gooseMetrics.errors / total;
    const avgTime = gooseMetrics.totalTimeMs / Math.max(1, (gooseMetrics.totalRequests - gooseMetrics.cacheHits));
    const timeLabel = typeof executionTimeMs === 'number' ? `executionTimeMs=${executionTimeMs}` : 'executionTimeMs=0';
    logGoose(`Metrics: ${timeLabel} avgExecutionTimeMs=${avgTime.toFixed(1)} cacheHitRate=${cacheHitRate.toFixed(2)} errorRate=${errorRate.toFixed(2)}`);
}

function logGoose(message: string) {
    if (!gooseOutput && typeof vscode.window.createOutputChannel === 'function') {
        gooseOutput = vscode.window.createOutputChannel('Trident Goose');
    }
    if (gooseOutput) gooseOutput.appendLine(message);
}

function recordGooseEvent(event: Record<string, unknown>) {
    if (!gooseLogPath) return;
    try {
        fs.appendFileSync(gooseLogPath, JSON.stringify({ timestamp: new Date().toISOString(), ...event }) + '\n');
    } catch {
        // best effort
    }
}

function initializeSharedCachePath() {
    const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
    if (!workspaceFolder) {
        gooseSharedCachePath = null;
        return;
    }
    const root = workspaceFolder.uri.fsPath;
    const dir = path.join(root, '.trident');
    try {
        fs.mkdirSync(dir, { recursive: true });
        gooseSharedCachePath = path.join(dir, 'trident-cache.json');
    } catch {
        gooseSharedCachePath = null;
    }
}

function loadPersistentGooseCache() {
    const config = getGooseConfig();
    const target = config.sharedCacheEnabled ? gooseSharedCachePath : gooseCachePath;
    if (!target || !fs.existsSync(target)) return;
    try {
        const raw = fs.readFileSync(target, 'utf8');
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
            gooseCache.loadEntries(parsed);
            logGoose(`Loaded ${parsed.length} cached Goose insights from ${target}.`);
        }
    } catch {
        // best effort
    }
}

function savePersistentGooseCache() {
    const config = getGooseConfig();
    const target = config.sharedCacheEnabled ? gooseSharedCachePath : gooseCachePath;
    if (!target) return;
    try {
        const entries = gooseCache.exportEntries();
        fs.writeFileSync(target, JSON.stringify(entries, null, 2), 'utf8');
    } catch {
        // best effort
    }
}

function pruneCacheByAuditResults(auditResults: unknown) {
    const validKeys = new Set<string>();
    const auditObj = isRecord(auditResults) ? auditResults : null;
    const vulns = auditObj && isRecord(auditObj.vulnerabilities) ? auditObj.vulnerabilities : {};
    for (const [pkg, v] of Object.entries(vulns)) {
        validKeys.add(String(pkg));
        const via = isRecord(v) && Array.isArray(v.via) ? v.via : [];
        for (const item of via) {
            if (isRecord(item)) {
                if (item.source) validKeys.add(String(item.source));
                if (item.url) validKeys.add(String(item.url));
                if (item.title) validKeys.add(String(item.title));
            }
        }
    }
    if (validKeys.size === 0) {
        gooseCache.loadEntries([]);
        savePersistentGooseCache();
        return;
    }
    gooseCache.pruneByKeys(validKeys);
    savePersistentGooseCache();
}

 
async function _ensureGooseAvailable(): Promise<boolean> {
    if (gooseChecked) return gooseAvailable;
    gooseChecked = true;
    try {
        await execAsync('goose --version', { timeout: 5000 });
        gooseAvailable = true;
        logGoose('Goose CLI detected.');
        return true;
    } catch {
        gooseAvailable = false;
        logGoose('Goose CLI not found on PATH.');
        return false;
    }
}

 
async function _ensureGooseConsent(): Promise<boolean> {
    if (!extensionContext) return true;
    const consent = extensionContext.globalState.get<string>('gooseConsent');
    if (consent === 'enabled') return true;
    if (consent === 'disabled') return false;
    const choice = await vscode.window.showInformationMessage(
        'Enable AI vulnerability analysis for vulnerability explanations?',
        'Enable',
        'Not now'
    );
    if (choice === 'Enable') {
        await extensionContext.globalState.update('gooseConsent', 'enabled');
        return true;
    }
    await extensionContext.globalState.update('gooseConsent', 'disabled');
    return false;
}

function classifyGooseError(err: unknown): { type: string; message: string } {
    const msg = err instanceof Error ? err.message : String(err);
    if (/(canceled|cancelled|aborted|aborterror|operation was aborted|request aborted)/i.test(msg)) {
        return { type: 'canceled', message: msg };
    }
    if (/timeout/i.test(msg)) return { type: 'timeout', message: msg };
    if (/invalid json|parse/i.test(msg)) return { type: 'invalid_json', message: msg };
    if (/validation/i.test(msg)) return { type: 'validation_error', message: msg };
    if (/spawn|process/i.test(msg)) return { type: 'process_error', message: msg };
    return { type: 'unknown', message: msg };
}

function stripAnsi(input: string): string {
    const esc = String.fromCharCode(27);
    const ansiPattern = new RegExp(`${esc}\\[[0-9;]*m`, 'g');
    return input.replace(ansiPattern, '');
}

function findLastJsonObjectSpan(input: string): { start: number; end: number } | null {
    let inString = false;
    let escape = false;
    let depth = 0;
    let start = -1;
    let lastSpan: { start: number; end: number } | null = null;

    for (let i = 0; i < input.length; i += 1) {
        const ch = input[i];
        if (escape) {
            escape = false;
            continue;
        }
        if (ch === '\\') {
            escape = true;
            continue;
        }
        if (ch === '"') {
            inString = !inString;
            continue;
        }
        if (inString) continue;
        if (ch === '{') {
            if (depth === 0) start = i;
            depth += 1;
        } else if (ch === '}') {
            if (depth > 0) depth -= 1;
            if (depth === 0 && start !== -1) {
                lastSpan = { start, end: i + 1 };
                start = -1;
            }
        }
    }

    return lastSpan;
}

 
function parseGooseOutput(raw: string): unknown {
    const cleaned = stripAnsi(raw).trim();
    if (!cleaned) {
        throw new Error('No output from Goose');
    }

    const lines = cleaned
        .split(/\r?\n/)
        .map(line => line.trim())
        .filter(line => line.length > 0);

    if (lines.length > 0) {
        const lastLine = lines[lines.length - 1];
        if (lastLine.startsWith('{') && lastLine.endsWith('}')) {
            return JSON.parse(lastLine);
        }
    }

    const span = findLastJsonObjectSpan(cleaned);
    if (span) {
        const slice = cleaned.slice(span.start, span.end).trim();
        if (slice.startsWith('{') && slice.endsWith('}')) {
            return JSON.parse(slice);
        }
    }

    // Output is not JSON - may be a provider error message (e.g. out of credits)
    const trimmed = cleaned.trim();
    if (trimmed.length > 0 && trimmed.length < 1000) {
        throw new Error(trimmed);
    }
    throw new Error('Invalid JSON format from Goose');
}

 
function logGooseParseFailure(raw: string, err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    const cleaned = stripAnsi(raw);
    const max = 2000;
    const head = cleaned.slice(0, max);
    const tail = cleaned.length > max ? cleaned.slice(-max) : '';
    logGoose(`Goose JSON parse failed: ${msg}`);
    logGoose(`Goose raw stdout (head): ${head}`);
    if (tail) {
        logGoose(`Goose raw stdout (tail): ${tail}`);
    }
}

 
async function runSecureGooseWithRetry(
    context: unknown,
    workingDir: string,
    recipePath: string,
    signal: AbortSignal,
    maxRetries: number,
    timeoutMs: number
): Promise<string> {
    const gooseConfig = vscode.workspace.getConfiguration('trident.goose');
    const provider = gooseConfig.get<string>('provider', 'openrouter');
    const model = gooseConfig.get<string>('model', 'openai/gpt-5.1');
    const envOverrides: NodeJS.ProcessEnv = {
        GOOSE_PROVIDER: provider,
        GOOSE_MODEL: model
    };
    if (provider === 'openrouter' && extensionContext) {
        const apiKey = await extensionContext.secrets.get(TRIDENT_OPENROUTER_API_KEY);
        if (apiKey) {
            envOverrides.OPENROUTER_API_KEY = apiKey;
            envOverrides.GOOSE_PROVIDER__API_KEY = apiKey;
        }
    }
    let attempt = 0;
    let lastError: unknown = null;
    const max = Math.max(0, Math.min(3, maxRetries));
    const resolvedRecipePath = resolveRecipePathForExtension(recipePath, workingDir);
    while (attempt <= max) {
        if (signal.aborted) {
            throw new Error('Goose execution canceled');
        }
        try {
            return await secureGooseExecution(context, workingDir, resolvedRecipePath, signal, timeoutMs, envOverrides);
        } catch (err) {
            lastError = err;
            const { type } = classifyGooseError(err);
            if (type === 'validation_error' || type === 'invalid_json') break;
            if (attempt >= max) break;
            const delay = 300 * Math.pow(2, attempt);
            await new Promise(resolve => setTimeout(resolve, delay));
            attempt += 1;
        }
    }
    throw lastError ?? new Error('Goose execution failed');
}

// Satisfy TypeScript's "declared but never read" diagnostic for the Goose functions above.
// These are kept intact for when Goose is re-enabled; reading them here counts as a usage.
void [_getRecipeVersion, _ensureGooseAvailable, _ensureGooseConsent, parseGooseOutput, logGooseParseFailure, runSecureGooseWithRetry];

async function openSuggestedDiff(before: string, after: string, languageId: string | undefined, title: string) {
    const beforeDoc = await vscode.workspace.openTextDocument({ content: before, language: languageId });
    const afterDoc = await vscode.workspace.openTextDocument({ content: after, language: languageId });
    await vscode.commands.executeCommand('vscode.diff', beforeDoc.uri, afterDoc.uri, title);
}

async function applyCodeFixFromWebview(codeFix: { filePath?: string; before?: string; after?: string } | null | undefined) {
    if (!codeFix || !codeFix.filePath || !codeFix.before || !codeFix.after) {
        vscode.window.showWarningMessage('Apply fix failed: missing code fix data.');
        return;
    }
    if (codeFix.before.length > MAX_CODE_FIX_CHARS || codeFix.after.length > MAX_CODE_FIX_CHARS) {
        vscode.window.showWarningMessage('Apply fix failed: code fix payload too large.');
        return;
    }
    const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
    const projectRoot = workspaceFolder?.uri.fsPath;
    if (!projectRoot) {
        await openSuggestedDiff(codeFix.before, codeFix.after, undefined, 'Suggested fix (no workspace)');
        vscode.window.showWarningMessage('Apply fix failed: no workspace open. Showing suggested diff only.');
        return;
    }

    const resolvedPath = resolveWorkspacePath(codeFix.filePath, projectRoot);
    if (!resolvedPath) {
        await openSuggestedDiff(codeFix.before, codeFix.after, undefined, 'Suggested fix (invalid file path)');
        vscode.window.showWarningMessage('Apply fix failed: invalid file path. Showing suggested diff only.');
        return;
    }
    if (!fs.existsSync(resolvedPath)) {
        await openSuggestedDiff(codeFix.before, codeFix.after, undefined, `Suggested fix (missing file: ${path.basename(resolvedPath)})`);
        vscode.window.showWarningMessage(`Apply fix failed: file not found: ${resolvedPath}. Showing suggested diff only.`);
        return;
    }

    const doc = await vscode.workspace.openTextDocument(resolvedPath);
    const fileText = doc.getText();
    const occurrences = countOccurrences(fileText, codeFix.before);
    if (occurrences === 0) {
        await openSuggestedDiff(codeFix.before, codeFix.after, doc.languageId, `Suggested fix (no exact match): ${path.basename(resolvedPath)}`);
        vscode.window.showWarningMessage('Apply fix failed: expected code snippet not found in file. Showing suggested diff only.');
        return;
    }

    const applyAll = occurrences > 1
        ? await vscode.window.showWarningMessage(
            `Found ${occurrences} matching snippets in ${path.basename(resolvedPath)}. Apply all?`,
            { modal: true },
            'Apply All',
            'Apply First'
        )
        : 'Apply First';
    if (!applyAll) return;

    const updatedText = applyAll === 'Apply All'
        ? fileText.split(codeFix.before).join(codeFix.after)
        : fileText.replace(codeFix.before, codeFix.after);

    const previewDoc = await vscode.workspace.openTextDocument({
        content: updatedText,
        language: doc.languageId
    });
    await vscode.commands.executeCommand(
        'vscode.diff',
        doc.uri,
        previewDoc.uri,
        `Apply suggested fix: ${path.basename(resolvedPath)}`
    );

    const confirm = await vscode.window.showWarningMessage(
        `Apply suggested changes to ${path.basename(resolvedPath)}?`,
        { modal: true },
        'Apply'
    );
    if (confirm !== 'Apply') return;

    const edit = new vscode.WorkspaceEdit();
    const fullRange = new vscode.Range(
        doc.positionAt(0),
        doc.positionAt(fileText.length)
    );
    edit.replace(doc.uri, fullRange, updatedText);
    const applied = await vscode.workspace.applyEdit(edit);
    if (!applied) {
        vscode.window.showWarningMessage('Apply fix failed: could not apply workspace edit.');
        return;
    }
    vscode.window.showInformationMessage(`Applied suggested fix to ${path.basename(resolvedPath)}.`);
}

export function resolveWorkspacePath(filePath: string, projectRoot: string): string | null {
    const normalizedRoot = path.resolve(projectRoot);
    const candidate = path.isAbsolute(filePath)
        ? path.resolve(filePath)
        : path.resolve(normalizedRoot, filePath);

    if (!candidate.startsWith(normalizedRoot + path.sep) && candidate !== normalizedRoot) {
        return null;
    }
    return candidate;
}

export function countOccurrences(haystack: string, needle: string): number {
    if (!needle) return 0;
    let count = 0;
    let idx = 0;
    while (true) {
        const next = haystack.indexOf(needle, idx);
        if (next === -1) break;
        count += 1;
        idx = next + needle.length;
    }
    return count;
}

function cancelGooseAnalysis(vulnId: string) {
    let key = vulnId;
    try { key = sanitizeId(String(vulnId)); } catch { /* keep raw */ }
    const controller = gooseAbortControllers.get(key);
    if (!controller) return;
    controller.abort();
    gooseAbortControllers.delete(key);
    sendAiInsight(key, {
        canceled: true,
        status: 'AI model call ended.',
        analysis: null
    });
}

export async function onVulnSelected(vuln: VulnerabilitySelection) {
    // ===== PHASE 1: SECURITY VALIDATION =====
    console.log('🔒 Starting secure vulnerability analysis...');
    currentSelectedVuln = vuln;
    const config = getGooseConfig();
    gooseCache.configure({ maxEntries: config.cacheMaxEntries, maxAgeMs: config.cacheMaxAgeMs });
    gooseLimiter.setMaxConcurrency(config.maxConcurrency);
    gooseMetrics.totalRequests += 1;
    const requestStart = Date.now();

    let vulnIdForStatus = 'unknown';
    try { vulnIdForStatus = sanitizeId(String(vuln.id || `${vuln.packageName || 'pkg'}:${vuln.version || 'unknown'}:${vuln.title || 'vuln'}`)); } catch { /* use unknown */ }
    const providerSetting = vscode.workspace.getConfiguration('trident').get<string>('ai.provider');
    const providerTypeRaw = (providerSetting || '').trim();
    if (providerTypeRaw === 'goose') {
        // Goose is intentionally hidden from the provider selector for now.
        // Leave this branch in place so old workspace settings fail closed instead of silently
        // re-enabling a provider that still needs cache-key and credential-validation fixes.
        sendAiInsightError(
            vulnIdForStatus,
            'The selected AI provider is temporarily unavailable. Choose Claude, OpenAI, or Copilot in settings.',
            undefined,
            'goose'
        );
        vscode.window.showInformationMessage(
            'The selected AI provider is temporarily unavailable. Choose Claude, OpenAI, or Copilot in settings.'
        );
        logGoose('AI analysis skipped: Goose provider is disabled.');
        logGooseMetrics(0);
        return;
    }
    const providerType = (providerTypeRaw === 'claude' || providerTypeRaw === 'openai' || providerTypeRaw === 'copilot')
        ? (providerTypeRaw as ProviderType)
        : null;
    const sendStatus = (status: string) => sendAiInsight(vulnIdForStatus, { pending: true, status }, providerType);

    if (!providerType) {
        sendAiInsightError(vulnIdForStatus, 'No AI provider configured. Configure one to enable AI insights.');
        vscode.window.showInformationMessage(
            'No AI provider configured. Configure one to enable AI insights.',
            'Configure'
        ).then(choice => {
            if (choice === 'Configure') {
                void vscode.commands.executeCommand('trident.configureAIProvider');
            }
        });
        logGoose('AI analysis skipped: no provider configured.');
        logGooseMetrics(0);
        return;
    }

    // Register the AbortController NOW — before any async work — so Cancel works immediately.
    const abortController = new AbortController();
    const { signal } = abortController;
    gooseAbortControllers.set(vulnIdForStatus, abortController);

    // The Goose-era consent gate was designed for running an external CLI process.
    // For configured API providers (claude/openai/copilot) the user already gave
    // consent by setting up their API key or GitHub Copilot sign-in — skip the gate.
    if (extensionContext) {
        const existing = extensionContext.globalState.get<string>('gooseConsent');
        if (existing !== 'enabled') {
            void extensionContext.globalState.update('gooseConsent', 'enabled');
        }
    }

    sendStatus('Preparing AI analysis...');
    logGoose('Starting AI analysis...');
    if (signal.aborted) {
        gooseAbortControllers.delete(vulnIdForStatus);
        logGooseMetrics(0);
        return;
    }

    // SECURITY: Sanitize all inputs before processing
    let sanitizedVulnId: string;
    let sanitizedPkgName: string;
    let sanitizedVersion: string;
    let fallbackId = 'unknown';
    try {
        sanitizedVulnId = sanitizeId(String(vuln.id || `${vuln.packageName || 'pkg'}:${vuln.version || 'unknown'}:${vuln.title || 'vuln'}`));
        fallbackId = sanitizedVulnId;
        sanitizedPkgName = sanitizePackageName(vuln.packageName || '');
    } catch (err) {
        gooseAbortControllers.delete(vulnIdForStatus);
        const message = err instanceof Error ? err.message : String(err);
        sendAiInsightError(fallbackId, 'AI analysis failed due to invalid vulnerability data.');
        logGoose(`Input validation failed: ${message}`);
        gooseMetrics.errors += 1;
        logGooseMetrics(0);
        return;
    }
    try {
        sanitizedVersion = sanitizeVersion(vuln.version || '');
    } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        sanitizedVersion = 'unknown';
        logGoose(`Invalid version format; defaulting to "unknown": ${message}`);
    }

    // Get project root for secure file analysis
    const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
    const projectRoot = config.dataMode === 'metadata' ? undefined : workspaceFolder?.uri.fsPath;

    try {
        // ===== PHASE 2: ENHANCED CONTEXT BUILDING =====
        console.log('📊 Building enhanced vulnerability context...');

        // Build vulnerability context with sanitized inputs and enhanced schema
        const context = await buildVulnContext({
            vulnId: sanitizedVulnId,
            pkgName: sanitizedPkgName,
            pkgVersion: sanitizedVersion,
            npmSeverity: normalizeSeverity(vuln.severity),
            cvssScore: vuln.cvss?.score ?? null,
            cvssVector: vuln.cvss?.vectorString ?? null,
            cweIds: vuln.cweIds || [],
            cweNames: vuln.cweNames || [],
            githubAdvisoryId: vuln.githubAdvisoryId,
            githubSummary: vuln.githubSummary,
            githubUrl: vuln.githubUrl,
            paths: normalizePaths(vuln.paths),
            usedInFiles: config.dataMode === 'metadata' ? [] : (vuln.usedInFiles || []), // Will be auto-detected if empty/missing
            environment: normalizeEnvironment(vuln.environment), // Will be auto-detected if missing
            projectType: 'web-app', // Enterprise project classification
            projectRoot: projectRoot, // Enable secure file analysis
            fixInfo: normalizeFixInfo(vuln.fixAvailable),
            codeSnippet: config.dataMode === 'metadata' ? undefined : normalizeCodeSnippet(vuln.codeSnippet),
        });

        if (signal.aborted) throw new Error('Aborted');

        console.log(`📋 Context built with ${Object.keys(context).length} security-validated fields`);

        if (!extensionContext) {
            throw new Error('Extension context not initialized');
        }

        sendStatus(`Checking ${getProviderDisplayName(providerType)} connection...`);
        const provider = createProvider(providerType, extensionContext);
        await provider.validateConfig();

        if (signal.aborted) throw new Error('Aborted');

        // Check cache before calling the AI
        const cacheKey = sanitizedVulnId;
        const contextHash = computeContextHash(context);
        const cacheVersion = AI_CACHE_VERSION + ':' + providerType;
        const cachedInsight = gooseCache.get(cacheKey, contextHash, cacheVersion);
        if (cachedInsight) {
            gooseAbortControllers.delete(vulnIdForStatus);
            gooseMetrics.cacheHits += 1;
            sendAiInsight(sanitizedVulnId, cachedInsight, providerType);
            logGoose(`Cache hit for ${sanitizedVulnId}`);
            logGooseMetrics(0);
            return;
        }

        sendStatus('Generating AI analysis...');
        const modelInsight = await analyzeWithProvider(provider, context, signal);
        gooseAbortControllers.delete(vulnIdForStatus);

        // Save to cache and persist to disk
        gooseCache.set(cacheKey, modelInsight, contextHash, cacheVersion);
        savePersistentGooseCache();

        const executionTimeMs = Date.now() - requestStart;
        gooseMetrics.totalTimeMs += executionTimeMs;
        sendAiInsight(sanitizedVulnId, modelInsight, providerType);
        logGooseMetrics(executionTimeMs);
        recordGooseEvent({ type: 'success', vulnId: sanitizedVulnId, provider: providerType, executionTimeMs });
        
    } catch (err) {
        console.error('❌ Secure AI execution failed:', err);
        gooseAbortControllers.delete(vulnIdForStatus);
        const classified = classifyGooseError(err);
        if (classified.type === 'canceled') {
            logGoose(`AI analysis canceled for ${sanitizedVulnId}`);
            recordGooseEvent({ type: 'canceled', vulnId: sanitizedVulnId, provider: providerType });
            sendAiInsight(sanitizedVulnId, {
                canceled: true,
                status: 'AI model call ended.',
                analysis: null
            }, providerType);
            logGooseMetrics(0);
            return;
        }
        logGoose(`AI provider error (${classified.type}): ${classified.message}`);
        gooseMetrics.errors += 1;
        logGooseMetrics(0);
        recordGooseEvent({ type: 'error', vulnId: sanitizedVulnId, errorType: classified.type });
        
        // Enhanced error reporting - show user-friendly, action-oriented messages
        let errMsg = err instanceof Error ? err.message : String(err);
        errMsg = errMsg.replace(/^.*?Secure AI execution failed:\s*/i, '').replace(/^Error:\s*/i, '').trim();
        const lower = errMsg.toLowerCase();
        const isValidation = lower.includes('validation');
        const isCreditsOrAccount = /credits|account|provider|add more/i.test(errMsg);
        let secureErrorMessage: string;
        if (isValidation) {
            secureErrorMessage = 'AI output validation failed';
        } else if (isCreditsOrAccount) {
            secureErrorMessage = 'Please check your account with your provider to add more credits, then reopen this panel to generate your insights.';
        } else if (/api|key|auth|401|403|timeout|timed out|failed|error|not found|invalid|not available|copilot|sign in|consent|blocked|quota|rate.?limit/i.test(errMsg)) {
            secureErrorMessage = errMsg;
        } else {
            secureErrorMessage = 'AI analysis temporarily unavailable';
        }
            
        sendAiInsightError(
            sanitizedVulnId,
            secureErrorMessage,
            {
                timestamp: new Date().toISOString(),
                securityStatus: 'Error handled securely',
                originalPackage: `${sanitizedPkgName}@${sanitizedVersion}`,
                accessibilitySupport: true,
                errorScreenReaderText: `AI analysis failed for ${sanitizedPkgName}. ${secureErrorMessage}`
            },
            providerType
        );
        
        console.log(`🔒 Error handled securely for ${sanitizedPkgName}@${sanitizedVersion}`);
    }
}

function hasLockfile(projectRoot: string): boolean {
    const lockPaths = [
        path.join(projectRoot, 'package-lock.json'),
        path.join(projectRoot, 'yarn.lock'),
        path.join(projectRoot, 'pnpm-lock.yaml')
    ];
    return lockPaths.some(p => fs.existsSync(p));
}

async function ensureLockfileExists(projectRoot: string): Promise<void> {
    if (hasLockfile(projectRoot)) return;
    vscode.window.showInformationMessage('No lockfile found. Creating package-lock.json...');
    try {
        await execAsync('npm i --package-lock-only --ignore-scripts', {
            cwd: projectRoot,
            timeout: NPM_INSTALL_TIMEOUT_MS,
            maxBuffer: EXEC_MAX_BUFFER
        });
    } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`Lockfile creation failed (timeout ${NPM_INSTALL_TIMEOUT_MS / 1000}s): ${msg}`);
    }
}

async function runAuditWithLockfileFallback(projectRoot: string): Promise<unknown> {
    await ensureLockfileExists(projectRoot);
    try {
        return await runAudit(projectRoot);
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const lockfileMissing = /ENOLOCK|requires an existing lockfile|loadVirtual requires existing shrinkwrap file/i.test(
            message
        );

        if (!lockfileMissing) {
            throw error;
        }

        // Retry: create lockfile and run audit again
        vscode.window.showInformationMessage(
            'No lockfile found. Creating package-lock.json...'
        );
        await execAsync('npm i --package-lock-only --ignore-scripts', {
            cwd: projectRoot,
            timeout: NPM_INSTALL_TIMEOUT_MS,
            maxBuffer: EXEC_MAX_BUFFER
        });
        return await runAudit(projectRoot);
    }
}

async function runAudit(projectRoot: string): Promise<unknown> {
    try {
        const { stdout } = await execAsync('npm audit --json', {
            cwd: projectRoot,
            timeout: NPM_AUDIT_TIMEOUT_MS,
            maxBuffer: EXEC_MAX_BUFFER
        });
        return JSON.parse(stdout);
    } catch (error: unknown) {
        const execError = error as { stdout?: string; stderr?: string; message?: string };
        if (execError.stdout) {
            return JSON.parse(execError.stdout);
        }
        const stderr = execError.stderr?.trim();
        throw new Error(stderr || execError.message);
    }
}

function getNonce(): string {
    const possible = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let nonce = '';
    for (let i = 0; i < 32; i++) {
        nonce += possible.charAt(Math.floor(Math.random() * possible.length));
    }
    return nonce;
}

function getWebviewContent(webview: vscode.Webview): string {
    const nonce = getNonce();
    const d3Script = extensionContext
        ? webview.asWebviewUri(vscode.Uri.joinPath(extensionContext.extensionUri, 'node_modules', 'd3', 'dist', 'd3.min.js')).toString()
        : 'https://d3js.org/d3.v7.min.js';
    const csp = [
        "default-src 'none'",
        `img-src ${webview.cspSource} https: data:`,
        `style-src ${webview.cspSource} https: 'unsafe-inline'`,
        `font-src ${webview.cspSource} https: data:`,
        `script-src ${webview.cspSource} https: 'nonce-${nonce}'`
    ].join('; ');
    return `
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <meta http-equiv="Content-Security-Policy" content="${csp}">
      <title>Vulnerability Visualizer</title>
      <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css" rel="stylesheet">
      <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;700&display=swap" rel="stylesheet">
      <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;700&display=swap" rel="stylesheet">
      <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'IBM Plex Mono', monospace; background: #1e1e1e; color: #F7F7F7; overflow: hidden; }
        #app { width: 100vw; height: 100vh; position: relative; }
        #graph-container { width: 100%; height: 100%; transition: width 0.2s; position: absolute; top: 0; left: 0; z-index: 0; }
        #app.inspector-open #graph-container { width: 50%; }
        #metadata-panel {
          position: absolute; top: 0; left: 0; z-index: 1;
          background: rgba(30,30,30,0.4); backdrop-filter: blur(10px);
          padding: 25px; border-radius: 0; font-size: 14px;
          line-height: 1.6; min-width: 180px;
        }
        #metadata-panel .section { margin-bottom: 12px; }
        #metadata-panel .section-title { font-size: 14px; margin-bottom: 6px; }
        #metadata-panel .item {
          font-size: 12px; color: #BBBBBB;
          cursor: pointer; padding: 2px 6px; margin: 0 -6px; border-radius: 4px;
          transition: background 0.2s, color 0.2s; display: block;
        }
        #metadata-panel .item[data-severity] { cursor: pointer; }
        #metadata-panel .item[data-severity]:hover { background: rgba(255,255,255,0.08); color: #F7F7F7; border-radius: 0; }
        #metadata-panel .item:not([data-severity]) { cursor: default; }
        #metadata-panel .item.severity-selected { color: #F7F7F7; }
        #metadata-panel .item.severity-selected.severity-high,
        #metadata-panel .item.severity-selected.severity-moderate { color: #000000; }
        #metadata-panel .item.severity-selected.severity-critical { background: #B40E0E !important; border-radius: 0; }
        #metadata-panel .item.severity-selected.severity-high { background: #F16621 !important; border-radius: 0; }
        #metadata-panel .item.severity-selected.severity-moderate { background: #F19E21 !important; border-radius: 0; }
        #metadata-panel .item.severity-selected.severity-low { background: #285AFF !important; border-radius: 0; }
        #metadata-panel .item.severity-selected.severity-info { background: #555555 !important; border-radius: 0; }
        #metadata-panel .api-key-status {
          display: flex; align-items: center; gap: 6px; margin-top: 12px;
          font-family: 'IBM Plex Mono', monospace; font-size: 13px; font-weight: 400; color: #FFFFFE;
        }
        #inspector-panel {
          position: absolute; top: 0; right: 0; width: 50%; height: 100%;
          background: #252526; display: none; overflow-y: auto;
          border-left: 5px solid #F19E21; font-size: 14px;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        #inspector-panel.visible { display: block; }
        #inspector-panel .inspector-header {
          position: absolute; top: 0; left: 0; right: 0; height: 44px;
          display: flex; align-items: center; justify-content: space-between;
          padding: 0 12px; z-index: 5;
        }
        #inspector-panel .back-btn {
          display: none; align-items: center; gap: 6px; cursor: pointer;
          font-size: 15px; font-weight: 400; color: #FFFFFE; background: none; border: none;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        #inspector-panel .back-btn.visible { display: flex; }
        #inspector-panel .back-btn:hover { text-decoration: underline; }
        #inspector-panel .close-btn {
          position: absolute; top: 12px; right: 12px; cursor: pointer;
          color: #F7F7F7; font-size: 20px; padding: 4px; z-index: 10;
        }
        #inspector-panel .package-name.severity-pkg-name {
          font-family: 'IBM Plex Sans', sans-serif; font-weight: bold; font-size: 20px;
        }
        #inspector-panel .content { padding: 20px; padding-top: 50px; }
        #inspector-panel .dep-type { color: #BBBBBB; font-size: 14px; margin-bottom: 8px; }
        #inspector-panel .package-name { font-family: 'IBM Plex Sans', sans-serif; font-size: 32px; font-weight: 400; margin-bottom: 16px; }
        #inspector-panel .vul-section { margin: 16px 0; padding-top: 12px; border-top: 1px solid rgba(247,247,247,0.5); }
        #inspector-panel .vul-section.severity-inspector-vul-section { border-top: none; padding-top: 0; }
        #inspector-panel .vul-title { font-weight: bold; font-size: 20px; margin-bottom: 8px; }
        #inspector-panel .vul-summary { font-size: 15px; color: #BBBBBB; margin: 8px 0; max-height: 4.5em; overflow: hidden; }
        #inspector-panel .severity-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 12px 0; }
        #inspector-panel .severity-item .label { font-size: 14px; color: #BBBBBB; }
        #inspector-panel .severity-item .value { font-size: 15px; color: #F7F7F7; }
        #inspector-panel .remediation { background: #1A1A1A; border: 1px solid rgba(247,247,247,0.2); padding: 12px; margin: 12px 0; border-radius: 4px; display: flex; flex-direction: column; gap: 8px; }
        #inspector-panel .remediation-col { display: flex; flex-direction: column; gap: 4px; }
        #inspector-panel .remediation-line { font-size: 15px; color: #F7F7F7; }
        #inspector-panel .remediation--cols { flex-direction: row; align-items: center; gap: 16px; flex-wrap: nowrap; overflow: hidden; }
        #inspector-panel .remediation--cols .remediation-col { flex: 0 0 auto; width: fit-content; white-space: nowrap; }
        #inspector-panel .remediation--cols .remediation-cmd-col { flex: 1; display: flex; align-items: center; justify-content: flex-end; }
        #inspector-panel .remediation--cols .copy-cmd { margin: 0; width: fit-content; white-space: nowrap; }
        #inspector-panel .copy-cmd { font-family: 'IBM Plex Mono', monospace; background: #21252E; padding: 8px 12px; font-size: 12px; border-radius: 4px; display: flex; align-items: center; gap: 8px; cursor: pointer; }
        #inspector-panel .copy-cmd.view-details-cmd { font-family: 'IBM Plex Sans', sans-serif; }
        #inspector-panel .copy-cmd a { color: #0678CF; text-decoration: none; }
        #inspector-panel .copy-cmd a:hover { text-decoration: underline; }
        #inspector-panel .copy-cmd i,
        .copy-after-btn i,
        .action-item i { min-width: 1.2em; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0; }
        #inspector-panel .copy-cmd .copy-success-icon,
        .copy-success-icon { color: #000000 !important; background: #22c55e; border-radius: 50%; padding: 2px; display: inline-flex; align-items: center; justify-content: center; min-width: 1.2em; width: 1.2em; }
        .view-details-link { font-size: 15px; color: #BBBBBB; cursor: pointer; text-decoration: none; }
        .view-details-link:hover { text-decoration: underline; }
        .severity-info-row { display: flex; align-items: flex-start; gap: 8px; margin: 12px 0; font-size: 15px; color: #BBBBBB; }
        .severity-info-row i { margin-top: 2px; flex-shrink: 0; }
        .severity-info-row a { color: #0678CF; text-decoration: none; }
        .severity-info-row a:hover { text-decoration: underline; }
        .severity-info-row .severity-info-link { color: inherit; text-decoration: underline; }
        .severity-info-row .severity-info-link:hover { color: inherit; }
        .zoom-controls {
          position: absolute; bottom: 20px; left: 20px;
          display: flex; flex-direction: column; gap: 4px;
          z-index: 10;
        }
        .zoom-btn { width: 36px; height: 36px; border: 1px solid #555; background: #252526; color: #F7F7F7; cursor: pointer; border-radius: 4px; font-size: 18px; display: flex; align-items: center; justify-content: center; }
        .zoom-btn:hover { background: #333; }
        .node { cursor: pointer; }
        .node circle { }
        .node .node-label { font-family: 'IBM Plex Mono', monospace; font-size: 14px; fill: #F7F7F7; text-anchor: middle; }
        .link { stroke: #555; stroke-opacity: 0.6; fill: none; }
        .link.selected { stroke: #0678CF; stroke-width: 2; }
        .link.blast-radius { stroke: #F16621; stroke-width: 2; stroke-opacity: 0.8; stroke-dasharray: 6,4; }
        .blast-zone { fill: rgba(241,102,33,0.08); stroke: rgba(241,102,33,0.35); stroke-width: 1; }
        .accordion-header { display: flex; align-items: center; justify-content: space-between; cursor: pointer; padding: 8px 0; user-select: none; }
        .accordion-header:hover { color: #0678CF; }
        .accordion-chevron { transition: transform 0.2s ease; font-size: 14px; color: #BBBBBB; }
        .accordion-chevron.open { transform: rotate(180deg); }
        .accordion-body { max-height: 0; overflow: hidden; transition: max-height 0.3s ease; }
        .accordion-body.open { max-height: 2000px; }
        .via-package-link { color: #0678CF; cursor: pointer; text-decoration: underline; }

        /* AI Analysis Section Styles - WCAG 2.1 AA Compliant */
        .ai-section {
          background: #1A1A1A;
          border: 1px solid rgba(247,247,247,0.2);
          border-radius: 5px;
          padding: 0;
          margin: 20px 0;
          font-family: 'IBM Plex Sans', 'IBM Plex Mono', sans-serif;
          overflow: hidden;
        }
        .ai-section-inner {
          padding: 16px 20px 20px 20px;
        }
        .ai-pending {
          display: flex;
          flex-direction: column;
          align-items: flex-start;
          gap: 12px;
          font-size: 14px;
          color: #C9C9C9;
        }
        .ai-spinner {
          width: 18px;
          height: 18px;
          border: 2px solid rgba(241,158,33,0.3);
          border-top-color: #F19E21;
          border-radius: 50%;
          animation: spin 0.9s linear infinite;
        }
        @keyframes spin {
          to { transform: rotate(360deg); }
        }
        .ai-section:focus-within {
          border-color: rgba(247,247,247,0.2);
        }
        .ai-header {
          display: flex;
          align-items: center;
          margin-bottom: 10px;
          padding-bottom: 12px;
          border-bottom: 1px solid rgba(247,247,247,0.2);
          gap: 8px;
        }
        .ai-subheader {
          display: block;
          width: 100%;
          margin: 0 0 14px 0;
          padding: 0 2px 2px 2px;
        }
        .ai-body {
          display: block;
          width: 100%;
          clear: both;
        }
        .ai-ended {
          border-color: #666;
          background: rgba(102, 102, 102, 0.12);
        }
        .ai-summary {
          font-size: 14px;
          color: #C9C9C9;
          margin: 8px 0 12px 0;
          line-height: 1.5;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        .ai-title {
          font-size: 18px;
          font-weight: 600;
          color: #F7F7F7;
          display: flex;
          align-items: center;
          gap: 8px;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        .ai-subtitle {
          font-size: 15px;
          font-weight: 600;
          color: #BBBBBB;
          margin: 16px 0 6px 0;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        .ai-description {
          font-size: 14px;
          color: #C9C9C9;
          line-height: 1.5;
          margin: 4px 0 0 0;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        /* AI Banner - very first item inside ai-section */
        .ai-banner {
          background: #1A1A1A;
          border-bottom: 1px solid rgba(247,247,247,0.2);
          border-radius: 5px 5px 0 0;
          padding: 12px 16px;
        }
        .ai-banner-text {
          color: #F7F7F7;
          font-size: 13px;
          font-weight: 600;
          font-family: 'IBM Plex Sans', sans-serif;
          line-height: 1.4;
        }
        .ai-banner-meta {
          color: #BBBBBB;
          font-size: 11px;
          font-family: 'IBM Plex Sans', sans-serif;
          margin-top: 3px;
          line-height: 1.3;
        }
        /* Severity tags */
        .sev-tag {
          display: inline-block;
          padding: 3px 12px;
          border-radius: 30px;
          font-size: 13px;
          font-weight: 600;
          font-family: 'IBM Plex Sans', sans-serif;
          line-height: 1.4;
          vertical-align: middle;
        }
        .sev-low { background: #1a3a7a; color: #ffffff; }
        .sev-moderate { background: #E07B00; color: #000000; }
        .sev-high { background: #C84800; color: #ffffff; }
        .sev-critical { background: #B40E0E; color: #ffffff; }
        .sev-unknown { background: #555555; color: #ffffff; }
        /* Vulnerability stacked list in clustered severity */
        .vuln-list-container {
          border-radius: 5px;
          overflow: hidden;
          border: 1px solid rgba(247,247,247,0.2);
          margin-top: 10px;
        }
        .vuln-list-item {
          background: #1A1A1A;
          border-top: 1px solid rgba(247,247,247,0.2);
          padding: 10px 14px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 10px;
          cursor: pointer;
          transition: background 0.15s ease;
          text-decoration: none;
          overflow: hidden;
          min-height: 0;
        }
        .vuln-list-item:first-child {
          border-top: none;
        }
        .vuln-list-item:hover,
        .vuln-list-item:focus {
          background: rgba(247,247,247,0.06);
          outline: none;
        }
        .vuln-list-item:focus {
          outline: none;
        }
        .vuln-list-name {
          font-size: 16px;
          font-weight: 700;
          color: #CCCCCC;
          font-family: 'IBM Plex Sans', sans-serif;
          flex: 1;
          min-width: 0;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }
        .vuln-list-item .sev-tag {
          flex-shrink: 0;
          white-space: nowrap;
        }
        /* Action checkbox items */
        .action-check-item {
          display: flex;
          align-items: flex-start;
          gap: 10px;
          padding: 10px 0;
          border-bottom: 1px solid rgba(247,247,247,0.1);
          font-family: 'IBM Plex Sans', sans-serif;
        }
        .action-check-item:last-child {
          border-bottom: none;
        }
        .action-checkbox {
          width: 16px;
          height: 16px;
          min-width: 16px;
          margin-top: 3px;
          cursor: pointer;
          appearance: none;
          -webkit-appearance: none;
          background: transparent;
          border: 1.5px solid rgba(247,247,247,0.4);
          border-radius: 3px;
          position: relative;
          flex-shrink: 0;
        }
        .action-checkbox:checked {
          background: transparent;
          border-color: rgba(247,247,247,0.7);
        }
        .action-checkbox:checked::after {
          content: '';
          position: absolute;
          left: 3px;
          top: 0px;
          width: 5px;
          height: 9px;
          border: 2px solid #F7F7F7;
          border-top: none;
          border-left: none;
          transform: rotate(45deg);
        }
        .action-checkbox:focus {
          outline: none;
        }
        .action-check-label {
          flex: 1;
          font-size: 14px;
          color: #E0E0E0;
          line-height: 1.4;
          cursor: pointer;
        }
        .action-check-label.checked {
          text-decoration: line-through;
          color: #888888;
        }
        .action-check-timestamp {
          font-size: 11px;
          color: #888888;
          margin-top: 2px;
          display: block;
        }
        .compliance-badge {
          background: rgba(6, 120, 207, 0.2);
          color: #0678CF;
          padding: 4px 8px;
          border-radius: 4px;
          font-size: 12px;
          display: flex;
          align-items: center;
          gap: 4px;
        }
        
        /* Priority Section with Color-Blind Friendly Design */
        .priority-section {
          display: flex;
          align-items: center;
          gap: 16px;
          margin: 16px 0;
          padding: 12px;
          background: rgba(0,0,0,0.3);
          border-radius: 6px;
        }
        .priority-badge {
          position: relative;
          display: flex;
          align-items: baseline;
          gap: 2px;
          padding: 8px 12px;
          border-radius: 6px;
          font-weight: bold;
          min-height: 44px; /* WCAG touch target */
          min-width: 60px;
          justify-content: center;
        }
        .priority-critical { background: #B40E0E; color: #ffffff; }
        .priority-high { background: #F16621; color: #000000; }
        .priority-medium { background: #F19E21; color: #000000; }
        .priority-low { background: #285AFF; color: #ffffff; }
        .priority-info { background: #666666; color: #ffffff; }
        
        /* Visual patterns for color-blind users */
        .priority-pattern {
          position: absolute;
          top: 2px;
          right: 2px;
          width: 8px;
          height: 8px;
          border-radius: 2px;
        }
        .priority-critical .priority-pattern { 
          background: repeating-linear-gradient(45deg, transparent, transparent 2px, rgba(255,255,255,0.8) 2px, rgba(255,255,255,0.8) 4px);
        }
        .priority-high .priority-pattern {
          background: repeating-linear-gradient(90deg, transparent, transparent 2px, rgba(0,0,0,0.8) 2px, rgba(0,0,0,0.8) 4px);
        }
        .priority-medium .priority-pattern {
          background: repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.8) 2px, rgba(0,0,0,0.8) 4px);
        }
        
        .priority-score { font-size: 24px; }
        .priority-max { font-size: 16px; opacity: 0.8; }
        .priority-reason { 
          flex: 1; 
          font-size: 14px; 
          line-height: 1.4;
          color: #CCCCCC;
        }
        
        /* Content Sections */
        .explanation-section, .impact-section, .actions-section {
          margin: 20px 0;
        }
        .explanation-section h3, .impact-section h3, .actions-section h3 {
          color: #BBBBBB;
          font-size: 15px;
          margin-bottom: 8px;
          font-weight: 600;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        .human-explanation, .impact-description {
          font-size: 14px;
          line-height: 1.5;
          color: #C9C9C9;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        
        /* Action List with Keyboard Navigation */
        .action-list {
          list-style: none;
          padding: 0;
          margin: 0;
        }
        .action-item {
          width: 100%;
          text-align: left;
          background: rgba(0,0,0,0.3);
          border: 1px solid rgba(247,247,247,0.2);
          border-radius: 4px;
          padding: 12px;
          margin: 8px 0;
          cursor: pointer;
          transition: all 0.2s ease;
          min-height: 44px; /* WCAG touch target */
          display: flex;
          align-items: center;
          gap: 10px;
          color: #F7F7F7;
        }
        .action-item:hover, .action-item:focus {
          background: rgba(6, 120, 207, 0.2);
          border-color: #0678CF;
          outline: none;
          transform: translateX(4px);
        }
        .action-item:focus {
          box-shadow: 0 0 0 2px rgba(6, 120, 207, 0.5);
        }
        .action-text {
          font-size: 14px;
          line-height: 1.4;
        }
        .keyboard-hint {
          font-size: 12px;
          color: #BBBBBB;
          margin-top: 8px;
          display: flex;
          align-items: center;
          gap: 4px;
        }
        .action-copy {
          margin-left: auto;
          background: rgba(255,255,255,0.08);
          border: 1px solid rgba(247,247,247,0.2);
          color: #F7F7F7;
          font-size: 12px;
          padding: 4px 8px;
          border-radius: 4px;
        }
        
        /* Code Fix Section */
        .code-fix-section {
          background: rgba(0,0,0,0.4);
          border: 1px solid rgba(247,247,247,0.3);
          border-radius: 6px;
          padding: 16px;
          margin: 16px 0;
        }
        .code-fix-info {
          margin-bottom: 12px;
        }
        .file-path {
          font-size: 14px;
          color: #0678CF;
          margin-bottom: 6px;
          display: flex;
          align-items: center;
          gap: 6px;
        }
        .fix-description {
          font-size: 13px;
          color: #CCCCCC;
          line-height: 1.4;
        }
        .code-diff {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 12px;
          margin: 12px 0;
        }
        .diff-label {
          font-size: 12px;
          font-weight: bold;
          margin-bottom: 4px;
          color: #BBBBBB;
        }
        .diff-before .diff-label { color: #FF6B6B; }
        .diff-after .diff-label { color: #51CF66; }
        .code-diff pre {
          background: rgba(0,0,0,0.6);
          border: 1px solid rgba(247,247,247,0.1);
          border-radius: 4px;
          padding: 8px;
          font-size: 12px;
          overflow-x: auto;
          margin: 0;
        }
        .diff-before pre { border-left: 3px solid #FF6B6B; }
        .diff-after pre { border-left: 3px solid #51CF66; }
        
        .fix-warnings {
          background: rgba(241, 102, 33, 0.1);
          border: 1px solid rgba(241, 102, 33, 0.3);
          border-radius: 4px;
          padding: 12px;
          margin: 12px 0;
        }
        .warning-header {
          font-weight: bold;
          color: #F16621;
          margin-bottom: 8px;
          display: flex;
          align-items: center;
          gap: 6px;
        }
        .fix-warnings ul {
          margin: 0;
          padding-left: 16px;
        }
        .fix-warnings li {
          margin: 4px 0;
          font-size: 13px;
          line-height: 1.4;
        }
        
        .apply-fix-btn {
          background: linear-gradient(135deg, #51CF66 0%, #40C057 100%);
          color: #000000;
          border: none;
          padding: 12px 20px;
          border-radius: 6px;
          font-weight: bold;
          cursor: pointer;
          font-size: 14px;
          display: flex;
          align-items: center;
          gap: 8px;
          transition: all 0.2s ease;
          min-height: 44px; /* WCAG touch target */
        }
        .apply-fix-btn:hover {
          background: linear-gradient(135deg, #40C057 0%, #37B24D 100%);
          transform: translateY(-1px);
        }
        .apply-fix-btn:focus {
          outline: 2px solid #51CF66;
          outline-offset: 2px;
        }
        .copy-after-btn {
          background: rgba(6, 120, 207, 0.2);
          color: #0678CF;
          border: 1px solid rgba(6, 120, 207, 0.4);
          padding: 10px 14px;
          border-radius: 6px;
          font-weight: bold;
          cursor: pointer;
          font-size: 13px;
          display: inline-flex;
          align-items: center;
          gap: 8px;
          min-height: 44px;
          margin-right: 8px;
        }
        .copy-after-btn:hover {
          background: rgba(6, 120, 207, 0.35);
        }
        .add-api-key-btn {
          background: #2f2f2f;
          color: #e0e0e0;
          border: 1px solid #999;
        }
        .add-api-key-btn:hover,
        .add-api-key-btn:focus,
        .add-api-key-btn:active {
          background: #1a1a1a;
          color: #e0e0e0;
          border: 1px solid #2f2f2f;
        }
        
        /* Metadata Section */
        .metadata-section {
          margin-top: 20px;
          padding-top: 16px;
          border-top: 1px solid rgba(247,247,247,0.2);
        }
        .analysis-meta {
          font-size: 12px;
          color: #999999;
          font-style: italic;
        }
        .ai-disclaimer {
          font-size: 12px;
          color: #BBBBBB;
          margin-top: 10px;
        }
        
        /* Error State - gray box, white header/icon */
        .ai-error {
          border-color: #555;
          background: rgba(85, 85, 85, 0.2);
        }
        .ai-error .ai-header,
        .ai-error .ai-title {
          color: #FFFFFE;
        }
        .ai-error .ai-title i {
          color: #FFFFFE;
        }
        .ai-error .ai-content {
          color: #E0E0E0;
          font-size: 14px;
          padding: 12px;
          background: rgba(0,0,0,0.2);
          border-radius: 4px;
        }
        .ai-warning {
          border-color: #F19E21;
          background: rgba(241, 158, 33, 0.1);
        }
        .ai-warning .ai-header {
          color: #F19E21;
        }
        .ai-warning .ai-content {
          color: #FFD08A;
          font-size: 14px;
          padding: 12px;
          background: rgba(0,0,0,0.3);
          border-radius: 4px;
        }

        /* Feedback Section */
        .feedback-section {
          margin-top: 16px;
          padding-top: 12px;
          border-top: 1px solid rgba(247,247,247,0.2);
          display: flex;
          flex-direction: row;
          align-items: center;
          gap: 12px;
          flex-wrap: wrap;
        }
        .feedback-label {
          font-size: 13px;
          color: #BBBBBB;
          font-family: 'IBM Plex Sans', sans-serif;
          white-space: nowrap;
        }
        .feedback-buttons {
          display: flex;
          gap: 8px;
          flex-wrap: wrap;
        }
        .feedback-btn {
          border: 1px solid #555;
          background: #21252E;
          color: #F7F7F7;
          padding: 6px 14px;
          border-radius: 4px;
          cursor: pointer;
          font-size: 12px;
          font-family: 'IBM Plex Sans', sans-serif;
        }
        .feedback-btn:hover {
          border-color: #0678CF;
        }

        ${ACCESSIBILITY_CSS}

        /* High Contrast Mode Support */
        @media (prefers-contrast: high) {
          .ai-section { border-width: 3px; }
          .action-item { border-width: 2px; }
          .priority-badge { border: 2px solid currentColor; }
        }
        
        /* Reduced Motion Support */
        @media (prefers-reduced-motion: reduce) {
          .action-item, .apply-fix-btn { transition: none; }
          .action-item:hover, .apply-fix-btn:hover { transform: none; }
        }
      </style>
    </head>
    <body>
      <div id="app">
        <div id="graph-container">
          <div id="loading-state" style="display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%;gap:12px;color:#BBBBBB;">
            <i class="bi bi-hourglass-split" style="font-size:32px;"></i>
            <span style="font-size:16px;">Scanning packages...</span>
          </div>
        </div>
        <div id="metadata-panel"></div>
        <div id="inspector-panel">
          <div class="inspector-header">
            <button class="back-btn" id="back-to-severity" type="button"><i class="bi bi-arrow-left"></i><span id="back-btn-label"></span></button>
            <span class="close-btn" id="close-inspector">&times;</span>
          </div>
          <div class="content" id="inspector-content"></div>
        </div>
        <div class="zoom-controls">
          <button class="zoom-btn" id="zoom-in">+</button>
          <button class="zoom-btn" id="zoom-out">−</button>
        </div>
      </div>
      <script nonce="${nonce}">
        (function() {
          window.__vscodeApi = acquireVsCodeApi();
          window.__pendingLoadData = null;
          window.__pendingLoadStatus = null;
          window.__pendingLoadError = null;
          window.__handleLoadData = function(data) {
            if (typeof window.__renderVisualization === 'function') {
              var loadingEl = document.getElementById('loading-state');
              if (loadingEl) loadingEl.remove();
              try { window.__renderVisualization(data); } catch (e) {
                document.getElementById('app').innerHTML = '<p style="color:#F16621;">Error: ' + (e.message || e) + '</p>';
              }
            } else {
              window.__pendingLoadData = data;
              var el = document.querySelector('#loading-state span');
              if (el) el.textContent = 'Preparing visualization...';
            }
          };
          window.__handleLoadError = function(err) {
            var loadingEl = document.getElementById('loading-state');
            if (loadingEl) loadingEl.remove();
            document.getElementById('app').innerHTML = '<p style="color:#F16621;padding:20px;">Scan failed: ' + (err || 'Unknown') + '</p>';
          };
          window.addEventListener('message', function(event) {
            var msg = event.data;
            if (!msg) return;
            if (msg.command === 'loadStatus' && msg.status) {
              var el = document.querySelector('#loading-state span');
              if (el) el.textContent = msg.status;
            }
            if (msg.command === 'loadData') {
              window.__apiKeyInstalled = !!msg.apiKeyInstalled;
              window.__handleLoadData(msg.data);
            }
            if (msg.command === 'loadError') { window.__handleLoadError(msg.error); }
          });
          window.__vscodeApi.postMessage({ command: 'webviewReady' });
        })();
      </script>
      <script nonce="${nonce}" src="${d3Script}"></script>
      <script nonce="${nonce}">
        const vscode = window.__vscodeApi;
        ${ACCESSIBILITY_JS}
        if (typeof setupAccessibleNavigation === 'function') setupAccessibleNavigation();
        const SEVERITY_STYLES = {
          critical: { bg: '#B40E0E', text: '#FFFFFF', icon: 'bi-exclamation-octagon-fill' },
          high: { bg: '#F16621', text: '#000000', icon: 'bi-exclamation-triangle' },
          moderate: { bg: '#F19E21', text: '#000000', icon: 'bi-triangle-fill' },
          low: { bg: '#285AFF', text: '#FFFFFF', icon: 'bi-circle-fill' },
          info: { bg: '#555555', text: '#FFFFFF', icon: 'bi-info-circle' }
        };
        const CVSS_AV = { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' };
        const CVSS_AC = { L: 'Low', H: 'High' };
        const CVSS_PR = { N: 'None', L: 'Low', H: 'High' };
        const CVSS_UI = { N: 'None', R: 'Required' };
        const CVSS_AV_PHRASE = { N: 'exploitable over the network', A: 'exploitable by systems on the same network', L: 'exploitable by a local system user', P: 'exploitable with physical device access' };
        const CVSS_AC_PHRASE = { L: 'relatively easy to exploit', H: 'requiring specific conditions to exploit' };
        const CVSS_PR_PHRASE = { N: 'requiring no privileges', L: 'requiring a low-privilege account', H: 'requiring high privileges' };
        const CVSS_UI_PHRASE = { N: 'without user interaction', R: 'requiring user interaction' };

        let allNodes = [];
        let allNodeMap = {};
        let allFlatNodes = [];
        let zoomRef = null;
        let svgRef = null;
        let selectAndShowNodeFn = null;
        let blastZoneGrpRef = null;
        let nodeGrpRef = null;
        let lastSeverityInspector = null;
        let currentAiInsight = null;
        let currentVulnId = null;
        let currentAdvisoryMeta = null;
        let currentVulnMeta = null;
        let currentAiProvider = null;
        let currentAdvisories = [];
        let checkedActions = {};

        function getProviderLabel(provider) {
          if (provider === 'claude') return 'Claude';
          if (provider === 'openai') return 'OpenAI';
          if (provider === 'copilot') return 'GitHub Copilot';
          if (provider === 'goose') return 'Legacy AI provider';
          return 'AI provider';
        }

        window.__renderVisualization = function(data) {
          try {
            if (typeof d3 !== 'undefined') {
              renderVisualization(data);
            } else {
              document.getElementById('app').innerHTML = '<p style="color:#F16621;padding:20px;">Failed to load visualization (D3 not available). Please reload the scanner.</p>';
            }
          } catch (err) {
            const errMsg = err instanceof Error ? err.message : String(err);
            document.getElementById('app').innerHTML = '<p style="color:#F16621;padding:20px;">Visualization error: ' + escapeHtml(errMsg) + '</p>';
          }
        };
        if (window.__pendingLoadData) {
          window.__handleLoadData(window.__pendingLoadData);
          window.__pendingLoadData = null;
        }

        window.addEventListener('message', event => {
          const msg = event.data;
          if (msg.type === 'aiInsight' || msg.type === 'gooseInsight') handleAiInsight(msg.vulnId, msg.data, msg.provider);
          else if (msg.type === 'aiInsightError' || msg.type === 'gooseInsightError') handleAiInsightError(msg.vulnId, msg.error, msg.provider);
        });

        function showCopyFeedback(containerEl) {
          if (!containerEl) return;
          const icon = containerEl.querySelector('i.bi-clipboard') || containerEl.querySelector('i[class*="clipboard"]') || containerEl.querySelector('i');
          if (icon) {
            const origClass = typeof icon.className === 'string' ? icon.className : (icon.className.baseVal || 'bi bi-clipboard');
            icon.className = 'bi bi-check copy-success-icon';
            setTimeout(() => { icon.className = origClass; }, 1200);
          }
        }

        function copyWithFeedback(el) {
          const cmd = el.dataset.cmd;
          if (!cmd) return;
          navigator.clipboard.writeText(cmd);
          showCopyFeedback(el);
        }

        function renderVisualization(data) {
          if (data && data.error) {
            const err = data.error;
            const msg = (err && (err.summary || err.detail)) ? (err.summary || err.detail) : 'npm audit failed';
            document.getElementById('app').innerHTML =
              '<p style="color:#F16621;padding:20px;">Scan failed: ' + escapeHtml(msg) + '</p>';
            return;
          }
          const vulns = data.vulnerabilities || {};
          const meta = data.metadata || {};
          const vulCounts = meta.vulnerabilities || {};
          const depCounts = meta.dependencies || {};

          if (Object.keys(vulns).length === 0) {
            document.getElementById('app').innerHTML =
              '<div style="display:flex;align-items:center;justify-content:center;height:100%;font-size:18px;">No vulnerable packages detected</div>';
            return;
          }

          // Build a set of all package names that have their own vuln entry
          const vulnEntryNames = new Set(Object.keys(vulns));

          const nodes = [];
          const nodeMap = {};
          const links = [];

          function getAdvisories(via) {
            if (!Array.isArray(via)) return [];
            return via.filter(x => x && typeof x === 'object' && (x.severity || x.url || x.title));
          }

          // First pass: create nodes for every vuln entry (authoritative)
          for (const [name, v] of Object.entries(vulns)) {
            const vv = v;
            const advisories = getAdvisories(vv.via);
            const severity = (vv.severity || 'moderate').toLowerCase();
            const effects = vv.effects || [];
            const depCount = effects.length;
            const vulCount = advisories.length || 1;
            const node = { id: name, name, severity, depCount, vulCount, isDirect: vv.isDirect, data: vv };
            nodes.push(node);
            nodeMap[name] = node;
          }

          // Second pass: create links and effect-only nodes (packages not in vulns)
          for (const [name, v] of Object.entries(vulns)) {
            const vv = v;
            const effects = vv.effects || [];
            effects.forEach(e => {
              const targetName = typeof e === 'string' ? e : (e && e.name) || e;
              if (!targetName) return;
              if (!nodeMap[targetName]) {
                // Only create a ghost node if this package has no own vuln entry
                const ghost = { id: targetName, name: targetName, severity: 'info', depCount: 0, vulCount: 0, isDirect: false, data: {} };
                nodes.push(ghost);
                nodeMap[targetName] = ghost;
              }
              links.push({ source: nodeMap[name], target: nodeMap[targetName] });
            });
          }

          // Guardrail: cap rendering size to keep webview responsive
          const MAX_NODES = 800;
          if (nodes.length > MAX_NODES) {
            const severityRank = { critical: 4, high: 3, moderate: 2, low: 1, info: 0 };
            nodes.sort((a, b) => {
              const ra = severityRank[a.severity] ?? 0;
              const rb = severityRank[b.severity] ?? 0;
              if (rb !== ra) return rb - ra;
              return (b.vulCount || 0) - (a.vulCount || 0);
            });
            const kept = new Set(nodes.slice(0, MAX_NODES).map(n => n.id));
            const filteredNodes = nodes.filter(n => kept.has(n.id));
            const filteredLinks = links.filter(l => kept.has(l.source.id) && kept.has(l.target.id));
            document.getElementById('metadata-panel').innerHTML =
              '<div class="section"><div class="section-title">Large scan</div>' +
              '<div class="item">Showing top ' + MAX_NODES + ' of ' + nodes.length + ' packages for performance.</div></div>';
            allNodes = filteredNodes;
            allNodeMap = filteredNodes.reduce((acc, n) => { acc[n.id] = n; return acc; }, {});
            renderMetadata(vulCounts, depCounts);
            renderGraph(filteredNodes, filteredLinks);
            setupZoom();
            return;
          }

          allNodes = nodes;
          allNodeMap = nodeMap;
          // Use counts straight from meta.vulnerabilities in the payload
          renderMetadata(vulCounts, depCounts);
          renderGraph(nodes, links);
          setupZoom();
          document.getElementById('close-inspector').onclick = () => {
            document.getElementById('inspector-panel').classList.remove('visible');
            document.getElementById('app').classList.remove('inspector-open');
            lastSeverityInspector = null;
            document.getElementById('back-to-severity').classList.remove('visible');
            document.querySelectorAll('#metadata-panel .item.severity-selected').forEach(el => el.classList.remove('severity-selected'));
            d3.selectAll('.link').classed('selected', false).classed('blast-radius', false);
            if (nodeGrpRef) nodeGrpRef.selectAll('g').select('.node-bg').attr('stroke', 'none').attr('stroke-width', 0);
            if (blastZoneGrpRef) blastZoneGrpRef.selectAll('path').remove();
          };
          document.getElementById('back-to-severity').onclick = () => {
            if (lastSeverityInspector) {
              const selItem = document.querySelector('#metadata-panel .item[data-severity="' + lastSeverityInspector + '"]');
              const count = selItem ? parseInt(selItem.getAttribute('data-count') || '0', 10) : undefined;
              showSeverityInspector(lastSeverityInspector, count);
            }
          };
        }

        function showSeverityInspector(severity, metadataCount) {
          const packages = allNodes.filter(n => n.severity === severity);
          if (packages.length === 0) return;
          const totalDep = packages.reduce((s, p) => s + p.depCount, 0);
          let bestVector = null;
          let bestScore = -1;
          packages.forEach(p => {
            const viaItems = Array.isArray(p.data.via) ? p.data.via : [];
            viaItems.forEach(v => {
              if (v && typeof v === 'object' && v.cvss && v.cvss.vectorString) {
                const sc = (v.cvss.score || 0);
                if (sc > bestScore) { bestScore = sc; bestVector = v.cvss.vectorString; }
              }
            });
          });
          const cvssCopy = generateCVSSCopy(totalDep, bestVector);
          const sevCap = severity.charAt(0).toUpperCase() + severity.slice(1);
          const count = (typeof metadataCount === 'number' && metadataCount >= 0) ? metadataCount : packages.length;
          const pkgWord = count === 1 ? 'Package' : 'Packages';
          let html = '<div class="dep-type">Vulnerabilities</div>';
          html += '<div class="package-name">' + count + ' ' + sevCap + ' Severity ' + pkgWord + '</div>';
          html += '<div style="font-size:15px;color:#F7F7F7;margin-bottom:50px;line-height:1.5;">' + escapeHtml(cvssCopy) + '</div>';
          html += '<hr style="border:none;border-top:1px solid #555;margin:12px 0;" />';
          html += '<div class="severity-info-row"><i class="bi bi-info-circle"></i><span>Order is based on highest <a href="https://www.first.org/cvss/" target="_blank" class="severity-info-link">CVSS score</a> and total number of vulnerabilities.</span></div>';
          html += '<div class="vul-section severity-inspector-vul-section">';
          packages.sort((a, b) => {
            let scoreA = 0, scoreB = 0;
            (a.data.via || []).forEach(v => { if (v && v.cvss && v.cvss.score) scoreA = Math.max(scoreA, v.cvss.score); });
            (b.data.via || []).forEach(v => { if (v && v.cvss && v.cvss.score) scoreB = Math.max(scoreB, v.cvss.score); });
            if (scoreB !== scoreA) return scoreB - scoreA;
            return (b.vulCount || 0) - (a.vulCount || 0);
          });
          packages.forEach(p => {
            const v = p.data;
            const fix = v.fixAvailable;
            const upgradeTo = fix && typeof fix === 'object' && fix.version ? fix.version : (typeof fix === 'string' ? fix : fix === true ? 'latest' : null);
            const fixCmd = upgradeTo ? 'npm install ' + p.name + '@' + upgradeTo : '';
            const depCount = p.depCount || 0;
            html += '<div style="border:1px solid rgba(247,247,247,0.35);padding:12px;margin:8px 0;border-radius:4px;">';
            html += '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">';
            html += '<span class="package-name severity-pkg-name" style="margin-bottom:0;">' + escapeHtml(p.name) + '</span>';
            html += '<span class="view-details-link" data-action="view-package-details" data-pkg="' + escapeHtml(p.name) + '" data-severity="' + severity + '">View details</span>';
            html += '</div>';
            html += '<div class="remediation remediation--cols">';
            html += '<div class="remediation-col"><div class="remediation-line">Dependencies: ' + depCount + '</div><div class="remediation-line">Upgrade To: ' + (upgradeTo || '-') + '</div></div>';
            html += '<div class="remediation-col"><div class="remediation-line">Type: ' + (fix && fix.isSemVerMajor ? 'SemVer Major' : 'SemVer') + '</div><div class="remediation-line">Resolves: ' + (fix && fix.resolves ? fix.resolves.length + ' vulnerabilities' : '-') + '</div></div>';
            html += '<div class="remediation-cmd-col">';
            if (fixCmd) {
              html += '<div class="copy-cmd" data-action="copy-cmd" data-cmd="' + fixCmd.replace(/"/g, '&quot;') + '"><span>' + escapeHtml(fixCmd) + '</span><i class="bi bi-clipboard"></i></div>';
            } else {
              html += '<div class="copy-cmd view-details-cmd" data-action="view-package-details" data-pkg="' + escapeHtml(p.name) + '" data-severity="' + severity + '"><span>See advisory</span><i class="bi bi-box-arrow-up-right"></i></div>';
            }
            html += '</div>';
            html += '</div></div>';
          });
          html += '</div>';
          document.getElementById('inspector-content').innerHTML = html;
          document.getElementById('inspector-panel').classList.add('visible');
          document.getElementById('app').classList.add('inspector-open');
          document.getElementById('back-to-severity').classList.remove('visible');
          const s = SEVERITY_STYLES[severity] || SEVERITY_STYLES.moderate;
          document.getElementById('inspector-panel').style.borderLeftColor = s.bg;
          document.querySelectorAll('#metadata-panel .item.severity-selected').forEach(el => el.classList.remove('severity-selected'));
          const selItem = document.querySelector('#metadata-panel .item[data-severity="' + severity + '"]');
          if (selItem) selItem.classList.add('severity-selected');
          d3.selectAll('.link').classed('selected', false).classed('blast-radius', false);
          if (nodeGrpRef) nodeGrpRef.selectAll('g').select('.node-bg').attr('stroke', 'none').attr('stroke-width', 0);
          if (blastZoneGrpRef) blastZoneGrpRef.selectAll('path').remove();
          if (zoomRef && svgRef && packages.length > 0) {
            const topPkg = packages[0];
            const flat = allFlatNodes.find(n => n.id === topPkg.id);
            if (flat) {
              const container = document.getElementById('graph-container');
              const cw = container.clientWidth;
              const ch = container.clientHeight;
              const centerX = cw / 2;
              const centerY = ch / 2;
              const k = 1;
              const tx = centerX - flat.x * k;
              const ty = centerY - flat.y * k;
              d3.select(svgRef).call(zoomRef.transform, d3.zoomIdentity.translate(tx, ty).scale(k));
            }
          }
        }

        function renderMetadata(vulCounts, depCounts) {
          const totalVul = vulCounts.total || 0;
          const severities = ['info', 'low', 'moderate', 'high', 'critical'];
          let html = '<div class="section"><div class="section-title">' + totalVul + ' Vulnerabilities</div>';
          severities.forEach(sev => {
            const count = vulCounts[sev] || 0;
            const cls = 'item' + (count > 0 ? ' severity-' + sev : '');
            const attrs = count > 0 ? ' data-severity="' + sev + '" data-count="' + count + '"' : '';
            html += '<div class="' + cls + '"' + attrs + '>' + count + ' ' + (sev.charAt(0).toUpperCase() + sev.slice(1)) + '</div>';
          });
          html += '</div><div class="section"><div class="section-title">' + (depCounts.total||0) + ' Dependencies</div>' +
            '<div class="item">' + (depCounts.prod||0) + ' prod</div>' +
            '<div class="item">' + (depCounts.dev||0) + ' dev</div>' +
            '<div class="item">' + (depCounts.optional||0) + ' optional</div>' +
            '<div class="item">' + (depCounts.peer||0) + ' peer</div>' +
            '<div class="item">' + (depCounts.peerOptional||0) + ' peer optional</div></div>';
          if (window.__apiKeyInstalled) {
            html += '<div class="api-key-status"><i class="bi bi-check-circle-fill" style="color:#FFFFFE;font-size:14px;flex-shrink:0;" aria-hidden="true"></i><span>API Key installed</span></div>';
          }
          document.getElementById('metadata-panel').innerHTML = html;
          document.getElementById('metadata-panel').style.pointerEvents = 'auto';
          document.querySelectorAll('#metadata-panel .item[data-severity]').forEach(el => {
            el.onclick = () => {
              const sev = el.getAttribute('data-severity');
              const count = parseInt(el.getAttribute('data-count') || '0', 10);
              if (count > 0) showSeverityInspector(sev, count);
            };
          });
        }

        function renderGraph(nodes, links) {
          const container = document.getElementById('graph-container');
          container.innerHTML = '';
          const width = container.clientWidth;
          const height = container.clientHeight;

          const svg = d3.select(container).append('svg').attr('width', width).attr('height', height);
          const zoomG = svg.append('g');
          const g = zoomG.append('g');

          const nodeIds = new Set(nodes.map(n => n.id));
          const hasIncoming = new Set(links.map(l => l.target.id));
          const roots = nodes.filter(n => !hasIncoming.has(n.id));
          const childMap = {};
          links.forEach(l => {
            const pid = l.source.id;
            if (!childMap[pid]) childMap[pid] = [];
            childMap[pid].push(l.target);
          });
          function buildHierarchy(n, depth) {
            const children = (childMap[n.id] || []).map(c => buildHierarchy(c, depth + 1));
            return { data: n, children: children.length ? children : null, depth };
          }
          const rootNodes = roots.map(r => buildHierarchy(r, 0));
          const virtualRoot = { data: { id: '__root__', x: 0, y: 0 }, children: rootNodes };
          const margin = 80;
          const nodeSizeX = 180;
          const nodeSizeY = 80;

          const treeLayout = d3.tree()
            .nodeSize([nodeSizeX, nodeSizeY])
            .separation((a, b) => (a.parent === b.parent ? 1.2 : 1.5));
          const treeData = d3.hierarchy(virtualRoot, d => d.children);
          treeLayout(treeData);

          const flatNodes = [];
          treeData.each(d => { if (d.data.data && d.data.data.id !== '__root__') flatNodes.push({ ...d.data.data, x: d.x + margin, y: d.y + margin }); });
          allFlatNodes = flatNodes;

          const treeLinks = [];
          treeData.links().forEach(l => {
            if (l.source.data.data && l.source.data.data.id !== '__root__' && l.target.data.data && l.target.data.data.id !== '__root__') {
              treeLinks.push({ source: l.source.data.data, target: l.target.data.data, x1: l.source.x + margin, y1: l.source.y + margin, x2: l.target.x + margin, y2: l.target.y + margin });
            }
          });

          const blastZoneGrp = g.append('g').attr('class', 'blast-zone-group');
          blastZoneGrpRef = blastZoneGrp;
          const linkGrp = g.append('g');
          const link = linkGrp.selectAll('line').data(treeLinks).join('line').attr('class', 'link')
            .attr('x1', d => d.x1).attr('y1', d => d.y1).attr('x2', d => d.x2).attr('y2', d => d.y2);

          const nodeGrp = g.append('g');

          const node = nodeGrp.selectAll('g').data(flatNodes).join('g')
            .attr('class', 'node')
            .attr('data-node-id', d => d.id)
            .attr('transform', d => 'translate(' + d.x + ',' + d.y + ')');

          const nodeRadius = 18;
          node.each(function(d) {
            const gEl = d3.select(this);
            const s = SEVERITY_STYLES[d.severity] || SEVERITY_STYLES.moderate;
            const iconColor = (s.text === '#000000') ? '#000000' : '#F7F7F7';
            gEl.append('circle').attr('class', 'node-bg')
              .attr('r', nodeRadius)
              .attr('fill', s.bg)
              .attr('stroke', 'none')
              .attr('stroke-width', 5);
            gEl.append('foreignObject')
              .attr('x', -12).attr('y', -12)
              .attr('width', 24).attr('height', 24)
              .append('xhtml:div')
              .attr('xmlns', 'http://www.w3.org/1999/xhtml')
              .style('display', 'flex')
              .style('align-items', 'center')
              .style('justify-content', 'center')
              .style('width', '100%')
              .style('height', '100%')
              .style('background', 'transparent')
              .html(function() {
                const iconClass = 'bi ' + (s.icon || 'bi-info-circle');
                return '<i class="' + iconClass + '" style="font-size:18px;color:' + iconColor + ';background:transparent;" aria-hidden="true"></i>';
              });
            gEl.append('text').attr('class', 'node-label')
              .attr('y', -nodeRadius - 6)
              .attr('dy', '0.35em')
              .attr('text-anchor', 'middle')
              .text(d.name)
              .style('font-size', '14px')
              .style('fill', '#F7F7F7')
              .style('paint-order', 'stroke fill')
              .style('stroke', '#1e1e1e')
              .style('stroke-width', '2px');
          });

          function getBlastRadiusNodes(nodeId) {
            const result = [nodeId];
            const queue = [nodeId];
            while (queue.length) {
              const id = queue.shift();
              (childMap[id] || []).forEach(c => { result.push(c.id); queue.push(c.id); });
            }
            return result;
          }

          nodeGrpRef = nodeGrp;
          selectAndShowNodeFn = function(d) {
            document.querySelectorAll('#metadata-panel .item.severity-selected').forEach(el => el.classList.remove('severity-selected'));
            const blastIds = new Set(getBlastRadiusNodes(d.id));
            d3.selectAll('.link').classed('selected', l => (l.source && l.source.id === d.id) || (l.target && l.target.id === d.id))
              .classed('blast-radius', l => l.source && l.source.id === d.id && blastIds.has(l.target.id));
            nodeGrpRef.selectAll('g').each(function(n) {
              const shape = d3.select(this).select('.node-bg');
              const sel = n.id === d.id && n.isDirect;
              shape.attr('stroke', sel ? '#0678CF' : 'none').attr('stroke-width', sel ? 5 : 0);
            });
            blastZoneGrp.selectAll('path').remove();
            if (blastIds.size > 1) {
              const points = allFlatNodes.filter(n => blastIds.has(n.id)).map(n => [n.x, n.y]);
              const hull = d3.polygonHull(points);
              if (hull && hull.length >= 3) {
                const pathStr = 'M' + hull.map(p => p[0] + ',' + p[1]).join(' L') + ' Z';
                blastZoneGrp.append('path').attr('d', pathStr).attr('class', 'blast-zone');
              }
            }
            document.getElementById('inspector-panel').classList.add('visible');
            document.getElementById('app').classList.add('inspector-open');
            document.getElementById('inspector-panel').style.borderLeftColor = (SEVERITY_STYLES[d.severity] || SEVERITY_STYLES.moderate).bg;
            renderInspector(d);
            if (zoomRef && svgRef) {
              const flat = allFlatNodes.find(n => n.id === d.id);
              if (flat) {
                const container = document.getElementById('graph-container');
                const cw = container.clientWidth;
                const ch = container.clientHeight;
                const centerX = cw / 2;
                const centerY = ch / 2;
                const k = 1;
                const tx = centerX - flat.x * k;
                const ty = centerY - flat.y * k;
                d3.select(svgRef).call(zoomRef.transform, d3.zoomIdentity.translate(tx, ty).scale(k));
              }
            }
          };

          node.on('click', (ev, d) => {
            lastSeverityInspector = null;
            document.getElementById('back-to-severity').classList.remove('visible');
            selectAndShowNodeFn(d);
          });

          window.selectNodeByName = function(name) {
            const nd = allNodeMap[name] || allFlatNodes.find(n => n.id === name);
            if (nd && selectAndShowNodeFn) selectAndShowNodeFn(nd);
          };

          window.selectNodeFromSeverity = function(name, severity) {
            lastSeverityInspector = severity;
            const nd = allNodeMap[name] || allFlatNodes.find(n => n.id === name);
            if (nd && selectAndShowNodeFn) selectAndShowNodeFn(nd);
          };
        }

        function parseCVSS(vectorStr) {
          if (!vectorStr || typeof vectorStr !== 'string') return null;
          const m = vectorStr.match(/CVSS:3\\.1\\/([^\\s]+)/);
          if (!m) return null;
          const parts = {};
          m[1].split('/').forEach(p => { const [k,v] = p.split(':'); if (k && v) parts[k] = v; });
          return {
            av: CVSS_AV[parts.AV] || parts.AV,
            ac: CVSS_AC[parts.AC] || parts.AC,
            pr: CVSS_PR[parts.PR] || parts.PR,
            ui: CVSS_UI[parts.UI] || parts.UI,
            parts
          };
        }

        function generateCVSSCopy(depCount, vectorStr) {
          const parsed = vectorStr ? parseCVSS(vectorStr) : null;
          if (!parsed || !parsed.parts) {
            return 'Resolving these vulnerable packages protects ' + depCount + ' dependent package' + (depCount === 1 ? '' : 's') + '.';
          }
          const p = parsed.parts;
          const avPhrase = CVSS_AV_PHRASE[p.AV] || 'exploitable';
          const prPhrase = CVSS_PR_PHRASE[p.PR] || 'requiring privileges';
          const uiPhrase = CVSS_UI_PHRASE[p.UI] || 'with user interaction';
          const acPhrase = CVSS_AC_PHRASE[p.AC] || 'with varying complexity';
          return 'Resolving these vulnerable packages protects ' + depCount + ' dependent package' + (depCount === 1 ? '' : 's') + ' from attacks that are ' + avPhrase + ', ' + prPhrase + ', ' + uiPhrase + ', and ' + acPhrase + '.';
        }

        function renderInspector(d) {
          const v = d.data;
          const viaItems = Array.isArray(v.via) ? v.via : [];
          const viaPackageNames = viaItems.filter(x => typeof x === 'string');
          let advisories = viaItems.filter(x => x && typeof x === 'object' && (x.url || x.title || x.severity));
          if (advisories.length === 0 && viaPackageNames.length === 0) {
            advisories = [{ title: 'Vulnerability', severity: d.severity, url: '#', source: '-', overview: 'See npm audit for details.', range: v.range }];
          }
          currentAdvisories = advisories;
          checkedActions = {};
          const depType = d.isDirect ? 'Direct dependency' : 'Transitive dependency';
          let html = '<div class="dep-type">' + depType + '</div><div class="package-name">' + d.name + '</div>';

          const primaryAdv = advisories[0] || null;
          if (primaryAdv) {
            const cweIds = [];
            const cweNames = [];
            if (Array.isArray(primaryAdv.cwe)) {
              primaryAdv.cwe.forEach(c => {
                if (typeof c === 'string') cweIds.push(c);
                else if (c && typeof c === 'object') {
                  if (c.id) cweIds.push(c.id);
                  if (c.name) cweNames.push(c.name);
                }
              });
            }

            vscode.postMessage({
              command: 'vulnSelected',
              vuln: {
                id: primaryAdv.source || primaryAdv.url || d.id,
                packageName: d.name,
                version: v.version || v.range || '',
                severity: (primaryAdv.severity || v.severity || d.severity || 'moderate').toLowerCase(),
                cvss: primaryAdv.cvss || null,
                cweIds,
                cweNames,
                githubAdvisoryId: primaryAdv.source,
                githubSummary: primaryAdv.overview,
                githubUrl: primaryAdv.url,
                paths: v.paths || [],
                usedInFiles: v.usedInFiles || [],
                environment: v.environment || 'dev',
                fixAvailable: v.fixAvailable || { type: 'none' },
                codeSnippet: v.codeSnippet,
              }
            });
            currentVulnId = primaryAdv.source || primaryAdv.url || d.id;
            currentAiInsight = { pending: true };
            currentAdvisoryMeta = {
              source: primaryAdv.source || '',
              url: primaryAdv.url || '',
              cves: Array.isArray(primaryAdv.cves) ? primaryAdv.cves : (primaryAdv.cve ? [primaryAdv.cve] : [])
            };
            currentVulnMeta = {
              severity: (primaryAdv.severity || v.severity || d.severity || 'moderate').toLowerCase(),
              environment: v.environment || 'unknown',
              fixType: (v.fixAvailable && v.fixAvailable.type) ? v.fixAvailable.type : 'none'
            };
          } else {
            // Relay/transitive package: via contains only package-name strings, no advisory objects.
            // Still trigger AI analysis using the available package metadata.
            vscode.postMessage({
              command: 'vulnSelected',
              vuln: {
                id: d.id,
                packageName: d.name,
                version: v.range || v.version || '',
                severity: (v.severity || d.severity || 'moderate').toLowerCase(),
                cvss: null,
                cweIds: [],
                cweNames: [],
                githubAdvisoryId: undefined,
                githubSummary: viaPackageNames.length
                  ? 'Transitively vulnerable via: ' + viaPackageNames.join(', ')
                  : undefined,
                githubUrl: undefined,
                paths: v.paths || [],
                usedInFiles: v.usedInFiles || [],
                environment: v.environment || 'dev',
                fixAvailable: v.fixAvailable || { type: 'none' },
                codeSnippet: null,
              }
            });
            currentVulnId = d.id;
            currentAiInsight = { pending: true };
            currentAdvisoryMeta = null;
            currentVulnMeta = {
              severity: (v.severity || d.severity || 'moderate').toLowerCase(),
              environment: v.environment || 'unknown',
              fixType: (v.fixAvailable && v.fixAvailable.type) ? v.fixAvailable.type : 'none'
            };
          }
          // AI section renders ABOVE all vulnerabilities
          if (currentAiInsight && currentVulnId) {
            html += renderAiSection();
          }

          if (viaPackageNames.length > 0) {
            html += '<div style="margin-bottom:12px;font-size:14px;color:#BBBBBB;">Vulnerability from: ';
            html += viaPackageNames.map(pkg => '<span class="via-package-link" data-pkg="' + escapeHtml(pkg) + '" data-action="select-node">' + escapeHtml(pkg) + '</span>').join(', ');
            html += '</div>';
          }
          const totalAdv = advisories.length;
          const vulWord = totalAdv === 1 ? 'Vulnerability' : 'Vulnerabilities';
          html += '<div class="vul-section"><div class="vul-title">' + totalAdv + ' ' + vulWord + '</div>';

          const byTitle = {};
          advisories.forEach(adv => {
            const t = (adv.title || 'Unknown').trim();
            if (!byTitle[t]) byTitle[t] = [];
            byTitle[t].push(adv);
          });

          Object.keys(byTitle).forEach(title => {
            const group = byTitle[title];
            const count = group.length;
            const versions = group.map(a => a.range || v.range || '-').filter(Boolean);
            if (count > 1) {
              const accordionId = 'acc-' + Math.random().toString(36).slice(2);
              html += '<div class="accordion-item" style="margin:12px 0;">';
              html += '<div class="accordion-header" data-action="toggle-accordion" data-target="' + accordionId + '">';
              html += '<span>' + count + '-' + title + '</span>';
              html += '<span class="accordion-chevron"><i class="bi bi-chevron-down"></i></span></div>';
              html += '<div id="' + accordionId + '" class="accordion-body">';
              html += '<div style="font-size:14px;color:#BBBBBB;margin-bottom:12px;">Impact across ' + count + ' installed package versions: ' + versions.join(', ') + '</div>';
            }
            group.forEach(adv => {
              const cvss = adv.cvss ? parseCVSS(adv.cvss.vectorString) : null;
              const versionInfo = adv.range || v.range || '-';
              const scoreDisplay = adv.cvss && adv.cvss.score ? adv.cvss.score + ' (' + adv.severity + ')' : adv.severity;
              html += '<div style="border:1px solid rgba(247,247,247,0.35);padding:12px;margin:8px 0;border-radius:4px;">';
              html += '<div style="font-size:14px;color:#BBBBBB;margin-bottom:6px;">REFERENCE: <a href="' + (adv.url||'#') + '" style="color:#0678CF;">' + (adv.source||'') + '</a></div>';
              html += '<div style="font-size:14px;color:#BBBBBB;margin-bottom:8px;">Vulnerability reported for package version: ' + escapeHtml(versionInfo) + '</div>';
              if (count === 1) html += '<div class="vul-title" style="margin-bottom:8px;">' + escapeHtml(adv.title||'') + '</div>';
              html += '<div class="vul-summary">' + escapeHtml((adv.overview||adv.summary||'').substring(0, 200)) + '</div>';
              html += '<div class="severity-grid">';
              html += '<div class="severity-item"><div class="label">Severity</div><div class="value">' + scoreDisplay + '</div></div>';
              html += '<div class="severity-item"><div class="label">Attack Vector</div><div class="value">' + (cvss ? cvss.av : '-') + '</div></div>';
              html += '<div class="severity-item"><div class="label">Privileges Required</div><div class="value">' + (cvss ? cvss.pr : '-') + '</div></div>';
              html += '<div class="severity-item"><div class="label">User Interaction</div><div class="value">' + (cvss ? cvss.ui : '-') + '</div></div></div>';
              const fix = v.fixAvailable;
              const upgradeTo = fix && typeof fix === 'object' && fix.version ? fix.version : (typeof fix === 'string' ? fix : fix === true ? 'latest' : null);
              const fixCmd = upgradeTo ? 'npm install ' + d.name + '@' + upgradeTo : '';
              const advUrl = adv.url || '#';
              if (upgradeTo) {
                html += '<div class="remediation" style="flex-direction:row;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">';
                html += '<span style="font-size:14px;color:#BBBBBB;white-space:nowrap;">Upgrade To: <strong style="color:#F7F7F7;">' + escapeHtml(upgradeTo) + '</strong></span>';
                html += '<div class="copy-cmd" style="margin:0;width:fit-content;margin-left:auto;" data-action="copy-cmd" data-cmd="' + fixCmd.replace(/"/g, '&quot;') + '"><span>' + escapeHtml(fixCmd) + '</span><i class="bi bi-clipboard"></i></div>';
                html += '</div>';
              }
              if (adv.cwe && adv.cwe.length) {
                html += '<div style="margin-top:12px;display:flex;align-items:flex-end;justify-content:space-between;gap:12px;">';
                html += '<div>';
                html += '<div style="font-size:18px;">Weakness Classification (CWE)</div>';
                adv.cwe.forEach(cwe => {
                  const num = (cwe + '').replace(/^CWE-?/i, '');
                  const url = 'https://cwe.mitre.org/data/definitions/' + num + '.html';
                  html += '<div style="font-size:15px;color:#BBBBBB;margin:4px 0;"><a href="' + url + '" target="_blank" style="color:#0678CF;">' + cwe + '</a></div>';
                });
                html += '</div>';
                html += '<a href="' + escapeHtml(advUrl) + '" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:6px;white-space:nowrap;text-decoration:none;color:#6BB8FF;font-size:13px;padding:5px 10px;border:1px solid rgba(107,184,255,0.35);border-radius:4px;flex-shrink:0;">See advisory <i class="bi bi-box-arrow-up-right" style="font-size:11px;"></i></a>';
                html += '</div>';
              } else if (!upgradeTo) {
                html += '<div style="margin-top:12px;display:flex;justify-content:flex-end;">';
                html += '<a href="' + escapeHtml(advUrl) + '" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:6px;white-space:nowrap;text-decoration:none;color:#6BB8FF;font-size:13px;padding:5px 10px;border:1px solid rgba(107,184,255,0.35);border-radius:4px;">See advisory <i class="bi bi-box-arrow-up-right" style="font-size:11px;"></i></a>';
                html += '</div>';
              }
              html += '</div>';
            });
            if (count > 1) html += '</div></div>';
          });
          html += '</div>';
          
          document.getElementById('inspector-content').innerHTML = html;
          const backBtn = document.getElementById('back-to-severity');
          const label = document.getElementById('back-btn-label');
          if (lastSeverityInspector) {
            const sevCap = lastSeverityInspector.charAt(0).toUpperCase() + lastSeverityInspector.slice(1);
            label.textContent = 'All ' + sevCap + ' Severities';
            backBtn.classList.add('visible');
          } else {
            backBtn.classList.remove('visible');
          }
        }

        function escapeHtml(str) {
          const s = (str === null || str === undefined) ? '' : String(str);
          return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
        }

        function handleAiInsight(vulnId, insightData, provider) {
          currentAiInsight = insightData;
          currentVulnId = vulnId;
          currentAiProvider = provider || null;
          
          const currentContent = document.getElementById('inspector-content').innerHTML;
          if (currentContent && currentContent.length > 0) {
            renderAiSection();
          }
          if (insightData && insightData.canceled) {
            announceToScreenReader('AI model call ended for ' + vulnId);
          } else {
            announceToScreenReader('AI security analysis completed for ' + vulnId);
          }
        }

        function handleAiInsightError(vulnId, error, provider) {
          currentAiInsight = { error: error || 'AI analysis failed' };
          currentVulnId = vulnId;
          currentAiProvider = provider || null;
          
          const currentContent = document.getElementById('inspector-content').innerHTML;
          if (currentContent && currentContent.length > 0) {
            renderAiSection();
          }
        }

        function insertOrReplaceAiSection(html) {
          const inspectorContent = document.getElementById('inspector-content');
          if (!inspectorContent) return;
          const existingAiSection = inspectorContent.querySelector('.ai-section');
          if (existingAiSection) {
            existingAiSection.outerHTML = html;
          } else {
            inspectorContent.innerHTML += html;
          }
        }

        const SHIELD_SPARK_ICON = '<svg width="20" height="20" viewBox="0 0 16 16" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" style="flex-shrink:0;">' +
          '<path d="M8 1L2.5 3.5V8C2.5 11.5 5 13.8 8 15C11 13.8 13.5 11.5 13.5 8V3.5L8 1Z" fill="#F7F7F7"/>' +
          '<path d="M9.5 4.5L6.5 9H9L7 13.5L11.5 7.5H8.8L9.5 4.5Z" fill="#1A1A1A"/>' +
          '</svg>';

        function buildAiSectionHtml(options) {
          const summaryMeta = options.summaryMeta || '';
          const bodyHtml = options.bodyHtml || '';
          const bannerHtml = options.bannerHtml || '';
          const kindClass = options.kind ? ' ai-' + options.kind : '';
          const ariaLabel = options.ariaLabel || 'AI Security Analysis';
          const sectionRole = options.role || 'region';
          const ariaLive = options.ariaLive ? ' aria-live="' + escapeHtml(options.ariaLive) + '"' : '';

          return '<section class="ai-section' + kindClass + '" role="' + escapeHtml(sectionRole) + '" aria-label="' + escapeHtml(ariaLabel) + '"' + ariaLive + '>' +
            (bannerHtml ? bannerHtml : '') +
            '<div class="ai-section-inner">' +
            '<div class="ai-header">' +
            '<div class="ai-title">' + SHIELD_SPARK_ICON + ' AI Security Analysis</div>' +
            '</div>' +
            (summaryMeta ? '<div class="ai-subheader">' + summaryMeta + '</div>' : '') +
            '<div class="ai-body">' + bodyHtml + '</div>' +
            '</div>' +
            '</section>';
        }

        function getSeverityTagClass(severity) {
          const s = (severity || '').toLowerCase();
          if (s === 'critical') return 'sev-critical';
          if (s === 'high') return 'sev-high';
          if (s === 'moderate' || s === 'medium') return 'sev-moderate';
          if (s === 'low') return 'sev-low';
          return 'sev-unknown';
        }

        function getSeverityLabel(severity) {
          const s = (severity || '').toLowerCase();
          if (s === 'moderate') return 'Moderate';
          if (s === 'critical') return 'Critical';
          if (s === 'high') return 'High';
          if (s === 'low') return 'Low';
          return severity ? severity.charAt(0).toUpperCase() + severity.slice(1) : 'Unknown';
        }

        function renderAiSection() {
          if (!currentAiInsight) return '';
          
          const insight = currentAiInsight;
          if (insight.pending) {
            const statusText = insight.status || 'Generating AI analysis…';
            const providerLabel = getProviderLabel(currentAiProvider);
            const bannerHtml = '<div class="ai-banner">' +
              '<div class="ai-banner-text">AI-suggested explanation and fix. Review before applying changes.</div>' +
              '</div>';
            const bodyHtml = '<div class="ai-pending"><span class="ai-spinner" aria-hidden="true"></span><span>' + escapeHtml(statusText) + '</span></div>' +
              '<div style="margin-top:12px;"><button class="copy-after-btn" data-action="ai-cancel" aria-label="Cancel AI analysis">' +
              '<i class="bi bi-x-circle"></i> Cancel</button></div>';
            const pendingHtml = buildAiSectionHtml({
              kind: 'pending',
              expanded: true,
              role: 'status',
              ariaLive: 'polite',
              ariaLabel: 'AI Security Analysis in progress',
              bannerHtml: bannerHtml,
              summaryMeta: '<div class="provider-chip">' + escapeHtml(providerLabel) + '</div>',
              bodyHtml: bodyHtml
            });
            insertOrReplaceAiSection(pendingHtml);
            return pendingHtml;
          }

          if (insight.canceled) {
            const bannerHtml = '<div class="ai-banner">' +
              '<div class="ai-banner-text">AI-suggested explanation and fix. Review before applying changes.</div>' +
              '</div>';
            const canceledHtml = buildAiSectionHtml({
              kind: 'ended',
              expanded: true,
              role: 'status',
              ariaLive: 'polite',
              ariaLabel: 'AI Security Analysis ended',
              bannerHtml: bannerHtml,
              summaryMeta: '<div class="provider-chip">' + escapeHtml(getProviderLabel(currentAiProvider)) + '</div>',
              bodyHtml: '<div class="ai-content">AI model call ended.</div>' +
                '<div class="ai-content" style="margin-top:8px;">You can run this analysis again if you want a fresh result.</div>' +
                '<div style="margin-top:12px;"><button class="copy-after-btn" data-action="ai-retry" aria-label="Analyze">' +
                '<i class="bi bi-arrow-clockwise"></i> Analyze</button></div>'
            });
            insertOrReplaceAiSection(canceledHtml);
            return canceledHtml;
          }
          
          // Handle error state
          if (insight.error) {
            const isNoApiKey = insight.error === 'NO_API_KEY';
            if (isNoApiKey) {
              const noKeyHtml = buildAiSectionHtml({
                kind: 'error',
                expanded: true,
                role: 'alert',
                ariaLabel: 'API Key Required',
                summaryMeta: '<div class="provider-chip">' + escapeHtml(getProviderLabel(currentAiProvider)) + '</div>',
                bodyHtml: '<div class="ai-content">To generate AI insights, configure the selected provider in settings.</div>' +
                  '<button class="copy-after-btn add-api-key-btn" data-action="open-api-key-tab" style="margin-top:12px;">Configure AI provider</button>',
              });
              insertOrReplaceAiSection(noKeyHtml);
              return noKeyHtml;
            }
            const isMissingLegacyProvider = (insight.error || '').toLowerCase().includes('goose cli not found');
            if (isMissingLegacyProvider) {
              const warningHtml = buildAiSectionHtml({
                kind: 'warning',
                expanded: true,
                role: 'alert',
                ariaLabel: 'AI Provider Unavailable',
                summaryMeta: '<div class="provider-chip">' + escapeHtml(getProviderLabel(currentAiProvider)) + '</div>',
                bodyHtml: '<div class="ai-content">The selected provider could not be started from this environment.</div>' +
                  '<div class="ai-content" style="margin-top:8px;">' +
                  '<strong>Try:</strong><br/>1) Open AI provider settings<br/>2) Select a supported provider<br/>3) Retry the analysis' +
                  '</div>',
              });
              insertOrReplaceAiSection(warningHtml);
              return warningHtml;
            }
            const errorHtml = buildAiSectionHtml({
              kind: 'error',
              expanded: true,
              role: 'alert',
              ariaLabel: 'AI Analysis Unavailable',
              summaryMeta: '<div class="provider-chip">' + escapeHtml(getProviderLabel(currentAiProvider)) + '</div>',
              bodyHtml: '<div class="ai-content">' + escapeHtml(insight.error) + '</div>'
            });
            insertOrReplaceAiSection(errorHtml);
            return errorHtml;
          }
          
          // Handle new enterprise format with validation/analysis/accessibility/metadata structure
          const analysis = normalizeAnalysis(insight.analysis || insight); // Fallback for older format
          const accessibility = insight.accessibility || {};
          const metadata = insight.metadata || {};
          
          if (!analysis) return '';

          // Build banner - always shown as very first item
          let bannerMetaLine = '';
          if (metadata.analysisTimestamp) {
            bannerMetaLine = 'Analysis completed: ' + formatTimestamp(metadata.analysisTimestamp);
            if (metadata.processingTime) {
              bannerMetaLine += ' \u2022 Processing time: ' + metadata.processingTime;
            }
          }
          const bannerHtml = '<div class="ai-banner">' +
            '<div class="ai-banner-text">AI-suggested explanation and fix. Review before applying changes.</div>' +
            (bannerMetaLine ? '<div class="ai-banner-meta">' + escapeHtml(bannerMetaLine) + '</div>' : '') +
            '</div>';

          let bodyHtml = '';

          // --- What this means ---
          if (analysis.humanExplanation) {
            bodyHtml += '<div class="explanation-section">';
            bodyHtml += '<div class="ai-subtitle">What this means</div>';
            bodyHtml += '<p class="human-explanation">' + escapeHtml(analysis.humanExplanation) + '</p>';
            bodyHtml += '</div>';
          }

          // --- Impact on your project ---
          const impactText = analysis.impactOnProject || buildImpactParagraph(currentVulnMeta, currentAdvisories);
          if (impactText) {
            bodyHtml += '<div class="impact-section">';
            bodyHtml += '<div class="ai-subtitle">Impact on your project</div>';
            bodyHtml += '<p class="impact-description">' + escapeHtml(impactText) + '</p>';
            bodyHtml += '</div>';
          }

          // --- Clustered Severity ---
          if (analysis.priorityScore) {
            const sevLabel = getPrioritySeverityLabel(analysis.priorityScore);
            const tagClass = getSeverityTagClass(sevLabel);
            const scoreDisplay = analysis.priorityScore + '/5';
            const rationale = analysis.severityRationale || buildSeverityRationaleFallback(analysis.priorityScore, sevLabel, currentVulnMeta);

            bodyHtml += '<div class="explanation-section">';
            bodyHtml += '<div class="ai-subtitle" style="display:inline-flex;align-items:center;gap:8px;">Clustered Severity: <span class="sev-tag ' + tagClass + '" aria-label="Severity score ' + escapeHtml(scoreDisplay) + '">' + escapeHtml(scoreDisplay) + '</span></div>';
            if (rationale) {
              bodyHtml += '<p class="ai-description" style="margin:6px 0 10px 0;">' + escapeHtml(rationale) + '</p>';
            }

            // Vulnerability list
            if (currentAdvisories && currentAdvisories.length > 0) {
              bodyHtml += '<div class="vuln-list-container" role="list">';
              currentAdvisories.forEach((adv, idx) => {
                const advTitle = adv.title || 'Unknown Vulnerability';
                const advSev = adv.severity || (currentVulnMeta ? currentVulnMeta.severity : 'unknown');
                const advTagClass = getSeverityTagClass(advSev);
                const advSevLabel = getSeverityLabel(advSev);
                const vulnAnchorId = 'vuln-entry-' + idx;
                bodyHtml += '<div class="vuln-list-item" role="listitem" tabindex="0" data-action="scroll-to-vuln" data-vuln-idx="' + idx + '" aria-label="' + escapeHtml(advTitle) + ', ' + escapeHtml(advSevLabel) + ' severity">';
                bodyHtml += '<span class="vuln-list-name">' + escapeHtml(advTitle) + '</span>';
                bodyHtml += '<span class="sev-tag ' + advTagClass + '">' + escapeHtml(advSevLabel) + ' Severity</span>';
                bodyHtml += '</div>';
              });
              bodyHtml += '</div>';
            }
            bodyHtml += '</div>';
          }

          if (analysis.incomplete) {
            bodyHtml += '<div class="ai-content" style="margin-top:12px;color:#F19E21;">AI output incomplete. Showing available fields only.</div>';
          }

          if (analysis.codeFix && analysis.codeFix.filePath) {
            bodyHtml += renderCodeFixSection(analysis.codeFix);
          }

          // --- Recommended Actions (checkboxes) ---
          if (analysis.recommendedActions && analysis.recommendedActions.length > 0) {
            bodyHtml += '<div class="actions-section">';
            bodyHtml += '<div class="ai-subtitle">Recommended Actions</div>';
            bodyHtml += '<div role="list">';
            analysis.recommendedActions.forEach((action, idx) => {
              const checkId = 'ai-action-chk-' + idx;
              const isChecked = !!(checkedActions && checkedActions[idx]);
              const ts = isChecked && checkedActions[idx] ? checkedActions[idx] : '';
              bodyHtml += '<div class="action-check-item" role="listitem">';
              bodyHtml += '<input type="checkbox" class="action-checkbox" id="' + checkId + '" data-action="toggle-action-check" data-action-idx="' + idx + '"' + (isChecked ? ' checked' : '') + ' aria-label="' + escapeHtml(action) + '">';
              bodyHtml += '<div>';
              bodyHtml += '<label class="action-check-label' + (isChecked ? ' checked' : '') + '" for="' + checkId + '">' + escapeHtml(action) + '</label>';
              if (isChecked && ts) {
                bodyHtml += '<span class="action-check-timestamp">Completed: ' + escapeHtml(ts) + '</span>';
              }
              bodyHtml += '</div>';
              bodyHtml += '</div>';
            });
            bodyHtml += '</div>';
            bodyHtml += '</div>';
          }

          // --- Feedback (horizontal) ---
          bodyHtml += '<div class="feedback-section">';
          bodyHtml += '<span class="feedback-label">Was this analysis helpful?</span>';
          bodyHtml += '<div class="feedback-buttons">';
          bodyHtml += '<button class="feedback-btn" data-action="ai-feedback" data-helpful="true">Helpful</button>';
          bodyHtml += '<button class="feedback-btn" data-action="ai-feedback" data-helpful="false">Not helpful</button>';
          bodyHtml += '</div>';
          bodyHtml += '</div>';

          // summaryMeta empty: provider chip and compliance badge both hidden per UI spec
          const summaryMeta = '';

          let existingExpanded = false;
          const inspectorContent = document.getElementById('inspector-content');
          const existingAiSection = inspectorContent ? inspectorContent.querySelector('.ai-section') : null;
          if (existingAiSection) {
            existingExpanded = existingAiSection.getAttribute('data-expanded') !== 'false';
          }

          const html = buildAiSectionHtml({
            kind: '',
            expanded: existingExpanded,
            ariaLabel: accessibility.ariaLabel || 'AI Security Analysis',
            bannerHtml: bannerHtml,
            summaryMeta: summaryMeta,
            bodyHtml: bodyHtml,
          });

          if (existingAiSection) {
            existingAiSection.outerHTML = html;
          } else {
            inspectorContent.innerHTML += html;
          }

          return html;
        }

        function buildImpactText(vulnMeta) {
          if (!vulnMeta) return '';
          const parts = [];
          if (vulnMeta.severity) parts.push('Severity: ' + vulnMeta.severity.charAt(0).toUpperCase() + vulnMeta.severity.slice(1));
          if (vulnMeta.environment) parts.push('Environment: ' + vulnMeta.environment);
          if (vulnMeta.fixType && vulnMeta.fixType !== 'none') parts.push('Fix available: ' + vulnMeta.fixType);
          return parts.join(' \u2022 ');
        }

        function buildImpactParagraph(vulnMeta, advisories) {
          if (!vulnMeta) return '';
          const sev = (vulnMeta.severity || 'unknown').toLowerCase();
          const sevCap = sev.charAt(0).toUpperCase() + sev.slice(1);
          const env = vulnMeta.environment === 'dev' ? 'development' : (vulnMeta.environment === 'prod' ? 'production' : 'your project\\'s');
          const count = Array.isArray(advisories) ? advisories.length : 0;
          const vulnWord = count === 1 ? 'vulnerability' : 'vulnerabilities';
          const hasFix = vulnMeta.fixType && vulnMeta.fixType !== 'none';
          return sevCap + ' severity ' + (count > 0 ? count + ' ' + vulnWord + ' affect' : 'vulnerabilities affect') + ' this package in your ' + env + ' environment.' +
            (hasFix ? ' A fix is available and should be applied promptly.' : ' No automatic fix is currently available — review the advisory for mitigations.');
        }

        function buildSeverityRationaleFallback(score, sevLabel, vulnMeta) {
          if (!score) return '';
          const label = (sevLabel || 'unknown');
          const labelCap = label.charAt(0).toUpperCase() + label.slice(1);
          const fixPart = vulnMeta && vulnMeta.fixType && vulnMeta.fixType !== 'none'
            ? ' A fix is available, which reduces long-term risk if applied.'
            : ' No fix is currently available, increasing the urgency of mitigation.';
          return 'This package receives a ' + labelCap + ' priority rating (' + score + '/5) based on the severity of its known vulnerabilities, their exploitability, and overall exposure in this project.' + fixPart;
        }

        function getPrioritySeverityLabel(score) {
          if (score >= 5) return 'critical';
          if (score >= 4) return 'high';
          if (score >= 3) return 'moderate';
          if (score >= 2) return 'low';
          return 'low';
        }

        function renderExplainabilityText() {
          if (!currentVulnMeta) return '';
          const parts = [];
          if (currentVulnMeta.severity) parts.push('Severity: ' + currentVulnMeta.severity);
          if (currentVulnMeta.environment) parts.push('Environment: ' + currentVulnMeta.environment);
          if (currentVulnMeta.fixType) parts.push('Fix available: ' + currentVulnMeta.fixType);
          if (!parts.length) return '';
          return '<p class="ai-description" style="margin:6px 0 8px 0;">' + escapeHtml(parts.join(' \u2022 ')) + '</p>';
        }

        function renderCodeFixSection(codeFix) {
          let html = '<div class="code-fix-section">';
          html += '<h3>Suggested code fix</h3>';
          html += '<div class="code-fix-info">';
          html += '<div class="file-path"><i class="bi bi-file-earmark-code"></i> ' + escapeHtml(codeFix.filePath) + '</div>';
          html += '<div class="fix-description">' + escapeHtml(codeFix.description || '') + '</div>';
          html += '</div>';
          
          if (codeFix.before && codeFix.after) {
            html += '<div class="code-diff">';
            html += '<div class="diff-before">';
            html += '<div class="diff-label">Before:</div>';
            html += '<pre><code>' + escapeHtml(codeFix.before) + '</code></pre>';
            html += '</div>';
            html += '<div class="diff-after">';
            html += '<div class="diff-label">After:</div>';
            html += '<pre><code>' + escapeHtml(codeFix.after) + '</code></pre>';
            html += '</div>';
            html += '</div>';
          }
          
          if (codeFix.warnings && codeFix.warnings.length > 0) {
            html += '<div class="fix-warnings" role="alert">';
            html += '<div class="warning-header"><i class="bi bi-exclamation-triangle"></i> Important notes:</div>';
            html += '<ul>';
            codeFix.warnings.forEach(warning => {
              html += '<li>' + escapeHtml(warning) + '</li>';
            });
            html += '</ul>';
            html += '</div>';
          }

          html += '<div class="ai-disclaimer" style="margin-top:8px;">' +
            '<i class="bi bi-info-circle" aria-hidden="true"></i> ' +
            'AI output may be wrong. Verify against your codebase and run unit/integration tests before shipping.' +
            '</div>';
          
          html += '<div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:8px;">';
          if (codeFix.after) {
            html += '<button class="copy-after-btn" data-action="copy-after" aria-label="Copy suggested code fix">';
            html += '<i class="bi bi-clipboard"></i> Copy After Code';
            html += '</button>';
          }
          html += '<button class="apply-fix-btn" data-action="apply-fix" aria-label="Apply suggested code fix">';
          html += '<i class="bi bi-check-circle"></i> Apply Fix';
          html += '</button>';
          html += '</div>';
          
          html += '</div>';
          return html;
        }

        function getPriorityClass(score) {
          if (score >= 5) return 'priority-critical';
          if (score >= 4) return 'priority-high';
          if (score >= 3) return 'priority-medium';
          if (score >= 2) return 'priority-low';
          return 'priority-info';
        }

        function formatTimestamp(timestamp) {
          try {
            return new Date(timestamp).toLocaleString();
          } catch {
            return timestamp;
          }
        }

        function renderAdvisoryMeta(meta) {
          if (!meta) return '';
          let html = '<div class="metadata-section">';
          html += '<div class="analysis-meta"><strong>Advisory source:</strong> ';
          if (meta.url) {
            html += '<a href="' + meta.url + '" style="color:#0678CF;">' + escapeHtml(meta.source || meta.url) + '</a>';
          } else {
            html += escapeHtml(meta.source || 'Unknown');
          }
          html += '</div>';
          if (meta.cves && meta.cves.length > 0) {
            html += '<div class="analysis-meta"><strong>CVEs:</strong> ';
            html += meta.cves.map(cve => {
              const cveText = escapeHtml(cve);
              const nvd = 'https://nvd.nist.gov/vuln/detail/' + cveText;
              return '<a href="' + nvd + '" style="color:#0678CF;">' + cveText + '</a>';
            }).join(', ');
            html += '</div>';
          }
          html += '</div>';
          return html;
        }

        function renderExplainability() {
          if (!currentVulnMeta) return '';
          let html = '<div class="metadata-section">';
          html += '<div class="analysis-meta"><strong>Why this priority:</strong></div>';
          html += '<div class="analysis-meta">Severity: ' + escapeHtml(currentVulnMeta.severity || '-') + '</div>';
          html += '<div class="analysis-meta">Environment: ' + escapeHtml(currentVulnMeta.environment || '-') + '</div>';
          html += '<div class="analysis-meta">Fix available: ' + escapeHtml(currentVulnMeta.fixType || '-') + '</div>';
          html += '</div>';
          return html;
        }

        function normalizeAnalysis(raw) {
          if (!raw || typeof raw !== 'object') return null;
          const asString = (v) => (typeof v === 'string' ? v : '');
          const asArray = (v) => (Array.isArray(v) ? v.filter(x => typeof x === 'string') : []);
          const priorityToScore = (p) => {
            if (p === 'high') return 4;
            if (p === 'medium') return 3;
            if (p === 'low') return 2;
            return null;
          };
          const normalized = {
            title: asString(raw.title),
            humanExplanation: asString(raw.humanExplanation) || asString(raw.explanation),
            summary: asString(raw.devFacingSummary) || asString(raw.summary),
            devFacingSummary: asString(raw.devFacingSummary) || asString(raw.summary),
            priorityScore: priorityToScore(raw.priority),
            priorityLabel: asString(raw.priority),
            impactOnProject: asString(raw.impactOnProject) || '',
            severityRationale: asString(raw.severityRationale) || '',
            recommendedActions: asArray(raw.recommendedActions),
            codeFix: raw.codeFix && typeof raw.codeFix === 'object' ? raw.codeFix : undefined
          };
          const requiredMissing = !normalized.humanExplanation;
          normalized.incomplete = requiredMissing;
          return normalized;
        }

        function cancelAiAnalysis() {
          if (!currentVulnId) return;
          vscode.postMessage({ command: 'aiCancel', vulnId: currentVulnId });
        }

        function applyCodeFix() {
          if (!currentAiInsight) return;
          const analysis = currentAiInsight.analysis || currentAiInsight;
          if (!analysis?.codeFix) return;
          
          // Send message to VS Code extension to apply the fix
          vscode.postMessage({
            command: 'applyCodeFix',
            vulnId: currentVulnId,
            codeFix: analysis.codeFix
          });
        }

        function copyCodeFixAfter() {
          if (!currentAiInsight) return;
          const analysis = currentAiInsight.analysis || currentAiInsight;
          const after = analysis?.codeFix?.after;
          if (!after) return;
          navigator.clipboard.writeText(after);
          announceToScreenReader('Suggested fix copied to clipboard');
        }

        function copyAction(actionText) {
          if (!actionText) return;
          navigator.clipboard.writeText(actionText);
          announceToScreenReader('Action copied to clipboard');
        }

        function sendAiFeedback(helpful) {
          if (!currentVulnId) return;
          let reason = '';
          if (!helpful) {
            reason = prompt('What was unhelpful? (optional)') || '';
          }
          vscode.postMessage({
            command: 'aiFeedback',
            vulnId: currentVulnId,
            helpful: !!helpful,
            reason: reason
          });
          announceToScreenReader('Thanks for your feedback');
        }

        // Event delegation to avoid inline handlers (CSP-safe)
        document.addEventListener('click', (event) => {
          const target = event.target instanceof Element ? event.target.closest('[data-action]') : null;
          if (!target) return;
          const action = target.getAttribute('data-action');
          if (!action) return;
          switch (action) {
            case 'select-node': {
              event.preventDefault();
              const pkg = target.getAttribute('data-pkg');
              if (pkg) selectNodeByName(pkg);
              break;
            }
            case 'view-package-details': {
              event.preventDefault();
              const pkg = target.getAttribute('data-pkg');
              const sev = target.getAttribute('data-severity');
              if (pkg && sev) selectNodeFromSeverity(pkg, sev);
              break;
            }
            case 'toggle-accordion': {
              const targetId = target.getAttribute('data-target');
              const body = targetId ? document.getElementById(targetId) : null;
              const chevron = target.querySelector('.accordion-chevron');
              if (body) body.classList.toggle('open');
              if (chevron) chevron.classList.toggle('open');
              break;
            }
            case 'toggle-ai-section': {
              event.preventDefault();
              const aiSection = target.closest('.ai-section');
              if (!aiSection) break;
              const expanded = aiSection.getAttribute('data-expanded') !== 'false';
              const nextExpanded = !expanded;
              aiSection.setAttribute('data-expanded', nextExpanded ? 'true' : 'false');
              target.setAttribute('aria-expanded', nextExpanded ? 'true' : 'false');
              target.setAttribute('aria-label', nextExpanded ? 'Collapse AI analysis' : 'Expand AI analysis');
              break;
            }
            case 'copy-cmd': {
              const cmd = target.getAttribute('data-cmd');
              if (cmd) { navigator.clipboard.writeText(cmd); showCopyFeedback(target); }
              break;
            }
            case 'ai-cancel': {
              cancelAiAnalysis();
              break;
            }
            case 'ai-retry': {
              event.preventDefault();
              vscode.postMessage({ command: 'aiRetry' });
              break;
            }
            case 'open-api-key-tab': {
              vscode.postMessage({ command: 'configureAiProvider' });
              break;
            }
            case 'copy-action': {
              const text = target.getAttribute('data-action-text');
              if (text) { copyAction(text); showCopyFeedback(target); }
              break;
            }
            case 'ai-feedback': {
              const helpful = target.getAttribute('data-helpful') === 'true';
              sendAiFeedback(helpful);
              break;
            }
            case 'copy-after': {
              copyCodeFixAfter();
              showCopyFeedback(target);
              break;
            }
            case 'apply-fix': {
              applyCodeFix();
              break;
            }
            case 'scroll-to-vuln': {
              event.preventDefault();
              const idx = parseInt(target.getAttribute('data-vuln-idx') || '0', 10);
              const inspectorContent = document.getElementById('inspector-content');
              if (!inspectorContent) break;
              // Find all vulnerability entry blocks (border-styled divs) in the vul-section
              const vulSection = inspectorContent.querySelector('.vul-section');
              if (!vulSection) break;
              const vulEntries = vulSection.querySelectorAll('div[style*="border:1px solid rgba(247,247,247,0.35)"]');
              const entry = vulEntries[idx] || vulEntries[0];
              if (entry) {
                entry.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
              }
              break;
            }
          }
        });

        // Checkbox state handler (change event, not click)
        document.addEventListener('change', (event) => {
          const target = event.target instanceof Element ? event.target : null;
          if (!target) return;
          const action = target.getAttribute('data-action');
          if (action !== 'toggle-action-check') return;
          const idx = parseInt(target.getAttribute('data-action-idx') || '0', 10);
          const checked = target.checked;
          if (!checkedActions) checkedActions = {};
          if (checked) {
            checkedActions[idx] = new Date().toLocaleString();
          } else {
            delete checkedActions[idx];
          }
          // Update label and timestamp without full re-render
          const item = target.closest('.action-check-item');
          if (item) {
            const label = item.querySelector('.action-check-label');
            if (label) {
              if (checked) { label.classList.add('checked'); } else { label.classList.remove('checked'); }
            }
            let tsEl = item.querySelector('.action-check-timestamp');
            if (checked) {
              if (!tsEl) {
                tsEl = document.createElement('span');
                tsEl.className = 'action-check-timestamp';
                const labelContainer = item.querySelector('label')?.parentElement;
                if (labelContainer) labelContainer.appendChild(tsEl);
              }
              tsEl.textContent = 'Completed: ' + checkedActions[idx];
            } else {
              if (tsEl) tsEl.remove();
            }
          }
        });

        function setupZoom() {
          const container = document.getElementById('graph-container');
          const svg = container.querySelector('svg');
          if (!svg) return;
          const zoomG = svg.querySelector('g');
          const zoom = d3.zoom().scaleExtent([0.2, 4]).on('zoom', ev => {
            zoomG.setAttribute('transform', ev.transform.toString());
          });
          d3.select(svg).call(zoom);
          zoomRef = zoom;
          svgRef = svg;
          document.getElementById('zoom-in').onclick = () => {
            d3.select(svg).transition().duration(200).call(zoom.scaleBy, 1.3);
          };
          document.getElementById('zoom-out').onclick = () => {
            d3.select(svg).transition().duration(200).call(zoom.scaleBy, 0.77);
          };
        }

      </script>
    </body>
    </html>
    `;
}

export function deactivate() {}

// import * as vscode from 'vscode';
// import { exec } from 'child_process';
// import * as fs from 'fs';
// import * as path from 'path';
// import { promisify } from 'util';

// const execAsync = promisify(exec);

// type AuditMetadata = {
//     dependencies?: {
//         prod?: number;
//         dev?: number;
//         optional?: number;
//         peer?: number;
//         peerOptional?: number;
//         total?: number;
//     };
// };

// type AuditResult = {
//     metadata?: AuditMetadata;
//     vulnerabilities?: Record<string, unknown>;
// };

// type ExecErrorWithOutput = Error & {
//     stdout?: string;
//     stderr?: string;
// };

// // This method is called when your extension is activated
// export function activate(context: vscode.ExtensionContext) {
//     // Register a command
//     const disposable = vscode.commands.registerCommand('vulnerability-scanner.scan', async () => {
//         vscode.window.showInformationMessage('Vulnerability Package Scanner activated!');
//         await runNpmAudit();
//     });

//     context.subscriptions.push(disposable);
// }

// // This function runs npm audit and handles the JSON output
// async function runNpmAudit() {
//     const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
//     if (!workspaceFolder) {
//         vscode.window.showWarningMessage(
//             'In order to use scanning features, you can open a Node project folder.'
//         );
//         return;
//     }

//     const projectRoot = workspaceFolder.uri.fsPath;
//     const packageJsonPath = path.join(projectRoot, 'package.json');
//     if (!fs.existsSync(packageJsonPath)) {
//         vscode.window.showWarningMessage('No package.json found in the opened folder.');
//         return;
//     }

//     try {
//         const auditResults = await runAuditWithLockfileFallback(projectRoot);
//         parseAuditResults(auditResults);
//     } catch (error) {
//         const message = error instanceof Error ? error.message : String(error);
//         vscode.window.showErrorMessage(`npm audit error: ${message}`);
//     }
// }

// // Function to process audit results
// function parseAuditResults(results: AuditResult) {
//     console.log('Vulnerability Scan Results:', results);

//     const dependencies = results.metadata?.dependencies;
//     if (dependencies) {
//         const depMessage = [
//             `Dependencies: ${dependencies.total ?? 0}`,
//             `prod ${dependencies.prod ?? 0}`,
//             `dev ${dependencies.dev ?? 0}`,
//             `optional ${dependencies.optional ?? 0}`,
//             `peer ${dependencies.peer ?? 0}`,
//             `peer optional ${dependencies.peerOptional ?? 0}`
//         ].join(' | ');

//         vscode.window.showInformationMessage(depMessage);
//     } else {
//         vscode.window.showWarningMessage(
//             'Scan completed, but dependency metadata was missing from npm audit output.'
//         );
//     }
// }

// // This method is called when your extension is deactivated
// export function deactivate() {}

// async function runAuditWithLockfileFallback(projectRoot: string): Promise<AuditResult> {
//     try {
//         return await runAudit(projectRoot);
//     } catch (error) {
//         const message = error instanceof Error ? error.message : String(error);
//         const lockfileMissing = /ENOLOCK|requires an existing lockfile|loadVirtual requires existing shrinkwrap file/i.test(
//             message
//         );

//         if (!lockfileMissing) {
//             throw error;
//         }

//         // If the selected project has no lockfile yet, create one and retry once.
//         await execAsync('npm i --package-lock-only --ignore-scripts', { cwd: projectRoot });
//         return await runAudit(projectRoot);
//     }
// }

// async function runAudit(projectRoot: string): Promise<AuditResult> {
//     try {
//         const { stdout } = await execAsync('npm audit --json', { cwd: projectRoot });
//         return JSON.parse(stdout) as AuditResult;
//     } catch (error) {
//         const execError = error as ExecErrorWithOutput;
//         if (execError.stdout) {
//             return JSON.parse(execError.stdout) as AuditResult;
//         }

//         const stderr = execError.stderr?.trim();
//         throw new Error(stderr || execError.message);
//     }
// }
