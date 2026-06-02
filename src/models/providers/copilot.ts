import * as vscode from 'vscode';
import { VulnContext } from '../../goose/types';
import { createModelInsightValidator } from '../validator';
import { AIProvider, ModelInsight } from './types';

const COPILOT_NOT_AVAILABLE_ERROR =
  'GitHub Copilot not available. Install the GitHub Copilot extension and sign in.';

export function abortSignalToCancellationToken(signal: AbortSignal): vscode.CancellationToken {
  const source = new vscode.CancellationTokenSource();
  if (signal.aborted) source.cancel();
  signal.addEventListener('abort', () => source.cancel(), { once: true });
  return source.token;
}

function assertCopilotLmApiAvailable(): void {
  const maybeLm = (vscode as unknown as { lm?: unknown }).lm as
    | { selectChatModels?: unknown }
    | undefined;
  if (!maybeLm || typeof (maybeLm as { selectChatModels?: unknown }).selectChatModels !== 'function') {
    throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
  }
}

function getPreferredFamily(): string {
  return (
    vscode.workspace.getConfiguration('trident').get<string>('copilot.modelFamily')?.trim() ||
    'gpt-4o-mini'
  );
}

async function selectPreferredModel(): Promise<vscode.LanguageModelChat | null> {
  const family = getPreferredFamily();
  // Try the user-configured or default family first
  const preferred = await vscode.lm.selectChatModels({ vendor: 'copilot', family });
  if (preferred?.length) return preferred[0];
  // Fall back to any available Copilot model
  const fallback = await vscode.lm.selectChatModels({ vendor: 'copilot' });
  return fallback?.length ? fallback[0] : null;
}

function buildPrompt(context: VulnContext): string {
  const cweIds = context.cwe?.ids?.length ? context.cwe.ids.join(', ') : 'unknown';
  const advisorySummary = context.githubAdvisory?.summary ?? 'none';
  const fixName =
    context.fixAvailable.name && context.fixAvailable.version
      ? `${context.fixAvailable.name}@${context.fixAvailable.version}`
      : context.fixAvailable.name ?? 'unknown';
  const fixLine = `${context.fixAvailable.type} (${fixName})`;
  const usedIn = context.usedInFiles.length ? context.usedInFiles.join(', ') : 'none';
  const dependencyDepth = context.dependencyDepth ?? 'unknown';
  const directDependency = context.isDirectDependency === true ? 'yes' : context.isDirectDependency === false ? 'no' : 'unknown';
  const exploitSignal = context.publicExploitSignal?.hasPublicPoC
    ? `detected (${context.publicExploitSignal.evidence.join('; ')})`
    : 'not detected';
  const securityBoundary = context.securityBoundary
    ? `${context.securityBoundary.kind}${context.securityBoundary.evidence ? ` (${context.securityBoundary.evidence})` : ''}`
    : 'unknown';

  const cvssScore = context.cvss.score;
  const cvssVector = context.cvss.vectorString;

  const lines: string[] = [
    'You are a security advisor analyzing a Node.js dependency vulnerability.',
    '',
    `Package: ${context.packageName}@${context.version}`,
    `Severity: ${context.npmSeverity}`,
    `CVSS Score: ${cvssScore ?? 'unknown'} (${cvssVector ?? 'no vector'})`,
    `CWE: ${cweIds}`,
    `Advisory: ${advisorySummary}`,
    `Fix available: ${fixLine}`,
    `Used in files: ${usedIn}`,
    `Dependency depth: ${dependencyDepth}`,
    `Direct dependency: ${directDependency}`,
    `Public exploit / PoC signal: ${exploitSignal}`,
    `Security boundary: ${securityBoundary}`,
  ];

  if (context.codeSnippet) {
    lines.push('', 'Code snippet:', context.codeSnippet.before);
  }

  lines.push(
    '',
    'Respond with a JSON object only — no markdown, no surrounding text:',
    '{',
    '  "priority": "high" | "medium" | "low",',
    '  "explanation": "2-3 plain-language sentences about this specific vulnerability",',
    '  "impactOnProject": "1-2 sentence paragraph describing how this vulnerability concretely affects the project, considering all vulnerabilities in the package, their combined risk, and how the code uses it",',
    '  "severityRationale": "1-2 sentence paragraph explaining why this package is rated at the given priority level, referencing exploitability, exposure, and fix availability",',
    '  "recommendedActions": ["step 1", "step 2", ...],',
    '  "codeFix": { "filePath": "...", "before": "...", "after": "...", "description": "...", "warnings": [] }',
    '}',
    'codeFix is optional. Include it only if codeSnippet was provided and you can produce a concrete fix.'
  );

  return lines.join('\n');
}

function parseJsonObject(text: string): unknown {
  const trimmed = text.trim();
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    const start = trimmed.indexOf('{');
    const end = trimmed.lastIndexOf('}');
    if (start >= 0 && end > start) {
      const slice = trimmed.slice(start, end + 1);
      return JSON.parse(slice) as unknown;
    }
    throw new Error('Copilot response was not valid JSON');
  }
}

export class CopilotProvider implements AIProvider {
  readonly type = 'copilot' as const;

  async validateConfig(): Promise<void> {
    assertCopilotLmApiAvailable();
    const model = await selectPreferredModel();
    if (!model) {
      throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
    }
  }

  async probeConnection(): Promise<void> {
    assertCopilotLmApiAvailable();
    const model = await selectPreferredModel();
    if (!model) {
      throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
    }
    const source = new vscode.CancellationTokenSource();
    try {
      const messages: vscode.LanguageModelChatMessage[] = [
        vscode.LanguageModelChatMessage.User('Reply with exactly the word OK. No other text.'),
      ];
      const response = await model.sendRequest(messages, {}, source.token);
      let raw = '';
      for await (const fragment of response.text) {
        raw += fragment;
        if (raw.length > 200) break;
      }
      if (!raw.trim()) {
        throw new Error('Copilot probe returned empty response');
      }
    } finally {
      source.dispose();
    }
  }

  async analyze(context: VulnContext, signal: AbortSignal): Promise<ModelInsight> {
    assertCopilotLmApiAvailable();

    const model = await selectPreferredModel();
    if (!model) {
      throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
    }

    const token = abortSignalToCancellationToken(signal);

    const messages: vscode.LanguageModelChatMessage[] = [
      vscode.LanguageModelChatMessage.User(buildPrompt(context)),
    ];

    const response = await model.sendRequest(messages, {}, token);

    let raw = '';
    for await (const fragment of response.text) {
      raw += fragment;
    }

    const validator = createModelInsightValidator();
    const parsed = parseJsonObject(raw);
    return validator.validate(parsed);
  }

  getCacheKey(): string {
    return `copilot:${getPreferredFamily()}`;
  }
}
