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
  // Feature-detect vscode.lm and selectChatModels, but avoid compile-time "always true" checks.
  const maybeLm = (vscode as unknown as { lm?: unknown }).lm as
    | { selectChatModels?: unknown }
    | undefined;
  if (!maybeLm || typeof (maybeLm as { selectChatModels?: unknown }).selectChatModels !== 'function') {
    throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
  }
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
    // Defensive fallback: attempt to salvage a JSON object if the model emitted extra text.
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
    const models = await vscode.lm.selectChatModels({ vendor: 'copilot' });
    if (models.length === 0) {
      throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
    }
  }

  async analyze(context: VulnContext, signal: AbortSignal): Promise<ModelInsight> {
    assertCopilotLmApiAvailable();

    const models = await vscode.lm.selectChatModels({ vendor: 'copilot' });
    if (models.length === 0) {
      throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
    }

    const model = models[0];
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
    return 'copilot';
  }
}
