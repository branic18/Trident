import * as vscode from 'vscode';
import { httpPostJson } from '../http';
import { DEFAULT_MODELS } from './defaults';
import type { AIProvider, ModelInsight } from './types';
import type { VulnContext } from '../../goose/types';
import { createModelInsightValidator } from '../validator';

const CLAUDE_API_URL = 'https://api.anthropic.com/v1/messages';
const CLAUDE_API_KEY_SECRET = 'trident.claude.apiKey';

function getClaudeModelFromSettings(): string {
  const configured = vscode.workspace.getConfiguration('trident').get<string>('claude.model');
  const model = (configured || '').trim();
  return model || DEFAULT_MODELS.claude;
}

function buildPrompt(context: VulnContext): string {
  const cvssScore = context.cvss?.score ?? null;
  const cvssVector = context.cvss?.vectorString ?? null;
  const cweIds = context.cwe?.ids ?? [];
  const advisorySummary = context.githubAdvisory?.summary ?? 'none';

  const fixName = context.fixAvailable?.name ?? 'unknown';
  const fixVersion = context.fixAvailable?.version ?? 'unknown';
  const fixText = `${context.fixAvailable?.type ?? 'none'} (${fixName}@${fixVersion})`;

  const usedInFiles = context.usedInFiles?.length ? context.usedInFiles.join(', ') : 'none';
  const dependencyDepth = context.dependencyDepth ?? 'unknown';
  const directDependency = context.isDirectDependency === true ? 'yes' : context.isDirectDependency === false ? 'no' : 'unknown';
  const exploitSignal = context.publicExploitSignal?.hasPublicPoC
    ? `detected (${context.publicExploitSignal.evidence.join('; ')})`
    : 'not detected';
  const securityBoundary = context.securityBoundary
    ? `${context.securityBoundary.kind}${context.securityBoundary.evidence ? ` (${context.securityBoundary.evidence})` : ''}`
    : 'unknown';
  const codeSnippetText = context.codeSnippet?.before
    ? `Code snippet:\n${context.codeSnippet.before}`
    : '';

  return [
    'You are a security advisor analyzing a Node.js dependency vulnerability.',
    '',
    `Package: ${context.packageName}@${context.version}`,
    `Severity: ${context.npmSeverity}`,
    `CVSS Score: ${cvssScore ?? 'unknown'} (${cvssVector ?? 'no vector'})`,
    `CWE: ${cweIds.length ? cweIds.join(', ') : 'unknown'}`,
    `Advisory: ${advisorySummary}`,
    `Fix available: ${fixText}`,
    `Used in files: ${usedInFiles}`,
    `Dependency depth: ${dependencyDepth}`,
    `Direct dependency: ${directDependency}`,
    `Public exploit / PoC signal: ${exploitSignal}`,
    `Security boundary: ${securityBoundary}`,
    codeSnippetText ? codeSnippetText : '',
    '',
    'Respond with a JSON object only - no markdown, no surrounding text:',
    '{',
    '  "priority": "high" | "medium" | "low",',
    '  "explanation": "2-3 plain-language sentences about this specific vulnerability",',
    '  "impactOnProject": "1-2 sentence paragraph describing how this vulnerability concretely affects the project, considering all vulnerabilities in the package, their combined risk, and how the code uses it",',
    '  "severityRationale": "1-2 sentence paragraph explaining why this package is rated at the given priority level, referencing exploitability, exposure, and fix availability",',
    '  "recommendedActions": ["step 1", "step 2", "..."],',
    '  "codeFix": { "filePath": "...", "before": "...", "after": "...", "description": "...", "warnings": [] }',
    '}',
    'codeFix is optional. Include it only if codeSnippet was provided and you can produce a concrete fix.',
  ]
    .filter((line) => line !== '')
    .join('\n');
}

function stripCodeFences(text: string): string {
  const t = text.trim();
  if (!t.startsWith('```')) return t;
  const lines = t.split(/\r?\n/);
  if (lines.length <= 2) return t;
  if (!lines[0].startsWith('```')) return t;
  const last = lines[lines.length - 1].trim();
  const bodyLines = last === '```' ? lines.slice(1, -1) : lines.slice(1);
  return bodyLines.join('\n').trim();
}

function extractJsonObject(text: string): string {
  const t = stripCodeFences(text);
  const first = t.indexOf('{');
  const last = t.lastIndexOf('}');
  if (first === -1 || last === -1 || last <= first) {
    return t.trim();
  }
  return t.slice(first, last + 1).trim();
}

function extractAnthropicText(body: unknown): string {
  if (!body || typeof body !== 'object') return '';
  const content = (body as { content?: unknown }).content;

  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';

  const parts: string[] = [];
  for (const block of content) {
    if (block && typeof block === 'object') {
      const b = block as { type?: unknown; text?: unknown };
      if (b.type === 'text' && typeof b.text === 'string') {
        parts.push(b.text);
      }
    }
  }
  return parts.join('');
}

function extractProbeText(body: unknown): string {
  const text = extractAnthropicText(body);
  if (text.trim()) return text;
  if (!body || typeof body !== 'object') return '';
  const obj = body as { output_text?: unknown; text?: unknown };
  if (typeof obj.output_text === 'string') return obj.output_text;
  if (typeof obj.text === 'string') return obj.text;
  return '';
}

export class ClaudeProvider implements AIProvider {
  public readonly type = 'claude' as const;

  public constructor(private readonly secrets: vscode.SecretStorage) {}

  public async validateConfig(): Promise<void> {
    const key = await this.secrets.get(CLAUDE_API_KEY_SECRET);
    if (!key || !key.trim()) {
      throw new Error('Claude API key not configured');
    }
  }

  public async probeConnection(): Promise<void> {
    const apiKey = await this.secrets.get(CLAUDE_API_KEY_SECRET);
    if (!apiKey || !apiKey.trim()) {
      throw new Error('Claude API key not configured');
    }

    const model = getClaudeModelFromSettings();
    const res = await httpPostJson({
      url: CLAUDE_API_URL,
      headers: {
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json',
      },
      body: {
        model,
        max_tokens: 32,
        temperature: 0,
        messages: [
          { role: 'user', content: 'Reply with exactly the word OK.' },
        ],
      },
    });

    if (!res.ok) {
      throw new Error(res.bodyText);
    }

    const bodyJson = JSON.parse(res.bodyText);
    const text = extractProbeText(bodyJson);
    if (!text || !/ok/i.test(text)) {
      throw new Error('Claude probe did not return an expected response');
    }
  }

  public async analyze(context: VulnContext, signal: AbortSignal): Promise<ModelInsight> {
    if (signal.aborted) throw new Error('Aborted');

    const apiKey = await this.secrets.get(CLAUDE_API_KEY_SECRET);
    if (!apiKey || !apiKey.trim()) {
      throw new Error('Claude API key not configured');
    }

    const model = getClaudeModelFromSettings();
    const prompt = buildPrompt(context);

    const res = await httpPostJson({
      url: CLAUDE_API_URL,
      headers: {
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json',
      },
      body: {
        model,
        max_tokens: 1600,
        temperature: 0.2,
        messages: [{ role: 'user', content: prompt }],
      },
      signal,
    });

    if (!res.ok) {
      throw new Error(res.bodyText);
    }

    let bodyJson: unknown;
    try {
      bodyJson = JSON.parse(res.bodyText);
    } catch {
      throw new Error(res.bodyText);
    }

    const assistantText = extractAnthropicText(bodyJson);
    const jsonText = extractJsonObject(assistantText || res.bodyText);

    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonText);
    } catch {
      // Last resort: try parsing the entire body (some proxies return the model JSON directly).
      parsed = JSON.parse(res.bodyText);
    }

    const validator = createModelInsightValidator();
    return validator.validate(parsed);
  }

  public getCacheKey(): string {
    return getClaudeModelFromSettings();
  }
}

export function createClaudeProvider(extensionContext: vscode.ExtensionContext): AIProvider {
  return new ClaudeProvider(extensionContext.secrets);
}
