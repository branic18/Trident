import * as vscode from 'vscode';
import { httpPostJson } from '../http';
import { DEFAULT_MODELS } from './defaults';
import type { AIProvider, ModelInsight } from './types';
import type { VulnContext } from '../../goose/types';
import { createModelInsightValidator } from '../validator';

const OPENAI_API_URL = 'https://api.openai.com/v1/chat/completions';
const OPENAI_API_KEY_SECRET = 'trident.openai.apiKey';

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function buildPrompt(context: VulnContext): string {
  const cvssScore = context.cvss?.score ?? 'unknown';
  const cvssVector = context.cvss?.vectorString ?? 'no vector';
  const cwe = context.cwe?.ids?.length ? context.cwe.ids.join(', ') : 'unknown';
  const advisory = context.githubAdvisory?.summary ?? 'none';
  const fixName = context.fixAvailable?.name ?? 'unknown';
  const fixVersion = context.fixAvailable?.version ?? 'unknown';
  const usedInFiles = Array.isArray(context.usedInFiles) && context.usedInFiles.length ? context.usedInFiles.join(', ') : 'none';
  const codeSnippetText = context.codeSnippet?.before ? `\nCode snippet:\n${context.codeSnippet.before}` : '';

  return (
    `You are a security advisor analyzing a Node.js dependency vulnerability.\n\n` +
    `Package: ${context.packageName}@${context.version}\n` +
    `Severity: ${context.npmSeverity}\n` +
    `CVSS Score: ${cvssScore} (${cvssVector})\n` +
    `CWE: ${cwe}\n` +
    `Advisory: ${advisory}\n` +
    `Fix available: ${context.fixAvailable.type} (${fixName}@${fixVersion})\n` +
    `Used in files: ${usedInFiles}\n` +
    `${codeSnippetText}\n\n` +
    `Respond with a JSON object only - no markdown, no surrounding text:\n` +
    `{\n` +
    `  "priority": "high" | "medium" | "low",\n` +
    `  "explanation": "2-3 plain-language sentences about this specific vulnerability",\n` +
    `  "recommendedActions": ["step 1", "step 2", ...],\n` +
    `  "codeFix": { "filePath": "...", "before": "...", "after": "...", "description": "...", "warnings": [] }\n` +
    `}\n` +
    `codeFix is optional. Include it only if codeSnippet was provided and you can produce a concrete fix.\n`
  );
}

function parseJsonObjectFromText(text: string): unknown {
  const trimmed = text.trim();
  try {
    return JSON.parse(trimmed);
  } catch {
    // Fall through
  }

  const start = trimmed.indexOf('{');
  const end = trimmed.lastIndexOf('}');
  if (start >= 0 && end > start) {
    const slice = trimmed.slice(start, end + 1);
    try {
      return JSON.parse(slice);
    } catch {
      // fall through
    }
  }

  throw new Error('OpenAI response was not valid JSON');
}

function extractAssistantJsonFromChatCompletions(bodyText: string): unknown {
  const parsed = JSON.parse(bodyText) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('OpenAI response was not an object');
  }
  const choices = (parsed as { choices?: unknown }).choices;
  if (!Array.isArray(choices) || choices.length < 1 || !isRecord(choices[0])) {
    throw new Error('OpenAI response missing choices[0]');
  }
  const message = (choices[0] as Record<string, unknown>).message;
  if (!isRecord(message) || typeof message.content !== 'string') {
    throw new Error('OpenAI response missing choices[0].message.content');
  }
  return parseJsonObjectFromText(message.content);
}

export class OpenAIProvider implements AIProvider {
  readonly type = 'openai' as const;

  constructor(private readonly extensionContext: vscode.ExtensionContext) {}

  async validateConfig(): Promise<void> {
    const key = (await this.extensionContext.secrets.get(OPENAI_API_KEY_SECRET))?.trim();
    if (!key) {
      throw new Error('OpenAI API key not configured');
    }
  }

  async analyze(context: VulnContext, signal: AbortSignal): Promise<ModelInsight> {
    const apiKey = (await this.extensionContext.secrets.get(OPENAI_API_KEY_SECRET))?.trim();
    if (!apiKey) {
      throw new Error('OpenAI API key not configured');
    }

    const model =
      vscode.workspace.getConfiguration('trident').get<string>('openai.model')?.trim() ||
      DEFAULT_MODELS.openai;

    const prompt = buildPrompt(context);

    const res = await httpPostJson({
      url: OPENAI_API_URL,
      headers: {
        authorization: `Bearer ${apiKey}`,
      },
      body: {
        model,
        messages: [{ role: 'user', content: prompt }],
        response_format: { type: 'json_object' },
      },
      signal,
    });

    if (!res.ok) {
      throw new Error(res.bodyText);
    }

    const insightRaw = extractAssistantJsonFromChatCompletions(res.bodyText);
    const validator = createModelInsightValidator();
    return validator.validate(insightRaw);
  }

  getCacheKey(): string {
    return (
      vscode.workspace.getConfiguration('trident').get<string>('openai.model')?.trim() ||
      DEFAULT_MODELS.openai
    );
  }
}
