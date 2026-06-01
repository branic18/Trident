import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { execFile } from 'child_process';

import { secureGooseExecution } from '../../goose/security';
import { JsonSchemaValidator } from '../../goose/validator';
import { GooseVulnInsight, VulnContext } from '../../goose/types';
import { AIProvider, ModelInsight } from './types';

const OPENROUTER_API_KEY_SECRET = 'trident.openrouter.apiKey';

// TODO(re-enable-goose): This provider is intentionally kept out of the user-facing AI
// selector for now. Before exposing it again, fix these known issues:
// - include recipePath/dataMode in the cache key so stale results do not leak across recipe changes
// - validate OpenRouter credentials during config validation instead of only at analysis time
// - revisit the provider picker UX so Goose does not appear "available" without the full setup
// - re-check the shared provider limiter; it currently piggybacks on Goose's concurrency setting

function getWorkspaceRoot(): string | null {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? null;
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

function parseGooseStdoutToJson(rawStdout: string): unknown {
  const cleaned = stripAnsi(rawStdout).trim();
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

  const trimmed = cleaned.trim();
  if (trimmed.length > 0 && trimmed.length < 1000) {
    throw new Error(trimmed);
  }
  throw new Error('Invalid JSON format from Goose');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function adaptGooseInsight(insight: GooseVulnInsight): ModelInsight {
  const priority =
    insight.priorityScore >= 4 ? 'high' :
    insight.priorityScore >= 2 ? 'medium' : 'low';
  return {
    priority,
    explanation: insight.humanExplanation,
    recommendedActions: insight.recommendedActions,
    codeFix: insight.codeFix,
  };
}

async function fileReadable(filePath: string): Promise<boolean> {
  try {
    await fs.promises.access(filePath, fs.constants.R_OK);
    const stat = await fs.promises.stat(filePath);
    return stat.isFile();
  } catch {
    return false;
  }
}

function resolveRecipePathForProvider(
  recipePathSetting: string,
  projectRoot: string | null,
  extensionRoot: string | undefined
): string {
  if (path.isAbsolute(recipePathSetting)) {
    return recipePathSetting;
  }
  const candidates: string[] = [];
  if (extensionRoot) {
    candidates.push(path.resolve(extensionRoot, recipePathSetting));
  }
  if (projectRoot) {
    candidates.push(path.resolve(projectRoot, recipePathSetting));
  }
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return recipePathSetting;
}

async function assertGooseCliAvailable(): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    execFile('goose', ['--version'], { timeout: 5000 }, (err) => {
      if (err) {
        reject(new Error(`Goose CLI not available. Ensure 'goose' is installed and on PATH. (${err.message})`));
        return;
      }
      resolve();
    });
  });
}

export class GooseProvider implements AIProvider {
  readonly type = 'goose' as const;

  constructor(private readonly extensionContext?: vscode.ExtensionContext) {}

  async validateConfig(): Promise<void> {
    const cfg = vscode.workspace.getConfiguration('trident.goose');

    const enabled = cfg.get<boolean>('enabled', true);
    if (!enabled) {
      throw new Error('Goose is disabled (trident.goose.enabled=false)');
    }

    const recipePathSetting = cfg.get<string>('recipePath', './recipes/trident_vuln_explainer.yaml');
    const projectRoot = getWorkspaceRoot();
    const resolvedRecipePath = resolveRecipePathForProvider(
      recipePathSetting,
      projectRoot,
      this.extensionContext?.extensionPath
    );
    if (!(await fileReadable(resolvedRecipePath))) {
      throw new Error(`Goose recipe not found or not readable: ${resolvedRecipePath}`);
    }

    await assertGooseCliAvailable();
  }

  async analyze(context: VulnContext, signal: AbortSignal): Promise<ModelInsight> {
    if (signal.aborted) {
      throw new Error('Goose execution canceled');
    }

    const cfg = vscode.workspace.getConfiguration('trident.goose');
    const recipePathSetting = cfg.get<string>('recipePath', './recipes/trident_vuln_explainer.yaml');
    const timeoutMs = cfg.get<number>('timeoutMs', 120000);
    const provider = (cfg.get<string>('provider', 'openrouter') || 'openrouter').trim();
    const model = (cfg.get<string>('model', 'openai/gpt-5.1') || 'openai/gpt-5.1').trim();

    const projectRoot = getWorkspaceRoot();
    const workingDir = projectRoot ?? process.cwd();
    const resolvedRecipePath = resolveRecipePathForProvider(
      recipePathSetting,
      projectRoot,
      this.extensionContext?.extensionPath
    );

    const envOverrides: NodeJS.ProcessEnv = {
      GOOSE_PROVIDER: provider,
      GOOSE_MODEL: model,
    };

    if (provider === 'openrouter' && this.extensionContext) {
      const apiKey = await this.extensionContext.secrets.get(OPENROUTER_API_KEY_SECRET);
      if (apiKey) {
        envOverrides.OPENROUTER_API_KEY = apiKey;
        envOverrides.GOOSE_PROVIDER__API_KEY = apiKey;
      }
    }

    const stdout = await secureGooseExecution(
      context,
      workingDir,
      resolvedRecipePath,
      signal,
      timeoutMs,
      envOverrides
    );

    if (signal.aborted) {
      throw new Error('Goose execution canceled');
    }

    const parsed = parseGooseStdoutToJson(stdout);

    const validator = new JsonSchemaValidator();
    let validated: GooseVulnInsight;
    if (isRecord(parsed) && isRecord(parsed.analysis)) {
      validated = validator.validate(parsed.analysis);
    } else {
      validated = validator.validate(parsed);
    }

    return adaptGooseInsight(validated);
  }

  getCacheKey(): string {
    const cfg = vscode.workspace.getConfiguration('trident.goose');
    const provider = (cfg.get<string>('provider', 'openrouter') || 'openrouter').trim();
    const model = (cfg.get<string>('model', 'openai/gpt-5.1') || 'openai/gpt-5.1').trim();
    return `${provider}:${model}`;
  }
}
