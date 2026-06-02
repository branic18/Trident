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
exports.GooseProvider = void 0;
const vscode = __importStar(require("vscode"));
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const child_process_1 = require("child_process");
const security_1 = require("../../goose/security");
const validator_1 = require("../../goose/validator");
const OPENROUTER_API_KEY_SECRET = 'trident.openrouter.apiKey';
// TODO(re-enable-goose): This provider is intentionally kept out of the user-facing AI
// selector for now. Before exposing it again, fix these known issues:
// - include recipePath/dataMode in the cache key so stale results do not leak across recipe changes
// - validate OpenRouter credentials during config validation instead of only at analysis time
// - revisit the provider picker UX so Goose does not appear "available" without the full setup
// - re-check the shared provider limiter; it currently piggybacks on Goose's concurrency setting
function getWorkspaceRoot() {
    return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? null;
}
function stripAnsi(input) {
    const esc = String.fromCharCode(27);
    const ansiPattern = new RegExp(`${esc}\\[[0-9;]*m`, 'g');
    return input.replace(ansiPattern, '');
}
function findLastJsonObjectSpan(input) {
    let inString = false;
    let escape = false;
    let depth = 0;
    let start = -1;
    let lastSpan = null;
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
        if (inString)
            continue;
        if (ch === '{') {
            if (depth === 0)
                start = i;
            depth += 1;
        }
        else if (ch === '}') {
            if (depth > 0)
                depth -= 1;
            if (depth === 0 && start !== -1) {
                lastSpan = { start, end: i + 1 };
                start = -1;
            }
        }
    }
    return lastSpan;
}
function parseGooseStdoutToJson(rawStdout) {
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
function isRecord(value) {
    return !!value && typeof value === 'object' && !Array.isArray(value);
}
function adaptGooseInsight(insight) {
    const priority = insight.priorityScore >= 4 ? 'high' :
        insight.priorityScore >= 2 ? 'medium' : 'low';
    return {
        priority,
        explanation: insight.humanExplanation,
        recommendedActions: insight.recommendedActions,
        codeFix: insight.codeFix,
    };
}
async function fileReadable(filePath) {
    try {
        await fs.promises.access(filePath, fs.constants.R_OK);
        const stat = await fs.promises.stat(filePath);
        return stat.isFile();
    }
    catch {
        return false;
    }
}
function resolveRecipePathForProvider(recipePathSetting, projectRoot, extensionRoot) {
    if (path.isAbsolute(recipePathSetting)) {
        return recipePathSetting;
    }
    const candidates = [];
    if (extensionRoot) {
        candidates.push(path.resolve(extensionRoot, recipePathSetting));
    }
    if (projectRoot) {
        candidates.push(path.resolve(projectRoot, recipePathSetting));
    }
    for (const candidate of candidates) {
        if (fs.existsSync(candidate))
            return candidate;
    }
    return recipePathSetting;
}
async function assertGooseCliAvailable() {
    await new Promise((resolve, reject) => {
        (0, child_process_1.execFile)('goose', ['--version'], { timeout: 5000 }, (err) => {
            if (err) {
                reject(new Error(`Goose CLI not available. Ensure 'goose' is installed and on PATH. (${err.message})`));
                return;
            }
            resolve();
        });
    });
}
class GooseProvider {
    extensionContext;
    type = 'goose';
    constructor(extensionContext) {
        this.extensionContext = extensionContext;
    }
    async validateConfig() {
        const cfg = vscode.workspace.getConfiguration('trident.goose');
        const enabled = cfg.get('enabled', true);
        if (!enabled) {
            throw new Error('Goose is disabled (trident.goose.enabled=false)');
        }
        const recipePathSetting = cfg.get('recipePath', './recipes/trident_vuln_explainer.yaml');
        const projectRoot = getWorkspaceRoot();
        const resolvedRecipePath = resolveRecipePathForProvider(recipePathSetting, projectRoot, this.extensionContext?.extensionPath);
        if (!(await fileReadable(resolvedRecipePath))) {
            throw new Error(`Goose recipe not found or not readable: ${resolvedRecipePath}`);
        }
        await assertGooseCliAvailable();
    }
    async analyze(context, signal) {
        if (signal.aborted) {
            throw new Error('Goose execution canceled');
        }
        const cfg = vscode.workspace.getConfiguration('trident.goose');
        const recipePathSetting = cfg.get('recipePath', './recipes/trident_vuln_explainer.yaml');
        const timeoutMs = cfg.get('timeoutMs', 120000);
        const provider = (cfg.get('provider', 'openrouter') || 'openrouter').trim();
        const model = (cfg.get('model', 'openai/gpt-5.1') || 'openai/gpt-5.1').trim();
        const projectRoot = getWorkspaceRoot();
        const workingDir = projectRoot ?? process.cwd();
        const resolvedRecipePath = resolveRecipePathForProvider(recipePathSetting, projectRoot, this.extensionContext?.extensionPath);
        const envOverrides = {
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
        const stdout = await (0, security_1.secureGooseExecution)(context, workingDir, resolvedRecipePath, signal, timeoutMs, envOverrides);
        if (signal.aborted) {
            throw new Error('Goose execution canceled');
        }
        const parsed = parseGooseStdoutToJson(stdout);
        const validator = new validator_1.JsonSchemaValidator();
        let validated;
        if (isRecord(parsed) && isRecord(parsed.analysis)) {
            validated = validator.validate(parsed.analysis);
        }
        else {
            validated = validator.validate(parsed);
        }
        return adaptGooseInsight(validated);
    }
    getCacheKey() {
        const cfg = vscode.workspace.getConfiguration('trident.goose');
        const provider = (cfg.get('provider', 'openrouter') || 'openrouter').trim();
        const model = (cfg.get('model', 'openai/gpt-5.1') || 'openai/gpt-5.1').trim();
        return `${provider}:${model}`;
    }
}
exports.GooseProvider = GooseProvider;
//# sourceMappingURL=goose.js.map